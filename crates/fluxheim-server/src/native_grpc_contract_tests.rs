use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

use crate::{
    DownstreamHttp1Policy, DownstreamHttp2Policy, NativeHttp1Proxy, NativeHttp1RequestContext,
    NativeHttp1RouteProxy, NativeHttp1RouteProxyRoute, NativeHttp2RouteAdapter,
    serve_native_http2_connection,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Success,
    Denied,
    TrailersOnly,
    EmptyBody,
    Missing,
    Oversized,
    Reset,
}

#[tokio::test]
async fn routed_h2_grpc_preserves_response_metadata() {
    for case in [
        Case::Success,
        Case::Denied,
        Case::EmptyBody,
        Case::TrailersOnly,
        Case::Missing,
    ] {
        routed_response(case, false).await;
        routed_response(case, true).await;
    }
}

#[tokio::test]
async fn routed_h2_grpc_rejects_excessive_trailers_and_resets() {
    for case in [Case::Oversized, Case::Reset] {
        routed_response(case, false).await;
        routed_response(case, true).await;
    }
}

async fn routed_response(case: Case, streaming: bool) {
    timeout(Duration::from_secs(10), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let directory = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
        let config_path = directory.path().join("fluxheim.toml");
        std::fs::write(
            &config_path,
            include_bytes!("../../../examples/proxy/grpc.toml"),
        )
        .unwrap();
        // The file loader resolves process paths without trusting the checkout directory.
        let mut config = fluxheim_config::Config::load(Some(&config_path)).unwrap();
        for path in [
            &config.server.process.pid_file,
            &config.server.process.upgrade_sock,
            &config.server.process.certificate_reload_sock,
        ] {
            assert!(path.is_absolute());
            assert_eq!(
                path.parent().unwrap().canonicalize().unwrap(),
                directory.path().canonicalize().unwrap()
            );
        }
        let route = &mut config.vhosts[0].routes[0];
        route.grpc.streaming = streaming;
        route.proxy.as_mut().unwrap().upstreams = vec![origin.local_addr().unwrap().to_string()];
        config.validate().unwrap();
        let route = &config.vhosts[0].routes[0];
        let proxy = NativeHttp1Proxy::from_proxy_config(
            route.proxy.as_ref().unwrap(),
            DownstreamHttp1Policy::default(),
        )
        .unwrap()
        .unwrap();
        let router = NativeHttp1RouteProxy::new(
            vec![
                NativeHttp1RouteProxyRoute::prefix("/example.Greeter/", Vec::new(), proxy)
                    .with_grpc_policy(route.grpc),
            ],
            None,
        );
        let adapter = NativeHttp2RouteAdapter::new(
            Arc::new(router),
            None,
            NativeHttp1RequestContext::default(),
        );
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = gateway.local_addr().unwrap();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let (stream, _) = origin.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/example.Greeter/Hello");
            assert_eq!(request.headers()["te"], "trailers");
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc");
            if case == Case::TrailersOnly {
                let head = response
                    .header("grpc-status", "7")
                    .header("grpc-message", "denied")
                    .body(())
                    .unwrap();
                respond.send_response(head, true).unwrap();
            } else if case == Case::Reset {
                respond.send_reset(h2::Reason::CANCEL);
            } else {
                let mut body = respond
                    .send_response(response.body(()).unwrap(), false)
                    .unwrap();
                if case != Case::EmptyBody {
                    body.send_data(Bytes::from_static(&[0, 0, 0, 0, 0]), case == Case::Missing)
                        .unwrap();
                }
                if case != Case::Missing {
                    let mut trailers = http::HeaderMap::new();
                    let status = if case == Case::Success { "0" } else { "7" };
                    trailers.insert("grpc-status", status.parse().unwrap());
                    trailers.insert("grpc-message", "detail%20here".parse().unwrap());
                    trailers.append("trace-bin", "AAE=".parse().unwrap());
                    trailers.append("trace-bin", "/w==".parse().unwrap());
                    if case == Case::Oversized {
                        for _ in 0..101 {
                            trailers.append("extra", "one".parse().unwrap());
                        }
                    }
                    body.send_trailers(trailers).unwrap();
                }
            }
            connection.graceful_shutdown();
            let _ = timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| connection.poll_closed(cx)),
            )
            .await;
        });
        tasks.spawn(async move {
            let (stream, _) = gateway.accept().await.unwrap();
            let _ = serve_native_http2_connection(
                stream,
                DownstreamHttp2Policy::default(),
                Arc::new(adapter),
            )
            .await;
        });
        let (client, driver) = h2::client::handshake(TcpStream::connect(address).await.unwrap())
            .await
            .unwrap();
        tasks.spawn(async move {
            let _ = driver.await;
        });
        let mut client = client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri("http://app.example.test/example.Greeter/Hello")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        if streaming && case == Case::Oversized && response.status() == 200 {
            let mut body = response.into_body();
            while let Some(frame) = body.data().await {
                if frame.is_err() {
                    return;
                }
            }
            assert!(body.trailers().await.is_err());
            return;
        }
        if matches!(case, Case::Oversized | Case::Reset) {
            assert_eq!(response.status(), 502);
            assert!(!response.headers().contains_key("grpc-status"));
            return;
        }
        assert_eq!(response.status(), 200);
        if case == Case::TrailersOnly {
            assert_eq!(response.headers()["grpc-status"], "7");
            assert_eq!(response.headers()["grpc-message"], "denied");
            assert!(response.body().is_end_stream());
        } else {
            assert!(!response.headers().contains_key("grpc-status"));
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(data) = body.data().await {
            let data = data.unwrap();
            assert!(bytes.len() + data.len() <= 5);
            body.flow_control().release_capacity(data.len()).unwrap();
            bytes.extend_from_slice(&data);
        }
        if matches!(case, Case::EmptyBody | Case::TrailersOnly) {
            assert!(bytes.is_empty());
        } else {
            assert_eq!(bytes, [0, 0, 0, 0, 0]);
        }
        let trailers = body.trailers().await.unwrap();
        if matches!(case, Case::TrailersOnly | Case::Missing) {
            assert!(trailers.is_none());
        } else {
            let trailers = trailers.unwrap();
            assert_eq!(
                trailers["grpc-status"],
                if case == Case::Success { "0" } else { "7" }
            );
            assert_eq!(trailers["grpc-message"], "detail%20here");
            assert_eq!(
                trailers.get_all("trace-bin").iter().collect::<Vec<_>>(),
                ["AAE=", "/w=="]
            );
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    })
    .await
    .expect("bounded routed gRPC characterization");
}
