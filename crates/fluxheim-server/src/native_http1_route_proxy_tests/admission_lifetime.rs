use super::*;
use crate::native_http1_route_limits::NativeConcurrencyLimit;
use crate::{
    DownstreamHttp2Policy, NativeHttp1Handler, NativeHttp1RequestContext,
    NativeHttp1ResponseWritePolicy, NativeHttp1RouteProxyRoute, NativeHttp2RouteAdapter,
    serve_native_http2_connection,
};
use tokio::time::timeout;

pub(super) fn limit() -> NativeConcurrencyLimit {
    NativeConcurrencyLimit::from_config(&fluxheim_config::ConcurrencyLimitConfig {
        enabled: true,
        max_in_flight: 1,
        queue_timeout_ms: 0,
        status: 503,
        ..Default::default()
    })
}

pub(super) async fn free(scope: &NativeConcurrencyLimit) {
    timeout(Duration::from_secs(3), async {
        while scope.acquire().await.is_err() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("admission was not returned");
}

async fn proxy(vhost: bool) -> (Arc<NativeHttp1RouteProxy>, NativeConcurrencyLimit) {
    let addr = upstream_expect_path("/download", "held response").await;
    let route = NativeHttp1RouteProxyRoute::exact("/download", vec![], proxy_for(addr));
    let mut router = NativeHttp1RouteProxy::new(vec![route], None);
    let scope = limit();
    if vhost {
        router.concurrency = scope.clone();
    } else {
        router.routes[0].concurrency = scope.clone();
    }
    (Arc::new(router), scope)
}

#[tokio::test]
async fn http1_admission_survives_slow_writes_until_flush_timeout_error_or_cancellation() {
    timeout(Duration::from_secs(8), async {
        for vhost in [true, false] {
            for finish in ["flush", "disconnect", "timeout", "cancel"] {
                let (router, scope) = proxy(vhost).await;
                let response = router.handle(route_test_request("/download")).await;
                assert_eq!(response.status(), 200);
                let deadline = if finish == "timeout" {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(10)
                };
                let response = response.with_write_policy(NativeHttp1ResponseWritePolicy::new(
                    None,
                    Some(deadline),
                    None,
                ));
                let (mut writer, mut reader) = tokio::io::duplex(1);
                let mut write = Box::pin(crate::native_http1::write_response(
                    &mut writer,
                    response,
                    true,
                ));
                tokio::select! {
                    done = &mut write => panic!("write finished early: {done:?}"),
                    byte = reader.read_u8() => assert_eq!(byte.unwrap(), b'H'),
                }
                assert_eq!(scope.acquire().await.unwrap_err(), 503);
                assert_eq!(
                    router
                        .handle(route_test_request("/download"))
                        .await
                        .status(),
                    503
                );
                match finish {
                    "flush" => {
                        let (result, _) = tokio::join!(write, async {
                            let mut output = Vec::new();
                            while !output.ends_with(b"held response") {
                                output.push(reader.read_u8().await.unwrap());
                                assert!(output.len() < 8192);
                            }
                        });
                        result.unwrap();
                    }
                    "disconnect" => {
                        drop(reader);
                        assert!(write.await.is_err());
                    }
                    "timeout" => assert!(write.await.is_err()),
                    _ => drop(write),
                }
                assert!(scope.acquire().await.is_ok(), "{finish} vhost={vhost}");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_admission_survives_zero_window_and_releases_on_reset_timeout_or_shutdown() {
    timeout(Duration::from_secs(8), async {
        for vhost in [true, false] {
            for finish in ["reset", "timeout", "shutdown"] {
                let (router, scope) = proxy(vhost).await;
                let (server, io) = tokio::io::duplex(4096);
                let adapter = NativeHttp2RouteAdapter::new(
                    router.clone(),
                    None,
                    NativeHttp1RequestContext::default(),
                );
                let deadline = if finish == "timeout" {
                    Duration::from_millis(250)
                } else {
                    Duration::from_secs(12)
                };
                let server = tokio::spawn(serve_native_http2_connection(
                    server,
                    DownstreamHttp2Policy::default().with_response_write_lifetime(deadline),
                    Arc::new(adapter),
                ));
                let (mut client, connection) = h2::client::Builder::new()
                    .initial_window_size(0)
                    .handshake::<_, bytes::Bytes>(io)
                    .await
                    .unwrap();
                let driver = tokio::spawn(connection);
                let request = http::Request::builder()
                    .uri("http://route.test/download")
                    .body(())
                    .unwrap();
                let (response, mut send) = client.send_request(request, true).unwrap();
                let response = response.await.unwrap();
                assert_eq!(response.status(), 200);
                let mut body = response.into_body();
                assert!(!body.is_end_stream());
                assert_eq!(scope.acquire().await.unwrap_err(), 503);
                assert_eq!(
                    router
                        .handle(route_test_request("/download"))
                        .await
                        .status(),
                    503
                );
                match finish {
                    "reset" => send.send_reset(h2::Reason::CANCEL),
                    "timeout" => assert!(body.data().await.unwrap().unwrap_err().is_reset()),
                    _ => server.abort(),
                }
                free(&scope).await;
                server.abort();
                driver.abort();
                let _ = server.await;
                let _ = driver.await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn admission_rejections_retain_only_the_scopes_already_acquired() {
    let mut vhost = native_route_proxy_test_vhost();
    vhost.routes.push(native_route_proxy_test_route());
    let mut router = NativeHttp1RouteProxy::from_vhost_config(
        &vhost,
        &Default::default(),
        None,
        Default::default(),
        0,
    )
    .unwrap();
    router.concurrency = limit();
    router.routes[0].concurrency = limit();
    let route = &router.routes[0].concurrency;
    let held = route.acquire().await.unwrap();
    let rejected = router.handle(route_test_request("/route")).await;
    assert_eq!(rejected.status(), 503);
    assert_eq!(router.concurrency.acquire().await.unwrap_err(), 503);
    drop(held);
    assert!(route.acquire().await.is_ok());
    drop(rejected);
    let accepted = router.handle(route_test_request("/route")).await;
    assert_eq!(accepted.status(), 302);
    let converted =
        crate::native_http2_route_adapter::native_http1_response_to_http2(accepted.clone());
    drop(accepted);
    assert!(route.acquire().await.is_err());
    drop(converted);
    assert!(route.acquire().await.is_ok());
    assert!(router.concurrency.acquire().await.is_ok());
}

#[tokio::test]
async fn http2_reset_cancels_admission_before_origin_headers() {
    timeout(Duration::from_secs(8), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut router =
            NativeHttp1RouteProxy::new(vec![], Some(proxy_for(origin.local_addr().unwrap())));
        let scope = limit();
        router.concurrency = scope.clone();
        let (server, io) = tokio::io::duplex(4096);
        let adapter = NativeHttp2RouteAdapter::new(
            Arc::new(router),
            None,
            NativeHttp1RequestContext::default(),
        );
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = serve_native_http2_connection(
                server,
                DownstreamHttp2Policy::default(),
                Arc::new(adapter),
            )
            .await;
        });
        let (mut client, connection) = h2::client::handshake(io).await.unwrap();
        tasks.spawn(async move {
            let _ = connection.await;
        });
        let head = http::Request::builder()
            .uri("http://route.test/hold")
            .body(())
            .unwrap();
        let (_response, mut send) = client.send_request(head, true).unwrap();
        let (mut backend, _) = origin.accept().await.unwrap();
        let head = crate::native_http1_test_utils::read_request_head(&mut backend).await;
        assert!(head.starts_with(b"GET "));
        assert!(scope.acquire().await.is_err());
        send.send_reset(h2::Reason::CANCEL);
        free(&scope).await;
        assert_eq!(backend.read(&mut [0; 1]).await.unwrap(), 0);
        tasks.shutdown().await;
    })
    .await
    .unwrap();
}
