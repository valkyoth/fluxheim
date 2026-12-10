use super::*;
use crate::native_http2_route_adapter::NativeHttp2RouteAdapter;
use crate::native_http2_stack::serve_native_http2_connection_until_idle;
use crate::{DownstreamHttp2Policy, NativeHttp1RequestContext};

#[tokio::test]
async fn mirror_http2_checks_completed_body_and_skips_a_busy_shadow() {
    tokio::time::timeout(Duration::from_secs(8), exercise())
        .await
        .unwrap();
}

async fn exercise() {
    let (origin, hits) = counting_upstream("primary", 3).await;
    let shadow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = fluxheim_config::ProxyConfig {
        upstream: Some(origin.to_string()),
        mirror: fluxheim_config::TrafficMirrorConfig {
            enabled: true,
            base_url: Some(format!("http://{}/shadow", shadow.local_addr().unwrap())),
            forward_headers: vec!["cookie".into()],
            max_in_flight: 1,
            timeout_secs: 5,
            ..Default::default()
        },
        ..Default::default()
    };
    let proxy = NativeHttp1Proxy::from_proxy_config(&cfg, DownstreamHttp1Policy::default())
        .unwrap()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, peer) = listener.accept().await.unwrap();
    let adapter = Arc::new(NativeHttp2RouteAdapter::new(
        Arc::new(proxy),
        Some(peer),
        NativeHttp1RequestContext::default(),
    ));
    let server = tokio::spawn(serve_native_http2_connection_until_idle(
        stream,
        DownstreamHttp2Policy::default(),
        adapter,
        Duration::from_secs(5),
    ));
    let (mut client, driver) = h2::client::handshake(socket).await.unwrap();
    let driver = tokio::spawn(driver);
    let mut held = None;
    for path in ["data", "empty", "busy"] {
        let req = http::Request::builder()
            .uri(format!("http://proxy.test/{path}?q=1"))
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(req, false).unwrap();
        if path == "data" {
            send.send_data(bytes::Bytes::from_static(b"first"), false)
                .unwrap();
            send.send_data(bytes::Bytes::from_static(b"second"), true)
                .unwrap();
        } else {
            send.send_data(bytes::Bytes::new(), true).unwrap();
        }
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.into_body().data().await.unwrap().unwrap().as_ref(),
            b"primary"
        );
        if path == "empty" {
            let (mut stream, _) = shadow.accept().await.unwrap();
            let head = crate::native_http1_test_utils::read_request_head(&mut stream).await;
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            assert!(head.starts_with("get /shadow/empty?q=1 http/1.1\r\n"));
            assert!(head.contains("\r\ncookie: a=1; b=2\r\n"));
            held = Some(stream);
        }
    }
    assert_eq!(hits.load(Ordering::Acquire), 3);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), shadow.accept())
            .await
            .is_err()
    );
    held.unwrap()
        .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    driver.abort();
    server.abort();
}
