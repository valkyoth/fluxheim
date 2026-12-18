use super::*;
use crate::native_http2_route_adapter::NativeHttp2RouteAdapter;
use crate::native_http2_stack::serve_native_http2_connection_until_idle;
use crate::{DownstreamHttp2Policy, NativeHttp1RequestContext};

const INPUT: &[(&str, &str)] = &[
    ("x-forwarded-for", "192.0.2.1, 198.51.100.1"),
    ("x-forwarded-for", "203.0.113.1"),
    ("x-real-ip", "192.0.2.1"),
    ("x-real-ip", "203.0.113.1"),
    ("x-forwarded-host", "forwarded.invalid"),
    ("x-forwarded-proto", "https"),
    ("x-original-uri", "/not-the-route"),
    ("x-forwarded-uri", "/not-the-route"),
    ("x-auth-request-redirect", "/not-the-route"),
    ("x-test-context", "ordinary"),
    ("x-vendor-ip", "192.0.2.55"),
];

#[tokio::test]
async fn configured_auth_sidecar_observes_resolved_client_across_routes_and_protocols() {
    for scope in ["proxy", "vhosts.proxy", "vhosts.routes.proxy"] {
        for trusted in [false, true] {
            tokio::time::timeout(Duration::from_secs(8), exercise(scope, trusted))
                .await
                .expect("auth sidecar fixture deadline");
        }
    }
}

async fn exercise(scope: &str, trusted: bool) {
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let router = Arc::new(super::auth_upgrade::configured_router(
        scope,
        auth.local_addr().unwrap(),
        origin.local_addr().unwrap(),
        None,
        trusted,
    ));
    let target = if scope == "vhosts.routes.proxy" {
        "/chat?q=1"
    } else {
        "/ws/chat?q=1"
    };
    let sidecar = tokio::spawn(async move {
        let client_ip = (!cfg!(feature = "privacy-mode")).then_some(if trusted {
            "203.0.113.1"
        } else {
            "127.0.0.1"
        });
        for _ in 0..3 {
            let (mut client, _) = auth.accept().await.unwrap();
            let head = crate::native_http1_test_utils::read_request_head(&mut client).await;
            let head = String::from_utf8(head).unwrap();
            for (name, value) in [
                ("x-original-uri", Some(target)),
                ("x-forwarded-uri", Some(target)),
                ("x-auth-request-redirect", Some(target)),
                ("x-forwarded-host", Some("proxy.test")),
                ("x-forwarded-proto", Some("http")),
                ("x-test-context", Some("ordinary")),
                ("x-vendor-ip", None),
                ("x-forwarded-for", client_ip),
                ("x-real-ip", client_ip),
            ] {
                let mut values = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.trim());
                assert_eq!(values.next(), value, "{name}");
                assert_eq!(values.next(), None, "{name}");
            }
            client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        }
    });
    let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ingress.local_addr().unwrap();
    let h1 = tokio::spawn(serve_native_http1_listener(
        ingress,
        DownstreamHttp1Policy::default(),
        Arc::clone(&router),
        std::future::pending(),
    ));
    let fields = INPUT
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect::<String>();
    for connection in [
        "Connection: close",
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13",
    ] {
        let response = exchange(
            addr,
            format!(
                "GET /ws/chat?q=1 HTTP/1.1\r\nHost: proxy.test\r\n{fields}{connection}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    }
    h1.abort();
    let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(ingress.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, peer) = ingress.accept().await.unwrap();
    let adapter = Arc::new(NativeHttp2RouteAdapter::new(
        router,
        Some(peer),
        NativeHttp1RequestContext::default(),
    ));
    let h2 = tokio::spawn(serve_native_http2_connection_until_idle(
        stream,
        DownstreamHttp2Policy::default(),
        adapter,
        Duration::from_secs(2),
    ));
    let (mut client, connection) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(connection);
    let mut request = http::Request::builder().uri("http://proxy.test/ws/chat?q=1");
    for &(k, v) in INPUT {
        request = request.header(k, v);
    }
    let (response, _) = client
        .send_request(request.body(()).unwrap(), true)
        .unwrap();
    assert_eq!(response.await.unwrap().status(), 403);
    sidecar.await.unwrap();
    driver.abort();
    h2.abort();
}
