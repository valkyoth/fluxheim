use super::*;

#[path = "auth_context.rs"]
mod auth_context;
#[path = "auth_identity.rs"]
mod auth_identity;
#[path = "auth_upgrade.rs"]
mod auth_upgrade;

async fn exchange(proxy: std::net::SocketAddr, request: &[u8]) -> String {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut result = Vec::new();
        client.take(8192).read_to_end(&mut result).await.unwrap();
        String::from_utf8(result).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn auth_websocket_and_ordinary_request_each_require_authorization() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&hits);
    let auth_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = crate::native_http1_test_utils::read_request_head(&mut stream).await;
            count.fetch_add(1, Ordering::SeqCst);
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        }
    });
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = fluxheim_config::ProxyConfig {
        upstream: Some(origin.local_addr().unwrap().to_string()),
        websocket: true,
        auth_request: fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some(format!("http://{auth}/auth")),
            ..Default::default()
        },
        ..Default::default()
    };
    config.validate().unwrap();
    let proxy = NativeHttp1Proxy::from_proxy_config(&config, DownstreamHttp1Policy::default())
        .unwrap()
        .unwrap();
    let proxy = proxy_listener_for(proxy).await;
    let denied = exchange(
        proxy,
        b"GET /ws HTTP/1.1\r\nHost: proxy.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(denied.starts_with("HTTP/1.1 403 "));
    let upgraded = exchange(proxy, b"GET /ws HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await;
    auth_task.abort();
    let _ = auth_task.await;
    assert!(upgraded.starts_with("HTTP/1.1 403 "), "{upgraded}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn auth_missing_identity_never_forwards_client_values() {
    for upgrade in [false, true] {
        check_missing_identity(upgrade).await;
    }
}

async fn check_missing_identity(upgrade: bool) {
    let auth = upstream(|_, mut stream| async move {
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    })
    .await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let tx = std::sync::Mutex::new(Some(tx));
    let origin = upstream(move |request, mut stream| {
        tx.lock().unwrap().take().unwrap().send(request).unwrap();
        async move {
            let reply: &[u8] = if upgrade {
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            };
            stream
                .write_all(reply)
                .await
                .unwrap();
        }
    })
    .await;
    let config = fluxheim_config::ProxyConfig {
        upstream: Some(origin.to_string()),
        websocket: upgrade,
        auth_request: fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some(format!("http://{auth}/auth")),
            allow_response_headers: vec!["x-auth-request-user".into(), "x-org-id".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let proxy = NativeHttp1Proxy::from_proxy_config(&config, DownstreamHttp1Policy::default())
        .unwrap()
        .unwrap();
    let policy = DownstreamHttp1Policy::from_server_limits(fluxheim_config::ServerLimitsConfig {
        allow_underscore_headers: true,
        ..Default::default()
    });
    let proxy = proxy_listener_with_policy(proxy, policy).await;
    let connection = if upgrade {
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13"
    } else {
        "Connection: close"
    };
    let response = exchange(proxy, format!("GET /private HTTP/1.1\r\nHost: proxy.test\r\nX-Auth-Request-User: one\r\nx-AUTH-request-USER: two\r\nX_Org-Id: alias\r\nX_Forwarded_For: alias\r\nX.Note: alias\r\nX-Note: keep\r\nApi_Key: keep\r\n{connection}\r\n\r\n").as_bytes()).await;
    assert!(
        response.starts_with(if upgrade {
            "HTTP/1.1 101 "
        } else {
            "HTTP/1.1 200 "
        }),
        "{response}"
    );
    let request = tokio::time::timeout(Duration::from_secs(1), rx)
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8(request).unwrap().to_ascii_lowercase();
    assert!(!head.contains("\r\nx-auth-request-user:"));
    assert!(!head.contains(": alias"));
    assert!(head.contains("\r\napi_key: keep\r\n"));
    assert!(head.contains("\r\nx-note: keep\r\n"));
}
