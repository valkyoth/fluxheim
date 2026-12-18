use super::*;
use std::net::SocketAddr;

const UPGRADE: &str = "GET /ws/chat HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

#[test]
fn protected_websocket_missing_authorizer_is_not_constructed() {
    let proxy = fluxheim_config::ProxyConfig {
        websocket: true,
        upstream: Some("127.0.0.1:8000".into()),
        auth_request: fluxheim_config::AuthRequestConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(proxy.validate().is_err());
    assert!(matches!(
        NativeHttp1Proxy::from_proxy_config(&proxy, DownstreamHttp1Policy::default()),
        Err(crate::NativeHttp1ProxyConfigError::AuthRequest)
    ));
}

async fn protected_router(
    scope: &str,
    auth: SocketAddr,
    origin: SocketAddr,
    alternate: Option<SocketAddr>,
) -> SocketAddr {
    let router = configured_router(scope, auth, origin, alternate, false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_native_http1_listener(
        listener,
        DownstreamHttp1Policy::default(),
        Arc::new(router),
        std::future::pending(),
    ));
    addr
}

pub(super) fn configured_router(
    scope: &str,
    auth: SocketAddr,
    origin: SocketAddr,
    alternate: Option<SocketAddr>,
    trusted_peer: bool,
) -> crate::NativeHttp1HostRouter {
    let prefix = match scope {
        "proxy" => "",
        "vhosts.proxy" => "[[vhosts]]\nname='app'\nhosts=['proxy.test']\n",
        "vhosts.routes.proxy" => {
            "[[vhosts]]\nname='app'\nhosts=['proxy.test']\n[[vhosts.routes]]\nname='ws'\npath_prefix='/ws/'\nstrip_prefix='/ws'\n"
        }
        _ => unreachable!(),
    };
    let members = alternate.map_or_else(
        || format!("'{origin}'"),
        |second| format!("'{origin}','{second}'"),
    );
    let process_dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let process_path = |name: &str| serde_json::to_string(&process_dir.path().join(name)).unwrap();
    let text = format!(
        "[headers.request]\nadditional_identity_headers=['X-Vendor-IP']\n[server.process]\npid_file={}\nupgrade_sock={}\ncertificate_reload_sock={}\n{prefix}[{scope}]\nupstreams=[{members}]\nwebsocket=true\n[{scope}.load_balance.health_check]\nenabled=false\n[{scope}.auth_request]\nenabled=true\nurl='http://{auth}/auth'\nforward_headers=['x-original-uri','x-forwarded-uri','x-auth-request-redirect','x-forwarded-proto','x-forwarded-host','x-real-ip','x-forwarded-for','x-test-context','x-vendor-ip','x-fluxheim-peer-fill-context','x-fluxheim-mirror']\nallow_response_headers=['x-auth-request-user']\nmax_response_bytes='16B'\nmax_in_flight=1\nconnect_timeout_secs=1\nread_timeout_secs=1\n",
        process_path("test.pid"),
        process_path("test.upgrade"),
        process_path("test.reload"),
    );
    let trusted = if trusted_peer { "'127.0.0.1'" } else { "" };
    let text = format!(
        "[server]\ntrusted_proxies=[{trusted}]\n{text}required_response_headers=['X-Auth-Request-User']\n"
    );
    let config = fluxheim_config::Config::load_snapshot_bytes(text.as_bytes()).unwrap();
    let policy = DownstreamHttp1Policy::default();
    if alternate.is_some() {
        #[cfg(not(feature = "load-balancer"))]
        unreachable!();
        #[cfg(feature = "load-balancer")]
        {
            let (router, _, pools) =
                crate::NativeHttp1HostRouter::from_config_with_native_load_balancer_services(
                    &config, policy, 0,
                )
                .unwrap();
            assert!(!pools.is_empty());
            router
        }
    } else {
        crate::NativeHttp1HostRouter::from_config(&config, policy, 0).unwrap()
    }
}

#[tokio::test]
async fn protected_websocket_at_each_scope_requires_allow_and_relays_identity_and_tunnel_bytes() {
    for managed in [false, true]
        .into_iter()
        .filter(|v| !v || cfg!(feature = "load-balancer"))
    {
        for scope in ["proxy", "vhosts.proxy", "vhosts.routes.proxy"] {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let alternate = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = protected_router(
                scope,
                auth.local_addr().unwrap(),
                origin.local_addr().unwrap(),
                managed.then(|| alternate.local_addr().unwrap()),
            )
            .await;
            let target = if scope == "vhosts.routes.proxy" {
                "/chat"
            } else {
                "/ws/chat"
            };
            let worker = tokio::spawn(async move {
                for response in [
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                    "HTTP/1.1 204 No Content\r\nX-Auth-Request-User: alice\r\nConnection: close\r\n\r\n",
                ] {
                    let (mut client, _) = auth.accept().await.unwrap();
                    let head = crate::native_http1_test_utils::read_request_head(&mut client).await;
                    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                    assert!(head.contains(&format!("\r\nx-original-uri: {target}\r\n")));
                    assert!(!head.contains("x-fluxheim-peer-fill-context:"));
                    assert!(!head.contains("x-fluxheim-mirror:"));
                    assert!(
                        tokio::time::timeout(Duration::from_millis(20), origin.accept())
                            .await
                            .is_err()
                    );
                    assert!(
                        tokio::time::timeout(Duration::from_millis(20), alternate.accept())
                            .await
                            .is_err()
                    );
                    client.write_all(response.as_bytes()).await.unwrap();
                }
                let (mut stream, _) = tokio::select! { conn = origin.accept() => conn, conn = alternate.accept() => conn }.unwrap();
                let head = crate::native_http1_test_utils::read_request_head(&mut stream).await;
                let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                assert!(head.starts_with(&format!("get {target} http/1.1\r\n")));
                assert!(head.contains("\r\nx-auth-request-user: alice\r\n"));
                assert!(!head.contains("x-fluxheim-peer-fill-context:"));
                assert!(!head.contains("x-fluxheim-mirror:"));
                stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
                let mut payload = [0; 4];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"ping");
                stream.write_all(b"pong").await.unwrap();
            });
            let upgrade = format!(
                "{UPGRADE}X-Fluxheim-Peer-Fill-Context: test\r\nX-Fluxheim-Mirror: 1\r\n\r\nping"
            );
            let denied = exchange(addr, upgrade.as_bytes()).await;
            assert!(
                denied.starts_with("HTTP/1.1 401 ") && denied.ends_with("no"),
                "{denied}"
            );
            let missing = exchange(addr, upgrade.as_bytes()).await;
            assert!(missing.starts_with("HTTP/1.1 502 "), "{missing}");
            let allowed = exchange(addr, upgrade.as_bytes()).await;
            assert!(
                allowed.starts_with("HTTP/1.1 101 ") && allowed.ends_with("pong"),
                "{allowed}"
            );
            worker.await.unwrap();
        }
    }
}

#[tokio::test]
async fn protected_websocket_rejects_body_timeout_saturation_and_oversized_auth_reply() {
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = protected_router(
        "proxy",
        auth.local_addr().unwrap(),
        origin.local_addr().unwrap(),
        None,
    )
    .await;
    let body = exchange(
        addr,
        format!("{UPGRADE}Content-Length: 1\r\n\r\na").as_bytes(),
    )
    .await;
    assert!(body.starts_with("HTTP/1.1 400 "));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), auth.accept())
            .await
            .is_err()
    );

    let mut client = TcpStream::connect(addr).await.unwrap();
    let upgrade = format!("{UPGRADE}\r\n");
    client.write_all(upgrade.as_bytes()).await.unwrap();
    let (silent, _) = tokio::time::timeout(Duration::from_secs(2), auth.accept())
        .await
        .unwrap()
        .unwrap();
    let busy = exchange(addr, upgrade.as_bytes()).await;
    assert!(busy.starts_with("HTTP/1.1 503 "));
    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(4), client.read_to_string(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 502 "));
    drop(silent);
    let mut disconnected = TcpStream::connect(addr).await.unwrap();
    disconnected.write_all(upgrade.as_bytes()).await.unwrap();
    let (mut pending, _) = tokio::time::timeout(Duration::from_secs(2), auth.accept())
        .await
        .unwrap()
        .unwrap();
    let _ = crate::native_http1_test_utils::read_request_head(&mut pending).await;
    drop(disconnected);
    assert!(
        exchange(addr, upgrade.as_bytes())
            .await
            .starts_with("HTTP/1.1 503 ")
    );
    pending
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    drop(pending);
    let worker = tokio::spawn(async move {
        let (mut stream, _) = auth.accept().await.unwrap();
        let _ = crate::native_http1_test_utils::read_request_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n01234567890123456")
            .await
            .unwrap();
    });
    let oversized = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let response = exchange(addr, upgrade.as_bytes()).await;
            if !response.starts_with("HTTP/1.1 503 ") {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(oversized.starts_with("HTTP/1.1 502 "));
    worker.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err()
    );
}
