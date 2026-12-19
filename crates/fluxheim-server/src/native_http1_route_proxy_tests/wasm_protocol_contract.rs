use super::*;
use crate::native_http1_route_proxy_tests::protocol_request::request;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::task::JoinSet;

#[tokio::test]
async fn wasm_policy_replaces_http2_header_and_trailer_aliases_at_origin() {
    use crate::{
        NativeHttp2Handler, NativeHttp2Request, NativeHttp2Response, NativeHttp2RouteAdapter,
    };

    let fixture =
        WasmRouteFixture::new(&[("headers", WasmPluginBody::OpenRestyHeaderPolicyExample)]);
    for allow in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = fixture
            .config_with_attachments(address, vec![wasm_attachment_all("headers", "route", 100)]);
        config.server.limits.allow_underscore_headers = allow;
        let route = &mut config.vhosts[0].routes[0];
        route.path_exact = Some("/gold/item".into());
        route.redirect = None;
        route.proxy = Some(fluxheim_config::ProxyConfig {
            upstreams: vec![address.to_string()],
            upstream_http_version: fluxheim_config::UpstreamHttpVersion::Http2,
            ..Default::default()
        });
        let policy = DownstreamHttp1Policy::from_server_limits(config.server.limits);
        let router = NativeHttp1HostRouter::from_config(&config, policy, 0).unwrap();
        let adapter = NativeHttp2RouteAdapter::new(Arc::new(router), None, Default::default())
            .with_underscore_headers(allow);
        let origin = async {
            let (socket, _) = listener.accept().await.unwrap();
            let check = |request: NativeHttp2Request| async move {
                assert_eq!(request.headers.get_all("x-policy-tier").iter().count(), 1);
                assert_eq!(request.headers["x-policy-tier"], "gold");
                assert!(!request.headers.contains_key("x_policy_tier"));
                let trailers = request.trailers.unwrap();
                assert_eq!(trailers.len(), 1);
                assert_eq!(trailers["x-checksum"], "keep");
                NativeHttp2Response::no_content()
            };
            crate::serve_native_http2_connection(socket, Default::default(), Arc::new(check)).await
        };
        let mut fields = http::HeaderMap::new();
        fields.insert("x-policy-tier", http::HeaderValue::from_static("client"));
        fields.insert("x_policy_tier", http::HeaderValue::from_static("alias"));
        let mut trailers = fields.clone();
        trailers.insert("x-checksum", http::HeaderValue::from_static("keep"));
        let request = NativeHttp2Request {
            method: http::Method::GET,
            uri: "https://route.test/gold/item".parse().unwrap(),
            headers: fields,
            body: Default::default(),
            trailers: Some(trailers),
        };
        tokio::select! {
            Err(error) = origin => panic!("HTTP/2 origin failed: {error:?}"),
            response = adapter.handle(request) => assert_eq!(response.status, http::StatusCode::NO_CONTENT),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("HTTP/2 policy timeout"),
        }
    }
}

async fn check_decoded_route_policy(h2: bool) {
    let fixture = WasmRouteFixture::new(&[("deny", WasmPluginBody::Decision(2))]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = origin.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 16 * 1024);
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(String::from_utf8(head).unwrap().starts_with("GET /%72oute "));
            observed.fetch_add(1, Ordering::SeqCst);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nprotected-origin").await.unwrap();
        }
    });

    // /route is a public redirect. Every other raw path dispatches to the
    // protected origin, with an access-deny attachment on that catch-all route.
    let mut config =
        fixture.config_with_attachments(upstream, vec![wasm_attachment("deny", "protected", 100)]);
    let mut protected = native_route_proxy_test_route();
    protected.name = "protected".into();
    protected.path_exact = None;
    protected.path_prefix = Some("/".into());
    protected.redirect = None;
    protected.proxy = Some(config.vhosts[0].proxy.clone());
    config.vhosts[0].routes.push(protected);
    let router = Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    );
    assert_eq!(request(Arc::clone(&router), "/private", h2).await.0, 403);
    assert_eq!(request(Arc::clone(&router), "/route", h2).await.0, 302);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    for path in ["/%72oute", "/%72%6fute", "/priv%61te"] {
        assert_eq!(
            request(Arc::clone(&router), path, h2).await.0,
            if path == "/priv%61te" { 403 } else { 400 }
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Moving the same deny to the decoded route is enforced.
    config.wasm.attachments[0].route = Some("route".into());
    let router = Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    );
    assert_eq!(request(router, "/%72oute", h2).await.0, 400);

    // Native ACLs intersect both route policies and remain an effective control.
    config.wasm.attachments[0].route = Some("protected".into());
    config.vhosts[0].routes[1].access.deny = vec!["127.0.0.1".into()];
    let router = Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    );
    assert_eq!(request(router, "/%72oute", h2).await.0, 400);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    config.vhosts[0].routes[1].access.deny.clear();
    config.wasm.attachments.clear();
    let router = Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    );
    let (status, body) = request(router, "/%72oute", h2).await;
    assert_eq!((status, body.as_str()), (400, "bad request\n"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[tokio::test]
async fn wasm_access_rejects_cross_route_alias_over_http1() {
    check_decoded_route_policy(false).await;
}

#[tokio::test]
async fn wasm_access_rejects_cross_route_alias_over_http2() {
    check_decoded_route_policy(true).await;
}

#[tokio::test]
async fn wasm_routing_cannot_override_cross_route_alias_rejection() {
    use fluxheim_config::WasmPluginPhase;
    for (branch, result) in [("canary", 1), ("mirror", 3)] {
        let mut fixture = WasmRouteFixture::new(&[
            ("deny", WasmPluginBody::Decision(2)),
            ("router", WasmPluginBody::Decision(1)),
        ]);
        let bytes = wat::parse_str(format!(
            "(module (func (export \"fluxheim_route_decision\") (result i32) i32.const {result}))"
        ))
        .unwrap();
        fs::write(&fixture.plugins[1].path, &bytes).unwrap();
        fixture.plugins[1].sha256 = Some(sha256_hex(&bytes));
        fixture.plugins[1].phases = vec![WasmPluginPhase::RouteDecision];
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        for h2 in [false, true] {
            for scope in [Some("standard"), Some("route"), Some(branch), None] {
                let mut deny = wasm_attachment("deny", "standard", 100);
                deny.route = scope.map(str::to_owned);
                let mut config = fixture.config_with_attachments(
                    address,
                    vec![
                        deny,
                        wasm_vhost_attachment_phase("router", 200, WasmPluginPhase::RouteDecision),
                    ],
                );
                config.vhosts[0].routes.extend([
                    named_proxy_route("standard", "/", address),
                    named_proxy_route(branch, "/", address),
                ]);
                let router = Arc::new(
                    NativeHttp1HostRouter::from_config(
                        &config,
                        DownstreamHttp1Policy::default(),
                        0,
                    )
                    .unwrap(),
                );
                assert_eq!(request(router, "/%72oute", h2).await.0, 400, "{scope:?}");
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), origin.accept())
                .await
                .is_err()
        );
    }
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn cross_route_alias_rejected_before_fastcgi() {
    let fixture = WasmRouteFixture::new(&[("deny", WasmPluginBody::Decision(2))]);
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("index.php"), b"<?php echo 'test';").unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();

    for scope in ["public", "scripts"] {
        let mut config =
            fixture.config_with_attachments(addr, vec![wasm_attachment("deny", scope, 100)]);
        let host = &mut config.vhosts[0];
        host.routes[0].name = "public".into();
        host.routes[0].path_exact = Some("/index.php".into());
        let mut scripts = native_route_proxy_test_route();
        scripts.name = "scripts".into();
        scripts.path_exact = None;
        scripts.path_prefix = Some("/".into());
        scripts.redirect = None;
        scripts.php = Some(fluxheim_config::PhpConfig {
            enabled: true,
            root: Some(root.path().to_owned()),
            fpm: fluxheim_config::PhpFpmConfig {
                tcp: Some(addr.to_string()),
                allow_private_tcp_upstreams: true,
                ..Default::default()
            },
            ..Default::default()
        });
        host.routes.push(scripts);
        let router = Arc::new(
            NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0)
                .unwrap(),
        );
        for h2 in [false, true] {
            let (status, body) = request(router.clone(), "/%69ndex.php", h2).await;
            assert_eq!(status, 400, "{scope}");
            assert_eq!(body, "bad request\n");
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn websocket_admission_precedes_access_hook() {
    use crate::NativeHttp1Handler;
    let fixture = WasmRouteFixture::new(&[("deny", WasmPluginBody::Decision(2))]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    for (enabled, status) in [(false, 403), (true, 429)] {
        let mut config = fixture
            .config_with_attachments(address, vec![wasm_attachment("deny", "protected", 100)]);
        let mut protected = named_proxy_route("protected", "/", address);
        protected.proxy.as_mut().unwrap().websocket = true;
        protected.rate_limit = fluxheim_config::RateLimitConfig {
            enabled,
            reject_indeterminate: true,
            requests_per_second: 1,
            burst: 1,
            status: 429,
            ..Default::default()
        };
        config.vhosts[0].routes.push(protected);
        let router =
            NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0)
                .unwrap();
        let mut req = crate::native_http1_route_proxy_tests::route_test_request("/ws");
        for (name, value) in [
            ("connection", "Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ] {
            req.headers.push((name.into(), value.into()));
        }
        let (mut client, gateway) = tokio::io::duplex(8192);
        tokio::select! {
            _ = origin.accept() => panic!("rejected upgrade reached origin"),
            result = router.handle_connection_takeover(req, vec![], Box::new(gateway)) => result.unwrap(),
        }
        let head = crate::native_http1_test_utils::read_request_head(&mut client).await;
        assert!(head.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
    }
}

#[tokio::test]
async fn cross_route_alias_rejected_before_websocket_takeover() {
    let fixture = WasmRouteFixture::new(&[("deny", WasmPluginBody::Decision(2))]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let mut config =
        fixture.config_with_attachments(address, vec![wasm_attachment("deny", "protected", 100)]);
    let mut protected = named_proxy_route("protected", "/", address);
    protected.proxy.as_mut().unwrap().websocket = true;
    config.vhosts[0].routes.push(protected);
    let router = Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let _ = serve_native_http1_listener(
            listener,
            DownstreamHttp1Policy::default(),
            router,
            std::future::pending::<()>(),
        )
        .await;
    });
    let response = tokio::time::timeout(Duration::from_secs(5), downstream_request(addr,
        "GET /%72oute HTTP/1.1\r\nHost: route.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 400 "));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err()
    );
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[tokio::test]
async fn cross_route_alias_rejected_before_wasm_access_hooks() {
    let fixture = WasmRouteFixture::new(&[
        ("allow", WasmPluginBody::Decision(1)),
        ("invalid", WasmPluginBody::Decision(9)),
    ]);
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    for h2 in [false, true] {
        for invalid_priority in [50, 200] {
            let mut config = fixture.config_with_attachments(
                address,
                vec![
                    wasm_attachment("allow", "route", 100),
                    wasm_attachment("invalid", "protected", invalid_priority),
                ],
            );
            config.vhosts[0]
                .routes
                .push(named_proxy_route("protected", "/", address));
            let router = Arc::new(
                NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0)
                    .unwrap(),
            );
            assert_eq!(request(router, "/%72oute", h2).await.0, 400);
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err()
    );
}
