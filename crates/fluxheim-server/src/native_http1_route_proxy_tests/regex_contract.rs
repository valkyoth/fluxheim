use super::protocol_request::request;
use super::*;
use crate::NativeHttp1RouteProxyRoute;
use crate::native_http1_route_matcher::{NativeHttp1RouteMatcher, NativeRegexRouteMatcher};

fn regex_route(pattern: &str, upstream: std::net::SocketAddr) -> fluxheim_config::RouteConfig {
    let mut config = native_route_proxy_test_route();
    config.path_exact = None;
    config.path_regex = Some(pattern.into());
    config.redirect = None;
    config.proxy = Some(fluxheim_config::ProxyConfig {
        upstream: None,
        upstreams: vec![upstream.to_string()],
        ..Default::default()
    });
    config
}

async fn check_fallback_aliases(
    mut vhost: fluxheim_config::VhostConfig,
    origin: &TcpListener,
    h2: bool,
    expected: u16,
) {
    let capture = fluxheim_observability::event_test_support::Capture::start();
    let mut assets = regex_route(r"^/.*\.(css|js|png)$", origin.local_addr().unwrap());
    assets.name = "assets".into();
    assets.proxy.as_mut().unwrap().websocket = true;
    vhost.routes.push(assets);
    let router = Arc::new(
        NativeHttp1RouteProxy::from_vhost_config(
            &vhost,
            &Default::default(),
            None,
            DownstreamHttp1Policy::default(),
            0,
        )
        .unwrap(),
    );

    let checks = async {
        for path in ["/account;x.png", "/account%3bx.png", "/account%3Bx.js"] {
            assert_eq!(
                request(router.clone(), path, h2).await.0,
                400,
                "{path} h2={h2}"
            );
        }
        if !h2 {
            let upgrade = [
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ("Sec-WebSocket-Version", "13"),
            ];
            assert_eq!(
                super::protocol_request::exchange(
                    router.clone(),
                    "/account;x.png",
                    false,
                    "GET",
                    &upgrade,
                )
                .await
                .0,
                400
            );
        }
        assert_eq!(request(router.clone(), "/account", h2).await.0, expected);
    };
    tokio::select! {
        biased;
        _ = origin.accept() => panic!("a rejected path reached the origin"),
        () = checks => {}
    }
    capture.assert_reason("path_rejected", if h2 { 3 } else { 4 });

    let reply = async {
        let (mut stream, _) = origin.accept().await.unwrap();
        let head = crate::native_http1_test_utils::read_request_head(&mut stream).await;
        assert!(head.starts_with(b"GET /logo.png "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    };
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(request(router, "/logo.png", h2), reply).0
    })
    .await
    .unwrap();
    assert_eq!((status, body.as_str()), (200, "ok"));
}

#[tokio::test]
async fn fallback_aliases_respect_ip_denial() {
    for h2 in [false, true] {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut fallback = native_route_proxy_test_route();
        fallback.path_exact = None;
        fallback.fallback = true;
        fallback.access.deny = vec!["127.0.0.1".into()];
        let mut vhost = native_route_proxy_test_vhost();
        vhost.routes.push(fallback);
        check_fallback_aliases(vhost, &origin, h2, 403).await;
    }
}

#[cfg(feature = "auth-request")]
#[tokio::test]
async fn fallback_aliases_respect_route_and_vhost_authentication() {
    for h2 in [false, true] {
        for explicit in [false, true] {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let auth = upstream_response(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            let mut vhost = native_route_proxy_test_vhost();
            let mut proxy = fluxheim_config::ProxyConfig {
                upstream: Some(origin.local_addr().unwrap().to_string()),
                ..Default::default()
            };
            proxy.auth_request.enabled = true;
            proxy.auth_request.url = Some(format!("http://{auth}/auth"));
            if explicit {
                vhost.routes.push(fluxheim_config::RouteConfig {
                    path_exact: None,
                    fallback: true,
                    redirect: None,
                    proxy: Some(proxy),
                    ..native_route_proxy_test_route()
                });
            } else {
                vhost.proxy = proxy;
            }
            check_fallback_aliases(vhost, &origin, h2, 401).await;
        }
    }
}

#[test]
fn validates_references_in_rewrites_and_headers() {
    let pattern = format!("^/{}(?P<last>b)(?P<beyond>c)$", "(a)".repeat(14));
    for (key, valid) in [
        ("0", true),
        ("15", true),
        ("last", true),
        ("16", false),
        ("beyond", false),
        ("absent", false),
    ] {
        let value = format!("{{route.regex.{key}}}");
        let mut cfg = regex_route(&pattern, "127.0.0.1:8080".parse().unwrap());
        cfg.rewrite_template = Some(format!("/internal/{value}"));
        assert_eq!(cfg.validate("route.test", true).is_ok(), valid, "{key}");
        cfg.rewrite_template = None;
        cfg.headers.request.add.insert("x-id".into(), value);
        assert_eq!(cfg.validate("route.test", true).is_ok(), valid, "{key}");
    }
}

#[test]
fn bounded_captures_count_utf8_bytes_and_share_aliases() {
    let matcher = NativeHttp1RouteMatcher::Regex(
        NativeRegexRouteMatcher::from_pattern("^/(?P<id>.*)$").unwrap(),
    );
    for path in [
        "a".repeat(255),
        "a".repeat(256),
        "a".repeat(257),
        "\u{e9}".repeat(128),
        "\u{e9}".repeat(129),
        String::new(),
    ] {
        let path = format!("/{path}");
        let captures = matcher.captures(&path);
        let id = (path.len() > 1 && path.len() <= 257).then_some(&path[1..]);
        assert_eq!(captures.variable("route.regex.id"), id);
        assert_eq!(captures.variable("route.regex.1"), id);
        assert_eq!(
            captures.variable("route.regex.0"),
            (path.len() <= 256).then_some(path.as_str())
        );
    }
    for n in 16..=128 {
        let pattern = format!("^/{}$", "(a)".repeat(n));
        let matcher = NativeHttp1RouteMatcher::Regex(
            NativeRegexRouteMatcher::from_pattern(&pattern).unwrap(),
        );
        let path = format!("/{}", "a".repeat(n));
        let captures = matcher.captures(&path);
        assert_eq!(captures.variable("route.regex.15"), Some("a"));
        assert_eq!(captures.variable("route.regex.16"), None);
    }
}

#[tokio::test]
async fn required_route_captures_fail_without_origin_contact_on_http1_and_http2() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = origin.local_addr().unwrap();
    for h2 in [false, true] {
        let large_path = format!("/users/{}", "a".repeat(256));
        for header in [false, true] {
            let mut cfg = regex_route("^/users/(?P<id>[a-z]+)$", upstream);
            let expansion = "{route.regex.id}".repeat(33);
            if header {
                cfg.headers.request.add.insert("x-large".into(), expansion);
            } else {
                cfg.rewrite_template = Some(format!("/{expansion}"));
            }
            cfg.validate("route.test", true).unwrap();
            let route =
                NativeHttp1RouteProxyRoute::from_config(&cfg, Some(proxy_for(upstream))).unwrap();
            let router = Arc::new(NativeHttp1RouteProxy::new(vec![route], None));
            assert_eq!(request(router, &large_path, h2).await.0, 400);
        }
        for header_only in [false, true] {
            for (pattern, path) in [
                ("^/users/(?P<id>[a-z]+)?$", "/users/".to_owned()),
                ("^/users/(?P<id>[a-z]*)$", "/users/".to_owned()),
                (
                    "^/users/(?P<id>[a-z]+)$",
                    format!("/users/{}", "a".repeat(257)),
                ),
            ] {
                let mut cfg = regex_route(pattern, upstream);
                if header_only {
                    cfg.headers
                        .request
                        .set
                        .insert("x-route".into(), "prefix-{route.regex.id}".into());
                } else {
                    cfg.rewrite_template = Some("/internal/{route.regex.id}".into());
                }
                cfg.validate("route.test", true).unwrap();
                let route =
                    NativeHttp1RouteProxyRoute::from_config(&cfg, Some(proxy_for(upstream)))
                        .unwrap();
                let router = Arc::new(NativeHttp1RouteProxy::new(vec![route], None));
                assert_eq!(request(router, &path, h2).await.0, 400);
            }
        }
        let good = upstream_expect_header(
            "/internal/ab?keep=1",
            "x-route",
            "/users/ab:ab:ab",
            "x-absent",
        )
        .await;
        let mut cfg = regex_route("^/users/(?P<id>[a-z]+)$", good);
        cfg.rewrite_template = Some("/internal/{route.regex.id}".into());
        cfg.headers.request.set.insert(
            "x-route".into(),
            "{route.regex.0}:{route.regex.1}:{route.regex.id}".into(),
        );
        let route = NativeHttp1RouteProxyRoute::from_config(&cfg, Some(proxy_for(good))).unwrap();
        let router = Arc::new(NativeHttp1RouteProxy::new(vec![route], None));
        assert_eq!(request(router, "/users/ab?keep=1", h2).await.0, 200);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
}
