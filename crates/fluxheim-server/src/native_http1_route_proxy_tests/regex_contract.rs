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
