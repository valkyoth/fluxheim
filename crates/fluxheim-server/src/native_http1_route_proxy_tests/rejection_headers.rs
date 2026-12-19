use super::protocol_request::{exchange, exchange_with_body};
use super::*;
use crate::{
    NativeHttp1HostRouter, native_http1_route_response_headers::NativeRouteResponseHeaderPolicy,
};
use fluxheim_config::{Config, HeaderPolicyConfig, HeaderValues, RouteConfig};

const ORIGIN: &str = "https://app.example.test";
const INPUT: &[(&str, &str)] = &[("origin", ORIGIN), ("accept-encoding", "gzip")];

fn policy() -> HeaderPolicyConfig {
    let mut policy = HeaderPolicyConfig::default();
    policy.cors.enabled = true;
    policy.cors.allow_origins.push(ORIGIN.into());
    let response = &mut policy.response;
    response.hardening.profile = fluxheim_config::ResponseHardeningProfile::Baseline;
    response.content_security_policy = Some("default-src 'none'".into());
    response.strict_transport_security = Some("max-age=600".into());
    response.add.insert("X-Custom".into(), "custom".into());
    response
        .append
        .insert("Set-Cookie".into(), HeaderValues::One("a=1".into()));
    response
        .append
        .insert("Link".into(), HeaderValues::One("</asset>".into()));
    response.metadata.content_digest = true;
    response.metadata.repr_digest = true;
    policy.validate().unwrap();
    policy
}

fn build(mut route: RouteConfig) -> Arc<NativeHttp1RouteProxy> {
    let mut vhost = native_route_proxy_test_vhost();
    route.headers.response.referrer_policy = Some(Some("same-origin".into()));
    vhost.routes.push(route);
    Arc::new(
        NativeHttp1RouteProxy::from_vhost_config(
            &vhost,
            &policy(),
            None,
            DownstreamHttp1Policy::default(),
            0,
        )
        .unwrap(),
    )
}

fn check(headers: &http::HeaderMap) {
    for (name, value) in [
        ("content-security-policy", "default-src 'none'"),
        ("referrer-policy", "same-origin"),
        ("strict-transport-security", "max-age=600"),
        ("x-content-type-options", "nosniff"),
    ] {
        assert_eq!(headers.get_all(name).iter().count(), 1, "{name}");
        assert_eq!(headers[name], value);
    }
    for name in [
        "set-cookie",
        "link",
        "access-control-allow-origin",
        "x-custom",
        "cache-status",
        "proxy-status",
        "content-encoding",
        "content-digest",
        "repr-digest",
    ] {
        assert!(!headers.contains_key(name), "{name}");
    }
}

#[tokio::test]
async fn scoped_body_acl_and_preflight_errors_only_apply_protection() {
    for h2 in [false, true] {
        let mut route = native_route_proxy_test_route();
        route.max_request_body_bytes = Some(fluxheim_config::ByteSize(2));
        let router = build(route);
        let (status, headers, body) = exchange_with_body(
            router.clone(),
            "/route",
            h2,
            "POST",
            INPUT,
            "route.test",
            "abc",
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(body, "payload too large\n");
        check(&headers);
        let (status, headers, _) = exchange(
            router,
            "/route",
            h2,
            "OPTIONS",
            &[
                ("origin", ORIGIN),
                ("access-control-request-method", "DELETE"),
            ],
        )
        .await;
        assert_eq!(status, 403);
        check(&headers);
        let mut route = native_route_proxy_test_route();
        route.access.deny.push("127.0.0.1".into());
        let (status, headers, _) = exchange(build(route), "/route", h2, "GET", INPUT).await;
        assert_eq!(status, 403);
        check(&headers);
    }
}

#[tokio::test]
async fn route_admission_keeps_retry_after_and_does_not_duplicate_headers() {
    for h2 in [false, true] {
        let mut route = native_route_proxy_test_route();
        route.concurrency.enabled = true;
        route.concurrency.max_in_flight = 1;
        route.concurrency.status = 503;
        let router = build(route);
        let mut permits = Vec::new();
        assert!(
            router
                .admit_routes(
                    &[None, router.select_route("GET", "/route")],
                    None,
                    &mut permits
                )
                .await
                .is_ok()
        );
        let (status, headers, _) = exchange(router.clone(), "/route", h2, "GET", INPUT).await;
        assert_eq!(status, 503);
        assert_eq!(headers["retry-after"], "1");
        check(&headers);
        drop(permits);
        let mut route = native_route_proxy_test_route();
        route.rate_limit.enabled = true;
        route.rate_limit.requests_per_second = 1;
        route.rate_limit.burst = 1;
        route.rate_limit.status = 429;
        let router = build(route);
        let (status, headers, _) = exchange(router.clone(), "/route", h2, "GET", INPUT).await;
        assert_eq!(status, 302);
        assert_eq!(headers.get_all("set-cookie").iter().count(), 1);
        assert_eq!(headers["access-control-allow-origin"], ORIGIN);
        let (status, headers, _) = exchange(router, "/route", h2, "GET", INPUT).await;
        assert_eq!(status, 429);
        assert_eq!(headers["retry-after"], "1");
        check(&headers);
    }
}

#[test]
fn rejection_headers_respect_removal_disable_and_total_limit() {
    let mut policy = policy();
    policy.response.remove.push("X-FRAME-OPTIONS".into());
    policy.response.content_security_policy = Some("x".repeat(8192));
    for enabled in [true, false] {
        policy.response.enabled = enabled;
        let compiled = NativeRouteResponseHeaderPolicy::from_header_policy(&policy);
        let result = compiled.rejection(
            crate::NativeHttp1Response::new(503, "Unavailable", b"").with_retry_after_secs(3),
        );
        assert_eq!(result.status(), 503);
        assert_eq!(
            result
                .headers()
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                .count(),
            1
        );
        assert!(
            result
                .headers()
                .iter()
                .all(|(k, _)| !matches!(k.as_str(), "content-security-policy" | "x-frame-options"))
        );
        assert_eq!(
            result
                .headers()
                .iter()
                .any(|(k, _)| k == "x-content-type-options"),
            enabled
        );
        assert!(
            result
                .headers()
                .iter()
                .map(|(k, v)| k.len() + v.len() + 4)
                .sum::<usize>()
                <= 8192
        );
    }
}

#[tokio::test]
async fn unknown_authority_never_uses_another_hosts_header_policy() {
    let mut config = Config::default();
    config.server.host_routing.strict = true;
    config.headers = policy();
    let mut vhost = native_route_proxy_test_vhost();
    vhost.routes.push(native_route_proxy_test_route());
    config.vhosts.push(vhost);
    let router = Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    );
    for h2 in [false, true] {
        let (status, headers, _) = exchange_with_body(
            router.clone(),
            "/route",
            h2,
            "GET",
            INPUT,
            "unknown.test",
            "",
        )
        .await;
        assert_eq!(status, 421);
        assert!(!headers.contains_key("content-security-policy"));
        assert!(!headers.contains_key("set-cookie"));
    }
}

fn proxy_route(upstream: std::net::SocketAddr) -> RouteConfig {
    RouteConfig {
        redirect: None,
        proxy: Some(fluxheim_config::ProxyConfig {
            upstream: Some(upstream.to_string()),
            ..Default::default()
        }),
        ..native_route_proxy_test_route()
    }
}

#[tokio::test]
async fn grpc_method_and_type_rejections_keep_protocol_metadata() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut route = proxy_route(origin.local_addr().unwrap());
    route.grpc.enabled = true;
    route.grpc.require_content_type = true;
    let router = build(route);
    for h2 in [false, true] {
        let (status, headers, _) = exchange(router.clone(), "/route", h2, "GET", INPUT).await;
        assert_eq!(status, 405);
        assert_eq!(headers["allow"], "POST");
        assert_eq!(headers["grpc-status"], "12");
        check(&headers);
        let (status, headers, _) = exchange(router.clone(), "/route", h2, "POST", INPUT).await;
        assert_eq!(status, 415);
        assert_eq!(headers["grpc-status"], "3");
        check(&headers);
    }
}

#[cfg(feature = "auth-request")]
#[tokio::test]
async fn path_aliases_cannot_skip_route_authentication_or_header_policy() {
    for h2 in [false, true] {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth = upstream_response(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let mut protected = proxy_route(origin.local_addr().unwrap());
        protected.name = "admin".into();
        protected.path_exact = None;
        protected.path_prefix = Some("/admin".into());
        protected.proxy.as_mut().unwrap().auth_request.enabled = true;
        protected.proxy.as_mut().unwrap().auth_request.url = Some(format!("http://{auth}/auth"));
        let mut open = proxy_route(origin.local_addr().unwrap());
        open.name = "open".into();
        open.path_exact = None;
        open.path_prefix = Some("/".into());
        let mut vhost = native_route_proxy_test_vhost();
        vhost.routes = vec![protected, open];
        let router = Arc::new(
            NativeHttp1RouteProxy::from_vhost_config(
                &vhost,
                &policy(),
                None,
                DownstreamHttp1Policy::default(),
                0,
            )
            .unwrap(),
        );
        assert_eq!(
            exchange(router.clone(), "/admin/users", h2, "GET", INPUT)
                .await
                .0,
            401
        );
        for path in ["/%61dmin/users", "/admin;x/users", "/admin%3bx/users"] {
            assert_eq!(
                exchange(router.clone(), path, h2, "GET", INPUT).await.0,
                400,
                "{path}"
            );
        }
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
        if !h2 {
            for path in ["/%61dmin/ws", "/admin;x/ws"] {
                let router = NativeHttp1RouteProxy::from_vhost_config(
                    &vhost,
                    &policy(),
                    None,
                    DownstreamHttp1Policy::default(),
                    0,
                )
                .unwrap();
                let addr = route_proxy_listener(router).await;
                let response = downstream_request(addr, &format!("GET {path} HTTP/1.1\r\nHost: route.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")).await;
                assert!(response.starts_with("HTTP/1.1 400 "), "{path}");
            }
        }
        let origin_reply = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            let (mut stream, _) = origin.accept().await.unwrap();
            let _ = crate::native_http1_test_utils::read_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        assert_eq!(exchange(router, "/public", h2, "GET", INPUT).await.0, 200);
        origin_reply.await.unwrap();
    }
}

#[cfg(feature = "auth-request")]
#[tokio::test]
async fn auth_rejections_only_send_protection_including_upgrades_and_fallbacks() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for fallback in [false, true] {
        for (h2, websocket) in [(false, false), (true, false), (false, true)] {
            let auth = upstream_response(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            let mut route = proxy_route(origin.local_addr().unwrap());
            let proxy = route.proxy.as_mut().unwrap();
            proxy.websocket = websocket;
            proxy.auth_request.enabled = true;
            proxy.auth_request.url = Some(format!("http://{auth}/auth"));
            let router = if fallback {
                let mut vhost = native_route_proxy_test_vhost();
                vhost.proxy = route.proxy.take().unwrap();
                vhost.headers.response.referrer_policy = Some(Some("same-origin".into()));
                Arc::new(
                    NativeHttp1RouteProxy::from_vhost_config(
                        &vhost,
                        &policy(),
                        None,
                        DownstreamHttp1Policy::default(),
                        0,
                    )
                    .unwrap(),
                )
            } else {
                build(route)
            };
            if websocket {
                let addr = route_proxy_listener(Arc::try_unwrap(router).ok().unwrap()).await;
                let response = downstream_request(addr, "GET /route HTTP/1.1\r\nHost: route.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.to_ascii_lowercase();
                assert!(response.starts_with("http/1.1 403 "), "{response}");
                assert_eq!(response.matches("\r\ncontent-security-policy:").count(), 1);
                assert!(!response.contains("set-cookie:"));
            } else {
                let (status, headers, _) = exchange(router, "/route", h2, "GET", INPUT).await;
                assert_eq!(status, 403);
                check(&headers);
            }
        }
    }
}

#[tokio::test]
async fn backend_and_custom_errors_still_get_normal_policy_once() {
    let _fixture = crate::native_http1_route_static_web_tests::static_fixture_slot().await;
    let errors = tempfile::tempdir().unwrap();
    std::fs::write(errors.path().join("502.html"), "custom response\n").unwrap();
    for h2 in [false, true] {
        for custom in [false, true] {
            let origin = if custom {
                upstream_response("invalid response\r\n\r\n").await
            } else {
                upstream_response(
                    "HTTP/1.1 500 Error\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbackend",
                )
                .await
            };
            let mut route = proxy_route(origin);
            if custom {
                route.proxy.as_mut().unwrap().error_pages.push(
                    fluxheim_config::ProxyErrorPageConfig {
                        status: 502,
                        path: "/502.html".into(),
                        web: fluxheim_config::WebConfig {
                            root: Some(errors.path().to_path_buf()),
                            ..Default::default()
                        },
                    },
                );
            }
            let (status, headers, body) =
                exchange(build(route), "/route", h2, "GET", &[("origin", ORIGIN)]).await;
            assert_eq!(status, if custom { 502 } else { 500 });
            assert_eq!(
                body,
                if custom {
                    "custom response\n"
                } else {
                    "backend"
                }
            );
            assert_eq!(headers.get_all("content-security-policy").iter().count(), 1);
            assert_eq!(headers.get_all("set-cookie").iter().count(), 1);
            assert_eq!(headers["access-control-allow-origin"], ORIGIN);
        }
    }
}

#[tokio::test]
async fn malformed_request_has_no_scoped_response_fields() {
    let router = build(native_route_proxy_test_route());
    let addr = route_proxy_listener(Arc::try_unwrap(router).ok().unwrap()).await;
    let response = downstream_request(
        addr,
        "GET /route HTTP/1.1\r\nHost: route.test\r\nBad Header: x\r\nConnection: close\r\n\r\n",
    )
    .await
    .to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 400 "), "{response}");
    assert!(!response.contains("content-security-policy:"));
    assert!(!response.contains("set-cookie:"));
}
