use super::protocol_request::exchange;
use super::*;
use crate::NativeHttp1HostRouter;

const APP: &str = "https://app.example.test";
const REPORTS: &str = "https://reports.example.test";
const METHOD: &str = "access-control-request-method";
const ALLOW: &str = "access-control-allow-origin";

fn router(enabled: bool, methods: &[&str]) -> Arc<NativeHttp1HostRouter> {
    scoped_router(enabled, methods, APP)
}

fn scoped_router(enabled: bool, methods: &[&str], origin: &str) -> Arc<NativeHttp1HostRouter> {
    let mut config = fluxheim_config::Config::default();
    config.headers.cors.enabled = true;
    config.headers.cors.allow_origins = vec![APP.into()];
    let mut vhost = native_route_proxy_test_vhost();
    vhost.proxy = fluxheim_config::ProxyConfig {
        upstreams: vec!["127.0.0.1:1".into()],
        ..Default::default()
    };
    vhost.headers.cors.allow_origins = Some(vec![REPORTS.into()]);
    let mut route = native_route_proxy_test_route();
    route.methods = methods.iter().map(|value| value.to_string()).collect();
    route.headers.cors.enabled = Some(enabled);
    route.headers.cors.allow_origins = Some(vec![origin.into()]);
    vhost.routes.push(route);
    config.vhosts.push(vhost);
    Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    )
}

#[tokio::test]
async fn effective_cors_scope_handles_preflight_and_redirect_consistently() {
    for h2 in [false, true] {
        for enabled in [false, true] {
            for methods in [&["POST"][..], &[]] {
                let router = router(enabled, methods);
                let (status, headers, _) = exchange(
                    router.clone(),
                    "/route",
                    h2,
                    "OPTIONS",
                    &[("origin", APP), (METHOD, "POST")],
                )
                .await;
                assert_eq!(
                    status,
                    if enabled {
                        204
                    } else if methods.is_empty() {
                        302
                    } else {
                        403
                    }
                );
                assert_eq!(
                    headers.get(ALLOW).map(|v| v.to_str().unwrap()),
                    enabled.then_some(APP)
                );
                let (status, headers, _) =
                    exchange(router.clone(), "/route", h2, "POST", &[("origin", APP)]).await;
                assert_eq!(status, 302);
                assert_eq!(
                    headers.get(ALLOW).map(|v| v.to_str().unwrap()),
                    enabled.then_some(APP)
                );

                let (status, headers, _) = exchange(
                    router.clone(),
                    "/route",
                    h2,
                    "OPTIONS",
                    &[("origin", REPORTS), (METHOD, "POST")],
                )
                .await;
                assert_eq!(
                    status,
                    if !enabled && methods.is_empty() {
                        302
                    } else {
                        403
                    }
                );
                assert!(!headers.contains_key(ALLOW));
                let (status, headers, _) = exchange(
                    router,
                    "/other",
                    h2,
                    "OPTIONS",
                    &[("origin", REPORTS), (METHOD, "GET")],
                )
                .await;
                assert_eq!(status, 204);
                assert_eq!(headers[ALLOW], REPORTS);
            }
        }
    }
}

#[tokio::test]
async fn rejected_cors_preflights_do_not_grant_any_permission() {
    let router = router(true, &[]);
    for h2 in [false, true] {
        for extra in [
            ("origin", APP),
            ("origin", ""),
            (METHOD, ""),
            (METHOD, "POST"),
            ("access-control-request-headers", "unlisted"),
        ] {
            let (status, headers, _) = exchange(
                router.clone(),
                "/route",
                h2,
                "OPTIONS",
                &[("origin", APP), (METHOD, "POST"), extra],
            )
            .await;
            assert_eq!(status, 403, "{extra:?}");
            assert!(
                headers
                    .keys()
                    .all(|n| !n.as_str().starts_with("access-control-"))
            );
        }
        for method in ["", "GET, POST", "DELETE"] {
            let (status, headers, _) = exchange(
                router.clone(),
                "/route",
                h2,
                "OPTIONS",
                &[("origin", APP), (METHOD, method)],
            )
            .await;
            assert_eq!(status, 403);
            assert!(!headers.contains_key(ALLOW));
        }
        let (status, headers, _) =
            exchange(router.clone(), "/route", h2, "OPTIONS", &[("origin", APP)]).await;
        assert_eq!(status, 302);
        assert!(!headers.contains_key(ALLOW));
    }
}

#[tokio::test]
async fn wildcard_cors_varies_on_origin_without_granting_invalid_or_duplicate_requests() {
    let router = scoped_router(true, &[], "*");
    for h2 in [false, true] {
        for (fields, grant) in [
            (vec![], false),
            (vec![("origin", APP)], true),
            (vec![("origin", "null")], false),
            (vec![("origin", REPORTS), ("origin", APP)], false),
        ] {
            let (status, headers, _) = exchange(router.clone(), "/route", h2, "GET", &fields).await;
            assert_eq!(status, 302);
            assert_eq!(
                headers.get(ALLOW).map(|v| v.to_str().unwrap()),
                grant.then_some("*")
            );
            assert!(!headers.contains_key("access-control-allow-credentials"));
            assert_eq!(headers.get_all("vary").iter().count(), 1);
            assert_eq!(headers["vary"], "Origin");
        }
        let (_, headers, _) = exchange(
            router.clone(),
            "/route",
            h2,
            "OPTIONS",
            &[("origin", APP), (METHOD, "GET")],
        )
        .await;
        assert_eq!(headers[ALLOW], "*");
        assert_eq!(
            headers["vary"],
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
        );
    }
}

#[tokio::test]
async fn cors_exposed_wildcard_does_not_authorize_request_headers() {
    let mut config = fluxheim_config::Config::default();
    let policy = &mut config.headers.cors;
    policy.enabled = true;
    policy.allow_origins = vec![APP.into()];
    policy.allow_methods = vec!["PROPFIND".into()];
    policy.expose_headers = vec!["*".into()];
    let mut vhost = native_route_proxy_test_vhost();
    vhost.routes.push(native_route_proxy_test_route());
    config.vhosts.push(vhost);

    for explicit in [false, true] {
        if explicit {
            config
                .headers
                .cors
                .allow_headers
                .push("Authorization".into());
        }
        config.headers.validate().unwrap();
        let router = Arc::new(
            NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0)
                .unwrap(),
        );
        for h2 in [false, true] {
            let (status, _, _) = exchange(
                router.clone(),
                "/route",
                h2,
                "OPTIONS",
                &[
                    ("origin", APP),
                    (METHOD, "PROPFIND"),
                    ("access-control-request-headers", "authorization"),
                ],
            )
            .await;
            assert_eq!(status, if explicit { 204 } else { 403 });
            let (_, fields, _) =
                exchange(router.clone(), "/route", h2, "PROPFIND", &[("origin", APP)]).await;
            assert_eq!(fields[ALLOW], APP);
            assert_eq!(fields["access-control-expose-headers"], "*");
            assert!(!fields.contains_key("access-control-allow-headers"));
        }
    }
}
