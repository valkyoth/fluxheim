use super::protocol_request::exchange;
use super::*;
use crate::NativeHttp1HostRouter;
use fluxheim_config::{HeaderValues, RouteConfig};

fn cache_warning(config: &fluxheim_config::Config) -> bool {
    NativeHttp1HostRouter::from_config(config, DownstreamHttp1Policy::default(), 0)
        .unwrap()
        .may_bypass_cache_for_underscore_header()
}

#[test]
fn cache_warning_requires_an_active_proxy_cache_and_header_rule() {
    let mut config = fluxheim_config::Config::default();
    config.proxy.upstreams = vec!["127.0.0.1:9001".into()];
    config
        .headers
        .request
        .add
        .insert("X_Edge_Id".into(), "fixture".into());
    assert!(!cache_warning(&config));
    config.cache = native_proxy_memory_cache_config();
    assert!(cache_warning(&config));
    config.headers.request.enabled = false;
    assert!(!cache_warning(&config));
    config.headers.request.enabled = true;
    config.headers.request.add.clear();
    config
        .headers
        .request
        .set
        .insert("X-Edge-Id".into(), "with_underscore".into());
    config
        .headers
        .response
        .add
        .insert("X_Response".into(), "fixture".into());
    assert!(!cache_warning(&config));
    config
        .headers
        .request
        .set
        .insert("X_Edge".into(), "fixture".into());
    assert!(cache_warning(&config));
}

#[test]
fn cache_warning_uses_effective_vhost_and_route_headers() {
    let mut config = fluxheim_config::Config::default();
    let mut host = native_route_proxy_test_vhost();
    host.proxy.upstreams = vec!["127.0.0.1:9001".into()];
    host.headers
        .request
        .append
        .insert("X_Edge".into(), HeaderValues::One("fixture".into()));
    let mut route = native_route_proxy_test_route();
    route.redirect = None;
    route.proxy = Some(host.proxy.clone());
    route.cache = Some(native_proxy_memory_cache_config());
    host.routes.push(route);
    config.vhosts.push(host);
    assert!(cache_warning(&config));
    config.vhosts[0].routes[0]
        .headers
        .request
        .remove
        .push("x_edge".into());
    assert!(!cache_warning(&config));
    config.vhosts[0].routes[0]
        .headers
        .request
        .operations
        .add
        .insert("X_Route".into(), "fixture".into());
    assert!(cache_warning(&config));
    config.vhosts[0].routes[0].cache = None;
    assert!(!cache_warning(&config));
    config.vhosts[0].cache = native_proxy_memory_cache_config();
    assert!(cache_warning(&config));
}

#[cfg(feature = "auth-request")]
#[test]
fn cache_warning_includes_authorizer_outputs_and_excludes_shadowed_rules() {
    let mut config = fluxheim_config::Config::default();
    config.proxy.upstreams = vec!["127.0.0.1:9001".into()];
    config.proxy.auth_request = fluxheim_config::AuthRequestConfig {
        enabled: true,
        url: Some("http://127.0.0.1/check".into()),
        allow_response_headers: vec!["X_User".into()],
        ..Default::default()
    };
    config.cache = native_proxy_memory_cache_config();
    config.cache.vary_request_headers = vec!["x_user".into()];
    assert!(cache_warning(&config));
    config.proxy.auth_request.allow_response_headers = vec!["X-User".into()];
    config.cache.vary_request_headers = vec!["x-user".into()];
    config
        .headers
        .request
        .add
        .insert("X_User".into(), "ignored".into());
    assert!(!cache_warning(&config));
}

fn router(mut route: RouteConfig) -> Arc<NativeHttp1HostRouter> {
    let mut config = fluxheim_config::Config::default();
    let mut vhost = native_route_proxy_test_vhost();
    let request = &mut config.headers.request;
    request.add.insert("X-Cancel".into(), "global".into());
    request
        .append
        .insert("X-Keep".into(), HeaderValues::One("global".into()));
    vhost
        .headers
        .request
        .append
        .insert("x-Cancel".into(), HeaderValues::One("vhost".into()));
    route
        .headers
        .request
        .operations
        .remove
        .push("X-CANCEL".into());
    route
        .headers
        .request
        .set
        .insert("X-KEEP".into(), "route".into());

    let response = &mut config.headers.response;
    response
        .operations
        .add
        .insert("X-Cancel".into(), "global".into());
    response
        .append
        .insert("Set-Cookie".into(), HeaderValues::One("global=1".into()));
    vhost
        .headers
        .response
        .append
        .insert("x-Cancel".into(), HeaderValues::One("vhost".into()));
    route.headers.response.remove = vec!["x-cancel".into(), "X-frame-options".into()];
    route
        .headers
        .response
        .add
        .insert("SET-COOKIE".into(), "a=1".into());
    route
        .headers
        .response
        .append
        .insert("set-cookie".into(), HeaderValues::One("b=2".into()));
    vhost.routes.push(route);
    config.vhosts.push(vhost);
    Arc::new(
        NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0).unwrap(),
    )
}

async fn check(route: RouteConfig, h2: bool) {
    let path = route.path_exact.clone().unwrap();
    let (status, headers, _) = exchange(
        router(route),
        &path,
        h2,
        "GET",
        &[("x-cancel", "client"), ("x-keep", "client")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(!headers.contains_key("x-cancel"));
    assert!(!headers.contains_key("x-frame-options"));
    assert_eq!(
        headers.get_all("set-cookie").iter().collect::<Vec<_>>(),
        ["a=1", "b=2"]
    );
}

#[tokio::test]
async fn scoped_headers_cover_proxy_requests_and_responses() {
    for h2 in [false, true] {
        let upstream = upstream_expect_header("/route", "x-keep", "route", "x-cancel").await;
        let mut route = native_route_proxy_test_route();
        route.redirect = None;
        route.proxy = Some(fluxheim_config::ProxyConfig {
            upstreams: vec![upstream.to_string()],
            ..Default::default()
        });
        check(route, h2).await;
    }
}

#[tokio::test]
async fn response_header_literals_survive_overlays_and_cache_hits() {
    const JSON: &str = r#"{"example":"{host}","ids":[1,2]}"#;
    for first_h2 in [false, true] {
        let upstream = upstream_cacheable_once("body").await;
        let mut config = fluxheim_config::Config::default();
        config
            .headers
            .response
            .add
            .insert("x-json".into(), JSON.into());
        let mut vhost = native_route_proxy_test_vhost();
        vhost
            .headers
            .response
            .operations
            .add
            .insert("x-known".into(), "{request_id}".into());
        let mut route = native_route_proxy_test_route();
        route.path_exact = Some("/asset.png".into());
        route.redirect = None;
        route.proxy = Some(fluxheim_config::ProxyConfig {
            upstreams: vec![upstream.to_string()],
            ..Default::default()
        });
        route.cache = Some(native_proxy_memory_cache_config());
        route.headers.response.append.insert(
            "x-route".into(),
            HeaderValues::Many(vec!["{other}".into(), "{".into()]),
        );
        config
            .headers
            .with_vhost_overlay(&vhost.headers)
            .with_vhost_overlay(&route.headers)
            .validate()
            .unwrap();
        vhost.routes.push(route);
        config.vhosts.push(vhost);
        let router = Arc::new(
            NativeHttp1HostRouter::from_config(&config, DownstreamHttp1Policy::default(), 0)
                .unwrap(),
        );
        for (h2, cache) in [(first_h2, "MISS"), (!first_h2, "HIT")] {
            let (status, headers, body) = exchange(
                router.clone(),
                "/asset.png",
                h2,
                "GET",
                &[("x-request-id", "input")],
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(body, "body");
            assert_eq!(headers["x-cache-status"], cache);
            assert_eq!(headers["x-json"], JSON);
            assert_eq!(headers["x-known"], "{request_id}");
            assert_eq!(
                headers.get_all("x-route").iter().collect::<Vec<_>>(),
                ["{other}", "{"]
            );
        }
    }
}

#[tokio::test]
async fn scoped_headers_cover_static_actions() {
    let _fixture = crate::native_http1_route_static_web_tests::static_fixture_slot().await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::write(root.path().join("route"), "body").unwrap();
    for h2 in [false, true] {
        let mut route = native_route_proxy_test_route();
        route.redirect = None;
        route.web = Some(fluxheim_config::WebConfig {
            root: Some(root.path().to_path_buf()),
            ..Default::default()
        });
        check(route, h2).await;
    }
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn scoped_headers_cover_php_actions() {
    let root = tempfile::TempDir::new().unwrap();
    std::fs::write(root.path().join("index.php"), "not the response").unwrap();
    for h2 in [false, true] {
        let fpm = super::php_fpm_tests::fastcgi_responder(
            b"Content-Type: text/plain\r\nX-Cancel: backend\r\nSet-Cookie: origin=1\r\n\r\nphp",
        )
        .await;
        let mut route = native_route_proxy_test_route();
        route.redirect = None;
        route.path_exact = Some("/index.php".into());
        route.php = Some(fluxheim_config::PhpConfig {
            enabled: true,
            root: Some(root.path().to_path_buf()),
            fpm: fluxheim_config::PhpFpmConfig {
                tcp: Some(fpm.to_string()),
                allow_private_tcp_upstreams: true,
                ..Default::default()
            },
            ..Default::default()
        });
        check(route, h2).await;
    }
}
