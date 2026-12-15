use super::protocol_request::exchange;
use super::*;
use crate::NativeHttp1HostRouter;
use fluxheim_config::{HeaderValues, RouteConfig};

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
