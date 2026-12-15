use super::protocol_request::{exchange, exchange_with_body};
use super::*;
use crate::NativeHttp1HostRouter;

pub(super) fn config(
    root: &std::path::Path,
    upstream: std::net::SocketAddr,
    explicit: bool,
) -> fluxheim_config::Config {
    let mut config = fluxheim_config::Config::default();
    let mut host = native_route_proxy_test_vhost();
    let mut php = fluxheim_config::PhpConfig {
        enabled: true,
        root: Some(root.to_owned()),
        ..Default::default()
    };
    php.fpm.tcp = Some(upstream.to_string());
    php.fpm.allow_private_tcp_upstreams = true;
    if explicit {
        let mut route = native_route_proxy_test_route();
        route.path_exact = Some("/index.php".into());
        route.redirect = None;
        route.php = Some(php);
        host.routes.push(route);
    } else {
        host.php = php;
        host.web.root = Some(root.to_owned());
    }
    config.vhosts.push(host);
    config
}

#[tokio::test]
async fn php_method_admission_matches_on_both_protocols_and_route_types() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("index.php"), b"not the response").unwrap();
    for explicit in [false, true] {
        for h2 in [false, true] {
            for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
                let upstream =
                    php_fpm_tests::fastcgi_responder(b"Content-Type: text/plain\r\n\r\nphp").await;
                let cfg = config(dir.path(), upstream, explicit);
                let router =
                    NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap();
                let body = match method {
                    "POST" | "PUT" | "PATCH" | "DELETE" => "payload",
                    _ => "",
                };
                let (status, _, data) = exchange_with_body(
                    Arc::new(router),
                    "/index.php",
                    h2,
                    method,
                    &[],
                    "route.test",
                    body,
                )
                .await;
                assert_eq!(status, 200, "{method} explicit={explicit} h2={h2}");
                assert_eq!(data, if method == "HEAD" { "" } else { "php" });
            }
        }
    }
}

#[tokio::test]
async fn php_method_exclusions_and_preflights_do_not_open_fastcgi() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("index.php"), b"not the response").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = "https://app.example.test";
    for explicit in [false, true] {
        let mut cfg = config(dir.path(), listener.local_addr().unwrap(), explicit);
        cfg.headers.cors.enabled = true;
        cfg.headers.cors.allow_origins = vec![origin.into()];
        let host = &mut cfg.vhosts[0];
        let php = if explicit {
            host.routes[0].php.as_mut().unwrap()
        } else {
            &mut host.php
        };
        php.allowed_methods = vec!["GET".into(), "POST".into()];
        let router =
            Arc::new(NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap());
        for h2 in [false, true] {
            for method in [
                "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND",
            ] {
                let (status, headers, body) =
                    exchange(router.clone(), "/index.php", h2, method, &[]).await;
                assert_eq!(status, 405, "{method} explicit={explicit} h2={h2}");
                assert_eq!(headers["allow"], "GET, POST");
                if method == "HEAD" {
                    assert!(body.is_empty());
                }
            }
            let (status, _, _) = exchange(
                router.clone(),
                "/index.php",
                h2,
                "OPTIONS",
                &[
                    ("origin", origin),
                    ("access-control-request-method", "POST"),
                ],
            )
            .await;
            assert_eq!(status, 204);
        }
        let host = &mut cfg.vhosts[0];
        let php = if explicit {
            host.routes[0].php.as_mut().unwrap()
        } else {
            &mut host.php
        };
        php.allowed_methods.push("TRACE".into());
        assert!(NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).is_err());
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
