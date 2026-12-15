use super::protocol_request::{exchange, exchange_with_body};
use super::*;
use crate::{NativeHttp1HostRouter, native_http1_route_static_web_tests::static_fixture_slot};
use fluxheim_config::{Config, WebConfig};
use std::fs;

fn router(config: &Config) -> Arc<NativeHttp1HostRouter> {
    Arc::new(NativeHttp1HostRouter::from_config(config, Default::default(), 0).unwrap())
}

#[tokio::test]
async fn php_publication_checks_real_file_after_prefix_rewrite_and_index_before_body_or_cache() {
    let _fixture = static_fixture_slot().await;
    let dir = tempfile::TempDir::new().unwrap();
    let app = dir.path();
    let files = app.join("files");
    fs::create_dir_all(files.join("news")).unwrap();
    fs::create_dir_all(files.join("browse")).unwrap();
    for file in [
        "secret.php",
        "case.PhP",
        "a.phtml",
        "config.bak",
        "backup.php.txt",
        "x.template",
        "news/index.php",
        "browse/private.php",
        ".env.txt",
        "a.template.css",
    ] {
        fs::write(files.join(file), "private contents").unwrap();
    }
    fs::hard_link(files.join("secret.php"), files.join("alias.css")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(files.join("secret.php"), files.join("link.css")).unwrap();
    fs::write(files.join("style.css"), "0123456789").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = php_methods::config(app, listener.local_addr().unwrap(), false);
    cfg.vhosts[0].php.allowed_extensions.push("template".into());
    let mut route = native_route_proxy_test_route();
    route.path_exact = None;
    route.path_prefix = Some("/assets/".into());
    route.strip_prefix = Some("/assets".into());
    route.rewrite_prefix = Some("/files".into());
    route.redirect = None;
    let mut web = WebConfig {
        root: Some(app.to_path_buf()),
        index_files: vec!["index.php".into()],
        deny_dotfiles: false,
        public_extensions: Some(vec!["css".into(), "template".into(), "txt".into()]),
        ..WebConfig::default()
    };
    web.directory_listing.enabled = true;
    route.web = Some(web);
    cfg.vhosts[0].routes.push(route);
    let router = router(&cfg);
    for h2 in [false, true] {
        let (status, _, data) = exchange(
            router.clone(),
            "/assets/style.css",
            h2,
            "GET",
            &[("range", "bytes=1-3")],
        )
        .await;
        assert_eq!((status, data.as_str()), (206, "123"));
        for path in [
            "secret.php",
            "secret%2ephp",
            "case.PhP",
            "a.phtml",
            "config.bak",
            "backup.php.txt",
            "x.template",
            "news/",
            "browse/",
            "alias.css",
            "link.css",
            ".env.txt",
            "a.template.css",
        ] {
            for method in ["GET", "HEAD"] {
                let (status, headers, data) = exchange(
                    router.clone(),
                    &format!("/assets/{path}"),
                    h2,
                    method,
                    &[("range", "bytes=0-6")],
                )
                .await;
                assert!(
                    matches!(status, 403 | 404),
                    "{path} {method} h2={h2} {status}"
                );
                if method == "HEAD" {
                    assert!(data.is_empty(), "{path} h2={h2}");
                }
                assert!(
                    !data.contains("private")
                        && !headers.contains_key("etag")
                        && !headers.contains_key("content-range")
                );
            }
        }
        let (status, _, data) =
            exchange(router.clone(), "/files/backup.php.txt", h2, "GET", &[]).await;
        assert_eq!(status, 403);
        assert!(!data.contains("private"));
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn php_publication_scopes_include_nested_and_parent_roots_but_not_unrelated_hosts() {
    let _fixture = static_fixture_slot().await;
    let dir = tempfile::TempDir::new().unwrap();
    let app = dir.path().join("app");
    let assets = app.join("assets");
    let separate = dir.path().join("application");
    fs::create_dir_all(&assets).unwrap();
    fs::create_dir(&separate).unwrap();
    fs::write(assets.join("example.php"), "private").unwrap();
    fs::write(separate.join("example.php"), "public text").unwrap();
    let mut cfg = php_methods::config(&app, "127.0.0.1:9000".parse().unwrap(), true);
    for (name, root) in [
        ("same.test", &app),
        ("nested.test", &assets),
        ("other.test", &separate),
        ("parent.test", &dir.path().to_path_buf()),
    ] {
        let mut host = native_route_proxy_test_vhost();
        host.name = name.into();
        host.hosts = vec![name.into()];
        host.web.root = Some(root.to_owned());
        cfg.vhosts.push(host);
    }
    let router = router(&cfg);
    for (name, path, expected) in [
        ("other.test", "/example.php", 200),
        ("nested.test", "/example.php", 403),
        ("same.test", "/assets/example.php", 403),
        ("parent.test", "/app/assets/example.php", 403),
    ] {
        for h2 in [false, true] {
            let (status, _, data) =
                exchange_with_body(router.clone(), path, h2, "GET", &[], name, "").await;
            assert_eq!(status, expected, "{name}");
            assert!(!data.contains("private"));
        }
    }
}

#[tokio::test]
async fn php_publication_filters_intercepted_errors_and_honors_public_site_ceiling() {
    let _fixture = static_fixture_slot().await;
    let dir = tempfile::TempDir::new().unwrap();
    let app = dir.path();
    fs::write(app.join("index.php"), "script").unwrap();
    fs::write(app.join("error.php"), "private").unwrap();
    fs::write(app.join("error.html"), "public").unwrap();
    fs::write(app.join("guide.zip"), "download").unwrap();
    for h2 in [false, true] {
        for (page, allow, status) in [("/error.php", true, 200), ("/error.html", false, 403)] {
            let upstream = php_fpm_tests::fastcgi_responder(
                b"Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\noriginal",
            )
            .await;
            let mut cfg = php_methods::config(app, upstream, false);
            let host = &mut cfg.vhosts[0];
            host.php.intercept_error_statuses = vec![404];
            host.php.error_pages = vec![fluxheim_config::ProxyErrorPageConfig {
                status: 404,
                path: page.into(),
                web: WebConfig {
                    root: Some(app.to_owned()),
                    ..WebConfig::default()
                },
            }];
            let mut types = vec!["html".into()];
            if allow {
                types.push("zip".into());
            }
            host.web.public_extensions = Some(types);
            let mut route = native_route_proxy_test_route();
            route.path_exact = Some("/guide.zip".into());
            route.redirect = None;
            route.web = Some(WebConfig {
                root: Some(app.to_owned()),
                public_extensions: Some(vec!["zip".into()]),
                ..WebConfig::default()
            });
            host.routes.push(route);
            let router = router(&cfg);
            let (actual, _, data) = exchange(router.clone(), "/guide.zip", h2, "GET", &[]).await;
            assert_eq!(actual, status);
            assert_eq!(data == "download", allow);
            let (status, _, data) = exchange(router, "/index.php", h2, "GET", &[]).await;
            assert_eq!(status, 404);
            assert_eq!(
                data,
                if page.ends_with(".php") {
                    "original"
                } else {
                    "public"
                }
            );
        }
    }
}
