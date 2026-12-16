use super::php_body::value;
use super::protocol_request::{exchange, exchange_with_body};
use super::*;
use crate::NativeHttp1HostRouter;

#[tokio::test]
async fn php_page_cache_bypassed_path_keeps_normal_fastcgi_context() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("index.php"), b"fixture").unwrap();
    for h2 in [false, true] {
        let (upstream, capture) = php_fpm_tests::capture_fastcgi(
            b"Content-Type: text/html\r\nCache-Control: private, no-store\r\n\r\npage",
        )
        .await;
        let mut cfg = php_methods::config(dir.path(), upstream, false);
        let cache = &mut cfg.vhosts[0].cache;
        cache.enabled = true;
        cache.fastcgi = true;
        cache.memory.enabled = true;
        cache.content_types = vec!["text/html".into()];
        cache.status_ttls.insert(200, 30);
        cache.status_header = Some("x-page-cache".into());
        cache.bypass_path_exact.push("/index.php".into());
        let router = NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap();
        let (status, headers, _) = exchange(
            Arc::new(router),
            "/index.php",
            h2,
            "GET",
            &[("user-agent", "browser")],
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(headers["x-page-cache"], "BYPASS");
        let (params, _) = capture.await.unwrap();
        assert_eq!(value(&params, b"HTTP_USER_AGENT"), Some("browser"));
        assert_eq!(value(&params, b"REMOTE_ADDR"), Some("127.0.0.1"));
    }
}

#[tokio::test]
async fn php_page_cache_explicit_browser_variation_keeps_the_fastcgi_input() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("index.php"), b"fixture").unwrap();
    let (upstream, capture) = php_fpm_tests::capture_fastcgi(
        b"Content-Type: text/html\r\nCache-Control: public, max-age=120\r\nVary: User-Agent\r\n\r\npage",
    ).await;
    let mut cfg = php_methods::config(dir.path(), upstream, false);
    let cache = &mut cfg.vhosts[0].cache;
    cache.enabled = true;
    cache.fastcgi = true;
    cache.memory.enabled = true;
    cache.content_types = vec!["text/html".into()];
    cache.status_ttls.insert(200, 30);
    cache.vary_request_headers = vec!["User-Agent".into()];
    let router = Arc::new(NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap());
    let agent = ("user-agent", "first-browser");
    assert_eq!(
        exchange(router.clone(), "/index.php", false, "GET", &[agent])
            .await
            .0,
        200
    );
    let (params, _) = capture.await.unwrap();
    assert_eq!(value(&params, b"HTTP_USER_AGENT"), Some("first-browser"));
    let offline = ("cache-control", "only-if-cached");
    assert_eq!(
        exchange(
            router.clone(),
            "/index.php",
            false,
            "GET",
            &[agent, offline]
        )
        .await
        .0,
        200
    );
    assert_eq!(
        exchange(
            router,
            "/index.php",
            false,
            "GET",
            &[("user-agent", "second"), offline]
        )
        .await
        .0,
        504
    );
}

#[tokio::test]
async fn php_page_cache_binds_variants_and_preserves_input_exclusions_before_header_rules() {
    let dir = tempfile::TempDir::new().unwrap();
    let script = dir.path().join("index.php");
    std::fs::write(&script, b"not the response").unwrap();
    for explicit in [false, true] {
        for h2 in [false, true] {
            let (upstream, capture) = php_fpm_tests::capture_fastcgi(
                b"Content-Type: text/html\r\nCache-Control: public, max-age=120\r\nVary: Accept-Language\r\n\r\npage",
            ).await;
            let mut cfg = php_methods::config(dir.path(), upstream, explicit);
            cfg.server.trusted_proxies = vec!["127.0.0.1".into()];
            cfg.headers.request.unset.push("x-dynamic".into());
            let host = &mut cfg.vhosts[0];
            let cache = if explicit {
                host.routes[0].cache.get_or_insert_default()
            } else {
                &mut host.cache
            };
            cache.enabled = true;
            cache.fastcgi = true;
            cache.memory.enabled = true;
            cache.content_types = vec!["text/html".into()];
            cache.status_ttls.insert(200, 30);
            cache.status_header = Some("x-page-cache".into());
            cache.bypass_request_headers.push("x-dynamic".into());
            let router =
                Arc::new(NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap());
            let path = "/index.php";
            let lang = ("accept-language", "en");
            let offline = ("cache-control", "only-if-cached");
            for (expected, client) in [("MISS", "192.0.2.1"), ("HIT", "192.0.2.2")] {
                let (code, fields, body) = exchange(
                    router.clone(),
                    path,
                    h2,
                    "GET",
                    &[
                        lang,
                        ("x-request-id", expected),
                        ("x-forwarded-for", client),
                        ("user-agent", expected),
                    ],
                )
                .await;
                assert_eq!((code, body.as_str()), (200, "page"));
                assert_eq!(fields["x-page-cache"], expected);
            }
            let (params, _) = capture.await.unwrap();
            assert_eq!(value(&params, b"HTTP_X_REQUEST_ID"), None);
            assert_eq!(value(&params, b"HTTP_USER_AGENT"), Some("MISS"));
            assert!(value(&params, b"REMOTE_PORT").is_some());
            let expected_ip = if cfg!(feature = "privacy-mode") {
                "127.0.0.1"
            } else {
                "192.0.2.1"
            };
            assert_eq!(value(&params, b"REMOTE_ADDR"), Some(expected_ip));
            for name in ["HTTP_X_FORWARDED_FOR", "HTTP_X_REAL_IP"] {
                assert_eq!(
                    value(&params, name.as_bytes()),
                    (!cfg!(feature = "privacy-mode")).then_some("192.0.2.1"),
                    "{name}"
                );
            }
            // The one-shot FastCGI service has exited. No miss can execute PHP here.
            for extra in [
                ("accept-language", "sv"),
                ("cookie", "foo=1"),
                ("authorization", "Bearer example"),
                ("x-dynamic", "true"),
                ("x-original-url", "/other"),
                ("x-rewrite-url", "/other"),
                ("x-forwarded-port", "8080"),
                ("x-forwarded-server", "other.test"),
                ("x-fluxheim-fastcgi-context", "caller"),
            ] {
                let fields = if extra.0 == lang.0 {
                    vec![offline, extra]
                } else {
                    vec![offline, lang, extra]
                };
                let (status, _, _) = exchange(router.clone(), path, h2, "GET", &fields).await;
                assert_eq!(
                    status, 504,
                    "header={} h2={h2} explicit={explicit}",
                    extra.0
                );
            }
            let (status, _, _) = exchange_with_body(
                router.clone(),
                path,
                h2,
                "GET",
                &[offline, lang],
                "route.test:9090",
                "",
            )
            .await;
            assert_eq!(status, 504);
            let (status, headers, _) =
                exchange(router.clone(), path, h2, "GET", &[offline, lang]).await;
            assert_eq!(status, 200);
            assert_eq!(headers["x-page-cache"], "HIT");
            std::fs::remove_file(&script).unwrap();
            let (status, _, _) = exchange(router, path, h2, "GET", &[lang]).await;
            assert_eq!(status, 404);
            std::fs::write(&script, b"not the response").unwrap();
        }
    }
}
