use super::protocol_request::exchange;
use super::*;
use crate::NativeHttp1HostRouter;

#[tokio::test]
async fn php_directory_redirect_uses_the_public_target_before_fastcgi() {
    let dir = tempfile::TempDir::new().unwrap();
    let app = dir.path();
    std::fs::create_dir(app.join("my blog")).unwrap();
    for file in ["index.php", "my blog/index.php"] {
        std::fs::write(app.join(file), b"script").unwrap();
    }
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for prefix in ["", "/app"] {
        let mut config =
            php_methods::config(app, backend.local_addr().unwrap(), !prefix.is_empty());
        if let Some(route) = config.vhosts[0].routes.first_mut() {
            route.path_exact = None;
            route.path_prefix = Some(prefix.to_owned());
            route.strip_prefix = Some(prefix.to_owned());
        }
        let router =
            Arc::new(NativeHttp1HostRouter::from_config(&config, Default::default(), 0).unwrap());
        for h2 in [false, true] {
            for method in ["GET", "HEAD", "POST"] {
                for query in ["", "?", "?x=1&x=2&next=%2F%3F+abc"] {
                    let path = format!("{prefix}/my%20blog");
                    let target = format!("{path}{query}");
                    let (status, headers, body) =
                        exchange(router.clone(), &target, h2, method, &[]).await;
                    assert_eq!(status, 308, "{target} {method} h2={h2}");
                    assert_eq!(headers["location"], format!("{path}/{query}"));
                    assert_eq!(headers["cache-control"], "private, no-store");
                    assert!(body.is_empty());
                }
            }
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), backend.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn php_missing_or_ambiguous_scripts_never_fall_into_static_or_fastcgi() {
    let dir = tempfile::TempDir::new().unwrap();
    let web = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("index.php"), b"front controller").unwrap();
    std::fs::write(web.path().join("missing.php"), b"not static content").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        web.path().join("missing.php"),
        dir.path().join("linked.php"),
    )
    .unwrap();
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = php_methods::config(dir.path(), backend.local_addr().unwrap(), false);
    config.vhosts[0].web.root = Some(web.path().to_owned());
    let router =
        Arc::new(NativeHttp1HostRouter::from_config(&config, Default::default(), 0).unwrap());
    for h2 in [false, true] {
        for target in [
            "/missing.php",
            "/linked.php",
            "/%252e%252e/index.php",
            "/in%2564ex.php",
            "/%2fother",
            "/%5Cother",
        ] {
            let (status, headers, body) = exchange(router.clone(), target, h2, "GET", &[]).await;
            assert!(
                matches!(status, 400 | 403 | 404),
                "{target} {status} h2={h2}"
            );
            assert!(headers.get("location").is_none());
            assert!(!body.contains("not static content"));
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), backend.accept())
            .await
            .is_err()
    );
}
