use super::NativePhpFpmRoute;
use super::metrics_tests::request;
use super::tests::test_php_route;
use crate::native_http1_php::{NativePhpResponsePlan, native_php_response_plan};
use crate::native_http1_route_static_web_tests::static_fixture_slot;
use std::fs;

fn fixture() -> (tempfile::TempDir, NativePhpFpmRoute) {
    let dir = tempfile::tempdir().unwrap();
    let mut route = test_php_route(&dir.path().canonicalize().unwrap());
    route.config.offload_path_prefixes = vec!["/files/".into()];
    route.config.offload_extensions = vec!["txt".into()];
    route.config.deny_path_prefixes = vec!["/files/internal".into()];
    route.config.validate_offload().unwrap();
    fs::create_dir(dir.path().join("files")).unwrap();
    fs::write(dir.path().join("files/a.txt"), b"sample").unwrap();
    (dir, route)
}

fn plan(
    route: &NativePhpFpmRoute,
    fields: &str,
    method: &str,
) -> std::io::Result<NativePhpResponsePlan> {
    native_php_response_plan(
        format!("{fields}\r\n\r\nunused").as_bytes(),
        &route.config,
        method,
    )
}

#[test]
fn php_download_controls_reject_duplicates_conflicts_and_unexpected_status() {
    let (_dir, mut route) = fixture();
    for fields in [
        "X-Accel-Redirect: /files/a.txt\r\nX-Sendfile: /a",
        "X-Accel-Redirect: /files/a.txt\r\nx-Accel-Redirect: /files/a.txt",
        "X-Sendfile: /a\r\nx-sendfile: /a",
        "X-Accel-Expires: 1\r\nx-accel-expires: 2",
        "Connection: X-Accel-Redirect\r\nX-Accel-Redirect: /files/a.txt",
        "Status: 404\r\nX-Accel-Redirect: /files/a.txt",
        "X-Accel-Redirect: ",
        "X-Accel-Expires: +2",
        "X-Accel-Expires: @-1",
        "X-Accel-Expires: 100000000000000000000000",
        &format!("X-Sendfile: {}", "a".repeat(4097)),
    ] {
        assert!(plan(&route, fields, "GET").is_err(), "{fields}");
    }
    assert!(plan(&route, "X-Accel-Redirect: /files/a.txt", "POST").is_err());
    route.config.offload_extensions.clear();
    assert!(plan(&route, "X-Accel-Redirect: /files/a.txt", "GET").is_err());
}

#[tokio::test]
async fn php_download_rejects_nonfiles_aliases_outside_roots_and_scripts() {
    let _guard = static_fixture_slot().await;
    let (dir, route) = fixture();
    let files = dir.path().join("files");
    for name in [
        "file.php",
        "hidden.env",
        ".dot.txt",
        "payload.phtml",
        "b.PHP",
        "b.php.bak",
        "b.zip",
    ] {
        fs::write(files.join(name), b"not for delivery").unwrap();
    }
    fs::write(dir.path().join("hidden.txt"), b"private").unwrap();
    fs::hard_link(dir.path().join("hidden.txt"), files.join("alias.txt")).unwrap();
    fs::create_dir(files.join("internal")).unwrap();
    fs::write(files.join("internal/page.txt"), b"private").unwrap();
    fs::create_dir(files.join("dir.txt")).unwrap();
    fs::write(files.join("dir.txt/index.php"), b"script").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("hidden.txt"), files.join("link.txt")).unwrap();
    for target in [
        "/files/link.txt",
        "/files/alias.txt",
        "/files/dir.txt",
        "/files/internal/page.txt",
        "/files/INTERNAL/page.txt",
        "/files/.dot.txt",
        "/files/file.php",
        "/files/b.PHP",
        "/files/payload.phtml",
        "/files/hidden.env",
        "/files/b.zip",
        "/files/b.php.bak",
        "/files/../hidden.txt",
        "/files/%2e%2e/hidden.txt",
        "/files/%252e%252e/hidden.txt",
        "/files/%2Fa.txt",
        "//files/a.txt",
        "/files//a.txt",
        "/files/./a.txt",
        "/files/a.txt?x",
        "/files/a.txt#y",
        "/files/a.txt:foo.txt",
        "/files/a.txt.",
        "/files\\a.txt",
        "/hidden.txt",
        "/files-secret/a.txt",
        "https://example.test/a.txt",
    ] {
        let reply = plan(&route, &format!("X-Accel-Redirect: {target}"), "GET").unwrap();
        let response = route.finish_response(&request("GET"), reply).await;
        assert_eq!(response.status(), 502, "{target}");
        assert!(response.body().is_empty());
    }
    let wire = fluxheim_php_fpm::php_fpm_wire_root(route.fpm_root.to_str().unwrap()).unwrap();
    for tail in [
        "sibling/files/a.txt",
        "/files/../hidden.txt",
        "/files/./a.txt",
        "/files//a.txt",
        "/files/%61.txt",
        "/files/file.php",
    ] {
        let reply = plan(&route, &format!("X-Sendfile: {wire}{tail}"), "GET").unwrap();
        assert_eq!(
            route.finish_response(&request("GET"), reply).await.status(),
            502,
            "{tail}"
        );
    }
    assert!(
        route
            .files
            .php_download(&request("GET"), "/files/a.txt".into(), 5)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn php_finalization_rechecks_cookies_added_after_expiry_parsing() {
    let (_dir, route) = fixture();
    for method in ["GET", "HEAD"] {
        let mut reply = plan(&route, "X-Accel-Expires: 60", method).unwrap();
        assert_eq!(reply.expiry_hint, Some(60));
        reply.response.push_header("SeT-CoOkIe", "example=1");
        let response = route.finish_response(&request(method), reply).await;
        let controls = response
            .headers()
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>();
        assert_eq!(controls, ["private, no-store"]);
    }
}

#[tokio::test]
async fn php_expiry_hint_does_not_duplicate_or_replace_cache_control() {
    let (_dir, route) = fixture();
    for method in ["GET", "HEAD"] {
        for late in [false, true] {
            let mut reply = if late {
                plan(&route, "X-Accel-Expires: 3600", method).unwrap()
            } else {
                plan(
                    &route,
                    "X-Accel-Expires: 3600\r\nCache-Control: public, max-age=60",
                    method,
                )
                .unwrap()
            };
            if late {
                reply
                    .response
                    .push_header("Cache-Control", "public, max-age=60");
            }
            let response = route.finish_response(&request(method), reply).await;
            let controls = response
                .headers()
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>();
            assert_eq!(controls, ["public, max-age=60"]);
        }
    }
}

#[tokio::test]
async fn php_expiry_is_bounded_and_never_promotes_private_data() {
    let (_dir, mut route) = fixture();
    for (field, expected) in [
        ("X-Accel-Expires: 60", "max-age=60"),
        ("X-Accel-Expires: 999999999", "max-age=31536000"),
        ("X-Accel-Expires: @1", "private, no-store"),
        ("X-Accel-Expires: -1", "private, no-store"),
        (
            "X-Accel-Expires: 1\r\nCache-Control: max-age=3",
            "max-age=3",
        ),
        (
            "X-Accel-Expires: 1\r\nCache-Control: private, max-age=60",
            "private, no-store",
        ),
        (
            "X-Accel-Expires: 1\r\nCache-Control: no-store",
            "private, no-store",
        ),
        (
            "X-Accel-Expires: 1\r\nPragma: no-cache",
            "private, no-store",
        ),
        ("X-Accel-Expires: 1\r\nVary: *", "private, no-store"),
        (
            "X-Accel-Expires: 1\r\nSet-Cookie: id=a",
            "private, no-store",
        ),
    ] {
        let response = route
            .finish_response(&request("GET"), plan(&route, field, "GET").unwrap())
            .await;
        assert!(
            response
                .headers()
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("cache-control") && v == expected),
            "{field}"
        );
    }
    for name in ["authorization", "cookie"] {
        let mut req = request("GET");
        req.headers.push((name.into(), "value".into()));
        let resp = route
            .finish_response(&req, plan(&route, "X-Accel-Expires: 1", "GET").unwrap())
            .await;
        assert!(resp.headers().iter().any(|(_, v)| v == "private, no-store"));
    }
    route.config.hide_response_headers = vec!["set-cookie".into()];
    let hidden = plan(&route, "X-Accel-Expires: 42\r\nSet-Cookie: id=a", "GET").unwrap();
    assert_eq!(hidden.expiry_hint, Some(0));
    route.config.ignore_origin_cache_headers = true;
    assert_eq!(
        plan(&route, "X-Accel-Expires: 42", "GET")
            .unwrap()
            .expiry_hint,
        None
    );
}

#[test]
fn php_download_cancellation_while_waiting_for_a_file_worker_recovers() {
    use std::time::Duration;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let _slot = static_fixture_slot().await;
        let (_dir, route) = fixture();
        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            ready.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        started.await.unwrap();
        let req = request("GET");
        let attempt = || {
            route.finish_response(
                &req,
                plan(&route, "X-Accel-Redirect: /files/a.txt", "GET").unwrap(),
            )
        };
        tokio::select! {
            biased;
            _ = attempt() => panic!("read completed without a worker"),
            () = std::future::ready(()) => {}
        }
        release.send(()).unwrap();
        blocker.await.unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), attempt())
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.body(), b"sample");
    });
}
