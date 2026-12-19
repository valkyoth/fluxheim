use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicUsize;

use fluxheim_protocol::Http1Version;

use super::{
    NativeHttp1Request, NativePhpScriptResolution, native_php_execute_fpm, native_php_request_plan,
    native_php_response_plan,
};

async fn native_php_request_body(
    req: &mut NativeHttp1Request,
    php: &fluxheim_config::PhpConfig,
) -> std::io::Result<fluxheim_php_fpm::PhpRequestBody> {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    super::native_php_request_body(req, php, &slots).await
}

fn request(target: &str) -> NativeHttp1Request {
    NativeHttp1Request {
        method: "POST".to_owned(),
        peer_addr: Some(SocketAddr::from(([192, 0, 2, 10], 43123))),
        local_addr: Some(SocketAddr::from(([127, 0, 0, 1], 8443))),
        effective_client_addr: Some(SocketAddr::from(([203, 0, 113, 7], 52444))),
        downstream_tls: true,
        tls_identity: None,
        geo_context: None,
        target: target.to_owned(),
        version: Http1Version::Http11,
        headers: vec![
            ("host".to_owned(), "app.example".to_owned()),
            (
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ),
            ("cookie".to_owned(), "a=1".to_owned()),
            ("cookie".to_owned(), "b=2".to_owned()),
            ("x-test".to_owned(), "one".to_owned()),
            ("x-test".to_owned(), "two".to_owned()),
            ("proxy".to_owned(), "drop-me".to_owned()),
        ],
        trailers: Vec::new(),
        body: crate::NativeHttp1RequestBody::from_vec(b"name=fluxheim".to_vec()),
    }
}

fn php_config() -> fluxheim_config::PhpConfig {
    fluxheim_config::PhpConfig {
        enabled: true,
        path_info: fluxheim_config::PhpPathInfoMode::Split,
        params: BTreeMap::from([
            ("APP_ENV".to_owned(), "test".to_owned()),
            ("SCRIPT_FILENAME".to_owned(), "/tmp/bypass.php".to_owned()),
        ]),
        ..Default::default()
    }
}

fn resolved(name: &str, path_info: &str) -> NativePhpScriptResolution {
    NativePhpScriptResolution {
        local_path: Path::new("/srv/www").join(name.trim_start_matches('/')),
        script_name: name.to_owned(),
        path_info: path_info.to_owned(),
        directory_index: false,
    }
}

#[test]
fn php_directory_cgi_identity_uses_resolved_nested_index() {
    let plan = native_php_request_plan(
        &request("/blog/?keep=1"),
        &php_config(),
        Path::new("/srv/www"),
        Path::new("/var/www/html"),
        &resolved("/blog/index.php", ""),
        "fallback.example",
        "443",
    )
    .unwrap();
    assert_eq!(plan.script_filename, "/var/www/html/blog/index.php");
    assert_eq!(plan.param("SCRIPT_NAME"), Some("/blog/index.php"));
    assert_eq!(plan.param("DOCUMENT_URI"), Some("/blog/index.php"));
    assert_eq!(plan.param("QUERY_STRING"), Some("keep=1"));
}

#[test]
fn php_resolved_name_must_match_local_file_and_allowed_extensions() {
    for name in ["/other.php", "/not-php.txt", "/hidden/.file.php"] {
        let mut script = resolved("/blog/index.php", "");
        script.script_name = name.into();
        assert!(
            native_php_request_plan(
                &request("/blog/"),
                &php_config(),
                Path::new("/srv/www"),
                Path::new("/var/www/html"),
                &script,
                "fallback.example",
                "443",
            )
            .is_err()
        );
    }
}

#[test]
fn php_zero_accel_expiry_disables_storage() {
    let plan = native_php_response_plan(
        b"Content-Type: text/plain\r\nCache-Control: public, max-age=60\r\nX-Accel-Expires: 0\r\n\r\nbody",
        &php_config(),
        "GET",
    )
    .unwrap();
    assert!(plan.response.headers().iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cache-control") && value == "private, no-store"
    }));
    assert!(
        plan.response
            .headers()
            .iter()
            .all(|(name, _)| { !name.eq_ignore_ascii_case("x-accel-expires") })
    );
    assert_eq!(plan.response.body(), b"body");
}

#[test]
fn native_php_request_plan_maps_core_fastcgi_params() {
    let plan = native_php_request_plan(
        &request("/index.php/user?id=1"),
        &php_config(),
        Path::new("/srv/www"),
        Path::new("/var/www/html"),
        &resolved("/index.php", "/user"),
        "fallback.example",
        "443",
    )
    .unwrap();

    assert_eq!(plan.script_name, "/index.php");
    assert_eq!(plan.path_info, "/user");
    assert_eq!(plan.script_filename, "/var/www/html/index.php");
    assert_eq!(plan.path_translated.as_deref(), Some("/var/www/html/user"));
    assert_eq!(plan.param("REQUEST_METHOD"), Some("POST"));
    assert_eq!(plan.param("SERVER_PROTOCOL"), Some("HTTP/1.1"));
    assert_eq!(plan.param("QUERY_STRING"), Some("id=1"));
    assert_eq!(plan.param("REQUEST_URI"), Some("/index.php/user?id=1"));
    assert_eq!(plan.param("REMOTE_ADDR"), Some("203.0.113.7"));
    assert_eq!(plan.param("REMOTE_PORT"), Some("52444"));
    assert_eq!(plan.param("SERVER_ADDR"), Some("127.0.0.1"));
    assert_eq!(plan.param("SERVER_PORT"), Some("443"));
    assert_eq!(plan.param("SERVER_NAME"), Some("app.example"));
    assert_eq!(
        super::native_php_fastcgi_params(&plan, 13)["CONTENT_LENGTH"],
        "13"
    );
    assert_eq!(
        plan.param("CONTENT_TYPE"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(plan.param("REQUEST_SCHEME"), Some("https"));
    assert_eq!(plan.param("HTTPS"), Some("on"));
    assert_eq!(plan.param("HTTP_COOKIE"), Some("a=1; b=2"));
    assert_eq!(plan.param("HTTP_X_TEST"), Some("one, two"));
    assert_eq!(plan.param("HTTP_PROXY"), None);
    assert_eq!(plan.param("APP_ENV"), Some("test"));
    assert_eq!(
        plan.param("SCRIPT_FILENAME"),
        Some("/var/www/html/index.php")
    );
    assert_eq!(plan.dropped_custom_params, vec!["SCRIPT_FILENAME"]);
}

#[tokio::test]
async fn php_disabled_body_checks_the_real_input_but_skips_replay_storage() {
    let dir = tempfile::tempdir().unwrap();
    let mut php = php_config();
    php.pass_request_body = false;
    php.params.insert("CONTENT_LENGTH".into(), "999".into());
    php.request_body_spool_threshold_bytes = Some(fluxheim_config::ByteSize::from_bytes(1));
    php.request_body_spool_dir = Some(dir.path().join("not-used"));
    for forward_headers in [false, true] {
        let mut req = request("/index.php");
        php.pass_request_headers = forward_headers;
        let plan = native_php_request_plan(
            &req,
            &php,
            Path::new("/srv/www"),
            Path::new("/srv/www"),
            &resolved("/index.php", ""),
            "app.example",
            "443",
        )
        .unwrap();
        let body = native_php_request_body(&mut req, &php).await.unwrap();
        assert_eq!(req.body.capacity(), 0);
        assert!(body.is_empty());
        assert_eq!(
            super::native_php_fastcgi_params(&plan, body.len())["CONTENT_LENGTH"],
            "0"
        );
        assert_eq!(plan.param("REQUEST_METHOD"), Some("POST"));
        assert_eq!(plan.param("HTTP_X_TEST").is_some(), forward_headers);
        assert!(
            plan.dropped_custom_params
                .iter()
                .any(|field| field == "CONTENT_LENGTH")
        );
        assert!(!dir.path().join("not-used").exists());
    }
    php.max_request_body_bytes = Some(fluxheim_config::ByteSize::from_bytes(12));
    assert_eq!(
        native_php_request_body(&mut request("/index.php"), &php)
            .await
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[tokio::test]
async fn php_spooling_releases_original_body_before_dispatch() {
    let directory = fluxheim_common::test_support::unique_temp_path("native-php-spool-contract");
    let mut php = php_config();
    php.request_body_spool_threshold_bytes = Some(fluxheim_config::ByteSize::from_bytes(1));
    php.request_body_spool_dir = Some(directory.clone());
    let mut request = request("/index.php");
    let body = native_php_request_body(&mut request, &php).await.unwrap();
    assert_eq!(body.len(), b"name=fluxheim".len());
    assert_eq!(request.body.capacity(), 0);
    let mut reader = body.reader().await.unwrap();
    let mut replay = Vec::new();
    fastcgi_client::io::AsyncReadExt::read_to_end(&mut reader, &mut replay)
        .await
        .unwrap();
    assert_eq!(replay, b"name=fluxheim");
    drop(reader);
    drop(body);
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn native_php_request_plan_rejects_denied_scripts() {
    let php = fluxheim_config::PhpConfig {
        enabled: true,
        deny_path_prefixes: vec!["/admin".to_owned()],
        ..Default::default()
    };
    let error = native_php_request_plan(
        &request("/admin/index.php"),
        &php,
        Path::new("/srv/www"),
        Path::new("/var/www/html"),
        &resolved("/admin/index.php", ""),
        "fallback.example",
        "443",
    )
    .unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn native_php_request_plan_rejects_unsafe_path_info() {
    let php = fluxheim_config::PhpConfig {
        enabled: true,
        path_info: fluxheim_config::PhpPathInfoMode::Split,
        ..Default::default()
    };
    let error = native_php_request_plan(
        &request("/index.php/%2e%2e/secret"),
        &php,
        Path::new("/srv/www"),
        Path::new("/var/www/html"),
        &resolved("/index.php", "/../secret"),
        "fallback.example",
        "443",
    )
    .unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn native_php_request_body_uses_memory_below_spool_threshold() {
    let body = native_php_request_body(
        &mut request("/index.php"),
        &fluxheim_config::PhpConfig {
            enabled: true,
            request_body_spool_threshold_bytes: Some(fluxheim_config::ByteSize::from_bytes(1024)),
            request_body_spool_dir: Some(std::path::PathBuf::from("/unused")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(body.len(), b"name=fluxheim".len());
}

#[tokio::test]
async fn native_php_request_body_spools_and_cleans_up_large_body() {
    let spool_dir = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
    let body = native_php_request_body(
        &mut request("/index.php"),
        &fluxheim_config::PhpConfig {
            enabled: true,
            request_body_spool_threshold_bytes: Some(fluxheim_config::ByteSize::from_bytes(4)),
            request_body_spool_dir: Some(spool_dir.path().to_path_buf()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(body.len(), b"name=fluxheim".len());
    #[cfg(not(windows))]
    assert_eq!(
        std::fs::read_dir(spool_dir.path()).unwrap().count(),
        0,
        "spool file should be unlinked while the request body is alive"
    );
    #[cfg(windows)]
    {
        let entries: Vec<_> = std::fs::read_dir(spool_dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "only the live delete-on-close spool remains"
        );
        std::fs::File::open(&entries[0])
            .expect_err("exclusive spool must not permit another opener");
    }
    drop(body);
    assert_eq!(
        std::fs::read_dir(spool_dir.path()).unwrap().count(),
        0,
        "spool file should be removed when the request body is dropped"
    );

    spool_dir.close().unwrap();
}

#[tokio::test]
async fn native_php_request_body_rejects_configured_limit() {
    let result = native_php_request_body(
        &mut request("/index.php"),
        &fluxheim_config::PhpConfig {
            enabled: true,
            max_request_body_bytes: Some(fluxheim_config::ByteSize::from_bytes(4)),
            ..Default::default()
        },
    )
    .await;
    let Err(error) = result else {
        panic!("expected PHP request body limit error");
    };

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn native_php_execute_fpm_rejects_missing_endpoint() {
    let php = php_config();
    let plan = native_php_request_plan(
        &request("/index.php"),
        &php,
        Path::new("/srv/www"),
        Path::new("/var/www/html"),
        &resolved("/index.php", ""),
        "fallback.example",
        "443",
    )
    .unwrap();
    let result = native_php_execute_fpm(
        "app.example",
        &php,
        &plan,
        fluxheim_php_fpm::PhpRequestBody::memory(Vec::new()),
        &[],
        &AtomicUsize::new(0),
        super::PhpDeadline::new(std::time::Duration::from_secs(5)),
    )
    .await;
    let Err(error) = result else {
        panic!("expected missing PHP-FPM endpoint error");
    };

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn native_php_response_plan_strips_owned_and_hidden_headers() {
    let php = fluxheim_config::PhpConfig {
        enabled: true,
        hide_response_headers: vec!["x-powered-by".to_owned()],
        ..Default::default()
    };
    let plan = native_php_response_plan(
        b"Status: 201 Created\r\n\
              Content-Type: text/plain\r\n\
              Content-Length: 999\r\n\
              Connection: x-internal\r\n\
              X-Internal: secret\r\n\
              X-Powered-By: php\r\n\
              X-Accel-Expires: 60\r\n\
              \r\n\
              hello",
        &php,
        "GET",
    )
    .unwrap();

    assert_eq!(plan.intercept_status, None);
    assert_eq!(plan.response.status(), 201);
    assert_eq!(plan.response.content_length(), Some(5));
    assert_eq!(plan.response.body(), b"hello");
    assert!(plan.response.headers().iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value == "text/plain"
    }));
    for stripped in [
        "content-length",
        "connection",
        "x-internal",
        "x-powered-by",
        "x-accel-expires",
    ] {
        assert!(
            !plan
                .response
                .headers()
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(stripped)),
            "{stripped} should be stripped"
        );
    }
}

#[test]
fn php_rejects_interim_status_and_never_advertises_discarded_body() {
    let php = fluxheim_config::PhpConfig {
        enabled: true,
        ..Default::default()
    };
    for status in [103, 204, 205, 304] {
        let wire = format!("Status: {status} test\r\nContent-Type: text/plain\r\n\r\nignored");
        let plan = native_php_response_plan(wire.as_bytes(), &php, "GET");
        if status == 103 {
            assert!(plan.is_err());
            continue;
        }
        let response = plan.unwrap().response;
        assert!(response.body().is_empty());
        assert_eq!(response.content_length(), None);
    }
}

#[test]
fn native_php_response_plan_keeps_head_length_without_body() {
    let plan = native_php_response_plan(
        b"Content-Type: text/plain\r\n\r\nhello",
        &fluxheim_config::PhpConfig {
            enabled: true,
            ..Default::default()
        },
        "HEAD",
    )
    .unwrap();

    assert_eq!(plan.response.status(), 200);
    assert_eq!(plan.response.content_length(), Some(5));
    assert!(plan.response.body().is_empty());
}

#[test]
fn native_php_response_plan_marks_intercepted_statuses() {
    let php = fluxheim_config::PhpConfig {
        enabled: true,
        intercept_error_statuses: vec![404],
        ..Default::default()
    };
    let plan =
        native_php_response_plan(b"Status: 404 Not Found\r\n\r\nmissing", &php, "GET").unwrap();

    assert_eq!(plan.intercept_status, Some(404));
    assert_eq!(plan.response.status(), 404);
}
