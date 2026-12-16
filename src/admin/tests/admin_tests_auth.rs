use super::*;
#[test]
fn rejects_unknown_paths_and_methods() {
    assert_eq!(
        app()
            .handle("GET", "/missing", None, &auth_headers())
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app()
            .handle("POST", "/_fluxheim/status", None, &auth_headers())
            .status,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[test]
fn bearer_token_comparison_checks_full_string() {
    let token = AdminToken::new("secret-token", false);
    assert!(authorized(Some("Bearer secret-token"), &token));
    assert!(!authorized(Some("Bearer secret"), &token));
    assert!(!authorized(Some("Bearer secret-token-extra"), &token));
    assert!(!constant_time_eq(b"secret", &token));
    assert!(!authorized(
        Some(&format!(
            "Bearer {}",
            "a".repeat(super::super::MAX_ADMIN_TOKEN_BYTES + 1)
        )),
        &token
    ));
}

#[test]
fn certificate_fingerprint_comparison_uses_exact_length_match() {
    let fingerprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let values = vec![fingerprint.to_owned()];

    assert!(admin_fingerprint_list_contains(&values, fingerprint));
    assert!(!admin_fingerprint_list_contains(
        &values,
        &fingerprint[..63]
    ));
    assert!(!admin_fingerprint_list_contains(
        &values,
        &format!("{fingerprint}a")
    ));
}

#[test]
fn admin_client_certificate_policy_requires_trusted_fingerprint_header() {
    let app = app_with_config(Config {
        admin: AdminConfig {
            client_certificate: AdminClientCertificateConfig {
                required: true,
                allow_sha256: vec![
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                ],
                ..AdminClientCertificateConfig::default()
            },
            ..AdminConfig::default()
        },
        ..Config::default()
    });

    assert_eq!(
        app.handle("GET", "/_fluxheim/status", None, &auth_headers())
            .status,
        StatusCode::FORBIDDEN
    );

    let mut headers = auth_headers();
    headers.insert(
        "x-client-cert-sha256",
        HeaderValue::from_static(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
    );
    assert_eq!(
        app.handle("GET", "/_fluxheim/status", None, &headers)
            .status,
        StatusCode::OK
    );
}

#[test]
fn admin_client_certificate_policy_denies_blocked_fingerprint() {
    let capture = fluxheim_observability::event_test_support::Capture::start();
    let app = app_with_config(Config {
        admin: AdminConfig {
            client_certificate: AdminClientCertificateConfig {
                deny_sha256: vec![
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                ],
                ..AdminClientCertificateConfig::default()
            },
            ..AdminConfig::default()
        },
        ..Config::default()
    });

    let mut headers = auth_headers();
    headers.insert(
        "x-client-cert-sha256",
        HeaderValue::from_static(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
    );

    assert_eq!(
        app.handle("GET", "/_fluxheim/status", None, &headers)
            .status,
        StatusCode::FORBIDDEN
    );
    capture.assert_reason("authorization_rejected", 1);
}

#[test]
fn admin_token_file_must_be_regular_file() {
    let dir = TestDir::new("admin-token-directory");
    let token_dir = dir.path.join("admin-token-dir");
    std::fs::create_dir(&token_dir).unwrap();

    let error = read_secret_file(&token_dir).unwrap_err();

    assert!(error.downcast_ref::<std::io::Error>().is_some());
}

#[cfg(unix)]
#[test]
fn admin_token_file_must_not_be_symlink() {
    let dir = TestDir::new("admin-token-symlink");
    let token_file = dir.path.join("admin-token");
    let token_link = dir.path.join("admin-token-link");
    write_private(&token_file, b"secret-token\n");
    std::os::unix::fs::symlink(&token_file, &token_link).unwrap();

    let error = read_secret_file(&token_link).unwrap_err();

    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[cfg(unix)]
#[test]
fn admin_token_file_must_not_be_below_symlinked_directory() {
    let dir = TestDir::new("admin-token-parent-symlink");
    let real_dir = dir.path.join("real");
    let linked_dir = dir.path.join("linked");
    std::fs::create_dir(&real_dir).unwrap();
    write_private(&real_dir.join("admin-token"), b"secret-token\n");
    std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();

    let error = read_secret_file(&linked_dir.join("admin-token")).unwrap_err();

    assert!(error.downcast_ref::<std::io::Error>().is_some());
    assert!(read_secret_file(&real_dir.join("admin-token")).is_ok());
}

#[cfg(unix)]
#[test]
fn admin_token_file_must_not_be_below_world_writable_directory() {
    let token_file =
        unique_world_writable_child("admin-token-world-writable-parent", "admin-token");
    write_private(&token_file, b"secret-token\n");

    let error = read_secret_file(&token_file).unwrap_err();

    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let _ = std::fs::remove_file(token_file);
}

#[cfg(unix)]
#[test]
fn admin_token_file_must_not_be_below_group_writable_directory() {
    let token_file =
        unique_group_writable_child("admin-token-group-writable-parent", "admin-token");
    write_private(&token_file, b"secret-token\n");

    let error = read_secret_file(&token_file).unwrap_err();

    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let _ = std::fs::remove_file(token_file);
}

#[test]
fn admin_token_file_has_size_limit() {
    let dir = TestDir::new("admin-token-large");
    let token_file = dir.path.join("admin-token");
    write_private(
        &token_file,
        &vec![b'a'; (MAX_ADMIN_TOKEN_FILE_BYTES + 1) as usize],
    );

    let error = read_secret_file(&token_file).unwrap_err();

    assert!(error.to_string().contains("is too large"));
}

#[test]
fn admin_token_read_is_bounded() {
    let dir = TestDir::new("admin-token-bounded-read");
    let token_file = dir.path.join("admin-token");
    std::fs::write(&token_file, b"123456789").unwrap();
    let file = std::fs::File::open(&token_file).unwrap();

    let error = read_bounded_secret_file(file, 8).unwrap_err();

    assert!(error.to_string().contains("exceeded 8 bytes"));
}

#[test]
fn control_token_contents_and_replacement_are_checked_on_each_load() {
    let dir = TestDir::new("control-reload");
    let path = dir.path.join("token");
    let config = AdminConfig {
        token_file: Some(path.clone()),
        ..Default::default()
    };
    let load = || super::super::load_admin_token(&config);
    assert!(load().is_err());
    write_private(&path, b"  value  \n");
    let previous = load().unwrap();
    assert_eq!(previous.as_str(), "value");
    std::fs::remove_file(&path).unwrap();
    write_private(&path, &vec![b'b'; MAX_ADMIN_TOKEN_FILE_BYTES as usize]);
    assert_eq!(load().unwrap().len(), MAX_ADMIN_TOKEN_FILE_BYTES as usize);
    assert_eq!(previous.as_str(), "value");
    for invalid in [b"".as_slice(), b"  \t\n", b"private-canary\xff"] {
        std::fs::remove_file(&path).unwrap();
        write_private(&path, invalid);
        let error = load().unwrap_err().to_string();
        assert!(!error.contains("private-canary"));
        assert_eq!(std::fs::read(&path).unwrap(), invalid);
    }
}

#[cfg(unix)]
#[test]
fn control_token_rejects_non_private_file_without_repairing_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new("control-mode");
    let path = dir.path.join("token");
    write_private(&path, b"control-canary");
    for mode in [0o640, 0o644, 0o660, 0o601] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = read_secret_file(&path).unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(!err.to_string().contains("control-canary"));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            mode
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"control-canary");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(read_secret_file(&path).is_ok());
}

#[cfg(unix)]
#[test]
fn control_token_read_error_closes_handle_without_printing_input() {
    let dir = TestDir::new("control-read-error");
    let path = dir.path.join("token");
    write_private(&path, b"private-canary");
    let handle = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let error = read_bounded_secret_file(handle, 256).unwrap_err();
    assert!(!error.to_string().contains("private-canary"));
    assert_eq!(std::fs::read(&path).unwrap(), b"private-canary");
}
