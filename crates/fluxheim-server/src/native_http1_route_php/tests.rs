use super::*;
use std::path::Path;

#[tokio::test]
async fn php_fallback_handle_uses_pre_resolved_script_result() {
    let root = tempfile::TempDir::new().expect("create php root");
    let script = root.path().join("index.php");
    std::fs::write(&script, b"<?php echo 'ok';").expect("write php script");
    let php = test_php_route(root.path());
    let request = NativeHttp1Request {
        method: "GET".to_owned(),
        peer_addr: None,
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: false,
        tls_identity: None,
        geo_context: None,
        target: "/index.php".to_owned(),
        version: fluxheim_protocol::Http1Version::Http11,
        headers: vec![("host".to_owned(), "test.local".to_owned())],
        body: crate::NativeHttp1RequestBody::empty(),
        trailers: Vec::new(),
    };

    let response = php
        .handle(
            request,
            ("/index.php", None),
            Some(Ok(NativePhpScriptResolve::Forbidden)),
        )
        .await;

    assert_eq!(response.status(), 403);
}

#[cfg(unix)]
#[test]
fn php_fallback_forbids_locked_assets_and_defers_readable_assets_to_static() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::TempDir::new().expect("create php root");
    std::fs::write(root.path().join("index.php"), b"<?php echo 'ok';").expect("write index script");
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).expect("create locked dir");
    std::fs::write(locked.join("asset.txt"), b"asset").expect("write static asset");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("lock dir");
    let php = test_php_route(root.path());

    let denied = locked.join("asset.txt").canonicalize().is_err();
    let resolved = php.resolve_for_fallback("/locked/asset.txt");

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("unlock dir");
    if denied {
        assert!(matches!(
            resolved,
            Some(Ok(NativePhpScriptResolve::Forbidden))
        ));
    } else {
        assert!(resolved.is_none());
    }
    assert!(php.resolve_for_fallback("/locked/asset.txt").is_none());
}

#[cfg(unix)]
#[test]
fn php_fallback_forbids_locked_scripts_and_resolves_unlocked_scripts() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::TempDir::new().expect("create php root");
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).expect("create locked dir");
    std::fs::write(locked.join("secret.php"), b"<?php echo 'secret';").expect("write php script");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("lock dir");
    let php = test_php_route(root.path());

    let denied = locked.join("secret.php").canonicalize().is_err();
    let resolved = php.resolve_for_fallback("/locked/secret.php");

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("unlock dir");
    if denied {
        assert!(matches!(
            resolved,
            Some(Ok(NativePhpScriptResolve::Forbidden))
        ));
    } else {
        assert!(matches!(
            resolved,
            Some(Ok(NativePhpScriptResolve::Execute(_)))
        ));
    }
    assert!(matches!(
        php.resolve_for_fallback("/locked/secret.php"),
        Some(Ok(NativePhpScriptResolve::Execute(_)))
    ));
}

pub(super) fn test_php_route(root: &Path) -> NativePhpFpmRoute {
    let files = NativeHttp1StaticWeb::from_config(&fluxheim_config::WebConfig {
        root: Some(root.to_path_buf()),
        index_files: vec!["index.php".to_owned()],
        deny_dotfiles: true,
        public_extensions: None,
        directory_listing: fluxheim_config::DirectoryListingConfig::default(),
        cache_control: "private, no-store".to_owned(),
        expires: None,
    })
    .expect("build static resolver")
    .expect("static resolver enabled");
    NativePhpFpmRoute {
        config: fluxheim_config::PhpConfig {
            enabled: true,
            root: Some(root.to_path_buf()),
            ..Default::default()
        },
        root: root.to_path_buf(),
        fpm_root: root.to_path_buf(),
        files,
        error_pages: Vec::new(),
        cache: None,
        vhost_name: "test.local".to_owned(),
        _managed_fpm: None,
        pools: Vec::new(),
        next_endpoint: Arc::new(AtomicUsize::new(0)),
        in_flight: Arc::new(Semaphore::new(1)),
        spool_slots: Arc::new(Semaphore::new(1)),
    }
}
