use std::fs;

use tempfile::TempDir;

use crate::native_http1_php::NativePhpScriptResolve;
use crate::native_http1_route_static_web_tests::native_static_web;

fn php_config() -> fluxheim_config::PhpConfig {
    fluxheim_config::PhpConfig {
        enabled: true,
        path_info: fluxheim_config::PhpPathInfoMode::Split,
        ..Default::default()
    }
}

#[test]
fn native_static_web_resolves_explicit_php_script_for_native_adapter() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
    // In a split-user deployment only PHP-FPM needs read access to code.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            root.path().join("index.php"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
    }
    let web = native_static_web(root.path());

    let resolution = web
        .resolve_php_script(&php_config(), "/index.php/user", false)
        .unwrap();

    let NativePhpScriptResolve::Execute(resolution) = resolution else {
        panic!("expected executable PHP script");
    };
    assert_eq!(
        resolution.local_path,
        root.path().join("index.php").canonicalize().unwrap()
    );
    assert_eq!(resolution.script_name, "/index.php");
    assert_eq!(resolution.path_info, "/user");

    root.close().unwrap();
}

#[cfg(unix)]
#[test]
fn php_denied_path_does_not_fall_through_to_front_controller() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("index.php"), b"fixture").unwrap();
    std::os::unix::fs::symlink("loop", root.path().join("loop")).unwrap();
    let web = native_static_web(root.path());
    for path in ["/loop", "/loop/test.php"] {
        assert_eq!(
            web.resolve_php_script(&php_config(), path, false).unwrap(),
            NativePhpScriptResolve::Forbidden
        );
    }
}

#[test]
fn php_unresolvable_components_follow_the_configured_missing_path_policy() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("index.php"), b"fixture").unwrap();
    fs::write(root.path().join("asset.txt"), b"file").unwrap();
    let web = native_static_web(root.path());
    let mut php = php_config();
    for path in [
        "/asset.txt/b.php".to_owned(),
        format!("/{}.php", "a".repeat(300)),
    ] {
        assert_eq!(
            web.resolve_php_script(&php, &path, false).unwrap(),
            NativePhpScriptResolve::NotFound
        );
    }
    let long = format!("/{}", "a".repeat(300));
    for path in ["/asset.txt/child", &long] {
        let result = web.resolve_php_script(&php, path, false).unwrap();
        assert!(
            matches!(result, NativePhpScriptResolve::Execute(script) if script.script_name == "/index.php")
        );
    }
    php.try_files = fluxheim_config::PhpTryFilesMode::Strict;
    assert_eq!(
        web.resolve_php_script(&php, &long, false).unwrap(),
        NativePhpScriptResolve::NotFound
    );
}

#[test]
fn native_static_web_php_front_controller_uses_index_when_missing_path() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
    let web = native_static_web(root.path());

    let resolution = web
        .resolve_php_script(&php_config(), "/missing/page", false)
        .unwrap();

    let NativePhpScriptResolve::Execute(resolution) = resolution else {
        panic!("expected front-controller PHP script");
    };
    assert_eq!(
        resolution.local_path,
        root.path().join("index.php").canonicalize().unwrap()
    );
    assert_eq!(resolution.script_name, "/index.php");
    assert!(resolution.path_info.is_empty());

    root.close().unwrap();
}

#[test]
fn native_static_web_php_resolver_declines_existing_static_when_configured() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.txt"), b"static").unwrap();
    fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
    let web = native_static_web(root.path());

    let resolution = web
        .resolve_php_script(&php_config(), "/asset.txt", true)
        .unwrap();

    assert_eq!(resolution, NativePhpScriptResolve::Decline);

    root.close().unwrap();
}

#[test]
fn native_static_web_php_resolver_rejects_denied_prefix() {
    let root = TempDir::new().unwrap();
    fs::create_dir(root.path().join("admin")).unwrap();
    fs::write(root.path().join("admin/index.php"), b"<?php echo 'no';").unwrap();
    let web = native_static_web(root.path());
    let php = fluxheim_config::PhpConfig {
        enabled: true,
        deny_path_prefixes: vec!["/admin".to_owned()],
        ..php_config()
    };

    let resolution = web
        .resolve_php_script(&php, "/admin/index.php", false)
        .unwrap();

    assert_eq!(resolution, NativePhpScriptResolve::Forbidden);

    root.close().unwrap();
}

#[test]
fn native_static_web_php_resolver_rejects_windows_namespace_aliases() {
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
    let web = native_static_web(root.path());

    for request_path in [
        "/index.php:payload.php",
        "/index.php%3Apayload.php",
        "/index.php/COM1.txt",
        "/index.php/file%2E",
        "/index.php/file%20",
    ] {
        let resolution = web
            .resolve_php_script(&php_config(), request_path, false)
            .unwrap();
        assert_eq!(
            resolution,
            NativePhpScriptResolve::Forbidden,
            "unsafe PHP namespace request was not rejected: {request_path}"
        );
    }

    root.close().unwrap();
}
