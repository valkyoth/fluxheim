//! Keep the warning counter isolated from other tests' process-wide logging.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use fluxheim_server::{NativeHttp1Request, NativeHttp1StaticWeb};

static WARNINGS: AtomicUsize = AtomicUsize::new(0);
struct Warnings;

impl log::Log for Warnings {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        meta.target() == "fluxheim::native_http1" && meta.level() == log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            WARNINGS.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn flush(&self) {}
}

#[tokio::test]
async fn denied_static_paths_are_forbidden_with_bounded_warnings() {
    log::set_logger(&Warnings).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("unreadable");
    let dir = root.path().join("locked");
    fs::write(&file, b"private").unwrap();
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("child"), b"private").unwrap();
    symlink("loop", root.path().join("loop")).unwrap();
    let web = NativeHttp1StaticWeb::from_config(&fluxheim_config::WebConfig {
        root: Some(root.path().to_owned()),
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    // Privileged runners may be able to read mode-000 fixtures.
    let mut paths = vec!["/loop"];
    if fs::File::open(&file).is_err() {
        paths.push("/unreadable");
    }
    if dir.join("child").canonicalize().is_err() {
        paths.push("/locked/child");
    }
    let mut request = NativeHttp1Request {
        method: "GET".into(),
        target: String::new(),
        version: fluxheim_protocol::Http1Version::Http11,
        headers: vec![],
        body: Default::default(),
        trailers: vec![],
        peer_addr: None,
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: false,
        tls_identity: None,
        geo_context: None,
    };
    let start = Instant::now();
    for path in paths {
        request.target = path.into();
        for response in [
            web.handle(&request, path),
            web.handle_async(&request, path).await,
        ] {
            assert_eq!(response.status(), 403, "{path}");
            assert_eq!(response.body(), b"forbidden\n");
        }
    }
    assert!(
        (1..=1 + start.elapsed().as_secs()).contains(&(WARNINGS.load(Ordering::Relaxed) as u64))
    );
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    request.target = "/locked/child".into();
    assert_eq!(web.handle(&request, &request.target).status(), 200);
}
