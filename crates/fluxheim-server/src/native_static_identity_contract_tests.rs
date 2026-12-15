use crate::native_http1_client_tests::request;
use crate::native_http1_route_static_web_tests::native_static_web_with_cache;
use crate::native_http1_static_web::NativeStaticResolve;

fn asset_request() -> crate::NativeHttp1Request {
    let mut req = request();
    req.target = "/asset.png".to_owned();
    req
}

fn header<'a>(response: &'a crate::NativeHttp1Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[test]
fn replacement_after_resolution_keeps_the_original_handle() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let asset = root_path.join("asset.png");
    std::fs::write(&asset, b"old!").unwrap();
    let web = native_static_web_with_cache(&root_path);
    let NativeStaticResolve::Found(file) = web.resolve("/asset.png").unwrap() else {
        panic!("missing fixture");
    };
    let original = web.cached_file_response(&asset_request(), &file);
    assert_eq!(header(&original, "x-fluxheim-cache"), Some("MISS"));
    let replacement = root_path.join("replacement.txt");
    std::fs::write(&replacement, b"new!").unwrap();
    std::fs::rename(replacement, &asset).unwrap();
    let response = web.file_response(&asset_request(), &file);
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), b"old!");
    assert_eq!(header(&response, "etag"), header(&original, "etag"));
    let hit = web.cached_file_response(&asset_request(), &file);
    assert_eq!(header(&hit, "x-fluxheim-cache"), Some("HIT"));
    assert_eq!(hit.body(), b"old!");
    let mut range = asset_request();
    range.headers.push(("range".into(), "bytes=0-2".into()));
    assert_eq!(web.cached_file_response(&range, &file).body(), b"old");
    let mut conditional = asset_request();
    conditional.headers.push((
        "if-none-match".into(),
        header(&original, "etag").unwrap().into(),
    ));
    assert_eq!(web.cached_file_response(&conditional, &file).status(), 304);
    let mut head = asset_request();
    head.method = "HEAD".into();
    assert_eq!(
        header(&web.file_response(&head, &file), "etag"),
        header(&original, "etag")
    );
    let NativeStaticResolve::Found(current) = web.resolve("/asset.png").unwrap() else {
        panic!("replacement missing")
    };
    assert_ne!(file.cache_identity(), current.cache_identity());
    let fresh = web.cached_file_response(&asset_request(), &current);
    assert_eq!(fresh.body(), b"new!");
    assert_eq!(header(&fresh, "x-fluxheim-cache"), Some("MISS"));
}

#[test]
fn detectable_in_place_changes_are_not_served_even_on_cache_hits() {
    for changed in [b"new!".as_slice(), b"x", b"longer"] {
        let root = tempfile::tempdir().unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let asset = root_path.join("asset.png");
        std::fs::write(&asset, b"old!").unwrap();
        let web = native_static_web_with_cache(&root_path);
        let NativeStaticResolve::Found(file) = web.resolve("/asset.png").unwrap() else {
            panic!("missing fixture")
        };
        let original = web.cached_file_response(&asset_request(), &file);
        assert_eq!(header(&original, "x-fluxheim-cache"), Some("MISS"));
        std::fs::write(&asset, changed).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&asset)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(12345))
            .unwrap();
        for (method, field) in [
            ("GET", None),
            ("GET", Some(("range", "bytes=0-0"))),
            ("HEAD", None),
            (
                "GET",
                Some(("if-none-match", header(&original, "etag").unwrap())),
            ),
        ] {
            let mut req = asset_request();
            req.method = method.into();
            if let Some((name, value)) = field {
                req.headers.push((name.into(), value.into()));
            }
            assert_eq!(web.file_response(&req, &file).status(), 500);
            assert_eq!(web.cached_file_response(&req, &file).status(), 500);
        }
        let NativeStaticResolve::Found(next) = web.resolve("/asset.png").unwrap() else {
            panic!("changed fixture missing")
        };
        assert_eq!(
            web.cached_file_response(&asset_request(), &next).body(),
            changed
        );
    }
}

#[cfg(unix)]
#[test]
fn fifo_swap_at_open_does_not_wait_for_a_writer() {
    use rustix::fs::Mode;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let asset = dir.join("asset.png");
    #[cfg(target_os = "linux")]
    rustix::fs::mkfifoat(rustix::fs::CWD, &asset, Mode::RUSR | Mode::WUSR).unwrap();
    #[cfg(not(target_os = "linux"))]
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(&asset)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let path = asset.clone();
    let worker = std::thread::spawn(move || {
        let result = super::super::open_static_body_file(&dir, &path);
        tx.send(result.unwrap_err().kind()).unwrap();
    });
    let outcome = rx.recv_timeout(std::time::Duration::from_secs(3));
    if outcome.is_err() {
        let _ = rustix::fs::open(
            &asset,
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NONBLOCK,
            Mode::empty(),
        );
    }
    assert_eq!(outcome.unwrap(), std::io::ErrorKind::InvalidInput);
    worker.join().unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn static_responses_release_file_handles_and_worker_capacity() {
    let _fixture = crate::native_http1_route_static_web_tests::static_fixture_slot().await;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let asset = dir.join("asset.png");
    std::fs::write(&asset, b"example").unwrap();
    let web = native_static_web_with_cache(&dir);
    for _ in 0..32 {
        let response = web.handle_async(&asset_request(), "/asset.png").await;
        assert_eq!(response.body(), b"example");
        assert!(
            !std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter_map(|fd| std::fs::read_link(fd.path()).ok())
                .any(|target| target == asset)
        );
    }
}
