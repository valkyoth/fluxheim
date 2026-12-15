use super::*;

#[tokio::test]
async fn static_directory_filtered_overflow_has_no_partial_http2_listing() {
    use crate::{NativeHttp2Handler, NativeHttp2Request, NativeHttp2RouteAdapter};
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    let dir = root.path();
    fs::write(dir.join("visible"), b"").unwrap();
    for index in 0..4096 {
        fs::write(dir.join(format!(".hidden-{index}")), b"").unwrap();
    }
    let web = NativeHttp1StaticWeb::from_config(&fluxheim_config::WebConfig {
        root: Some(dir.to_path_buf()),
        directory_listing: fluxheim_config::DirectoryListingConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web("/", vec![], web.clone());
    let router = NativeHttp1RouteProxy::new(vec![route], None);
    let adapter = NativeHttp2RouteAdapter::new(Arc::new(router), None, Default::default());
    for method in [http::Method::GET, http::Method::HEAD] {
        let response = adapter
            .handle(NativeHttp2Request {
                method,
                uri: "https://other.test/".parse().unwrap(),
                headers: Default::default(),
                body: Default::default(),
                trailers: None,
            })
            .await;
        assert_eq!(response.status, 500);
        assert_eq!(response.headers["cache-control"], "private, no-store");
        assert!(response.body.len() < 64);
    }
    let mut request = crate::native_http1_client_tests::request();
    request.target = "/".to_owned();
    assert_eq!(web.handle(&request, "/").status(), 500);
    fs::remove_file(dir.join(".hidden-0")).unwrap();
    std::thread::scope(|scope| {
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let other = barrier.clone();
        scope.spawn(move || {
            other.wait();
            for _ in 0..16 {
                fs::write(dir.join(".changing"), b"").unwrap();
                fs::remove_file(dir.join(".changing")).unwrap();
            }
        });
        barrier.wait();
        let response = web.handle(&request, "/");
        match response.status() {
            200 => {
                let page = std::str::from_utf8(response.body()).unwrap();
                assert!(page.contains("visible</a>"));
                assert!(!page.contains(".hidden"));
                assert!(page.ends_with("</html>"));
            }
            500 => assert!(response.body().len() < 64),
            status => panic!("unexpected listing status {status}"),
        }
    });
    assert_eq!(web.handle(&request, "/").status(), 200);
}

#[tokio::test]
async fn static_web_conditions_and_ranges_cannot_consume_or_replace_full_cache_hits() {
    let _fixture = static_fixture_slot().await;
    use crate::{NativeHttp2Handler, NativeHttp2Request, NativeHttp2RouteAdapter};
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.png"), b"0123456789").unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/static/",
        vec![],
        native_static_web_with_cache(root.path()),
    )
    .with_strip_prefix("/static/");
    let router = NativeHttp1RouteProxy::new(vec![route], None);
    let proxy = route_proxy_listener(router.clone()).await;
    let adapter = NativeHttp2RouteAdapter::new(Arc::new(router), None, Default::default());
    let path = "/static/asset.png";
    let first = downstream_get(proxy, path).await;
    assert_eq!(
        response_header(&first, "x-fluxheim-cache").as_deref(),
        Some("MISS")
    );
    let tag = response_header(&first, "etag").unwrap();
    let modified = response_header(&first, "last-modified").unwrap();
    for (method, headers, status, content) in [
        (
            "GET",
            vec![
                ("if-none-match", tag.as_str()),
                ("cache-control", "no-cache"),
            ],
            304,
            "",
        ),
        (
            "GET",
            vec![("if-none-match", "\"a,b\""), ("if-none-match", &tag)],
            304,
            "",
        ),
        (
            "GET",
            vec![("if-match", "\"missing\""), ("if-none-match", &tag)],
            412,
            "",
        ),
        (
            "GET",
            vec![
                ("if-match", "*"),
                ("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT"),
            ],
            200,
            "0123456789",
        ),
        (
            "GET",
            vec![
                ("if-none-match", "\"other\""),
                ("if-modified-since", &modified),
            ],
            200,
            "0123456789",
        ),
        (
            "GET",
            vec![
                ("if-modified-since", &modified),
                ("if-modified-since", &modified),
            ],
            200,
            "0123456789",
        ),
        ("GET", vec![("range", "bytes=1-3")], 206, "123"),
        (
            "GET",
            vec![("range", "bytes=0-1"), ("range", "bytes=3-5")],
            200,
            "0123456789",
        ),
        (
            "GET",
            vec![
                ("range", "bytes=1-3"),
                ("if-range", &modified),
                ("if-range", &modified),
            ],
            200,
            "0123456789",
        ),
        ("GET", vec![("range", "items=1-2")], 200, "0123456789"),
        ("HEAD", vec![("range", "bytes=1-3")], 200, ""),
    ] {
        let mut h1 =
            format!("{method} {path} HTTP/1.1\r\nHost: route.test\r\nConnection: close\r\n");
        let mut h2 = http::HeaderMap::new();
        for (name, value) in headers {
            h1.push_str(&format!("{name}: {value}\r\n"));
            h2.append(name, value.parse().unwrap());
        }
        let response = downstream_request(proxy, &format!("{h1}\r\n")).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{h1}: {response}"
        );
        assert_eq!(response.split_once("\r\n\r\n").unwrap().1, content);
        let response = adapter
            .handle(NativeHttp2Request {
                method: method.parse().unwrap(),
                uri: format!("https://route.test{path}").parse().unwrap(),
                headers: h2,
                body: Default::default(),
                trailers: None,
            })
            .await;
        assert_eq!(response.status.as_u16(), status);
        if method == "HEAD" {
            assert_eq!(response.headers["content-length"], "10");
            assert!(!response.headers.contains_key("content-range"));
        }
        assert_eq!(response.body.as_ref(), content.as_bytes());
    }
    let final_hit = downstream_get(proxy, path).await;
    assert_eq!(
        response_header(&final_hit, "x-fluxheim-cache").as_deref(),
        Some("HIT")
    );
    assert!(final_hit.ends_with("0123456789"));
}

#[tokio::test]
async fn static_directory_redirect_uses_the_public_target_on_both_protocols() {
    let _fixture = static_fixture_slot().await;
    use crate::{NativeHttp2Handler, NativeHttp2Request, NativeHttp2RouteAdapter};
    let root = TempDir::new().unwrap();
    fs::create_dir(root.path().join("docs")).unwrap();
    fs::write(root.path().join("docs/index.html"), b"index").unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/files",
        vec![],
        native_static_web(root.path()),
    )
    .with_strip_prefix("/files");
    let router = NativeHttp1RouteProxy::new(vec![route], None);
    let proxy = route_proxy_listener(router.clone()).await;
    for method in ["GET", "HEAD"] {
        let request = format!(
            "{method} /files/d%6Fcs?q=one%20two HTTP/1.1\r\nHost: other.test\r\nX-Forwarded-Host: other.test\r\nConnection: close\r\n\r\n"
        );
        let response = downstream_request(proxy, &request).await;
        assert!(response.starts_with("HTTP/1.1 308 "));
        assert_eq!(
            response_header(&response, "location").as_deref(),
            Some("/files/d%6Fcs/?q=one%20two")
        );
        assert!(response.ends_with("\r\n\r\n"));
    }
    let adapter = NativeHttp2RouteAdapter::new(Arc::new(router), None, Default::default());
    let response = adapter
        .handle(NativeHttp2Request {
            method: http::Method::GET,
            uri: "https://other.test/files/docs?x=1".parse().unwrap(),
            headers: Default::default(),
            body: Default::default(),
            trailers: None,
        })
        .await;
    assert_eq!(response.status, 308);
    assert_eq!(response.headers["location"], "/files/docs/?x=1");
    assert_eq!(
        downstream_get(proxy, "/files/docs/")
            .await
            .split("\r\n\r\n")
            .nth(1),
        Some("index")
    );
}

#[tokio::test]
async fn static_directory_rejects_ambiguous_network_paths_without_redirecting() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    fs::create_dir(root.path().join("other.test")).unwrap();
    fs::write(root.path().join("other.test/index.html"), b"index").unwrap();
    let route =
        NativeHttp1RouteProxyRoute::prefix_static_web("/", vec![], native_static_web(root.path()));
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;
    for target in [
        "//other.test",
        "/%2Fother.test",
        "/.//other.test",
        "/%5Cother.test",
    ] {
        let response = downstream_get(proxy, target).await;
        assert!(
            response_header(&response, "location").is_none(),
            "{target}: {response}"
        );
        assert!(!response.starts_with("HTTP/1.1 200 "));
    }
}
