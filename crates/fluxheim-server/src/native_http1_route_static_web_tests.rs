use std::fs;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{
    DownstreamHttp1Policy, NativeHttp1RouteProxy, NativeHttp1RouteProxyRoute, NativeHttp1StaticWeb,
    serve_native_http1_listener,
};

// Concurrent fixtures share eight production static-work permits. Keep capacity
// tests independent of the Rust harness's machine-dependent thread count.
pub(crate) async fn static_fixture_slot() -> tokio::sync::SemaphorePermit<'static> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    SLOTS.acquire().await.unwrap()
}

pub(crate) async fn route_proxy_listener(
    route_proxy: NativeHttp1RouteProxy,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        serve_native_http1_listener(
            listener,
            DownstreamHttp1Policy::default(),
            Arc::new(route_proxy),
            async {
                let _ = shutdown_rx.await;
            },
        )
        .await
        .unwrap();
    });
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = shutdown_tx.send(());
    });
    addr
}

pub(crate) async fn downstream_get(proxy: std::net::SocketAddr, path: &str) -> String {
    downstream_request(
        proxy,
        &format!("GET {path} HTTP/1.1\r\nHost: route.test\r\nConnection: close\r\n\r\n"),
    )
    .await
}

async fn downstream_post(proxy: std::net::SocketAddr, path: &str) -> String {
    downstream_request(
        proxy,
        &format!("POST {path} HTTP/1.1\r\nHost: route.test\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
    )
    .await
}

pub(crate) async fn downstream_request(proxy: std::net::SocketAddr, request: &str) -> String {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

pub(crate) fn response_header(response: &str, name: &str) -> Option<String> {
    response.lines().find_map(|line| {
        let (header_name, value) = line.split_once(':')?;
        header_name
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

pub(crate) fn native_static_web(root: &std::path::Path) -> NativeHttp1StaticWeb {
    NativeHttp1StaticWeb::from_config(&fluxheim_config::WebConfig {
        root: Some(root.to_path_buf()),
        cache_control: "public, max-age=120".to_owned(),
        ..Default::default()
    })
    .unwrap()
    .unwrap()
}

pub(crate) fn native_static_web_with_cache(root: &std::path::Path) -> NativeHttp1StaticWeb {
    NativeHttp1StaticWeb::from_config_with_cache(
        &fluxheim_config::WebConfig {
            root: Some(root.to_path_buf()),
            cache_control: "public, max-age=120".to_owned(),
            ..Default::default()
        },
        Some(&fluxheim_config::CacheConfig {
            enabled: true,
            local_static: true,
            status_header: Some("x-fluxheim-cache".to_owned()),
            status_reason_header: Some("x-fluxheim-cache-reason".to_owned()),
            memory: fluxheim_config::CacheMemoryConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        }),
    )
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn native_route_proxy_serves_static_web_file() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.txt"), b"native-static\n").unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/static/",
        vec!["GET".to_owned(), "HEAD".to_owned()],
        native_static_web(root.path()),
    )
    .with_strip_prefix("/static/");
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_get(proxy, "/static/asset.txt").await;

    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response_header(&response, "content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        response_header(&response, "cache-control").as_deref(),
        Some("public, max-age=120")
    );
    assert!(response_header(&response, "etag").is_some());
    assert!(response.ends_with("native-static\n"));

    root.close().unwrap();
}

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

#[tokio::test]
async fn native_route_proxy_caches_static_web_file_in_memory() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.png"), b"native-static-png\n").unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/static/",
        vec!["GET".to_owned()],
        native_static_web_with_cache(root.path()),
    )
    .with_strip_prefix("/static/");
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let first = downstream_get(proxy, "/static/asset.png").await;
    let second = downstream_get(proxy, "/static/asset.png").await;

    assert!(first.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response_header(&first, "x-fluxheim-cache").as_deref(),
        Some("MISS")
    );
    assert!(first.ends_with("native-static-png\n"));
    assert!(second.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response_header(&second, "x-fluxheim-cache").as_deref(),
        Some("HIT")
    );
    assert!(second.ends_with("native-static-png\n"));

    root.close().unwrap();
}

#[tokio::test]
async fn native_route_proxy_caches_vhost_static_web_file_in_memory() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.png"), b"native-vhost-static-png\n").unwrap();
    let vhost = fluxheim_config::VhostConfig {
        name: "route.test".to_owned(),
        hosts: vec!["route.test".to_owned()],
        max_request_body_bytes: None,
        access: Default::default(),
        rate_limit: Default::default(),
        concurrency: Default::default(),
        tls: Default::default(),
        acme_challenge: Default::default(),
        redirect: Default::default(),
        proxy: fluxheim_config::ProxyConfig::disabled(),
        cache: fluxheim_config::CacheConfig {
            enabled: true,
            local_static: true,
            status_header: Some("x-fluxheim-cache".to_owned()),
            status_reason_header: Some("x-fluxheim-cache-reason".to_owned()),
            memory: fluxheim_config::CacheMemoryConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
        compression: None,
        headers: Default::default(),
        php: Default::default(),
        web: fluxheim_config::WebConfig {
            root: Some(root.path().to_path_buf()),
            cache_control: "public, max-age=120".to_owned(),
            ..Default::default()
        },
        routes: Vec::new(),
    };
    let route_proxy = NativeHttp1RouteProxy::from_vhost_config(
        &vhost,
        &fluxheim_config::HeaderPolicyConfig::default(),
        None,
        DownstreamHttp1Policy::default(),
        0,
    )
    .unwrap();
    let proxy = route_proxy_listener(route_proxy).await;

    let first = downstream_get(proxy, "/asset.png").await;
    let second = downstream_get(proxy, "/asset.png").await;

    assert!(first.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response_header(&first, "x-fluxheim-cache").as_deref(),
        Some("MISS")
    );
    assert!(first.ends_with("native-vhost-static-png\n"));
    assert!(second.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response_header(&second, "x-fluxheim-cache").as_deref(),
        Some("HIT")
    );
    assert!(second.ends_with("native-vhost-static-png\n"));

    root.close().unwrap();
}

#[tokio::test]
async fn native_route_proxy_fallback_static_web_rejects_double_encoded_traversal() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    let vhost = fluxheim_config::VhostConfig {
        name: "route.test".to_owned(),
        hosts: vec!["route.test".to_owned()],
        max_request_body_bytes: None,
        access: Default::default(),
        rate_limit: Default::default(),
        concurrency: Default::default(),
        tls: Default::default(),
        acme_challenge: Default::default(),
        redirect: Default::default(),
        proxy: fluxheim_config::ProxyConfig::disabled(),
        cache: Default::default(),
        compression: None,
        headers: Default::default(),
        php: Default::default(),
        web: fluxheim_config::WebConfig {
            root: Some(root.path().to_path_buf()),
            ..Default::default()
        },
        routes: Vec::new(),
    };
    let route_proxy = NativeHttp1RouteProxy::from_vhost_config(
        &vhost,
        &fluxheim_config::HeaderPolicyConfig::default(),
        None,
        DownstreamHttp1Policy::default(),
        0,
    )
    .unwrap();
    let proxy = route_proxy_listener(route_proxy).await;

    let response = downstream_get(proxy, "/%252e%252e/secret.txt").await;

    assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(response.ends_with("forbidden\n"));

    root.close().unwrap();
}

#[tokio::test]
async fn native_route_proxy_serves_static_web_range() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.txt"), b"abcdef").unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/files/",
        Vec::new(),
        native_static_web(root.path()),
    )
    .with_strip_prefix("/files/");
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_request(
        proxy,
        "GET /files/asset.txt HTTP/1.1\r\nHost: route.test\r\nRange: bytes=1-3\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 206 Partial Content\r\n"));
    assert_eq!(
        response_header(&response, "content-range").as_deref(),
        Some("bytes 1-3/6")
    );
    assert!(response.ends_with("bcd"));

    root.close().unwrap();
}

#[tokio::test]
async fn native_route_proxy_static_web_rejects_non_get_head_method() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    fs::write(root.path().join("asset.txt"), b"native-static\n").unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/files/",
        Vec::new(),
        native_static_web(root.path()),
    )
    .with_strip_prefix("/files/");
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_post(proxy, "/files/asset.txt").await;

    assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    assert_eq!(
        response_header(&response, "allow").as_deref(),
        Some("GET, HEAD")
    );
    assert!(response.ends_with("method not allowed\n"));

    root.close().unwrap();
}

#[tokio::test]
async fn native_route_proxy_static_web_rejects_traversal() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/files/",
        Vec::new(),
        native_static_web(root.path()),
    )
    .with_strip_prefix("/files/");
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_get(proxy, "/files/%2e%2e/secret.txt").await;

    assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(response.ends_with("bad request\n"));

    root.close().unwrap();
}

#[tokio::test]
async fn native_route_proxy_static_web_rejects_double_encoded_traversal() {
    let _fixture = static_fixture_slot().await;
    let root = TempDir::new().unwrap();
    let route = NativeHttp1RouteProxyRoute::prefix_static_web(
        "/files/",
        Vec::new(),
        native_static_web(root.path()),
    )
    .with_strip_prefix("/files/");
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_get(proxy, "/files/%252e%252e/secret.txt").await;

    assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(response.ends_with("bad request\n"));

    root.close().unwrap();
}

#[test]
fn native_route_proxy_builds_static_web_route_from_config_without_proxy() {
    let root = TempDir::new().unwrap();
    let route = fluxheim_config::RouteConfig {
        name: "web".to_owned(),
        path_exact: None,
        path_prefix: Some("/static/".to_owned()),
        path_regex: None,
        methods: Vec::new(),
        fallback: false,
        https_redirect_exempt: false,
        strip_prefix: Some("/static/".to_owned()),
        rewrite_prefix: None,
        rewrite_template: None,
        max_request_body_bytes: None,
        access: Default::default(),
        rate_limit: Default::default(),
        concurrency: Default::default(),
        grpc: Default::default(),
        redirect: None,
        proxy: None,
        web: Some(fluxheim_config::WebConfig {
            root: Some(root.path().to_path_buf()),
            ..Default::default()
        }),
        php: None,
        cache: None,
        compression: None,
        headers: Default::default(),
    };

    let route = NativeHttp1RouteProxyRoute::from_config(&route, None).unwrap();

    assert!(route.is_static_web());
    assert!(route.proxy().is_none());

    root.close().unwrap();
}

#[test]
fn native_route_proxy_builds_static_web_route_from_config_with_memory_cache() {
    let root = TempDir::new().unwrap();
    let route = fluxheim_config::RouteConfig {
        name: "web-cache".to_owned(),
        path_exact: None,
        path_prefix: Some("/static/".to_owned()),
        path_regex: None,
        methods: Vec::new(),
        fallback: false,
        https_redirect_exempt: false,
        strip_prefix: Some("/static/".to_owned()),
        rewrite_prefix: None,
        rewrite_template: None,
        max_request_body_bytes: None,
        access: Default::default(),
        rate_limit: Default::default(),
        concurrency: Default::default(),
        grpc: Default::default(),
        redirect: None,
        proxy: None,
        web: Some(fluxheim_config::WebConfig {
            root: Some(root.path().to_path_buf()),
            ..Default::default()
        }),
        php: None,
        cache: Some(fluxheim_config::CacheConfig {
            enabled: true,
            local_static: true,
            memory: fluxheim_config::CacheMemoryConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        compression: None,
        headers: Default::default(),
    };

    let route = NativeHttp1RouteProxyRoute::from_config(&route, None).unwrap();

    assert!(route.is_static_web());
    assert!(route.proxy().is_none());

    root.close().unwrap();
}
