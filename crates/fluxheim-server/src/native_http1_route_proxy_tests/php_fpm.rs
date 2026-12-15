#[cfg(feature = "php-fpm")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "php-fpm")]
use tokio::net::{TcpListener, TcpStream};

#[cfg(feature = "php-fpm")]
use crate::{DownstreamHttp1Policy, NativeHttp1RouteProxy};
use crate::{
    NativeHttp1ProxyConfigError, NativeHttp1RouteProxyConfigError, NativeHttp1RouteProxyRoute,
};

use super::native_route_proxy_test_route;
#[cfg(feature = "php-fpm")]
use super::{downstream_get, native_route_proxy_test_vhost, response_header, route_proxy_listener};

#[cfg(feature = "php-fpm")]
pub(super) async fn fastcgi_responder(stdout: &'static [u8]) -> std::net::SocketAddr {
    capture_fastcgi(stdout).await.0
}

#[cfg(feature = "php-fpm")]
pub(super) async fn capture_fastcgi(
    stdout: &'static [u8],
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Receiver<(Vec<u8>, Vec<u8>)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sender, capture) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut params = Vec::new();
        let mut input = Vec::new();
        let mut request_id = 1_u16;
        let mut params_done = false;
        let mut stdin_done = false;
        while !(params_done && stdin_done) {
            let (record_type, id, content) = read_fastcgi_record(&mut stream).await;
            request_id = id;
            match record_type {
                4 if content.is_empty() => params_done = true,
                5 if content.is_empty() => stdin_done = true,
                4 if !sender.is_closed() => params.extend_from_slice(&content),
                5 if !sender.is_closed() => input.extend_from_slice(&content),
                _ => {}
            }
            assert!(params.len() <= 65536 && input.len() <= 1024 * 1024);
        }
        let _ = sender.send((params, input));
        write_fastcgi_record(&mut stream, 6, request_id, stdout)
            .await
            .unwrap();
        write_fastcgi_record(&mut stream, 6, request_id, b"")
            .await
            .unwrap();
        write_fastcgi_record(&mut stream, 3, request_id, &[0, 0, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        // Drain after half-close so unread FastCGI client records do not cause a TCP reset.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::copy(&mut stream.take(64 * 1024), &mut tokio::io::sink()),
        )
        .await;
    });
    (addr, capture)
}

#[cfg(feature = "php-fpm")]
pub(super) async fn read_fastcgi_record(stream: &mut TcpStream) -> (u8, u16, Vec<u8>) {
    let mut header = [0_u8; 8];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 1, "unexpected FastCGI version");
    let record_type = header[1];
    let request_id = u16::from_be_bytes([header[2], header[3]]);
    let content_len = u16::from_be_bytes([header[4], header[5]]) as usize;
    let padding_len = header[6] as usize;
    let mut content = vec![0_u8; content_len];
    if content_len > 0 {
        stream.read_exact(&mut content).await.unwrap();
    }
    if padding_len > 0 {
        let mut padding = vec![0_u8; padding_len];
        stream.read_exact(&mut padding).await.unwrap();
    }
    (record_type, request_id, content)
}

#[cfg(feature = "php-fpm")]
pub(super) async fn write_fastcgi_record(
    stream: &mut TcpStream,
    record_type: u8,
    request_id: u16,
    content: &[u8],
) -> std::io::Result<()> {
    let len = u16::try_from(content.len()).unwrap();
    let mut header = [0_u8; 8];
    header[0] = 1;
    header[1] = record_type;
    header[2..4].copy_from_slice(&request_id.to_be_bytes());
    header[4..6].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(content).await
}

#[test]
fn native_route_proxy_rejects_route_php_without_root() {
    let mut route = native_route_proxy_test_route();
    route.redirect = None;
    route.php = Some(fluxheim_config::PhpConfig {
        enabled: true,
        ..Default::default()
    });

    let error = NativeHttp1RouteProxyRoute::from_config(&route, None).unwrap_err();

    assert_eq!(
        error,
        NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
    );
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn native_route_proxy_php_route_fails_closed_when_fpm_unavailable() {
    let capture = fluxheim_observability::event_test_support::Capture::start();
    let root = tempfile::TempDir::new().unwrap();
    std::fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
    let mut route = native_route_proxy_test_route();
    route.path_exact = Some("/index.php".to_owned());
    route.redirect = None;
    route.php = Some(fluxheim_config::PhpConfig {
        enabled: true,
        root: Some(root.path().to_path_buf()),
        fpm: fluxheim_config::PhpFpmConfig {
            tcp: Some("127.0.0.1:9".to_owned()),
            ..Default::default()
        },
        ..Default::default()
    });

    let route = NativeHttp1RouteProxyRoute::from_config(&route, None).unwrap();
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_get(proxy, "/index.php").await;

    assert!(response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
    assert!(response.ends_with("php-fpm failed\n"));
    capture.assert_reason("php_connect", 1);
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn native_route_proxy_php_route_executes_fastcgi_responder() {
    let fpm = fastcgi_responder(
        b"Status: 201 Created\r\nContent-Type: text/plain\r\nX-Powered-By: php\r\n\r\nphp-ok",
    )
    .await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
    let mut route = native_route_proxy_test_route();
    route.path_exact = Some("/index.php".to_owned());
    route.redirect = None;
    route.php = Some(fluxheim_config::PhpConfig {
        enabled: true,
        root: Some(root.path().to_path_buf()),
        hide_response_headers: vec!["x-powered-by".to_owned()],
        fpm: fluxheim_config::PhpFpmConfig {
            tcp: Some(fpm.to_string()),
            ..Default::default()
        },
        ..Default::default()
    });

    let route = NativeHttp1RouteProxyRoute::from_config(&route, None).unwrap();
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_get(proxy, "/index.php").await;

    assert!(
        response.starts_with("HTTP/1.1 201 Created\r\n"),
        "unexpected response: {response:?}"
    );
    assert_eq!(
        response_header(&response, "content-type").as_deref(),
        Some("text/plain")
    );
    assert_eq!(response_header(&response, "x-powered-by"), None);
    assert!(response.ends_with("php-ok"));
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn operational_php_protocol_and_timeout_keep_gateway_response() {
    for stalled in [false, true] {
        let capture = fluxheim_observability::event_test_support::Capture::start();
        let mut task = None;
        let fpm = if stalled {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            task = Some(tokio::spawn(async move {
                let (_stream, _) = listener.accept().await.unwrap();
                std::future::pending::<()>().await;
            }));
            address
        } else {
            fastcgi_responder(b"Status: SECRET-CANARY\r\n\r\nprivate body").await
        };
        let root = tempfile::TempDir::new().unwrap();
        std::fs::write(root.path().join("index.php"), b"<?php echo 'ok';").unwrap();
        let mut route = native_route_proxy_test_route();
        route.path_exact = Some("/index.php".into());
        route.redirect = None;
        route.php = Some(fluxheim_config::PhpConfig {
            enabled: true,
            root: Some(root.path().to_path_buf()),
            request_timeout_secs: 1,
            fpm: fluxheim_config::PhpFpmConfig {
                tcp: Some(fpm.to_string()),
                ..Default::default()
            },
            ..Default::default()
        });
        let route = NativeHttp1RouteProxyRoute::from_config(&route, None).unwrap();
        let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;
        let response = downstream_get(proxy, "/index.php").await;
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        assert!(response.ends_with("php-fpm failed\n"));
        capture.assert_reason(
            if stalled {
                "php_timeout"
            } else {
                "php_protocol"
            },
            1,
        );
        assert!(
            capture
                .events()
                .iter()
                .all(|event| !event.to_string().contains("SECRET-CANARY"))
        );
    }
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn native_route_proxy_vhost_php_takes_precedence_over_static_web_for_php_paths() {
    let fpm = fastcgi_responder(
        b"Status: 200 OK\r\nContent-Type: text/plain\r\nX-Powered-By: php\r\n\r\nphp-ok",
    )
    .await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::write(
        root.path().join("wp-login.php"),
        b"<?php echo 'do not leak';",
    )
    .unwrap();
    std::fs::write(root.path().join("style.css"), b"body{}").unwrap();
    let mut vhost = native_route_proxy_test_vhost();
    vhost.web = fluxheim_config::WebConfig {
        root: Some(root.path().to_path_buf()),
        ..Default::default()
    };
    vhost.php = fluxheim_config::PhpConfig {
        enabled: true,
        root: Some(root.path().to_path_buf()),
        fpm: fluxheim_config::PhpFpmConfig {
            tcp: Some(fpm.to_string()),
            allow_private_tcp_upstreams: true,
            ..Default::default()
        },
        ..Default::default()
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

    let php_response = downstream_get(proxy, "/wp-login.php").await;
    let static_response = downstream_get(proxy, "/style.css").await;

    assert!(
        php_response.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected php response: {php_response:?}"
    );
    assert!(php_response.ends_with("php-ok"));
    assert_eq!(response_header(&php_response, "x-powered-by"), None);
    assert!(!php_response.contains("<?php"));
    assert!(
        static_response.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected static response: {static_response:?}"
    );
    assert!(static_response.ends_with("body{}"));
}

#[cfg(feature = "php-fpm")]
#[tokio::test]
async fn native_route_proxy_vhost_php_denied_paths_do_not_fall_through_to_static_web() {
    let capture = fluxheim_observability::event_test_support::Capture::start();
    let fpm = fastcgi_responder(b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nphp-ok").await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("admin")).unwrap();
    std::fs::write(
        root.path().join("admin").join("index.php"),
        b"<?php echo 'do not leak';",
    )
    .unwrap();
    std::fs::write(root.path().join("style.css"), b"body{}").unwrap();
    let mut vhost = native_route_proxy_test_vhost();
    vhost.web = fluxheim_config::WebConfig {
        root: Some(root.path().to_path_buf()),
        ..Default::default()
    };
    vhost.php = fluxheim_config::PhpConfig {
        enabled: true,
        root: Some(root.path().to_path_buf()),
        deny_path_prefixes: vec!["/admin".to_owned()],
        fpm: fluxheim_config::PhpFpmConfig {
            tcp: Some(fpm.to_string()),
            allow_private_tcp_upstreams: true,
            ..Default::default()
        },
        ..Default::default()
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

    let denied_response = downstream_get(proxy, "/admin/index.php").await;
    let static_response = downstream_get(proxy, "/style.css").await;

    assert!(
        denied_response.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "unexpected denied response: {denied_response:?}"
    );
    assert!(!denied_response.contains("<?php"));
    assert!(
        static_response.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected static response: {static_response:?}"
    );
    assert!(static_response.ends_with("body{}"));
    capture.assert_reason("path_rejected", 1);
}

#[cfg(all(feature = "php-fpm", feature = "compression-gzip"))]
#[tokio::test]
async fn vhost_php_and_static_compression_vary_on_http2_identity_and_gzip() {
    let _codec = crate::native_http1_route_compression::FIXTURES
        .acquire()
        .await
        .unwrap();
    use crate::{NativeHttp2Handler, NativeHttp2Request, NativeHttp2RouteAdapter};
    use std::{io::Read, sync::Arc};
    let _fixture = crate::native_http1_route_static_web_tests::static_fixture_slot().await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::write(root.path().join("index.php"), b"not the response").unwrap();
    std::fs::write(root.path().join("site.css"), b"style").unwrap();
    for coding in ["identity", "gzip"] {
        let fpm = fastcgi_responder(
            b"Content-Type: text/plain\r\nCache-Control: public, max-age=60\r\n\r\nphp",
        )
        .await;
        let mut vhost = native_route_proxy_test_vhost();
        vhost.web.root = Some(root.path().to_path_buf());
        vhost.php.enabled = true;
        vhost.php.root = vhost.web.root.clone();
        vhost.php.fpm.tcp = Some(fpm.to_string());
        vhost.php.fpm.allow_private_tcp_upstreams = true;
        vhost.compression = Some(fluxheim_config::CompressionConfig {
            enabled: true,
            min_bytes: fluxheim_config::ByteSize::from_bytes(1),
            ..Default::default()
        });
        let router = NativeHttp1RouteProxy::from_vhost_config(
            &vhost,
            &Default::default(),
            None,
            DownstreamHttp1Policy::default(),
            0,
        )
        .unwrap();
        let adapter = NativeHttp2RouteAdapter::new(Arc::new(router), None, Default::default());
        for (path, expected) in [("/index.php", "php"), ("/site.css", "style")] {
            let mut headers = http::HeaderMap::new();
            headers.insert("accept-encoding", coding.parse().unwrap());
            let response = adapter
                .handle(NativeHttp2Request {
                    method: http::Method::GET,
                    uri: format!("https://route.test{path}").parse().unwrap(),
                    headers,
                    body: Default::default(),
                    trailers: None,
                })
                .await;
            assert_eq!(response.status, 200);
            assert_eq!(response.headers["vary"], "accept-encoding");
            if coding == "gzip" {
                assert_eq!(response.headers["content-encoding"], coding);
                let mut decoded = String::new();
                flate2::read::GzDecoder::new(response.body.as_ref())
                    .read_to_string(&mut decoded)
                    .unwrap();
                assert_eq!(decoded, expected);
            } else {
                assert_eq!(response.body.as_ref(), expected.as_bytes());
            }
        }
    }
}
