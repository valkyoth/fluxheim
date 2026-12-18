use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{NativeHttp1RouteProxy, NativeHttp1RouteProxyRoute, ProxyProtocolTrustedSource};

use super::{downstream_request, proxy_for, route_proxy_listener};

#[tokio::test]
async fn native_route_proxy_request_header_builder_uses_secure_forwarded_defaults() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.contains("x-forwarded-for: 127.0.0.1\r\n"));
        assert!(request.contains("x-forwarded-host: route.test\r\n"));
        assert!(request.contains("x-forwarded-proto: http\r\n"));
        assert!(!request.to_ascii_lowercase().contains("cf-connecting-ip:"));
        assert!(!request.to_ascii_lowercase().contains("client-ip:"));
        assert!(!request.contains("x-forwarded-for: 192.0.2.9\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nbaseline")
            .await
            .unwrap();
    });
    let policy = fluxheim_config::RequestHeaderPolicyOverlayConfig::default();
    let route = NativeHttp1RouteProxyRoute::prefix("/api/", Vec::new(), proxy_for(upstream))
        .with_request_header_policy(&policy);
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_request(
        proxy,
        "GET /api/item HTTP/1.1\r\n\
         Host: route.test\r\n\
         X-Forwarded-For: 192.0.2.9\r\n\
         CF-Connecting-IP: 192.0.2.10\r\n\
         Client-IP: 192.0.2.11\r\n\
         Connection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("baseline"));
}

#[tokio::test]
async fn native_route_proxy_strip_append_does_not_preserve_spoofed_forwarded_chain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.contains("x-forwarded-for: 127.0.0.1\r\n"));
        assert!(!request.contains("x-forwarded-for: 192.0.2.9, 127.0.0.1\r\n"));
        assert!(!request.to_ascii_lowercase().contains("true-client-ip:"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nappend")
            .await
            .unwrap();
    });
    let policy = fluxheim_config::RequestHeaderPolicyOverlayConfig {
        strip_inbound_client_ip_headers: Some(true),
        x_forwarded_for: Some(fluxheim_config::ForwardedClientIpHeaderMode::Append),
        ..Default::default()
    };
    let route = NativeHttp1RouteProxyRoute::prefix("/api/", Vec::new(), proxy_for(upstream))
        .with_request_header_policy(&policy);
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_request(
        proxy,
        "GET /api/item HTTP/1.1\r\n\
         Host: route.test\r\n\
         X-Forwarded-For: 192.0.2.9\r\n\
         True-Client-IP: 192.0.2.10\r\n\
         Connection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("append"));
}

#[tokio::test]
async fn native_route_proxy_trusted_append_preserves_forwarded_chain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap();
        assert!(
            request.contains("x-forwarded-for: 198.51.100.9, 203.0.113.10, 127.0.0.1\r\n"),
            "unexpected trusted append request: {request:?}"
        );
        assert!(
            request.contains("x-real-ip: 198.51.100.9\r\n"),
            "unexpected trusted append request: {request:?}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 14\r\n\r\ntrusted-append")
            .await
            .unwrap();
    });
    let policy = fluxheim_config::RequestHeaderPolicyOverlayConfig {
        strip_inbound_client_ip_headers: Some(false),
        x_forwarded_for: Some(fluxheim_config::ForwardedClientIpHeaderMode::Append),
        x_real_ip: Some(true),
        ..Default::default()
    };
    let route = NativeHttp1RouteProxyRoute::prefix("/api/", Vec::new(), proxy_for(upstream))
        .with_request_header_policy(&policy)
        .with_trusted_sources(&[
            ProxyProtocolTrustedSource::Ip("127.0.0.1".parse().unwrap()),
            ProxyProtocolTrustedSource::Ip("203.0.113.10".parse().unwrap()),
        ]);
    let proxy = route_proxy_listener(NativeHttp1RouteProxy::new(vec![route], None)).await;

    let response = downstream_request(
        proxy,
        "GET /api/item HTTP/1.1\r\n\
         Host: route.test\r\n\
         X-Forwarded-For: 198.51.100.9, 203.0.113.10\r\n\
         Connection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("trusted-append"));
}

#[tokio::test]
async fn trusted_chain_acl_and_all_forwarded_fields_share_the_client() {
    for h2 in [false, true] {
        for fallback in [false, true] {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = fluxheim_config::ProxyConfig {
                upstream: Some(origin.local_addr().unwrap().to_string()),
                ..Default::default()
            };
            let mut vhost = super::native_route_proxy_test_vhost();
            vhost
                .access
                .allow
                .push("::ffff:198.51.100.9/128".to_string());
            if fallback {
                vhost.proxy = proxy;
            } else {
                let mut route = super::native_route_proxy_test_route();
                route.redirect = None;
                route.proxy = Some(proxy);
                vhost.routes.push(route);
            }
            let mut policy = fluxheim_config::HeaderPolicyConfig::default();
            policy.request.x_forwarded_for = fluxheim_config::ForwardedClientIpHeaderMode::Append;
            policy.request.forwarded = true;
            policy
                .request
                .add
                .insert("x-client".into(), "{remote_addr}".into());
            let trusted = [
                ProxyProtocolTrustedSource::Cidr {
                    network: "::ffff:127.0.0.1".parse().unwrap(),
                    prefix: 128,
                },
                ProxyProtocolTrustedSource::Ip("203.0.113.10".parse().unwrap()),
            ];
            let router = std::sync::Arc::new(
                NativeHttp1RouteProxy::from_vhost_config_with_trusted_sources(
                    &vhost,
                    &policy,
                    None,
                    Default::default(),
                    0,
                    &trusted,
                )
                .unwrap(),
            );
            let task = tokio::spawn(async move {
                let (mut stream, _) = origin.accept().await.unwrap();
                let data = crate::native_http1_test_utils::read_request_head(&mut stream).await;
                let data = String::from_utf8(data).unwrap();
                for (name, value) in [
                    ("x-client", "198.51.100.9"),
                    ("x-real-ip", "198.51.100.9"),
                    ("x-forwarded-for", "198.51.100.9, 203.0.113.10, 127.0.0.1"),
                    (
                        "forwarded",
                        "for=198.51.100.9;host=\"route.test\";proto=http",
                    ),
                ] {
                    let prefix = format!("{name}: ");
                    assert_eq!(
                        data.lines()
                            .filter_map(|s| s.strip_prefix(&prefix))
                            .collect::<Vec<_>>(),
                        [value],
                        "{name}"
                    );
                }
                assert!(!data.contains("192.0.2.4"));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
            });
            let too_many = ["203.0.113.10"; 33].join(",");
            for invalid in ["unknown", "", "198.51.100.10", too_many.as_str()] {
                let (status, _, _) = super::protocol_request::exchange(
                    router.clone(),
                    "/route",
                    h2,
                    "GET",
                    &[
                        ("x-forwarded-for", "198.51.100.9"),
                        ("x-forwarded-for", invalid),
                        ("x-forwarded-for", "203.0.113.10"),
                    ],
                )
                .await;
                assert_eq!(
                    status,
                    if invalid == "198.51.100.10" { 403 } else { 400 },
                    "invalid={invalid:?} h2={h2}"
                );
            }
            let prefix = "192.0.2.4, ".repeat(400);
            let (status, _, body) = super::protocol_request::exchange(
                router,
                "/route",
                h2,
                "GET",
                &[
                    ("x-forwarded-for", &format!("{prefix}[::ffff:198.51.100.9]")),
                    ("x-forwarded-for", "203.0.113.10"),
                    ("x-real-ip", "192.0.2.4"),
                    ("forwarded", "for=192.0.2.4"),
                ],
            )
            .await;
            assert_eq!(status, 200, "h2={h2}");
            assert_eq!(body, "ok");
            task.await.unwrap();
        }
    }
}
