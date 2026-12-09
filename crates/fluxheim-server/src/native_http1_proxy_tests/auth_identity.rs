use super::*;
use crate::native_http2_route_adapter::NativeHttp2RouteAdapter;
use crate::native_http2_stack::serve_native_http2_connection_until_idle;
use crate::{DownstreamHttp2Policy, NativeHttp1RequestContext};

const USER: &str = "x-auth-request-user";

fn policy() -> fluxheim_config::AuthRequestConfig {
    fluxheim_config::AuthRequestConfig {
        enabled: true,
        url: Some("http://127.0.0.1/check".into()),
        allow_response_headers: vec![USER.into()],
        required_response_headers: vec![USER.to_uppercase()],
        forward_headers: vec!["x-session".into()],
        ..Default::default()
    }
}

#[test]
fn identity_policy_rejects_reserved_names_and_invalid_required_sets() {
    for reserved in [
        "Host",
        "CONTENT-LENGTH",
        "Transfer-Encoding",
        "Connection",
        "TE",
        "Trailer",
        "Upgrade",
        "Proxy-Authorization",
        "keep-alive",
        ":authority",
        "Sec-WebSocket-Key",
        "x-fluxheim-peer-fill",
        "Via",
        "Forwarded",
    ] {
        let mut auth = policy();
        auth.allow_response_headers.push(reserved.into());
        assert!(auth.validate("test").is_err(), "{reserved}");
        assert!(crate::native_http1_proxy_auth::NativeAuthRequest::from_config(&auth).is_none());
    }
    for invalid in [USER, "x-other"] {
        let mut auth = policy();
        auth.required_response_headers.push(invalid.into());
        assert!(auth.validate("test").is_err());
    }
    let mut cache = fluxheim_config::CacheConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(!fluxheim_config::AuthRequestConfig::cache_compatible(
        &policy().allow_response_headers,
        &cache
    ));
    cache.vary_request_headers.push(USER.to_uppercase());
    assert!(fluxheim_config::AuthRequestConfig::cache_compatible(
        &policy().allow_response_headers,
        &cache
    ));
    cache.peer_fill.enabled = true;
    assert!(!fluxheim_config::AuthRequestConfig::cache_compatible(
        &policy().allow_response_headers,
        &cache
    ));
}

#[tokio::test]
async fn identity_cache_partitions_across_http1_and_http2_and_reauthorizes_hits() {
    for required in [true, false] {
        tokio::time::timeout(Duration::from_secs(12), identity_cache_exchanges(required))
            .await
            .unwrap();
    }
}

async fn identity_cache_exchanges(required: bool) {
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut auth_config = policy();
    if !required {
        auth_config.required_response_headers.clear();
    }
    auth_config.url = Some(format!("http://{}/check", auth.local_addr().unwrap()));
    let proxy_config = fluxheim_config::ProxyConfig {
        upstream: Some(origin.local_addr().unwrap().to_string()),
        auth_request: auth_config,
        ..Default::default()
    };
    let proxy =
        NativeHttp1Proxy::from_proxy_config(&proxy_config, DownstreamHttp1Policy::default())
            .unwrap()
            .unwrap();
    let mut cache = fluxheim_config::CacheConfig {
        enabled: true,
        status_header: Some("x-cache-status".into()),
        status_reason_header: Some("x-cache-reason".into()),
        ..Default::default()
    };
    cache.memory.enabled = true;
    assert!(proxy.clone().with_proxy_cache_config(&cache).is_err());
    cache.vary_request_headers = vec![USER.into()];
    let mut headers = fluxheim_config::HeaderPolicyConfig::default();
    headers.request.enabled = true;
    headers
        .request
        .set
        .insert(USER.into(), "not-authorized".into());
    let proxy = proxy
        .with_proxy_cache_config(&cache)
        .unwrap()
        .with_header_policy(&headers);
    let h1 = proxy_listener_for(proxy.clone()).await;
    let adapter = Arc::new(NativeHttp2RouteAdapter::new(
        Arc::new(proxy),
        None,
        NativeHttp1RequestContext::default(),
    ));
    let (server_io, client_io) = tokio::io::duplex(8192);
    tokio::spawn(serve_native_http2_connection_until_idle(
        server_io,
        DownstreamHttp2Policy::default(),
        adapter,
        Duration::from_secs(10),
    ));
    let (mut h2, conn) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(conn);
    let decisions = tokio::spawn(async move {
        for (session, fields) in [
            ("a", "X-Auth-Request-User: alice\r\n"),
            ("b", "X-Auth-Request-User: bob\r\n"),
            ("a", "X-Auth-Request-User: alice\r\n"),
            ("b", "X-Auth-Request-User: bob\r\n"),
            ("none", ""),
            ("empty", "X-Auth-Request-User: \r\n"),
            (
                "duplicate",
                "X-Auth-Request-User: alice\r\nx-auth-request-user: bob\r\n",
            ),
            (
                "hop",
                "Connection: X-Auth-Request-User\r\nX-Auth-Request-User: alice\r\n",
            ),
            ("nominated", "X-Auth-Request-User: alice\r\n"),
        ] {
            let (mut s, _) = auth.accept().await.unwrap();
            let input = crate::native_http1_test_utils::read_request_head(&mut s).await;
            assert!(
                String::from_utf8(input)
                    .unwrap()
                    .to_ascii_lowercase()
                    .contains(&format!("\r\nx-session: {session}\r\n"))
            );
            s.write_all(
                format!("HTTP/1.1 204 No Content\r\n{fields}Connection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        }
    });
    let origins = tokio::spawn(async move {
        for identity in ["alice", "bob", "guest"]
            .into_iter()
            .take(if required { 2 } else { 3 })
        {
            let (mut s, _) = origin.accept().await.unwrap();
            let head = crate::native_http1_test_utils::read_request_head(&mut s).await;
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            if identity == "guest" {
                assert!(!head.contains(&format!("\r\n{USER}:")));
            } else {
                assert!(head.contains(&format!("\r\n{USER}: {identity}\r\n")));
                assert_eq!(head.matches(&format!("\r\n{USER}:")).count(), 1);
            }
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nCache-Control: public, max-age=120\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{identity}", identity.len()).as_bytes()).await.unwrap();
        }
        origin
    });
    for (session, use_h2, expected, identity) in [
        ("a", false, "MISS", "alice"),
        ("b", true, "MISS", "bob"),
        ("a", true, "HIT", "alice"),
        ("b", false, "HIT", "bob"),
    ] {
        if use_h2 {
            let req = http::Request::builder()
                .uri("http://proxy.test/asset.png")
                .header("x-session", session)
                .header(USER, "client-input")
                .body(())
                .unwrap();
            let (response, _) = h2.send_request(req, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["x-cache-status"], expected);
            assert_eq!(
                response.into_body().data().await.unwrap().unwrap().as_ref(),
                identity.as_bytes()
            );
        } else {
            let response = exchange(h1,format!("GET /asset.png HTTP/1.1\r\nHost: proxy.test\r\nx-session: {session}\r\n{USER}: client-input\r\nConnection: close\r\n\r\n").as_bytes()).await;
            assert!(
                response.ends_with(identity)
                    && response.to_ascii_lowercase().contains(&format!(
                        "x-cache-status: {}",
                        expected.to_ascii_lowercase()
                    )),
                "{response}"
            );
        }
    }
    for session in ["none", "empty", "duplicate", "hop", "nominated"] {
        let (connection, expected) = if session == "nominated" {
            ("close, x-auth-request-user", 400)
        } else if session == "none" && !required {
            ("close", 200)
        } else {
            ("close", 502)
        };
        let response = exchange(h1,format!("GET /asset.png HTTP/1.1\r\nHost: proxy.test\r\nx-session: {session}\r\n{USER}: client-input\r\nConnection: {connection}\r\n\r\n").as_bytes()).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{response}"
        );
        if expected == 200 {
            assert!(response.ends_with("guest"));
        }
    }
    decisions.await.unwrap();
    let origin = origins.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err()
    );
}
