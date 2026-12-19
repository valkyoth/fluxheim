use super::*;
use crate::NativeHttp1Handler;

const FULL: &str = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nETag: \"v1\"\r\nCache-Control: max-age=60\r\nConnection: close\r\nContent-Length: 3\r\n\r\none";
const UPDATED: &str = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nETag: \"v2\"\r\nCache-Control: max-age=60\r\nConnection: close\r\nContent-Length: 3\r\n\r\ntwo";

fn cached_proxy(address: std::net::SocketAddr, balanced: bool) -> NativeHttp1Proxy {
    let proxy = NativeHttp1Proxy::new(NativeHttp1Upstream::new(address.to_string()));
    #[cfg(feature = "load-balancer")]
    let proxy = if balanced {
        let mut cfg = fluxheim_config::ProxyConfig {
            upstreams: vec![address.to_string()],
            ..Default::default()
        };
        cfg.load_balance.health_check.enabled = false;
        NativeHttp1Proxy::from_proxy_config_with_native_load_balancer(
            "conditional",
            "proxy.test",
            None,
            &cfg,
            DownstreamHttp1Policy::default(),
            0,
        )
        .unwrap()
        .unwrap()
        .0
    } else {
        proxy
    };
    #[cfg(not(feature = "load-balancer"))]
    assert!(!balanced);
    let mut cache = fluxheim_config::CacheConfig {
        enabled: true,
        stale_if_error_secs: Some(60),
        stale_while_revalidate_secs: Some(0),
        ..Default::default()
    };
    cache.memory.enabled = true;
    cache.predictor.enabled = false;
    proxy.with_proxy_cache_config(&cache).unwrap()
}

fn expire(proxy: &NativeHttp1Proxy) {
    let mut state = proxy.cache.as_ref().unwrap().state.lock().unwrap();
    let row = state.objects.values_mut().next().unwrap();
    row.expires_at = std::time::Instant::now() - Duration::from_secs(1);
    row.stale_while_revalidate_until = None;
}

async fn get(proxy: &NativeHttp1Proxy, headers: &[(&str, &str)]) -> crate::NativeHttp1Response {
    let mut request = native_proxy_test_request_for("/asset.png");
    request
        .headers
        .extend(headers.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    tokio::time::timeout(Duration::from_secs(3), proxy.handle(request))
        .await
        .unwrap()
}

async fn origin(listener: TcpListener, responses: Vec<String>) {
    for (index, response) in responses.iter().enumerate() {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 16384);
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(!head.lines().any(|line| line.starts_with("range:")));
        let validators: Vec<_> = head
            .lines()
            .filter(|line| line.starts_with("if-"))
            .collect();
        if index == 1 {
            assert_eq!(validators, ["if-none-match: \"v1\""]);
        } else {
            assert!(validators.is_empty());
        }
        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

#[tokio::test]
async fn shared_cache_declines_unkeyed_inputs_on_lookup_and_store() {
    use crate::native_http1_proxy_memory_cache::NativeProxyCacheLookup;
    let proxy = cached_proxy("127.0.0.1:8080".parse().unwrap(), false);
    let cache = proxy.cache.as_ref().unwrap();
    let mut ordinary = native_proxy_test_request_for("/asset.png");
    ordinary.downstream_tls = true;
    ordinary.tls_identity = Some(crate::NativeHttp1TlsClientIdentity {
        version: Some("TLSv1.3".into()),
        ..Default::default()
    });
    let NativeProxyCacheLookup::Miss { key, .. } =
        cache.lookup_with_key_components(&ordinary, &[]).await
    else {
        panic!("expected cold cache")
    };
    let response = crate::NativeHttp1Response::new(200, "OK", b"shared")
        .with_header("content-type", "image/png")
        .with_header("cache-control", "max-age=60");
    cache.store(&key, &ordinary, &response).await.unwrap();
    let mut body = ordinary.metadata_snapshot();
    body.body = crate::NativeHttp1RequestBody::from_vec(b"input".to_vec());
    let mut trailers = ordinary.metadata_snapshot();
    trailers.trailers.push(("test".into(), "value".into()));
    let mut identity = ordinary.metadata_snapshot();
    identity.tls_identity.as_mut().unwrap().cert_sha256 = Some("test".into());
    let mut method = ordinary.metadata_snapshot();
    method
        .headers
        .push(("X-Http-Method-Override".into(), "PUT".into()));
    for (name, value) in [
        ("X_HTTP_Method_Override", "GET"),
        ("X_Lang", "sv"),
        ("api_key", ""),
    ] {
        let mut legacy = ordinary.metadata_snapshot();
        legacy.headers.push((name.into(), value.into()));
        assert!(matches!(
            cache.lookup_with_key_components(&legacy, &[]).await,
            NativeProxyCacheLookup::Bypass("underscore-header")
        ));
        assert_eq!(
            cache.store(&key, &legacy, &response).await,
            Err("underscore-header")
        );
    }
    for request in [body.metadata_snapshot(), body, trailers, identity, method] {
        assert!(matches!(
            cache.lookup_with_key_components(&request, &[]).await,
            NativeProxyCacheLookup::Bypass(_)
        ));
        assert!(cache.store(&key, &request, &response).await.is_err());
    }
    assert!(matches!(
        cache.lookup_with_key_components(&ordinary, &[]).await,
        NativeProxyCacheLookup::Hit { .. }
    ));
}

#[tokio::test]
async fn underscore_headers_bypass_cold_and_warm_proxy_cache() {
    for balanced in [false, true] {
        if balanced && !cfg!(feature = "load-balancer") {
            continue;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = cached_proxy(listener.local_addr().unwrap(), balanced);
        let policy =
            DownstreamHttp1Policy::from_server_limits(fluxheim_config::ServerLimitsConfig {
                allow_underscore_headers: true,
                ..Default::default()
            });
        let address = proxy_listener_with_policy(proxy, policy).await;
        let server = tokio::spawn(async move {
            for expected in [
                Some("x_lang: sv"),
                None,
                Some("x_http_method_override: get"),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let head = crate::native_http1_test_utils::read_request_head(&mut stream).await;
                let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                let response = if let Some(field) = expected {
                    assert!(head.lines().any(|line| line == field));
                    UPDATED
                } else {
                    assert!(!head.contains("x_lang:"));
                    FULL
                };
                let response = response.replace("ETag:", "Vary: X-Lang\r\nETag:");
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let fetch = |fields: &'static str| async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(format!("GET /asset.png HTTP/1.1\r\nHost: proxy.test\r\n{fields}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            assert!(fetch("X_Lang: sv\r\n").await.ends_with("two"));
            assert!(fetch("").await.ends_with("one"));
            assert!(
                fetch("X_HTTP_Method_Override: GET\r\n")
                    .await
                    .ends_with("two")
            );
            server.await.unwrap();
            assert!(
                fetch("X_Lang: sv\r\nCache-Control: only-if-cached\r\n")
                    .await
                    .starts_with("HTTP/1.1 504 ")
            );
            assert!(
                fetch("Cache-Control: only-if-cached\r\n")
                    .await
                    .ends_with("one")
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn refresh_never_forwards_a_range_without_its_validator() {
    for balanced in [false, true] {
        if balanced && !cfg!(feature = "load-balancer") {
            continue;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = cached_proxy(listener.local_addr().unwrap(), balanced);
        let server = tokio::spawn(origin(
            listener,
            vec![
                FULL.into(),
                "HTTP/1.1 304 Not Modified\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
                    .into(),
                UPDATED.into(),
            ],
        ));
        assert_eq!(get(&proxy, &[]).await.body(), b"one");
        expire(&proxy);
        let response = get(&proxy, &[("Range", "bytes=1-2"), ("If-Range", "\"v1\"")]).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.body(), b"two");
        server.await.unwrap();
    }
}

#[tokio::test]
async fn eligible_stale_survives_refetch_failure_and_local_overload() {
    use crate::response_retention::{RESPONSE_CLIENT, UpstreamBudget};
    for balanced in [false, true] {
        if balanced && !cfg!(feature = "load-balancer") {
            continue;
        }
        for overload in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = cached_proxy(listener.local_addr().unwrap(), balanced);
            let second = if overload {
                FULL
            } else {
                "HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=0\r\nConnection: close\r\n\r\n"
            };
            let server = tokio::spawn(origin(listener, vec![FULL.into(), second.into()]));
            assert_eq!(get(&proxy, &[]).await.body(), b"one");
            expire(&proxy);
            let mut request = native_proxy_test_request_for("/asset.png");
            let client = "192.0.2.198:4000".parse::<std::net::SocketAddr>().unwrap();
            request.peer_addr = Some(client);
            let mut budget = RESPONSE_CLIENT
                .scope(Some(client.ip()), async { UpstreamBudget::new() })
                .await;
            if overload {
                budget.charge(64 * 1024 * 1024).await.unwrap();
            }
            let response = proxy.handle(request).await;
            server.await.unwrap();
            assert_eq!(
                response.status(),
                200,
                "balanced={balanced}, overload={overload}"
            );
            assert_eq!(response.body(), b"one");
        }
    }
}

#[tokio::test]
async fn conditional_miss_fills_hits_and_reuses_stale_without_leaking_validators() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = cached_proxy(listener.local_addr().unwrap(), false);
    assert_eq!(
        get(
            &proxy,
            &[("cache-control", "only-if-cached"), ("if-none-match", "*")]
        )
        .await
        .status(),
        504
    );
    assert_eq!(
        get(
            &proxy,
            &[
                ("cache-control", "only-if-cached"),
                ("if-none-match", "*"),
                ("cookie", "a=b")
            ]
        )
        .await
        .status(),
        504
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    let server = tokio::spawn(origin(listener, vec![FULL.into()]));
    assert_eq!(
        get(&proxy, &[("if-none-match", "W/\"v1\"")]).await.status(),
        304
    );
    server.await.unwrap();
    assert_eq!(get(&proxy, &[]).await.body(), b"one");
    assert_eq!(
        get(&proxy, &[("if-match", "W/\"v1\""), ("if-none-match", "*")])
            .await
            .status(),
        412
    );
    expire(&proxy);
    assert_eq!(
        get(&proxy, &[("if-none-match", "\"other\"")]).await.body(),
        b"one"
    );
    assert_eq!(
        get(&proxy, &[("if-none-match", "\"v1\"")]).await.status(),
        304
    );
}

#[tokio::test]
async fn conditional_refresh_weak_tag_or_one_unconditional_fetch() {
    for balanced in [false, true] {
        if balanced && !cfg!(feature = "load-balancer") {
            continue;
        }
        for (fields, refetch) in [
            ("ETag: W/\"v1\"\r\nCache-Control: max-age=60", false),
            ("Cache-Control: max-age=0", true),
            ("Cache-Control: no-cache", true),
            ("ETag: \"other\"", true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = cached_proxy(listener.local_addr().unwrap(), balanced);
            let mut replies = vec![
                FULL.into(),
                format!("HTTP/1.1 304 Not Modified\r\n{fields}\r\nConnection: close\r\n\r\n"),
            ];
            if refetch {
                replies.push(UPDATED.into());
            }
            let server = tokio::spawn(origin(listener, replies));
            assert_eq!(get(&proxy, &[]).await.body(), b"one");
            expire(&proxy);
            let response = get(&proxy, &[("if-none-match", "\"v2\"")]).await;
            assert_eq!(
                response.status(),
                if refetch { 304 } else { 200 },
                "{fields}, balanced={balanced}"
            );
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                get(&proxy, &[]).await.body(),
                if refetch { b"two" } else { b"one" }
            );
        }
    }
}
