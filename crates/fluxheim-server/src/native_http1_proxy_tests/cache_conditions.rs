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
