use super::admission_lifetime::{free, limit};
use super::*;
use crate::native_http1_route_limits::NativeRateLimit;
use crate::native_http1_test_utils::read_request_head;
use crate::{
    NativeHttp1Handler, NativeHttp1Proxy, NativeHttp1RouteProxyRoute, NativeHttp1Upstream,
};
use tokio::time::timeout;

const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
const PATH: &str = "/ws/other";

fn router(origin: &TcpListener, deadline: Duration) -> NativeHttp1RouteProxy {
    let proxy = NativeHttp1Proxy::new(
        NativeHttp1Upstream::new(origin.local_addr().unwrap().to_string())
            .with_read_timeout(deadline),
    )
    .with_websocket_enabled(true);
    let mut selected = NativeHttp1RouteProxyRoute::prefix("/ws/", vec![], proxy.clone());
    let mut decoded = NativeHttp1RouteProxyRoute::exact("/ws/echo", vec![], proxy);
    selected.concurrency = limit();
    decoded.concurrency = limit();
    let mut router = NativeHttp1RouteProxy::new(vec![selected, decoded], None);
    router.concurrency = limit();
    router
}

fn upgrade() -> crate::NativeHttp1Request {
    let mut request = route_test_request(PATH);
    for (name, value) in [
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ] {
        request.headers.push((name.into(), value.into()));
    }
    request
}

async fn scopes(router: &NativeHttp1RouteProxy, held: bool) {
    for scope in [&router.concurrency, &router.routes[0].concurrency] {
        if held {
            assert_eq!(scope.acquire().await.unwrap_err(), 503);
        } else {
            free(scope).await;
        }
    }
}

#[tokio::test]
async fn parameter_views_share_admission_and_reject_cross_route_upgrades() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut router = router(&origin, Duration::from_secs(3));
    let views = router
        .select_policy_routes("GET", "/ws/%6Fther%3Bx")
        .unwrap();
    assert!(views.iter().all(Option::is_some));
    let mut permits = Vec::new();
    assert!(
        router
            .admit_routes(&views, None, &mut permits)
            .await
            .is_ok()
    );
    assert_eq!(permits.len(), 1);
    drop(permits);

    router.routes[0].rate_limit = NativeRateLimit::from_config(&fluxheim_config::RateLimitConfig {
        enabled: true,
        reject_indeterminate: true,
        requests_per_second: 1,
        ..Default::default()
    });
    let mut request = upgrade();
    request.target = "/ws/%65cho%3Bx".into();
    let (mut client, gateway) = tokio::io::duplex(8192);
    tokio::select! {
        _ = origin.accept() => panic!("a denied upgrade reached the origin"),
        result = router.handle_connection_takeover(request, vec![], Box::new(gateway)) => result.unwrap(),
    }
    assert!(
        read_request_head(&mut client)
            .await
            .starts_with(b"HTTP/1.1 400 ")
    );
    scopes(&router, false).await;
}

#[tokio::test]
async fn plaintext_takeover_redirects_without_origin_contact() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut router = router(&origin, Duration::from_secs(3));
    router.https_redirect.enabled = true;
    router.https_redirect.status = 308;
    let (mut client, gateway) = tokio::io::duplex(8192);
    let mut request = upgrade();
    request.downstream_tls = false;
    request
        .headers
        .retain(|(n, _)| !n.eq_ignore_ascii_case("host"));
    request.headers.push(("host".into(), "example.test".into()));
    tokio::select! {
        _ = origin.accept() => panic!("redirect reached origin"),
        result = router.handle_connection_takeover(request, vec![], Box::new(gateway)) => result.unwrap(),
    }
    let head = String::from_utf8(read_request_head(&mut client).await).unwrap();
    assert!(head.starts_with("HTTP/1.1 308 "));
    assert!(head.contains("https://example.test/ws/other"));
    scopes(&router, false).await;
}

#[tokio::test]
async fn takeover_checks_rate_for_selected_route() {
    for index in 0..1 {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut router = router(&origin, Duration::from_secs(3));
        router.routes[index].rate_limit =
            NativeRateLimit::from_config(&fluxheim_config::RateLimitConfig {
                enabled: true,
                reject_indeterminate: true,
                requests_per_second: 1,
                ..Default::default()
            });
        let (mut client, gateway) = tokio::io::duplex(8192);
        tokio::select! {
            biased;
            _ = origin.accept() => panic!("a denied upgrade reached the origin"),
            result = router.handle_connection_takeover(upgrade(), vec![], Box::new(gateway)) => result.unwrap(),
        }
        let head = read_request_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 429 "));
        scopes(&router, false).await;
    }
}

#[tokio::test]
async fn admission_released_when_handshake_or_relay_is_cancelled_fails_or_times_out() {
    timeout(Duration::from_secs(8), async {
        for end in ["cancel-head", "bad-head", "cancel-relay", "timeout"] {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let deadline = if end == "timeout" {
                Duration::from_millis(250)
            } else {
                Duration::from_secs(10)
            };
            let router = Arc::new(router(&origin, deadline));
            let (mut client, gateway) = tokio::io::duplex(8192);
            let handler = router.clone();
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn(async move {
                handler
                    .handle_connection_takeover(upgrade(), vec![], Box::new(gateway))
                    .await
            });
            let (mut server, _) = origin.accept().await.unwrap();
            assert!(read_request_head(&mut server).await.starts_with(b"GET "));
            scopes(&router, true).await;
            if end == "bad-head" {
                server
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                    .await
                    .unwrap();
                assert!(
                    read_request_head(&mut client)
                        .await
                        .starts_with(b"HTTP/1.1 502 ")
                );
                assert!(tasks.join_next().await.unwrap().unwrap().is_err());
            } else if end != "cancel-head" {
                server.write_all(SWITCH).await.unwrap();
                assert!(
                    read_request_head(&mut client)
                        .await
                        .starts_with(b"HTTP/1.1 101 ")
                );
                scopes(&router, true).await;
                if end == "timeout" {
                    assert!(tasks.join_next().await.unwrap().unwrap().is_err());
                }
            }
            tasks.shutdown().await;
            scopes(&router, false).await;
        }
    })
    .await
    .unwrap();
}

#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl-backend"))]
#[tokio::test]
async fn tls_websocket_owns_selected_route_and_deduplicates_identical_views() {
    timeout(Duration::from_secs(12), async {
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap()
            .self_signed(&key).unwrap();
        for path in [PATH, "/ws/%73ame"] {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut router = router(&origin, Duration::from_secs(10));
            for route in &mut router.routes {
                route.rate_limit = NativeRateLimit::from_config(&fluxheim_config::RateLimitConfig {
                    enabled: true, requests_per_second: 1, burst: 1, ..Default::default()
                });
            }
            let router = Arc::new(router);
            let mut tasks = tokio::task::JoinSet::new();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut stream = super::header_tls::connect(&mut tasks, listener, router.clone(), &leaf, &key, false, false).await;
            stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: route.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
            let (mut server, _) = origin.accept().await.unwrap();
            assert!(read_request_head(&mut server).await.starts_with(b"GET "));
            server.write_all(SWITCH).await.unwrap();
            assert!(read_request_head(&mut stream).await.starts_with(b"HTTP/1.1 101 "));
            assert!(router.concurrency.acquire().await.is_err());
            assert!(router.routes[0].concurrency.acquire().await.is_err());
            free(&router.routes[1].concurrency).await;
            stream.write_all(b"live").await.unwrap();
            let mut payload = [0; 4];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"live");
            drop(stream);
            drop(server);
            scopes(&router, false).await;
            tasks.shutdown().await;
        }
    }).await.unwrap();
}

#[tokio::test]
async fn graceful_shutdown_drains_a_charged_tunnel_before_returning_capacity() {
    timeout(Duration::from_secs(8), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router = router(&origin, Duration::from_secs(10));
        let (addr, stop, task) = route_proxy_listener_with_shutdown(router.clone()).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"GET /ws/other HTTP/1.1\r\nHost: route.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
        let (mut server, _) = origin.accept().await.unwrap();
        assert!(read_request_head(&mut server).await.starts_with(b"GET "));
        server.write_all(SWITCH).await.unwrap();
        assert!(read_request_head(&mut client).await.starts_with(b"HTTP/1.1 101 "));
        stop.send(()).unwrap();
        tokio::task::yield_now().await;
        client.write_all(b"live").await.unwrap();
        let mut payload = [0; 4];
        server.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"live");
        assert!(!task.is_finished());
        scopes(&router, true).await;
        drop(client);
        drop(server);
        task.await.unwrap();
        scopes(&router, false).await;
    }).await.unwrap();
}

#[tokio::test]
async fn cancelling_queue_and_delay_returns_admission_but_preserves_reserved_rate_debt() {
    use crate::native_http1_route_limits::{NativeConcurrencyLimit, NativeRateLimitDecision};
    use std::task::{Context, Waker};

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut router = router(&origin, Duration::from_secs(10));
    let mut context = Context::from_waker(Waker::noop());
    router.routes[0].concurrency =
        NativeConcurrencyLimit::from_config(&fluxheim_config::ConcurrencyLimitConfig {
            enabled: true,
            max_in_flight: 1,
            queue_timeout_ms: 5000,
            max_queue: 1,
            ..Default::default()
        });
    let occupied = router.routes[0].concurrency.acquire().await.unwrap();
    for _ in 0..2 {
        let (_client, gateway) = tokio::io::duplex(8192);
        let mut waiting = router.handle_connection_takeover(upgrade(), vec![], Box::new(gateway));
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert_eq!(router.concurrency.acquire().await.unwrap_err(), 503);
        free(&router.routes[1].concurrency).await;
        assert_eq!(
            router.routes[0].concurrency.acquire().await.unwrap_err(),
            503
        );
        drop(waiting);
    }
    drop(occupied);
    router.routes[0].concurrency = limit();
    router.routes[0].rate_limit = NativeRateLimit::from_config(&fluxheim_config::RateLimitConfig {
        enabled: true,
        mode: fluxheim_config::RateLimitMode::Delay,
        requests_per_second: 1,
        burst: 1,
        max_delay_ms: 1000,
        ..Default::default()
    });
    let rate = &router.routes[0].rate_limit;
    assert_eq!(rate.check(None), NativeRateLimitDecision::Allow);
    let mut delayed = Box::pin(async {
        let mut permits = Vec::new();
        router.admit_vhost(None, &mut permits).await?;
        router
            .admit_routes(
                &[router.routes.get(1), router.routes.first()],
                None,
                &mut permits,
            )
            .await
    });
    assert!(delayed.as_mut().poll(&mut context).is_pending());
    scopes(&router, true).await;
    drop(delayed);
    scopes(&router, false).await;
    assert_eq!(rate.check(None), NativeRateLimitDecision::Reject(429));
}
