use super::*;
use std::time::Duration;
use ureq::config::{Config, IpFamily};

fn deadline(ms: u64) -> NextTimeout {
    NextTimeout {
        after: Duration::from_millis(ms).into(),
        reason: ureq::Timeout::Resolve,
        ..NextTimeout::default()
    }
}

#[test]
fn auth_dns_timeout_retains_capacity_without_queuing_and_recovers() {
    static SLOTS: Semaphore = Semaphore::const_new(2);
    let resolver = AuthResolver {
        global: &SLOTS,
        ..AuthResolver::new(4)
    };
    let config = Config::default();
    let uri = "https://sidecar.invalid/auth".parse().unwrap();
    let mut releases = Vec::new();
    for _ in 0..2 {
        let (release, stalled) = mpsc::channel();
        let (started, observed) = mpsc::channel();
        releases.push(release);
        let error = resolver
            .resolve_with(&uri, &config, deadline(250), move |target| {
                started.send(target).unwrap();
                stalled.recv_timeout(Duration::from_secs(8)).unwrap();
                Ok(Vec::new().into_iter())
            })
            .unwrap_err();
        assert!(matches!(
            error,
            ureq::Error::Timeout(ureq::Timeout::Resolve)
        ));
        assert_eq!(observed.try_recv().unwrap(), "sidecar.invalid:443");
    }
    assert_eq!(SLOTS.available_permits(), 0);
    for _ in 0..4 {
        let error = resolver
            .resolve_with(&uri, &config, deadline(1000), |_| {
                panic!("unexpected lookup")
            })
            .unwrap_err();
        assert!(matches!(error, ureq::Error::Io(e) if e.kind() == io::ErrorKind::WouldBlock));
    }
    for (url, expected) in [
        ("http://127.0.0.1/auth", "127.0.0.1:80"),
        ("https://[::1]:9443/auth", "[::1]:9443"),
    ] {
        let result = resolver
            .resolve_with(&url.parse().unwrap(), &config, deadline(1000), |_| {
                panic!("IP literal used DNS")
            })
            .unwrap();
        assert_eq!(&result[..], &[expected.parse::<SocketAddr>().unwrap()]);
    }
    for release in releases {
        release.send(()).unwrap();
    }
    let start = Instant::now();
    while SLOTS.available_permits() != 2 {
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    }
    let peer = "127.0.0.1:443".parse().unwrap();
    let result = resolver
        .resolve_with(&uri, &config, deadline(1000), move |_| {
            Ok(vec![peer].into_iter())
        })
        .unwrap();
    assert_eq!(&result[..], &[peer]);
}

#[test]
fn auth_dns_stalled_service_leaves_capacity_for_another_authorizer() {
    use super::super::NativeAuthRequest;
    static GLOBAL: Semaphore = Semaphore::const_new(16);
    let authorizer = |url: &str, max_in_flight| {
        let mut auth = NativeAuthRequest::from_config(&fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some(url.to_owned()),
            max_in_flight,
            ..Default::default()
        })
        .unwrap();
        auth.resolver.global = &GLOBAL;
        auth
    };
    let slow = authorizer("https://slow.invalid/auth", 64);
    let other = authorizer("https://healthy.invalid/auth", 1);
    assert_eq!(slow.resolver.service.available_permits(), 4);
    assert_eq!(other.resolver.service.available_permits(), 1);
    let config = Config::default();
    let uri = slow.url.parse().unwrap();
    let mut releases = Vec::new();
    for _ in 0..4 {
        let (release, stalled) = mpsc::channel();
        releases.push(release);
        let error = slow
            .clone()
            .resolver
            .resolve_with(&uri, &config, deadline(500), move |_| {
                stalled.recv_timeout(Duration::from_secs(12)).unwrap();
                Ok(Vec::new().into_iter())
            })
            .unwrap_err();
        assert!(matches!(
            error,
            ureq::Error::Timeout(ureq::Timeout::Resolve)
        ));
    }
    let error = slow
        .clone()
        .resolver
        .resolve_with(&uri, &config, deadline(1000), |_| {
            panic!("saturated service dispatched DNS work")
        })
        .unwrap_err();
    assert!(matches!(error, ureq::Error::Io(e) if e.kind() == io::ErrorKind::WouldBlock));
    assert_eq!(GLOBAL.available_permits(), 12);
    let literal = "https://[::1]:9443/auth".parse().unwrap();
    assert_eq!(
        slow.resolver
            .resolve_with(&literal, &config, deadline(1000), |_| {
                panic!("IP literal used DNS")
            })
            .unwrap()[0],
        "[::1]:9443".parse::<SocketAddr>().unwrap()
    );

    let peer = "127.0.0.1:443".parse().unwrap();
    let lookup = move |_: String| Ok(vec![peer].into_iter());
    assert_eq!(
        other
            .resolver
            .resolve_with(&other.url.parse().unwrap(), &config, deadline(1000), lookup)
            .unwrap()[0],
        peer
    );
    for release in releases {
        release.send(()).unwrap();
    }
    let start = Instant::now();
    while slow.resolver.service.available_permits() != 4 || GLOBAL.available_permits() != 16 {
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        slow.resolver
            .resolve_with(&uri, &config, deadline(1000), lookup)
            .unwrap()[0],
        peer
    );
}

#[test]
fn auth_dns_results_keep_only_allowed_addresses_within_capacity() {
    let v4: SocketAddr = "127.0.0.1:80".parse().unwrap();
    let v6: SocketAddr = "[::1]:80".parse().unwrap();
    let result = AuthResolver::new(1)
        .addresses(IpFamily::Ipv6Only, [v4, v6].into_iter().cycle().take(100))
        .unwrap();
    assert_eq!(&result[..], &[v6; 16]);
    assert!(matches!(
        AuthResolver::new(1).addresses(IpFamily::Ipv4Only, [v6].into_iter()),
        Err(ureq::Error::HostNotFound)
    ));
}

#[tokio::test]
async fn auth_dns_agent_uses_bounded_resolver_and_preserves_hostname() {
    use super::super::{NativeAuthRequest, NativeAuthRequestDecision, NativeAuthRequestInput};
    use tokio::io::AsyncWriteExt;
    static SLOTS: Semaphore = Semaphore::const_new(1);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut auth = NativeAuthRequest::from_config(&fluxheim_config::AuthRequestConfig {
        enabled: true,
        url: Some(format!("https://localhost:{port}/auth")),
        connect_timeout_secs: 2,
        read_timeout_secs: 2,
        ..Default::default()
    })
    .unwrap();
    assert!(std::ptr::eq(auth.resolver.global, &AUTH_DNS_SLOTS));
    // Exercise the HTTP agent against the plaintext fixture below config
    // validation. Hostname-based HTTP is not an allowed deployment policy.
    auth.url = format!("http://localhost:{port}/auth");
    auth.resolver.global = &SLOTS;
    let fetch = |auth: NativeAuthRequest| {
        tokio::task::spawn_blocking(move || {
            auth.fetch_decision(&NativeAuthRequestInput { headers: vec![] })
        })
    };
    let occupied = SLOTS.try_acquire().unwrap();
    let error = fetch(auth.clone()).await.unwrap().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("authorization DNS capacity exhausted")
    );
    assert_eq!(
        auth.resolver.service.available_permits(),
        MAX_SERVICE_DNS_LOOKUPS
    );
    drop(occupied);
    let service = async {
        let (mut client, _) = listener.accept().await.unwrap();
        let head = crate::native_http1_test_utils::read_request_head(&mut client).await;
        assert!(
            String::from_utf8(head)
                .unwrap()
                .to_ascii_lowercase()
                .lines()
                .any(|line| line == format!("host: localhost:{port}"))
        );
        client
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        let (result, ()) = tokio::join!(fetch(auth), service);
        assert!(matches!(
            result.unwrap().unwrap(),
            NativeAuthRequestDecision::Allow { .. }
        ));
    })
    .await
    .unwrap();
}
