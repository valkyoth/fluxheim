use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = listener().await;
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    (client, stream)
}

fn app(address: SocketAddr) -> StreamProxyApp {
    StreamProxyApp::from_config(&StreamRouteConfig {
        upstream: Some(address.to_string()),
        max_connections: 1,
        max_connection_secs: Some(1),
        connect_timeout_secs: 30,
        ..StreamRouteConfig::default()
    })
    .unwrap()
}

#[tokio::test]
async fn expired_before_first_poll_never_opens_an_upstream() {
    let origin = listener().await;
    let app = Arc::new(app(origin.local_addr().unwrap()));
    let (_client, downstream) = pair().await;
    let accepted = Instant::now() - Duration::from_secs(2);
    app.clone()
        .process_downstream(downstream, accepted, DownstreamProxyProtocol::Off, &[])
        .await;
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
    assert!(app.acquire_slot().is_some());
}

#[tokio::test]
async fn expired_and_cancelled_preambles_return_the_slot_without_dialing() {
    let origin = listener().await;
    let mut service = app(origin.local_addr().unwrap());
    service.max_connection_lifetime = Some(Duration::from_millis(200));
    let app = Arc::new(service);
    let sources = parse_stream_trusted_sources(&StreamRouteConfig {
        downstream_proxy_protocol: DownstreamProxyProtocol::V1,
        trusted_proxies: vec!["127.0.0.1".into()],
        ..StreamRouteConfig::default()
    })
    .unwrap();
    for cancel in [false, true] {
        let (mut client, stream) = pair().await;
        client.write_all(b"PROXY ").await.unwrap();
        let mut work = Box::pin(app.clone().process_downstream(
            stream,
            Instant::now(),
            DownstreamProxyProtocol::V1,
            &sources,
        ));
        assert!(
            work.as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        assert!(app.acquire_slot().is_none());
        if cancel {
            drop(work);
        } else {
            timeout(Duration::from_secs(2), work).await.unwrap();
        }
        assert!(app.acquire_slot().is_some());
    }
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dns_and_outbound_preamble_are_bounded_by_remaining_lifetime() {
    let origin = listener().await;
    let mut options = app(origin.local_addr().unwrap()).connection_options(Instant::now());
    options.deadline = Some(Instant::now() + Duration::from_millis(100));
    let lookup = std::future::pending::<io::Result<std::iter::Empty<SocketAddr>>>();
    let result = timeout(
        Duration::from_secs(2),
        connect::connect_with_lookup("service.example.test:443", &options, lookup),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(FluxError::Timeout { .. })));
    assert!(options.expired());
    // An immediately ready answer after expiry cannot start another attempt.
    let answer = std::future::ready(Ok(std::iter::once(origin.local_addr().unwrap())));
    options.upstream_dns_allow_private_addresses = true;
    assert!(
        connect::connect_with_lookup("service.example.test:443", &options, answer)
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );

    for protocol in [UpstreamProxyProtocol::V1, UpstreamProxyProtocol::V2] {
        let (_client, mut downstream) = tokio::io::duplex(16);
        let (mut peer, mut upstream) = tokio::io::duplex(1);
        options.upstream_proxy_protocol = protocol;
        options.deadline = Some(Instant::now() + Duration::from_millis(100));
        let result = timeout(
            Duration::from_secs(2),
            proxy_connected_stream_connection(&mut downstream, &mut upstream, &options, None, None),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(FluxError::Timeout { .. })));
        drop(upstream);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), 1);
    }
}

#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl"))]
#[tokio::test]
async fn stalled_tls_candidates_share_one_deadline_and_cannot_reach_late_backup() {
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider().unwrap();
    let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let root = dir.path().join("ca.pem");
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&root, ca.cert.pem()).unwrap();
    let first = listener().await;
    let second = listener().await;
    let backup = listener().await;
    let backup_address = backup.local_addr().unwrap().to_string();
    let mut service = StreamProxyApp::from_config(&StreamRouteConfig {
        upstreams: vec![
            first.local_addr().unwrap().to_string(),
            second.local_addr().unwrap().to_string(),
            backup_address.clone(),
        ],
        backup_upstreams: vec![backup_address],
        upstream_tls: true,
        upstream_sni: Some("localhost".to_owned()),
        upstream_ca_path: Some(root),
        max_connections: 1,
        ..StreamRouteConfig::default()
    })
    .unwrap();
    service.connect_timeout = Duration::from_millis(900);
    service.max_connection_lifetime = Some(Duration::from_millis(1400));
    let app = Arc::new(service);
    let (_client, stream) = pair().await;
    timeout(Duration::from_secs(5), async {
        let start = Instant::now();
        let task = tokio::spawn(app.clone().process_downstream(
            stream,
            start,
            DownstreamProxyProtocol::Off,
            &[],
        ));
        let (mut primary, _) = first.accept().await.unwrap();
        assert_eq!(primary.read_u8().await.unwrap(), 22); // TLS handshake
        let (mut next, _) = second.accept().await.unwrap();
        assert_eq!(next.read_u8().await.unwrap(), 22);
        assert!(app.acquire_slot().is_none());
        task.await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(1400));
        assert!(app.acquire_slot().is_some());
        assert!(
            timeout(Duration::from_millis(50), backup.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn simultaneous_progress_does_not_refresh_the_absolute_limit() {
    timeout(Duration::from_secs(3), async {
        let (mut client, mut downstream) = tokio::io::duplex(16);
        let (mut server, mut upstream) = tokio::io::duplex(16);
        let mut options = app("127.0.0.1:1234".parse().unwrap()).connection_options(Instant::now());
        options.deadline = Some(Instant::now() + Duration::from_millis(300));
        let copy =
            proxy_connected_stream_connection(&mut downstream, &mut upstream, &options, None, None);
        let mut rounds = 0;
        tokio::select! {
            result = copy => {
                assert!(matches!(result, Err(FluxError::Timeout { .. })));
                assert!(options.expired());
            },
            () = async {
                loop {
                    client.write_u8(1).await.unwrap();
                    server.write_u8(2).await.unwrap();
                    assert_eq!(server.read_u8().await.unwrap(), 1);
                    assert_eq!(client.read_u8().await.unwrap(), 2);
                    rounds += 1;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            } => unreachable!(),
        }
        assert!(rounds > 1);
    })
    .await
    .unwrap();
}
