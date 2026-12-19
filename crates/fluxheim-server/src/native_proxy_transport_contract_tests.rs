use std::time::Duration;

use fluxheim_config::{ProxyConfig, UpstreamHttpVersion};
use tls_origin::{TlsAcceptor, acceptor};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinSet,
    time::timeout,
};
#[path = "native_transport_test_origin.rs"]
mod tls_origin;

use crate::native_http1_client_tests::request;
use crate::native_http1_proxy_tls_tests::native_tls_fixture;
use crate::{DownstreamHttp1Policy, NativeHttp1Proxy};

// Supply the two loopback answers in an isolated container's hosts file.
#[tokio::test]
#[ignore = "requires fluxheim-fallback.test mapped to two distinct IPv4 loopback addresses"]
async fn dns_fallback_tls_contract() {
    let host = "fluxheim-fallback.test";
    let answers = tokio::net::lookup_host((host, 0))
        .await
        .unwrap()
        .map(|addr| addr.ip())
        .collect::<Vec<_>>();
    assert_eq!(answers.len(), 2);
    assert_ne!(answers[0], answers[1]);
    assert!(answers.iter().all(|ip| ip.is_loopback() && ip.is_ipv4()));
    let listener = TcpListener::bind((answers[1], 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Reserve the first answer's port without listening, so it must refuse.
    let first = tokio::net::TcpSocket::new_v4().unwrap();
    first.bind((answers[0], port).into()).unwrap();
    let cert = native_tls_fixture();
    let tls = acceptor(&cert, b"http/1.1");
    timeout(Duration::from_secs(12), async {
        for valid in [true, false] {
            let config = ProxyConfig {
                upstream: Some(format!("{host}:{port}")),
                upstream_tls: true,
                upstream_sni: Some(if valid { "localhost" } else { "wrong.test" }.into()),
                upstream_ca_path: Some(cert.ca_path.clone()),
                ..Default::default()
            };
            let proxy =
                NativeHttp1Proxy::from_proxy_config(&config, DownstreamHttp1Policy::default())
                    .unwrap()
                    .unwrap();
            let origin = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let stream = tls.accept(tcp).await;
                if valid {
                    let mut stream = BufReader::new(stream.unwrap());
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        assert_ne!(stream.read_line(&mut head).await.unwrap(), 0);
                        assert!(head.len() < 8192);
                    }
                    assert!(head.starts_with("GET "));
                    stream
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                    stream.get_mut().flush().await.unwrap();
                } else {
                    assert!(stream.is_err());
                }
            };
            let mut req = request();
            let (response, _) = tokio::join!(proxy.upstream().unwrap().send(&mut req), origin);
            if valid {
                assert_eq!(response.unwrap().status(), 204);
            } else {
                assert!(response.is_err());
            }
        }
    })
    .await
    .expect("bounded TLS fallback qualification");
}

#[test]
fn plaintext_mixed_requires_explicit_upgrade_before_dial() {
    let mut config = ProxyConfig {
        upstream_http_version: UpstreamHttpVersion::Http1AndHttp2,
        ..Default::default()
    };
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("upstream_h2c_upgrade = true")
    );
    assert!(
        NativeHttp1Proxy::from_proxy_config(&config, DownstreamHttp1Policy::default()).is_err()
    );
    config.upstream_h2c_upgrade = true;
    config.validate().unwrap();
}

async fn setup(
    version: UpstreamHttpVersion,
    alpn: &[u8],
    idle: usize,
) -> (NativeHttp1Proxy, TcpListener, TlsAcceptor) {
    let fixture = native_tls_fixture();
    let tls = acceptor(&fixture, alpn);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = ProxyConfig {
        upstream: Some(listener.local_addr().unwrap().to_string()),
        upstream_tls: true,
        upstream_sni: Some("localhost".into()),
        upstream_ca_path: Some(fixture.ca_path.clone()),
        upstream_http_version: version,
        upstream_h2_max_streams: Some(1),
        ..Default::default()
    };
    let proxy = NativeHttp1Proxy::from_proxy_config_with_pool_size(
        &config,
        DownstreamHttp1Policy::default(),
        idle,
    )
    .unwrap()
    .unwrap();
    (proxy, listener, tls)
}

#[tokio::test]
async fn negotiated_and_explicit_h2_share_one_connection_obey_admission_and_recover_after_cancel() {
    for version in [
        UpstreamHttpVersion::Http2,
        UpstreamHttpVersion::Http1AndHttp2,
    ] {
        timeout(Duration::from_secs(10), async {
            let (proxy, listener, tls) = setup(version, b"h2", 0).await;
            let mut clients = JoinSet::new();
            let send = || {
                let upstream = proxy.upstream().unwrap().clone();
                async move { upstream.send(&mut request()).await.unwrap().status() }
            };
            let first = clients.spawn(send());
            let (socket, _) = listener.accept().await.unwrap();
            let mut h2 = h2::server::handshake(tls.accept(socket).await.unwrap())
                .await
                .unwrap();
            let held = h2.accept().await.unwrap().unwrap();
            clients.spawn(send());
            tokio::select! {
                _ = h2.accept() => panic!("second stream admitted while the first is active"),
                _ = listener.accept() => panic!("opened another connection instead of waiting"),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            first.abort();
            assert!(
                clients
                    .join_next()
                    .await
                    .unwrap()
                    .unwrap_err()
                    .is_cancelled()
            );
            drop(held);
            let (_, mut response) = h2.accept().await.unwrap().unwrap();
            response
                .send_response(
                    http::Response::builder().status(204).body(()).unwrap(),
                    true,
                )
                .unwrap();
            h2.graceful_shutdown();
            let (status, _) = tokio::join!(
                clients.join_next(),
                std::future::poll_fn(|cx| h2.poll_closed(cx))
            );
            assert_eq!(status.unwrap().unwrap(), 204);
        })
        .await
        .expect("bounded TLS/H2 test");
    }
}

#[tokio::test]
async fn cold_and_warm_tls_h2_responses_can_outlast_connection_setup_budget() {
    for version in [
        UpstreamHttpVersion::Http2,
        UpstreamHttpVersion::Http1AndHttp2,
    ] {
        timeout(Duration::from_secs(12), async {
            let (proxy, listener, tls) = setup(version, b"h2", 0).await;
            let upstream = proxy
                .upstream()
                .unwrap()
                .clone()
                .with_total_connection_timeout(Some(Duration::from_millis(700)));
            let origin = async {
                let (socket, _) = listener.accept().await.unwrap();
                let mut h2 = h2::server::handshake(tls.accept(socket).await.unwrap())
                    .await
                    .unwrap();
                for _ in 0..2 {
                    let (_, mut reply) = h2.accept().await.unwrap().unwrap();
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    reply
                        .send_response(
                            http::Response::builder().status(204).body(()).unwrap(),
                            true,
                        )
                        .unwrap();
                }
                h2.graceful_shutdown();
                let _ = std::future::poll_fn(|cx| h2.poll_closed(cx)).await;
            };
            let client = async {
                for _ in 0..2 {
                    assert_eq!(upstream.send(&mut request()).await.unwrap().status(), 204);
                }
            };
            tokio::join!(client, origin);
        })
        .await
        .expect("bounded cold and warm response test");
    }
}

#[tokio::test]
async fn stalled_tls_handshake_is_not_allowed_the_response_budget() {
    for version in [
        UpstreamHttpVersion::Http2,
        UpstreamHttpVersion::Http1AndHttp2,
    ] {
        let (proxy, _listener, _tls) = setup(version, b"h2", 0).await;
        let upstream = proxy
            .upstream()
            .unwrap()
            .clone()
            .with_total_connection_timeout(Some(Duration::from_millis(150)));
        let err = timeout(Duration::from_secs(3), upstream.send(&mut request()))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("total connection timeout"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn negotiated_http2_reconnects_after_graceful_goaway() {
    timeout(Duration::from_secs(10), async {
        let (proxy, listener, tls) = setup(UpstreamHttpVersion::Http1AndHttp2, b"h2", 1).await;
        for _ in 0..2 {
            let origin = async {
                let (socket, _) = listener.accept().await.unwrap();
                let mut h2 = h2::server::handshake(tls.accept(socket).await.unwrap())
                    .await
                    .unwrap();
                let (inbound, mut reply) = h2.accept().await.unwrap().unwrap();
                assert_eq!(inbound.uri().authority().unwrap().as_str(), "example.test");
                reply
                    .send_response(
                        http::Response::builder().status(204).body(()).unwrap(),
                        true,
                    )
                    .unwrap();
                h2.graceful_shutdown();
                // The peer may close the socket as soon as it consumes GOAWAY.
                let _ = std::future::poll_fn(|cx| h2.poll_closed(cx)).await;
            };
            let mut outbound = request();
            let (response, _) = tokio::join!(proxy.upstream().unwrap().send(&mut outbound), origin);
            assert_eq!(response.unwrap().status(), 204);
        }
    })
    .await
    .expect("bounded GOAWAY recovery test");
}

#[tokio::test]
async fn negotiated_http1_reuses_only_keepalive_connections() {
    timeout(Duration::from_secs(10), async {
        let (proxy, listener, tls) =
            setup(UpstreamHttpVersion::Http1AndHttp2, b"http/1.1", 1).await;
        let client = async {
            for _ in 0..3 {
                assert_eq!(
                    proxy
                        .upstream()
                        .unwrap()
                        .send(&mut request())
                        .await
                        .unwrap()
                        .status(),
                    204
                );
            }
        };
        let origin = async {
            for requests in [2, 1] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
                for index in 0..requests {
                    let mut line = String::new();
                    loop {
                        line.clear();
                        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let connection = if index + 1 == requests {
                        "close"
                    } else {
                        "keep-alive"
                    };
                    stream
                        .get_mut()
                        .write_all(
                            format!("HTTP/1.1 204 No Content\r\nConnection: {connection}\r\n\r\n")
                                .as_bytes(),
                        )
                        .await
                        .unwrap();
                    stream.get_mut().flush().await.unwrap();
                }
            }
        };
        tokio::join!(client, origin);
    })
    .await
    .expect("bounded negotiated HTTP/1 reuse test");
}
