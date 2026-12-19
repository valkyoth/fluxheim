use std::time::Duration;

use super::*;
use fluxheim_config::{DownstreamProxyProtocol, StaticCertificateConfig, TlsAlpnPolicy, TlsConfig};

#[tokio::test]
async fn https_proxy_protocol_preserves_client_identity_for_h1_and_h2() {
    #[cfg(feature = "tls-rustls-backend")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    for mode in [
        DownstreamProxyProtocol::Off,
        DownstreamProxyProtocol::V1,
        DownstreamProxyProtocol::V2,
    ] {
        for alpn in [TlsAlpnPolicy::Http1, TlsAlpnPolicy::Http1AndHttp2] {
            tokio::time::timeout(Duration::from_secs(10), async {
                let certificate = temporary_localhost_certificate();
                let upstream =
                    crate::native_runtime_http1_proxy_tests::upstream_assert_client_identity(
                        if mode == DownstreamProxyProtocol::Off {
                            "127.0.0.1"
                        } else {
                            "203.0.113.10"
                        },
                    )
                    .await;
                let mut config = fluxheim_config::Config::default();
                config.server.listen.clear();
                config.server.tls_listen = vec!["127.0.0.1:0".into()];
                config.server.proxy_protocol = mode;
                config.server.trusted_proxies = vec!["127.0.0.1".into()];
                if mode == DownstreamProxyProtocol::Off {
                    config.server.limits.max_connections_per_client = 1;
                    config.server.limits.max_connections_per_trusted_proxy = Some(2);
                }
                config.proxy.upstream = Some(upstream.to_string());
                config.tls = TlsConfig {
                    enabled: true,
                    alpn,
                    certificates: vec![StaticCertificateConfig {
                        cert_path: certificate.cert_path.clone(),
                        key_path: certificate.key_path.clone(),
                    }],
                    ..TlsConfig::default()
                };
                // OpenSSL uses a reloadable certificate store only with SNI.
                let mut vhost: fluxheim_config::VhostConfig =
                    serde_json::from_str(r#"{"name":"edge","hosts":["localhost"]}"#).unwrap();
                vhost.tls.enabled = true;
                vhost.tls.certificate = Some(config.tls.certificates[0].clone());
                vhost.proxy = config.proxy.clone();
                config.vhosts.push(vhost);
                config.server.default_vhost = Some("edge".into());
                let plan = ServerPlan::from_config(&config).unwrap();
                assert!(plan.native_runtime_cutover_summary().is_ready());
                let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
                    .await
                    .unwrap();
                let address = runtime.local_addrs()[0];
                let supervisor = NativeBackgroundSupervisor::new();
                #[cfg(feature = "tls-rustls-backend")]
                let certificates = runtime.rustls_certificate_resolver().unwrap();
                #[cfg(not(feature = "tls-rustls-backend"))]
                let certificates = runtime.openssl_certificate_store().unwrap();
                let handle = runtime.start(&supervisor);
                certificates.reload().unwrap();
                let source = Some("203.0.113.10:43210".parse().unwrap());
                let mut held = None;
                let prefix = match mode {
                    DownstreamProxyProtocol::Off => {
                        // Keep the first socket in TLS setup while the second completes.
                        held = Some(tokio::net::TcpStream::connect(address).await.unwrap());
                        Vec::new()
                    }
                    DownstreamProxyProtocol::V1 => {
                        fluxheim_protocol::proxy_protocol_v1_header(source, Some(address))
                    }
                    DownstreamProxyProtocol::V2 => {
                        fluxheim_protocol::proxy_protocol_v2_header(source, Some(address))
                    }
                };
                if alpn == TlsAlpnPolicy::Http1 {
                    let response =
                        downstream_tls_get_with_preamble(address, certificate.cert_pem, &prefix)
                            .await;
                    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
                    assert!(response.ends_with("proxy-ok"));
                } else {
                    let body =
                        downstream_tls_h2_get_with_preamble(address, certificate.cert_pem, &prefix)
                            .await;
                    assert_eq!(body, "proxy-ok");
                }
                drop(held);
                assert!(supervisor.shutdown());
                for result in handle.join().await {
                    result.unwrap();
                }
            })
            .await
            .expect("bounded HTTPS PROXY exchange");
        }
    }
}

#[tokio::test]
async fn https_proxy_protocol_rejects_bad_or_stalled_preambles_before_tls() {
    use crate::{
        DownstreamHttp1Policy, ProxyProtocolPolicy, native_http1::proxy_source_with_timeout,
    };
    use std::io::ErrorKind;
    let peer = "127.0.0.1:32100".parse().unwrap();
    let mut config = fluxheim_config::Config::default();
    config.server.trusted_proxies = vec!["127.0.0.1".into()];
    let policy =
        DownstreamHttp1Policy::default().with_request_head_timeout(Duration::from_millis(50));
    for mode in [DownstreamProxyProtocol::V1, DownstreamProxyProtocol::V2] {
        config.server.proxy_protocol = mode;
        let plan = ServerPlan::from_config(&config).unwrap();
        let proxy = plan.proxy_protocol();
        assert_ne!(proxy, &ProxyProtocolPolicy::Off);
        for bad in [
            vec![0; 128],
            vec![0xff; 128],
            b"PROXY broken\r\n".to_vec(),
            b"PROXY TCP4 192.0.2.1".to_vec(),
            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\xff\xff".to_vec(),
        ] {
            let mut input = bad.as_slice();
            assert!(
                proxy_source_with_timeout(&mut input, proxy, peer, policy)
                    .await
                    .is_err()
            );
        }
        let (mut input, _held) = tokio::io::duplex(128);
        let err = proxy_source_with_timeout(&mut input, proxy, peer, policy)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::NativeHttp1Error::Io(e) if e.kind() == ErrorKind::TimedOut));
        let mut input = b"unconsumed".as_slice();
        let err =
            proxy_source_with_timeout(&mut input, proxy, "192.0.2.9:8080".parse().unwrap(), policy)
                .await
                .unwrap_err();
        assert!(
            matches!(err, crate::NativeHttp1Error::Io(e) if e.kind() == ErrorKind::PermissionDenied)
        );
        assert_eq!(input, b"unconsumed");
    }
}
