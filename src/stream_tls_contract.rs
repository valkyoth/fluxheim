use super::*;
use rcgen::{Certificate, CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn direct_connector_rejects_unenforceable_identity_before_file_access() {
    let mut route = StreamRouteConfig {
        upstream: Some("127.0.0.1:9443".into()),
        upstream_tls: true,
        ..Default::default()
    };
    assert!(StreamUpstreamTlsConnector::from_route(&route).is_err());
    route.upstream_sni = Some("routing.example.test".to_owned());
    route.upstream_alternative_cn = Some("identity.example.test:443".to_owned());
    assert!(StreamUpstreamTlsConnector::from_route(&route).is_err());
    route.upstream_alternative_cn = Some("identity.example.test".to_owned());
    route.upstream_verify_hostname = false;
    assert!(StreamUpstreamTlsConnector::from_route(&route).is_err());
    route.upstream_verify_cert = false;
    assert!(StreamUpstreamTlsConnector::from_route(&route).is_err());
    route.upstream_tls = false;
    assert!(StreamUpstreamTlsConnector::from_route(&route).is_err());
}

#[cfg(feature = "tls-rustls-backend")]
async fn accept(
    stream: TcpStream,
    leaf: &Certificate,
    key: &KeyPair,
    client_ca: Option<&Certificate>,
) -> Option<(FluxStream, String)> {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    let builder = rustls::ServerConfig::builder();
    let server = if let Some(ca) = client_ca {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .unwrap(),
        )
    } else {
        builder.with_no_client_auth()
    };
    let server = server
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
        .accept(stream)
        .await
        .ok()?;
    let name = tls.get_ref().1.server_name().unwrap().to_owned();
    Some((Box::new(tls), name))
}

#[cfg(all(feature = "tls-openssl", not(feature = "tls-rustls-backend")))]
async fn accept(
    stream: TcpStream,
    leaf: &Certificate,
    key: &KeyPair,
    client_ca: Option<&Certificate>,
) -> Option<(FluxStream, String)> {
    use openssl::pkey::PKey;
    use openssl::ssl::{NameType, Ssl, SslAcceptor, SslMethod};
    use openssl::x509::X509;
    let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    server
        .set_certificate(&X509::from_der(leaf.der()).unwrap())
        .unwrap();
    server
        .set_private_key(&PKey::private_key_from_der(&key.serialize_der()).unwrap())
        .unwrap();
    if let Some(ca) = client_ca {
        server
            .cert_store_mut()
            .add_cert(X509::from_der(ca.der()).unwrap())
            .unwrap();
        server.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    }
    let ssl = Ssl::new(server.build().context()).unwrap();
    let mut tls = SslStream::new(ssl, stream).unwrap();
    std::pin::Pin::new(&mut tls).accept().await.ok()?;
    let name = tls
        .ssl()
        .servername(NameType::HOST_NAME)
        .unwrap()
        .to_owned();
    Some((Box::new(tls), name))
}

async fn handshake(
    route: &StreamRouteConfig,
    leaf: &Certificate,
    key: &KeyPair,
    client_ca: Option<&Certificate>,
) -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connector = StreamUpstreamTlsConnector::from_route(route)
        .unwrap()
        .unwrap();
    let client = async {
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let authority = route.upstream.as_ref().unwrap();
        let Ok(mut tls) = connector.connect(authority, stream).await else {
            return false;
        };
        if tls.write_u8(42).await.is_err() {
            return false;
        }
        tls.read_u8().await.ok() == Some(43)
    };
    let origin = async {
        let (stream, _) = listener.accept().await.unwrap();
        let Some((mut tls, sni)) = accept(stream, leaf, key, client_ca).await else {
            return false;
        };
        let expected = route
            .upstream_sni
            .as_deref()
            .unwrap_or("route.example.test");
        assert_eq!(sni, expected);
        if tls.read_u8().await.ok() != Some(42) {
            return false;
        }
        tls.write_u8(43).await.unwrap();
        let _ = tls.shutdown().await;
        true
    };
    let (client, origin) = tokio::join!(client, origin);
    assert_eq!(client, origin);
    origin
}

#[tokio::test]
async fn stream_identity_override_preserves_sni_chain_usage_dates_and_client_authentication() {
    use rcgen::{BasicConstraints, IsCa, Issuer};
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider().unwrap();
    let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Stream CA");
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(params, ca_key);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["identity.example.test".to_owned()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = params.signed_by(&key, &issuer).unwrap();
    let mut route = StreamRouteConfig {
        upstream: Some("127.0.0.1:9443".into()),
        upstream_tls: true,
        upstream_sni: Some("route.example.test".into()),
        upstream_ca_path: Some(ca_path.clone()),
        ..Default::default()
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        assert!(!handshake(&route, &leaf, &key, None).await);
        route.upstream_alternative_cn = Some("identity.example.test".into());
        assert!(handshake(&route, &leaf, &key, None).await);
        route.upstream_sni = None;
        route.upstream = Some("route.example.test:9443".into());
        assert!(handshake(&route, &leaf, &key, None).await);
        route.upstream_sni = Some("identity.example.test".into());
        route.upstream_alternative_cn = Some("other.example.test".into());
        assert!(!handshake(&route, &leaf, &key, None).await);
        route.upstream_alternative_cn = None;
        assert!(handshake(&route, &leaf, &key, None).await);
        route.upstream_sni = Some("route.example.test".into());
        route.upstream_alternative_cn = Some("identity.example.test".into());
        let untrusted = params.self_signed(&key).unwrap();
        assert!(!handshake(&route, &untrusted, &key, None).await);
        let mut expired = params.clone();
        expired.not_before = rcgen::date_time_ymd(2010, 1, 1);
        expired.not_after = rcgen::date_time_ymd(2011, 1, 1);
        let expired = expired.signed_by(&key, &issuer).unwrap();
        assert!(!handshake(&route, &expired, &key, None).await);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let wrong_usage = params.signed_by(&key, &issuer).unwrap();
        assert!(!handshake(&route, &wrong_usage, &key, None).await);
        let mut chain_only = route.clone();
        chain_only.upstream_alternative_cn = None;
        chain_only.upstream_verify_hostname = false;
        assert!(handshake(&chain_only, &leaf, &key, None).await);
        assert!(!handshake(&chain_only, &untrusted, &key, None).await);
        assert!(!handshake(&route, &leaf, &key, Some(&ca)).await);
        let client_key = KeyPair::generate().unwrap();
        let client = params.signed_by(&client_key, &issuer).unwrap();
        let cert_path = dir.path().join("client.pem");
        let key_path = tempfile::NamedTempFile::new_in(dir.path())
            .unwrap()
            .into_temp_path();
        std::fs::write(&cert_path, client.pem()).unwrap();
        std::fs::write(&key_path, client_key.serialize_pem()).unwrap();
        route.upstream_client_cert_path = Some(cert_path);
        route.upstream_client_key_path = Some(key_path.to_path_buf());
        assert!(handshake(&route, &leaf, &key, Some(&ca)).await);
    })
    .await
    .unwrap();
}
