use super::*;
use crate::NativeHttp1RouteProxyRoute;
use crate::native_http1::NativeTlsHttp2Dispatch;
use rcgen::{CertificateParams, DnType, KeyPair};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;

fn proxy(origin: std::net::SocketAddr) -> Arc<NativeHttp1RouteProxy> {
    let mut headers = fluxheim_config::RequestHeaderPolicyOverlayConfig::default();
    for (name, variable) in [
        ("host", "host"),
        ("x-client", "remote_addr"),
        ("x-public-host", "host"),
        ("user-agent", "http.user-agent"),
        ("x-agent", "http.user-agent"),
        ("x-tls", "tls.version"),
        ("x-cipher", "tls.cipher"),
        ("x-org", "tls.client_cert_organization"),
        ("x-serial", "tls.client_cert_serial"),
        ("x-cert", "tls.client_cert_sha256"),
        ("x-scheme", "scheme"),
    ] {
        headers.add.insert(name.into(), format!("{{{variable}}}"));
    }
    let route = NativeHttp1RouteProxyRoute::prefix("/", Vec::new(), proxy_for(origin))
        .with_request_header_policy(&headers);
    #[cfg(not(feature = "privacy-mode"))]
    let route = route.with_trusted_sources(&[
        crate::ProxyProtocolTrustedSource::Ip("127.0.0.1".parse().unwrap()),
        crate::ProxyProtocolTrustedSource::Ip("203.0.113.10".parse().unwrap()),
    ]);
    Arc::new(NativeHttp1RouteProxy::new(vec![route], None))
}

fn dispatch() -> NativeTlsHttp2Dispatch {
    NativeTlsHttp2Dispatch {
        policy: Default::default(),
        http1_allowed: true,
        http2_allowed: true,
    }
}

#[cfg(feature = "tls-rustls-backend")]
pub(super) async fn connect(
    tasks: &mut JoinSet<()>,
    listener: TcpListener,
    router: Arc<NativeHttp1RouteProxy>,
    leaf: &rcgen::Certificate,
    key: &KeyPair,
    mtls: bool,
    h2: bool,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    use rustls::pki_types::{PrivateKeyDer, ServerName, pem::PemObject};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let addr = listener.local_addr().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(leaf.der().clone()).unwrap();
    let private = || PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
    let server = rustls::ServerConfig::builder();
    let server = if mtls {
        server.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder(Arc::new(roots.clone()))
                .build()
                .unwrap(),
        )
    } else {
        server.with_no_client_auth()
    };
    let mut server = server
        .with_single_cert(vec![leaf.der().clone()], private())
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let client = rustls::ClientConfig::builder().with_root_certificates(roots);
    let mut client = if mtls {
        client
            .with_client_auth_cert(vec![leaf.der().clone()], private())
            .unwrap()
    } else {
        client.with_no_client_auth()
    };
    client.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    tasks.spawn(async move {
        crate::native_http1::serve_native_http1_and_http2_rustls_listener(
            listener,
            Default::default(),
            Arc::new(server),
            dispatch(),
            crate::ProxyProtocolPolicy::Off,
            router,
            std::future::pending(),
        )
        .await
        .unwrap();
    });
    let stream = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()),
        h2
    );
    stream
}

#[cfg(all(not(feature = "tls-rustls-backend"), feature = "tls-openssl-backend"))]
pub(super) async fn connect(
    tasks: &mut JoinSet<()>,
    listener: TcpListener,
    router: Arc<NativeHttp1RouteProxy>,
    leaf: &rcgen::Certificate,
    key: &KeyPair,
    mtls: bool,
    h2: bool,
) -> tokio_openssl::SslStream<TcpStream> {
    use openssl::{
        pkey::PKey,
        ssl::{AlpnError, SslAcceptor, SslConnector, SslMethod, SslVerifyMode, select_next_proto},
        x509::X509,
    };
    let addr = listener.local_addr().unwrap();
    let leaf = X509::from_der(leaf.der()).unwrap();
    let key = PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap();
    let mut server = SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).unwrap();
    server.set_certificate(&leaf).unwrap();
    server.set_private_key(&key).unwrap();
    server.set_alpn_select_callback(|_, offered| {
        select_next_proto(b"\x02h2\x08http/1.1", offered).ok_or(AlpnError::ALERT_FATAL)
    });
    let mut client = SslConnector::builder(SslMethod::tls_client()).unwrap();
    client.cert_store_mut().add_cert(leaf.clone()).unwrap();
    if mtls {
        server.cert_store_mut().add_cert(leaf.clone()).unwrap();
        server.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        client.set_certificate(&leaf).unwrap();
        client.set_private_key(&key).unwrap();
    }
    client
        .set_alpn_protos(if h2 { b"\x02h2" } else { b"\x08http/1.1" })
        .unwrap();
    let server = Arc::new(server.build());
    tasks.spawn(async move {
        crate::native_http1::serve_native_http1_and_http2_openssl_listener(
            listener,
            Default::default(),
            server,
            dispatch(),
            crate::ProxyProtocolPolicy::Off,
            router,
            std::future::pending(),
        )
        .await
        .unwrap();
    });
    let ssl = client
        .build()
        .configure()
        .unwrap()
        .into_ssl("localhost")
        .unwrap();
    let mut stream =
        tokio_openssl::SslStream::new(ssl, TcpStream::connect(addr).await.unwrap()).unwrap();
    std::pin::Pin::new(&mut stream).connect().await.unwrap();
    assert_eq!(
        stream.ssl().selected_alpn_protocol() == Some(b"h2".as_slice()),
        h2
    );
    stream
}

#[tokio::test]
async fn header_templates_reach_real_origin_only_from_negotiated_context() {
    for h2 in [false, true] {
        for mtls in [false, true] {
            tokio::time::timeout(Duration::from_secs(8), exchange(h2, mtls))
                .await
                .unwrap();
        }
    }
}

async fn exchange(h2: bool, mtls: bool) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Fixture Organization");
    params.serial_number = Some(0x8abc_u64.into());
    let leaf = params.self_signed(&key).unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let router = proxy(origin.local_addr().unwrap());
    let mut tasks = JoinSet::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut stream = connect(&mut tasks, listener, router, &leaf, &key, mtls, h2).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    tasks.spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let data = crate::native_http1_test_utils::read_request_head(&mut stream).await;
        tx.send(String::from_utf8(data).unwrap()).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    if h2 {
        let (client, connection) = h2::client::handshake(stream).await.unwrap();
        tasks.spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        let request = http::Request::builder()
            .uri("https://localhost/")
            .header("user-agent", "sample")
            .header("x-forwarded-for", "198.51.100.9, 203.0.113.10")
            .header("x-cert", "untrusted")
            .header("x-org", "untrusted")
            .header("x-serial", "untrusted")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
    } else {
        stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: sample\r\nX-Forwarded-For: 198.51.100.9, 203.0.113.10\r\nX-Org: untrusted\r\nX-Cert: untrusted\r\nX-Serial: untrusted\r\nConnection: close\r\n\r\n").await.unwrap();
        assert!(
            crate::native_http1_tests::read_response(&mut stream)
                .await
                .starts_with("HTTP/1.1 200 ")
        );
    }
    let data = rx.await.unwrap();
    assert!(!data.contains("untrusted"));
    for field in ["x-real-ip", "x-client", "x-forwarded-for"] {
        #[cfg(not(feature = "privacy-mode"))]
        assert!(
            data.contains(&format!("\r\n{field}: 198.51.100.9\r\n")),
            "{field}"
        );
        #[cfg(feature = "privacy-mode")]
        assert!(!data.contains(&format!("\r\n{field}:")), "{field}");
    }
    assert_eq!(data.matches("\r\nhost: localhost\r\n").count(), 1);
    assert!(data.contains("\r\nx-public-host: localhost\r\n"));
    assert!(data.contains("\r\nuser-agent: sample\r\n"));
    assert!(data.contains("\r\nx-scheme: https\r\n"));
    assert!(data.contains("\r\nx-agent: sample\r\n"));
    for name in ["x-cipher", "x-tls"] {
        let prefix = format!("{name}: ");
        let mut values = data.lines().filter_map(|line| line.strip_prefix(&prefix));
        assert!(!values.next().unwrap().is_empty());
        assert!(values.next().is_none());
    }
    let mut fingerprint = String::new();
    for byte in Sha256::digest(leaf.der()) {
        use std::fmt::Write as _;
        write!(&mut fingerprint, "{byte:02x}").unwrap();
    }
    for (field, expected) in [
        ("x-org", "Fixture Organization"),
        ("x-serial", "8ABC"),
        ("x-cert", fingerprint.as_str()),
    ] {
        let actual: Vec<_> = data
            .lines()
            .filter_map(|line| line.strip_prefix(&format!("{field}: ")))
            .collect();
        if mtls {
            assert_eq!(actual, [expected], "{field}");
        } else {
            assert!(actual.is_empty(), "{field}");
        }
    }
    tasks.shutdown().await;
}
