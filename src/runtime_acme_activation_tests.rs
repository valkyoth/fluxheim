use super::{ActivationMonitor, DownstreamCertificateReloader};
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[test]
fn background_reload_policy_controls_real_tls_handshakes() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(15), check_activation())
            .await
            .unwrap();
    });
}

async fn check_activation() {
    crate::tls::install_rustls_crypto_provider().unwrap();
    let root = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let paths = fluxheim_acme::managed_certificate_paths(root.path(), "example");
    let generation = paths.cert_path.with_file_name(".reload-generation");
    let files = fluxheim_config::StaticCertificateConfig {
        cert_path: paths.cert_path,
        key_path: paths.key_path,
    };
    let pair = || rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let initial = pair();
    let next = pair();
    let anchors = root.path().join("anchors.pem");
    std::fs::write(&anchors, initial.cert.pem() + &next.cert.pem()).unwrap();
    let install = |cert: &rcgen::CertifiedKey<rcgen::KeyPair>| {
        fluxheim_acme::install_managed_certificate_with_roots(
            root.path(),
            "example",
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            &["localhost".to_owned()],
            Some(&anchors),
        )
        .unwrap();
    };
    install(&initial);
    let mut config = fluxheim_config::Config::default();
    config.tls.enabled = true;
    config.tls.certificates.push(files.clone());
    let selector = fluxheim_tls::DownstreamCertificateSelector::from_config(&config).unwrap();
    let resolver =
        Arc::new(fluxheim_tls::RustlsDownstreamCertificateResolver::new(&selector).unwrap());
    let handle = DownstreamCertificateReloader::Rustls(resolver.clone());
    config.tls.acme.enabled = true;
    config.tls.acme.storage = Some(root.path().to_owned());
    config.tls.acme.renewal.enabled = true;
    config.vhosts.push(
        toml::from_str(
            r#"
        name = "example"
        hosts = ["localhost"]
        [tls]
        enabled = true
        [tls.acme]
        enabled = true
    "#,
        )
        .unwrap(),
    );
    config.tls.acme.renewal.reload_after_renewal = false;
    assert!(ActivationMonitor::new(&config, Some(handle.clone())).is_none());
    config.tls.acme.renewal.reload_after_renewal = true;
    assert!(ActivationMonitor::new(&config, None).is_none());
    let mut monitor = ActivationMonitor::new(&config, Some(handle)).unwrap();
    let server = tokio_rustls::TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    ));
    let mut roots = rustls::RootCertStore::empty();
    for cert in [&initial, &next] {
        roots.add(cert.cert.der().clone()).unwrap();
    }
    let mut client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let client = tokio_rustls::TlsConnector::from(Arc::new(client));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handshake = || async {
        let outbound = async {
            let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            client
                .connect("localhost".try_into().unwrap(), stream)
                .await
                .unwrap()
        };
        let inbound = async {
            server
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap()
        };
        futures::future::join(outbound, inbound).await
    };
    let (mut established, mut remote) = handshake().await;
    install(&next);
    assert!(!monitor.reconcile().await.unwrap());
    assert_eq!(
        &handshake().await.0.get_ref().1.peer_certificates().unwrap()[0],
        initial.cert.der()
    );
    // No renewal outcome or in-process notification reaches this resolver.
    std::fs::write(&generation, [b'a'; 32]).unwrap();
    let supervisor = fluxheim_runtime::NativeBackgroundSupervisor::new();
    let task = supervisor.spawn_service(monitor.service());
    assert!(task.is_critical());
    loop {
        let (connection, _) = handshake().await;
        if &connection.get_ref().1.peer_certificates().unwrap()[0] == next.cert.der() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(supervisor.shutdown());
    task.join().await.unwrap();
    assert!(supervisor.critical_failure().is_none());
    assert!(!monitor.reconcile().await.unwrap());
    assert_eq!(
        &handshake().await.0.get_ref().1.peer_certificates().unwrap()[0],
        next.cert.der()
    );
    established.write_all(b"x").await.unwrap();
    established.flush().await.unwrap();
    assert_eq!(remote.read_u8().await.unwrap(), b'x');
    std::fs::write(&files.cert_path, initial.cert.pem()).unwrap();
    std::fs::write(&generation, [b'b'; 32]).unwrap();
    assert!(monitor.reconcile().await.is_err());
    assert_eq!(
        &handshake().await.0.get_ref().1.peer_certificates().unwrap()[0],
        next.cert.der()
    );
    std::fs::write(&files.key_path, initial.signing_key.serialize_pem()).unwrap();
    assert!(monitor.reconcile().await.unwrap());
    assert_eq!(
        &handshake().await.0.get_ref().1.peer_certificates().unwrap()[0],
        initial.cert.der()
    );
    assert!(!monitor.reconcile().await.unwrap());
    // An unreadable second marker must not suppress the first pair, nor
    // acknowledge the second pair until its marker becomes readable again.
    let other = fluxheim_acme::managed_certificate_paths(root.path(), "other");
    let other_marker = other.cert_path.with_file_name(".reload-generation");
    std::fs::create_dir_all(other_marker.parent().unwrap()).unwrap();
    std::fs::write(&other_marker, b"invalid").unwrap();
    monitor.paths = vec![monitor.paths[0].clone(), other].into();
    monitor.loaded.lock().unwrap().push(None);
    std::fs::write(&generation, [b'c'; 32]).unwrap();
    assert!(monitor.reconcile().await.unwrap());
    assert!(monitor.reconcile().await.is_err());
    std::fs::write(&other_marker, [b'd'; 32]).unwrap();
    assert!(monitor.reconcile().await.unwrap());
    assert!(!monitor.reconcile().await.unwrap());

    install(&next);
    std::fs::write(&generation, b"invalid").unwrap();
    assert!(monitor.reconcile().await.is_err());
    assert!(
        tokio::task::spawn_blocking(move || {
            let _scan = monitor.loaded.lock().unwrap();
            monitor.reload_blocking(true)
        })
        .await
        .unwrap()
        .unwrap()
    );
    assert_eq!(
        &handshake().await.0.get_ref().1.peer_certificates().unwrap()[0],
        next.cert.der()
    );
}
