use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;

use fluxheim_config::{TlsCipherSuite, TlsClientAuthConfig, TlsClientAuthMode};
use openssl::ssl::{SslConnector, SslVerifyMode};
use openssl::{pkey::PKey, rsa::Rsa, ssl::Ssl, x509::X509};

use super::client_auth::{OpenSslClientAuthPolicy, apply_client_auth};
use super::*;
use crate::tls_input::{MAX_CA_CERTIFICATES, MAX_CRL_COUNT};

#[test]
fn tls13_only_allowlist_disables_tls12_defaults() {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    let tls = TlsConfig {
        min_protocol: Some(TlsProtocolVersion::Tls12),
        cipher_suites: vec![TlsCipherSuite::Tls13Aes256GcmSha384],
        ..TlsConfig::default()
    };
    apply_test_tls_policy(&mut builder, &tls);
    assert_eq!(builder.min_proto_version(), Some(SslVersion::TLS1_3));
    assert_eq!(builder.max_proto_version(), None);
}

#[test]
fn tls12_only_allowlist_disables_tls13_defaults() {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    let tls = TlsConfig {
        min_protocol: Some(TlsProtocolVersion::Tls12),
        cipher_suites: vec![TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256],
        ..TlsConfig::default()
    };
    apply_test_tls_policy(&mut builder, &tls);
    assert_eq!(builder.min_proto_version(), Some(SslVersion::TLS1_2));
    assert_eq!(builder.max_proto_version(), Some(SslVersion::TLS1_2));
}

#[test]
fn client_auth_disables_session_cache_and_tickets() {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let ca_path = directory.path().join("ca.pem");
    std::fs::copy("../../tests/fixtures/tls/localhost-cert.pem", &ca_path).unwrap();
    for mode in [TlsClientAuthMode::Optional, TlsClientAuthMode::Required] {
        let tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode,
                ca_path: Some(ca_path.clone()),
                crl_path: None,
            },
            ..TlsConfig::default()
        };
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        let auth = OpenSslClientAuthPolicy::load(&tls).unwrap();
        apply_tls_policy(&mut builder, &tls, &auth, 16).unwrap();
        assert_eq!(
            builder.set_session_cache_mode(SslSessionCacheMode::SERVER),
            SslSessionCacheMode::OFF
        );
        assert!(builder.options().contains(SslOptions::NO_TICKET));
        assert!(builder.options().contains(SslOptions::NO_RENEGOTIATION));
        assert_eq!(builder.build().into_context().num_tickets(), 0);
    }
}

#[test]
fn ordinary_openssl_listener_disables_stateless_tickets() {
    let tls = TlsConfig::default();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    let auth = OpenSslClientAuthPolicy::load(&tls).unwrap();
    apply_tls_policy(&mut builder, &tls, &auth, 16).unwrap();
    assert!(builder.options().contains(SslOptions::NO_TICKET));
}

#[cfg(not(feature = "tls-openssl-fips"))]
#[test]
fn required_compliance_is_rejected_before_certificate_io() {
    let mut tls = TlsConfig::default();
    tls.fips.required = true;
    let certificate = StaticCertificateConfig {
        cert_path: PathBuf::from("does-not-exist.crt"),
        key_path: PathBuf::from("does-not-exist.key"),
    };
    assert!(matches!(
        build_openssl_downstream_acceptor(&tls, &certificate),
        Err(OpenSslDownstreamAcceptorError::Compliance(_))
    ));
    let selector = crate::listener::managed_test_selector(certificate.clone());
    assert!(matches!(
        OpenSslDownstreamCertificateStore::new(&selector, &tls, None),
        Err(OpenSslDownstreamCertificateStoreError::Certificate(
            OpenSslDownstreamAcceptorError::Compliance(_)
        ))
    ));
    let ordinary = TlsConfig::default();
    let store =
        Arc::new(OpenSslDownstreamCertificateStore::new(&selector, &ordinary, None).unwrap());
    assert!(matches!(
        build_openssl_downstream_acceptor_with_sni_store(&tls, &certificate, store),
        Err(OpenSslDownstreamAcceptorError::SniStorePolicyMismatch)
    ));
}

#[test]
fn sni_builder_rejects_mismatched_policy_and_default_certificate() {
    let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: fixture.cert_path,
        key_path: fixture.key_path,
    };
    let selector = crate::listener::managed_test_selector(certificate.clone());
    let tls = TlsConfig::default();
    let store = Arc::new(OpenSslDownstreamCertificateStore::new(&selector, &tls, None).unwrap());
    let mut other_policy = tls.clone();
    other_policy.client_auth.mode = TlsClientAuthMode::Required;
    assert!(matches!(
        build_openssl_downstream_acceptor_with_sni_store(
            &other_policy,
            &certificate,
            store.clone()
        ),
        Err(OpenSslDownstreamAcceptorError::SniStorePolicyMismatch)
    ));
    let other_certificate = StaticCertificateConfig {
        cert_path: certificate.cert_path.clone(),
        key_path: certificate.key_path.with_file_name("other-key.pem"),
    };
    assert!(matches!(
        build_openssl_downstream_acceptor_with_sni_store(&tls, &other_certificate, store),
        Err(OpenSslDownstreamAcceptorError::SniStorePolicyMismatch)
    ));
}

#[test]
fn unsupported_alpn_fails_the_handshake() {
    let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: fixture.cert_path,
        key_path: fixture.key_path,
    };
    let acceptor = build_openssl_downstream_acceptor(&TlsConfig::default(), &certificate).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        assert!(acceptor.accept(stream).is_err());
    });
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(b"\x04smtp").unwrap();
    let stream = TcpStream::connect_timeout(&address, std::time::Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    assert!(connector.build().connect("localhost", stream).is_err());
    server.join().unwrap();
}

#[test]
fn encrypted_private_key_is_rejected_without_prompt() {
    let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let private = PKey::private_key_from_pem(&std::fs::read(&fixture.key_path).unwrap()).unwrap();
    let encrypted = private
        .private_key_to_pem_pkcs8_passphrase(
            openssl::symm::Cipher::aes_256_cbc(),
            &std::process::id().to_be_bytes(),
        )
        .unwrap();
    let encrypted_path = fixture.key_path.with_extension("encrypted.pem");
    crate::test_certificates::write_private_test_file(&encrypted_path, &encrypted).unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: fixture.cert_path,
        key_path: encrypted_path,
    };
    assert!(matches!(
        load_private_key(&certificate),
        Err(OpenSslDownstreamAcceptorError::ParsePrivateKey { .. })
    ));
}

#[test]
fn certificate_chain_count_is_bounded() {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let cert_path = directory.path().join("chain.pem");
    let certificate = std::fs::read("../../tests/fixtures/tls/localhost-cert.pem").unwrap();
    let mut chain = Vec::new();
    for _ in 0..=MAX_CHAIN_CERTIFICATES {
        chain.extend_from_slice(&certificate);
    }
    std::fs::write(&cert_path, chain).unwrap();
    let config = StaticCertificateConfig {
        cert_path: cert_path.clone(),
        key_path: PathBuf::from("unused"),
    };
    assert!(matches!(
        load_certificate_chain(&config),
        Err(OpenSslDownstreamAcceptorError::TooManyCertificates { path, .. }) if path == cert_path
    ));
}

#[test]
fn client_auth_ca_certificate_count_is_bounded() {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let ca_path = directory.path().join("ca.pem");
    let certificate = std::fs::read("../../tests/fixtures/tls/localhost-cert.pem").unwrap();
    let mut file = std::fs::File::create(&ca_path).unwrap();
    for _ in 0..=MAX_CA_CERTIFICATES {
        file.write_all(&certificate).unwrap();
    }
    let tls = TlsConfig {
        client_auth: TlsClientAuthConfig {
            mode: TlsClientAuthMode::Required,
            ca_path: Some(ca_path.clone()),
            crl_path: None,
        },
        ..TlsConfig::default()
    };
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    assert!(matches!(
        apply_client_auth(&mut builder, &tls),
        Err(OpenSslDownstreamAcceptorError::TooManyClientAuthCa { path, .. }) if path == ca_path
    ));
}

#[test]
fn client_auth_crl_rejects_revoked_certificate_handshake() {
    assert!(client_auth_handshake_succeeds(ClientAuthCrl::None));
    assert!(!client_auth_handshake_succeeds(ClientAuthCrl::Revoked));
}

#[test]
fn client_auth_crl_rejects_expired_revocation_list_handshake() {
    assert!(!client_auth_handshake_succeeds(ClientAuthCrl::Expired));
}

#[test]
fn client_auth_crl_bundle_accepts_hierarchical_client_chain_handshake() {
    assert!(!hierarchical_client_auth_handshake_succeeds(false));
    assert!(hierarchical_client_auth_handshake_succeeds(true));
}

#[test]
fn client_auth_crl_count_is_bounded() {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let fixture = crate::test_certificates::revoked_client_certificate_fixture();
    let ca_path = directory.path().join("client-ca.pem");
    let crl_path = directory.path().join("client-crls.pem");
    std::fs::write(&ca_path, fixture.ca_pem).unwrap();
    std::fs::write(&crl_path, fixture.crl_pem.repeat(MAX_CRL_COUNT + 1)).unwrap();
    let tls = TlsConfig {
        client_auth: TlsClientAuthConfig {
            mode: TlsClientAuthMode::Required,
            ca_path: Some(ca_path),
            crl_path: Some(crl_path.clone()),
        },
        ..TlsConfig::default()
    };
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();

    assert!(matches!(
        apply_client_auth(&mut builder, &tls),
        Err(OpenSslDownstreamAcceptorError::InvalidClientAuthCrlCount {
            path,
            count,
            maximum: MAX_CRL_COUNT,
        }) if path == crl_path && count == MAX_CRL_COUNT + 1
    ));
}

#[test]
fn sni_client_auth_policy_and_session_cache_are_globally_bounded() {
    assert_eq!(
        validate_openssl_sni_context_budget(3, 0).unwrap(),
        (OPENSSL_SESSION_CACHE_BUDGET / 4) as i32
    );
    assert!(matches!(
        validate_openssl_sni_context_budget(1024, MAX_PROJECTED_OPENSSL_SNI_POLICY_BYTES / 1024,),
        Err(OpenSslDownstreamCertificateStoreError::ClientAuthPolicyBudgetExceeded { .. })
    ));
}

#[test]
fn sni_store_reload_rejects_mismatched_certificate_key_without_replacing_context() {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let cert_path = directory.path().join("certificate.pem");
    let key_path = directory.path().join("private-key.pem");
    std::fs::copy("../../tests/fixtures/tls/localhost-cert.pem", &cert_path).unwrap();
    crate::test_certificates::write_private_test_file(
        &key_path,
        include_bytes!("../../../tests/fixtures/tls/localhost-key.pem"),
    )
    .unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: cert_path.clone(),
        key_path: key_path.clone(),
    };
    let config = fluxheim_config::Config {
        tls: TlsConfig {
            enabled: true,
            certificates: vec![certificate],
            ..TlsConfig::default()
        },
        ..fluxheim_config::Config::default()
    };
    let selector = DownstreamCertificateSelector::from_config(&config).unwrap();
    let store = OpenSslDownstreamCertificateStore::new(&selector, &config.tls, None).unwrap();
    let original_public_key = store.generation.load().certificates[0]
        .as_ref()
        .unwrap()
        .context
        .certificate()
        .unwrap()
        .public_key()
        .unwrap();

    let replacement_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    std::fs::write(
        &key_path,
        replacement_key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    assert!(matches!(
        store.reload(),
        Err(OpenSslDownstreamCertificateStoreError::Certificate(
            OpenSslDownstreamAcceptorError::CertificateKeyMismatch { .. }
        ))
    ));

    let active_public_key = store.generation.load().certificates[0]
        .as_ref()
        .unwrap()
        .context
        .certificate()
        .unwrap()
        .public_key()
        .unwrap();
    assert!(active_public_key.public_eq(&original_public_key));
}

#[test]
fn missing_managed_key_keeps_openssl_generation_and_startup_can_be_pending() {
    let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: fixture.cert_path,
        key_path: fixture.key_path.clone(),
    };
    let selector = crate::listener::managed_test_selector(certificate.clone());
    let tls = TlsConfig::default();
    let store = OpenSslDownstreamCertificateStore::new(&selector, &tls, None).unwrap();
    assert_eq!(store.loaded_certificate_count(), 1);
    std::fs::remove_file(&fixture.key_path).unwrap();
    assert!(matches!(
        store.reload(),
        Err(
            OpenSslDownstreamCertificateStoreError::PendingManagedCertificateDuringReload {
                index: 0
            }
        )
    ));
    assert_eq!(store.loaded_certificate_count(), 1);
    let pending = Arc::new(OpenSslDownstreamCertificateStore::new(&selector, &tls, None).unwrap());
    assert_eq!(pending.loaded_certificate_count(), 0);
    build_openssl_downstream_acceptor_with_sni_store(&tls, &certificate, pending).unwrap();
}

#[test]
fn never_issued_site_does_not_block_another_openssl_certificate_reload() {
    let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let selector = crate::listener::managed_test_selector_with_pending(
        StaticCertificateConfig {
            cert_path: fixture.cert_path.clone(),
            key_path: fixture.key_path.clone(),
        },
        StaticCertificateConfig {
            cert_path: fixture.cert_path.with_file_name("pending-cert.pem"),
            key_path: fixture.key_path.with_file_name("pending-key.pem"),
        },
    );
    let tls = TlsConfig::default();
    let store = OpenSslDownstreamCertificateStore::new(&selector, &tls, None).unwrap();
    assert_eq!(store.loaded_certificate_count(), 1);
    let previous = store.generation.load_full();
    let renewed = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&fixture.cert_path, renewed.cert.pem()).unwrap();
    std::fs::write(&fixture.key_path, renewed.signing_key.serialize_pem()).unwrap();
    store.reload().unwrap();
    let current = store.generation.load_full();
    assert_eq!(store.loaded_certificate_count(), 1);
    assert!(current.certificates[1].is_none());
    let previous_leaf = previous.certificates[0]
        .as_ref()
        .unwrap()
        .context
        .certificate()
        .unwrap();
    let current_leaf = current.certificates[0]
        .as_ref()
        .unwrap()
        .context
        .certificate()
        .unwrap();
    assert_ne!(
        previous_leaf.to_der().unwrap(),
        current_leaf.to_der().unwrap()
    );
}

#[test]
fn sni_store_switches_the_complete_connection_context() {
    let server = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: server.cert_path,
        key_path: server.key_path,
    };
    let config = fluxheim_config::Config {
        tls: TlsConfig {
            enabled: true,
            certificates: vec![certificate.clone()],
            ..TlsConfig::default()
        },
        ..fluxheim_config::Config::default()
    };
    let selector = DownstreamCertificateSelector::from_config(&config).unwrap();
    let store = OpenSslDownstreamCertificateStore::new(&selector, &config.tls, None).unwrap();
    let acceptor = build_openssl_downstream_acceptor(&config.tls, &certificate).unwrap();
    let original_context = acceptor.context();
    let mut ssl = Ssl::new(original_context).unwrap();

    store.apply_certificate_for_sni(None, &mut ssl).unwrap();

    assert!(!std::ptr::eq(original_context, ssl.ssl_context()));
    assert!(ssl.ssl_context().certificate().is_some());
    assert_eq!(
        ssl.ssl_context().session_cache_size(),
        i64::from(store.session_cache_entries_per_context)
    );
}

#[test]
fn tls13_only_allowlist_rejects_tls12_handshake() {
    let suites = vec![TlsCipherSuite::Tls13Aes256GcmSha384];
    assert!(handshake_succeeds(suites.clone(), SslVersion::TLS1_3));
    assert!(!handshake_succeeds(suites, SslVersion::TLS1_2));
}

#[test]
fn tls12_only_allowlist_rejects_tls13_handshake() {
    let suites = vec![TlsCipherSuite::TlsEcdheRsaWithAes128GcmSha256];
    assert!(handshake_succeeds(suites.clone(), SslVersion::TLS1_2));
    assert!(!handshake_succeeds(suites, SslVersion::TLS1_3));
}

fn handshake_succeeds(cipher_suites: Vec<TlsCipherSuite>, client_protocol: SslVersion) -> bool {
    let server = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: server.cert_path,
        key_path: server.key_path,
    };
    let tls = TlsConfig {
        enabled: true,
        min_protocol: Some(TlsProtocolVersion::Tls12),
        cipher_suites,
        ..TlsConfig::default()
    };
    let acceptor = build_openssl_downstream_acceptor(&tls, &certificate).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        acceptor
            .accept(stream)
            .map(|_| ())
            .map_err(|error| error.to_string())
    });

    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_min_proto_version(Some(client_protocol))
        .unwrap();
    connector
        .set_max_proto_version(Some(client_protocol))
        .unwrap();
    if client_protocol == SslVersion::TLS1_3 {
        connector
            .set_ciphersuites("TLS_AES_256_GCM_SHA384")
            .unwrap();
    } else {
        connector
            .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256")
            .unwrap();
    }
    let client = connector
        .build()
        .connect("localhost", TcpStream::connect(address).unwrap())
        .is_ok();
    let server = server.join().unwrap();
    client && server.is_ok()
}

fn apply_test_tls_policy(builder: &mut openssl::ssl::SslAcceptorBuilder, tls: &TlsConfig) {
    let client_auth = OpenSslClientAuthPolicy::load(tls).unwrap();
    apply_tls_policy(
        builder,
        tls,
        &client_auth,
        OPENSSL_SESSION_CACHE_BUDGET as i32,
    )
    .unwrap();
}

#[derive(Clone, Copy)]
enum ClientAuthCrl {
    None,
    Revoked,
    Expired,
}

fn client_auth_handshake_succeeds(crl: ClientAuthCrl) -> bool {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let fixture = crate::test_certificates::revoked_client_certificate_fixture();
    let ca_path = directory.path().join("client-ca.pem");
    let crl_path = directory.path().join("client.crl.pem");
    std::fs::write(&ca_path, &fixture.ca_pem).unwrap();
    let crl_pem = match crl {
        ClientAuthCrl::None | ClientAuthCrl::Revoked => &fixture.crl_pem,
        ClientAuthCrl::Expired => &fixture.expired_crl_pem,
    };
    std::fs::write(&crl_path, crl_pem).unwrap();
    let server = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: server.cert_path,
        key_path: server.key_path,
    };
    let tls = TlsConfig {
        enabled: true,
        client_auth: TlsClientAuthConfig {
            mode: TlsClientAuthMode::Required,
            ca_path: Some(ca_path),
            crl_path: (!matches!(crl, ClientAuthCrl::None)).then_some(crl_path),
        },
        ..TlsConfig::default()
    };
    let acceptor = build_openssl_downstream_acceptor(&tls, &certificate).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        acceptor
            .accept(stream)
            .map(|_| ())
            .map_err(|error| error.to_string())
    });

    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_certificate(&X509::from_pem(fixture.client_pem.as_bytes()).unwrap())
        .unwrap();
    connector
        .set_private_key(&PKey::private_key_from_pem(fixture.client_key_pem.as_bytes()).unwrap())
        .unwrap();
    let client = connector
        .build()
        .connect("localhost", TcpStream::connect(address).unwrap())
        .map(|_| ())
        .map_err(|error| error.to_string());
    let server = server.join().unwrap();
    client.is_ok() && server.is_ok()
}

fn hierarchical_client_auth_handshake_succeeds(complete_crl_bundle: bool) -> bool {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let fixture = crate::test_certificates::hierarchical_client_certificate_fixture();
    let ca_path = directory.path().join("root-ca.pem");
    let crl_path = directory.path().join("client-crls.pem");
    std::fs::write(&ca_path, &fixture.root_ca_pem).unwrap();
    std::fs::write(
        &crl_path,
        if complete_crl_bundle {
            &fixture.crl_bundle_pem
        } else {
            &fixture.intermediate_crl_pem
        },
    )
    .unwrap();
    let server = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let certificate = StaticCertificateConfig {
        cert_path: server.cert_path,
        key_path: server.key_path,
    };
    let tls = TlsConfig {
        enabled: true,
        client_auth: TlsClientAuthConfig {
            mode: TlsClientAuthMode::Required,
            ca_path: Some(ca_path),
            crl_path: Some(crl_path),
        },
        ..TlsConfig::default()
    };
    let acceptor = build_openssl_downstream_acceptor(&tls, &certificate).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        acceptor
            .accept(stream)
            .map(|_| ())
            .map_err(|error| error.to_string())
    });

    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_certificate(&X509::from_pem(fixture.client_pem.as_bytes()).unwrap())
        .unwrap();
    connector
        .set_private_key(&PKey::private_key_from_pem(fixture.client_key_pem.as_bytes()).unwrap())
        .unwrap();
    connector
        .add_extra_chain_cert(X509::from_pem(fixture.intermediate_pem.as_bytes()).unwrap())
        .unwrap();
    let client = connector
        .build()
        .connect("localhost", TcpStream::connect(address).unwrap())
        .map(|_| ())
        .map_err(|error| error.to_string());
    let server = server.join().unwrap();
    client.is_ok() && server.is_ok()
}
