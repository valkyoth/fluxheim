use std::io::Write as _;
use std::path::PathBuf;

use fluxheim_config::{Config, StaticCertificateConfig, TlsConfig};

use super::*;

#[test]
fn resolver_can_reload_certificate_files() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let fixture = crate::test_certificates::static_certificate_file_fixture()?;
    let certificate = StaticCertificateConfig {
        cert_path: fixture.cert_path,
        key_path: fixture.key_path,
    };
    let config = Config {
        tls: TlsConfig {
            enabled: true,
            certificates: vec![certificate],
            ..TlsConfig::default()
        },
        ..Config::default()
    };
    let selector = DownstreamCertificateSelector::from_config(&config)
        .ok_or("expected downstream certificate selector")?;
    let resolver = RustlsDownstreamCertificateResolver::new(&selector)?;
    resolver.reload()?;
    assert_eq!(resolver.certificate_slot_count(), 1);
    assert_eq!(resolver.loaded_certificate_count(), 1);
    Ok(())
}

#[test]
fn managed_certificate_is_pending_when_either_file_is_missing()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let existing_cert = PathBuf::from("../../tests/fixtures/tls/localhost-cert.pem");
    let existing_key = PathBuf::from("../../tests/fixtures/tls/localhost-key.pem");
    assert!(certificate_paths_are_absent(&StaticCertificateConfig {
        cert_path: existing_cert,
        key_path: PathBuf::from("../../tests/fixtures/tls/missing-key.pem"),
    })?);
    assert!(certificate_paths_are_absent(&StaticCertificateConfig {
        cert_path: PathBuf::from("../../tests/fixtures/tls/missing-cert.pem"),
        key_path: existing_key,
    })?);
    Ok(())
}

#[test]
fn missing_managed_key_does_not_replace_loaded_certificate() {
    let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
    let selector = crate::listener::managed_test_selector(StaticCertificateConfig {
        cert_path: fixture.cert_path,
        key_path: fixture.key_path.clone(),
    });
    let resolver = RustlsDownstreamCertificateResolver::new(&selector).unwrap();
    assert_eq!(resolver.loaded_certificate_count(), 1);
    std::fs::remove_file(&fixture.key_path).unwrap();
    assert!(matches!(
        resolver.reload(),
        Err(RustlsDownstreamCertificateError::PendingManagedCertificateDuringReload { index: 0 })
    ));
    assert_eq!(resolver.loaded_certificate_count(), 1);
}

#[test]
fn never_issued_site_does_not_block_another_managed_certificate_reload() {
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
    let resolver = RustlsDownstreamCertificateResolver::new(&selector).unwrap();
    let previous = resolver.certificates.load_full();
    assert!(previous[0].is_some());
    assert!(previous[1].is_none());
    let renewed = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&fixture.cert_path, renewed.cert.pem()).unwrap();
    std::fs::write(&fixture.key_path, renewed.signing_key.serialize_pem()).unwrap();
    resolver.reload().unwrap();
    let current = resolver.certificates.load_full();
    assert_ne!(
        current[0].as_ref().unwrap().cert[0],
        previous[0].as_ref().unwrap().cert[0]
    );
    assert!(current[1].is_none());
}

#[test]
fn certificate_chain_count_is_bounded() {
    let directory = crate::test_certificates::tls_test_directory().unwrap();
    let cert_path = directory.path().join("chain.pem");
    let certificate = std::fs::read("../../tests/fixtures/tls/localhost-cert.pem").unwrap();
    let mut file = std::fs::File::create(&cert_path).unwrap();
    for _ in 0..=MAX_CHAIN_CERTIFICATES {
        file.write_all(&certificate).unwrap();
    }
    assert!(matches!(
        read_certificate_chain(&cert_path),
        Err(RustlsDownstreamCertificateError::TooManyCertificates { path, .. })
            if path == cert_path
    ));
}

#[test]
fn malformed_private_key_base64_error_is_redacted() {
    let error = decode_private_key_pem(
        b"-----BEGIN PRIVATE KEY-----\nAAAA!AAA\n-----END PRIVATE KEY-----\n",
    )
    .err()
    .unwrap();

    assert_eq!(error, "private-key PEM base64 is invalid: invalid-input");
    assert!(!error.contains('!'));
    assert!(!error.contains("index"));
}

#[test]
fn tls_alpn_challenge_store_normalizes_sni_and_resolves_from_memory()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let fixture = crate::test_certificates::static_certificate_file_fixture()?;
    let certificate = Arc::new(load_rustls_certified_key_from_paths(
        &fixture.cert_path,
        &fixture.key_path,
    )?);
    let store = RustlsTlsAlpnCertificateStore::new();
    store.replace([("EXAMPLE.COM.".to_owned(), certificate.clone())])?;
    let resolved = store.resolve(Some("example.com"));
    assert!(resolved.is_some());
    assert!(Arc::ptr_eq(&resolved.unwrap(), &certificate));
    assert!(store.resolve(Some("other.example")).is_none());
    Ok(())
}

#[test]
fn tls_alpn_challenge_store_rejects_duplicate_normalized_sni()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let fixture = crate::test_certificates::static_certificate_file_fixture()?;
    let certificate = Arc::new(load_rustls_certified_key_from_paths(
        &fixture.cert_path,
        &fixture.key_path,
    )?);
    let store = RustlsTlsAlpnCertificateStore::new();
    let error = store
        .replace([
            ("EXAMPLE.COM".to_owned(), certificate.clone()),
            ("example.com.".to_owned(), certificate),
        ])
        .unwrap_err();
    assert!(matches!(
        error,
        RustlsDownstreamCertificateError::DuplicateTlsAlpnSni { sni } if sni == "example.com"
    ));
    assert!(store.resolve(Some("example.com")).is_none());
    Ok(())
}

#[test]
fn tls_alpn_challenge_store_bounds_published_entries()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let fixture = crate::test_certificates::static_certificate_file_fixture()?;
    let certificate = Arc::new(load_rustls_certified_key_from_paths(
        &fixture.cert_path,
        &fixture.key_path,
    )?);
    let certificates = (0..=MAX_TLS_ALPN_CHALLENGE_CERTIFICATES)
        .map(|index| (format!("host-{index}.example"), certificate.clone()));
    let store = RustlsTlsAlpnCertificateStore::new();
    let error = store.replace(certificates).unwrap_err();
    assert!(matches!(
        error,
        RustlsDownstreamCertificateError::TooManyTlsAlpnCertificates { maximum }
            if maximum == MAX_TLS_ALPN_CHALLENGE_CERTIFICATES
    ));
    assert!(store.resolve(Some("host-0.example")).is_none());
    Ok(())
}

#[test]
fn live_publications_require_unique_names_bounded_lifetimes_and_capacity()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::time::{Duration, Instant};
    let fixture = crate::test_certificates::static_certificate_file_fixture()?;
    let key = Arc::new(load_rustls_certified_key_from_paths(
        &fixture.cert_path,
        &fixture.key_path,
    )?);
    let store = Arc::new(RustlsTlsAlpnCertificateStore::new());
    let now = Instant::now();
    let expires = now + Duration::from_secs(120);
    for (name, deadline) in [
        ("ok.test", now),
        ("ok.test", now + Duration::from_secs(300)),
        ("bad:80", expires),
    ] {
        assert!(store.publish(name, key.clone(), deadline).is_err());
    }
    let lease = store.publish("first.test", key.clone(), expires)?;
    assert!(store.resolve(None).is_none());
    assert!(store.resolve(Some("other.test")).is_none());
    assert!(store.resolve(Some("first.test")).is_some());
    assert!(store.publish("first.test", key.clone(), expires).is_err());
    drop(lease);
    assert!(store.resolve(Some("first.test")).is_none());
    let old = store.publish("first.test", key.clone(), expires)?;
    // Advance the stored deadline without a scheduling-sensitive sleep.
    let mut expired = (**store.certificates.load()).clone();
    Arc::make_mut(expired.get_mut("first.test").unwrap()).expires = now;
    store.certificates.store(Arc::new(expired));
    assert!(store.resolve(Some("first.test")).is_none());
    let current = store.publish("first.test", key.clone(), expires)?;
    drop(old);
    assert!(store.resolve(Some("first.test")).is_some());
    drop(current);
    let mut leases = Vec::new();
    for index in 0..MAX_TLS_ALPN_CHALLENGE_CERTIFICATES {
        leases.push(store.publish(&format!("n{index}.test"), key.clone(), expires)?);
    }
    assert!(store.publish("full.test", key.clone(), expires).is_err());
    leases.pop();
    let _last = store.publish("full.test", key, expires)?;
    Ok(())
}
