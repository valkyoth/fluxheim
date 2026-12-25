use super::*;

#[test]
fn legacy_names_require_explicit_offline_migration_without_losing_state() {
    let root = fluxheim_common::test_support::unique_temp_path("name-migration");
    let legacy = "abc-ba7816bf8f01cfea";
    let full = "abc-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let accounts = root.join("accounts");
    let certs = root.join("certificates");
    let credentials = test_account_credentials();
    let create_account = || store_account_credentials(&root, "abc", &credentials);
    let preflight = || crate::acme_certificate_install::preflight_storage(&root, "abc");
    for parent in [&accounts, &certs] {
        std::fs::create_dir_all(parent.join(legacy)).unwrap();
    }
    assert!(create_account().is_err());
    assert!(preflight().is_err());
    for parent in [&accounts, &certs] {
        assert!(!parent.join(full).exists());
        std::fs::remove_dir(parent.join(legacy)).unwrap();
    }
    let account = create_account().unwrap();
    let paths = super::install_managed_certificate(
        &root,
        "abc",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".into()],
    )
    .unwrap();
    assert_eq!(account.path.parent().unwrap(), accounts.join(full));
    assert_eq!(paths.cert_path.parent().unwrap(), certs.join(full));
    for parent in [&accounts, &certs] {
        std::fs::remove_file(parent.join(full).join(".fluxheim-name")).unwrap();
        std::fs::rename(parent.join(full), parent.join(legacy)).unwrap();
    }
    assert!(load_account_credentials(&root, "abc").is_err());
    assert!(create_account().is_err());
    assert!(preflight().is_err());
    for parent in [&accounts, &certs] {
        std::fs::rename(parent.join(legacy), parent.join(full)).unwrap();
    }
    preflight().unwrap();
    let loaded = load_account_credentials(&root, "abc").unwrap().unwrap();
    loaded.with_private_key(|actual| {
        credentials.with_private_key(|expected| assert_eq!(actual, expected))
    });
    assert_eq!(
        std::fs::read(paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(paths.key_path).unwrap(),
        test_private_key_pem()
    );
}

#[test]
fn moved_account_and_certificate_bindings_refuse_reads_and_writes() {
    let root = fluxheim_common::test_support::unique_temp_path("name-mismatch");
    let credentials = test_account_credentials();
    let account = store_account_credentials(&root, "Example", &credentials).unwrap();
    let paths = super::install_managed_certificate(
        &root,
        "Example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".into()],
    )
    .unwrap();
    let wrong = managed_certificate_paths(&root, "example");
    let other = account_credentials_path(&root, "example");
    for (from, to) in [
        (&account.path, &other.path),
        (&paths.cert_path, &wrong.cert_path),
    ] {
        assert_ne!(from, to);
        std::fs::rename(from.parent().unwrap(), to.parent().unwrap()).unwrap();
    }
    assert!(load_account_credentials(&root, "example").is_err());
    assert!(store_account_credentials(&root, "example", &credentials).is_err());
    assert!(crate::lock_managed_certificate_pair(&wrong.cert_path, &wrong.key_path).is_err());
    assert!(crate::acme_certificate_install::preflight_storage(&root, "example").is_err());
    assert_eq!(
        std::fs::read(wrong.cert_path).unwrap(),
        test_certificate_pem()
    );
}

#[cfg(feature = "acme-client")]
#[test]
fn tls_alpn_01_challenge_store_writes_and_removes_safe_files() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-tls-alpn-store");
    let store = super::AcmeTlsAlpn01ChallengeStore::new(&storage);
    let digest = [42_u8; 32];
    let (cert_pem, key_pem) = super::tls_alpn_01_certificate("Example.TEST", &digest).unwrap();

    let paths = key_pem
        .with_secret(|private_key| {
            store.install_challenge_certificate("Example.TEST", &cert_pem, private_key)
        })
        .unwrap();

    assert!(paths.cert_path.starts_with(&storage));
    assert!(paths.key_path.starts_with(&storage));
    assert!(paths.cert_path.is_file());
    assert!(paths.key_path.is_file());
    assert_eq!(
        store.certificate_paths_for_sni("example.test").unwrap(),
        paths
    );

    assert!(store.remove_challenge_certificate("example.test").unwrap());
    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
}

#[test]
fn account_credentials_store_round_trips_secure_file() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-store");
    let credentials = test_account_credentials();

    let _credentials_path =
        store_account_credentials(&storage, "letsencrypt", &credentials).unwrap();
    let loaded = load_account_credentials(&storage, "letsencrypt")
        .unwrap()
        .unwrap();

    loaded.with_private_key(|loaded| {
        credentials.with_private_key(|expected| assert_eq!(loaded, expected));
    });
    assert_eq!(
        serde_json::to_value(&loaded).unwrap(),
        serde_json::to_value(&credentials).unwrap()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            std::fs::metadata(_credentials_path.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn account_credentials_removal_is_idempotent() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-remove");
    store_account_credentials(&storage, "letsencrypt", &test_account_credentials()).unwrap();

    assert!(remove_account_credentials(&storage, "letsencrypt").unwrap());
    assert!(!remove_account_credentials(&storage, "letsencrypt").unwrap());
    assert!(
        load_account_credentials(&storage, "letsencrypt")
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "acme-client")]
#[test]
fn interrupted_account_retirement_never_parses_a_partially_wiped_record() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-retirement-restart");
    let active = store_account_credentials(&storage, "issuer", &test_account_credentials())
        .unwrap()
        .path;
    let retired = active.with_file_name(".credentials.pending.tmp");
    let bootstrap = active.with_file_name(".credentials.bootstrap.pending");
    #[cfg(windows)]
    fluxheim_config::fs_trust::create_confidential_file(&bootstrap).unwrap();
    std::fs::write(&bootstrap, b"fixture").unwrap();
    // Simulate exit after retirement and truncation, before unlink.
    std::fs::rename(bootstrap, &retired).unwrap();
    std::fs::write(&retired, []).unwrap();
    assert!(
        load_account_credentials(&storage, "issuer")
            .unwrap()
            .is_some()
    );
    assert!(!retired.exists());
    let transaction = crate::begin_account_deactivation(&storage, "issuer").unwrap();
    transaction.abandon();
    std::fs::rename(
        active.with_file_name(".credentials.deactivation.pending"),
        &retired,
    )
    .unwrap();
    std::fs::write(&retired, []).unwrap();
    assert!(
        load_account_credentials(&storage, "issuer")
            .unwrap()
            .is_none()
    );
    assert!(!retired.exists());
    store_account_credentials(&storage, "issuer", &test_account_credentials()).unwrap();
}

#[cfg(feature = "acme-client")]
#[test]
fn account_deactivation_quarantine_is_fail_closed_and_recoverable() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-deactivation");
    store_account_credentials(&storage, "letsencrypt", &test_account_credentials()).unwrap();

    let transaction = crate::begin_account_deactivation(&storage, "letsencrypt").unwrap();
    transaction.abandon();
    let active = account_credentials_path(&storage, "letsencrypt").path;
    assert!(!active.exists());
    let store_error =
        store_account_credentials(&storage, "letsencrypt", &test_account_credentials())
            .unwrap_err();
    assert!(store_error.to_string().contains("ambiguous pending state"));
    let remove_error = remove_account_credentials(&storage, "letsencrypt").unwrap_err();
    assert!(remove_error.to_string().contains("ambiguous pending state"));
    assert!(!active.exists());
    let pending = match load_account_credentials(&storage, "letsencrypt") {
        Ok(_) => panic!("expected pending deactivation to fail closed"),
        Err(error) => error,
    };
    assert!(pending.to_string().contains("ambiguous pending state"));
    std::fs::rename(
        active
            .parent()
            .unwrap()
            .join(".credentials.deactivation.pending"),
        &active,
    )
    .unwrap();
    assert!(
        load_account_credentials(&storage, "letsencrypt")
            .unwrap()
            .is_some()
    );

    let transaction = crate::begin_account_deactivation(&storage, "letsencrypt").unwrap();
    transaction.complete().unwrap();
    assert!(
        load_account_credentials(&storage, "letsencrypt")
            .unwrap()
            .is_none()
    );
}

#[test]
fn account_credentials_store_rejects_invalid_json_and_oversized_files() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-invalid");
    let path = account_credentials_path(&storage, "letsencrypt").path;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "{not-json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            matches!(load_account_credentials(&storage, "letsencrypt"), Err(AcmeAccountStoreError::Io { error, .. }) if error.kind() == std::io::ErrorKind::PermissionDenied)
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let error = match load_account_credentials(&storage, "letsencrypt") {
        Ok(_) => panic!("expected invalid account credentials to be rejected"),
        Err(error) => error,
    };
    assert!(matches!(error, AcmeAccountStoreError::Deserialize { .. }));

    std::fs::write(
        &path,
        "x".repeat((super::MAX_ACCOUNT_CREDENTIALS_BYTES + 1) as usize),
    )
    .unwrap();

    let error = match load_account_credentials(&storage, "letsencrypt") {
        Ok(_) => panic!("expected oversized account credentials to be rejected"),
        Err(error) => error,
    };
    assert!(matches!(error, AcmeAccountStoreError::Oversized { .. }));
}

#[cfg(unix)]
#[test]
fn account_credentials_store_rejects_symlinked_file() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-symlink");
    let path = account_credentials_path(&storage, "letsencrypt").path;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let outside = storage.with_extension("outside");
    std::fs::write(&outside, test_account_credentials_json()).unwrap();
    std::os::unix::fs::symlink(&outside, &path).unwrap();

    let error = match load_account_credentials(&storage, "letsencrypt") {
        Ok(_) => panic!("expected symlinked account credentials to be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        AcmeAccountStoreError::UnsafePath { .. } | AcmeAccountStoreError::Io { .. }
    ));
}

#[test]
fn install_managed_certificate_writes_safe_files() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-install-cert");
    let paths = super::install_managed_certificate(
        &storage,
        "Example Site",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();

    assert_eq!(
        std::fs::read(&paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(&paths.key_path).unwrap(),
        test_private_key_pem()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            std::fs::metadata(&paths.key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn install_managed_certificate_rejects_invalid_pem_without_touching_previous_files() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-install-invalid");
    let paths = super::install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();

    let error = super::install_managed_certificate(
        &storage,
        "example",
        b"not a cert",
        b"not a key",
        &["example.test".to_owned()],
    )
    .unwrap_err();

    assert!(matches!(
        error,
        super::AcmeCertificateInstallError::InvalidCertificatePem(_)
    ));
    assert_eq!(
        std::fs::read(&paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(&paths.key_path).unwrap(),
        test_private_key_pem()
    );
}

#[test]
fn install_requires_dns_only_and_a_linked_chain_before_replacing_a_pair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-chain");
    let domains = vec!["example.test".to_owned()];
    let issue_ca = || {
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap()
    };
    let ca = issue_ca();
    let other = issue_ca();
    let key = rcgen::KeyPair::generate().unwrap();
    let issue = |names| {
        rcgen::CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap()
            .pem()
    };
    let leaf = issue(domains.clone());
    let chain = leaf.clone() + &ca.pem();
    let roots = test_roots(ca.pem().as_bytes());
    let install = |chain: &str| {
        crate::install_managed_certificate_with_roots(
            &storage,
            "example",
            chain.as_bytes(),
            key.serialize_pem().as_bytes(),
            &domains,
            Some(&roots),
        )
    };
    // A leaf alone can be valid if its signer is an independent trust anchor.
    install(&leaf).unwrap();
    let paths = install(&chain).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Intermediate");
    let intermediate =
        rcgen::CertifiedIssuer::signed_by(params, rcgen::KeyPair::generate().unwrap(), &ca)
            .unwrap();
    let through_intermediate = rcgen::CertificateParams::new(domains.clone())
        .unwrap()
        .signed_by(&key, &intermediate)
        .unwrap()
        .pem();
    let complete = through_intermediate.clone() + &intermediate.pem();
    crate::acme_trust::verify(complete.as_bytes(), &domains, Some(&roots)).unwrap();
    let untrusted = rcgen::CertificateParams::new(domains.clone())
        .unwrap()
        .signed_by(&key, &other)
        .unwrap()
        .pem();
    assert!(
        crate::acme_trust::verify(chain.as_bytes(), &["wrong.example".into()], Some(&roots))
            .is_err()
    );
    assert!(
        crate::install_managed_certificate(
            &storage,
            "example",
            chain.as_bytes(),
            key.serialize_pem().as_bytes(),
            &domains
        )
        .is_err()
    );
    for (invalid, trust_failure) in [
        (through_intermediate, true),
        (untrusted.clone(), true),
        (untrusted + &other.pem(), true),
        (leaf + &other.pem(), false),
        (
            issue(vec!["example.test".into(), "192.0.2.1".into()]) + &ca.pem(),
            false,
        ),
    ] {
        assert!(matches!(
            (install(&invalid), trust_failure),
            (
                Err(super::AcmeCertificateInstallError::InvalidCertificatePem(_)),
                false
            ) | (
                Err(super::AcmeCertificateInstallError::ServedTrust(_)),
                true
            )
        ));
        assert_eq!(std::fs::read_to_string(&paths.cert_path).unwrap(), chain);
        assert_eq!(
            std::fs::read_to_string(&paths.key_path).unwrap(),
            key.serialize_pem()
        );
    }
    std::fs::write(&roots, b"").unwrap();
    assert!(install(&chain).is_err());
    assert_eq!(std::fs::read_to_string(&paths.cert_path).unwrap(), chain);
}

#[test]
fn install_managed_certificate_rejects_key_and_identifier_mismatches() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-install-identity");
    let (certificate, key) = issued_material_for(&["example.test"]);
    let (_, other_key) = issued_material_for(&["other.test"]);

    let key_error = super::install_managed_certificate(
        &storage,
        "example",
        certificate.as_bytes(),
        other_key.as_bytes(),
        &["example.test".to_owned()],
    )
    .unwrap_err();
    assert!(matches!(
        key_error,
        super::AcmeCertificateInstallError::InvalidPrivateKeyPem(_)
    ));

    let name_error = super::install_managed_certificate(
        &storage,
        "example",
        certificate.as_bytes(),
        key.as_bytes(),
        &["other.test".to_owned()],
    )
    .unwrap_err();
    assert!(matches!(
        name_error,
        super::AcmeCertificateInstallError::InvalidCertificatePem(_)
    ));
}

#[test]
fn concurrent_certificate_installs_publish_one_complete_pair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-install-concurrent");
    let first = issued_material_for(&["example.test"]);
    let second = issued_material_for(&["example.test"]);
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));

    let jobs = [first, second].map(|(certificate, key)| {
        let storage = storage.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            super::install_managed_certificate(
                &storage,
                "example",
                certificate.as_bytes(),
                key.as_bytes(),
                &["example.test".to_owned()],
            )
        })
    });
    barrier.wait();
    for job in jobs {
        job.join().unwrap().unwrap();
    }

    let paths = managed_certificate_paths(&storage, "example");
    crate::validate_issued_material(
        &std::fs::read(paths.cert_path).unwrap(),
        &std::fs::read(paths.key_path).unwrap(),
        &["example.test".to_owned()],
    )
    .unwrap();
}

#[cfg(feature = "acme-client")]
#[test]
fn revoked_certificate_quarantine_removes_the_active_pair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-revoke-quarantine");
    let paths = install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();

    let mut quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    quarantine.mark_remote_pending().unwrap();
    quarantine.mark_remote_confirmed().unwrap();
    let (certificate, private_key) = quarantine.complete().unwrap();

    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
    assert_eq!(std::fs::read(certificate).unwrap(), test_certificate_pem());
    assert!(private_key.is_none());
}

#[cfg(all(unix, feature = "acme-client"))]
#[test]
fn async_removal_sweeps_interrupted_retirement_and_sanitizes_credentials() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-async-retire");
    let path = store_account_credentials(&storage, "issuer", &test_account_credentials())
        .unwrap()
        .path;
    let witness = std::fs::File::open(&path).unwrap();
    let retired = path.with_file_name(".credentials.pending.tmp");
    std::fs::write(&retired, b"partial wipe").unwrap();
    let leftover = std::fs::File::open(&retired).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(
        rt.block_on(crate::remove_account_credentials_async(&storage, "issuer"))
            .unwrap()
    );
    assert!(!path.exists() && !retired.exists());
    assert_eq!(witness.metadata().unwrap().len(), 0);
    assert_eq!(leftover.metadata().unwrap().len(), 0);
    assert!(
        !rt.block_on(crate::remove_account_credentials_async(&storage, "issuer"))
            .unwrap()
    );
}

#[cfg(unix)]
#[test]
fn rotation_sanitizes_previous_key_after_publication() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-rotation-wipe");
    let install = || {
        install_managed_certificate(
            &storage,
            "example",
            test_certificate_pem(),
            test_private_key_pem(),
            &["example.test".to_owned()],
        )
        .unwrap()
    };
    let paths = install();
    let previous = std::fs::File::open(&paths.key_path).unwrap();
    install();
    assert_eq!(previous.metadata().unwrap().len(), 0);
    assert_eq!(
        std::fs::read(&paths.key_path).unwrap(),
        test_private_key_pem()
    );
}

#[cfg(unix)]
#[test]
fn install_managed_certificate_rejects_symlinked_destination() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-install-symlink");
    let paths = managed_certificate_paths(&storage, "example");
    std::fs::create_dir_all(paths.cert_path.parent().unwrap()).unwrap();
    let outside = storage.with_extension("outside");
    std::fs::write(&outside, "outside").unwrap();
    std::os::unix::fs::symlink(&outside, &paths.cert_path).unwrap();

    let error = super::install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap_err();

    assert!(matches!(
        error,
        super::AcmeCertificateInstallError::UnsafePath { .. }
    ));
    assert_eq!(std::fs::read_to_string(outside).unwrap(), "outside");
}

#[test]
fn install_managed_certificate_stale_backup_does_not_replace_previous_files() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-install-stale-backup");
    let paths = super::install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();
    std::fs::write(
        paths
            .cert_path
            .parent()
            .unwrap()
            .join(".fullchain.pem.previous"),
        "stale",
    )
    .unwrap();

    let error = super::install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap_err();

    assert!(matches!(
        error,
        super::AcmeCertificateInstallError::UnsafePath { .. }
    ));
    assert_eq!(
        std::fs::read(&paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(&paths.key_path).unwrap(),
        test_private_key_pem()
    );
}

#[test]
fn http_01_token_from_path_accepts_single_safe_segment() {
    for (len, accepted) in [(255, true), (256, false)] {
        let path = format!("/.well-known/acme-challenge/{}", "a".repeat(len));
        assert_eq!(http_01_token_from_path(&path).is_some(), accepted);
    }
    assert_eq!(
        http_01_token_from_path("/.well-known/acme-challenge/abc-DEF_123"),
        Some("abc-DEF_123")
    );
    assert_eq!(
        http_01_token_from_path("/.well-known/acme-challenge/abc/def"),
        None
    );
    assert_eq!(
        http_01_token_from_path("/.well-known/acme-challenge/../def"),
        None
    );
    assert_eq!(http_01_token_from_path("/other/abc"), None);
}

#[test]
fn http_01_store_loads_only_safe_token_files() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-http-01-store");
    let store = AcmeHttp01ChallengeStore::new(&root, "Example Site");
    std::fs::create_dir_all(&store.root).unwrap();

    let token = "abc_DEF-123";
    std::fs::write(store.root.join(token), "abc_DEF-123.thumbprint\n").unwrap();

    assert_eq!(
        store.load_key_authorization(token).unwrap(),
        Some("abc_DEF-123.thumbprint".to_owned())
    );
    assert_eq!(store.load_key_authorization("../bad").unwrap(), None);
    assert_eq!(store.load_key_authorization("missing").unwrap(), None);
}

#[test]
fn http_01_store_installs_and_removes_challenge_files() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-http-01-install");
    let store = AcmeHttp01ChallengeStore::new(&root, "Example Site");

    store
        .install_key_authorization("abc_DEF-123", "abc_DEF-123.thumbprint\n")
        .unwrap();

    assert_eq!(
        store.load_key_authorization("abc_DEF-123").unwrap(),
        Some("abc_DEF-123.thumbprint".to_owned())
    );
    assert!(store.remove_key_authorization("abc_DEF-123").unwrap());
    assert_eq!(store.load_key_authorization("abc_DEF-123").unwrap(), None);
    assert!(!store.remove_key_authorization("abc_DEF-123").unwrap());
}

#[test]
fn http_01_store_rejects_invalid_install_inputs() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-http-01-invalid-install");
    let store = AcmeHttp01ChallengeStore::new(&root, "Example Site");

    assert!(
        store
            .install_key_authorization("../bad", "abc.thumbprint")
            .is_err()
    );
    assert!(
        store
            .install_key_authorization("abc", "bad\ninside")
            .is_err()
    );
    assert!(!root.exists());
}

#[cfg(unix)]
#[test]
fn http_01_store_rejects_symlinked_destination_on_install() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-http-01-symlink-install");
    let store = AcmeHttp01ChallengeStore::new(&root, "Example Site");
    std::fs::create_dir_all(&store.root).unwrap();
    let outside = root.with_extension("outside");
    std::fs::write(&outside, "outside").unwrap();
    std::os::unix::fs::symlink(&outside, store.root.join("abc")).unwrap();

    assert!(
        store
            .install_key_authorization("abc", "abc.thumbprint")
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(outside).unwrap(), "outside");
}
