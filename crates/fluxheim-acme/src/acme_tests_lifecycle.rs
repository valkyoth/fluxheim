use super::*;

#[cfg(feature = "acme-client")]
#[test]
fn tls_alpn_install_and_cleanup_never_leave_a_partial_pair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-tls-alpn-race");
    let store = AcmeTlsAlpn01ChallengeStore::new(&storage);
    let (certificate, key) = tls_alpn_01_certificate("example.test", &[42_u8; 32]).unwrap();
    let key = std::sync::Arc::new(key);

    for _ in 0..32 {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let install_store = store.clone();
        let install_barrier = barrier.clone();
        let certificate = certificate.clone();
        let key = key.clone();
        let installer = std::thread::spawn(move || {
            install_barrier.wait();
            key.with_secret(|private_key| {
                install_store.install_challenge_certificate(
                    "example.test",
                    &certificate,
                    private_key,
                )
            })
        });
        let cleanup_store = store.clone();
        let cleanup_barrier = barrier.clone();
        let cleaner = std::thread::spawn(move || {
            cleanup_barrier.wait();
            cleanup_store.remove_challenge_certificate("example.test")
        });
        barrier.wait();
        installer.join().unwrap().unwrap();
        cleaner.join().unwrap().unwrap();

        let paths = store.certificate_paths_for_sni("example.test").unwrap();
        assert_eq!(paths.cert_path.exists(), paths.key_path.exists());
    }
}

#[cfg(feature = "acme-client")]
#[test]
fn revocation_quarantine_rollback_restores_the_complete_pair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-revoke-rollback");
    let paths = install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();

    let quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
    quarantine.rollback().unwrap();

    assert_eq!(
        std::fs::read(paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(paths.key_path).unwrap(),
        test_private_key_pem()
    );
}

#[cfg(feature = "acme-client")]
#[test]
fn dropped_revocation_quarantine_restores_the_complete_pair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-revoke-drop");
    let paths = install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();

    drop(crate::begin_managed_certificate_quarantine(&paths).unwrap());

    assert_eq!(
        std::fs::read(paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(paths.key_path).unwrap(),
        test_private_key_pem()
    );
}

#[cfg(feature = "acme-client")]
#[test]
fn revocation_reads_quarantined_identity_while_renewal_waits() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-revoke-renew-race");
    let (certificate_a, key_a) = issued_material_for(&["example.test"]);
    let paths = install_managed_certificate(
        &storage,
        "example",
        certificate_a.as_bytes(),
        key_a.as_bytes(),
        &["example.test".to_owned()],
    )
    .unwrap();
    let quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();

    assert_eq!(
        quarantine.read_quarantined_certificate().unwrap(),
        certificate_a.as_bytes()
    );

    let (certificate_b, key_b) = issued_material_for(&["example.test"]);
    let expected_certificate = certificate_b.clone();
    let expected_key = key_b.clone();
    let (attempting_tx, attempting_rx) = std::sync::mpsc::channel();
    let (completed_tx, completed_rx) = std::sync::mpsc::channel();
    let renewal_storage = storage.clone();
    let renewal_directory = paths.cert_path.parent().unwrap().to_path_buf();
    // ACL checks and durable filesystem writes can exceed two seconds on Windows CI.
    // This is a liveness deadline, not the assertion that proves lock exclusion.
    let completion_timeout = std::time::Duration::from_secs(30);
    let renewal = std::thread::spawn(move || {
        assert!(
            crate::acme_transaction::AcmeMutationLock::try_acquire(&renewal_directory)
                .unwrap()
                .is_none(),
            "revocation must hold the mutation lock before renewal starts"
        );
        attempting_tx.send(()).unwrap();
        completed_tx
            .send(install_managed_certificate(
                &renewal_storage,
                "example",
                certificate_b.as_bytes(),
                key_b.as_bytes(),
                &["example.test".to_owned()],
            ))
            .unwrap();
    });

    attempting_rx
        .recv_timeout(completion_timeout)
        .expect("renewal worker must confirm lock contention");
    assert!(matches!(
        completed_rx.recv_timeout(std::time::Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    assert_eq!(
        quarantine.read_quarantined_certificate().unwrap(),
        certificate_a.as_bytes(),
        "revocation must still read the original identity while renewal waits"
    );
    quarantine.rollback().unwrap();
    let renewed = completed_rx
        .recv_timeout(completion_timeout)
        .expect("renewal must finish after rollback releases the mutation lock")
        .expect("renewal must install successfully after rollback");
    renewal.join().unwrap();
    assert_eq!(
        std::fs::read(renewed.cert_path).unwrap(),
        expected_certificate.as_bytes()
    );
    assert_eq!(
        std::fs::read(renewed.key_path).unwrap(),
        expected_key.as_bytes()
    );
}

fn installed_revocation_test_pair(label: &str) -> (std::path::PathBuf, AcmeCertificatePaths) {
    let storage = fluxheim_common::test_support::unique_temp_path(label);
    let paths = install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();
    (storage, paths)
}

#[test]
fn revocation_journal_rejects_unbound_or_unsafe_file_names() {
    let transaction = "0123456789abcdef0123456789abcdef";
    assert!(
        crate::acme_certificate_install::revocation_file_names_valid(
            transaction,
            ".revoked-0123456789abcdef0123456789abcdef-fullchain.pem",
            ".revoked-0123456789abcdef0123456789abcdef-privkey.pem",
        )
    );
    assert!(
        !crate::acme_certificate_install::revocation_file_names_valid(
            transaction,
            "../../outside.pem",
            ".revoked-0123456789abcdef0123456789abcdef-privkey.pem",
        )
    );
    assert!(
        !crate::acme_certificate_install::revocation_file_names_valid(
            "not-a-transaction",
            ".revoked-not-a-transaction-fullchain.pem",
            ".revoked-not-a-transaction-privkey.pem",
        )
    );
}

#[test]
fn prepared_revocation_crash_restores_partial_pair() {
    let (storage, paths) = installed_revocation_test_pair("acme-revoke-prepared-crash");
    let quarantine =
        crate::acme_certificate_install::simulate_prepared_revocation_crash(&paths, false).unwrap();
    assert!(!paths.cert_path.exists());
    assert!(paths.key_path.exists());

    recover_managed_certificate_transaction(&storage, "example").unwrap();

    assert!(paths.cert_path.exists());
    assert!(paths.key_path.exists());
    assert!(!quarantine.exists());
}

#[test]
fn pair_quarantined_crash_restores_pair_before_remote_contact() {
    let (storage, paths) = installed_revocation_test_pair("acme-revoke-pair-crash");
    let quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    let (certificate, private_key) = quarantine.abandon();

    recover_managed_certificate_transaction(&storage, "example").unwrap();

    assert!(paths.cert_path.exists());
    assert!(paths.key_path.exists());
    assert!(!certificate.exists());
    assert!(!private_key.exists());
}

#[test]
fn pending_key_cleanup_failure_cannot_prevent_compromise_quarantine() {
    let (storage, paths) = installed_revocation_test_pair("acme-compromised-cleanup");
    let dir = paths.cert_path.parent().unwrap();
    let blocked = dir.join(".issuance.key");
    std::fs::create_dir(&blocked).unwrap();
    let journal = dir.join(".revocation.transaction");
    let mut quarantine =
        crate::acme_certificate_install::begin_compromised_certificate_quarantine(&paths).unwrap();
    assert!(!paths.cert_path.exists() && !paths.key_path.exists());
    assert!(journal.is_file());
    quarantine.mark_remote_pending().unwrap();
    quarantine.mark_remote_confirmed().unwrap();
    assert!(quarantine.complete().is_err());
    assert!(journal.is_file());
    assert!(recover_managed_certificate_transaction(&storage, "example").is_err());
    assert!(!paths.cert_path.exists() && !paths.key_path.exists());
    std::fs::remove_dir(blocked).unwrap();
    recover_managed_certificate_transaction(&storage, "example").unwrap();
    assert!(!journal.exists());
    assert!(!paths.cert_path.exists() && !paths.key_path.exists());
}

#[test]
fn compromised_pair_never_restores_before_remote_contact() {
    let (storage, paths) = installed_revocation_test_pair("acme-compromised-pair-crash");
    let quarantine =
        crate::acme_certificate_install::begin_compromised_certificate_quarantine(&paths).unwrap();
    let (certificate, private_key) = quarantine.abandon();

    assert!(recover_managed_certificate_transaction(&storage, "example").is_err());
    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
    assert!(certificate.exists());
    assert!(private_key.exists());
}

#[test]
fn compromised_prepared_crash_finishes_quarantine_instead_of_restoring() {
    let (storage, paths) = installed_revocation_test_pair("acme-compromised-prepared-crash");
    let certificate =
        crate::acme_certificate_install::simulate_prepared_revocation_crash(&paths, true).unwrap();
    assert!(recover_managed_certificate_transaction(&storage, "example").is_err());
    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
    assert!(certificate.exists());
    assert!(
        certificate
            .with_file_name(
                certificate
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .replace("fullchain.pem", "privkey.pem")
            )
            .exists()
    );
}

#[test]
fn compromise_retry_finishes_interrupted_quarantine_before_account_lookup() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for prepared in [true, false] {
        let (storage, paths) = installed_revocation_test_pair("acme-retry-early");
        let cert = if prepared {
            crate::acme_certificate_install::simulate_prepared_revocation_crash(&paths, true)
                .unwrap()
        } else {
            crate::acme_certificate_install::begin_compromised_certificate_quarantine(&paths)
                .unwrap()
                .abandon()
                .0
        };
        let transaction = crate::acme_certificate_install::revocation_transaction(&paths, false);
        let id = transaction.as_str();
        let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
        config.tls.acme.storage = Some(storage.clone());
        let retry = |tx: &str| {
            runtime.block_on(crate::retry_key_compromise_revocation(
                &config, "example", tx,
            ))
        };
        assert!(retry(&"0".repeat(32)).is_err());
        assert_eq!(paths.key_path.exists(), prepared);
        for _ in 0..2 {
            let message = retry(id).unwrap_err().to_string();
            assert!(
                message.contains("quarantined") && message.contains(id),
                "{message}"
            );
            assert!(message.contains("usable account"), "{message}");
            assert!(!paths.key_path.exists() && !paths.cert_path.exists());
            assert!(cert.exists());
            assert_eq!(
                crate::acme_certificate_install::revocation_transaction(&paths, true),
                id
            );
        }
        std::fs::remove_dir_all(storage).unwrap();
    }
}

#[test]
fn revocation_requires_migration_before_quarantining_a_legacy_pair() {
    let (storage, paths) = installed_revocation_test_pair("acme-revoke-legacy");
    let directory = paths.cert_path.parent().unwrap();
    let legacy = directory.with_file_name("example-50d858e0985ecc7f");
    std::fs::remove_file(directory.join(".fluxheim-name")).unwrap();
    std::fs::rename(directory, &legacy).unwrap();
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    let error = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(crate::revoke_with_reason(
            &config,
            "example",
            Some(crate::RevocationReason::KeyCompromise),
        ))
        .unwrap_err();
    assert!(
        error.to_string().contains("requires offline migration"),
        "{error}"
    );

    let id = crate::unique_transaction_id().unwrap();
    for pending in [None, Some(id.as_str())] {
        let error = crate::acme_certificate_install::open_quarantine(&paths, pending, false)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("requires offline migration"),
            "{error}"
        );
    }
    assert!(!directory.exists());
    assert!(!legacy.join(".revocation.transaction").exists());
    assert!(legacy.join("fullchain.pem").is_file());
    assert!(legacy.join("privkey.pem").is_file());

    std::fs::rename(&legacy, directory).unwrap();
    let quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    assert!(!paths.cert_path.exists() && !paths.key_path.exists());
    drop(quarantine);
    assert!(paths.cert_path.is_file() && paths.key_path.is_file());
}

#[test]
fn unavailable_account_allows_explicit_local_retirement_without_confirming_revocation() {
    use crate::{RevocationAction::*, resolve_revocation};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for wrong_directory in [false, true] {
        let (storage, paths) = installed_revocation_test_pair("acme-retire-compromise");
        let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
        config.tls.acme.storage = Some(storage.clone());
        if wrong_directory {
            let credentials = serde_json::from_str(test_account_credentials_json()).unwrap();
            store_account_credentials(&storage, &config.tls.acme.default_issuer, &credentials)
                .unwrap();
            for issuer in &mut config.tls.acme.issuers {
                issuer.directory_url = "https://127.0.0.1:1/different".into();
            }
        }
        let message = runtime
            .block_on(crate::revoke_with_reason(
                &config,
                "example",
                Some(crate::RevocationReason::KeyCompromise),
            ))
            .unwrap_err()
            .to_string();
        let journal = paths.key_path.with_file_name(".revocation.transaction");
        let transaction = crate::acme_certificate_install::revocation_transaction(&paths, true);
        let id = transaction.as_str();
        assert!(
            message.contains("quarantined")
                && message.contains(id)
                && message.contains("usable account"),
            "{message}"
        );
        let key = journal.with_file_name(format!(".revoked-{id}-privkey.pem"));
        let cert = journal.with_file_name(format!(".revoked-{id}-fullchain.pem"));
        let apply = |tx: &str, action| resolve_revocation(&storage, "example", tx, action);
        assert!(apply(id, ConfirmNotRevoked).is_err());
        assert!(apply(&"0".repeat(32), AbandonCompromised).is_err());
        assert!(key.exists() && !paths.key_path.exists());
        #[cfg(unix)]
        let witness = std::fs::File::open(&key).unwrap();
        apply(id, AbandonCompromised).unwrap();
        assert!(!key.exists() && !journal.exists() && !paths.key_path.exists());
        #[cfg(unix)]
        assert_eq!(witness.metadata().unwrap().len(), 0);
        let receipt = journal.with_file_name(format!(".revocation-unconfirmed-{id}.json"));
        crate::acme_certificate_install::assert_unconfirmed_receipt(&receipt, id);
        assert_eq!(std::fs::read(&cert).unwrap(), test_certificate_pem());
        let replacement = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        install_managed_certificate(
            &storage,
            "example",
            replacement.cert.pem().as_bytes(),
            replacement.signing_key.serialize_pem().as_bytes(),
            &["example.test".into()],
        )
        .unwrap();
        assert!(apply(id, AbandonCompromised).is_err());
        assert_eq!(
            std::fs::read(&paths.cert_path).unwrap(),
            replacement.cert.pem().as_bytes()
        );
        assert!(receipt.exists());
        std::fs::remove_dir_all(storage).unwrap();
    }
}

#[test]
fn operator_resolution_is_transaction_bound_and_purges_confirmed_keys() {
    use crate::{RevocationAction::*, resolve_revocation};
    for action in [ConfirmRevoked, ConfirmNotRevoked] {
        let (storage, paths) = installed_revocation_test_pair("acme-local-resolution");
        let mut quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
        quarantine.mark_remote_pending().unwrap();
        let (cert, key) = quarantine.abandon();
        let id = cert
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix(".revoked-")
            .unwrap()
            .strip_suffix("-fullchain.pem")
            .unwrap();
        let apply = |tx: &str, op| resolve_revocation(&storage, "example", tx, op);
        assert!(apply("../other", action).is_err());
        assert!(apply(&"0".repeat(32), action).is_err());
        assert!(apply(id, PurgeRetiredKey).is_err());
        assert!(apply(id, AbandonCompromised).is_err());
        assert!(key.exists());
        apply(id, action).unwrap();
        assert!(apply(id, action).is_err());
        if action == ConfirmRevoked {
            assert!(!paths.key_path.exists() && !key.exists());
            // Older versions left the retired key here for manual purge.
            #[cfg(windows)]
            fluxheim_config::fs_trust::create_confidential_file(&key).unwrap();
            std::fs::write(&key, b"legacy retired key").unwrap();
            apply(id, PurgeRetiredKey).unwrap();
            assert!(!key.exists() && cert.exists());
        } else {
            assert!(apply(id, PurgeRetiredKey).is_err());
            assert!(paths.key_path.exists() && paths.cert_path.exists());
        }
    }
}

#[test]
fn remote_pending_crash_remains_fail_closed() {
    let (storage, paths) = installed_revocation_test_pair("acme-revoke-pending-crash");
    let mut quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    quarantine.mark_remote_pending().unwrap();
    let (certificate, private_key) = quarantine.abandon();

    let error = recover_managed_certificate_transaction(&storage, "example").unwrap_err();

    assert!(error.to_string().contains("outcome is ambiguous"));
    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
    assert!(certificate.exists());
    assert!(private_key.exists());

    assert!(
        install_managed_certificate(
            &storage,
            "example",
            test_certificate_pem(),
            test_private_key_pem(),
            &["example.test".to_owned()],
        )
        .is_err()
    );
}

#[test]
fn remote_confirmed_crash_removes_key_and_allows_replacement() {
    let (storage, paths) = installed_revocation_test_pair("acme-revoke-confirmed-crash");
    let mut quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    quarantine.mark_remote_pending().unwrap();
    quarantine.mark_remote_confirmed().unwrap();
    let (certificate, private_key) = quarantine.abandon();

    recover_managed_certificate_transaction(&storage, "example").unwrap();

    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
    assert!(certificate.exists());
    assert!(!private_key.exists());

    install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();
    assert!(paths.cert_path.exists());
    assert!(paths.key_path.exists());
    assert!(certificate.exists());
    assert!(!private_key.exists());
}

#[test]
fn confirmed_compromise_retires_only_the_managed_link_and_allows_replacement() {
    let (storage, paths) = installed_revocation_test_pair("acme-linked-retired-key");
    let backup = paths.key_path.with_file_name("external-backup");
    std::fs::hard_link(&paths.key_path, &backup).unwrap();
    let mut quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
    quarantine.mark_compromised().unwrap();
    quarantine.mark_remote_confirmed().unwrap();
    let (_, key) = quarantine.abandon();
    recover_managed_certificate_transaction(&storage, "example").unwrap();
    assert!(!key.exists() && !paths.key_path.exists());
    assert_eq!(std::fs::read(&backup).unwrap(), test_private_key_pem());
    install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".to_owned()],
    )
    .unwrap();
}
