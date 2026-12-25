use super::*;

// Occupy the only blocking worker. An inline operation would return Ready
// instead of letting the runtime release the worker first.
async fn assert_offloaded<F: std::future::Future>(operation: F) -> F::Output {
    let (release, gate) = std::sync::mpsc::channel();
    let blocker = tokio::task::spawn_blocking(move || gate.recv_timeout(Duration::from_secs(10)));
    let mut task = Box::pin(operation);
    assert!(futures::poll!(&mut task).is_pending());
    release.send(()).unwrap();
    blocker.await.unwrap().unwrap();
    task.await
}

#[test]
fn contended_generation_read_keeps_current_thread_responsive() {
    let storage = fluxheim_common::test_support::unique_temp_path("async-activation");
    let paths = crate::managed_certificate_paths(&storage, "example");
    let directory = paths.cert_path.parent().unwrap();
    std::fs::create_dir_all(directory).unwrap();
    let marker = directory.join(".reload-generation");
    std::fs::write(&marker, [b'a'; 32]).unwrap();
    let writer = crate::AcmeMutationLock::acquire(directory).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut read = Box::pin(crate::certificate_reload_generation_async(&paths));
        assert!(futures::poll!(&mut read).is_pending());
        // Only this runtime thread can release the writer. An inline lock
        // wait would time out before the timer could make progress.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(futures::poll!(&mut read).is_pending());
        drop(writer);
        assert_eq!(read.await.unwrap(), Some([b'a'; 32]));
        assert_eq!(
            assert_offloaded(crate::certificate_reload_generation_async(&paths))
                .await
                .unwrap(),
            Some([b'a'; 32])
        );
    });
    std::fs::write(&marker, [b'a'; 33]).unwrap();
    assert_eq!(
        runtime
            .block_on(crate::certificate_reload_generation_async(&paths))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData,
    );
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn async_challenge_and_certificate_transactions_yield_and_finish() {
    use crate::acme_storage_async::{finish, install, publish_http};
    let storage = fluxheim_common::test_support::unique_temp_path("async-issuance");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    let target = renewal_targets(&config).pop().unwrap();
    let store = AcmeHttp01ChallengeStore::new(&storage, "example");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let mut order = Some(crate::acme_order::Order::new().unwrap());
            assert_offloaded(publish_http(
                &mut order,
                &storage,
                "example",
                "token",
                sanitization::SecretString::from_secret_str("token.key"),
            ))
            .await
            .unwrap();
            assert_eq!(
                store.load_key_authorization("token").unwrap().as_deref(),
                Some("token.key")
            );
            let issued = AcmeIssuedCertificate {
                fullchain_pem: test_certificate_pem().to_vec(),
                private_key_pem: sanitization::SecretVec::from_slice(test_private_key_pem()),
            };
            let paths = assert_offloaded(install(
                &storage,
                &target,
                issued,
                Some(&test_roots(test_certificate_pem())),
                false,
                None,
            ))
            .await
            .unwrap();
            assert_eq!(
                std::fs::read(paths.cert_path).unwrap(),
                test_certificate_pem()
            );
            assert_eq!(
                std::fs::read(paths.key_path).unwrap(),
                test_private_key_pem()
            );
            assert_offloaded(finish(order)).await.unwrap();
            assert!(store.load_key_authorization("token").unwrap().is_none());
        });
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn legacy_cached_endpoints_cannot_replace_the_configured_directory() {
    let storage = fluxheim_common::test_support::unique_temp_path("legacy-acme-account");
    let mut config = acme_config_with_vhosts(Vec::new());
    config.tls.acme.storage = Some(storage.clone());
    let issuer = &config.tls.acme.issuers[0];
    let mut legacy: serde_json::Value =
        serde_json::from_str(test_account_credentials_json()).unwrap();
    legacy["directory"] = serde_json::Value::Null;
    legacy["urls"] = serde_json::json!({
        "newNonce": "https://legacy.example.test/nonce",
        "newAccount": "https://legacy.example.test/account",
        "newOrder": "https://legacy.example.test/order",
    });
    let credentials = serde_json::from_value(legacy).unwrap();
    assert!(!crate::acme_instant_account::matches_directory(
        &credentials,
        issuer
    ));
    store_account_credentials(&storage, &issuer.name, &credentials).unwrap();
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(crate::load_or_create_instant_acme_account(
            &config,
            &issuer.name,
        ));
    assert!(
        matches!(result, Err(AcmeInstantClientError::Account { message, .. })
        if message.contains("another ACME directory"))
    );
    assert!(
        load_account_credentials(&storage, &issuer.name)
            .unwrap()
            .is_some()
    );
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn account_credentials_store_load_and_remove_round_trip() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-async-roundtrip");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    runtime.block_on(async {
        let stored = crate::store_account_credentials_async(
            &storage,
            "letsencrypt",
            test_account_credentials(),
        )
        .await
        .unwrap();
        assert!(stored.path.is_file());
        assert!(
            crate::load_account_credentials_async(&storage, "letsencrypt")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            crate::remove_account_credentials_async(&storage, "letsencrypt")
                .await
                .unwrap()
        );
        assert!(
            crate::load_account_credentials_async(&storage, "letsencrypt")
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn account_mutations_reject_ambiguous_deactivation_state() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-account-async-pending");
    store_account_credentials(&storage, "letsencrypt", &test_account_credentials()).unwrap();
    crate::begin_account_deactivation(&storage, "letsencrypt")
        .unwrap()
        .abandon();
    let active = account_credentials_path(&storage, "letsencrypt").path;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    runtime.block_on(async {
        let store_error = crate::store_account_credentials_async(
            &storage,
            "letsencrypt",
            test_account_credentials(),
        )
        .await
        .unwrap_err();
        assert!(store_error.to_string().contains("ambiguous pending state"));
        let remove_error = crate::remove_account_credentials_async(&storage, "letsencrypt")
            .await
            .unwrap_err();
        assert!(remove_error.to_string().contains("ambiguous pending state"));
    });

    assert!(!active.exists());
}
