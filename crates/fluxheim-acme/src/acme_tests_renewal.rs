use super::*;

#[test]
fn http_01_challenge_diagnostics_redact_token_material() {
    let challenge = AcmeHttp01Challenge {
        token: "sensitive-token".to_owned(),
        key_authorization: "sensitive-token.thumbprint".to_owned(),
    };
    let debug = format!("{challenge:?}");
    assert!(debug.contains("<redacted:15b>"));
    assert!(!debug.contains("sensitive-token"));
    assert!(!debug.contains("thumbprint"));

    let error = AcmeRenewalError::Challenge {
        token: challenge.token,
        error: std::io::Error::other("challenge write failed"),
    };
    let display = error.to_string();
    assert!(display.contains("<redacted:15b>"));
    assert!(!display.contains("sensitive-token"));
}

#[test]
fn renewal_cleanup_preserves_the_primary_failure() {
    let primary = super::AcmeRenewalError::Client {
        issuer: "primary".to_owned(),
        message: "issuance failed".to_owned(),
    };
    let cleanup = super::AcmeRenewalError::Client {
        issuer: "cleanup".to_owned(),
        message: "cleanup failed".to_owned(),
    };

    let error = crate::finish_renewal_cleanup(Err(primary), Err(cleanup)).unwrap_err();
    assert!(error.to_string().contains("issuance failed"));
    assert!(!error.to_string().contains("cleanup failed"));
}

#[cfg(feature = "acme-client")]
#[test]
fn account_rollover_fails_before_remote_mutation_is_possible() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let error = runtime
        .block_on(crate::rollover_instant_acme_account_key(
            &Config::default(),
            "letsencrypt",
        ))
        .unwrap_err();

    assert!(error.to_string().contains("caller-generated key"));
}

#[cfg(feature = "acme-client")]
#[test]
fn direct_renewal_rejects_tls_alpn_before_storage_or_issuer_access() {
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    let mut item = plan_renewal_queue(&config, &[], UNIX_EPOCH).remove(0);
    item.target.challenge = crate::AcmeChallenge::TlsAlpn01;
    config.tls.acme.storage = None;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    assert!(matches!(
        rt.block_on(crate::execute_instant_acme_renewal(&config, &item)),
        Err(crate::AcmeRenewalError::UnsupportedChallenge { .. })
    ));
}

#[test]
fn invalid_served_roots_stop_renewal_before_order_creation() {
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(fluxheim_common::test_support::unique_temp_path("preflight"));
    let item = plan_renewal_queue(&config, &[], UNIX_EPOCH).remove(0);
    let mut client = FakeAcmeIssuerClient::new();
    let path = fluxheim_common::test_support::unique_temp_path("preflight-roots");
    config
        .tls
        .acme
        .issuers
        .iter_mut()
        .find(|i| i.name == item.target.issuer)
        .unwrap()
        .served_ca_bundle_file = Some(path.clone());
    for data in [
        None,
        Some(Vec::new()),
        Some(b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n".to_vec()),
        Some([test_certificate_pem(), &vec![b' '; 1024 * 1024]].concat()),
    ] {
        if let Some(data) = data {
            std::fs::write(&path, data).unwrap();
        }
        assert!(matches!(
            execute_renewal(&config, &item, &mut client),
            Err(AcmeRenewalError::TrustPreflight(
                AcmeCertificateInstallError::ServedTrust(_)
            ))
        ));
        assert_eq!((client.prepare_calls, client.finalize_calls), (0, 0));
    }
    std::fs::remove_file(path).unwrap();
}

#[cfg(unix)]
#[test]
fn unrecoverable_install_journal_stops_renewal_before_order_creation() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-journal-preflight");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    let item = plan_renewal_queue(&config, &[], UNIX_EPOCH).remove(0);
    crate::acme_certificate_install::preflight_storage(&storage, "example").unwrap();
    let directory = item.target.certificate.cert_path.parent().unwrap();
    let journal = directory.join(".install.transaction");
    std::fs::write(&journal, b"invalid transaction").unwrap();
    let mut client = FakeAcmeIssuerClient::new();
    assert!(matches!(
        execute_renewal(&config, &item, &mut client),
        Err(AcmeRenewalError::CertificateInstall(_))
    ));
    assert_eq!((client.prepare_calls, client.finalize_calls), (0, 0));
}

#[test]
fn execute_renewal_publishes_finalizes_installs_and_cleans_http_01() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-execute-renewal");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    config.tls.acme.challenge = fluxheim_config::AcmeChallenge::Http01;
    config.tls.acme.contact_email = Some("admin@example.test".to_owned());
    let issuer = config
        .tls
        .acme
        .issuers
        .iter_mut()
        .find(|i| i.name == "letsencrypt")
        .unwrap();
    // A system-sized bundle can contain more than 128 certificates.
    let roots = test_roots(&test_certificate_pem().repeat(129));
    issuer.served_ca_bundle_file = Some(roots.clone());
    let item = plan_renewal_queue(&config, &[], UNIX_EPOCH + Duration::from_secs(1_000)).remove(0);
    let mut client = FakeAcmeIssuerClient::new();

    let outcome = execute_renewal(&config, &item, &mut client).unwrap();
    std::fs::remove_file(roots).unwrap();

    assert_eq!(outcome.vhost_name, "example");
    assert_eq!(outcome.issuer, "letsencrypt");
    assert_eq!(outcome.published_challenges, 1);
    assert_eq!(client.prepare_calls, 1);
    assert_eq!(client.finalize_calls, 1);
    assert_eq!(
        std::fs::read(&outcome.certificate.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(&outcome.certificate.key_path).unwrap(),
        test_private_key_pem()
    );

    let store = AcmeHttp01ChallengeStore::new(&storage, "example");
    assert_eq!(store.load_key_authorization("token_123").unwrap(), None);
}

#[test]
fn execute_renewal_cleans_challenge_when_finalize_fails() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-execute-finalize-fail");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    config.tls.acme.challenge = fluxheim_config::AcmeChallenge::Http01;
    let item = plan_renewal_queue(&config, &[], UNIX_EPOCH + Duration::from_secs(1_000)).remove(0);
    let mut client = FakeAcmeIssuerClient::new();
    client.fail_finalize = true;

    let error = execute_renewal(&config, &item, &mut client).unwrap_err();

    assert!(matches!(error, AcmeRenewalError::Client { .. }));
    assert!(error.to_string().contains(
        "published_http_01=http://example.test/.well-known/acme-challenge/<redacted:9b>"
    ));
    assert!(!error.to_string().contains("token_123"));
    assert_eq!(client.finalize_calls, 1);
    let store = AcmeHttp01ChallengeStore::new(&storage, "example");
    assert_eq!(store.load_key_authorization("token_123").unwrap(), None);
    let paths = managed_certificate_paths(&storage, "example");
    assert!(!paths.cert_path.exists());
    assert!(!paths.key_path.exists());
}

#[test]
fn http_01_error_context_lists_all_published_urls() {
    let message = super::acme_client_error_message_with_http_01_context(
        "authorization failed",
        &["example.test".to_owned(), "www.example.test".to_owned()],
        &["token-a".to_owned(), "token-b".to_owned()],
    );

    assert!(message.starts_with("authorization failed; published_http_01="));
    assert!(message.contains("http://example.test/.well-known/acme-challenge/<redacted:7b>"));
    assert!(message.contains("http://www.example.test/.well-known/acme-challenge/<redacted:7b>"));
    assert!(!message.contains("token-a"));
    assert!(!message.contains("token-b"));
}

fn write_secret(path: &std::path::Path, value: &str) {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
}

#[cfg(unix)]
#[test]
fn eab_requires_private_files_and_trusted_ancestors() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = fluxheim_common::test_support::unique_temp_path("eab-permissions");
    let dir = root.join("private");
    std::fs::create_dir_all(&dir).unwrap();
    let kid = dir.join("kid");
    let hmac = dir.join("hmac");
    write_secret(&kid, "id");
    write_secret(&hmac, "value");
    let mut config = acme_config_with_vhosts(Vec::new());
    config.tls.acme.issuers = vec![eab_file_issuer(&kid, &hmac)];
    let load = || load_external_account_binding(&config, "actalis");
    let mode = |path: &std::path::Path, bits| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap()
    };
    for path in [&kid, &hmac] {
        for bits in [0o640, 0o644, 0o620] {
            mode(path, bits);
            assert!(matches!(load(), Err(AcmeSecretLoadError::FileRead { .. })));
        }
        mode(path, 0o400);
        assert!(load().is_ok());
    }
    mode(&root, 0o770);
    assert!(matches!(load(), Err(AcmeSecretLoadError::FileRead { .. })));
    mode(&root, 0o700);
    assert!(load().is_ok());
}

#[test]
fn eab_file_secrets_are_trimmed_bounded_and_redacted() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-eab-file-secrets");
    std::fs::create_dir_all(&root).unwrap();
    let key_id = root.join("kid");
    let hmac_key = root.join("hmac");
    write_secret(&key_id, " kid-value\n");
    write_secret(&hmac_key, " hmac-value\n");
    let mut config = acme_config_with_vhosts(Vec::new());
    config.tls.acme.issuers = vec![eab_file_issuer(&key_id, &hmac_key)];

    let secrets = load_external_account_binding(&config, "actalis")
        .unwrap()
        .unwrap();

    assert_eq!(
        secrets.key_id.try_with_secret(str::to_owned).unwrap(),
        "kid-value"
    );
    assert_eq!(
        secrets.hmac_key.try_with_secret(str::to_owned).unwrap(),
        "hmac-value"
    );
    let debug = format!("{secrets:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("kid-value"));
    assert!(!debug.contains("hmac-value"));
}

#[test]
fn eab_file_secret_rejects_empty_value() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-eab-empty-secret");
    std::fs::create_dir_all(&root).unwrap();
    let key_id = root.join("kid");
    let hmac_key = root.join("hmac");
    write_secret(&key_id, "\n");
    write_secret(&hmac_key, "hmac-value");
    let mut config = acme_config_with_vhosts(Vec::new());
    config.tls.acme.issuers = vec![eab_file_issuer(&key_id, &hmac_key)];

    assert_eq!(
        load_external_account_binding(&config, "actalis").unwrap_err(),
        AcmeSecretLoadError::EmptySecret {
            issuer: "actalis".to_owned(),
            field: "key_id",
        }
    );
}

#[test]
fn eab_file_secret_rejects_oversized_value() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-eab-oversized-secret");
    std::fs::create_dir_all(&root).unwrap();
    let key_id = root.join("kid");
    let hmac_key = root.join("hmac");
    write_secret(&key_id, "k");
    write_secret(
        &hmac_key,
        &"h".repeat((super::MAX_EAB_SECRET_BYTES + 1) as usize),
    );
    let mut config = acme_config_with_vhosts(Vec::new());
    config.tls.acme.issuers = vec![eab_file_issuer(&key_id, &hmac_key)];

    assert_eq!(
        load_external_account_binding(&config, "actalis").unwrap_err(),
        AcmeSecretLoadError::OversizedSecret {
            issuer: "actalis".to_owned(),
            field: "hmac_key",
            max_bytes: super::MAX_EAB_SECRET_BYTES,
        }
    );
}

#[cfg(unix)]
#[test]
fn eab_file_secret_rejects_symlinked_file() {
    let root = fluxheim_common::test_support::unique_temp_path("acme-eab-symlink-secret");
    std::fs::create_dir_all(&root).unwrap();
    let real_key_id = root.join("real-kid");
    let key_id = root.join("kid");
    let hmac_key = root.join("hmac");
    write_secret(&real_key_id, "kid-value");
    std::os::unix::fs::symlink(&real_key_id, &key_id).unwrap();
    write_secret(&hmac_key, "hmac-value");
    let mut config = acme_config_with_vhosts(Vec::new());
    config.tls.acme.issuers = vec![eab_file_issuer(&key_id, &hmac_key)];

    assert!(matches!(
        load_external_account_binding(&config, "actalis").unwrap_err(),
        AcmeSecretLoadError::FileRead {
            issuer,
            field: "key_id",
            ..
        } if issuer == "actalis"
    ));
}

#[cfg(feature = "acme-client")]
#[test]
fn eab_hmac_key_decoder_accepts_base64url_and_rejects_invalid_values() {
    let decoded = super::decode_eab_hmac_key("actalis", "aG1hYy1zZWNyZXQ").unwrap();
    assert!(decoded.with_secret(|value| value == b"hmac-secret"));

    let error = match super::decode_eab_hmac_key("actalis", "not valid base64!?") {
        Ok(_) => panic!("expected invalid EAB hmac key to be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        super::AcmeInstantClientError::InvalidExternalAccountBindingHmacKey { .. }
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn retry_backoff_never_exceeds_configured_cap(
        failures in 0u32..=128,
        initial_secs in 0u64..=86_400,
        max_secs in 0u64..=604_800,
    ) {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let due_at = next_retry_at(now, failures, initial_secs, max_secs);
        let delay_secs = due_at.unwrap().duration_since(now).unwrap().as_secs();
        let multiplier = 1_u64
            .checked_shl(failures.min(63))
            .unwrap_or(u64::MAX);
        let expected = initial_secs.saturating_mul(multiplier).min(max_secs);

        prop_assert_eq!(delay_secs, expected);
        prop_assert!(delay_secs <= max_secs);
    }
}

#[test]
fn converts_offset_datetime_to_utc_system_time() {
    let datetime = "1970-01-01T01:00:00+01:00"
        .parse()
        .expect("valid TOML datetime");

    assert_eq!(
        toml_offset_datetime_to_system_time(&datetime),
        Some(UNIX_EPOCH)
    );
    let before_epoch = "1970-01-01T00:59:59.750+01:00".parse().unwrap();
    assert_eq!(
        toml_offset_datetime_to_system_time(&before_epoch),
        UNIX_EPOCH.checked_sub(Duration::from_millis(250))
    );
}
