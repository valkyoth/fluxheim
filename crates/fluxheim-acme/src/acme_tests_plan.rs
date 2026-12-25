use super::*;

#[test]
fn skips_targets_when_global_acme_is_disabled() {
    let config = Config::default();

    assert!(renewal_targets(&config).is_empty());
}

#[test]
fn incident_targets_remain_available_when_renewal_is_disabled() {
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.renewal.enabled = false;

    assert!(renewal_targets(&config).is_empty());
    let targets = crate::managed_acme_targets(&config);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].vhost_name, "example");
}

#[test]
fn builds_targets_from_enabled_vhosts() {
    let config = acme_config_with_vhosts(vec![VhostConfig {
        name: "example".to_owned(),
        hosts: vec!["Example.TEST".to_owned(), "*.example.test".to_owned()],
        max_request_body_bytes: None,
        access: Default::default(),
        rate_limit: Default::default(),
        concurrency: Default::default(),
        acme_challenge: fluxheim_config::VhostAcmeChallengeConfig::default(),
        redirect: fluxheim_config::VhostRedirectConfig::default(),
        tls: VhostTlsConfig {
            enabled: true,
            acme: VhostAcmeConfig {
                enabled: true,
                issuer: None,
                domains: Vec::new(),
            },
            certificate: None,
        },
        proxy: ProxyConfig::default(),
        cache: CacheConfig::default(),
        compression: None,
        headers: fluxheim_config::VhostHeaderPolicyConfig::default(),
        php: fluxheim_config::PhpConfig::default(),
        web: WebConfig::default(),
        routes: Vec::new(),
    }]);

    let targets = renewal_targets(&config);

    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].issuer, "letsencrypt");
    assert_eq!(targets[0].domains, vec!["example.test"]);
    assert!(targets[0].certificate.cert_path.ends_with("fullchain.pem"));
    assert!(targets[0].certificate.key_path.ends_with("privkey.pem"));
}

#[test]
fn loads_certificate_not_after_from_leaf_pem() {
    let cert_path = fluxheim_common::test_support::unique_temp_path("acme-cert-observation")
        .with_extension("pem");
    std::fs::write(&cert_path, valid_leaf_certificate_pem()).unwrap();

    let not_after = load_certificate_not_after(&cert_path).unwrap().unwrap();

    assert!(not_after > UNIX_EPOCH + Duration::from_secs(1_893_456_000));
}

#[test]
fn observes_configured_managed_certificates() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-observe-configured");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    install_observed_pair(&mut config);

    let observations = observe_configured_certificates(&config);

    assert_eq!(observations.observed.len(), 1);
    assert_eq!(observations.observed[0].vhost_name, "example");
}

#[test]
fn unreadable_certificate_does_not_trigger_emergency_renewal() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-unreadable-pair");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage);
    let paths = install_observed_pair(&mut config);
    std::fs::remove_file(&paths.key_path).unwrap();
    std::fs::create_dir(&paths.key_path).unwrap();

    let observations = observe_configured_certificates(&config);
    assert!(observations.observed.is_empty());
    assert_eq!(observations.unreadable.len(), 1);
    assert_eq!(observations.unreadable[0].vhost_name, "example");
    assert!(
        observations
            .plan(&config, std::time::SystemTime::now())
            .is_empty()
    );

    std::fs::remove_dir(&paths.key_path).unwrap();
    let missing = observe_configured_certificates(&config);
    assert!(missing.unreadable.is_empty());
    assert!(missing.observed.is_empty());
    assert_eq!(missing.plan(&config, std::time::SystemTime::now()).len(), 1);
}

#[test]
fn trust_mismatch_preserves_dates_and_requires_verified_repair() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-root-mismatch");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    let paths = install_observed_pair(&mut config);
    let now = std::time::SystemTime::now();
    let original = observe_configured_certificates(&config).plan(&config, now);
    assert!(!original[0].due_now && !original[0].trust_mismatch);
    let other = issued_material_for(&["example.test"]);
    let roots = config
        .tls
        .acme
        .issuers
        .iter()
        .find(|i| i.name == config.tls.acme.default_issuer)
        .unwrap()
        .served_ca_bundle_file
        .clone()
        .unwrap();
    std::fs::write(&roots, &other.0).unwrap();
    let inventory = observe_configured_certificates(&config);
    assert_eq!(inventory.observed.len(), 1);
    assert!(inventory.observed[0].trust_mismatch);
    let queue = inventory.plan(&config, now);
    assert!(queue[0].due_now && queue[0].trust_mismatch);
    assert_eq!(queue[0].due_at, now);
    assert_eq!(queue[0].not_after, original[0].not_after);
    assert_eq!(queue[0].routine_at, original[0].routine_at);
    assert_eq!(queue[0].emergency_at, original[0].emergency_at);
    assert!(
        crate::install_managed_certificate_with_roots(
            &storage,
            "example",
            test_certificate_pem(),
            test_private_key_pem(),
            &["example.test".into()],
            Some(&roots)
        )
        .is_err()
    );
    assert_eq!(
        std::fs::read(&paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert!(observe_configured_certificates(&config).observed[0].trust_mismatch);
    std::fs::write(&roots, test_certificate_pem()).unwrap();
    assert_eq!(
        observe_configured_certificates(&config).plan(&config, now),
        original
    );
    std::fs::write(&roots, &other.0).unwrap();
    crate::install_managed_certificate_with_roots(
        &storage,
        "example",
        other.0.as_bytes(),
        other.1.as_bytes(),
        &["example.test".into()],
        Some(&roots),
    )
    .unwrap();
    let repaired = observe_configured_certificates(&config).plan(&config, now);
    assert!(!repaired[0].trust_mismatch && !repaired[0].due_now);
    std::fs::remove_file(roots).unwrap();
    let blocked = observe_configured_certificates(&config);
    assert!(blocked.plan(&config, now).is_empty());
    assert_eq!(blocked.unreadable.len(), 1);
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn plans_initial_issue_for_missing_certificate() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let config = acme_config_with_vhosts(vec![managed_vhost("example")]);

    let queue = plan_renewal_queue(&config, &[], now);

    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].due_at, now);
    assert!(queue[0].due_now);
    assert_eq!(queue[0].not_after, None);
}

#[cfg(feature = "acme-client")]
#[test]
fn selected_renewal_skips_not_due_target_without_network() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let storage = fluxheim_common::test_support::unique_temp_path("acme-selected-renewal");
    let mut config =
        acme_config_with_vhosts(vec![managed_vhost("example"), managed_vhost("other")]);
    config.tls.acme.storage = Some(storage.clone());
    install_observed_pair(&mut config);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let run = runtime
        .block_on(super::renew_selected_instant_acme_targets(
            &config, now, "example", false,
        ))
        .unwrap();

    assert_eq!(run.attempted, 0);
    assert!(run.renewed.is_empty());
    assert!(run.failed.is_empty());
}

#[test]
fn uses_later_of_renew_window_and_operator_date() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.renewal.renew_before_secs = 864_100;
    config.tls.acme.renewal.renew_after =
        Some("1970-01-01T00:18:20Z".parse().expect("valid TOML datetime"));
    let observations = vec![CertificateObservation {
        trust_mismatch: false,
        vhost_name: "example".to_owned(),
        not_before: UNIX_EPOCH - Duration::from_secs(90 * 86400),
        not_after: UNIX_EPOCH + Duration::from_secs(865_150),
    }];

    let queue = plan_renewal_queue(&config, &observations, now);

    assert_eq!(queue[0].due_at, UNIX_EPOCH + Duration::from_secs(1_100));
    assert!(!queue[0].due_now);
}

#[test]
fn sorts_queue_by_due_time() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let mut config =
        acme_config_with_vhosts(vec![managed_vhost("later"), managed_vhost("earlier")]);
    config.tls.acme.renewal.renew_before_secs = 100;
    let observations = vec![
        CertificateObservation {
            trust_mismatch: false,
            vhost_name: "later".to_owned(),
            not_before: UNIX_EPOCH,
            not_after: UNIX_EPOCH + Duration::from_secs(1_400),
        },
        CertificateObservation {
            trust_mismatch: false,
            vhost_name: "earlier".to_owned(),
            not_before: UNIX_EPOCH,
            not_after: UNIX_EPOCH + Duration::from_secs(1_200),
        },
    ];

    let queue = plan_renewal_queue(&config, &observations, now);

    assert_eq!(queue[0].target.vhost_name, "earlier");
    assert_eq!(queue[1].target.vhost_name, "later");
}

#[test]
fn fresh_short_lived_leaves_do_not_loop_and_emergency_still_overrides_holds() {
    let start = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    for hours in [24, 144, 160, 169, 30 * 24, 90 * 24] {
        let lifetime = Duration::from_secs(hours * 3600);
        let end = start + lifetime;
        let obs = [CertificateObservation {
            trust_mismatch: false,
            vhost_name: "example".into(),
            not_before: start,
            not_after: end,
        }];
        for before in [3600, 30 * 86400] {
            config.tls.acme.renewal.renew_before_secs = before;
            let first = &plan_renewal_queue(&config, &obs, start)[0];
            assert!(!first.due_now);
            assert_eq!(
                first.routine_at,
                end - Duration::from_secs(before).min(lifetime / 3)
            );
            assert_eq!(
                first.emergency_at,
                end - Duration::from_secs(7 * 86400).min(lifetime / 3)
            );
            for now in [
                first.due_at - Duration::from_secs(1),
                first.due_at,
                end,
                end + Duration::from_secs(1),
            ] {
                assert_eq!(
                    plan_renewal_queue(&config, &obs, now)[0].due_now,
                    now >= first.due_at
                );
            }
        }
    }
}

#[test]
fn retry_backoff_is_capped() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);

    assert_eq!(
        next_retry_at(now, 0, 300, 86_400),
        Some(UNIX_EPOCH + Duration::from_secs(1_300))
    );
    assert_eq!(
        next_retry_at(now, 20, 300, 86_400),
        Some(UNIX_EPOCH + Duration::from_secs(87_400))
    );
}

#[test]
fn managed_certificate_paths_use_safe_hashed_segment() {
    let storage = PathBuf::from("/var/lib/fluxheim/acme");
    let paths = managed_certificate_paths(&storage, "../Example Host/../../bad");

    assert!(paths.cert_path.starts_with(&storage));
    assert!(paths.key_path.starts_with(&storage));
    assert_eq!(
        paths.cert_path.file_name().and_then(|name| name.to_str()),
        Some("fullchain.pem")
    );
    assert_eq!(
        paths.key_path.file_name().and_then(|name| name.to_str()),
        Some("privkey.pem")
    );
    let relative = paths.cert_path.strip_prefix(&storage).unwrap();
    assert!(
        !relative
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    );
}

#[test]
fn account_credentials_path_uses_safe_hashed_segment() {
    let storage = PathBuf::from("/var/lib/fluxheim/acme");
    let path = account_credentials_path(&storage, "../actalis/../../bad").path;

    assert!(path.starts_with(&storage));
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some("credentials.json")
    );
    let relative = path.strip_prefix(&storage).unwrap();
    assert!(
        !relative
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    );
}
