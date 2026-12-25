use super::*;

fn held_config(label: &str) -> Config {
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(fluxheim_common::test_support::unique_temp_path(label));
    config.tls.acme.renewal.renew_after = Some("2099-01-01T00:00:00Z".parse().unwrap());
    config.tls.acme.renewal.hold_mode = fluxheim_config::AcmeHoldMode::Absolute;
    config
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn unreadable_pair_schedules_an_early_retry_without_an_order() {
    let mut config = held_config("acme-read-retry");
    config.tls.acme.renewal.renew_after = None;
    config.tls.acme.renewal.check_interval_secs = 86400;
    config.tls.acme.renewal.retry_initial_secs = 300;
    let paths = install_observed_pair(&mut config);
    std::fs::remove_file(&paths.key_path).unwrap();
    std::fs::create_dir(&paths.key_path).unwrap();
    let mut worker = crate::BackgroundRenewals::new(&config);
    let run = runtime()
        .block_on(worker.tick(std::time::SystemTime::now()))
        .unwrap();
    assert_eq!(run.attempted, 0);
    assert_eq!(run.failed.len(), 1);
    assert_eq!(worker.next_check_delay(), Duration::from_secs(300));
}

#[test]
fn revocation_never_bootstraps_a_missing_account() {
    let config = held_config("acme-revoke-missing");
    let storage = config.tls.acme.storage.as_ref().unwrap();
    let error = runtime()
        .block_on(crate::revoke_instant_acme_certificate(&config, "example"))
        .unwrap_err();
    assert!(error.to_string().contains("existing account"), "{error}");
    assert!(
        !account_credentials_path(storage, &config.tls.acme.default_issuer)
            .path
            .exists()
    );
    if storage.exists() {
        std::fs::remove_dir_all(storage).unwrap();
    }
}

#[test]
fn background_failure_suppresses_the_next_due_attempt() {
    let mut config = held_config("acme-backoff");
    config.tls.acme.renewal.renew_after = None;
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let rt = runtime();
    config.tls.acme.renewal.retry_initial_secs = 3;
    config.tls.acme.renewal.retry_max_secs = 8;
    let mut worker = crate::BackgroundRenewals::new(&config);
    let start = std::time::Instant::now();
    let mut attempts = Vec::new();
    for elapsed in [0, 0, 2, 3, 8, 9, 16, 17, 24, 25] {
        let run = rt
            .block_on(worker.tick_with_clock(now, || start + Duration::from_secs(elapsed)))
            .unwrap();
        attempts.push(run.attempted);
    }
    std::fs::remove_dir_all(config.tls.acme.storage.unwrap()).unwrap();
    assert_eq!(attempts, [1, 0, 0, 1, 0, 1, 0, 1, 0, 1]);
}

#[test]
fn trust_repair_respects_absolute_hold_off_and_full_retry_cooldown() {
    let mut config = held_config("acme-repair");
    config.tls.acme.renewal.retry_initial_secs = 30;
    config.tls.acme.renewal.retry_max_secs = 7200;
    let paths = install_observed_pair(&mut config);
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
    std::fs::write(&roots, issued_material_for(&["example.test"]).0).unwrap();
    let now = std::time::SystemTime::now();
    let rt = runtime();
    let inventory = observe_configured_certificates(&config);
    let held = inventory.plan(&config, now);
    assert!(held[0].trust_mismatch && !held[0].due_now);
    assert!(inventory.plan(&config, held[0].due_at)[0].due_now);
    assert_eq!(
        rt.block_on(crate::BackgroundRenewals::new(&config).tick(now))
            .unwrap()
            .attempted,
        0
    );

    config.tls.acme.renewal.hold_mode = fluxheim_config::AcmeHoldMode::Elective;
    let repair = inventory.plan(&config, now);
    assert!(repair[0].due_now);
    assert!(rt.block_on(crate::acme_ari::due_decision(
        &repair[0],
        now,
        true,
        async { panic!("ARI cannot defer trust repair") }
    )));
    let start = std::time::Instant::now();
    let mut worker = crate::BackgroundRenewals::new(&config);
    for (secs, expected) in [(0, 1), (30, 0), (3600, 0), (7199, 0), (7200, 1), (7230, 0)] {
        let elapsed = Duration::from_secs(secs);
        let run = rt
            .block_on(worker.tick_with_clock(now + elapsed, || start + elapsed))
            .unwrap();
        assert_eq!(run.attempted, expected);
        assert_eq!(run.failed.len(), expected);
        if expected != 0 {
            // Fixture terms are intentionally not accepted; never contact a CA.
            assert!(run.failed[0].error.contains("terms of service"));
        }
        assert_eq!(
            std::fs::read(&paths.cert_path).unwrap(),
            test_certificate_pem()
        );
    }
    config.tls.acme.renewal.enabled = false;
    assert!(inventory.plan(&config, now).is_empty());
    assert_eq!(
        rt.block_on(crate::BackgroundRenewals::new(&config).tick(now))
            .unwrap()
            .attempted,
        0
    );
    std::fs::remove_file(roots).unwrap();
    std::fs::remove_dir_all(config.tls.acme.storage.unwrap()).unwrap();
}

#[test]
fn missing_signing_bundle_retries_normally_and_recovers_after_repair() {
    let mut config = held_config("acme-trust-backoff");
    config.tls.acme.renewal.renew_after = None;
    config.tls.acme.renewal.retry_initial_secs = 30;
    config.tls.acme.renewal.retry_max_secs = 7200;
    let missing = fluxheim_common::test_support::unique_temp_path("absent-roots");
    config
        .tls
        .acme
        .issuers
        .iter_mut()
        .find(|i| i.name == config.tls.acme.default_issuer)
        .unwrap()
        .served_ca_bundle_file = Some(missing.clone());
    let mut worker = crate::BackgroundRenewals::new(&config);
    let start = std::time::Instant::now();
    let rt = runtime();
    for (secs, expected) in [(0, 1), (29, 0), (30, 1), (89, 0)] {
        let elapsed = Duration::from_secs(secs);
        let run = rt
            .block_on(worker.tick_with_clock(UNIX_EPOCH + elapsed, || start + elapsed))
            .unwrap();
        assert_eq!(run.attempted, expected);
        assert_eq!(run.failed.len(), expected);
        if expected != 0 {
            assert!(run.failed[0].error.contains("served_ca_bundle_file"));
        }
    }
    let storage = config.tls.acme.storage.as_ref().unwrap();
    assert!(!storage.exists());
    std::fs::write(&missing, test_certificate_pem()).unwrap();
    let elapsed = Duration::from_secs(90);
    let run = rt
        .block_on(worker.tick_with_clock(UNIX_EPOCH + elapsed, || start + elapsed))
        .unwrap();
    assert_eq!(run.attempted, 1);
    // The local fixture has no accepted terms. Reaching account setup proves
    // the repaired bundle passed preflight without contacting an issuer.
    assert!(
        run.failed[0].error.contains("terms of service"),
        "{}",
        run.failed[0].error
    );
    std::fs::remove_file(missing).unwrap();
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn manual_replacement_clears_backoff_and_keeps_normal_check_interval() {
    let mut config = held_config("acme-manual-renewal");
    config
        .tls
        .acme
        .issuers
        .iter_mut()
        .find(|i| i.name == config.tls.acme.default_issuer)
        .unwrap()
        .served_ca_bundle_file = Some(test_roots(test_certificate_pem()));
    config.tls.acme.renewal.renew_after = None;
    config.tls.acme.renewal.retry_initial_secs = 300;
    config.tls.acme.renewal.check_interval_secs = 3600;
    let storage = config.tls.acme.storage.as_deref().unwrap();
    let mut worker = crate::BackgroundRenewals::new(&config);
    let start = std::time::Instant::now();
    let rt = runtime();
    let base = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let run = rt.block_on(worker.tick_with_clock(base, || start)).unwrap();
    assert_eq!(run.failed.len(), 1);
    let paths = install_managed_certificate(
        storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &["example.test".into()],
    )
    .unwrap();
    for secs in [60, 300, 90_000, 864_000] {
        let elapsed = Duration::from_secs(secs);
        let run = rt
            .block_on(worker.tick_with_clock(base + elapsed, || start + elapsed))
            .unwrap();
        assert_eq!(run.attempted, 0);
        assert!(worker.next_check_delay() >= Duration::from_secs(3590));
    }
    // A later failure must start a new streak.
    std::fs::remove_file(paths.cert_path).unwrap();
    let elapsed = Duration::from_secs(900_000);
    let run = rt
        .block_on(worker.tick_with_clock(base + elapsed, || start + elapsed))
        .unwrap();
    assert_eq!(run.failed.len(), 1);
    assert_eq!(worker.next_check_delay(), Duration::from_secs(300));
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn entering_emergency_window_shortens_an_existing_week_long_cooldown() {
    let mut config = held_config("acme-backoff-enter-emergency");
    let week = Duration::from_secs(7 * 86400);
    config.tls.acme.renewal.renew_after = None;
    config.tls.acme.renewal.retry_initial_secs = week.as_secs();
    config.tls.acme.renewal.retry_max_secs = week.as_secs();
    let paths = install_observed_pair(&mut config);
    let root = config.tls.acme.storage.as_ref().unwrap();
    let expiry = load_certificate_not_after(&paths.cert_path)
        .unwrap()
        .unwrap();
    let base = expiry - week - Duration::from_secs(7200);
    let start = std::time::Instant::now();
    let rt = runtime();
    let mut worker = crate::BackgroundRenewals::new(&config);
    for (secs, expected) in [(0, 1), (7199, 0), (7200, 1), (10799, 0), (10800, 1)] {
        let elapsed = Duration::from_secs(secs);
        let run = rt
            .block_on(worker.tick_with_clock(base + elapsed, || start + elapsed))
            .unwrap();
        assert_eq!(run.failed.len(), expected, "elapsed={secs}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_certificate_under_elective_hold_retries_hourly_after_failure() {
    let mut config = held_config("acme-backoff-missing-emergency");
    config.tls.acme.renewal.hold_mode = fluxheim_config::AcmeHoldMode::Elective;
    config.tls.acme.renewal.retry_initial_secs = 604800;
    config.tls.acme.renewal.retry_max_secs = 604800;
    let base = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let start = std::time::Instant::now();
    let rt = runtime();
    let mut worker = crate::BackgroundRenewals::new(&config);
    for (secs, expected) in [(0, 1), (3599, 0), (3600, 1)] {
        let elapsed = Duration::from_secs(secs);
        let run = rt
            .block_on(worker.tick_with_clock(base + elapsed, || start + elapsed))
            .unwrap();
        assert_eq!(run.failed.len(), expected, "elapsed={secs}");
    }
    std::fs::remove_dir_all(config.tls.acme.storage.unwrap()).unwrap();
}

#[test]
fn background_backoff_is_per_managed_vhost_and_dies_with_the_worker() {
    let mut config = held_config("acme-backoff-reset");
    config.tls.acme.renewal.renew_after = None;
    config.vhosts = (0..32)
        .map(|n| managed_vhost(&format!("target-{n}")))
        .collect();
    let rt = runtime();
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    {
        let mut worker = crate::BackgroundRenewals::new(&config);
        let run = rt.block_on(worker.tick(now)).unwrap();
        assert_eq!((run.attempted, run.failed.len()), (32, 32));
        assert_eq!(rt.block_on(worker.tick(now)).unwrap().attempted, 0);
        assert_eq!(
            rt.block_on(renew_selected_instant_acme_targets(
                &config, now, "target-0", false
            ))
            .unwrap()
            .attempted,
            1
        );
    }
    config.vhosts.truncate(1);
    let mut replacement = crate::BackgroundRenewals::new(&config);
    assert_eq!(rt.block_on(replacement.tick(now)).unwrap().attempted, 1);
    std::fs::remove_dir_all(config.tls.acme.storage.unwrap()).unwrap();
}

#[test]
fn cancelling_mid_tick_keeps_completed_failures_but_not_pending_attempts() {
    let mut config = held_config("acme-backoff-cancel");
    config.tls.acme.renewal.renew_after = None;
    let mut first = managed_vhost("z");
    first.tls.acme.issuer = Some("unknown-test-issuer".into()); // fails before any I/O
    config.vhosts = vec![first, managed_vhost("b")];
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let mut worker = crate::BackgroundRenewals::new(&config);
    rt.block_on(async {
        // Even the initial certificate observation must yield to the runtime.
        let (release, gate) = std::sync::mpsc::channel();
        let blocker =
            tokio::task::spawn_blocking(move || gate.recv_timeout(Duration::from_secs(10)));
        {
            let mut tick =
                Box::pin(worker.tick_with_clock(now, || panic!("observation ran inline")));
            assert!(futures::poll!(&mut tick).is_pending());
        }
        release.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        // Hold the first issuer's lifecycle lock. The later issuer ("z")
        // must still complete and record its failure before cancellation.
        let acme = &config.tls.acme;
        let issuer = acme
            .issuers
            .iter()
            .find(|i| i.name == acme.default_issuer)
            .unwrap();
        let held = begin_account_bootstrap(
            acme.storage.as_deref().unwrap(),
            &issuer.name,
            &issuer.directory_url,
        )
        .unwrap();
        {
            let calls = std::cell::Cell::new(0);
            let mut tick = Box::pin(worker.tick_with_clock(now, || {
                calls.set(calls.get() + 1);
                std::time::Instant::now()
            }));
            tokio::time::timeout(
                Duration::from_secs(3),
                std::future::poll_fn(|cx| {
                    use std::future::Future as _;
                    assert!(tick.as_mut().poll(cx).is_pending());
                    if calls.get() == 2 {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                }),
            )
            .await
            .unwrap();
        }
        drop(held);
        let retried = worker.tick(now).await.unwrap();
        assert_eq!(retried.attempted, 1);
        assert_eq!(retried.failed[0].vhost_name, "b");
    });
    std::fs::remove_dir_all(config.tls.acme.storage.unwrap()).unwrap();
}

#[test]
fn missing_certificate_due_executor_respects_future_hold_without_creating_state() {
    let config = held_config("acme-guide-future-hold");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let queue = plan_renewal_queue(&config, &[], now);
    assert_eq!(queue.len(), 1);
    assert!(!queue[0].due_now);
    assert!(queue[0].due_at > now);

    let run = runtime()
        .block_on(crate::renew_due_instant_acme_targets(&config, now))
        .unwrap();
    assert_eq!(run.attempted, 0);
    assert!(run.renewed.is_empty());
    assert!(run.failed.is_empty());
    assert!(!config.tls.acme.storage.unwrap().exists());
}

#[test]
fn deadline_is_inclusive_for_all_and_selected_and_only_force_bypasses_it() {
    let rt = runtime();
    let deadline = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    for selected in [false, true] {
        for (shift, force, expected) in [(0, false, 1), (1, false, 0), (1, true, 1)] {
            let mut config = held_config("acme-hold-boundary");
            config.tls.acme.renewal.renew_after =
                Some("2027-01-15T09:00:00+01:00".parse().unwrap());
            let now = deadline - Duration::from_millis(shift);
            let run = rt
                .block_on(async {
                    if selected {
                        renew_selected_instant_acme_targets(&config, now, "example", force).await
                    } else if force {
                        crate::renew_all_instant_acme_targets(&config, now).await
                    } else {
                        crate::renew_due_instant_acme_targets(&config, now).await
                    }
                })
                .unwrap();
            assert_eq!(run.attempted, expected);
            let root = config.tls.acme.storage.unwrap();
            if expected == 1 {
                assert!(run.failed[0].error.contains("terms"));
                std::fs::remove_dir_all(root).unwrap();
            } else {
                assert!(!root.exists());
            }
        }
    }
}

#[test]
fn selected_missing_certificate_respects_hold_without_account_credentials() {
    let config = held_config("acme-guide-selected-hold");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let run = runtime()
        .block_on(renew_selected_instant_acme_targets(
            &config, now, "example", false,
        ))
        .unwrap();
    assert_eq!(run.attempted, 0);
    assert!(run.failed.is_empty());
    assert!(run.renewed.is_empty());
}

#[test]
fn hold_blocks_execution_even_for_expired_emergency_or_advisory_candidates() {
    let config = held_config("acme-held-observed");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    for not_after in [
        now - Duration::from_secs(1),
        now,
        now + Duration::from_secs(3600),
        now + Duration::from_secs(90 * 86400),
    ] {
        let observations = [CertificateObservation {
            trust_mismatch: false,
            vhost_name: "example".into(),
            not_before: now - Duration::from_secs(90 * 86400),
            not_after,
        }];
        let mut queue = plan_renewal_queue(&config, &observations, now);
        assert_eq!(queue.len(), 1);
        assert!(!queue[0].due_now);
        // Even a previously due plan cannot authorize a renewal during the hold.
        queue[0].due_now = true;
        let run = runtime()
            .block_on(crate::acme_ari::execute_due_queue(&config, &queue, now))
            .unwrap();
        assert_eq!(run.attempted, 0);
        assert!(!config.tls.acme.storage.as_ref().unwrap().exists());
    }
}

#[test]
fn disabled_renewal_produces_no_targets_even_with_force() {
    let mut config = held_config("acme-guide-disabled-renewal");
    config.tls.acme.renewal.enabled = false;
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    assert!(renewal_targets(&config).is_empty());
    assert!(plan_renewal_queue(&config, &[], now).is_empty());
    let run = runtime()
        .block_on(renew_selected_instant_acme_targets(
            &config, now, "example", true,
        ))
        .unwrap();
    assert_eq!(run.attempted, 0);
    assert_eq!(
        runtime()
            .block_on(crate::renew_all_instant_acme_targets(&config, now))
            .unwrap()
            .attempted,
        0
    );
    assert!(!config.tls.acme.storage.unwrap().exists());
}

#[test]
fn elective_hold_skips_only_routine_renewal_without_issuer_advice() {
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let week = Duration::from_secs(7 * 86400);
    for (expiry, attempts) in [
        (None, 1),
        (Some(now), 1),
        (Some(now - week), 1),
        (Some(now + week), 1),
        (Some(now + week + Duration::from_secs(1)), 0),
    ] {
        let mut config = held_config("acme-elective");
        config.tls.acme.renewal.hold_mode = fluxheim_config::AcmeHoldMode::Elective;
        let obs: Vec<_> = expiry
            .into_iter()
            .map(|not_after| CertificateObservation {
                trust_mismatch: false,
                vhost_name: "example".into(),
                not_before: now - Duration::from_secs(90 * 86400),
                not_after,
            })
            .collect();
        let queue = plan_renewal_queue(&config, &obs, now);
        assert_eq!(queue[0].due_now, attempts == 1);
        let run = runtime()
            .block_on(crate::acme_ari::execute_due_queue(&config, &queue, now))
            .unwrap();
        assert_eq!(run.attempted, attempts);
        if attempts != 0 {
            assert!(run.failed[0].error.contains("terms"));
            std::fs::remove_dir_all(config.tls.acme.storage.unwrap()).unwrap();
        }
    }
}

#[test]
fn elective_hold_accepts_due_advice_but_not_an_unavailable_lookup() {
    let mut config = held_config("acme-elective-ari");
    config.tls.acme.renewal.hold_mode = fluxheim_config::AcmeHoldMode::Elective;
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let obs = [CertificateObservation {
        trust_mismatch: false,
        vhost_name: "example".into(),
        not_before: now - Duration::from_secs(90 * 86400),
        not_after: now + Duration::from_secs(14 * 86400),
    }];
    let queue = plan_renewal_queue(&config, &obs, now);
    let item = &queue[0];
    assert!(!item.due_now);
    runtime().block_on(async {
        for advice in [true, false] {
            assert_eq!(
                crate::acme_ari::due_decision(item, now, true, async { advice }).await,
                advice
            );
        }
        assert!(!crate::acme_ari::due_decision(item, now, false, std::future::pending()).await);
        let emergency = plan_renewal_queue(&config, &[], now);
        assert!(
            crate::acme_ari::due_decision(&emergency[0], now, false, std::future::pending()).await
        );
    });
}
