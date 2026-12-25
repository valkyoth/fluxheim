use super::*;
use crate::acme_instant::{PreparedRenewal, renew_with_preparation};
use crate::acme_order::Order;
use sanitization::SecretVec;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

fn fixture() -> (
    PathBuf,
    crate::AcmeRenewalTarget,
    AcmeHttp01ChallengeStore,
    Order,
) {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-renewal-deadline");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    let target = renewal_targets(&config).pop().unwrap();
    let store = AcmeHttp01ChallengeStore::new(&storage, &target.vhost_name);
    let mut order = Order::new().unwrap();
    order
        .http(&storage, &target.vhost_name, "token", "token.key")
        .unwrap();
    (storage, target, store, order)
}

fn prepared() -> PreparedRenewal {
    PreparedRenewal {
        receipt: None,
        issued: AcmeIssuedCertificate {
            fullchain_pem: test_certificate_pem().to_vec(),
            private_key_pem: SecretVec::from_slice(test_private_key_pem()),
        },
        published_challenges: 1,
    }
}

#[test]
fn preparation_timeout_never_installs_and_releases_the_challenge() {
    let (storage, target, store, order) = fixture();
    runtime().block_on(async {
        let started = tokio::time::Instant::now();
        let error = renew_with_preparation(&storage, &target, None, true, async move |ownership| {
            *ownership = Some(order);
            std::future::pending().await
        })
        .await
        .unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(180));
        assert!(matches!(error, AcmeRenewalError::Client { .. }));
        assert!(error.to_string().contains("preparation exceeded"));
    });
    assert!(!target.certificate.cert_path.exists());
    assert!(!target.certificate.key_path.exists());
    assert!(store.load_key_authorization("token").unwrap().is_none());
}

#[test]
fn delayed_install_still_reports_the_published_pair() {
    delayed_publication(false, false);
}

#[test]
fn delayed_cleanup_cannot_turn_an_installed_pair_into_a_timeout() {
    delayed_publication(true, false);
}

#[test]
fn cancelled_waiter_cannot_lose_install_or_cleanup_activation() {
    delayed_publication(false, true);
    delayed_publication(true, true);
}

fn delayed_publication(stall_cleanup: bool, cancel: bool) {
    let (storage, target, store, order) = fixture();
    let roots = test_roots(test_certificate_pem());
    runtime().block_on(async {
        let mut renewal = Box::pin(renew_with_preparation(
            &storage,
            &target,
            Some(&roots),
            true,
            async move |ownership| {
                *ownership = Some(order);
                Ok(prepared())
            },
        ));
        if stall_cleanup {
            // Queue installation, then wait behind it on the sole blocking
            // worker without polling renewal again to start cleanup.
            assert!(futures::poll!(&mut renewal).is_pending());
            tokio::task::spawn_blocking(|| ()).await.unwrap();
        }
        let (release, gate) = std::sync::mpsc::channel();
        let blocked =
            tokio::task::spawn_blocking(move || gate.recv_timeout(Duration::from_secs(10)));
        assert!(futures::poll!(&mut renewal).is_pending());
        assert_eq!(target.certificate.cert_path.exists(), stall_cleanup);
        assert!(store.load_key_authorization("token").unwrap().is_some());
        tokio::time::advance(Duration::from_secs(181)).await;
        assert!(futures::poll!(&mut renewal).is_pending());
        if cancel {
            drop(renewal);
            release.send(()).unwrap();
            blocked.await.unwrap().unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(
                crate::certificate_reload_generation_async(&target.certificate)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert_eq!(
                std::fs::read(&target.certificate.cert_path).unwrap(),
                test_certificate_pem()
            );
            assert!(store.load_key_authorization("token").unwrap().is_none());
            return;
        }
        release.send(()).unwrap();
        blocked.await.unwrap().unwrap();
        let outcome = renewal.await.unwrap();
        assert_eq!(outcome.certificate, target.certificate);
        assert_eq!(outcome.published_challenges, 1);
        assert!(!outcome.cleanup_pending);
        assert_eq!(
            std::fs::read(outcome.certificate.cert_path).unwrap(),
            test_certificate_pem()
        );
        assert_eq!(
            std::fs::read(outcome.certificate.key_path).unwrap(),
            test_private_key_pem()
        );
        assert!(store.load_key_authorization("token").unwrap().is_none());
    });
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn only_automatic_publications_request_a_new_generation() {
    let (storage, target, _, order) = fixture();
    order.finish().unwrap();
    runtime().block_on(async {
        let mut previous = None;
        for reload in [true, true, false] {
            renew_with_preparation(
                &storage,
                &target,
                Some(&test_roots(test_certificate_pem())),
                reload,
                async |_| Ok(prepared()),
            )
            .await
            .unwrap();
            let current = crate::certificate_reload_generation_async(&target.certificate)
                .await
                .unwrap();
            assert_eq!(current.is_some(), reload);
            assert_ne!(current, previous);
            previous = current;
        }
    });
    std::fs::remove_dir_all(storage).unwrap();
}

#[test]
fn installation_failure_remains_a_failure_and_cleans_up() {
    let (storage, target, store, order) = fixture();
    let result = runtime().block_on(renew_with_preparation(
        &storage,
        &target,
        None,
        true,
        async move |ownership| {
            *ownership = Some(order);
            let mut material = prepared();
            material.issued.fullchain_pem.clear();
            Ok(material)
        },
    ));
    assert!(matches!(
        result,
        Err(AcmeRenewalError::CertificateInstall(_))
    ));
    assert_eq!(
        crate::certificate_reload_generation_blocking(&target.certificate).unwrap(),
        None
    );
    assert!(!target.certificate.cert_path.exists());
    assert!(!target.certificate.key_path.exists());
    assert!(store.load_key_authorization("token").unwrap().is_none());
    std::fs::remove_dir_all(storage).unwrap();
}
