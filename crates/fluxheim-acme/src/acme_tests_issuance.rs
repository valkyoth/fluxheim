use super::*;
use crate::acme_certificate_install::issuance::{Flight, Pending, Start, account_binding};
use crate::acme_instant::{prepare_with_account, renew_with_preparation, resume_order};
use bytes::Bytes;
use http_body_util::BodyExt as _;
use sanitization::SecretVec;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const DIRECTORY: &str = "https://acme.example.test/directory";
const ORDER: &str = "https://acme.example.test/order/1";

#[path = "acme_tests_issuer_responses.rs"]
mod issuer_responses;

fn fixture() -> (PathBuf, crate::AcmeRenewalItem) {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-issuance");
    let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    config.tls.acme.storage = Some(storage.clone());
    let item = plan_renewal_queue(&config, &[], UNIX_EPOCH).remove(0);
    crate::acme_certificate_install::preflight_storage(&storage, &item.target.vhost_name).unwrap();
    (storage, item)
}

fn begin(storage: &Path, item: &crate::AcmeRenewalItem, now: u64) -> Start {
    Flight::begin(storage, &item.target, DIRECTORY.into(), 3600, now).unwrap()
}

fn new(storage: &Path, item: &crate::AcmeRenewalItem, now: u64) -> Flight {
    let Start::New(flight) = begin(storage, item, now) else {
        panic!("unexpected pending order")
    };
    flight
}

fn resume(storage: &Path, item: &crate::AcmeRenewalItem, now: u64) -> Pending {
    let Start::Resume(pending) = begin(storage, item, now) else {
        panic!("duplicate order")
    };
    pending
}

fn key() -> SecretVec {
    SecretVec::from_slice(test_private_key_pem())
}

#[test]
fn legacy_storage_blocks_order_and_revocation_operations_before_creating_a_lease() {
    let (storage, item) = fixture();
    let dir = item.target.certificate.cert_path.parent().unwrap();
    let legacy = dir.with_file_name("example-50d858e0985ecc7f");
    drop(
        new(&storage, &item, 0)
            .reserve(ORDER.into(), [1; 32], key(), 0)
            .unwrap(),
    );
    std::fs::remove_file(dir.join(".fluxheim-name")).unwrap();
    std::fs::rename(dir, &legacy).unwrap();

    let check = |error: AcmeCertificateInstallError| {
        assert!(
            error.to_string().contains("requires offline migration"),
            "{error}"
        );
        assert!(!dir.exists());
        assert!(legacy.join(".issuance.json").is_file());
        assert!(legacy.join(".issuance.key").is_file());
    };
    check(crate::discard_pending_order(&storage, "example").unwrap_err());
    check(
        Flight::begin(&storage, &item.target, DIRECTORY.into(), 3600, 1)
            .err()
            .unwrap(),
    );
    check(
        crate::resolve_revocation(
            &storage,
            "example",
            &crate::unique_transaction_id().unwrap(),
            crate::RevocationAction::ConfirmRevoked,
        )
        .unwrap_err(),
    );

    // The operator can still rename the entire directory and resume the order.
    std::fs::rename(&legacy, dir).unwrap();
    let restored = resume(&storage, &item, 1);
    let (secret, _receipt) = restored.into_parts();
    assert!(secret.with_secret(|bytes| bytes == test_private_key_pem()));
}

#[test]
fn reservations_are_exclusive_scoped_and_expire_even_after_a_clock_rollback() {
    let (storage, item) = fixture();
    let flight = new(&storage, &item, 9000);
    assert!(Flight::begin(&storage, &item.target, DIRECTORY.into(), 3600, 9000).is_err());
    assert!(
        flight
            .reserve("https://other.example/order/1".into(), [1; 32], key(), 9000)
            .is_err()
    );
    new(&storage, &item, 9000)
        .reserve(ORDER.into(), [1; 32], key(), 9000)
        .unwrap();
    for now in [100, 101, 200, 300, 3699] {
        drop(resume(&storage, &item, now));
    }
    drop(new(&storage, &item, 3700));
    let dir = item.target.certificate.cert_path.parent().unwrap();
    assert!(!dir.join(".issuance.key").exists());
    assert!(!dir.join(".issuance.json").exists());
}

#[test]
fn compromise_preserves_only_order_metadata_even_after_an_interrupted_quarantine() {
    use crate::acme_certificate_install::{
        begin_compromised_certificate_quarantine, simulate_prepared_revocation_crash,
    };
    for interrupted in [false, true] {
        let (storage, item) = fixture();
        let paths = install_managed_certificate(
            &storage,
            "example",
            test_certificate_pem(),
            test_private_key_pem(),
            &item.target.domains,
        )
        .unwrap();
        let dir = paths.cert_path.parent().unwrap();
        let (_, pending_key) = crate::acme_key::request(&item.target.domains).unwrap();
        drop(
            new(&storage, &item, 0)
                .reserve(ORDER.into(), [1; 32], pending_key, 0)
                .unwrap(),
        );
        let original = std::fs::read(dir.join(".issuance.json")).unwrap();
        if interrupted {
            simulate_prepared_revocation_crash(&paths, true).unwrap();
            assert!(crate::discard_pending_order(&storage, "example").is_err());
            assert!(recover_managed_certificate_transaction(&storage, "example").is_err());
        } else {
            let mut quarantine = begin_compromised_certificate_quarantine(&paths).unwrap();
            quarantine.mark_remote_pending().unwrap();
            quarantine.abandon();
        }
        let journal = dir.join(".revocation.transaction");
        let tx = crate::acme_certificate_install::revocation_transaction(&paths, true);
        let receipt = dir.join(format!(".revocation-order-{tx}.json"));
        assert_eq!(std::fs::read(&receipt).unwrap(), original);
        assert!(!paths.key_path.exists());
        assert!(!dir.join(".issuance.key").exists() && !dir.join(".issuance.json").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&receipt).unwrap().permissions().mode() & 0o077,
                0
            );
        }
        let action = if interrupted {
            crate::RevocationAction::AbandonCompromised
        } else {
            crate::RevocationAction::ConfirmRevoked
        };
        crate::resolve_revocation(&storage, "example", &tx, action).unwrap();
        assert!(!journal.exists());
        assert_eq!(std::fs::read(receipt).unwrap(), original);
        drop(new(&storage, &item, 1));
    }
}

#[test]
fn blocked_incident_receipt_preserves_metadata_but_does_not_keep_the_key() {
    let (storage, item) = fixture();
    let paths = install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &item.target.domains,
    )
    .unwrap();
    let dir = paths.key_path.parent().unwrap();
    drop(
        new(&storage, &item, 0)
            .reserve(ORDER.into(), [1; 32], key(), 0)
            .unwrap(),
    );
    let original = std::fs::read(dir.join(".issuance.json")).unwrap();
    crate::acme_certificate_install::simulate_prepared_revocation_crash(&paths, true).unwrap();
    let tx = crate::acme_certificate_install::revocation_transaction(&paths, false);
    let receipt = dir.join(format!(".revocation-order-{tx}.json"));
    std::fs::create_dir(&receipt).unwrap();
    assert!(recover_managed_certificate_transaction(&storage, "example").is_err());
    assert!(!paths.key_path.exists() && !dir.join(".issuance.key").exists());
    assert_eq!(std::fs::read(dir.join(".issuance.json")).unwrap(), original);
    assert!(
        crate::resolve_revocation(
            &storage,
            "example",
            &tx,
            crate::RevocationAction::ConfirmRevoked
        )
        .is_err()
    );
    assert!(dir.join(".revocation.transaction").exists());
    std::fs::remove_dir(&receipt).unwrap();
    recover_managed_certificate_transaction(&storage, "example").unwrap();
    assert_eq!(std::fs::read(receipt).unwrap(), original);
    assert!(!dir.join(".revocation.transaction").exists());
    assert!(!dir.join(".issuance.json").exists());
}

#[test]
fn changed_target_retires_order_but_domain_reordering_preserves_it() {
    for change in ["domains", "issuer", "directory"] {
        let (storage, mut item) = fixture();
        item.target.domains.push("second.example".into());
        new(&storage, &item, 0)
            .reserve(ORDER.into(), [1; 32], key(), 0)
            .unwrap();
        item.target.domains.reverse();
        drop(resume(&storage, &item, 1));
        let mut directory = DIRECTORY;
        match change {
            "domains" => item.target.domains.push("third.example".into()),
            "issuer" => item.target.issuer = "backup".into(),
            _ => directory = "https://backup.example/directory",
        }
        let start = Flight::begin(&storage, &item.target, directory.into(), 3600, 2).unwrap();
        assert!(matches!(start, Start::New(_)));
        let dir = item.target.certificate.cert_path.parent().unwrap();
        assert!(!dir.join(".issuance.key").exists() && !dir.join(".issuance.json").exists());
    }
}

#[test]
fn damaged_order_needs_locked_explicit_discard_and_preserves_installed_pair() {
    let (storage, item) = fixture();
    let paths = install_managed_certificate(
        &storage,
        "example",
        test_certificate_pem(),
        test_private_key_pem(),
        &item.target.domains,
    )
    .unwrap();
    let dir = paths.cert_path.parent().unwrap();
    let record = dir.join(".issuance.json");
    let pending = new(&storage, &item, 0)
        .reserve(ORDER.into(), [1; 32], key(), 0)
        .unwrap();
    assert!(crate::discard_pending_order(&storage, "example").is_err());
    let wrong_origin = pending.fixture_record_with_url("https://other.example/order/2");
    drop(pending);
    for damaged in [wrong_origin, b"broken".to_vec(), vec![0; 8193]] {
        std::fs::write(&record, damaged).unwrap();
        let error = Flight::begin(&storage, &item.target, DIRECTORY.into(), 3600, 1)
            .err()
            .unwrap();
        assert!(error.to_string().contains(".issuance.json"));
        assert!(dir.join(".issuance.key").is_file());
    }
    crate::discard_pending_order(&storage, "example").unwrap();
    assert!(!record.exists() && !dir.join(".issuance.key").exists());
    assert_eq!(
        std::fs::read(paths.cert_path).unwrap(),
        test_certificate_pem()
    );
    assert_eq!(
        std::fs::read(paths.key_path).unwrap(),
        test_private_key_pem()
    );
    drop(new(&storage, &item, 2));
}

#[test]
fn incomplete_reservation_blocks_submission_and_does_not_replace_other_files() {
    let (storage, item) = fixture();
    let flight = new(&storage, &item, 0);
    let dir = item.target.certificate.cert_path.parent().unwrap();
    let path = dir.join(".issuance.key");
    std::fs::write(&path, b"incomplete").unwrap();
    assert!(flight.reserve(ORDER.into(), [1; 32], key(), 0).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"incomplete");
    std::fs::remove_file(&path).unwrap();
    new(&storage, &item, 0)
        .reserve(ORDER.into(), [1; 32], key(), 0)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(Flight::begin(&storage, &item.target, DIRECTORY.into(), 3600, 1).is_err());
    assert!(dir.join(".issuance.json").is_file());
    drop(new(&storage, &item, 3600));
    assert!(!dir.join(".issuance.json").exists());
}

#[test]
fn manual_publication_supersedes_a_late_download() {
    let (storage, item) = fixture();
    let pending = new(&storage, &item, 100)
        .reserve(ORDER.into(), [1; 32], key(), 100)
        .unwrap();
    let (chain, private) = issued_material_for(&["example.test"]);
    let paths = install_managed_certificate(
        &storage,
        "example",
        chain.as_bytes(),
        private.as_bytes(),
        &item.target.domains,
    )
    .unwrap();
    assert!(pending.csr(&item.target.domains).is_err());
    let (secret, receipt) = pending.into_parts();
    let result = secret.with_secret(|bytes| {
        crate::acme_certificate_install::install_for_renewal(
            &storage,
            "example",
            test_certificate_pem(),
            bytes,
            &item.target.domains,
            Some(&test_roots(test_certificate_pem())),
            crate::acme_certificate_install::Publication {
                reload: true,
                order_id: Some(&receipt.id),
            },
        )
    });
    assert!(matches!(
        result,
        Err(AcmeCertificateInstallError::Transaction(_))
    ));
    assert_eq!(std::fs::read(paths.cert_path).unwrap(), chain.as_bytes());
}

#[derive(Clone)]
struct Ca {
    directory: PathBuf,
    calls: Arc<Mutex<Vec<String>>>,
    refusal: Option<&'static str>,
    resume_state: Option<&'static str>,
}

impl instant_acme::HttpClient for Ca {
    fn request(
        &self,
        request: http::Request<instant_acme::BodyWrapper<Bytes>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<instant_acme::BytesResponse, instant_acme::Error>,
                > + Send,
        >,
    > {
        let ca = self.clone();
        Box::pin(async move {
            let path = request.uri().path().to_owned();
            let method = request.method().clone();
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let mut response = http::Response::builder().header("replay-nonce", "nonce");
            let mut calls = ca.calls.lock().unwrap();
            let ready = br#"{"status":"ready","authorizations":[],"finalize":"https://acme.example.test/finalize"}"#;
            let data = match (method, path.as_str()) {
                (http::Method::GET, "/directory") => br#"{"newNonce":"https://acme.example.test/nonce","newAccount":"https://acme.example.test/account","newOrder":"https://acme.example.test/new"}"#.to_vec(),
                (http::Method::HEAD, "/nonce") => Vec::new(),
                (http::Method::POST, "/new") => {
                    response = response.status(201).header("location", ORDER);
                    calls.push(path);
                    ready.to_vec()
                }
                (http::Method::POST, "/finalize") => {
                    assert!(ca.directory.join(".issuance.json").is_file());
                    assert!(ca.directory.join(".issuance.key").is_file());
                    calls.push(path);
                    if let Some(reason) = ca.refusal {
                        if reason == "timeout" {
                            return Err(instant_acme::Error::Timeout(None));
                        }
                        let problem = serde_json::json!({
                            "type": format!("urn:ietf:params:acme:error:{reason}"), "status": 400
                        });
                        return Ok(response.status(400)
                            .body(instant_acme::BodyWrapper::from(serde_json::to_vec(&problem).unwrap()))
                            .unwrap().into());
                    }
                    if ca.resume_state == Some("ready") {
                        use x509_parser::prelude::{FromDer, X509CertificationRequest};
                        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let decode = |field: &serde_json::Value| base64_ng::URL_SAFE_NO_PAD
                            .decode_vec(field.as_str().unwrap().as_bytes()).unwrap();
                        let payload: serde_json::Value = serde_json::from_slice(&decode(&envelope["payload"])).unwrap();
                        let der = decode(&payload["csr"]);
                        let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
                        csr.verify_signature().unwrap();
                        assert_eq!(csr.certification_request_info.subject_pki.raw,
                            crate::acme_key::public_key(std::str::from_utf8(test_private_key_pem()).unwrap()).unwrap());
                        return Ok(http::Response::builder().status(200)
                            .body(instant_acme::BodyWrapper::from(
                                br#"{"status":"valid","authorizations":[],"finalize":"https://acme.example.test/finalize","certificate":"https://acme.example.test/cert"}"#.to_vec()
                            )).unwrap().into());
                    }
                    return Err(instant_acme::Error::Timeout(None));
                }
                (http::Method::POST, "/order/1" | "/cert") => {
                    let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(envelope["payload"], "");
                    calls.push(path.clone());
                    if path == "/cert" {
                        if ca.resume_state.is_none() && calls.iter().filter(|s| *s == "/cert").count() == 1 {
                            return Err(instant_acme::Error::Timeout(None));
                        }
                        test_certificate_pem().to_vec()
                    } else if let Some(state) = ca.resume_state {
                        serde_json::to_vec(&serde_json::json!({
                            "status": state, "authorizations": [],
                            "finalize": "https://acme.example.test/finalize"
                        })).unwrap()
                    } else if ca.directory.join(".issuance.json").exists() {
                        br#"{"status":"valid","authorizations":[],"finalize":"https://acme.example.test/finalize","certificate":"https://acme.example.test/cert"}"#.to_vec()
                    } else { ready.to_vec() }
                }
                _ => panic!("unexpected ACME call: {path}"),
            };
            Ok(response
                .body(instant_acme::BodyWrapper::from(data))
                .unwrap()
                .into())
        })
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn resumed_finalize_only_releases_permanent_request_refusals() {
    runtime().block_on(async {
        for (reason, release) in [
            ("badCSR", true),
            ("badPublicKey", true),
            ("rejectedIdentifier", true),
            ("unsupportedIdentifier", true),
            ("orderNotReady", false),
            ("rateLimited", false),
            ("badNonce", false),
            ("unauthorized", false),
            ("malformed", false),
            ("timeout", false),
        ] {
            let (storage, item) = fixture();
            let dir = item.target.certificate.cert_path.parent().unwrap();
            let ca = Ca {
                directory: dir.to_owned(),
                calls: Default::default(),
                refusal: Some(reason),
                resume_state: Some("ready"),
            };
            let account = instant_acme::Account::builder_with_http(Box::new(ca.clone()))
                .from_credentials(test_account_credentials())
                .await
                .unwrap();
            drop(
                new(&storage, &item, 0)
                    .reserve(ORDER.into(), account_binding(&account), key(), 0)
                    .unwrap(),
            );
            let started = AtomicBool::new(true);
            let result = resume_order(&item, &account, resume(&storage, &item, 1), &started).await;
            assert!(result.is_err());
            assert_eq!(started.load(Ordering::Acquire), !release, "{reason}");
            // instant-acme retries badNonce twice on the same order.
            let mut expected = vec!["/order/1", "/finalize"];
            if reason == "badNonce" {
                expected.extend(["/finalize", "/finalize"]);
            }
            assert_eq!(*ca.calls.lock().unwrap(), expected, "{reason}");
            for name in [".issuance.json", ".issuance.key"] {
                assert_eq!(dir.join(name).exists(), !release, "{reason}");
            }
            if release {
                drop(new(&storage, &item, 2));
            } else {
                let pending = resume(&storage, &item, 3599);
                assert_eq!(pending.url(&account).unwrap(), ORDER);
            }
        }
    });
}

#[test]
fn restart_before_submission_uses_ca_state_and_never_opens_a_second_order() {
    runtime().block_on(async {
        for state in ["ready", "invalid", "pending", "processing"] {
            let (storage, item) = fixture();
            let directory = item
                .target
                .certificate
                .cert_path
                .parent()
                .unwrap()
                .to_owned();
            let ca = Ca {
                directory: directory.clone(),
                calls: Default::default(),
                refusal: None,
                resume_state: Some(state),
            };
            let account = instant_acme::Account::builder_with_http(Box::new(ca.clone()))
                .from_credentials(test_account_credentials())
                .await
                .unwrap();
            // Stop after durable reservation but before sending the CSR.
            drop(
                new(&storage, &item, 0)
                    .reserve(ORDER.into(), account_binding(&account), key(), 0)
                    .unwrap(),
            );
            let pending = resume(&storage, &item, 1);
            let started = AtomicBool::new(true);
            let roots = test_roots(test_certificate_pem());
            let result =
                renew_with_preparation(&storage, &item.target, Some(&roots), true, async |_| {
                    resume_order(&item, &account, pending, &started).await
                })
                .await;
            let calls = ca.calls.lock().unwrap();
            assert!(!calls.iter().any(|c| c == "/new"));
            if state == "ready" {
                let paths = result.unwrap().certificate;
                assert_eq!(*calls, ["/order/1", "/finalize", "/cert"]);
                assert_eq!(
                    std::fs::read(paths.cert_path).unwrap(),
                    test_certificate_pem()
                );
            } else {
                assert!(result.is_err());
                assert!(calls.iter().all(|c| c == "/order/1"));
                assert_eq!(started.load(Ordering::Acquire), state != "invalid");
            }
            let retained = matches!(state, "pending" | "processing");
            assert_eq!(directory.join(".issuance.json").exists(), retained);
            assert_eq!(directory.join(".issuance.key").exists(), retained);
            if state == "invalid" {
                drop(new(&storage, &item, 2));
            }
        }
    });
}

#[test]
fn finalize_reserves_before_post_and_only_definite_refusal_releases_it() {
    runtime().block_on(async {
        for refuse in [true, false] {
            let (storage, item) = fixture();
            let directory = item
                .target
                .certificate
                .cert_path
                .parent()
                .unwrap()
                .to_owned();
            let ca = Ca {
                directory: directory.clone(),
                calls: Default::default(),
                refusal: refuse.then_some("badCSR"),
                resume_state: None,
            };
            let account = instant_acme::Account::builder_with_http(Box::new(ca.clone()))
                .from_credentials(test_account_credentials())
                .await
                .unwrap();
            let started = AtomicBool::new(false);
            let mut ownership = None;
            let result = prepare_with_account(
                &account,
                &item,
                &storage,
                &mut ownership,
                &started,
                new(&storage, &item, 1),
            )
            .await;
            assert!(result.is_err());
            assert_eq!(started.load(Ordering::Acquire), !refuse);
            assert_eq!(directory.join(".issuance.key").exists(), !refuse);
            assert_eq!(directory.join(".issuance.json").exists(), !refuse);
            if !refuse {
                let pending = resume(&storage, &item, 2);
                assert!(
                    resume_order(&item, &account, pending, &started)
                        .await
                        .is_err()
                );
            }
            let calls = ca.calls.lock().unwrap();
            for phase in ["/new", "/finalize"] {
                assert_eq!(calls.iter().filter(|s| *s == phase).count(), 1);
            }
        }
    });
}

#[test]
fn retry_download_after_restart_preserves_key_and_rechecks_signing_roots() {
    runtime().block_on(async {
        let (storage, item) = fixture();
        let directory = item
            .target
            .certificate
            .cert_path
            .parent()
            .unwrap()
            .to_owned();
        let ca = Ca {
            directory: directory.clone(),
            calls: Default::default(),
            refusal: None,
            resume_state: None,
        };
        let account = instant_acme::Account::builder_with_http(Box::new(ca.clone()))
            .from_credentials(test_account_credentials())
            .await
            .unwrap();
        let pending = new(&storage, &item, 0)
            .reserve(ORDER.into(), [1; 32], key(), 0)
            .unwrap();
        assert!(pending.url(&account).is_err());
        pending.discard().unwrap();
        new(&storage, &item, 0)
            .reserve(ORDER.into(), account_binding(&account), key(), 0)
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in [".issuance.json", ".issuance.key"] {
                assert_eq!(
                    std::fs::metadata(directory.join(file))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }
        let roots = test_roots(issued_material_for(&["example.test"]).0.as_bytes());
        for attempt in 1..=3 {
            let pending = resume(&storage, &item, attempt);
            let result =
                renew_with_preparation(&storage, &item.target, Some(&roots), true, async |_| {
                    resume_order(&item, &account, pending, &AtomicBool::new(true)).await
                })
                .await;
            match attempt {
                1 => assert!(matches!(
                    result,
                    Err(AcmeRenewalError::Client { .. })
                        | Err(AcmeRenewalError::IssuerUnavailable { .. })
                )),
                2 => {
                    assert!(matches!(
                        result,
                        Err(AcmeRenewalError::CertificateInstall(
                            AcmeCertificateInstallError::ServedTrust(_)
                        ))
                    ));
                    std::fs::write(&roots, test_certificate_pem()).unwrap();
                }
                _ => {
                    let paths = result.unwrap().certificate;
                    assert_eq!(
                        std::fs::read(paths.cert_path).unwrap(),
                        test_certificate_pem()
                    );
                    assert!(directory.join(".reload-generation").exists());
                }
            }
        }
        assert_eq!(*ca.calls.lock().unwrap(), ["/order/1", "/cert"].repeat(3));
        assert!(!directory.join(".issuance.json").exists());
        assert!(!directory.join(".issuance.key").exists());
    });
}
