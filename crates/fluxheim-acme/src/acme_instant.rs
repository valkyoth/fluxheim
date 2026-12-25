use super::*;
use acme_certificate_install::issuance;

const PREPARATION_TIMEOUT: Duration = Duration::from_secs(180);

pub(super) struct PreparedRenewal {
    pub(super) receipt: Option<issuance::Receipt>,
    pub(super) issued: AcmeIssuedCertificate,
    pub(super) published_challenges: usize,
}

/// The deadline covers preparation, not publication. The blocking installer
/// records automatic activation even if the caller drops the outcome.
pub async fn execute_instant_acme_renewal(
    config: &Config,
    item: &AcmeRenewalItem,
) -> Result<AcmeRenewalOutcome, AcmeRenewalError> {
    if item.target.challenge == AcmeChallenge::TlsAlpn01
        && (!config.tls.acme.enabled
            || config.tls.acme.challenge != item.target.challenge
            || config.validate_managed_challenge_transport().is_err())
    {
        return Err(AcmeRenewalError::UnsupportedChallenge {
            challenge: item.target.challenge,
        });
    }
    let storage = config
        .tls
        .acme
        .storage
        .as_deref()
        .ok_or(AcmeRenewalError::MissingStorage)?;
    let issuer = config
        .tls
        .acme
        .issuers
        .iter()
        .find(|i| i.name == item.target.issuer)
        .ok_or_else(|| AcmeRenewalError::UnknownIssuer {
            issuer: item.target.issuer.clone(),
        })?;
    let bundle = issuer.served_ca_bundle_file.clone();
    let root = storage.to_owned();
    let target = item.target.clone();
    let directory = issuer.directory_url.clone();
    let max_secs = config.tls.acme.renewal.retry_max_secs;
    let start = tokio::task::spawn_blocking(move || {
        preflight_served_trust(bundle.as_deref()).map_err(AcmeRenewalError::TrustPreflight)?;
        acme_certificate_install::preflight_storage(&root, &target.vhost_name)
            .map_err(AcmeRenewalError::CertificateInstall)?;
        issuance::Flight::begin(&root, &target, directory, max_secs, unix_now()?)
            .map_err(AcmeRenewalError::CertificateInstall)
    })
    .await
    .map_err(|_| AcmeRenewalError::Client {
        issuer: issuer.name.clone(),
        message: "ACME preflight worker failed".into(),
    })??;
    let finalize_started = std::sync::atomic::AtomicBool::new(false);
    let result = renew_with_preparation(
        storage,
        &item.target,
        issuer.served_ca_bundle_file.as_deref(),
        config.tls.acme.renewal.reload_after_renewal,
        async |ownership| match start {
            issuance::Start::New(flight) => {
                prepare_renewal(config, item, storage, ownership, &finalize_started, flight).await
            }
            issuance::Start::Resume(pending) => {
                finalize_started.store(true, std::sync::atomic::Ordering::Release);
                let credentials =
                    acme_account_async::load_account_credentials_async(storage, &issuer.name)
                        .await
                        .map_err(instant_client_error_to_renewal_error)?
                        .filter(|c| acme_instant_account::matches_directory(c, issuer))
                        .ok_or_else(|| AcmeRenewalError::Client {
                            issuer: issuer.name.clone(),
                            message: "pending order requires its original ACME account".into(),
                        })?;
                let account = bounded_acme_account_builder(issuer)
                    .await
                    .map_err(instant_client_error_to_renewal_error)?
                    .from_credentials(credentials)
                    .await
                    .map_err(|e| order_error(item, e, &[]))?;
                resume_order(item, &account, pending, &finalize_started).await
            }
        },
    )
    .await;
    if finalize_started.load(std::sync::atomic::Ordering::Acquire) {
        result.map_err(|error| AcmeRenewalError::AfterFinalize(Box::new(error)))
    } else {
        result
    }
}

pub(super) async fn renew_with_preparation(
    storage: &Path,
    target: &AcmeRenewalTarget,
    served_roots: Option<&Path>,
    reload: bool,
    prepare: impl AsyncFnOnce(
        &mut Option<acme_order::Order>,
    ) -> Result<PreparedRenewal, AcmeRenewalError>,
) -> Result<AcmeRenewalOutcome, AcmeRenewalError> {
    let mut ownership = None;
    let prepared = tokio::time::timeout(PREPARATION_TIMEOUT, prepare(&mut ownership))
        .await
        .map_err(|_| AcmeRenewalError::Client {
            issuer: target.issuer.clone(),
            message: "ACME renewal preparation exceeded its deadline".into(),
        })?;

    // A blocking installer may publish even after its waiter is dropped.
    // Always collect the commit result and clean up even on install failure.
    let result = match prepared {
        Ok(prepared) => acme_storage_async::install(
            storage,
            target,
            prepared.issued,
            served_roots,
            reload,
            prepared.receipt,
        )
        .await
        .map(|certificate| AcmeRenewalOutcome {
            vhost_name: target.vhost_name.clone(),
            issuer: target.issuer.clone(),
            certificate,
            published_challenges: prepared.published_challenges,
            cleanup_pending: false,
        }),
        Err(error) => Err(error),
    };
    if ownership.is_none() {
        return result;
    }
    let cleanup = acme_storage_async::finish(ownership)
        .await
        .map_err(acme_cleanup::order_error);
    finish_renewal_cleanup(result, cleanup)
}

fn order_error(
    item: &AcmeRenewalItem,
    error: instant_acme::Error,
    published: &[String],
) -> AcmeRenewalError {
    let issuer = item.target.issuer.clone();
    if let Some(error) = acme_instant_http::connection_error(&issuer, &error) {
        return instant_client_error_to_renewal_error(error);
    }
    AcmeRenewalError::Client {
        issuer,
        message: if published.is_empty() {
            acme_diagnostic::bounded(error)
        } else {
            acme_client_error_message_with_http_01_context(error, &item.target.domains, published)
        },
    }
}

fn unix_now() -> Result<u64, AcmeRenewalError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| {
            AcmeRenewalError::CertificateInstall(AcmeCertificateInstallError::Transaction(
                "invalid ACME clock".into(),
            ))
        })
}

async fn release_order(
    pending: issuance::Pending,
    finalize_started: &std::sync::atomic::AtomicBool,
) -> Result<(), AcmeRenewalError> {
    tokio::task::spawn_blocking(move || pending.discard())
        .await
        .map_err(|_| {
            acme_cleanup::order_error(io::Error::other("ACME reservation cleanup worker failed"))
        })?
        .map_err(AcmeRenewalError::CertificateInstall)?;
    finalize_started.store(false, std::sync::atomic::Ordering::Release);
    Ok(())
}

pub(super) async fn resume_order(
    item: &AcmeRenewalItem,
    account: &instant_acme::Account,
    pending: issuance::Pending,
    finalize_started: &std::sync::atomic::AtomicBool,
) -> Result<PreparedRenewal, AcmeRenewalError> {
    use instant_acme::OrderStatus;
    let url = pending
        .url(account)
        .map_err(AcmeRenewalError::CertificateInstall)?;
    // The CA's current state is authoritative even if we crashed between
    // reserving the order and sending the first finalize request.
    let mut order = match account.order(url).await {
        Ok(order) => order,
        Err(error) => {
            if matches!(error, instant_acme::Error::OrderNotFound) {
                release_order(pending, finalize_started).await?;
            }
            return Err(order_error(item, error, &[]));
        }
    };
    let pending = if order.state().status == OrderStatus::Ready {
        let domains = item.target.domains.clone();
        let (pending, csr) =
            tokio::task::spawn_blocking(move || pending.csr(&domains).map(|csr| (pending, csr)))
                .await
                .map_err(|_| AcmeRenewalError::Client {
                    issuer: item.target.issuer.clone(),
                    message: "pending order signing worker failed".into(),
                })?
                .map_err(AcmeRenewalError::CertificateInstall)?;
        // A previous submission may have raced this one. Keep the
        // reservation on an ambiguous response and query again next time.
        if let Err(error) = order.finalize_csr(&csr).await {
            if finalize_rejected(&error, Submission::Resumed) {
                release_order(pending, finalize_started).await?;
            }
            return Err(order_error(item, error, &[]));
        }
        pending
    } else {
        pending
    };
    let result = match order.state().status {
        OrderStatus::Valid | OrderStatus::Processing => order.certificate().await,
        OrderStatus::Invalid | OrderStatus::Pending | OrderStatus::Ready => Ok(None),
    };
    if order.state().status == OrderStatus::Invalid {
        release_order(pending, finalize_started).await?;
        return Err(AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: "issuer marked the pending ACME order invalid".into(),
        });
    }
    let chain = result
        .map_err(|e| order_error(item, e, &[]))?
        .ok_or_else(|| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: "ACME certificate is still processing".into(),
        })?;
    Ok(prepared(pending, chain.into_bytes(), 0))
}

fn prepared(
    pending: issuance::Pending,
    fullchain_pem: Vec<u8>,
    published_challenges: usize,
) -> PreparedRenewal {
    let (private_key_pem, receipt) = pending.into_parts();
    PreparedRenewal {
        receipt: Some(receipt),
        issued: AcmeIssuedCertificate {
            fullchain_pem,
            private_key_pem,
        },
        published_challenges,
    }
}

async fn prepare_renewal(
    config: &Config,
    item: &AcmeRenewalItem,
    storage: &Path,
    ownership: &mut Option<acme_order::Order>,
    finalize_started: &std::sync::atomic::AtomicBool,
    flight: issuance::Flight,
) -> Result<PreparedRenewal, AcmeRenewalError> {
    let alpn = item.target.challenge == AcmeChallenge::TlsAlpn01;
    if alpn {
        crate::alpn_control::probe(storage)
            .await
            .map_err(|_| AcmeRenewalError::Client {
                issuer: item.target.issuer.clone(),
                message: "TLS-ALPN gateway unavailable".into(),
            })?;
    }
    let account = load_or_create_instant_acme_account(config, &item.target.issuer)
        .await
        .map_err(instant_client_error_to_renewal_error)?;
    prepare_with_account(&account, item, storage, ownership, finalize_started, flight).await
}

pub(super) async fn prepare_with_account(
    account: &instant_acme::Account,
    item: &AcmeRenewalItem,
    storage: &Path,
    ownership: &mut Option<acme_order::Order>,
    finalize_started: &std::sync::atomic::AtomicBool,
    flight: issuance::Flight,
) -> Result<PreparedRenewal, AcmeRenewalError> {
    let alpn = item.target.challenge == AcmeChallenge::TlsAlpn01;
    *ownership = Some(acme_order::Order::new().map_err(acme_cleanup::order_error)?);
    let mut published = Vec::with_capacity(item.target.domains.len());
    let mut leases = Vec::new();

    let identifiers: Vec<instant_acme::Identifier> = item
        .target
        .domains
        .iter()
        .map(|domain| instant_acme::Identifier::Dns(domain.clone()))
        .collect();
    let mut order = account
        .new_order(&instant_acme::NewOrder::new(&identifiers))
        .await
        .map_err(|error| order_error(item, error, &[]))?;

    {
        // Bound issuer work before the iterator makes its first HTTP request.
        let mut remaining: std::collections::HashSet<_> = item
            .target
            .domains
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        if order.state().authorizations.len() > remaining.len() {
            return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
        }
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(|error| order_error(item, error, &[]))?;
            let id = authorization.identifier();
            let instant_acme::Identifier::Dns(name) = id.identifier else {
                return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
            };
            if id.wildcard || !remaining.remove(&name.to_ascii_lowercase()) {
                return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
            }
            if authorization.status == instant_acme::AuthorizationStatus::Valid {
                continue;
            }
            if authorization.status != instant_acme::AuthorizationStatus::Pending {
                return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
            }
            let identifier = name.clone();
            let mut challenge = authorization
                .challenge(if alpn {
                    instant_acme::ChallengeType::TlsAlpn01
                } else {
                    instant_acme::ChallengeType::Http01
                })
                .ok_or_else(|| AcmeRenewalError::Client {
                    issuer: item.target.issuer.clone(),
                    message: format!(
                        "authorization for {} did not include the configured challenge",
                        identifier
                    ),
                })?;
            if alpn {
                if leases.len() >= item.target.domains.len() {
                    return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
                }
                let digest = challenge.key_authorization().digest();
                leases.push(
                    crate::alpn_control::Publication::open(
                        storage,
                        Some((&identifier.to_ascii_lowercase(), digest.as_ref())),
                    )
                    .await
                    .map_err(|_| AcmeRenewalError::Client {
                        issuer: item.target.issuer.clone(),
                        message: "TLS-ALPN publication not acknowledged".into(),
                    })?,
                );
            } else {
                if published.len() >= item.target.domains.len()
                    || !valid_http_01_token(&challenge.token)
                {
                    return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
                }
                let token = challenge.token.clone();
                let key_authorization =
                    SecretString::from_secret_str(challenge.key_authorization().as_str());
                acme_storage_async::publish_http(
                    ownership,
                    storage,
                    &item.target.vhost_name,
                    &token,
                    key_authorization,
                )
                .await
                .map_err(acme_cleanup::order_error)?;
                published.push(token);
            }
            challenge
                .set_ready()
                .await
                .map_err(|error| order_error(item, error, &published))?;
        }
    }

    let retry_policy = instant_acme::RetryPolicy::new().timeout(Duration::from_secs(60));
    let status = order
        .poll_ready(&retry_policy)
        .await
        .map_err(|error| order_error(item, error, &published))?;
    if status != instant_acme::OrderStatus::Ready {
        return Err(AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: format!("order not ready: {status:?}"),
        });
    }
    let published_challenges = published.len().saturating_add(leases.len());
    for lease in leases.drain(..) {
        lease.close().await.map_err(|_| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: "TLS-ALPN removal not acknowledged".into(),
        })?;
    }
    let (csr, private_key_pem) =
        acme_key::request(&item.target.domains).map_err(|_| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: "certificate signing request generation failed".into(),
        })?;
    let url = order.url().to_owned();
    let binding = issuance::account_binding(account);
    let pending = tokio::task::spawn_blocking(move || {
        flight
            .reserve(url, binding, private_key_pem, unix_now()?)
            .map_err(AcmeRenewalError::CertificateInstall)
    })
    .await
    .map_err(|_| acme_cleanup::order_error(io::Error::other("ACME reservation worker failed")))??;
    finalize_started.store(true, std::sync::atomic::Ordering::Release);
    if let Err(error) = order.finalize_csr(&csr).await {
        let rejected = finalize_rejected(&error, Submission::First);
        let error = order_error(item, error, &published);
        // A timeout or lost response might still have consumed an issuance.
        // Only a failed connection or a definite refusal is safe to retry early.
        if rejected
            || matches!(
                error,
                AcmeRenewalError::IssuerUnavailable { .. } | AcmeRenewalError::IssuerTrust { .. }
            )
        {
            release_order(pending, finalize_started).await?;
        }
        return Err(error);
    }
    let result = order.poll_certificate(&retry_policy).await;
    if order.state().status == instant_acme::OrderStatus::Invalid {
        release_order(pending, finalize_started).await?;
        return Err(AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: "issuer marked the ACME order invalid".into(),
        });
    }
    let fullchain_pem = result
        .map_err(|error| order_error(item, error, &published))?
        .into_bytes();
    Ok(prepared(pending, fullchain_pem, published_challenges))
}

enum Submission {
    First,
    Resumed,
}

fn finalize_rejected(error: &instant_acme::Error, submission: Submission) -> bool {
    let instant_acme::Error::Api(problem) = error else {
        return false;
    };
    if problem.status.is_some_and(|s| !(400..500).contains(&s)) {
        return false;
    }
    match problem
        .r#type
        .as_deref()
        .and_then(|t| t.strip_prefix("urn:ietf:params:acme:error:"))
    {
        Some("badCSR" | "badPublicKey" | "rejectedIdentifier" | "unsupportedIdentifier") => true,
        // These reject this submission, but say nothing about an earlier one.
        Some("badNonce" | "malformed" | "orderNotReady" | "unauthorized" | "rateLimited") => {
            matches!(submission, Submission::First)
        }
        _ => false,
    }
}

#[cfg(feature = "acme-client")]
pub async fn renew_all_instant_acme_targets(
    config: &Config,
    now: SystemTime,
) -> Result<AcmeRenewalRun, AcmeRenewalError> {
    let queue = plan_renewal_queue(config, &[], now);
    execute_instant_acme_queue(config, &queue).await
}

#[cfg(feature = "acme-client")]
pub async fn renew_due_instant_acme_targets(
    config: &Config,
    now: SystemTime,
) -> Result<AcmeRenewalRun, AcmeRenewalError> {
    let observations = acme_storage_async::observe(config).await?;
    let queue = observations.plan(config, now);
    let mut run = execute_due_instant_acme_queue(config, &queue, now).await?;
    run.failed.extend(observations.unreadable);
    Ok(run)
}

async fn execute_due_instant_acme_queue(
    config: &Config,
    queue: &[AcmeRenewalItem],
    now: SystemTime,
) -> Result<AcmeRenewalRun, AcmeRenewalError> {
    acme_ari::execute_due_queue(config, queue, now).await
}

#[cfg(feature = "acme-client")]
pub async fn renew_selected_instant_acme_targets(
    config: &Config,
    now: SystemTime,
    vhost_name: &str,
    force_renew: bool,
) -> Result<AcmeRenewalRun, AcmeRenewalError> {
    let observations = if force_renew {
        CertificateInventory::default()
    } else {
        acme_storage_async::observe(config).await?
    };
    let mut queue = observations.plan(config, now);
    queue.retain(|item| item.target.vhost_name == vhost_name);
    if force_renew {
        execute_instant_acme_queue(config, &queue).await
    } else {
        let mut run = execute_due_instant_acme_queue(config, &queue, now).await?;
        run.failed.extend(
            observations
                .unreadable
                .into_iter()
                .filter(|f| f.vhost_name == vhost_name),
        );
        Ok(run)
    }
}

#[cfg(feature = "acme-client")]
async fn execute_instant_acme_queue(
    config: &Config,
    queue: &[AcmeRenewalItem],
) -> Result<AcmeRenewalRun, AcmeRenewalError> {
    Ok(execute_by_issuer(config, queue.iter().collect(), |_, _| {}).await)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Completion {
    Success,
    Failure,
    RetrievalPending,
    IssuedChainRejected,
    Deferred,
    BudgetDeferred,
}

pub(super) async fn execute_by_issuer(
    config: &Config,
    queue: Vec<&AcmeRenewalItem>,
    completed: impl FnMut(&AcmeRenewalItem, Completion),
) -> AcmeRenewalRun {
    execute_by_issuer_with_budget(config, queue, completed, None).await
}

pub(super) async fn execute_by_issuer_with_budget(
    config: &Config,
    queue: Vec<&AcmeRenewalItem>,
    completed: impl FnMut(&AcmeRenewalItem, Completion),
    budget: Option<Duration>,
) -> AcmeRenewalRun {
    run_queues(
        queue,
        completed,
        |item| execute_instant_acme_renewal(config, item),
        budget,
    )
    .await
}

async fn run_queues<
    'a,
    F: std::future::Future<Output = Result<AcmeRenewalOutcome, AcmeRenewalError>>,
>(
    queue: Vec<&'a AcmeRenewalItem>,
    mut completed: impl FnMut(&AcmeRenewalItem, Completion),
    attempt: impl Fn(&'a AcmeRenewalItem) -> F,
    budget: Option<Duration>,
) -> AcmeRenewalRun {
    use futures::{StreamExt, stream::FuturesUnordered};
    const MAX_ACTIVE_ISSUERS: usize = 4;
    let mut run = AcmeRenewalRun {
        attempted: 0,
        renewed: Vec::with_capacity(queue.len()),
        failed: Vec::new(),
    };
    // Keep each account serial and preserve first-due order across issuers.
    let mut indices = std::collections::HashMap::new();
    let mut groups = Vec::<Vec<&AcmeRenewalItem>>::new();
    for item in queue {
        let index = *indices.entry(&item.target.issuer).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[index].push(item);
    }
    let mut pending: std::collections::VecDeque<_> =
        groups.into_iter().map(|g| (g.into_iter(), 0u8)).collect();
    let mut results = FuturesUnordered::new();
    let started = std::time::Instant::now();
    let renew = |item, remaining| {
        let future = attempt(item);
        async move { (item, remaining, future.await) }
    };
    loop {
        let over_budget = budget.is_some_and(|limit| started.elapsed() >= limit);
        if over_budget {
            let count = pending.iter().map(|(group, _)| group.len()).sum::<usize>();
            if count != 0 {
                log::warn!(target: "fluxheim::acme", "deferring {count} ACME renewals after pass time budget expired");
            }
            for (group, _) in pending.drain(..) {
                for deferred in group {
                    completed(deferred, Completion::BudgetDeferred);
                }
            }
        }
        while results.len() < MAX_ACTIVE_ISSUERS {
            let Some((mut group, streak)) = pending.pop_front() else {
                break;
            };
            if let Some(item) = group.next() {
                results.push(renew(item, (group, streak)));
            }
        }
        let Some((item, (group, streak), result)) = results.next().await else {
            break;
        };
        let (cause, after_finalize) = match &result {
            Err(AcmeRenewalError::AfterFinalize(error)) => (Some(error.as_ref()), true),
            Err(error) => (Some(error), false),
            Ok(_) => (None, false),
        };
        let streak = if matches!(cause, Some(AcmeRenewalError::IssuerUnavailable { .. })) {
            streak.saturating_add(1)
        } else {
            0
        };
        let completion = match cause {
            None => Completion::Success,
            Some(AcmeRenewalError::CertificateInstall(
                AcmeCertificateInstallError::ServedTrust(_),
            )) => Completion::IssuedChainRejected,
            Some(_) if after_finalize => Completion::RetrievalPending,
            Some(_) => Completion::Failure,
        };
        run.attempted = run.attempted.saturating_add(1);
        completed(item, completion);
        if (streak >= 2 || completion == Completion::IssuedChainRejected) && group.len() != 0 {
            let reason = if completion == Completion::IssuedChainRejected {
                "issued chain trust rejection"
            } else {
                "consecutive issuer transport failures"
            };
            log::warn!(target: "fluxheim::acme", "deferring {} ACME renewals after {reason}", group.len());
            for deferred in group {
                completed(deferred, Completion::Deferred);
            }
        } else if group.len() != 0 {
            // Return to the tail so a fifth issuer gets the next available slot.
            pending.push_back((group, streak));
        }
        match result {
            Ok(outcome) => run.renewed.push(outcome),
            Err(error) => run.failed.push(AcmeRenewalFailure {
                vhost_name: item.target.vhost_name.clone(),
                issuer: item.target.issuer.clone(),
                domains: item.target.domains.clone(),
                error: acme_diagnostic::bounded(error),
            }),
        }
    }
    run
}

#[test]
fn only_issued_chain_rejection_stops_the_issuer_queue() {
    use crate::tests::{acme_config_with_vhosts, managed_vhost};
    let config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    let mut items = Vec::new();
    for issuer in ["wrong-root", "api-tls", "preflight"] {
        for index in 0..3 {
            let mut item = plan_renewal_queue(&config, &[], UNIX_EPOCH).remove(0);
            item.target.issuer = issuer.into();
            item.target.vhost_name = format!("{issuer}-{index}");
            items.push(item);
        }
    }
    let mut deferred = Vec::new();
    let run = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run_queues(
            items.iter().collect(),
            |item, completion| {
                let expected = match item.target.vhost_name.as_str() {
                    "wrong-root-0" => Completion::IssuedChainRejected,
                    "wrong-root-1" | "wrong-root-2" => {
                        deferred.push(item.target.vhost_name.clone());
                        Completion::Deferred
                    }
                    _ => Completion::Failure,
                };
                assert!(completion == expected);
            },
            |item| {
                let trust = AcmeCertificateInstallError::ServedTrust("test");
                std::future::ready(Err(match item.target.issuer.as_str() {
                    "wrong-root" => AcmeRenewalError::CertificateInstall(trust),
                    "api-tls" => AcmeRenewalError::IssuerTrust {
                        issuer: item.target.issuer.clone(),
                    },
                    _ => AcmeRenewalError::TrustPreflight(trust),
                }))
            },
            None,
        ));
    assert_eq!(deferred, ["wrong-root-1", "wrong-root-2"]);
    assert_eq!((run.attempted, run.failed.len()), (7, 7));
}

#[test]
fn rotate_issuers_and_defer_only_repeated_transport_failures() {
    use crate::tests::{acme_config_with_vhosts, managed_vhost};
    let config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    let mut items = Vec::new();
    for issuer in ["a", "b", "c", "d", "e"] {
        for index in 0..5 {
            let mut item = plan_renewal_queue(&config, &[], UNIX_EPOCH).remove(0);
            item.target.issuer = issuer.into();
            item.target.vhost_name = format!("{issuer}-{index}");
            items.push(item);
        }
    }
    let starts = std::cell::RefCell::new(Vec::new());
    let mut postponed = 0;
    let run = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run_queues(
            items.iter().collect(),
            |_, outcome| {
                if outcome == Completion::Deferred {
                    postponed += 1;
                }
            },
            |item| {
                let issuer = item.target.issuer.clone();
                starts.borrow_mut().push(issuer.clone());
                std::future::ready(match item.target.vhost_name.as_str() {
                    "e-0" | "e-1" => {
                        Err(order_error(item, instant_acme::Error::Timeout(None), &[]))
                    }
                    "e-2" => Ok(AcmeRenewalOutcome {
                        issuer,
                        vhost_name: item.target.vhost_name.clone(),
                        certificate: item.target.certificate.clone(),
                        published_challenges: 1,
                        cleanup_pending: false,
                    }),
                    "e-3" | "e-4" => Err(AcmeRenewalError::Client {
                        issuer,
                        message: "one site failed".into(),
                    }),
                    "d-0" | "d-1" => Err(AcmeRenewalError::AfterFinalize(Box::new(
                        AcmeRenewalError::IssuerUnavailable {
                            issuer,
                            message: "poll unavailable",
                        },
                    ))),
                    _ => Err(AcmeRenewalError::IssuerUnavailable {
                        issuer,
                        message: "timeout",
                    }),
                })
            },
            None,
        ));
    assert_eq!(&starts.borrow()[..5], ["a", "b", "c", "d", "e"]);
    assert_eq!(run.attempted, 4 * 2 + 5);
    assert_eq!(postponed, 4 * 3);
    assert_eq!(run.renewed.len(), 1);
    assert_eq!(run.renewed[0].vhost_name, "e-2");
    assert_eq!(run.failed.len(), run.attempted - 1);
}

#[test]
fn expired_background_pass_defers_unstarted_renewals() {
    use crate::tests::{acme_config_with_vhosts, managed_vhost};
    let config = acme_config_with_vhosts(vec![managed_vhost("example")]);
    let queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
    let mut deferred = 0;
    let run = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run_queues(
            queue.iter().collect(),
            |_, completion| {
                assert!(completion == Completion::BudgetDeferred);
                deferred += 1;
            },
            |_| std::future::ready(Err(AcmeRenewalError::MissingStorage)),
            Some(Duration::ZERO),
        ));
    assert_eq!(deferred, queue.len());
    assert_eq!(run.attempted, 0);
}

#[test]
fn finalize_requires_an_unambiguous_refusal_for_early_retry() {
    for (problem, status, expected) in [
        ("badCSR", 400, true),
        ("unauthorized", 403, true),
        ("serverInternal", 500, false),
        ("badCSR", 503, false),
        ("unknown", 400, false),
    ] {
        let error = instant_acme::Error::Api(
            serde_json::from_value(serde_json::json!({
                "type": format!("urn:ietf:params:acme:error:{problem}"), "status": status
            }))
            .unwrap(),
        );
        assert_eq!(finalize_rejected(&error, Submission::First), expected);
        assert_eq!(
            finalize_rejected(&error, Submission::Resumed),
            expected && problem == "badCSR"
        );
    }
    for submission in [Submission::First, Submission::Resumed] {
        assert!(!finalize_rejected(
            &instant_acme::Error::Timeout(None),
            submission
        ));
    }
}
