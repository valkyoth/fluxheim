use super::*;

const PREPARATION_TIMEOUT: Duration = Duration::from_secs(180);

pub(super) struct PreparedRenewal {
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
    renew_with_preparation(
        storage,
        &item.target,
        config.tls.acme.renewal.reload_after_renewal,
        async |ownership| prepare_renewal(config, item, storage, ownership).await,
    )
    .await
}

pub(super) async fn renew_with_preparation(
    storage: &Path,
    target: &AcmeRenewalTarget,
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
            message: format!(
                "ACME renewal preparation exceeded its {} second deadline",
                PREPARATION_TIMEOUT.as_secs()
            ),
        })?;

    // A blocking installer may publish even after its waiter is dropped.
    // Always collect the commit result and clean up even on install failure.
    let result = match prepared {
        Ok(prepared) => acme_storage_async::install(storage, target, prepared.issued, reload)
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

async fn prepare_renewal(
    config: &Config,
    item: &AcmeRenewalItem,
    storage: &Path,
    ownership: &mut Option<acme_order::Order>,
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
        .map_err(|error| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: acme_diagnostic::bounded(error),
        })?;

    {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(|error| AcmeRenewalError::Client {
                issuer: item.target.issuer.clone(),
                message: acme_diagnostic::bounded(error),
            })?;
            if authorization.status == instant_acme::AuthorizationStatus::Valid {
                continue;
            }

            let identifier = authorization.identifier().to_string();
            if !item
                .target
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&identifier))
            {
                return Err(acme_cleanup::order_error(io::ErrorKind::InvalidData.into()));
            }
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
                .map_err(|error| AcmeRenewalError::Client {
                    issuer: item.target.issuer.clone(),
                    message: acme_client_error_message_with_http_01_context(
                        error,
                        &item.target.domains,
                        &published,
                    ),
                })?;
        }
    }

    let retry_policy = instant_acme::RetryPolicy::new().timeout(Duration::from_secs(60));
    order
        .poll_ready(&retry_policy)
        .await
        .map_err(|error| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: acme_client_error_message_with_http_01_context(
                error,
                &item.target.domains,
                &published,
            ),
        })?;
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
    order
        .finalize_csr(&csr)
        .await
        .map_err(|error| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: acme_client_error_message_with_http_01_context(
                error,
                &item.target.domains,
                &published,
            ),
        })?;
    let fullchain_pem = order
        .poll_certificate(&retry_policy)
        .await
        .map_err(|error| AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: acme_client_error_message_with_http_01_context(
                error,
                &item.target.domains,
                &published,
            ),
        })?
        .into_bytes();
    Ok(PreparedRenewal {
        issued: AcmeIssuedCertificate {
            fullchain_pem,
            private_key_pem,
        },
        published_challenges,
    })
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
    let queue = plan_renewal_queue(config, &observations, now);
    execute_due_instant_acme_queue(config, &queue, now).await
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
    let mut queue = if force_renew {
        plan_renewal_queue(config, &[], now)
    } else {
        let observations = acme_storage_async::observe(config).await?;
        plan_renewal_queue(config, &observations, now)
    };
    queue.retain(|item| item.target.vhost_name == vhost_name);
    if force_renew {
        execute_instant_acme_queue(config, &queue).await
    } else {
        execute_due_instant_acme_queue(config, &queue, now).await
    }
}

#[cfg(feature = "acme-client")]
async fn execute_instant_acme_queue(
    config: &Config,
    queue: &[AcmeRenewalItem],
) -> Result<AcmeRenewalRun, AcmeRenewalError> {
    Ok(execute_by_issuer(config, queue.iter().collect(), |_, _| {}).await)
}

pub(super) async fn execute_by_issuer(
    config: &Config,
    queue: Vec<&AcmeRenewalItem>,
    mut completed: impl FnMut(&str, bool),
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
    let mut pending = groups.into_iter().map(Vec::into_iter);
    let mut results = FuturesUnordered::new();
    let renew = |item, remaining| async move {
        (
            item,
            remaining,
            execute_instant_acme_renewal(config, item).await,
        )
    };
    for mut group in pending.by_ref().take(MAX_ACTIVE_ISSUERS) {
        if let Some(item) = group.next() {
            results.push(renew(item, group));
        }
    }
    while let Some((item, mut group, result)) = results.next().await {
        if let Some(next) = group.next() {
            results.push(renew(next, group));
        } else if let Some(mut pending_group) = pending.next()
            && let Some(next) = pending_group.next()
        {
            results.push(renew(next, pending_group));
        }
        run.attempted = run.attempted.saturating_add(1);
        completed(&item.target.vhost_name, result.is_ok());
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
