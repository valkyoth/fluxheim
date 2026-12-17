use super::*;

#[cfg(feature = "acme-client")]
const ACME_RENEWAL_TIMEOUT: Duration = Duration::from_secs(180);

#[cfg(feature = "acme-client")]
pub async fn execute_instant_acme_renewal(
    config: &Config,
    item: &AcmeRenewalItem,
) -> Result<AcmeRenewalOutcome, AcmeRenewalError> {
    tokio::time::timeout(
        ACME_RENEWAL_TIMEOUT,
        execute_instant_acme_renewal_inner(config, item),
    )
    .await
    .map_err(|_| AcmeRenewalError::Client {
        issuer: item.target.issuer.clone(),
        message: format!(
            "ACME renewal exceeded its {} second deadline",
            ACME_RENEWAL_TIMEOUT.as_secs()
        ),
    })?
}

#[cfg(feature = "acme-client")]
async fn execute_instant_acme_renewal_inner(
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
    let mut ownership = Some(acme_order::Order::new().map_err(acme_cleanup::order_error)?);
    let mut published = Vec::with_capacity(item.target.domains.len());
    let mut leases = Vec::new();

    let result = async {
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
                let mut authorization =
                    authorization.map_err(|error| AcmeRenewalError::Client {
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
                        &mut ownership,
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
        let private_key_pem = SecretVec::from_vec(
            order
                .finalize()
                .await
                .map_err(|error| AcmeRenewalError::Client {
                    issuer: item.target.issuer.clone(),
                    message: acme_client_error_message_with_http_01_context(
                        error,
                        &item.target.domains,
                        &published,
                    ),
                })?
                .into_bytes(),
        );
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
        let certificate = acme_storage_async::install(
            storage,
            &item.target,
            AcmeIssuedCertificate {
                fullchain_pem,
                private_key_pem,
            },
        )
        .await?;

        Ok(AcmeRenewalOutcome {
            vhost_name: item.target.vhost_name.clone(),
            issuer: item.target.issuer.clone(),
            certificate,
            published_challenges,
            cleanup_pending: false,
        })
    }
    .await;

    let cleanup = acme_storage_async::finish(ownership)
        .await
        .map_err(acme_cleanup::order_error);
    finish_renewal_cleanup(result, cleanup)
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
    let mut run = AcmeRenewalRun {
        attempted: 0,
        renewed: Vec::with_capacity(queue.len()),
        failed: Vec::new(),
    };
    for item in queue {
        execute_instant_acme_item(config, item, &mut run).await;
    }
    Ok(run)
}

pub(super) async fn execute_instant_acme_item(
    config: &Config,
    item: &AcmeRenewalItem,
    run: &mut AcmeRenewalRun,
) -> bool {
    run.attempted = run.attempted.saturating_add(1);
    match execute_instant_acme_renewal(config, item).await {
        Ok(outcome) => {
            run.renewed.push(outcome);
            true
        }
        Err(error) => {
            run.failed.push(AcmeRenewalFailure {
                vhost_name: item.target.vhost_name.clone(),
                issuer: item.target.issuer.clone(),
                domains: item.target.domains.clone(),
                error: acme_diagnostic::bounded(error),
            });
            false
        }
    }
}
