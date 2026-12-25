use super::*;

pub(super) const ACME_ACCOUNT_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) fn matches_directory(
    credentials: &instant_acme::AccountCredentials,
    issuer: &fluxheim_config::AcmeIssuerConfig,
) -> bool {
    // Legacy credentials with only cached endpoints have no issuer binding.
    credentials.directory_url() == Some(issuer.directory_url.as_str())
}

pub async fn probe_instant_acme_issuer(
    config: &Config,
    issuer_name: &str,
) -> Result<(), AcmeInstantClientError> {
    let issuer = config
        .tls
        .acme
        .issuers
        .iter()
        .find(|issuer| issuer.name == issuer_name)
        .ok_or_else(|| AcmeInstantClientError::UnknownIssuer {
            issuer: issuer_name.to_owned(),
        })?;
    acme_instant_http::probe_acme_directory(issuer).await
}

pub async fn load_or_create_instant_acme_account(
    config: &Config,
    issuer_name: &str,
) -> Result<instant_acme::Account, AcmeInstantClientError> {
    let storage = config
        .tls
        .acme
        .storage
        .as_deref()
        .ok_or(AcmeInstantClientError::MissingStorage)?;
    let issuer = config
        .tls
        .acme
        .issuers
        .iter()
        .find(|issuer| issuer.name == issuer_name)
        .ok_or_else(|| AcmeInstantClientError::UnknownIssuer {
            issuer: issuer_name.to_owned(),
        })?;

    let bootstrap = acme_account_async::begin_account_bootstrap_async(
        storage,
        issuer_name,
        &issuer.directory_url,
    )
    .await?;
    let bootstrap = match bootstrap {
        AccountBootstrap::Existing(credentials) => {
            if !matches_directory(&credentials, issuer) {
                return Err(account_error(
                    issuer_name,
                    "stored credentials belong to another ACME directory",
                ));
            }
            return bounded_acme_account_builder(issuer)
                .await?
                .from_credentials(credentials)
                .await
                .map_err(|error| acme_instant_http::account_request_error(issuer_name, error));
        }
        AccountBootstrap::Pending(bootstrap) => bootstrap,
    };

    let contact_storage;
    let contacts: &[&str] = if let Some(email) = config.tls.acme.contact_email.as_deref() {
        contact_storage = [format!("mailto:{email}")];
        &[&contact_storage[0]]
    } else {
        &[]
    };
    if !issuer.terms_of_service_agreed || issuer.terms_of_service_url.is_none() {
        return Err(AcmeInstantClientError::TermsOfServiceNotAccepted {
            issuer: issuer_name.to_owned(),
        });
    }
    acme_instant_http::probe_acme_directory(issuer).await?;
    let account_request = instant_acme::NewAccount {
        contact: contacts,
        terms_of_service_agreed: issuer.terms_of_service_agreed,
        only_return_existing: false,
    };
    let binding = issuer.eab.clone();
    let name = issuer_name.to_owned();
    let eab_key = tokio::task::spawn_blocking(move || {
        binding
            .as_ref()
            .map(|settings| {
                let secrets = load_external_account_binding_from_config(&name, settings)
                    .map_err(AcmeInstantClientError::ExternalAccountBinding)?;
                external_account_key_from_secrets(&name, &secrets)
            })
            .transpose()
    })
    .await
    .map_err(|_| account_error(issuer_name, "ACME credential worker failed"))??;
    let mut bootstrap = bootstrap;
    let restored = if bootstrap.recovered() {
        let key = bootstrap
            .existing_key_pair()
            .map_err(AcmeInstantClientError::AccountStore)?;
        match bounded_acme_account_builder(issuer)
            .await?
            .from_secret_key(key, issuer.directory_url.clone())
            .await
        {
            Ok(account) => Some(account),
            Err(error) if acme_account_does_not_exist(&error) => None,
            Err(error) => {
                return Err(acme_instant_http::account_request_error(issuer_name, error));
            }
        }
    } else {
        None
    };
    let (account, credentials) = match restored {
        Some(account) => account,
        None => {
            let key = bootstrap
                .key_pair()
                .map_err(AcmeInstantClientError::AccountStore)?;
            bounded_acme_account_builder(issuer)
                .await?
                .create_with_key(
                    &account_request,
                    key,
                    issuer.directory_url.clone(),
                    eab_key.as_ref(),
                )
                .await
                .map_err(|error| acme_instant_http::account_request_error(issuer_name, error))?
        }
    };
    acme_account_async::promote_account_bootstrap_async(bootstrap, credentials, issuer_name)
        .await?;
    Ok(account)
}

fn acme_account_does_not_exist(error: &instant_acme::Error) -> bool {
    matches!(
        error,
        instant_acme::Error::Api(problem)
            if problem.r#type.as_deref()
                == Some("urn:ietf:params:acme:error:accountDoesNotExist")
    )
}

pub async fn rollover_instant_acme_account_key(
    _config: &Config,
    issuer_name: &str,
) -> Result<(), AcmeInstantClientError> {
    Err(account_error(
        issuer_name,
        "safe ACME account rollover is unavailable because the client cannot persist a caller-generated key before remote activation",
    ))
}

pub async fn deactivate_instant_acme_account(
    config: &Config,
    issuer_name: &str,
) -> Result<(), AcmeInstantClientError> {
    account_outcome(config, issuer_name, false, ACME_ACCOUNT_OPERATION_TIMEOUT)
        .await
        .map(|_| ())
}

/// Confirmed issuer state after successful local credential reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconciledAccountStatus {
    Valid,
    Deactivated,
}

/// Resolve a pending local transaction only from the issuer's current account object.
pub async fn reconcile_instant_acme_account(
    config: &Config,
    issuer_name: &str,
) -> Result<ReconciledAccountStatus, AcmeInstantClientError> {
    account_outcome(config, issuer_name, true, ACME_ACCOUNT_OPERATION_TIMEOUT).await
}

pub(super) async fn account_outcome(
    config: &Config,
    issuer_name: &str,
    reconcile: bool,
    timeout: Duration,
) -> Result<ReconciledAccountStatus, AcmeInstantClientError> {
    use instant_acme::AuthorizationStatus::{Deactivated, Valid};
    let acme = &config.tls.acme;
    let storage = acme
        .storage
        .as_deref()
        .ok_or(AcmeInstantClientError::MissingStorage)?;
    let issuer = acme
        .issuers
        .iter()
        .find(|i| i.name == issuer_name)
        .ok_or_else(|| AcmeInstantClientError::UnknownIssuer {
            issuer: issuer_name.into(),
        })?;
    let builder = bounded_acme_account_builder(issuer).await?;
    let (transaction, credentials) =
        acme_account_async::begin_account_deactivation_async(storage, issuer_name, reconcile)
            .await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let account = if matches_directory(&credentials, issuer) {
        tokio::time::timeout_at(deadline, builder.from_credentials(credentials))
            .await
            .ok()
            .and_then(Result::ok)
    } else {
        None
    };
    let Some(account) = account else {
        if !reconcile {
            // No mutation was sent; this is the only automatic rollback.
            acme_account_async::rollback_account_deactivation_async(transaction, issuer_name)
                .await?;
        }
        return Err(account_error(
            issuer_name,
            "no account request sent: cannot open stored account with configured issuer",
        ));
    };
    let outcome = tokio::time::timeout_at(deadline, async {
        if reconcile {
            account.account_status().await
        } else {
            account.deactivate().await.map(|()| Deactivated)
        }
    })
    .await;
    match outcome {
        Ok(Ok(Deactivated)) => {
            acme_account_async::complete_account_deactivation_async(transaction, issuer_name)
                .await
                .map_err(|_| {
                    account_error(
                        issuer_name,
                        "remote=deactivated; local credential cleanup not confirmed",
                    )
                })?;
            Ok(ReconciledAccountStatus::Deactivated)
        }
        Ok(Ok(Valid)) if reconcile => {
            acme_account_async::rollback_account_deactivation_async(transaction, issuer_name)
                .await
                .map_err(|_| {
                    account_error(
                        issuer_name,
                        "remote=valid; local credential restoration not confirmed",
                    )
                })?;
            Ok(ReconciledAccountStatus::Valid)
        }
        _ => Err(account_error(
            issuer_name,
            "remote=unconfirmed; credentials remain quarantined; use account-reconcile after verifying the incident with the issuer",
        )),
    }
}

pub async fn revoke_instant_acme_certificate(
    config: &Config,
    vhost_name: &str,
) -> Result<AcmeRevocationOutcome, AcmeInstantClientError> {
    revoke_with_reason(config, vhost_name, None).await
}

pub async fn revoke_with_reason(
    config: &Config,
    vhost_name: &str,
    reason: Option<instant_acme::RevocationReason>,
) -> Result<AcmeRevocationOutcome, AcmeInstantClientError> {
    revoke(config, vhost_name, reason, None).await
}

pub async fn retry_key_compromise_revocation(
    config: &Config,
    vhost_name: &str,
    transaction: &str,
) -> Result<AcmeRevocationOutcome, AcmeInstantClientError> {
    revoke(
        config,
        vhost_name,
        Some(instant_acme::RevocationReason::KeyCompromise),
        Some(transaction),
    )
    .await
}

async fn revoke(
    config: &Config,
    vhost_name: &str,
    reason: Option<instant_acme::RevocationReason>,
    transaction: Option<&str>,
) -> Result<AcmeRevocationOutcome, AcmeInstantClientError> {
    let target = managed_acme_targets(config)
        .into_iter()
        .find(|target| target.vhost_name == vhost_name)
        .ok_or_else(|| {
            account_error(
                "unknown",
                format!("unknown ACME vhost target {vhost_name:?}"),
            )
        })?;
    let acme = &config.tls.acme;
    let storage = acme
        .storage
        .as_deref()
        .ok_or(AcmeInstantClientError::MissingStorage)?;
    let issuer = acme
        .issuers
        .iter()
        .find(|i| i.name == target.issuer)
        .ok_or_else(|| account_error(&target.issuer, "unknown issuer"))?;
    let compromised = matches!(reason, Some(instant_acme::RevocationReason::KeyCompromise));
    let load_credentials = || async {
        acme_account_async::load_account_credentials_async(storage, &target.issuer)
            .await?
            .filter(|c| matches_directory(c, issuer))
            .ok_or_else(|| {
                account_error(
                    &target.issuer,
                    "revocation requires an existing account for this directory",
                )
            })
    };
    let status = acme_instant_http::RevocationStatus::default();
    let credentials = if compromised {
        None
    } else {
        Some(load_credentials().await?)
    };
    let builder = if compromised {
        None
    } else {
        Some(status.builder(issuer).await?)
    };
    let pending = transaction.map(str::to_owned);
    let certificate = target.certificate.clone();
    let issuer_name = target.issuer.clone();
    // Only non-compromise requests can restore the pair on early errors.
    let (mut quarantine, leaf) = tokio::task::spawn_blocking(move || {
        let mut quarantine = match pending {
            Some(id) => {
                acme_certificate_install::open_quarantine(&certificate, Some(&id), compromised)
            }
            None if compromised => {
                acme_certificate_install::begin_compromised_certificate_quarantine(&certificate)
            }
            None => begin_managed_certificate_quarantine(&certificate),
        }
        .map_err(|error| {
            account_error(
                &issuer_name,
                format!("failed to quarantine certificate before revocation: {error}"),
            )
        })?;
        let id = quarantine.transaction().to_owned();
        let local_error = |message: &str| {
            if compromised {
                account_error(
                    &issuer_name,
                    format!("certificate quarantined; transaction={id}; {message}"),
                )
            } else {
                account_error(&issuer_name, message)
            }
        };
        let certificate_pem = quarantine
            .read_quarantined_certificate()
            .map_err(|_| local_error("failed to read quarantined certificate"))?;
        use rustls::pki_types::pem::PemObject as _;
        let leaf = rustls::pki_types::CertificateDer::pem_slice_iter(&certificate_pem)
            .next()
            .transpose()
            .map_err(|_| local_error("failed to parse quarantined certificate"))?
            .ok_or_else(|| local_error("quarantined certificate has no leaf certificate"))?;
        if compromised {
            quarantine.mark_compromised()
        } else {
            quarantine.mark_remote_pending()
        }
        .map_err(|_| local_error("failed to persist pending revocation state"))?;
        Ok::<_, AcmeInstantClientError>((quarantine, leaf.into_owned()))
    })
    .await
    .map_err(|_| account_error(&target.issuer, "ACME quarantine worker failed"))??;
    let id = quarantine.transaction().to_owned();
    let pending_error = |message: &str| {
        account_error(
            &target.issuer,
            format!("certificate remains quarantined; transaction={id}; {message}"),
        )
    };
    let credentials = match credentials {
        Some(credentials) => credentials,
        None => load_credentials().await.map_err(|_| {
            pending_error("revocation requires a usable account for this directory")
        })?,
    };
    let builder = match builder {
        Some(builder) => builder,
        None => status
            .builder(issuer)
            .await
            .map_err(|_| pending_error("could not initialize issuer client"))?,
    };
    let revocation = tokio::time::timeout(ACME_ACCOUNT_OPERATION_TIMEOUT, async {
        let account = builder.from_credentials(credentials).await?;
        account
            .revoke(&instant_acme::RevocationRequest {
                certificate: &leaf,
                reason,
            })
            .await
    })
    .await;
    let code = status.code();
    let problem = match &revocation {
        Ok(Err(instant_acme::Error::Api(p))) if p.status.is_none_or(|s| s == code) => {
            p.r#type.as_deref()
        }
        _ => None,
    };
    let confirmed = (code == 200 && matches!(revocation, Ok(Ok(()))))
        || (code == 400 && problem == Some("urn:ietf:params:acme:error:alreadyRevoked"));
    let refused = matches!(code, 0 | 2)
        || matches!(
            (code, problem),
            (400 | 403, Some("urn:ietf:params:acme:error:unauthorized"))
                | (
                    400,
                    Some(
                        "urn:ietf:params:acme:error:malformed"
                            | "urn:ietf:params:acme:error:badRevocationReason"
                    )
                )
        );
    // Only fixed classifications are suitable for operator logs, never the CA detail.
    let reason = match (code, problem) {
        (0, _) => "not submitted (directory, nonce or connection failure)",
        (2, _) => "not submitted (issuer origin policy)",
        (_, Some("urn:ietf:params:acme:error:unauthorized")) if refused => "refused (unauthorized)",
        (_, Some("urn:ietf:params:acme:error:badRevocationReason")) if refused => {
            "refused (badRevocationReason)"
        }
        (_, Some("urn:ietf:params:acme:error:malformed")) if refused => "refused (malformed)",
        _ => "outcome uncertain",
    };
    if refused && !compromised {
        tokio::task::spawn_blocking(move || quarantine.restore_after_refusal())
            .await
            .map_err(|_| {
                account_error(
                    &target.issuer,
                    format!("transaction={id}; revocation rollback worker failed"),
                )
            })?
            .map_err(|_| {
                account_error(
                    &target.issuer,
                    format!("transaction={id}; revocation refused; local restoration incomplete"),
                )
            })?;
        return Err(account_error(
            &target.issuer,
            format!("revocation {reason}; local pair restored"),
        ));
    }
    if !confirmed {
        let (certificate, private_key) = quarantine.quarantine_paths();
        return Err(account_error(
            &target.issuer,
            format!(
                "remote revocation not confirmed: {reason}; transaction={id}; certificate remains quarantined at {} and {}; operator resolution is required",
                certificate.display(),
                private_key.display()
            ),
        ));
    }
    let issuer = target.issuer.clone();
    let completion_id = id.clone();
    tokio::task::spawn_blocking(move || {
        quarantine.mark_remote_confirmed().map_err(|error| {
            account_error(
                &target.issuer,
                format!("transaction={completion_id}; certificate was revoked but confirmation journaling failed: {error}"),
            )
        })?;
        let (quarantined_certificate, quarantined_private_key) = quarantine
            .complete()
            .map_err(|error| account_error(&target.issuer, format!("transaction={completion_id}; {}", acme_diagnostic::bounded(error))))?;
        Ok(AcmeRevocationOutcome {
            certificate: target.certificate,
            quarantined_certificate,
            quarantined_private_key,
            replacement_required: true,
        })
    })
    .await
    .map_err(|_| account_error(&issuer, format!("transaction={id}; ACME revocation completion worker failed")))?
}

fn account_error(issuer: &str, message: impl Into<String>) -> AcmeInstantClientError {
    AcmeInstantClientError::Account {
        issuer: issuer.to_owned(),
        message: message.into(),
    }
}
