use std::error::Error;

#[cfg(feature = "acme")]
use super::config_loader::load_validated_config;
#[cfg(feature = "acme-client")]
use super::reload::request_certificate_reload;
#[cfg(feature = "acme")]
use crate::config::Config;

#[cfg(all(test, feature = "acme"))]
#[path = "acme_companion_target_contract_tests.rs"]
mod target_contract_tests;

#[cfg(feature = "acme")]
#[path = "acme_companion_off_status.rs"]
mod off_status;

#[cfg(feature = "acme-client")]
pub(super) fn run_account_operation(
    config_path: Option<&std::path::Path>,
    issuer: &str,
    operation: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider()?;
    let config = load_validated_config(config_path)?;
    if !config
        .tls
        .acme
        .issuers
        .iter()
        .any(|item| item.name == issuer)
    {
        return Err(format!("unknown ACME issuer {issuer:?}").into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match operation {
        "rollover" => runtime.block_on(fluxheim_acme::rollover_instant_acme_account_key(
            &config, issuer,
        ))?,
        "deactivate" => runtime.block_on(fluxheim_acme::deactivate_instant_acme_account(
            &config, issuer,
        ))?,
        "reconcile" => {
            let outcome = runtime.block_on(fluxheim_acme::reconcile_instant_acme_account(
                &config, issuer,
            ))?;
            match outcome {
                fluxheim_acme::ReconciledAccountStatus::Valid => {
                    println!("acme account reconcile: issuer={issuer} remote=valid status=ok");
                }
                fluxheim_acme::ReconciledAccountStatus::Deactivated => {
                    println!(
                        "acme account reconcile: issuer={issuer} remote=deactivated status=ok"
                    );
                }
            }
            return Ok(());
        }
        "confirm-deactivated" => {
            let storage = config
                .tls
                .acme
                .storage
                .as_deref()
                .ok_or("ACME storage is required")?;
            fluxheim_acme::confirm_account_deactivated(storage, issuer)?;
        }
        _ => return Err("unknown ACME account operation".into()),
    }
    println!("acme account {operation}: issuer={issuer} status=ok");
    Ok(())
}

#[cfg(feature = "acme-client")]
pub(super) fn discard_pending_order(
    config_path: Option<&std::path::Path>,
    vhost: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let config = load_validated_config(config_path)?;
    require_named_target(fluxheim_acme::managed_acme_targets(&config), vhost)?;
    let storage = config
        .tls
        .acme
        .storage
        .as_deref()
        .ok_or("missing ACME storage")?;
    fluxheim_acme::discard_pending_order(storage, vhost)?;
    println!("acme pending order: vhost={vhost} local=cleared issuer=unchanged");
    Ok(())
}

#[cfg(feature = "acme-client")]
pub(super) fn resolve_revocation(
    config_path: Option<&std::path::Path>,
    vhost: &str,
    transaction: &str,
    action: fluxheim_acme::RevocationAction,
    confirm: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if !confirm {
        return Err("local revocation operation requires --confirm".into());
    }
    let config = load_validated_config(config_path)?;
    require_named_target(fluxheim_acme::managed_acme_targets(&config), vhost)?;
    let storage = config
        .tls
        .acme
        .storage
        .as_deref()
        .ok_or("missing ACME storage")?;
    fluxheim_acme::resolve_revocation(storage, vhost, transaction, action)?;
    if action == fluxheim_acme::RevocationAction::AbandonCompromised {
        println!(
            "acme certificate: vhost={vhost} transaction={transaction} local=retired remote=unconfirmed replacement_required=true"
        );
        eprintln!(
            "Keep the listener isolated, verify a replacement and follow up with the issuer."
        );
        return Ok(());
    }
    println!(
        "acme certificate: vhost={vhost} transaction={transaction} local={action:?} status=ok"
    );
    Ok(())
}

#[cfg(feature = "acme-client")]
pub(super) fn run_revoke(
    config_path: Option<&std::path::Path>,
    vhost: &str,
    reason: Option<super::RevokeReason>,
    transaction: Option<&str>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider()?;
    let config = load_validated_config(config_path)?;
    require_named_target(fluxheim_acme::managed_acme_targets(&config), vhost)?;
    config.validate_certificate_reload_path()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    use fluxheim_acme::RevocationReason;
    let reason = reason.map(|r| match r {
        super::RevokeReason::KeyCompromise => RevocationReason::KeyCompromise,
        super::RevokeReason::Superseded => RevocationReason::Superseded,
        super::RevokeReason::AffiliationChanged => RevocationReason::AffiliationChanged,
        super::RevokeReason::CessationOfOperation => RevocationReason::CessationOfOperation,
    });
    if matches!(reason, Some(RevocationReason::KeyCompromise)) {
        eprintln!(
            "Check for .revocation-order-<transaction>.json in this site's certificate directory. A pending key may also be exposed; verify issuance with the CA and revoke any affected certificate separately."
        );
    }
    let outcome = match transaction {
        Some(tx) if matches!(reason, Some(RevocationReason::KeyCompromise)) => runtime.block_on(
            fluxheim_acme::retry_key_compromise_revocation(&config, vhost, tx),
        )?,
        Some(_) => return Err("retry requires --reason key-compromise".into()),
        None => runtime.block_on(fluxheim_acme::revoke_with_reason(&config, vhost, reason))?,
    };
    println!(
        "acme certificate revoke: vhost={vhost} remote=confirmed status=quarantined replacement_required={}",
        outcome.replacement_required
    );
    #[cfg(unix)]
    return request_certificate_reload(&config).map_err(|error| {
        format!("certificate revoked remotely; gateway activation not confirmed: {error}; isolate the listener and verify the served leaf").into()
    });
    #[cfg(not(unix))]
    Err("certificate revoked remotely; gateway activation not confirmed: isolate the listener, restart the service with a replacement and verify the served leaf".into())
}

#[cfg(feature = "acme-client")]
pub(super) fn run_doctor(
    config_path: Option<&std::path::Path>,
    online: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider()?;
    let config = load_validated_config(config_path)?;
    let storage = config
        .tls
        .acme
        .storage
        .as_deref()
        .ok_or("ACME doctor: tls.acme.storage is not configured")?;
    let targets = fluxheim_acme::managed_acme_targets(&config);
    if targets.is_empty() {
        return Err("ACME doctor: no enabled ACME vhost targets are configured".into());
    }
    let used_issuers = targets
        .iter()
        .map(|target| target.issuer.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let issuers = config
        .tls
        .acme
        .issuers
        .iter()
        .filter(|issuer| used_issuers.contains(issuer.name.as_str()))
        .collect::<Vec<_>>();
    for issuer in &issuers {
        if issuer.served_ca_bundle_file.is_none()
            && (issuer.ca_bundle_file.is_some() || issuer.name.ends_with("-staging"))
        {
            eprintln!(
                "ACME doctor: issuer {:?} uses system roots for issued certificates; ca_bundle_file only authenticates the API. Set served_ca_bundle_file for private or staging signing roots.",
                issuer.name
            );
        }
        fluxheim_acme::preflight_served_trust(issuer.served_ca_bundle_file.as_deref())
            .map_err(|error| format!("ACME doctor: issuer {:?}: {error}", issuer.name))?;
    }
    if cfg!(unix) && config.tls.acme.challenge == fluxheim_config::AcmeChallenge::TlsAlpn01 {
        fluxheim_acme::alpn_control::prepare_directory(storage)?;
    } else {
        std::fs::create_dir_all(storage)?;
    }
    let metadata = std::fs::symlink_metadata(storage)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("ACME doctor: storage is not a real directory".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "ACME doctor: system clock is before the Unix epoch")?;
    if !(1_577_836_800..=7_258_118_400).contains(&now.as_secs()) {
        return Err("ACME doctor: system clock is outside the accepted 2020-2200 range".into());
    }

    for target in &targets {
        fluxheim_acme::recover_managed_certificate_transaction(storage, &target.vhost_name)?;
        let cert_exists = target.certificate.cert_path.is_file();
        let key_exists = target.certificate.key_path.is_file();
        if cert_exists != key_exists {
            return Err(format!(
                "ACME doctor: vhost {:?} has an incomplete certificate/key pair",
                target.vhost_name
            )
            .into());
        }
        if online && target.challenge == fluxheim_config::AcmeChallenge::Http01 {
            for domain in &target.domains {
                doctor_http_01_reachability(storage, &target.vhost_name, domain)?;
            }
        }
    }

    let runtime = online
        .then(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
        })
        .transpose()?;
    if let Some(runtime) = runtime.as_ref()
        && config.tls.acme.challenge == fluxheim_config::AcmeChallenge::TlsAlpn01
    {
        // One gateway endpoint per root; this does not test public reachability.
        runtime.block_on(fluxheim_acme::alpn_control::probe(storage))?;
    }
    for issuer in issuers {
        let credentials = fluxheim_acme::load_account_credentials(storage, &issuer.name)?;
        if credentials.is_none()
            && (!issuer.terms_of_service_agreed || issuer.terms_of_service_url.is_none())
        {
            return Err(format!(
                "ACME doctor: issuer {:?} requires explicit terms_of_service_agreed and terms_of_service_url before account creation",
                issuer.name
            )
            .into());
        }
        if let Some(runtime) = runtime.as_ref() {
            runtime.block_on(fluxheim_acme::probe_instant_acme_issuer(
                &config,
                &issuer.name,
            ))?;
        }
        println!(
            "acme issuer: {} account={} connectivity={}",
            issuer.name,
            if credentials.is_some() {
                "stored"
            } else {
                "new"
            },
            if online { "ok" } else { "not-checked" }
        );
    }
    println!(
        "acme capability: account-rollover=unavailable reason=client-cannot-prejournal-replacement-key"
    );
    println!("acme doctor: ok targets={} online={online}", targets.len());
    Ok(())
}

#[cfg(all(feature = "acme-client", test))]
pub(super) fn account_rollover_capability_status() -> &'static str {
    "acme capability: account-rollover=unavailable reason=client-cannot-prejournal-replacement-key"
}

#[cfg(feature = "acme-client")]
fn doctor_http_01_reachability(
    storage: &std::path::Path,
    vhost: &str,
    domain: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    use std::io::{Read as _, Write as _};
    use std::net::ToSocketAddrs as _;

    static PROBE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let token = format!("fluxheim-doctor-{}-{sequence}", std::process::id());
    let key_authorization = format!("{token}.local-preflight");
    let store = fluxheim_acme::AcmeHttp01ChallengeStore::new(storage, vhost);
    store.install_key_authorization(&token, &key_authorization)?;
    let result = (|| {
        let addresses = (domain, 80).to_socket_addrs()?.collect::<Vec<_>>();
        if addresses.is_empty() {
            return Err(format!("ACME doctor: DNS returned no addresses for {domain}").into());
        }
        let mut last_error = None;
        for address in addresses {
            let mut stream = match std::net::TcpStream::connect_timeout(
                &address,
                std::time::Duration::from_secs(5),
            ) {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
            write!(
                stream,
                "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n"
            )?;
            let mut response = Vec::new();
            stream.take(65_537).read_to_end(&mut response)?;
            if response.len() > 65_536 {
                return Err("ACME doctor: HTTP-01 probe response exceeded 64 KiB".into());
            }
            if response
                .windows(key_authorization.len())
                .any(|window| window == key_authorization.as_bytes())
            {
                return Ok(());
            }
            last_error = Some(std::io::Error::other(
                "HTTP-01 response did not contain the probe authorization",
            ));
        }
        Err(format!(
            "ACME doctor: HTTP-01 local-vantage probe failed for {domain}: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "no reachable address".to_owned())
        )
        .into())
    })();
    let cleanup = store.remove_key_authorization(&token);
    match (result, cleanup) {
        (result, Ok(_)) => result,
        (Ok(()), Err(error)) => Err(error.into()),
        (Err(primary), Err(cleanup_error)) => {
            log::error!(
                target: "fluxheim::security",
                "ACME doctor HTTP-01 cleanup failed after probe failure: {cleanup_error}"
            );
            Err(primary)
        }
    }
}

#[cfg(feature = "acme-client")]
pub(super) fn run_renew(
    config_path: Option<&std::path::Path>,
    force_renew: bool,
    vhost: Option<&str>,
    reload_after_renewal: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider()?;

    let mut config = load_validated_config(config_path)?;
    config.tls.acme.renewal.reload_after_renewal &= reload_after_renewal;
    if let Some(vhost) = vhost {
        require_named_target(fluxheim_acme::renewal_targets(&config), vhost)?;
    }

    if config.tls.acme.renewal.reload_after_renewal {
        config.validate_certificate_reload_path()?;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let now = std::time::SystemTime::now();
    let run = if let Some(vhost) = vhost {
        runtime.block_on(fluxheim_acme::renew_selected_instant_acme_targets(
            &config,
            now,
            vhost,
            force_renew,
        ))?
    } else if force_renew {
        runtime.block_on(fluxheim_acme::renew_all_instant_acme_targets(&config, now))?
    } else {
        runtime.block_on(fluxheim_acme::renew_due_instant_acme_targets(&config, now))?
    };

    println!("acme attempted: {}", run.attempted);
    if !force_renew && run.attempted == 0 {
        println!("acme status: no unforced renewal scheduled");
    }

    let renewed_count = run.renewed.len();
    for outcome in &run.renewed {
        if outcome.cleanup_pending {
            println!(
                "challenge cleanup pending: certificate already installed for {}",
                outcome.vhost_name
            );
        }
        println!(
            "renewed: {} issuer={} certificate=installed challenges={}",
            outcome.vhost_name, outcome.issuer, outcome.published_challenges
        );
    }
    for failure in &run.failed {
        println!(
            "failed: {} issuer={} domains={} error={}",
            failure.vhost_name,
            failure.issuer,
            failure.domains.join(","),
            failure.error.replace('\n', " ")
        );
    }

    if renewed_count > 0 {
        if config.tls.acme.renewal.reload_after_renewal {
            request_certificate_reload(&config)?;
        } else {
            println!("certificate reload: not requested; certificates installed on disk");
        }
    }

    if !run.failed.is_empty() {
        return Err(format!("ACME renewal failed for {} target(s)", run.failed.len()).into());
    }
    if run.renewed.iter().any(|outcome| outcome.cleanup_pending) {
        return Err("ACME certificate installed; challenge cleanup requires attention".into());
    }
    Ok(())
}

#[cfg(not(feature = "acme-client"))]
pub(super) fn run_renew(
    _config_path: Option<&std::path::Path>,
    _force_renew: bool,
    _vhost: Option<&str>,
    _reload_after_renewal: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    Err("fluxheim-acme renew requires the `acme-client` feature".into())
}

#[cfg(feature = "acme")]
pub(super) fn print_targets(
    config_path: Option<&std::path::Path>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let config = load_validated_config(config_path)?;
    let targets = fluxheim_acme::renewal_targets(&config);
    println!("acme targets: {}", targets.len());
    for target in targets {
        println!(
            "target: {} issuer={} challenge={:?} domains={} certificate=managed",
            target.vhost_name,
            target.issuer,
            target.challenge,
            target.domains.join(",")
        );
    }
    Ok(())
}

#[cfg(feature = "acme")]
pub(super) fn print_status(
    config_path: Option<&std::path::Path>,
    vhost: Option<&str>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let config = load_validated_config(config_path)?;
    if !config.tls.acme.renewal.enabled {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        return off_status::write_inventory(
            &config,
            vhost,
            i64::try_from(now.as_secs())?,
            std::io::stdout().lock(),
        );
    }
    write_enabled_status(&config, vhost, std::io::stdout().lock())
}

#[cfg(feature = "acme")]
fn write_enabled_status(
    config: &Config,
    vhost: Option<&str>,
    mut out: impl std::io::Write,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if let Some(vhost) = vhost {
        require_named_target(fluxheim_acme::renewal_targets(config), vhost)?;
    }
    let now = std::time::SystemTime::now();
    let observations = fluxheim_acme::observe_configured_certificates(config);
    let queue = observations.plan(config, now);
    if let Some(failure) = observations
        .unreadable
        .iter()
        .find(|f| vhost.is_none_or(|name| f.vhost_name == name))
    {
        return Err(format!("ACME status: {:?}: {}", failure.vhost_name, failure.error).into());
    }
    let items: Vec<_> = queue
        .into_iter()
        .filter(|item| vhost.is_none_or(|name| item.target.vhost_name == name))
        .collect();
    writeln!(out, "acme status targets: {}", items.len())?;
    if fluxheim_acme::renewal_held(config, now)
        && let Some(until) = config.tls.acme.renewal.renew_after
    {
        writeln!(
            out,
            "acme renewal hold: {:?} until {until}; not_after is the observed certificate expiry (Unix seconds)",
            config.tls.acme.renewal.hold_mode
        )?;
    }
    let mut unhealthy = false;
    for item in items {
        let status = if item.trust_mismatch {
            unhealthy = true;
            "trust-mismatch"
        } else if !item.due_now && fluxheim_acme::renewal_held(config, now) {
            "held"
        } else if item.not_after.is_none() {
            "missing"
        } else if item.due_now {
            "due"
        } else {
            "valid"
        };
        let not_after = item
            .not_after
            .map(system_time_epoch_secs)
            .unwrap_or_else(|| "missing".to_owned());
        writeln!(
            out,
            "target: {} status={} due_now={} due_at={} not_after={} issuer={} domains={} certificate=managed schedule=local",
            item.target.vhost_name,
            status,
            item.due_now,
            system_time_epoch_secs(item.due_at),
            not_after,
            item.target.issuer,
            item.target.domains.join(",")
        )?;
    }
    if unhealthy {
        return Err("ACME status: installed certificate trust mismatch; check signing roots and verify the served chain".into());
    }
    Ok(())
}

#[cfg(feature = "acme")]
fn require_named_target(
    targets: Vec<fluxheim_acme::AcmeRenewalTarget>,
    vhost: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if targets.into_iter().any(|target| target.vhost_name == vhost) {
        return Ok(());
    }
    Err(format!("unknown ACME vhost target {vhost:?}").into())
}

#[cfg(feature = "acme")]
fn system_time_epoch_secs(time: std::time::SystemTime) -> String {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_secs().to_string(),
        Err(_) => "before-unix-epoch".to_owned(),
    }
}

#[cfg(not(feature = "acme"))]
pub(super) fn print_targets(
    _config_path: Option<&std::path::Path>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    Err("fluxheim-acme requires the `acme` or `acme-client` feature".into())
}

#[cfg(not(feature = "acme"))]
pub(super) fn print_status(
    _config_path: Option<&std::path::Path>,
    _vhost: Option<&str>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    Err("fluxheim-acme requires the `acme` or `acme-client` feature".into())
}
