use std::error::Error;

#[cfg(feature = "acme-client")]
use crate::config::{Config, ValidationScope};

#[cfg(feature = "acme-client")]
pub(super) fn run_acme_renew_command(
    config_path: Option<&std::path::Path>,
    force_renew: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    #[cfg(feature = "tls-rustls-backend")]
    crate::tls::install_rustls_crypto_provider()?;

    let mut config = Config::load_for_scope(config_path, ValidationScope::Acme)?;
    // The legacy command always installs without requesting live activation.
    config.tls.acme.renewal.reload_after_renewal = false;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let now = std::time::SystemTime::now();
    let queue = if force_renew {
        fluxheim_acme::plan_renewal_queue(&config, &[], now)
    } else {
        let observations = fluxheim_acme::observe_configured_certificates(&config);
        observations.plan(&config, now)
    };
    println!("acme targets: {}", queue.len());
    for item in &queue {
        let target = &item.target;
        let status = if force_renew {
            "forced"
        } else if item.trust_mismatch {
            "trust-mismatch"
        } else if !item.due_now && fluxheim_acme::renewal_held(&config, now) {
            "held"
        } else if item.due_now {
            "due"
        } else {
            "skipped"
        };
        println!(
            "target: {} status={} issuer={} domains={} certificate=managed schedule=local",
            target.vhost_name,
            status,
            target.issuer,
            target.domains.join(",")
        );
    }
    if queue.is_empty() {
        println!(
            "acme state: tls_enabled={} acme_enabled={} renewal_enabled={} storage_configured={} vhosts={}",
            config.tls.enabled,
            config.tls.acme.enabled,
            config.tls.acme.renewal.enabled,
            config.tls.acme.storage.is_some(),
            config.vhosts.len()
        );
        for vhost in &config.vhosts {
            println!(
                "vhost-acme-state: {} tls_enabled={} acme_enabled={} hosts={}",
                vhost.name,
                vhost.tls.enabled,
                vhost.tls.acme.enabled,
                vhost.hosts.join(",")
            );
        }
    }

    let run = if force_renew {
        runtime.block_on(fluxheim_acme::renew_all_instant_acme_targets(&config, now))?
    } else {
        runtime.block_on(fluxheim_acme::renew_due_instant_acme_targets(&config, now))?
    };

    println!("acme attempted: {}", run.attempted);
    if force_renew && !queue.is_empty() && run.attempted == 0 {
        return Err(
            "ACME renewal planner produced targets, but --force-renew attempted none".into(),
        );
    }
    if !force_renew && run.attempted == 0 {
        println!("acme status: no unforced renewal scheduled");
    }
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
    if !run.failed.is_empty() {
        return Err(format!("ACME renewal failed for {} target(s)", run.failed.len()).into());
    }
    if run.renewed.iter().any(|outcome| outcome.cleanup_pending) {
        return Err("ACME certificate installed; challenge cleanup requires attention".into());
    }
    Ok(())
}

#[cfg(not(feature = "acme-client"))]
pub(super) fn run_acme_renew_command(
    _config_path: Option<&std::path::Path>,
    _all: bool,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    Err("acme-renew requires the acme-client feature".into())
}
