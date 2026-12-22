use super::*;

#[derive(Default)]
pub struct CertificateInventory {
    pub observed: Vec<CertificateObservation>,
    pub unreadable: Vec<AcmeRenewalFailure>,
}

impl CertificateInventory {
    /// Only a missing or invalid pair is eligible for replacement. A failed
    /// filesystem read must not be interpreted as permission to place an order.
    pub fn plan(&self, config: &Config, now: SystemTime) -> Vec<AcmeRenewalItem> {
        let mut queue = plan_renewal_queue(config, &self.observed, now);
        if !self.unreadable.is_empty() {
            let blocked: std::collections::HashSet<_> = self
                .unreadable
                .iter()
                .map(|f| f.vhost_name.as_str())
                .collect();
            queue.retain(|i| !blocked.contains(i.target.vhost_name.as_str()));
        }
        queue
    }
}

pub fn observe_configured_certificates(config: &Config) -> CertificateInventory {
    observe_targets(renewal_targets(config))
}

pub(super) fn observe_targets(targets: Vec<AcmeRenewalTarget>) -> CertificateInventory {
    let mut inventory = CertificateInventory::default();
    let mut roots = Default::default();
    for target in targets {
        match acme_certificate_paths::observe_with_roots(&target, &mut roots) {
            Ok(Some(observation)) => inventory.observed.push(observation),
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                log::warn!(target: "fluxheim::acme", "invalid installed certificate pair for {:?}; replacement required", target.vhost_name);
            }
            Err(error) => {
                log::error!(target: "fluxheim::acme", "cannot inspect certificate for {:?}: {:?}", target.vhost_name, error.kind());
                inventory.unreadable.push(AcmeRenewalFailure {
                    vhost_name: target.vhost_name,
                    issuer: target.issuer,
                    domains: target.domains,
                    error: format!("certificate observation failed: {:?}", error.kind()),
                });
            }
        }
    }
    inventory
}

pub fn renewal_targets(config: &Config) -> Vec<AcmeRenewalTarget> {
    if !config.tls.acme.renewal.enabled {
        return Vec::new();
    }
    managed_acme_targets(config)
}

pub fn managed_acme_targets(config: &Config) -> Vec<AcmeRenewalTarget> {
    if !config.tls.enabled || !config.tls.acme.enabled {
        return Vec::new();
    }
    let Some(storage) = &config.tls.acme.storage else {
        return Vec::new();
    };

    config
        .vhosts
        .iter()
        .filter(|vhost| vhost.tls.enabled && vhost.tls.acme.enabled)
        .map(|vhost| {
            let issuer = vhost
                .tls
                .acme
                .issuer
                .clone()
                .unwrap_or_else(|| config.tls.acme.default_issuer.clone());
            let configured_domains = &vhost.tls.acme.domains;
            let domains = if configured_domains.is_empty() {
                vhost
                    .hosts
                    .iter()
                    .filter(|host| !host.starts_with("*."))
                    .map(|host| normalized_domain(host))
                    .collect()
            } else {
                configured_domains
                    .iter()
                    .map(|domain| normalized_domain(domain))
                    .collect()
            };
            AcmeRenewalTarget {
                served_ca_bundle_file: config
                    .tls
                    .acme
                    .issuers
                    .iter()
                    .find(|i| i.name == issuer)
                    .and_then(|i| i.served_ca_bundle_file.clone()),
                vhost_name: vhost.name.clone(),
                issuer,
                domains,
                challenge: config.tls.acme.challenge,
                certificate: managed_certificate_paths(storage, &vhost.name),
            }
        })
        .collect()
}
