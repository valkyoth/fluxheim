use super::*;
use acme_order::Order;
use tokio::task::spawn_blocking;

pub(super) async fn observe(config: &Config) -> Result<CertificateInventory, AcmeRenewalError> {
    let targets = renewal_targets(config);
    spawn_blocking(move || acme_targets::observe_targets(targets))
        .await
        .map_err(|_| AcmeRenewalError::Client {
            issuer: config.tls.acme.default_issuer.clone(),
            message: "certificate observation worker failed".into(),
        })
}

pub(super) async fn publish_http(
    ownership: &mut Option<Order>,
    storage: &Path,
    vhost: &str,
    token: &str,
    authorization: SecretString,
) -> io::Result<()> {
    // The worker owns the entire order during publication. If the waiter
    // disappears, dropping its result schedules the normal cleanup.
    let mut order = ownership.take().ok_or(io::ErrorKind::InvalidData)?;
    let root = storage.to_owned();
    let vhost = vhost.to_owned();
    let token = token.to_owned();
    let (order, result) = spawn_blocking(move || {
        let result = authorization
            .try_with_secret(|value| order.http(&root, &vhost, &token, value))
            .unwrap_or_else(|_| Err(io::ErrorKind::InvalidData.into()));
        (order, result)
    })
    .await
    .map_err(io::Error::other)?;
    *ownership = Some(order);
    result
}

pub(super) async fn finish(ownership: Option<Order>) -> io::Result<()> {
    let order = ownership.ok_or(io::ErrorKind::InvalidData)?;
    spawn_blocking(move || order.finish())
        .await
        .map_err(io::Error::other)?
}

pub(super) async fn install(
    storage: &Path,
    target: &AcmeRenewalTarget,
    issued: AcmeIssuedCertificate,
    served_roots: Option<&Path>,
    reload: bool,
    receipt: Option<acme_certificate_install::issuance::Receipt>,
) -> Result<AcmeCertificatePaths, AcmeRenewalError> {
    let root = storage.to_owned();
    let vhost = target.vhost_name.clone();
    let domains = target.domains.clone();
    let served_roots = served_roots.map(Path::to_owned);
    spawn_blocking(move || {
        issued.private_key_pem.with_secret(|private_key| {
            acme_certificate_install::install_for_renewal(
                &root,
                &vhost,
                &issued.fullchain_pem,
                private_key,
                &domains,
                served_roots.as_deref(),
                acme_certificate_install::Publication {
                    reload,
                    order_id: receipt.as_ref().map(|r| r.id.as_str()),
                },
            )
        })
    })
    .await
    .map_err(|_| AcmeRenewalError::Client {
        issuer: target.issuer.clone(),
        message: "certificate installation worker failed".into(),
    })?
    .map_err(AcmeRenewalError::CertificateInstall)
}
