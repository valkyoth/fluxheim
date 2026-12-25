#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io;
use std::io::Read;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sanitization::{SecretString, SecretVec};

use fluxheim_config::{AcmeChallenge, Config};

const HTTP_01_CHALLENGE_DIR: &str = "http-01";
const TLS_ALPN_01_CHALLENGE_DIR: &str = "tls-alpn-01";
const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";
use fluxheim_config::acme_publication::valid_http_01_token;
const MAX_HTTP_01_KEY_AUTHORIZATION_BYTES: u64 = 4096;
const MAX_EAB_SECRET_BYTES: u64 = 4096;
const MAX_ACCOUNT_CREDENTIALS_BYTES: u64 = 32 * 1024;
const MAX_CERTIFICATE_CHAIN_BYTES: usize = 1024 * 1024;
const MAX_PRIVATE_KEY_BYTES: usize = 128 * 1024;

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = rustix::fs::OFlags::NOFOLLOW.bits() as i32;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeRenewalTarget {
    pub served_ca_bundle_file: Option<PathBuf>,
    pub vhost_name: String,
    pub issuer: String,
    pub domains: Vec<String>,
    pub challenge: AcmeChallenge,
    pub certificate: AcmeCertificatePaths,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeCertificatePaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeAccountCredentialsPath {
    pub path: PathBuf,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeRevocationOutcome {
    pub certificate: AcmeCertificatePaths,
    pub quarantined_certificate: PathBuf,
    /// Absent when a confirmed compromise required durable removal.
    pub quarantined_private_key: Option<PathBuf>,
    pub replacement_required: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CertificateObservation {
    pub vhost_name: String,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    /// The pair is readable and matches, but the configured signing roots do not verify it.
    pub trust_mismatch: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeRenewalItem {
    pub target: AcmeRenewalTarget,
    pub trust_mismatch: bool,
    pub not_before: Option<SystemTime>,
    pub not_after: Option<SystemTime>,
    pub routine_at: SystemTime,
    pub emergency_at: SystemTime,
    pub due_at: SystemTime,
    pub due_now: bool,
}

pub struct AcmeIssueRequest<'a> {
    pub target: &'a AcmeRenewalTarget,
    pub issuer_directory_url: &'a str,
    pub contact_email: Option<&'a str>,
    pub external_account_binding: Option<&'a AcmeExternalAccountBindingSecrets>,
}

impl fmt::Debug for AcmeIssueRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcmeIssueRequest")
            .field("target", self.target)
            .field("issuer_directory_url", &self.issuer_directory_url)
            .field("contact_email", &self.contact_email)
            .field(
                "external_account_binding",
                &self.external_account_binding.map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct AcmeHttp01Challenge {
    pub token: String,
    pub key_authorization: String,
}

impl fmt::Debug for AcmeHttp01Challenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcmeHttp01Challenge")
            .field("token", &format_args!("<redacted:{}b>", self.token.len()))
            .field("key_authorization", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct AcmePreparedHttp01Order {
    pub challenges: Vec<AcmeHttp01Challenge>,
}

impl fmt::Debug for AcmePreparedHttp01Order {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcmePreparedHttp01Order")
            .field("challenge_count", &self.challenges.len())
            .finish()
    }
}

pub struct AcmeIssuedCertificate {
    pub fullchain_pem: Vec<u8>,
    pub private_key_pem: SecretVec,
}

impl fmt::Debug for AcmeIssuedCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcmeIssuedCertificate")
            .field("fullchain_pem_bytes", &self.fullchain_pem.len())
            .field("private_key_pem", &"<redacted>")
            .finish()
    }
}

pub trait AcmeIssuerClient {
    type Error: fmt::Display;

    fn prepare_http_01_order(
        &mut self,
        request: AcmeIssueRequest<'_>,
    ) -> Result<AcmePreparedHttp01Order, Self::Error>;

    fn finalize_http_01_order(
        &mut self,
        order: &AcmePreparedHttp01Order,
        challenge_store: &AcmeHttp01ChallengeStore,
    ) -> Result<AcmeIssuedCertificate, Self::Error>;
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeRenewalOutcome {
    pub vhost_name: String,
    pub issuer: String,
    pub certificate: AcmeCertificatePaths,
    pub published_challenges: usize,
    pub cleanup_pending: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeRenewalFailure {
    pub vhost_name: String,
    pub issuer: String,
    pub domains: Vec<String>,
    pub error: String,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AcmeRenewalRun {
    pub attempted: usize,
    pub renewed: Vec<AcmeRenewalOutcome>,
    pub failed: Vec<AcmeRenewalFailure>,
}

pub fn acme_tls_alpn_protocol() -> &'static [u8] {
    ACME_TLS_ALPN_PROTOCOL
}

pub struct AcmeExternalAccountBindingSecrets {
    pub key_id: SecretString,
    pub hmac_key: SecretString,
}

impl fmt::Debug for AcmeExternalAccountBindingSecrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AcmeExternalAccountBindingSecrets")
            .field("key_id", &"<redacted>")
            .field("hmac_key", &"<redacted>")
            .finish()
    }
}

#[cfg(feature = "acme-client")]
#[path = "acme_account_async.rs"]
mod acme_account_async;
#[path = "acme_account_state.rs"]
mod acme_account_state;
#[path = "acme_account_store.rs"]
mod acme_account_store;
#[cfg(feature = "acme-client")]
#[path = "acme_ari.rs"]
mod acme_ari;
#[path = "acme_certificate_install.rs"]
mod acme_certificate_install;
#[path = "acme_certificate_paths.rs"]
mod acme_certificate_paths;
#[path = "acme_challenges.rs"]
mod acme_challenges;
#[path = "acme_cleanup.rs"]
mod acme_cleanup;
mod acme_diagnostic;
mod acme_order;
mod acme_order_slot;
pub use acme_order::reconcile_managed_challenges;
#[path = "acme_directory.rs"]
mod acme_directory;
#[path = "acme_eab.rs"]
mod acme_eab;
#[path = "acme_errors.rs"]
mod acme_errors;
#[cfg(feature = "acme-client")]
#[path = "acme_instant.rs"]
mod acme_instant;
#[cfg(feature = "acme-client")]
#[path = "acme_instant_account.rs"]
mod acme_instant_account;
#[cfg(feature = "acme-client")]
#[path = "acme_instant_http.rs"]
mod acme_instant_http;
mod acme_key;
#[path = "acme_names.rs"]
mod acme_names;
#[path = "acme_pem.rs"]
mod acme_pem;
#[path = "acme_queue.rs"]
mod acme_queue;
mod acme_secret_file;
#[cfg(feature = "acme-client")]
mod acme_storage_async;
#[path = "acme_targets.rs"]
mod acme_targets;
#[cfg(feature = "acme-client")]
#[path = "acme_tls_alpn.rs"]
mod acme_tls_alpn;
#[path = "acme_transaction.rs"]
mod acme_transaction;
mod acme_trust;
#[cfg(feature = "acme-client")]
pub mod alpn_control;
#[cfg(feature = "acme-client")]
pub use acme_account_async::{
    load_account_credentials_async, remove_account_credentials_async,
    store_account_credentials_async,
};
use acme_account_state::{
    reject_pending_account_bootstrap, reject_pending_account_deactivation,
    reject_pending_account_mutation,
};
#[cfg(feature = "acme-client")]
pub use acme_account_store::confirm_account_deactivated;
#[cfg(feature = "acme-client")]
use acme_account_store::{
    AccountBootstrap, AccountDeactivationTransaction, AccountStoreAttempt, PendingAccountBootstrap,
    ensure_safe_account_directory, store_account_credentials_locked, try_begin_account_bootstrap,
    try_begin_account_deactivation, try_load_account_credentials,
};
pub use acme_account_store::{
    account_credentials_path, load_account_credentials, remove_account_credentials,
    store_account_credentials,
};
#[cfg(all(feature = "acme-client", test))]
use acme_account_store::{begin_account_bootstrap, begin_account_deactivation};
#[cfg(feature = "acme-client")]
pub use acme_certificate_install::activation::{
    certificate_install_notification, certificate_reload_generation_async,
    certificate_reload_generation_blocking,
};
#[cfg(feature = "acme-client")]
use acme_certificate_install::begin_managed_certificate_quarantine;
use acme_certificate_install::install_certificate_files;
#[cfg(not(any(unix, windows)))]
use acme_certificate_install::reject_existing_symlink_in_path;
pub use acme_certificate_install::{
    install_managed_certificate, install_managed_certificate_with_roots,
    recover_managed_certificate_transaction,
};
#[cfg(feature = "acme-client")]
use acme_certificate_paths::read_bounded_certificate_file;
use acme_certificate_paths::{MANAGED_FULLCHAIN_FILE, MANAGED_PRIVATE_KEY_FILE};
pub use acme_certificate_paths::{
    ManagedChainHealth, inspect_managed_chains, inspect_managed_leaf_validity,
    load_certificate_not_after, managed_certificate_paths, observe_target_certificate,
};
use acme_challenges::acme_client_error_message_with_http_01_context;
pub use acme_challenges::{
    AcmeHttp01ChallengeStore, AcmeTlsAlpn01ChallengeStore, http_01_token_from_path,
};
use acme_cleanup::finish_renewal_cleanup;
#[cfg(all(feature = "acme-client", test))]
pub(crate) use acme_eab::decode_eab_hmac_key;
#[cfg(feature = "acme-client")]
use acme_eab::external_account_key_from_secrets;
use acme_eab::load_external_account_binding_from_config;
#[cfg(feature = "acme-client")]
pub use acme_errors::AcmeInstantClientError;
#[cfg(feature = "acme-client")]
use acme_errors::instant_client_error_to_renewal_error;
pub use acme_errors::{
    AcmeAccountStoreError, AcmeCertificateInstallError, AcmeRenewalError, AcmeSecretLoadError,
};
#[cfg(feature = "acme-client")]
pub use acme_instant::{
    execute_instant_acme_renewal, renew_all_instant_acme_targets, renew_due_instant_acme_targets,
    renew_selected_instant_acme_targets,
};
#[cfg(feature = "acme-client")]
mod acme_background;
#[cfg(feature = "acme-client")]
pub use acme_background::BackgroundRenewals;
#[cfg(feature = "acme-client")]
pub use acme_certificate_install::issuance::discard_pending_order;
#[cfg(feature = "acme-client")]
pub use acme_certificate_install::{RevocationAction, resolve_revocation};
#[cfg(feature = "acme-client")]
use acme_instant_account::ACME_ACCOUNT_OPERATION_TIMEOUT;
#[cfg(feature = "acme-client")]
pub use acme_instant_account::{
    ReconciledAccountStatus, deactivate_instant_acme_account, load_or_create_instant_acme_account,
    probe_instant_acme_issuer, reconcile_instant_acme_account, revoke_instant_acme_certificate,
    rollover_instant_acme_account_key,
};
#[cfg(feature = "acme-client")]
pub use acme_instant_account::{retry_key_compromise_revocation, revoke_with_reason};
#[cfg(feature = "acme-client")]
use acme_instant_http::bounded_acme_account_builder;
use acme_names::{
    managed_certificate_segment, normalized_domain, short_sha256_hex,
    valid_http_01_key_authorization,
};
use acme_pem::validate_issued_material;
pub use acme_queue::{
    next_retry_at, plan_renewal_queue, renewal_held, toml_offset_datetime_to_system_time,
};
pub use acme_targets::{
    CertificateInventory, managed_acme_targets, observe_configured_certificates, renewal_targets,
};
#[cfg(all(test, feature = "acme-client"))]
use acme_tls_alpn::tls_alpn_01_certificate;
pub use acme_transaction::{AcmeCertificateReadLock, lock_managed_certificate_pair};
use acme_transaction::{AcmeMutationLock, unique_transaction_id};
pub use acme_trust::preflight_served_trust;
#[cfg(feature = "acme-client")]
pub use instant_acme::RevocationReason;

pub fn execute_renewal<Client: AcmeIssuerClient>(
    config: &Config,
    item: &AcmeRenewalItem,
    client: &mut Client,
) -> Result<AcmeRenewalOutcome, AcmeRenewalError> {
    if item.target.challenge != AcmeChallenge::Http01 {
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
        .find(|issuer| issuer.name == item.target.issuer)
        .ok_or_else(|| AcmeRenewalError::UnknownIssuer {
            issuer: item.target.issuer.clone(),
        })?;
    preflight_served_trust(issuer.served_ca_bundle_file.as_deref())
        .map_err(AcmeRenewalError::TrustPreflight)?;
    acme_certificate_install::preflight_storage(storage, &item.target.vhost_name)
        .map_err(AcmeRenewalError::CertificateInstall)?;
    let eab = load_external_account_binding(config, &item.target.issuer)
        .map_err(AcmeRenewalError::ExternalAccountBinding)?;
    let request = AcmeIssueRequest {
        target: &item.target,
        issuer_directory_url: &issuer.directory_url,
        contact_email: config.tls.acme.contact_email.as_deref(),
        external_account_binding: eab.as_ref(),
    };
    let order =
        client
            .prepare_http_01_order(request)
            .map_err(|error| AcmeRenewalError::Client {
                issuer: item.target.issuer.clone(),
                message: acme_diagnostic::bounded(error),
            })?;
    let challenge_store = AcmeHttp01ChallengeStore::new(storage, &item.target.vhost_name);
    if order.challenges.len() > acme_order_slot::MAX {
        return Err(AcmeRenewalError::Client {
            issuer: item.target.issuer.clone(),
            message: "too many HTTP-01 challenges".into(),
        });
    }
    let mut ownership = acme_order::Order::new().map_err(acme_cleanup::order_error)?;
    let mut published = Vec::with_capacity(order.challenges.len());

    let result = (|| {
        for challenge in &order.challenges {
            ownership
                .http(
                    storage,
                    &item.target.vhost_name,
                    &challenge.token,
                    &challenge.key_authorization,
                )
                .map_err(|error| AcmeRenewalError::Challenge {
                    token: challenge.token.clone(),
                    error,
                })?;
            published.push(challenge.token.clone());
        }

        let issued = client
            .finalize_http_01_order(&order, &challenge_store)
            .map_err(|error| AcmeRenewalError::Client {
                issuer: item.target.issuer.clone(),
                message: acme_client_error_message_with_http_01_context(
                    error,
                    &item.target.domains,
                    &published,
                ),
            })?;
        let certificate = issued
            .private_key_pem
            .with_secret(|private_key| {
                install_managed_certificate_with_roots(
                    storage,
                    &item.target.vhost_name,
                    &issued.fullchain_pem,
                    private_key,
                    &item.target.domains,
                    issuer.served_ca_bundle_file.as_deref(),
                )
            })
            .map_err(AcmeRenewalError::CertificateInstall)?;

        Ok(AcmeRenewalOutcome {
            vhost_name: item.target.vhost_name.clone(),
            issuer: item.target.issuer.clone(),
            certificate,
            published_challenges: published.len(),
            cleanup_pending: false,
        })
    })();

    let cleanup = ownership.finish().map_err(acme_cleanup::order_error);
    finish_renewal_cleanup(result, cleanup)
}

pub fn load_external_account_binding(
    config: &Config,
    issuer_name: &str,
) -> Result<Option<AcmeExternalAccountBindingSecrets>, AcmeSecretLoadError> {
    let Some(issuer) = config
        .tls
        .acme
        .issuers
        .iter()
        .find(|issuer| issuer.name == issuer_name)
    else {
        return Err(AcmeSecretLoadError::UnknownIssuer {
            issuer: issuer_name.to_owned(),
        });
    };

    let Some(eab) = &issuer.eab else {
        return Ok(None);
    };

    Ok(Some(load_external_account_binding_from_config(
        &issuer.name,
        eab,
    )?))
}

#[cfg(not(windows))]
fn write_challenge_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }

    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

pub(crate) fn sync_directory_io(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        fluxheim_config::fs_trust::sync_directory(path)
    }

    #[cfg(not(windows))]
    {
        fs::File::open(path)?.sync_all()
    }
}

#[cfg(test)]
#[path = "acme_tests.rs"]
mod tests;
