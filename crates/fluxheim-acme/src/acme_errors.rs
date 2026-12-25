use std::fmt;
use std::io;
use std::path::PathBuf;

use fluxheim_config::AcmeChallenge;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AcmeSecretLoadError {
    UnknownIssuer {
        issuer: String,
    },
    MissingExternalAccountBinding {
        issuer: String,
    },
    InvalidSecretSource {
        issuer: String,
        field: &'static str,
    },
    EnvRead {
        issuer: String,
        field: &'static str,
        env: String,
        message: String,
    },
    FileRead {
        issuer: String,
        field: &'static str,
        path: PathBuf,
        message: String,
    },
    EmptySecret {
        issuer: String,
        field: &'static str,
    },
    OversizedSecret {
        issuer: String,
        field: &'static str,
        max_bytes: u64,
    },
}

impl fmt::Display for AcmeSecretLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIssuer { issuer } => {
                write!(formatter, "unknown ACME issuer {issuer:?}")
            }
            Self::MissingExternalAccountBinding { issuer } => {
                write!(formatter, "ACME issuer {issuer:?} has no EAB configuration")
            }
            Self::InvalidSecretSource { issuer, field } => write!(
                formatter,
                "ACME issuer {issuer:?} EAB {field} must be read from exactly one env var or file"
            ),
            Self::EnvRead {
                issuer,
                field,
                env,
                message,
            } => write!(
                formatter,
                "failed to read ACME issuer {issuer:?} EAB {field} env {env:?}: {message}"
            ),
            Self::FileRead {
                issuer,
                field,
                path,
                message,
            } => write!(
                formatter,
                "failed to read ACME issuer {issuer:?} EAB {field} file {}: {message}",
                path.display()
            ),
            Self::EmptySecret { issuer, field } => {
                write!(formatter, "ACME issuer {issuer:?} EAB {field} is empty")
            }
            Self::OversizedSecret {
                issuer,
                field,
                max_bytes,
            } => write!(
                formatter,
                "ACME issuer {issuer:?} EAB {field} exceeds {max_bytes} bytes"
            ),
        }
    }
}

impl std::error::Error for AcmeSecretLoadError {}

#[derive(Debug)]
pub enum AcmeCertificateInstallError {
    ServedTrust(&'static str),
    PublishedCleanupPending,
    InvalidCertificatePem(&'static str),
    InvalidPrivateKeyPem(&'static str),
    Transaction(String),
    UnsafePath { path: PathBuf, message: String },
    Io { path: PathBuf, error: io::Error },
}

impl fmt::Display for AcmeCertificateInstallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServedTrust(message) => formatter.write_str(message),
            Self::PublishedCleanupPending => write!(
                formatter,
                "certificate pair published; transaction cleanup was not confirmed"
            ),
            Self::InvalidCertificatePem(message) => {
                write!(formatter, "invalid ACME certificate PEM: {message}")
            }
            Self::InvalidPrivateKeyPem(message) => {
                write!(formatter, "invalid ACME private key PEM: {message}")
            }
            Self::Transaction(message) => {
                write!(formatter, "ACME certificate transaction failed: {message}")
            }
            Self::UnsafePath { path, message } => {
                write!(
                    formatter,
                    "unsafe ACME certificate path {}: {message}",
                    path.display()
                )
            }
            Self::Io { path, error } => {
                write!(
                    formatter,
                    "failed to install ACME certificate at {}: {error}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for AcmeCertificateInstallError {}

#[derive(Debug)]
pub enum AcmeAccountStoreError {
    UnsafePath { path: PathBuf, message: String },
    Io { path: PathBuf, error: io::Error },
    Serialize { message: String },
    Deserialize { path: PathBuf, message: String },
    Oversized { path: PathBuf, max_bytes: u64 },
}

impl fmt::Display for AcmeAccountStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafePath { path, message } => write!(
                formatter,
                "unsafe ACME account credential path {}: {message}",
                path.display()
            ),
            Self::Io { path, error } => {
                write!(
                    formatter,
                    "failed to access ACME account credentials at {}: {error}",
                    path.display()
                )
            }
            Self::Serialize { message } => {
                write!(
                    formatter,
                    "failed to serialize ACME account credentials: {message}"
                )
            }
            Self::Deserialize { path, message } => write!(
                formatter,
                "failed to parse ACME account credentials at {}: {message}",
                path.display()
            ),
            Self::Oversized { path, max_bytes } => write!(
                formatter,
                "ACME account credentials at {} exceed {max_bytes} bytes",
                path.display()
            ),
        }
    }
}

impl std::error::Error for AcmeAccountStoreError {}

#[cfg(feature = "acme-client")]
#[derive(Debug)]
pub enum AcmeInstantClientError {
    IssuerTrust { issuer: String },
    IssuerUnavailable { issuer: String },
    MissingStorage,
    UnknownIssuer { issuer: String },
    TermsOfServiceNotAccepted { issuer: String },
    AccountStore(AcmeAccountStoreError),
    ExternalAccountBinding(AcmeSecretLoadError),
    InvalidExternalAccountBindingHmacKey { issuer: String, message: String },
    Account { issuer: String, message: String },
}

#[cfg(feature = "acme-client")]
impl fmt::Display for AcmeInstantClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IssuerTrust { issuer } => issuer_trust_error(formatter, issuer),
            Self::IssuerUnavailable { issuer } => write!(
                formatter,
                "ACME issuer {issuer:?} connection failed or timed out"
            ),
            Self::MissingStorage => write!(formatter, "tls.acme.storage is required"),
            Self::UnknownIssuer { issuer } => write!(formatter, "unknown ACME issuer {issuer:?}"),
            Self::TermsOfServiceNotAccepted { issuer } => write!(
                formatter,
                "ACME issuer {issuer:?} account creation requires terms_of_service_agreed = true and an explicit terms_of_service_url"
            ),
            Self::AccountStore(error) => write!(formatter, "{error}"),
            Self::ExternalAccountBinding(error) => write!(formatter, "{error}"),
            Self::InvalidExternalAccountBindingHmacKey { issuer, message } => write!(
                formatter,
                "ACME issuer {issuer:?} EAB hmac_key is not valid base64: {message}"
            ),
            Self::Account { issuer, message } => {
                write!(
                    formatter,
                    "ACME issuer {issuer:?} account operation failed: {message}"
                )
            }
        }
    }
}

#[cfg(feature = "acme-client")]
impl std::error::Error for AcmeInstantClientError {}

#[derive(Debug)]
pub enum AcmeRenewalError {
    IssuerTrust {
        issuer: String,
    },
    IssuerUnavailable {
        issuer: String,
        message: &'static str,
    },
    MissingStorage,
    UnknownIssuer {
        issuer: String,
    },
    UnsupportedChallenge {
        challenge: AcmeChallenge,
    },
    ExternalAccountBinding(AcmeSecretLoadError),
    Client {
        issuer: String,
        message: String,
    },
    Challenge {
        token: String,
        error: io::Error,
    },
    TlsAlpnCertificate {
        domain: String,
        message: String,
    },
    TrustPreflight(AcmeCertificateInstallError),
    CertificateInstall(AcmeCertificateInstallError),
    AfterFinalize(Box<AcmeRenewalError>),
}

impl fmt::Display for AcmeRenewalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IssuerTrust { issuer } => issuer_trust_error(formatter, issuer),
            Self::IssuerUnavailable { issuer, message } => {
                write!(formatter, "ACME issuer {issuer:?}: {message}")
            }
            Self::MissingStorage => write!(formatter, "tls.acme.storage is required"),
            Self::UnknownIssuer { issuer } => write!(formatter, "unknown ACME issuer {issuer:?}"),
            Self::UnsupportedChallenge { challenge } => {
                write!(
                    formatter,
                    "unsupported ACME challenge for runtime renewal: {challenge:?}"
                )
            }
            Self::ExternalAccountBinding(error) => write!(formatter, "{error}"),
            Self::AfterFinalize(error) => write!(formatter, "{error}"),
            Self::Client { issuer, message } => {
                write!(formatter, "ACME issuer {issuer:?} failed: {message}")
            }
            Self::Challenge { token, error } => {
                write!(
                    formatter,
                    "ACME HTTP-01 challenge <redacted:{}b> failed: {error}",
                    token.len()
                )
            }
            Self::TlsAlpnCertificate { domain, message } => write!(
                formatter,
                "ACME TLS-ALPN-01 certificate for {domain:?} failed: {message}"
            ),
            Self::TrustPreflight(error) => write!(formatter, "ACME trust preflight: {error}"),
            Self::CertificateInstall(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for AcmeRenewalError {}

fn issuer_trust_error(formatter: &mut fmt::Formatter<'_>, issuer: &str) -> fmt::Result {
    write!(
        formatter,
        "ACME issuer {issuer:?} TLS certificate verification failed; check the directory hostname and ca_bundle_file"
    )
}

#[cfg(feature = "acme-client")]
pub(super) fn instant_client_error_to_renewal_error(
    error: AcmeInstantClientError,
) -> AcmeRenewalError {
    match error {
        AcmeInstantClientError::IssuerTrust { issuer } => AcmeRenewalError::IssuerTrust { issuer },
        AcmeInstantClientError::MissingStorage => AcmeRenewalError::MissingStorage,
        AcmeInstantClientError::IssuerUnavailable { issuer } => {
            AcmeRenewalError::IssuerUnavailable {
                issuer,
                message: "connection failed or timed out",
            }
        }
        AcmeInstantClientError::UnknownIssuer { issuer } => {
            AcmeRenewalError::UnknownIssuer { issuer }
        }
        AcmeInstantClientError::TermsOfServiceNotAccepted { issuer } => AcmeRenewalError::Client {
            issuer,
            message: "ACME terms of service have not been explicitly accepted".to_owned(),
        },
        AcmeInstantClientError::ExternalAccountBinding(error) => {
            AcmeRenewalError::ExternalAccountBinding(error)
        }
        AcmeInstantClientError::AccountStore(error) => AcmeRenewalError::Client {
            issuer: "account-store".to_owned(),
            message: error.to_string(),
        },
        AcmeInstantClientError::InvalidExternalAccountBindingHmacKey { issuer, message }
        | AcmeInstantClientError::Account { issuer, message } => {
            AcmeRenewalError::Client { issuer, message }
        }
    }
}
