use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::io::{BufReader, Read as _};
use std::pin::Pin;
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use http_body_util::BodyExt as _;
use hyper::body::Body as _;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};

use crate::{AcmeInstantClientError, acme_diagnostic::bounded};

pub(crate) const MAX_ACME_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const ACME_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ACME_CA_BUNDLE_BYTES: u64 = 1024 * 1024;
const MAX_ACME_CA_CERTIFICATES: usize = 128;

type InnerClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>;

#[derive(Clone)]
struct BoundedAcmeHttpClient {
    inner: InnerClient,
    origin: http::uri::Authority,
    directory: http::Uri,
}

impl BoundedAcmeHttpClient {
    fn try_new(issuer: &fluxheim_config::AcmeIssuerConfig) -> Result<Self, BoundedAcmeHttpError> {
        let origin =
            endpoint_authority(&issuer.directory_url).ok_or(BoundedAcmeHttpError::Origin)?;
        let directory = issuer
            .directory_url
            .parse()
            .map_err(|_| BoundedAcmeHttpError::Origin)?;
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_connect_timeout(Some(ACME_CONNECT_TIMEOUT));
        let https = if let Some(path) = issuer.ca_bundle_file.as_deref() {
            let roots = load_ca_bundle(path)?;
            let tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| BoundedAcmeHttpError::TrustStore(std::io::Error::other(e)))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            HttpsConnectorBuilder::new()
                .with_tls_config(tls)
                .https_only()
                .enable_http1()
                .enable_http2()
                .wrap_connector(connector)
        } else {
            HttpsConnectorBuilder::new()
                .with_provider_and_native_roots(provider)
                .map_err(BoundedAcmeHttpError::TrustStore)?
                .https_only()
                .enable_http1()
                .enable_http2()
                .wrap_connector(connector)
        };
        Ok(Self {
            origin,
            directory,
            inner: Client::builder(TokioExecutor::new()).build(https),
        })
    }

    async fn for_issuer(
        issuer: &fluxheim_config::AcmeIssuerConfig,
    ) -> Result<Self, AcmeInstantClientError> {
        let config = issuer.clone();
        tokio::task::spawn_blocking(move || Self::try_new(&config))
            .await
            .map_err(|_| issuer_probe_error(issuer, "ACME trust store worker failed"))?
            .map_err(|error| issuer_probe_error(issuer, bounded(error)))
    }

    async fn request_bounded(
        inner: InnerClient,
        request: http::Request<BodyWrapper<Bytes>>,
        directory_origin: Option<http::uri::Authority>,
    ) -> Result<BytesResponse, instant_acme::Error> {
        let response = inner
            .request(request)
            .await
            .map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
        let (parts, mut body) = response.into_parts();
        let output = collect_capped_body(&mut body, MAX_ACME_RESPONSE_BYTES)
            .await
            .map_err(|error| instant_acme::Error::Other(Box::new(error)))?;

        if let Some(origin) = directory_origin {
            parse_directory(&origin, parts.status, &output)
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
        }
        Ok(BytesResponse {
            parts,
            body: Box::new(output),
        })
    }
}

impl HttpClient for BoundedAcmeHttpClient {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        if !same_origin(&self.origin, request.uri()) {
            return Box::pin(async {
                Err(instant_acme::Error::Other(Box::new(
                    BoundedAcmeHttpError::Origin,
                )))
            });
        }
        let inner = self.inner.clone();
        let directory_origin = (request.method() == http::Method::GET
            && request.uri().path_and_query() == self.directory.path_and_query())
        .then(|| self.origin.clone());
        Box::pin(async move {
            tokio::time::timeout(
                ACME_REQUEST_TIMEOUT,
                Self::request_bounded(inner, request, directory_origin),
            )
            .await
            .map_err(|_| {
                instant_acme::Error::Other(Box::new(BoundedAcmeHttpError::RequestTimeout))
            })?
        })
    }
}

#[derive(Debug)]
enum BoundedAcmeHttpError {
    Body(String),
    Origin,
    InvalidTrustBundle,
    RequestTimeout,
    ResponseTooLarge,
    TrustStore(std::io::Error),
}

impl fmt::Display for BoundedAcmeHttpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body(message) => write!(formatter, "ACME HTTP response body failed: {message}"),
            Self::Origin => {
                formatter.write_str("ACME endpoint outside configured HTTPS issuer origin")
            }
            Self::InvalidTrustBundle => write!(
                formatter,
                "ACME issuer CA bundle is empty, oversized, symlinked, or invalid"
            ),
            Self::RequestTimeout => write!(formatter, "ACME HTTP request exceeded its deadline"),
            Self::ResponseTooLarge => write!(
                formatter,
                "ACME HTTP response exceeds {MAX_ACME_RESPONSE_BYTES} bytes"
            ),
            Self::TrustStore(error) => {
                write!(
                    formatter,
                    "failed to load ACME platform trust store: {error}"
                )
            }
        }
    }
}

impl StdError for BoundedAcmeHttpError {}

async fn collect_capped_body<B>(
    body: &mut B,
    max_bytes: usize,
) -> Result<Bytes, BoundedAcmeHttpError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: fmt::Display,
{
    if body
        .size_hint()
        .upper()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(BoundedAcmeHttpError::ResponseTooLarge);
    }

    let initial = usize::try_from(body.size_hint().lower())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut output = BytesMut::with_capacity(initial);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| BoundedAcmeHttpError::Body(bounded(error)))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let new_len = output
            .len()
            .checked_add(data.remaining())
            .filter(|length| *length <= max_bytes)
            .ok_or(BoundedAcmeHttpError::ResponseTooLarge)?;
        output.reserve(new_len - output.len());
        output.extend_from_slice(&data);
    }
    Ok(output.freeze())
}

pub(crate) async fn bounded_acme_account_builder(
    issuer: &fluxheim_config::AcmeIssuerConfig,
) -> Result<instant_acme::AccountBuilder, AcmeInstantClientError> {
    let client = BoundedAcmeHttpClient::for_issuer(issuer).await?;
    Ok(instant_acme::Account::builder_with_http(Box::new(client)))
}

// A dedicated account client issues only directory/nonce reads and the
// revocation POST. A problem document alone cannot attest its HTTP status.
#[derive(Clone, Default)]
pub(super) struct RevocationStatus(std::sync::Arc<std::sync::atomic::AtomicU16>);

impl RevocationStatus {
    pub(super) fn code(&self) -> u16 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) async fn builder(
        &self,
        issuer: &fluxheim_config::AcmeIssuerConfig,
    ) -> Result<instant_acme::AccountBuilder, AcmeInstantClientError> {
        let client = BoundedAcmeHttpClient::for_issuer(issuer).await?;
        Ok(instant_acme::Account::builder_with_http(Box::new(
            RevocationClient(client, self.clone()),
        )))
    }
}

struct RevocationClient(BoundedAcmeHttpClient, RevocationStatus);

impl HttpClient for RevocationClient {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let post = request.method() == http::Method::POST;
        let response = self.0.request(request);
        if !post {
            return response;
        }
        let status = self.1.0.clone();
        Box::pin(async move {
            use std::sync::atomic::Ordering;
            // 0 = not sent, 1 = uncertain, 2 = blocked locally by origin policy.
            status.store(1, Ordering::Release);
            let result = response.await;
            match &result {
                Ok(r) => status.store(r.parts.status.as_u16(), Ordering::Release),
                Err(instant_acme::Error::Other(e))
                    if matches!(
                        e.downcast_ref::<BoundedAcmeHttpError>(),
                        Some(BoundedAcmeHttpError::Origin)
                    ) =>
                {
                    status.store(2, Ordering::Release)
                }
                Err(instant_acme::Error::Other(e))
                    if e.downcast_ref::<hyper_util::client::legacy::Error>()
                        .is_some_and(|e| e.is_connect()) =>
                {
                    status.store(0, Ordering::Release)
                }
                _ => {}
            }
            result
        })
    }
}

// Polling and response deadlines are local to the operation, not evidence
// that the issuer cannot accept connections.
pub(super) fn connection_error(
    issuer: &str,
    error: &instant_acme::Error,
) -> Option<AcmeInstantClientError> {
    let instant_acme::Error::Other(error) = error else {
        return None;
    };
    let transport = error.downcast_ref::<hyper_util::client::legacy::Error>()?;
    if !transport.is_connect() {
        return None;
    }
    let mut cause = transport.source();
    while let Some(error) = cause {
        if matches!(
            error.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented)
        ) {
            return Some(AcmeInstantClientError::IssuerTrust {
                issuer: issuer.to_owned(),
            });
        }
        // io::Error::source skips the wrapped TLS error itself.
        cause = match error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => Some(inner),
            None => error.source(),
        };
    }
    Some(AcmeInstantClientError::IssuerUnavailable {
        issuer: issuer.to_owned(),
    })
}

pub(super) fn account_request_error(
    issuer: &str,
    error: instant_acme::Error,
) -> AcmeInstantClientError {
    connection_error(issuer, &error).unwrap_or_else(|| AcmeInstantClientError::Account {
        issuer: issuer.to_owned(),
        message: bounded(error),
    })
}

pub(crate) async fn probe_acme_directory(
    issuer: &fluxheim_config::AcmeIssuerConfig,
) -> Result<(), AcmeInstantClientError> {
    let client = BoundedAcmeHttpClient::for_issuer(issuer).await?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(&issuer.directory_url)
        .body(BodyWrapper::default())
        .map_err(|error| AcmeInstantClientError::Account {
            issuer: issuer.name.clone(),
            message: bounded(error),
        })?;
    let response = client
        .request(request)
        .await
        .map_err(|error| account_request_error(&issuer.name, error))?;
    let status = response.parts.status;
    let mut body = response.body;
    let bytes = body
        .into_bytes()
        .await
        .map_err(|error| issuer_probe_error(issuer, bounded(error)))?;
    validate_acme_directory_response(issuer, status, &bytes)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryProbe {
    new_nonce: String,
    new_account: String,
    new_order: String,
    #[serde(default)]
    meta: DirectoryProbeMeta,
}

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryProbeMeta {
    terms_of_service: Option<String>,
}

fn validate_acme_directory_response(
    issuer: &fluxheim_config::AcmeIssuerConfig,
    status: http::StatusCode,
    bytes: &[u8],
) -> Result<(), AcmeInstantClientError> {
    let origin = endpoint_authority(&issuer.directory_url)
        .ok_or_else(|| issuer_probe_error(issuer, "invalid ACME directory origin"))?;
    let directory = parse_directory(&origin, status, bytes)
        .map_err(|e| issuer_probe_error(issuer, bounded(e)))?;
    match (
        directory.meta.terms_of_service.as_deref(),
        issuer.terms_of_service_url.as_deref(),
    ) {
        (Some(advertised), Some(accepted)) if advertised == accepted => Ok(()),
        (None, Some(_)) if issuer.allow_unadvertised_terms_of_service => Ok(()),
        _ => Err(AcmeInstantClientError::TermsOfServiceNotAccepted {
            issuer: issuer.name.clone(),
        }),
    }
}

fn parse_directory(
    origin: &http::uri::Authority,
    status: http::StatusCode,
    bytes: &[u8],
) -> Result<DirectoryProbe, std::io::Error> {
    if !status.is_success() {
        return Err(std::io::Error::other(format!(
            "ACME directory returned HTTP status {status}"
        )));
    }
    let directory: DirectoryProbe = serde_json::from_slice(bytes)
        .map_err(|_| std::io::Error::other("response is not a valid ACME directory"))?;
    for (name, endpoint) in [
        ("newNonce", directory.new_nonce.as_str()),
        ("newAccount", directory.new_account.as_str()),
        ("newOrder", directory.new_order.as_str()),
    ] {
        if endpoint.contains('#')
            || !endpoint
                .parse::<http::Uri>()
                .is_ok_and(|uri| same_origin(origin, &uri))
        {
            return Err(std::io::Error::other(format!(
                "ACME directory {name} endpoint is outside the configured HTTPS origin"
            )));
        }
    }
    Ok(directory)
}

pub(super) fn valid_order_url(directory: &str, url: &str) -> bool {
    url.len() <= 4096
        && !url.contains('#')
        && endpoint_authority(directory).is_some_and(|origin| {
            url.parse::<http::Uri>()
                .is_ok_and(|uri| same_origin(&origin, &uri))
        })
}

fn endpoint_authority(endpoint: &str) -> Option<http::uri::Authority> {
    let uri = endpoint.parse::<http::Uri>().ok()?;
    let authority = uri.authority()?;
    same_origin(authority, &uri).then(|| authority.clone())
}

fn same_origin(expected: &http::uri::Authority, actual: &http::Uri) -> bool {
    let Some(authority) = actual.authority() else {
        return false;
    };
    let host = authority.host();
    let raw = authority.as_str();
    // port_u16 alone cannot distinguish an omitted port from an invalid one.
    let valid_port = raw.len() == host.len()
        || (authority.port_u16().is_some_and(|p| p != 0)
            && raw
                .strip_prefix(host)
                .and_then(|s| s.strip_prefix(':'))
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit())));
    actual.scheme_str() == Some("https")
        && !host.is_empty()
        && raw.len() <= 255
        && !raw.contains('@')
        && valid_port
        && host.eq_ignore_ascii_case(expected.host())
        && authority.port_u16().unwrap_or(443) == expected.port_u16().unwrap_or(443)
        && actual.path().starts_with('/')
}

fn issuer_probe_error(
    issuer: &fluxheim_config::AcmeIssuerConfig,
    message: impl Into<String>,
) -> AcmeInstantClientError {
    AcmeInstantClientError::Account {
        issuer: issuer.name.clone(),
        message: message.into(),
    }
}

fn load_ca_bundle(path: &std::path::Path) -> Result<rustls::RootCertStore, BoundedAcmeHttpError> {
    let file = fluxheim_config::fs_trust::open_regular_file(path)
        .map_err(BoundedAcmeHttpError::TrustStore)?;
    let metadata = file.metadata().map_err(BoundedAcmeHttpError::TrustStore)?;
    if !metadata.is_file() || metadata.len() > MAX_ACME_CA_BUNDLE_BYTES {
        return Err(BoundedAcmeHttpError::InvalidTrustBundle);
    }
    let mut limited = BufReader::new(file.take(MAX_ACME_CA_BUNDLE_BYTES.saturating_add(1)));
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0_usize;
    use rustls::pki_types::pem::PemObject as _;
    for certificate in rustls::pki_types::CertificateDer::pem_reader_iter(&mut limited) {
        let certificate = certificate.map_err(|_| BoundedAcmeHttpError::InvalidTrustBundle)?;
        count = count.saturating_add(1);
        if count > MAX_ACME_CA_CERTIFICATES || roots.add(certificate).is_err() {
            return Err(BoundedAcmeHttpError::InvalidTrustBundle);
        }
    }
    if count == 0 {
        return Err(BoundedAcmeHttpError::InvalidTrustBundle);
    }
    Ok(roots)
}

#[cfg(test)]
#[test]
fn response_deadlines_do_not_trip_the_issuer_breaker() {
    let error = instant_acme::Error::Other(Box::new(BoundedAcmeHttpError::RequestTimeout));
    assert!(matches!(
        account_request_error("test", error),
        AcmeInstantClientError::Account { .. }
    ));
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::BoundedAcmeHttpClient;
    use super::{
        MAX_ACME_RESPONSE_BYTES, collect_capped_body, endpoint_authority,
        validate_acme_directory_response,
    };
    use bytes::Bytes;
    use http_body_util::Full;

    #[test]
    fn capped_collector_accepts_bounded_body_and_rejects_oversized_hint() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let bounded = runtime
            .block_on(collect_capped_body(
                &mut Full::new(Bytes::from_static(b"bounded")),
                MAX_ACME_RESPONSE_BYTES,
            ))
            .unwrap();
        assert_eq!(bounded, Bytes::from_static(b"bounded"));

        let error = runtime
            .block_on(collect_capped_body(
                &mut Full::new(Bytes::from(vec![0_u8; MAX_ACME_RESPONSE_BYTES + 1])),
                MAX_ACME_RESPONSE_BYTES,
            ))
            .unwrap_err();
        assert!(error.to_string().contains("exceeds"));
    }

    #[cfg(unix)]
    #[test]
    fn dedicated_ca_bundle_rejects_a_symlink() {
        let root = fluxheim_common::test_support::unique_temp_path("acme-ca-bundle-symlink");
        std::fs::create_dir_all(&root).unwrap();
        let real = root.join("real.pem");
        let link = root.join("bundle.pem");
        std::fs::write(
            &real,
            include_bytes!("../../../tests/fixtures/tls/localhost-cert.pem"),
        )
        .unwrap();
        std::os::unix::fs::symlink(real, &link).unwrap();
        let issuer = fluxheim_config::AcmeIssuerConfig {
            name: "test".to_owned(),
            directory_url: "https://acme.example.test/directory".to_owned(),
            terms_of_service_agreed: true,
            terms_of_service_url: Some("https://acme.example.test/terms/v1".to_owned()),
            allow_unadvertised_terms_of_service: false,
            ca_bundle_file: Some(link),
            served_ca_bundle_file: None,
            eab: None,
        };

        assert!(BoundedAcmeHttpClient::try_new(&issuer).is_err());
    }

    #[test]
    fn directory_probe_requires_acme_endpoints_and_exact_terms() {
        let issuer = fluxheim_config::AcmeIssuerConfig {
            name: "test".to_owned(),
            directory_url: "https://acme.example.test/directory".to_owned(),
            terms_of_service_agreed: true,
            terms_of_service_url: Some("https://acme.example.test/terms/v2".to_owned()),
            allow_unadvertised_terms_of_service: false,
            ca_bundle_file: None,
            served_ca_bundle_file: None,
            eab: None,
        };
        let valid = br#"{
            "newNonce":"https://acme.example.test/new-nonce",
            "newAccount":"https://acme.example.test/new-account",
            "newOrder":"https://acme.example.test/new-order",
            "meta":{"termsOfService":"https://acme.example.test/terms/v2"}
        }"#;
        validate_acme_directory_response(&issuer, http::StatusCode::OK, valid).unwrap();
        for field in ["newNonce", "newAccount", "newOrder"] {
            let mut changed: serde_json::Value = serde_json::from_slice(valid).unwrap();
            changed[field] = "https://another.example.test/path".into();
            assert!(
                validate_acme_directory_response(
                    &issuer,
                    http::StatusCode::OK,
                    &serde_json::to_vec(&changed).unwrap()
                )
                .is_err()
            );
        }

        let non_acme = br#"{"status":"ok"}"#;
        assert!(validate_acme_directory_response(&issuer, http::StatusCode::OK, non_acme).is_err());
        let wrong_terms = valid
            .windows("terms/v2".len())
            .position(|window| window == b"terms/v2")
            .map(|position| {
                let mut changed = valid.to_vec();
                changed[position + "terms/".len()] = b'3';
                changed
            })
            .unwrap();
        assert!(
            validate_acme_directory_response(&issuer, http::StatusCode::OK, &wrong_terms).is_err()
        );

        let missing_terms = br#"{
            "newNonce":"https://acme.example.test/new-nonce",
            "newAccount":"https://acme.example.test/new-account",
            "newOrder":"https://acme.example.test/new-order"
        }"#;
        assert!(
            validate_acme_directory_response(&issuer, http::StatusCode::OK, missing_terms).is_err()
        );
        let mut private_issuer = issuer;
        private_issuer.allow_unadvertised_terms_of_service = true;
        validate_acme_directory_response(&private_issuer, http::StatusCode::OK, missing_terms)
            .unwrap();
        assert!(
            validate_acme_directory_response(&private_issuer, http::StatusCode::OK, &wrong_terms,)
                .is_err()
        );
    }

    #[test]
    fn acme_endpoint_requires_parsed_https_authority() {
        assert!(endpoint_authority("https://acme.example.test/new-order").is_some());
        assert!(endpoint_authority("https://[::1]:8443/new-order").is_some());
        for invalid in [
            "http://acme.example.test/new-order",
            "https://?query",
            "https://#fragment",
            "https:///missing-authority",
            "https://user@acme.example.test/new-order",
            "https://acme.example.test:65536/",
            "https://acme.example.test:/",
            "https://acme.example.test:0/",
            "not-a-uri",
        ] {
            assert!(
                endpoint_authority(invalid).is_none(),
                "accepted {invalid:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "acme_http_policy_tests.rs"]
mod policy_tests;
