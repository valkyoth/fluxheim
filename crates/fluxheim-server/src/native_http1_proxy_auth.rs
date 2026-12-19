use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sanitization::SecretString;

use crate::NativeHttp1Request;

#[path = "native_auth_resolver.rs"]
mod resolver;

const MAX_GLOBAL_AUTH_REQUESTS_IN_FLIGHT: usize = 256;
#[cfg(test)]
#[path = "native_auth_contract_tests.rs"]
mod contract_tests;
static GLOBAL_AUTH_REQUESTS_IN_FLIGHT: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

#[derive(Clone, Debug)]
pub(crate) struct NativeAuthRequest {
    url: String,
    forward_headers: Vec<String>,
    allow_response_headers: Vec<String>,
    required_response_headers: Vec<String>,
    connect_timeout: Duration,
    read_timeout: Duration,
    resolver: resolver::AuthResolver,
    max_response_bytes: u64,
    max_in_flight: usize,
    inflight: Arc<tokio::sync::Semaphore>,
    global_inflight: Arc<tokio::sync::Semaphore>,
}

impl PartialEq for NativeAuthRequest {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url
            && self.forward_headers == other.forward_headers
            && self.allow_response_headers == other.allow_response_headers
            && self.required_response_headers == other.required_response_headers
            && self.connect_timeout == other.connect_timeout
            && self.read_timeout == other.read_timeout
            && self.max_response_bytes == other.max_response_bytes
            && self.max_in_flight == other.max_in_flight
    }
}

impl Eq for NativeAuthRequest {}

#[derive(Debug)]
pub(crate) enum NativeAuthRequestDecision {
    Allow {
        headers: Vec<(String, SecretString)>,
    },
    Deny {
        status: u16,
        body: Vec<u8>,
    },
}

#[derive(Debug)]
struct NativeAuthRequestInput {
    headers: Vec<(String, SecretString)>,
}

impl NativeAuthRequest {
    pub(crate) fn from_config(config: &fluxheim_config::AuthRequestConfig) -> Option<Self> {
        if !config.enabled {
            return None;
        }
        config.validate("proxy.auth_request").ok()?;
        Some(Self {
            url: config.url.clone()?,
            forward_headers: config.forward_headers.clone(),
            allow_response_headers: config.allow_response_headers.clone(),
            required_response_headers: config.required_response_headers.clone(),
            connect_timeout: Duration::from_secs(config.connect_timeout_secs),
            read_timeout: Duration::from_secs(config.read_timeout_secs),
            resolver: resolver::AuthResolver::new(config.max_in_flight),
            max_response_bytes: config.max_response_bytes.as_u64(),
            max_in_flight: config.max_in_flight,
            inflight: Arc::new(tokio::sync::Semaphore::new(config.max_in_flight)),
            global_inflight: global_auth_request_inflight(),
        })
    }

    pub(crate) async fn authorize(
        &self,
        request: &NativeHttp1Request,
    ) -> std::io::Result<NativeAuthRequestDecision> {
        let auth = self.clone();
        let input = self.input(request)?;
        let service_permit = self.inflight.clone().try_acquire_owned().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "authorization service saturated",
            )
        })?;
        let global_permit = self
            .global_inflight
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "process-wide authorization capacity saturated",
                )
            })?;
        let blocking_permit = crate::blocking_work::try_acquire_request_blocking_work(
            crate::blocking_work::NativeBlockingWorkClass::Auth,
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "process-wide request blocking-work capacity saturated",
            )
        })?;
        tokio::task::spawn_blocking(move || {
            let _permits = (service_permit, global_permit, blocking_permit);
            auth.fetch_decision(&input)
        })
        .await
        .map_err(|error| std::io::Error::other(error.to_string()))?
    }

    fn input(&self, request: &NativeHttp1Request) -> std::io::Result<NativeAuthRequestInput> {
        let mut headers = Vec::new();
        for name in &self.forward_headers {
            if let Some(value) = native_auth_input_header_value(name, request)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?
            {
                headers.push((name.clone(), SecretString::from_string(value)));
            }
        }
        Ok(NativeAuthRequestInput { headers })
    }

    fn client_config(&self) -> ureq::config::Config {
        ureq::Agent::config_builder()
            .timeout_global(Some(self.connect_timeout.saturating_add(self.read_timeout)))
            .timeout_resolve(Some(self.connect_timeout))
            .timeout_connect(Some(self.connect_timeout))
            .timeout_send_request(Some(self.read_timeout))
            .timeout_recv_response(Some(self.read_timeout))
            .timeout_recv_body(Some(self.read_timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
    }

    fn fetch_decision(
        &self,
        input: &NativeAuthRequestInput,
    ) -> std::io::Result<NativeAuthRequestDecision> {
        let agent = ureq::Agent::with_parts(
            self.client_config(),
            ureq::unversioned::transport::DefaultConnector::default(),
            self.resolver.clone(),
        );
        let mut builder = agent.get(&self.url).header("cache-control", "no-store");
        for (name, value) in &input.headers {
            builder = value
                .try_with_secret(|value| builder.header(name.as_str(), value))
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        }
        let mut response = builder
            .call()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            let body = sanitization::SecretVec::from_vec(
                response
                    .body_mut()
                    .with_config()
                    .limit(self.max_response_bytes.saturating_add(1))
                    .read_to_vec()
                    .map_err(|error| std::io::Error::other(error.to_string()))?,
            );
            if body.len() as u64 > self.max_response_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "auth_request response exceeds configured body limit",
                ));
            }
            return Ok(NativeAuthRequestDecision::Allow {
                headers: self.allowed_response_headers(&response)?,
            });
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(self.max_response_bytes.saturating_add(1))
            .read_to_vec()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        if body.len() as u64 > self.max_response_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "auth_request response exceeds configured body limit",
            ));
        }
        let status = if (400..600).contains(&status) {
            status
        } else {
            500
        };
        Ok(NativeAuthRequestDecision::Deny { status, body })
    }

    fn allowed_response_headers(
        &self,
        response: &ureq::http::Response<ureq::Body>,
    ) -> std::io::Result<Vec<(String, SecretString)>> {
        let mut output = Vec::new();
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid authorization output",
            )
        };
        for name in &self.allow_response_headers {
            let mut values = response.headers().get_all(name).iter();
            let Some(value) = values.next() else {
                if self
                    .required_response_headers
                    .iter()
                    .any(|field| field.eq_ignore_ascii_case(name))
                {
                    return Err(invalid());
                }
                continue;
            };
            let value = value.to_str().map_err(|_| invalid())?.trim();
            if value.is_empty()
                || values.next().is_some()
                || response.headers().get_all("connection").iter().any(|h| {
                    h.to_str().map_or(true, |v| {
                        v.split(',')
                            .any(|token| token.trim().eq_ignore_ascii_case(name))
                    })
                })
            {
                return Err(invalid());
            }
            output.push((
                name.to_ascii_lowercase(),
                SecretString::from_secret_str(value),
            ));
        }
        Ok(output)
    }

    pub(crate) fn output_headers(&self) -> &[String] {
        &self.allow_response_headers
    }
}

fn global_auth_request_inflight() -> Arc<tokio::sync::Semaphore> {
    GLOBAL_AUTH_REQUESTS_IN_FLIGHT
        .get_or_init(|| {
            Arc::new(tokio::sync::Semaphore::new(
                MAX_GLOBAL_AUTH_REQUESTS_IN_FLIGHT,
            ))
        })
        .clone()
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use fluxheim_protocol::Http1Version;

    #[test]
    fn auth_request_instances_share_process_wide_admission() {
        let config = fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some("http://127.0.0.1:4180/auth".to_owned()),
            ..Default::default()
        };
        let first = NativeAuthRequest::from_config(&config).unwrap();
        let second = NativeAuthRequest::from_config(&config).unwrap();

        assert!(Arc::ptr_eq(&first.global_inflight, &second.global_inflight));
        assert!(
            first.global_inflight.available_permits() <= MAX_GLOBAL_AUTH_REQUESTS_IN_FLIGHT,
            "shared global admission exceeded its configured ceiling"
        );
    }

    #[tokio::test]
    async fn process_wide_auth_admission_rejects_across_service_instances() {
        let config = fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some("http://127.0.0.1:4180/auth".to_owned()),
            ..Default::default()
        };
        let shared = Arc::new(tokio::sync::Semaphore::new(1));
        let mut first = NativeAuthRequest::from_config(&config).unwrap();
        let mut second = NativeAuthRequest::from_config(&config).unwrap();
        first.global_inflight = Arc::clone(&shared);
        second.global_inflight = Arc::clone(&shared);
        let _occupied = first.global_inflight.clone().try_acquire_owned().unwrap();
        let request = NativeHttp1Request {
            method: "GET".to_owned(),
            peer_addr: None,
            local_addr: None,
            effective_client_addr: None,
            downstream_tls: false,
            tls_identity: None,
            geo_context: None,
            target: "/".to_owned(),
            version: Http1Version::Http11,
            headers: vec![("host".to_owned(), "app.test".to_owned())],
            body: crate::NativeHttp1RequestBody::empty(),
            trailers: Vec::new(),
        };

        let error = second.authorize(&request).await.unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(second.inflight.available_permits(), second.max_in_flight);
    }
}

// A reserved context field has exactly one source. Missing context means omit,
// never look for a similarly named inbound assertion.
fn native_auth_input_header_value(
    name: &str,
    request: &NativeHttp1Request,
) -> Result<Option<String>, fluxheim_headers::HeaderPolicyError> {
    if name.eq_ignore_ascii_case("x-original-uri")
        || name.eq_ignore_ascii_case("x-forwarded-uri")
        || name.eq_ignore_ascii_case("x-auth-request-redirect")
    {
        return Ok(Some(request.target.clone()));
    }
    if name.eq_ignore_ascii_case("x-forwarded-for") || name.eq_ignore_ascii_case("x-real-ip") {
        #[cfg(not(feature = "privacy-mode"))]
        {
            return Ok(request
                .effective_client_addr
                .map(|client| client.ip().to_string()));
        }
        #[cfg(feature = "privacy-mode")]
        {
            return Ok(None);
        }
    }
    if name.eq_ignore_ascii_case("x-forwarded-host") {
        let mut hosts = native_request_header_values(request, "host");
        return Ok(hosts
            .next()
            .filter(|h| !h.trim().is_empty() && hosts.next().is_none())
            .map(str::to_owned));
    }
    if name.eq_ignore_ascii_case("x-forwarded-proto") {
        return Ok(Some(
            if request.downstream_tls {
                "https"
            } else {
                "http"
            }
            .to_owned(),
        ));
    }
    if fluxheim_headers::is_forwarding_header(name) {
        return Ok(None);
    }
    fluxheim_headers::join_forwarded_request_header(
        name,
        native_request_header_values(request, name),
    )
}

impl NativeAuthRequest {
    pub(crate) fn apply_response_headers(
        &self,
        request: &mut NativeHttp1Request,
        headers: &[(String, SecretString)],
    ) -> std::io::Result<()> {
        // The entire output namespace belongs to the authorizer, even on a bare 204.
        let keep = |(name, _): &(String, String)| {
            !self
                .allow_response_headers
                .iter()
                .any(|allowed| fluxheim_headers::backend_field_eq(allowed, name))
        };
        request.headers.retain(keep);
        request.trailers.retain(keep);
        for (name, value) in headers {
            value
                .try_with_secret(|value| native_request_replace_header(request, name, value))
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }
}

fn native_request_replace_header(request: &mut NativeHttp1Request, name: &str, value: &str) {
    request
        .headers
        .retain(|(header_name, _)| !fluxheim_headers::backend_field_eq(header_name, name));
    request.headers.push((name.to_owned(), value.to_owned()));
}

pub(crate) fn native_auth_status_reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Forbidden",
    }
}

fn native_request_header_values<'a>(
    request: &'a NativeHttp1Request,
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    request
        .headers
        .iter()
        .filter(move |(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::NativeAuthRequest;
    use crate::NativeHttp1Request;
    use fluxheim_protocol::Http1Version;

    #[test]
    fn native_auth_request_headers_replace_existing_values() {
        let mut request = NativeHttp1Request {
            method: "GET".to_owned(),
            peer_addr: None,
            local_addr: None,
            effective_client_addr: None,
            downstream_tls: false,
            tls_identity: None,
            geo_context: None,
            target: "/asset.png".to_owned(),
            version: Http1Version::Http11,
            headers: vec![
                ("host".to_owned(), "auth.test".to_owned()),
                ("x-user-id".to_owned(), "attacker".to_owned()),
                ("X_User-Id".into(), "alias".into()),
            ],
            body: crate::NativeHttp1RequestBody::empty(),
            trailers: vec![
                ("X-User-Id".into(), "untrusted".into()),
                ("x_user_id".into(), "alias".into()),
                ("x-note".into(), "keep".into()),
            ],
        };
        let headers = vec![(
            "x-user-id".to_owned(),
            sanitization::SecretString::from_secret_str("user-123"),
        )];

        let auth = NativeAuthRequest::from_config(&fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some("http://127.0.0.1/auth".into()),
            allow_response_headers: vec!["x-user-id".into()],
            ..Default::default()
        })
        .unwrap();
        auth.apply_response_headers(&mut request, &headers).unwrap();
        assert_eq!(request.headers.len(), 2);
        assert_eq!(request.trailers, [("x-note".into(), "keep".into())]);

        assert_eq!(
            request
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("x-user-id"))
                .collect::<Vec<_>>(),
            vec![&("x-user-id".to_owned(), "user-123".to_owned())]
        );
    }
}
