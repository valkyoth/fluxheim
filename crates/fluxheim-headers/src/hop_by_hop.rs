pub const HOP_BY_HOP_REQUEST_HEADERS: &[&str] = &[
    "connection",
    "http2-settings",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HopByHopRequestHeaderPolicy {
    connection_listed_headers: Vec<String>,
    preserve_chunked_framing: bool,
}

impl HopByHopRequestHeaderPolicy {
    pub fn connection_listed_headers(&self) -> &[String] {
        &self.connection_listed_headers
    }

    pub const fn preserve_chunked_framing(&self) -> bool {
        self.preserve_chunked_framing
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderPolicyError {
    InvalidField,
    Duplicate,
    InvalidConnection,
    Protected,
    InvalidFraming,
    TooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncomingHttpVersion {
    Http1,
    Http2,
    Http3,
}

#[derive(Clone, Copy)]
pub struct RequestControlData<'a> {
    pub scheme: Option<&'a str>,
    pub authority: &'a str,
}

impl RequestControlData<'_> {
    pub fn validate_host(self, host: Option<&str>) -> Result<(), HeaderPolicyError> {
        fluxheim_protocol::validate_authority_host(self.scheme, self.authority, host)
            .map_err(|_| HeaderPolicyError::InvalidField)
    }
}

impl IncomingHttpVersion {
    pub fn validate_field(self, name: &str, value: &str) -> Result<(), HeaderPolicyError> {
        if !fluxheim_protocol::http_token_valid(name) || !super::safe_value(value) {
            return Err(HeaderPolicyError::InvalidField);
        }
        if self == Self::Http1 {
            return Ok(());
        }
        // Validate the received field before any HTTP/1 normalization.
        if name.bytes().any(|byte| byte.is_ascii_uppercase())
            || value.starts_with([' ', '\t'])
            || value.ends_with([' ', '\t'])
        {
            return Err(HeaderPolicyError::InvalidField);
        }
        if matches!(
            name,
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "http2-settings"
        ) || (name == "te" && !value.eq_ignore_ascii_case("trailers"))
        {
            return Err(HeaderPolicyError::InvalidFraming);
        }
        Ok(())
    }
}

const SINGLETONS: &[&str] = &[
    "host",
    "authorization",
    "proxy-authorization",
    "content-length",
    "content-type",
    "range",
    "if-range",
    "if-modified-since",
    "if-unmodified-since",
    "traceparent",
];

pub fn request_header_policy(
    version: IncomingHttpVersion,
    control: Option<RequestControlData<'_>>,
    headers: &[(String, String)],
) -> Result<HopByHopRequestHeaderPolicy, HeaderPolicyError> {
    let mut seen = [false; SINGLETONS.len()];
    let mut length = false;
    let mut host = None;
    for (name, value) in headers {
        version.validate_field(name, value)?;
        if let Some(i) = SINGLETONS
            .iter()
            .position(|field| field.eq_ignore_ascii_case(name))
            && std::mem::replace(&mut seen[i], true)
        {
            return Err(HeaderPolicyError::Duplicate);
        }
        if name.eq_ignore_ascii_case("host") {
            host = Some(value.as_str());
        } else if name.eq_ignore_ascii_case("content-length") {
            length = true;
            if value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
                || value.parse::<u64>().is_err()
            {
                return Err(HeaderPolicyError::InvalidFraming);
            }
        }
    }
    if version != IncomingHttpVersion::Http1 {
        control
            .ok_or(HeaderPolicyError::InvalidField)?
            .validate_host(host)?;
    }
    let values = |field: &'static str| {
        headers
            .iter()
            .filter(move |(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, value)| value.as_str())
    };
    let policy =
        hop_by_hop_request_header_policy(values("connection"), values("transfer-encoding"))?;
    if length && policy.preserve_chunked_framing() {
        return Err(HeaderPolicyError::InvalidFraming);
    }
    Ok(policy)
}

fn hop_by_hop_request_header_policy<'a, 'b>(
    connection_values: impl IntoIterator<Item = &'a str>,
    transfer_encoding_values: impl IntoIterator<Item = &'b str>,
) -> Result<HopByHopRequestHeaderPolicy, HeaderPolicyError> {
    let connection_listed_headers = http1_connection_nominations(connection_values)?;
    let mut preserve_chunked_framing = false;
    for value in transfer_encoding_values {
        if preserve_chunked_framing
            || value.len() > 8192
            || !value
                .trim_matches([' ', '\t'])
                .eq_ignore_ascii_case("chunked")
        {
            return Err(HeaderPolicyError::InvalidFraming);
        }
        preserve_chunked_framing = true;
    }
    Ok(HopByHopRequestHeaderPolicy {
        connection_listed_headers,
        preserve_chunked_framing,
    })
}

/// Inspect only HTTP/1 Connection options for scoped header mutations.
/// This does not validate the request's framing or proxy singleton rules.
pub fn http1_connection_nominations<'a>(
    connection_values: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<String>, HeaderPolicyError> {
    let mut connection_listed_headers = Vec::new();
    let mut remaining = 8192_usize;
    let mut entries = 128_usize;
    for field in connection_values {
        remaining = remaining
            .checked_sub(field.len())
            .ok_or(HeaderPolicyError::TooLarge)?;
        for part in field.split(',') {
            // Empty list members are ignored, but still consume the parsing budget.
            entries = entries.checked_sub(1).ok_or(HeaderPolicyError::TooLarge)?;
            let token = part.trim_matches([' ', '\t']);
            if token.is_empty() {
                continue;
            }
            if !fluxheim_protocol::http_token_valid(token) {
                return Err(HeaderPolicyError::InvalidConnection);
            }
            if super::is_forwarding_header(token)
                || SINGLETONS
                    .iter()
                    .chain(["cookie", "transfer-encoding", "if-match", "if-none-match"].iter())
                    .any(|field| field.eq_ignore_ascii_case(token))
            {
                return Err(HeaderPolicyError::Protected);
            }
            connection_listed_headers.push(token.to_ascii_lowercase());
        }
    }
    Ok(connection_listed_headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTROL: RequestControlData<'static> = RequestControlData {
        scheme: Some("https"),
        authority: "public.test",
    };

    #[test]
    fn only_a_single_supported_transfer_coding_is_valid() {
        assert!(
            !hop_by_hop_request_header_policy([], [])
                .unwrap()
                .preserve_chunked_framing()
        );
        assert!(
            hop_by_hop_request_header_policy([], [" \tChunked "])
                .unwrap()
                .preserve_chunked_framing()
        );
        for value in [
            "",
            "chunked,",
            "gzip, chunked",
            "chunked, chunked",
            "chunked;x",
            "\u{b}chunked",
            "chunked\u{a0}",
        ] {
            assert!(hop_by_hop_request_header_policy([], [value]).is_err());
        }
        assert!(hop_by_hop_request_header_policy([], ["chunked", "chunked"]).is_err());
        assert!(
            request_header_policy(
                IncomingHttpVersion::Http1,
                None,
                &[
                    ("Content-Length".into(), "1".into()),
                    ("Transfer-Encoding".into(), "chunked".into())
                ]
            )
            .is_err()
        );
    }

    #[test]
    fn connection_tokens_are_checked_and_bounded() {
        let policy =
            hop_by_hop_request_header_policy(["close, , X-Hop,", "", ",\tUpgrade "], []).unwrap();
        assert_eq!(
            policy.connection_listed_headers(),
            &["close", "x-hop", "upgrade"]
        );
        assert!(HOP_BY_HOP_REQUEST_HEADERS.contains(&"http2-settings"));
        for value in [
            "close, bad/name",
            "close\u{a0}",
            "Cookie",
            "X-Forwarded-For",
            "X-Real-IP",
            "Authorization",
            "content-length",
            "Forwarded",
        ] {
            assert!(hop_by_hop_request_header_policy([value], []).is_err());
        }
        assert!(hop_by_hop_request_header_policy(["x"; 129], []).is_err());
        assert!(hop_by_hop_request_header_policy([""; 129], []).is_err());
        assert!(hop_by_hop_request_header_policy([""; 128], []).is_ok());
        assert!(hop_by_hop_request_header_policy(["x"; 128], []).is_ok());
        assert!(hop_by_hop_request_header_policy([&*"x".repeat(8193)], []).is_err());
    }

    #[test]
    fn protocol_validation_precedes_http1_framing() {
        use IncomingHttpVersion::*;
        let check = |version, name: &str, value: &str| {
            request_header_policy(version, Some(CONTROL), &[(name.into(), value.into())])
        };
        for (name, value) in [
            ("connection", "close"),
            ("transfer-encoding", "chunked"),
            ("proxy-connection", ""),
            ("keep-alive", "timeout=1"),
            ("upgrade", "h2c"),
            ("http2-settings", "AA"),
            ("te", "gzip"),
            ("te", "trailers, chunked"),
            ("te", ""),
        ] {
            assert!(check(Http1, name, value).is_ok());
            for version in [Http2, Http3] {
                assert_eq!(
                    check(version, name, value),
                    Err(HeaderPolicyError::InvalidFraming)
                );
            }
        }
        for version in [Http1, Http2, Http3] {
            assert!(check(version, "te", "Trailers").is_ok());
            for (name, value) in [("", "v"), ("bad name", "v"), ("x", "v\r\n"), ("x", "\0")] {
                assert_eq!(
                    check(version, name, value),
                    Err(HeaderPolicyError::InvalidField)
                );
            }
        }
    }

    #[test]
    fn binary_policy_requires_authority_and_compares_effective_ports() {
        for version in [IncomingHttpVersion::Http2, IncomingHttpVersion::Http3] {
            assert!(request_header_policy(version, None, &[]).is_err());
            assert!(request_header_policy(version, Some(CONTROL), &[]).is_ok());
            let hosts = [
                ("host".into(), "public.test".into()),
                ("host".into(), "public.test".into()),
            ];
            assert_eq!(
                request_header_policy(version, Some(CONTROL), &hosts),
                Err(HeaderPolicyError::Duplicate)
            );
            for (scheme, authority, host, valid) in [
                ("https", "public.test", "PUBLIC.test:443", true),
                ("http", "public.test:80", "public.test", true),
                ("https", "[2001:db8::1]:443", "[2001:0db8::1]", true),
                ("http", "public.test:8080", "public.test:8080", true),
                ("http", "public.test", "public.test:443", false),
                ("https", "public.test:8443", "public.test", false),
                ("https", "public.test:8443", "public.test:9443", false),
                ("https", "[::1]", "[::2]", false),
                ("https", "public.test", "other.test", false),
                ("https", "public.test", "public.test:65536", false),
                ("https", "user@public.test", "public.test", false),
            ] {
                let control = RequestControlData {
                    scheme: Some(scheme),
                    authority,
                };
                let headers = [("host".into(), host.into())];
                assert_eq!(
                    request_header_policy(version, Some(control), &headers).is_ok(),
                    valid,
                    "{version:?} {scheme} {authority} {host}"
                );
            }
            for authority in ["", "user@host", "[invalid]", "host:", "host:65536"] {
                let control = RequestControlData {
                    authority,
                    ..CONTROL
                };
                assert!(request_header_policy(version, Some(control), &[]).is_err());
            }
        }
    }

    #[test]
    fn binary_protocols_reject_noncanonical_fields_without_trimming() {
        use IncomingHttpVersion::*;
        for (name, value) in [
            ("X-Test", "a"),
            ("x-TesT", "a"),
            ("TE", "trailers"),
            ("te", "\tTrailers "),
            ("x-test", " a"),
            ("x-test", "a "),
            ("x-test", "\ta"),
            ("x-test", "a\t"),
            ("x-test", " "),
        ] {
            let fields = [(name.to_owned(), value.to_owned())];
            assert!(request_header_policy(Http1, None, &fields).is_ok());
            for version in [Http2, Http3] {
                assert_eq!(
                    request_header_policy(version, Some(CONTROL), &fields),
                    Err(HeaderPolicyError::InvalidField),
                    "{version:?} {name:?}: {value:?}"
                );
            }
        }
        for version in [Http2, Http3] {
            for value in ["", "a b", "a\tb"] {
                assert_eq!(version.validate_field("x-test", value), Ok(()));
            }
        }
    }
}
