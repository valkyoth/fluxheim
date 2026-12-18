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
    Duplicate,
    InvalidConnection,
    Protected,
    InvalidFraming,
    TooLarge,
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
    headers: &[(String, String)],
) -> Result<HopByHopRequestHeaderPolicy, HeaderPolicyError> {
    let mut seen = [false; SINGLETONS.len()];
    let mut length = false;
    for (name, value) in headers {
        if let Some(i) = SINGLETONS
            .iter()
            .position(|field| field.eq_ignore_ascii_case(name))
            && std::mem::replace(&mut seen[i], true)
        {
            return Err(HeaderPolicyError::Duplicate);
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = true;
            if value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
                || value.parse::<u64>().is_err()
            {
                return Err(HeaderPolicyError::InvalidFraming);
            }
        }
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

pub fn hop_by_hop_request_header_policy<'a, 'b>(
    connection_values: impl IntoIterator<Item = &'a str>,
    transfer_encoding_values: impl IntoIterator<Item = &'b str>,
) -> Result<HopByHopRequestHeaderPolicy, HeaderPolicyError> {
    let mut connection_listed_headers = Vec::new();
    let mut remaining = 8192_usize;
    for field in connection_values {
        remaining = remaining
            .checked_sub(field.len())
            .ok_or(HeaderPolicyError::TooLarge)?;
        for part in field.split(',') {
            let token = part.trim_matches([' ', '\t']);
            if !fluxheim_protocol::http_token_valid(token) {
                return Err(HeaderPolicyError::InvalidConnection);
            }
            if connection_listed_headers.len() >= 128 {
                return Err(HeaderPolicyError::TooLarge);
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

#[cfg(test)]
mod tests {
    use super::*;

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
            request_header_policy(&[
                ("Content-Length".into(), "1".into()),
                ("Transfer-Encoding".into(), "chunked".into())
            ])
            .is_err()
        );
    }

    #[test]
    fn connection_tokens_are_checked_and_bounded() {
        let policy = hop_by_hop_request_header_policy(["close, X-Hop", "\tUpgrade "], []).unwrap();
        assert_eq!(
            policy.connection_listed_headers(),
            &["close", "x-hop", "upgrade"]
        );
        assert!(HOP_BY_HOP_REQUEST_HEADERS.contains(&"http2-settings"));
        for value in [
            "close,",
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
        assert!(hop_by_hop_request_header_policy(["x"; 128], []).is_ok());
        assert!(hop_by_hop_request_header_policy([&*"x".repeat(8193)], []).is_err());
    }
}
