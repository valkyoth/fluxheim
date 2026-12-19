#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::expect_used, clippy::panic, clippy::unwrap_used)
)]

mod accept_encoding;
mod http1;
mod http1_chunked;
mod http1_connection;
mod http1_response;
mod http1_target;
mod proxy_protocol;

#[cfg(test)]
mod http1_response_tests;
#[cfg(test)]
mod http1_security_tests;
#[cfg(test)]
mod http1_tests;

pub use accept_encoding::{AcceptEncoding, parse_accept_encoding_qvalue};
pub use http1::{
    DEFAULT_HTTP1_MAX_HEAD_BYTES, DEFAULT_HTTP1_MAX_HEADER_COUNT,
    DEFAULT_HTTP1_MAX_HEADER_LINE_BYTES, DEFAULT_HTTP1_MAX_START_LINE_BYTES, Http1BodyFraming,
    Http1HeadBuffer, Http1HeadLimits, Http1HeadScanner, Http1Header, Http1ParseError, Http1Version,
    ValidatedHttp1RequestHead, extend_sensitive_buffer, http1_request_body_framing,
    http1_required_host, parse_http1_request_head,
};
pub use http1_chunked::{
    DEFAULT_HTTP1_MAX_BODY_BYTES, DEFAULT_HTTP1_MAX_CHUNK_COUNT,
    DEFAULT_HTTP1_MAX_CHUNK_EXTENSION_BYTES, DEFAULT_HTTP1_MAX_CHUNK_LINE_BYTES,
    DEFAULT_HTTP1_MAX_CHUNK_SIZE, DEFAULT_HTTP1_MAX_ENCODED_BYTES, Http1ChunkLimits,
    Http1ChunkSink, Http1ChunkedDecode, Http1ChunkedDecoder, decode_http1_chunked_body,
};
pub use http1_connection::{
    Http1ConnectionDirective, Http1ConnectionOptions, http1_connection_directive,
    http1_connection_options,
};
pub use http1_response::{Http1ResponseHead, parse_http1_response_head};
pub use http1_target::{
    Http1RequestTarget, HttpPolicyPaths, http_path_for_policy, http1_request_target,
    validate_authority_host,
};
pub use proxy_protocol::{
    DownstreamProxyProtocolParseError, IpMatcher, PROXY_PROTOCOL_V1_MAX_LINE,
    PROXY_PROTOCOL_V2_HEADER_LEN, PROXY_PROTOCOL_V2_MAX_PAYLOAD, PROXY_PROTOCOL_V2_SIGNATURE,
    ProxyProtocolTrustedSource, ProxyProtocolTrustedSourceParseError,
    parse_downstream_proxy_protocol_v1, parse_downstream_proxy_protocol_v2, parse_ip_matcher,
    parse_proxy_protocol_trusted_source, proxy_protocol_v1_header, proxy_protocol_v2_header,
};

pub fn route_method_matches(methods: &[String], method: &str) -> bool {
    methods.is_empty()
        || methods
            .iter()
            .any(|configured| configured.eq_ignore_ascii_case(method))
}

/// Check a protected prefix against all interpretations. Invalid paths are
/// errors, not misses that can fall through to an unprotected route.
pub fn route_prefix_matches_path(prefix: &str, path: &str) -> Result<bool, Http1ParseError> {
    let paths = HttpPolicyPaths::parse(path)?;
    let (wire, decoded, stripped) = paths.views();
    Ok([Some(wire), decoded, stripped]
        .into_iter()
        .flatten()
        .any(|view| dispatch_prefix_matches_path(prefix, view)))
}

/// Match one literal view for dispatch, without changing route precedence.
pub fn dispatch_prefix_matches_path(prefix: &str, path: &str) -> bool {
    let Some(suffix) = path.strip_prefix(prefix) else {
        return false;
    };
    prefix == "/" || prefix.ends_with('/') || suffix.is_empty() || suffix.starts_with('/')
}

pub fn route_strip_prefix_suffix<'a>(strip_prefix: &str, path: &'a str) -> Option<&'a str> {
    let suffix = path.strip_prefix(strip_prefix)?;
    (strip_prefix == "/"
        || strip_prefix.ends_with('/')
        || suffix.is_empty()
        || suffix.starts_with('/'))
    .then_some(suffix)
}

/// Returns whether `value` is an RFC 7230 HTTP token.
///
/// HTTP tokens are case-sensitive octet strings at this layer. Callers that
/// validate HTTP methods or other uppercase-only policy fields must apply that
/// case policy separately.
pub fn http_token_valid(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

pub fn http_upgrade_token_valid(value: &str) -> bool {
    http_token_valid(value)
}

pub const FLUXHEIM_VIA_VALUE: &str = "1.1 fluxheim";

pub fn append_fluxheim_via_value(existing: &str) -> String {
    if existing.trim().is_empty() {
        FLUXHEIM_VIA_VALUE.to_owned()
    } else {
        format!("{}, {}", existing.trim(), FLUXHEIM_VIA_VALUE)
    }
}

pub fn response_rewrite_prefix_matches(value: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let Some((head, rest)) = value.split_at_checked(prefix.len()) else {
        return false;
    };
    if let Some((scheme, tail)) = prefix.split_once("://")
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        let path = tail
            .find(['/', '?', '#'])
            .and_then(|i| tail.get(i..))
            .unwrap_or("");
        let Some((origin, suffix)) =
            prefix.split_at_checked(prefix.len().saturating_sub(path.len()))
        else {
            return false;
        };
        let Some((actual, actual_suffix)) = head.split_at_checked(origin.len()) else {
            return false;
        };
        if !actual.eq_ignore_ascii_case(origin) || suffix != actual_suffix {
            return false;
        }
    } else if head != prefix {
        return false;
    }
    prefix.ends_with('/') || rest.is_empty() || rest.starts_with(['/', '?', '#'])
}

#[cfg(test)]
mod tests {
    use super::{
        append_fluxheim_via_value, http_token_valid, http_upgrade_token_valid,
        response_rewrite_prefix_matches, route_method_matches, route_prefix_matches_path,
        route_strip_prefix_suffix,
    };

    #[test]
    fn route_method_matching_treats_inbound_case_as_equivalent() {
        let methods = vec!["GET".to_owned(), "HEAD".to_owned()];

        assert!(route_method_matches(&methods, "GET"));
        assert!(route_method_matches(&methods, "get"));
        assert!(route_method_matches(&methods, "Head"));
        assert!(!route_method_matches(&methods, "POST"));
    }

    #[test]
    fn route_prefixes_require_path_segment_boundary() {
        assert!(route_prefix_matches_path("/repo", "/repo").unwrap());
        assert!(route_prefix_matches_path("/repo", "/repo/").unwrap());
        assert!(route_prefix_matches_path("/repo", "/repo/file").unwrap());
        assert!(!route_prefix_matches_path("/repo", "/repository").unwrap());
    }

    #[test]
    fn route_strip_prefix_requires_path_segment_boundary() {
        assert_eq!(route_strip_prefix_suffix("/api", "/api/v1"), Some("/v1"));
        assert_eq!(route_strip_prefix_suffix("/", "/api/v1"), Some("api/v1"));
        assert_eq!(route_strip_prefix_suffix("/api", "/apiv1"), None);
    }

    #[test]
    fn http_upgrade_tokens_follow_http_token_grammar() {
        assert!(http_token_valid("websocket"));
        assert!(http_token_valid("h2c"));
        assert!(http_token_valid("token!#$%&'*+-.^_`|~09AZaz"));
        assert!(http_upgrade_token_valid("websocket"));
        assert!(!http_token_valid(""));
        assert!(!http_token_valid("web socket"));
        assert!(!http_token_valid("websocket\r\nx"));
        assert!(!http_token_valid("websocket;param"));
        assert!(!http_token_valid("websocket/1"));
    }

    #[test]
    fn appends_fluxheim_via_value_to_existing_chain() {
        assert_eq!(append_fluxheim_via_value(""), "1.1 fluxheim");
        assert_eq!(append_fluxheim_via_value("   "), "1.1 fluxheim");
        assert_eq!(
            append_fluxheim_via_value(" 1.0 edge, 1.1 cache "),
            "1.0 edge, 1.1 cache, 1.1 fluxheim"
        );
    }

    #[test]
    fn response_rewrite_prefix_requires_authority_boundary_for_origin_prefixes() {
        assert!(response_rewrite_prefix_matches(
            "http://backend.internal",
            "http://backend.internal"
        ));
        assert!(response_rewrite_prefix_matches(
            "http://backend.internal/login",
            "http://backend.internal"
        ));
        assert!(response_rewrite_prefix_matches(
            "http://backend.internal?next=/",
            "http://backend.internal"
        ));
        assert!(response_rewrite_prefix_matches(
            "http://backend.internal#fragment",
            "http://backend.internal"
        ));
        assert!(!response_rewrite_prefix_matches(
            "http://backend.internal@evil.example/phish",
            "http://backend.internal"
        ));
        assert!(!response_rewrite_prefix_matches(
            "http://backend.internal.evil.example/phish",
            "http://backend.internal"
        ));
        assert!(!response_rewrite_prefix_matches(
            "http://backend.internal.evil.example/phish",
            "http://backend.internal."
        ));
        assert!(response_rewrite_prefix_matches("/old/path", "/old"));
        assert!(!response_rewrite_prefix_matches("/older", "/old"));
        assert!(response_rewrite_prefix_matches(
            "HTTPS://EXAMPLE.test/a?b",
            "https://example.test/a"
        ));
        assert!(!response_rewrite_prefix_matches(
            "https://example.test/A",
            "https://example.test/a"
        ));
        assert!(!response_rewrite_prefix_matches("/é", "/a"));
    }
}
