#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::expect_used, clippy::panic, clippy::unwrap_used)
)]

use fluxheim_config::{ResponseHeaderRewriteConfig, ResponseHeaderRewriteRuleConfig};

#[cfg(not(feature = "privacy-mode"))]
mod client_ip;
mod hop_by_hop;

#[cfg(not(feature = "privacy-mode"))]
pub use client_ip::{
    ForwardedChainError, ForwardedProto, build_forwarded_header, parse_x_forwarded_for_ip,
    trusted_forwarded_chain,
};
pub use hop_by_hop::{
    HOP_BY_HOP_REQUEST_HEADERS, HeaderPolicyError, HopByHopRequestHeaderPolicy,
    IncomingHttpVersion, RequestControlData, http1_connection_nominations, request_header_policy,
};

pub const SPOOFABLE_CLIENT_IP_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-proto",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-envoy-external-address",
    "x-original-forwarded-for",
    "x-azure-clientip",
    "fly-client-ip",
    "x-proxyuser-ip",
    "x-forwarded-client-cert",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-server",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "front-end-https",
    "x-url-scheme",
    "x-original-url",
    "x-rewrite-url",
    "x-original-host",
    "x-host",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "ssl-client-cert",
    "x-client-cert",
    "x-ssl-client-cert",
    "x-client-verify",
    "x-arr-ssl",
    "cf-visitor",
    "cf-ipcountry",
];

/// Compare protected names as a CGI-style backend would. Use only to
/// discard aliases, never to read a trusted value from a different field.
pub fn backend_field_eq(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left.bytes().zip(right.bytes()).all(|(a, b)| {
            a.eq_ignore_ascii_case(&b) || matches!((a, b), (b'_', b'-') | (b'-', b'_'))
        })
}

fn backend_prefix(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|p| backend_field_eq(p, prefix))
}

pub fn is_forwarding_header(name: &str) -> bool {
    backend_prefix(name, "x-forwarded-")
        || SPOOFABLE_CLIENT_IP_HEADERS
            .iter()
            .any(|field| backend_field_eq(field, name))
}

/// Apply after protocol validation and counting, before request dispatch.
pub fn client_field_allowed(name: &str, allow_underscores: bool) -> bool {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || (allow_underscores && b == b'_'))
    {
        return false;
    }
    if !name.contains('_') {
        return true;
    }
    !is_forwarding_header(name)
        && !backend_prefix(name, "x-auth-request-")
        && !backend_prefix(name, "x-fluxheim-")
        && !backend_field_eq(name, "x-original-uri")
        && !backend_field_eq(name, "content-length")
        && !HOP_BY_HOP_REQUEST_HEADERS
            .iter()
            .any(|field| backend_field_eq(field, name))
}

pub const DEFAULT_SERVER_HEADER: &str = "fluxheim";

#[derive(Clone, Default)]
pub struct RequestTlsClientIdentity {
    pub cipher: Option<String>,
    pub version: Option<String>,
    pub organization: Option<String>,
    pub serial_number: Option<String>,
    pub cert_sha256: Option<String>,
}

#[derive(Clone, Default)]
pub struct RouteRegexCaptures {
    numbered: Vec<Option<String>>,
    named: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for RequestTlsClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestTlsClientIdentity")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RouteRegexCaptures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteRegexCaptures")
            .field("numbered_count", &self.numbered.len())
            .field("named_count", &self.named.len())
            .finish()
    }
}

impl RouteRegexCaptures {
    pub fn new(
        numbered: Vec<Option<String>>,
        named: std::collections::BTreeMap<String, String>,
    ) -> Self {
        Self { numbered, named }
    }

    pub fn variable(&self, variable: &str) -> Option<&str> {
        let key = variable.strip_prefix("route.regex.")?;
        if key.bytes().all(|byte| byte.is_ascii_digit()) {
            return key
                .parse::<usize>()
                .ok()
                .and_then(|index| self.numbered.get(index))
                .and_then(Option::as_deref);
        }
        self.named.get(key).map(String::as_str)
    }
}

const MAX_JOIN_BYTES: usize = 64 * 1024;
const MAX_JOIN_FIELDS: usize = 128;

/// Only fields with a known combination rule can be projected into one value.
/// Ordinary proxy forwarding preserves separate end-to-end fields.
pub fn join_forwarded_request_header<'a>(
    name: &str,
    values: impl Iterator<Item = &'a str>,
) -> Result<Option<String>, HeaderPolicyError> {
    if !fluxheim_protocol::http_token_valid(name) {
        return Err(HeaderPolicyError::InvalidField);
    }
    let separator = if name.eq_ignore_ascii_case("cookie") {
        Some("; ")
    } else if [
        "accept",
        "accept-language",
        "accept-encoding",
        "cache-control",
        "if-match",
        "if-none-match",
        "pragma",
        "vary",
        "via",
        "tracestate",
        "baggage",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
    {
        Some(", ")
    } else {
        None
    };
    let mut fields = Vec::new();
    let mut size = 0_usize;
    for value in values {
        if !fields.is_empty() && separator.is_none() {
            return Err(HeaderPolicyError::Duplicate);
        }
        if !fields.is_empty() {
            size = size.saturating_add(2);
        }
        size = size.saturating_add(value.len());
        if fields.len() == MAX_JOIN_FIELDS || size > MAX_JOIN_BYTES {
            return Err(HeaderPolicyError::TooLarge);
        }
        if !safe_value(value) {
            return Err(HeaderPolicyError::InvalidField);
        }
        fields.push(value);
    }
    Ok((!fields.is_empty()).then(|| fields.join(separator.unwrap_or_default())))
}

fn safe_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| (b.is_ascii_control() && b != b'\t') || b == 0x7f)
}

fn checked_rewrite(result: Result<(), fluxheim_config::ConfigError>) -> Option<()> {
    result.inspect_err(|_| {
        log::debug!(target: "fluxheim::headers", "skipped invalid response header rewrite rule");
    }).ok()
}

pub fn rewrite_header_prefix(
    value: &str,
    rules: &[ResponseHeaderRewriteRuleConfig],
) -> Option<String> {
    if !safe_value(value) {
        return None;
    }
    for rule in rules {
        if fluxheim_protocol::response_rewrite_prefix_matches(value, &rule.from) {
            checked_rewrite(
                fluxheim_config::config_header::validate_response_header_rewrite_endpoint(
                    "rewrite", "location", "to", &rule.to,
                ),
            )?;
            let rest = value.get(rule.from.len()..)?;
            let mut rewritten = String::with_capacity(rule.to.len().checked_add(rest.len())?);
            rewritten.push_str(&rule.to);
            rewritten.push_str(rest);
            return Some(rewritten);
        }
    }
    None
}

pub fn rewrite_refresh_url(
    value: &str,
    rules: &[ResponseHeaderRewriteRuleConfig],
) -> Option<String> {
    if !safe_value(value) {
        return None;
    }
    let url = refresh_target(value)?;
    let (target, suffix) = match url.chars().next()? {
        quote @ ('"' | '\'') => {
            let quoted = url.strip_prefix(quote)?;
            quoted.split_at_checked(quoted.find(quote)?)?
        }
        _ => (url, ""),
    };
    let prefix = value.strip_suffix(suffix)?.strip_suffix(target)?;
    let rewritten = rewrite_header_prefix(target, rules)?;
    Some(format!("{prefix}{rewritten}{suffix}"))
}

fn refresh_target(value: &str) -> Option<&str> {
    let ows = [' ', '\t'];
    let trimmed = value.trim_start_matches(ows);
    let after_digits = trimmed.trim_start_matches(|c: char| c.is_ascii_digit());
    let after_delay = if let Some(fraction) = after_digits.strip_prefix('.') {
        fraction.trim_start_matches(|c: char| c.is_ascii_digit())
    } else {
        after_digits
    };
    let rest = after_delay.trim_start_matches(ows);
    let target = rest
        .strip_prefix([';', ','])
        .unwrap_or(rest)
        .trim_start_matches(ows);
    if let Some((tag, after)) = target.split_at_checked(3)
        && tag.eq_ignore_ascii_case("url")
        && let Some(url) = after.trim_start_matches(ows).strip_prefix('=')
    {
        return Some(url.trim_start_matches(ows));
    }
    (after_delay != trimmed).then_some(target)
}

pub fn rewrite_set_cookie_value(
    value: &str,
    rewrite: &ResponseHeaderRewriteConfig,
) -> Option<String> {
    if !safe_value(value) {
        return None;
    }
    let mut segments = value.split(';');
    let mut rewritten = segments.next()?.to_owned();
    let mut changed = false;
    for segment in segments {
        rewritten.push(';');
        if let Some((name, raw)) = segment.split_once('=') {
            let name = name.trim_matches([' ', '\t']);
            let input = raw.trim_matches([' ', '\t']);
            let replacement = if name.eq_ignore_ascii_case("domain") {
                rewrite_cookie_domain(input, &rewrite.cookie_domain)
            } else if name.eq_ignore_ascii_case("path") {
                rewrite_cookie_path(input, &rewrite.cookie_path)
            } else {
                None
            };
            if let Some(next) = replacement {
                let prefix = segment.strip_suffix(raw.trim_start_matches([' ', '\t']))?;
                rewritten.push_str(prefix);
                rewritten.push_str(&next);
                changed = true;
                continue;
            }
        }
        rewritten.push_str(segment);
    }
    changed.then_some(rewritten)
}

fn rewrite_cookie_domain(value: &str, rules: &[ResponseHeaderRewriteRuleConfig]) -> Option<String> {
    // A quoted Domain is not a DNS name. Never turn it into a valid cookie.
    let domain = value.strip_prefix('.').unwrap_or(value);
    for rule in rules {
        if domain.eq_ignore_ascii_case(rule.from.strip_prefix('.').unwrap_or(&rule.from)) {
            checked_rewrite(
                fluxheim_config::config_header::validate_cookie_domain_rewrite_endpoint(
                    "rewrite", "from", &rule.from,
                ),
            )?;
            checked_rewrite(
                fluxheim_config::config_header::validate_cookie_domain_rewrite_endpoint(
                    "rewrite", "to", &rule.to,
                ),
            )?;
            return Some(rule.to.clone());
        }
    }
    None
}

fn rewrite_cookie_path(value: &str, rules: &[ResponseHeaderRewriteRuleConfig]) -> Option<String> {
    // A quoted Path uses the browser's default path. Never make it explicit.
    if !value.starts_with('/') || value.ends_with('"') {
        return None;
    }
    for rule in rules {
        if let Some(rest) = value.strip_prefix(&rule.from)
            && (rest.is_empty() || rest.starts_with('/') || rule.from.ends_with('/'))
        {
            checked_rewrite(
                fluxheim_config::config_header::validate_cookie_path_rewrite_endpoint(
                    "rewrite", "from", &rule.from,
                ),
            )?;
            checked_rewrite(
                fluxheim_config::config_header::validate_cookie_path_rewrite_endpoint(
                    "rewrite", "to", &rule.to,
                ),
            )?;
            return Some(format!("{}{rest}", rule.to));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn client_names_allow_legacy_underscores_but_not_reserved_aliases() {
        for allow in [true, false] {
            assert!(super::client_field_allowed("X-Test-123", allow));
            assert_eq!(super::client_field_allowed("api_key", allow), allow);
            for name in [
                "",
                "X.Forwarded.For",
                "X~Auth~User",
                "X_Forwarded-Custom",
                "X-Auth_Request-User",
                "X_Fluxheim-Mirror",
                "x_original_uri",
                "Transfer_Encoding",
                "Content_Length",
            ] {
                assert!(!super::client_field_allowed(name, allow), "{name}");
            }
            for field in SPOOFABLE_CLIENT_IP_HEADERS {
                assert!(super::client_field_allowed(field, allow));
                if field.contains('-') {
                    let alias = field.replace('-', "_");
                    assert!(super::is_forwarding_header(&alias));
                    assert!(!super::client_field_allowed(&alias, allow));
                }
            }
        }
    }

    use fluxheim_config::{ResponseHeaderRewriteConfig, ResponseHeaderRewriteRuleConfig};

    use super::{
        RouteRegexCaptures, SPOOFABLE_CLIENT_IP_HEADERS, join_forwarded_request_header,
        rewrite_header_prefix, rewrite_refresh_url, rewrite_set_cookie_value,
    };

    #[test]
    fn rewrites_header_prefix_with_authority_boundary() {
        let rules = [ResponseHeaderRewriteRuleConfig {
            from: "http://backend.internal".to_owned(),
            to: "https://example.test".to_owned(),
        }];

        assert_eq!(
            rewrite_header_prefix("http://backend.internal/login", &rules),
            Some("https://example.test/login".to_owned())
        );
        assert_eq!(
            rewrite_header_prefix("http://backend.internal@evil.example/login", &rules),
            None
        );
    }

    #[test]
    fn refresh_accepts_bare_and_comma_targets_without_scanning_inside_urls() {
        let rules = [ResponseHeaderRewriteRuleConfig {
            from: "http://origin.test/App".into(),
            to: "https://public.test/path".into(),
        }];
        for prefix in ["0,URL=", "1.5; ", "0; url = ", "2 "] {
            let input = format!("{prefix}HTTP://Origin.TEST/App/a");
            assert_eq!(
                rewrite_refresh_url(&input, &rules),
                Some(format!("{prefix}https://public.test/path/a"))
            );
        }
        for input in [
            "0; http://origin.test/app/a",
            "0; http://origin.test/Application",
            "1; /outer;url=http://origin.test/App",
        ] {
            assert_eq!(rewrite_refresh_url(input, &rules), None);
        }
    }

    #[test]
    fn replacements_are_checked_even_without_config_loading() {
        let rule = |from: &str, to: &str| ResponseHeaderRewriteRuleConfig {
            from: from.into(),
            to: to.into(),
        };
        for to in ["/new\r\nX-Test: value", "//bad.test"] {
            assert!(rewrite_header_prefix("/old/path", &[rule("/old", to)]).is_none());
            assert!(rewrite_refresh_url("0; /old", &[rule("/old", to)]).is_none());
        }
        let mut rewrite = ResponseHeaderRewriteConfig {
            cookie_path: vec![rule("/app", "/new; Secure")],
            cookie_domain: vec![rule("origin.test", "co.uk")],
            ..Default::default()
        };
        assert!(
            rewrite_set_cookie_value("id=1; Path=/app; Domain=origin.test", &rewrite).is_none()
        );
        rewrite.cookie_path[0].to = "/new".into();
        rewrite.cookie_domain[0].to = "site.test".into();
        assert!(
            rewrite_set_cookie_value("id=1; Path=/application; Domain=\"origin.test\"", &rewrite)
                .is_none()
        );
        assert_eq!(
            rewrite_set_cookie_value("id=1; Path=/app/item", &rewrite),
            Some("id=1; Path=/new/item".into())
        );
        assert!(rewrite_set_cookie_value("id=1\r\n; Path=/app", &rewrite).is_none());
    }

    #[test]
    fn rewrites_refresh_url_values() {
        let rules = [ResponseHeaderRewriteRuleConfig {
            from: "http://backend.internal/".to_owned(),
            to: "https://example.test/".to_owned(),
        }];

        assert_eq!(
            rewrite_refresh_url("0; url = http://backend.internal/login", &rules),
            Some("0; url = https://example.test/login".to_owned())
        );
        assert_eq!(
            rewrite_refresh_url("0; url=\"http://backend.internal/login\"", &rules),
            Some("0; url=\"https://example.test/login\"".to_owned())
        );

        let origin_rules = [ResponseHeaderRewriteRuleConfig {
            from: "http://backend.internal".to_owned(),
            to: "https://example.test".to_owned(),
        }];
        assert_eq!(
            rewrite_refresh_url("0; url=\"http://backend.internal\"", &origin_rules),
            Some("0; url=\"https://example.test\"".to_owned())
        );
        assert_eq!(
            rewrite_refresh_url("0; url='http://backend.internal'; next", &origin_rules),
            Some("0; url='https://example.test'; next".to_owned())
        );
        assert_eq!(
            rewrite_refresh_url("0; url=\"http://backend.internal", &origin_rules),
            None
        );
    }

    #[test]
    fn rewrites_set_cookie_domain_and_path_values() {
        let rewrite = ResponseHeaderRewriteConfig {
            cookie_domain: vec![ResponseHeaderRewriteRuleConfig {
                from: ".backend.internal".to_owned(),
                to: "example.test".to_owned(),
            }],
            cookie_path: vec![ResponseHeaderRewriteRuleConfig {
                from: "/app/".to_owned(),
                to: "/".to_owned(),
            }],
            ..ResponseHeaderRewriteConfig::default()
        };

        assert_eq!(
            rewrite_set_cookie_value(
                "session=abc; Domain=BACKEND.internal; Path=/app/admin; HttpOnly",
                &rewrite
            ),
            Some("session=abc; Domain=example.test; Path=/admin; HttpOnly".to_owned())
        );
        assert_eq!(
            rewrite_set_cookie_value(
                "quoted=1; Domain=\"backend.internal\"; Path=\"/app/admin\"; HttpOnly",
                &rewrite
            ),
            None
        );
        for path in ["\"/app/admin\"", "\"/app/admin", "/app/admin\""] {
            assert_eq!(
                rewrite_set_cookie_value(
                    &format!("id=1; Domain=backend.internal; Path={path}"),
                    &rewrite
                ),
                Some(format!("id=1; Domain=example.test; Path={path}"))
            );
        }
        assert_eq!(
            rewrite_set_cookie_value("Domain=backend.internal; Secure", &rewrite),
            None
        );
        assert_eq!(
            rewrite_set_cookie_value("Path=/app/session; Secure", &rewrite),
            None
        );
    }

    #[test]
    fn projection_validates_names_and_every_value_before_joining() {
        use super::HeaderPolicyError::InvalidField;
        for value in ["a\r\nb", "\0", "\u{7f}", "\u{b}"] {
            assert_eq!(
                join_forwarded_request_header("accept", ["first", value].into_iter()),
                Err(InvalidField)
            );
        }
        assert_eq!(
            join_forwarded_request_header("bad:name", std::iter::empty()),
            Err(InvalidField)
        );
        assert!(join_forwarded_request_header("cookie", ["a=1\t"].into_iter()).is_ok());
    }

    #[test]
    fn spoofable_identity_headers_include_client_ip() {
        for expected in [
            "client-ip",
            "x-envoy-external-address",
            "x-original-forwarded-for",
            "x-azure-clientip",
            "fly-client-ip",
            "x-proxyuser-ip",
            "x-forwarded-client-cert",
        ] {
            assert!(
                SPOOFABLE_CLIENT_IP_HEADERS
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(expected)),
                "missing spoofable identity header {expected}"
            );
        }
    }

    #[test]
    fn joins_only_known_lists_with_a_bounded_output() {
        let join =
            |name, values: &[&str]| join_forwarded_request_header(name, values.iter().copied());
        assert_eq!(join("cookie", &[]), Ok(None));
        assert_eq!(join("Cookie", &["a=1", "b=2"]), Ok(Some("a=1; b=2".into())));
        assert_eq!(
            join("Accept", &["one", "", "two"]),
            Ok(Some("one, , two".into()))
        );
        for name in [
            "Host",
            "Content-Type",
            "Content-Length",
            "Authorization",
            "Proxy-Authorization",
            "X-Custom",
            "Transfer-Encoding",
        ] {
            assert!(join(name, &["", "value"]).is_err());
            assert!(join(name, &["value", "value"]).is_err());
        }
        assert!(join("cookie", &[""; 129]).is_err());
        assert!(join("cookie", &[&"a".repeat(65534), "b"]).is_err());
        assert!(join("cookie", &[&"a".repeat(65534), ""]).is_ok());
    }

    #[test]
    fn debug_omits_identity_and_route_values() {
        let tls = super::RequestTlsClientIdentity {
            organization: Some("private-name".into()),
            serial_number: Some("private-number".into()),
            cert_sha256: Some("private-hash".into()),
            ..Default::default()
        };
        let captures = RouteRegexCaptures::new(
            vec![Some("private-token".into())],
            std::collections::BTreeMap::from([("private-name".into(), "private-value".into())]),
        );
        assert!(!format!("{tls:?} {captures:?}").contains("private"));
    }

    #[test]
    fn route_regex_captures_resolve_numbered_and_named_variables() {
        let captures = RouteRegexCaptures::new(
            vec![Some("whole".to_owned()), Some("42".to_owned()), None],
            std::collections::BTreeMap::from([("slug".to_owned(), "article".to_owned())]),
        );

        assert_eq!(captures.variable("route.regex.0"), Some("whole"));
        assert_eq!(captures.variable("route.regex.1"), Some("42"));
        assert_eq!(captures.variable("route.regex.2"), None);
        assert_eq!(captures.variable("route.regex.slug"), Some("article"));
        assert_eq!(captures.variable("host"), None);
    }
}
