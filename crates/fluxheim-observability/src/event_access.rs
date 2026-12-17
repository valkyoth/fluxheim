//! Fixed-size access-only context. These values never participate in metric labels.
use serde::{Serialize, Serializer};
use std::net::IpAddr;

#[derive(Clone, PartialEq, Eq)]
struct Label<const N: usize> {
    bytes: [u8; N],
    len: u16,
}

impl<const N: usize> Drop for Label<N> {
    fn drop(&mut self) {
        sanitization::wipe::array(&mut self.bytes);
    }
}

impl<const N: usize> Label<N> {
    fn new(input: &str, path: bool) -> Option<Self> {
        if input.is_empty()
            || input.len() > N
            || (path && (!input.starts_with('/') || input.starts_with("//")))
            || !input.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b'-')
                    || (path && matches!(b, b'/' | b'~'))
            })
        {
            return None;
        }
        let len = u16::try_from(input.len()).ok()?;
        let mut bytes = [0; N];
        bytes
            .get_mut(..input.len())?
            .copy_from_slice(input.as_bytes());
        Some(Self { bytes, len })
    }
}

impl<const N: usize> Serialize for Label<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self
            .bytes
            .get(..usize::from(self.len))
            .ok_or_else(|| serde::ser::Error::custom("invalid label length"))?;
        serializer.serialize_str(std::str::from_utf8(bytes).map_err(serde::ser::Error::custom)?)
    }
}

#[derive(Clone, PartialEq, Eq)]
enum ClientIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Drop for ClientIp {
    fn drop(&mut self) {
        match self {
            Self::V4(bytes) => sanitization::wipe::array(bytes),
            Self::V6(bytes) => sanitization::wipe::array(bytes),
        }
    }
}

impl Serialize for ClientIp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::V4(bytes) => IpAddr::from(*bytes),
            Self::V6(bytes) => IpAddr::from(*bytes),
        }
        .serialize(serializer)
    }
}

/// Set only from configured identities, the resolved client and internal cache metadata.
/// Actual client addresses and parsed paths require separate operator choices.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccessContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    vhost: Option<Label<64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<Label<64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_alias: Option<Label<64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_phase: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_pattern: Option<Label<128>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip_family: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<ClientIp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_path: Option<Label<256>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    geo_country: Option<Label<2>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    geo_asn: Option<Label<10>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    geo_policy: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application_protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grpc_status: Option<u8>,
    #[serde(skip)]
    pub(super) redacted: bool,
    #[serde(skip)]
    pub(super) truncated: bool,
}

impl std::fmt::Debug for AccessContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessContext([REDACTED])")
    }
}

impl AccessContext {
    pub fn set_protocol(&mut self, name: &str, grpc_status: Option<u8>) {
        self.application_protocol = match name {
            "grpc" => Some("grpc"),
            "grpc_streaming" => Some("grpc_streaming"),
            "websocket" => Some("websocket"),
            _ => None,
        };
        self.grpc_status =
            grpc_status.filter(|n| *n <= 16 && matches!(name, "grpc" | "grpc_streaming"));
    }

    pub fn set_geoip(&mut self, country: Option<&str>, asn: Option<u32>, decision: Option<&str>) {
        self.geo_country = country
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
            .and_then(|code| Label::new(code, false));
        self.geo_asn = asn
            .filter(|n| *n != 0)
            .and_then(|n| Label::new(&n.to_string(), false));
        self.geo_policy = match decision {
            Some("allow") => Some("allow"),
            Some("deny") => Some("deny"),
            _ => None,
        };
    }

    fn checked<const N: usize>(&mut self, value: &str, path: bool) -> Option<Label<N>> {
        let label = Label::new(value, path);
        self.redacted |= label.is_none();
        self.truncated |= value.len() > N;
        label
    }

    pub fn set_vhost(&mut self, name: &str) {
        self.vhost = self.checked(name, false);
    }

    pub fn set_route(&mut self, name: &str) {
        self.route = self.checked(name, false);
    }

    pub fn set_upstream_alias(&mut self, alias: Option<&str>) {
        self.upstream_alias = alias.and_then(|name| self.checked(name, false));
    }

    /// Never record a regular expression or captures, only its matcher class.
    pub fn set_path_pattern(&mut self, pattern: &str) {
        self.path_pattern = self.checked(pattern, !matches!(pattern, "regex" | "fallback"));
    }

    /// The caller must pass the parsed path, not the original request target.
    pub fn set_request_path(&mut self, path: &str) {
        self.request_path = self.checked(path, true);
    }

    pub fn set_client(&mut self, client: IpAddr, include_address: bool) {
        self.client_ip_family = Some(if client.is_ipv4() { "ipv4" } else { "ipv6" });
        self.client_ip = include_address.then(|| match client {
            IpAddr::V4(ip) => ClientIp::V4(ip.octets()),
            IpAddr::V6(ip) => ClientIp::V6(ip.octets()),
        });
    }

    pub fn set_cache_phase(&mut self, phase: &str) {
        self.cache_phase = match phase {
            "HIT" => Some("HIT"),
            "MISS" => Some("MISS"),
            "BYPASS" => Some("BYPASS"),
            "REVALIDATED" => Some("REVALIDATED"),
            "EXPIRED" => Some("EXPIRED"),
            "STALE" => Some("STALE"),
            _ => {
                self.redacted = true;
                None
            }
        };
    }

    pub(super) fn is_empty(&self) -> bool {
        self.vhost.is_none()
            && self.route.is_none()
            && self.upstream_alias.is_none()
            && self.cache_phase.is_none()
            && self.path_pattern.is_none()
            && self.client_ip_family.is_none()
            && self.request_path.is_none()
            && self.geo_country.is_none()
            && self.geo_asn.is_none()
            && self.geo_policy.is_none()
            && self.application_protocol.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "privacy-mode"))]
    use crate::event::*;

    #[test]
    fn invalid_or_oversized_context_is_not_truncated_into_a_label() {
        for value in [
            "",
            "a@secret",
            "://",
            "a\r\nsecret",
            "a\nb",
            "a\\b",
            "café",
            "a#secret",
            "x%2Fsecret",
            "a?token=secret",
            &"secret".repeat(10_000),
        ] {
            let mut context = AccessContext::default();
            context.set_vhost(value);
            context.set_route(value);
            context.set_upstream_alias(Some(value));
            context.set_path_pattern(value);
            context.set_request_path(value);
            context.set_cache_phase(value);
            assert!(context.redacted);
            assert_eq!(context.truncated, value.len() > 256);
            assert!(context.is_empty());
            assert!(!format!("{context:?}").contains("secret"));
            assert_eq!(serde_json::to_string(&context).unwrap(), "{}");
        }
    }

    #[test]
    fn paths_reject_queries_credentials_and_non_ascii_and_do_not_leak_in_debug() {
        for path in [
            "/?secret",
            "/x#secret",
            "/a;secret",
            "//a/secret",
            "/bad@secret",
            "/café",
            "/a\r\nb",
            "/%0a",
        ] {
            let mut context = AccessContext::default();
            context.set_request_path(path);
            context.set_path_pattern(path);
            assert!(context.redacted && context.is_empty());
        }
        let mut context = AccessContext::default();
        context.set_request_path("/secret");
        context.set_client("192.0.2.4".parse().unwrap(), true);
        let debug = format!("{context:?}");
        assert!(!debug.contains("secret") && !debug.contains("192.0.2.4"));
        context.set_client("::1".parse().unwrap(), false);
        assert!(context.client_ip.is_none());
        assert_eq!(context.client_ip_family, Some("ipv6"));
    }

    #[test]
    #[cfg(not(feature = "privacy-mode"))]
    fn empty_context_is_omitted_and_skipped_fields_are_signalled() {
        for (size, omitted, truncated) in [(0, true, false), (64, false, false), (65, true, true)] {
            let mut context = AccessContext::default();
            context.set_vhost(&"v".repeat(size));
            let event = StructuredEvent::capture(
                0,
                EventData::Access {
                    outcome: AccessOutcome::Completed,
                    method: Method::GET,
                    status: HttpStatus::new(200),
                    bytes_sent: 0,
                    attempts: 0,
                    duration_micros: 1,
                },
                None,
                CorrelationInput::default(),
                CapturePolicy {
                    access_enabled: true,
                    include_resource: true,
                    ..Default::default()
                },
                true,
            )
            .unwrap()
            .with_access_context(Some(context));
            let value = serde_json::to_value(event).unwrap();
            assert_eq!(value.get("access_context").is_none(), omitted);
            assert_eq!(value["redacted"], omitted);
            assert_eq!(value["truncated"], truncated);
        }
    }
}
