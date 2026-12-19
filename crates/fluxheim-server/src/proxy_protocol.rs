use fluxheim_config::{Config, DownstreamProxyProtocol};

use crate::ServerPlanError;

pub use fluxheim_protocol::ProxyProtocolTrustedSource;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProxyProtocolPolicy {
    Off,
    /// No wire preamble. Only the direct peer can qualify for this socket allowance.
    HeaderOnly {
        trusted_sources: std::sync::Arc<[ProxyProtocolTrustedSource]>,
        max_connections_per_trusted_proxy: usize,
    },
    V1 {
        trusted_sources: Vec<ProxyProtocolTrustedSource>,
    },
    V2 {
        trusted_sources: Vec<ProxyProtocolTrustedSource>,
    },
}

impl ProxyProtocolPolicy {
    pub const fn enabled(&self) -> bool {
        matches!(self, Self::V1 { .. } | Self::V2 { .. })
    }
}

pub(crate) fn proxy_protocol_policy_from_config(
    config: &Config,
) -> Result<ProxyProtocolPolicy, ServerPlanError> {
    config
        .server
        .validate_trusted_proxy_connection_limit()
        .map_err(|error| ServerPlanError::UnsupportedProcessSetting {
            reason: error.to_string(),
        })?;
    let trusted_sources = config
        .server
        .trusted_proxies
        .iter()
        .map(|source| parse_proxy_protocol_trusted_source(source))
        .collect::<Result<Vec<_>, _>>()?;

    match config.server.proxy_protocol {
        DownstreamProxyProtocol::Off => {
            match config.server.limits.max_connections_per_trusted_proxy {
                Some(limit) => Ok(ProxyProtocolPolicy::HeaderOnly {
                    trusted_sources: trusted_sources.into(),
                    max_connections_per_trusted_proxy: limit,
                }),
                None => Ok(ProxyProtocolPolicy::Off),
            }
        }
        DownstreamProxyProtocol::V1 => Ok(ProxyProtocolPolicy::V1 { trusted_sources }),
        DownstreamProxyProtocol::V2 => Ok(ProxyProtocolPolicy::V2 { trusted_sources }),
    }
}

fn parse_proxy_protocol_trusted_source(
    value: &str,
) -> Result<ProxyProtocolTrustedSource, ServerPlanError> {
    fluxheim_protocol::parse_proxy_protocol_trusted_source(value).map_err(|error| {
        ServerPlanError::InvalidProxyProtocolTrustedSource {
            source: value.to_owned(),
            reason: error.to_string(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_rejects_misconfigured_header_only_allowances() {
        let mut config = Config::default();
        config.server.limits.max_connections_per_trusted_proxy = Some(512);
        assert!(crate::ServerPlan::from_config(&config).is_err());
        config.server.trusted_proxies = vec!["127.0.0.1".into()];
        assert!(crate::ServerPlan::from_config(&config).is_ok());
        config.server.proxy_protocol = DownstreamProxyProtocol::V2;
        assert!(crate::ServerPlan::from_config(&config).is_err());
        config.server.proxy_protocol = DownstreamProxyProtocol::Off;
        config.server.limits.max_connections_per_trusted_proxy = Some(1025);
        assert!(crate::ServerPlan::from_config(&config).is_err());
    }

    #[test]
    fn trusted_source_contains_exact_and_cidr_matches() {
        let exact = ProxyProtocolTrustedSource::parse("203.0.113.10").unwrap();
        assert!(exact.contains("203.0.113.10".parse().unwrap()));
        assert!(!exact.contains("203.0.113.11".parse().unwrap()));

        let v4_cidr = ProxyProtocolTrustedSource::parse("198.51.100.0/24").unwrap();
        assert!(v4_cidr.contains("198.51.100.42".parse().unwrap()));
        assert!(!v4_cidr.contains("198.51.101.42".parse().unwrap()));

        let v6_cidr = ProxyProtocolTrustedSource::parse("2001:db8:abcd::/48").unwrap();
        assert!(v6_cidr.contains("2001:db8:abcd::42".parse().unwrap()));
        assert!(!v6_cidr.contains("2001:db8:abce::42".parse().unwrap()));
    }

    #[test]
    fn trusted_source_matches_ipv4_mapped_ipv6_literals() {
        let exact = ProxyProtocolTrustedSource::parse("203.0.113.10").unwrap();
        assert!(exact.contains("::ffff:203.0.113.10".parse().unwrap()));

        let v4_cidr = ProxyProtocolTrustedSource::parse("198.51.100.0/24").unwrap();
        assert!(v4_cidr.contains("::ffff:198.51.100.42".parse().unwrap()));
        assert!(!v4_cidr.contains("::ffff:198.51.101.42".parse().unwrap()));
    }

    #[test]
    fn invalid_prefixes_cannot_grant_trust_or_match_acl_entries() {
        assert!(ProxyProtocolTrustedSource::parse("198.51.100.0/33").is_err());
        assert!(ProxyProtocolTrustedSource::parse("2001:db8::/129").is_err());

        let invalid_v4 = fluxheim_protocol::IpMatcher::Cidr {
            network: "198.51.100.0".parse().unwrap(),
            prefix: 33,
        };
        assert!(!invalid_v4.contains("198.51.100.42".parse().unwrap()));

        let invalid_v6 = fluxheim_protocol::IpMatcher::Cidr {
            network: "2001:db8::".parse().unwrap(),
            prefix: 129,
        };
        assert!(!invalid_v6.contains("2001:db8::42".parse().unwrap()));
    }
}
