use fluxheim_config::Config;

use super::NativeHttp1HostRouterConfigError;
use crate::ProxyProtocolTrustedSource;

pub(crate) fn trusted_sources_from_config(
    config: &Config,
) -> Result<Vec<ProxyProtocolTrustedSource>, NativeHttp1HostRouterConfigError> {
    config
        .server
        .trusted_proxies
        .iter()
        .map(|source| {
            fluxheim_protocol::parse_proxy_protocol_trusted_source(source).map_err(|error| {
                NativeHttp1HostRouterConfigError::TrustedProxy {
                    source: source.clone(),
                    reason: error.to_string(),
                }
            })
        })
        .collect()
}
