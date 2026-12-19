use crate::native_http1_cache::native_disk_cache_supported;
use crate::native_http1_proxy::NativeHttp1Proxy;
use crate::native_http1_proxy_memory_cache::NativeProxyMemoryCache;
use crate::native_http1_proxy_peer_fill::native_peer_fill_supported;
use fluxheim_config::CacheConfig;

impl NativeHttp1Proxy {
    pub(crate) fn may_bypass_cache_for_underscore_header(
        &self,
        headers: &crate::native_http1_route_request_headers::NativeRouteRequestHeaderPolicy,
    ) -> bool {
        if self.cache.is_none() {
            return false;
        }
        #[cfg(feature = "auth-request")]
        let owned = self
            .auth_request
            .as_ref()
            .map_or(&[][..], |auth| auth.output_headers());
        #[cfg(not(feature = "auth-request"))]
        let owned: &[String] = &[];
        owned.iter().any(|name| name.contains('_')) || headers.may_emit_underscore_header(owned)
    }

    pub fn proxy_cache_supported(cache: &CacheConfig) -> bool {
        cache.enabled
            && (cache.memory.enabled || (cache.disk.enabled && native_disk_cache_supported(cache)))
            && native_peer_fill_supported(cache)
    }

    pub fn proxy_cache_supported_for_proxy(
        cache: &CacheConfig,
        proxy: &fluxheim_config::ProxyConfig,
    ) -> bool {
        !cache.fastcgi
            && Self::proxy_cache_supported(cache)
            && native_slice_cache_supported_for_proxy(cache, proxy)
    }

    #[cfg(test)]
    pub(crate) fn with_proxy_cache_config(
        self,
        cache: &CacheConfig,
    ) -> Result<Self, crate::NativeHttp1ProxyConfigError> {
        self.with_proxy_cache_config_for(cache, "native", None)
    }

    #[cfg(test)]
    pub(crate) fn with_proxy_cache_config_for(
        mut self,
        cache: &CacheConfig,
        vhost: &str,
        route: Option<&str>,
    ) -> Result<Self, crate::NativeHttp1ProxyConfigError> {
        self.attach_proxy_cache(cache, vhost, route)?;
        Ok(self)
    }

    pub(crate) fn with_proxy_cache_representation(
        mut self,
        cache: &CacheConfig,
        vhost: &str,
        route: Option<&str>,
        representation: &[u8; 32],
    ) -> Result<Self, crate::NativeHttp1ProxyConfigError> {
        let cache = crate::native_representation_cache_config(cache, representation, vhost, route);
        self.attach_proxy_cache(&cache, vhost, route)?;
        Ok(self)
    }

    fn attach_proxy_cache(
        &mut self,
        cache: &CacheConfig,
        vhost: &str,
        route: Option<&str>,
    ) -> Result<(), crate::NativeHttp1ProxyConfigError> {
        if cache.fastcgi {
            return Err(crate::NativeHttp1ProxyConfigError::CachePolicy);
        }
        #[cfg(feature = "auth-request")]
        if self.auth_request.as_ref().is_some_and(|auth| {
            !fluxheim_config::AuthRequestConfig::cache_compatible(auth.output_headers(), cache)
        }) {
            return Err(crate::NativeHttp1ProxyConfigError::CachePolicy);
        }
        self.cache = NativeProxyMemoryCache::try_from_config_with_metrics(cache, vhost, route)?;
        Ok(())
    }
}

fn native_slice_cache_supported_for_proxy(
    cache: &CacheConfig,
    proxy: &fluxheim_config::ProxyConfig,
) -> bool {
    !cache.range.slice.enabled
        || proxy.configured_primary_upstream().is_some()
        || (cfg!(feature = "load-balancer")
            && crate::native_http1_proxy_config::proxy_uses_dynamic_upstream_discovery(proxy))
}

#[cfg(test)]
mod tests {
    #[test]
    fn slice_discovery_requires_compiled_load_balancer() {
        let mut cache = fluxheim_config::CacheConfig::default();
        cache.range.slice.enabled = true;
        for http in [false, true] {
            let proxy = fluxheim_config::ProxyConfig {
                upstream: None,
                upstreams_file: (!http).then(|| "members.txt".into()),
                upstreams_http_url: http.then(|| "http://127.0.0.1:9000/members".into()),
                ..Default::default()
            };
            assert_eq!(
                super::native_slice_cache_supported_for_proxy(&cache, &proxy),
                cfg!(feature = "load-balancer")
            );
        }
    }
}
