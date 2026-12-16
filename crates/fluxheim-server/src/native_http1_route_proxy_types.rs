use fluxheim_config::{GrpcRouteConfig, HeaderPolicyConfig, HttpsRedirectConfig};

use crate::native_http1_route_action::NativeHttp1RouteAction;
use crate::native_http1_route_limits::{
    NativeConcurrencyLimit, NativeIpAccessPolicy, NativeRateLimit,
};
use crate::native_http1_route_matcher::NativeHttp1RouteMatcher;
#[cfg(feature = "php-fpm")]
use crate::native_http1_route_php::NativePhpFpmRoute;
use crate::native_http1_route_request_headers::NativeRouteRequestHeaderPolicy;
use crate::native_http1_route_response_headers::NativeRouteResponseHeaderPolicy;
#[cfg(feature = "otel-tracing")]
use crate::native_http1_route_trace::NativeTracePropagation;
#[cfg(feature = "wasm")]
use crate::native_http1_route_wasm::{NativeWasmHookRegistry, NativeWasmHooks};
use crate::{
    DownstreamHttp1Policy, NativeHttp1Proxy, NativeHttp1ProxyConfigError, NativeHttp1StaticWeb,
    ProxyProtocolTrustedSource,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeHttp1RouteProxy {
    pub(crate) metrics_vhost: String,
    pub(crate) routes: Vec<NativeHttp1RouteProxyRoute>,
    pub(crate) fallback: Option<NativeHttp1Proxy>,
    pub(crate) fallback_web: Option<NativeHttp1StaticWeb>,
    #[cfg(feature = "php-fpm")]
    pub(crate) fallback_php: Option<NativePhpFpmRoute>,
    #[cfg(feature = "php-fpm")]
    pub(crate) fallback_php_headers: NativeRouteRequestHeaderPolicy,
    pub(crate) fallback_response_headers: NativeRouteResponseHeaderPolicy,
    #[cfg(any(
        feature = "compression-brotli",
        feature = "compression-gzip",
        feature = "compression-zstd"
    ))]
    pub(crate) fallback_compression: Option<fluxheim_config::CompressionConfig>,
    pub(crate) access: NativeIpAccessPolicy,
    pub(crate) rate_limit: NativeRateLimit,
    pub(crate) concurrency: NativeConcurrencyLimit,
    pub(crate) max_request_body_bytes: Option<u64>,
    pub(crate) https_redirect: HttpsRedirectConfig,
    #[cfg(feature = "otel-tracing")]
    pub(crate) trace_propagation: NativeTracePropagation,
    #[cfg(not(feature = "privacy-mode"))]
    pub(crate) trusted_sources: Vec<ProxyProtocolTrustedSource>,
    #[cfg(feature = "wasm")]
    pub(crate) wasm_hooks: NativeWasmHooks,
}

impl NativeHttp1RouteProxy {
    pub fn routes(&self) -> &[NativeHttp1RouteProxyRoute] {
        &self.routes
    }

    pub fn fallback(&self) -> Option<&NativeHttp1Proxy> {
        self.fallback.as_ref()
    }
}

#[derive(Clone)]
pub(crate) struct NativeRouteProxyBuildContext<'a> {
    #[cfg(feature = "php-fpm")]
    pub(crate) applications:
        Option<std::sync::Arc<crate::native_http1_static_web::publication::ApplicationRoots>>,
    pub(crate) cache_representation: Option<[u8; 32]>,
    pub(crate) base_headers: &'a HeaderPolicyConfig,
    pub(crate) inherited_compression: Option<&'a fluxheim_config::CompressionConfig>,
    pub(crate) policy: DownstreamHttp1Policy,
    pub(crate) pool_max_idle: usize,
    #[cfg_attr(feature = "privacy-mode", allow(dead_code))]
    pub(crate) trusted_sources: &'a [ProxyProtocolTrustedSource],
    #[cfg(feature = "wasm")]
    pub(crate) wasm_registry: Option<&'a NativeWasmHookRegistry>,
}

impl<'a> NativeRouteProxyBuildContext<'a> {
    pub(crate) fn representation(
        &self,
        root: Option<&fluxheim_config::Config>,
        vhost: &fluxheim_config::VhostConfig,
    ) -> Result<[u8; 32], NativeHttp1RouteProxyConfigError> {
        if let Some(identity) = self.cache_representation {
            return Ok(identity);
        }
        let mut effective = root.cloned().unwrap_or_default();
        effective.headers = self.base_headers.clone();
        effective.vhosts = vec![vhost.clone()];
        effective.server.trusted_proxies = self
            .trusted_sources
            .iter()
            .map(|source| match source {
                ProxyProtocolTrustedSource::Ip(ip) => ip.to_string(),
                ProxyProtocolTrustedSource::Cidr { network, prefix } => {
                    format!("{network}/{prefix}")
                }
            })
            .collect();
        if let Some(compression) = self.inherited_compression {
            effective.compression = compression.clone();
        }
        crate::native_cache_representation(&effective)
            .map_err(NativeHttp1RouteProxyConfigError::Proxy)
    }

    pub(crate) fn new(
        base_headers: &'a HeaderPolicyConfig,
        inherited_compression: Option<&'a fluxheim_config::CompressionConfig>,
        policy: DownstreamHttp1Policy,
        pool_max_idle: usize,
        trusted_sources: &'a [ProxyProtocolTrustedSource],
    ) -> Self {
        Self {
            cache_representation: None,
            #[cfg(feature = "php-fpm")]
            applications: None,
            base_headers,
            inherited_compression,
            policy,
            pool_max_idle,
            trusted_sources,
            #[cfg(feature = "wasm")]
            wasm_registry: None,
        }
    }

    #[cfg(feature = "wasm")]
    pub(crate) const fn with_wasm_registry(
        mut self,
        wasm_registry: Option<&'a NativeWasmHookRegistry>,
    ) -> Self {
        self.wasm_registry = wasm_registry;
        self
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeHttp1RouteProxyRoute {
    pub(crate) name: String,
    pub(crate) methods: Vec<String>,
    pub(crate) matcher: NativeHttp1RouteMatcher,
    pub(crate) strip_prefix: Option<String>,
    pub(crate) rewrite_prefix: Option<String>,
    pub(crate) rewrite_template: Option<String>,
    pub(crate) max_request_body_bytes: Option<u64>,
    pub(crate) https_redirect_exempt: bool,
    #[cfg(any(
        feature = "compression-brotli",
        feature = "compression-gzip",
        feature = "compression-zstd"
    ))]
    pub(crate) compression: Option<fluxheim_config::CompressionConfig>,
    pub(crate) request_headers: NativeRouteRequestHeaderPolicy,
    pub(crate) response_headers: NativeRouteResponseHeaderPolicy,
    pub(crate) access: NativeIpAccessPolicy,
    pub(crate) rate_limit: NativeRateLimit,
    pub(crate) concurrency: NativeConcurrencyLimit,
    pub(crate) grpc: GrpcRouteConfig,
    pub(crate) action: NativeHttp1RouteAction,
    #[cfg(feature = "wasm")]
    pub(crate) wasm_hooks: NativeWasmHooks,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeHttp1RouteProxyConfigError {
    AccessPolicy,
    #[cfg(feature = "acme")]
    AcmeStorage,
    MissingRouteAction,
    Proxy(NativeHttp1ProxyConfigError),
    RegexRoute,
    StaticWeb,
    #[cfg(feature = "wasm")]
    Wasm,
}

impl std::fmt::Display for NativeHttp1RouteProxyConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessPolicy => {
                formatter.write_str("native route proxy access policy configuration error")
            }
            #[cfg(feature = "acme")]
            Self::AcmeStorage => {
                formatter.write_str("native route proxy ACME storage is not configured")
            }
            Self::MissingRouteAction => {
                formatter.write_str("native route proxy requires an action")
            }
            Self::Proxy(error) => write!(formatter, "{error}"),
            Self::RegexRoute => {
                formatter.write_str("native route proxy regex route configuration error")
            }
            Self::StaticWeb => formatter.write_str("native route static web config is invalid"),
            #[cfg(feature = "wasm")]
            Self::Wasm => formatter.write_str("native route wasm hook configuration error"),
        }
    }
}

impl std::error::Error for NativeHttp1RouteProxyConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proxy(error) => Some(error),
            Self::AccessPolicy | Self::MissingRouteAction | Self::RegexRoute | Self::StaticWeb => {
                None
            }
            #[cfg(feature = "wasm")]
            Self::Wasm => None,
            #[cfg(feature = "acme")]
            Self::AcmeStorage => None,
        }
    }
}
