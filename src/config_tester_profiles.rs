use std::error::Error;

use clap::ValueEnum;

use crate::config::{
    CacheConfig, CompressionConfig, Config, PhpConfig, ProxyConfig, TlsBackend, WasmPluginAbi,
    WebConfig,
};

type Validation = Result<(), Box<dyn Error + Send + Sync>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ConfigTesterProfile {
    Full,
    Wasm,
    Cache,
    Proxy,
    Php,
    FipsOpenssl,
    Iso19790Openssl,
    FipsRustls,
    Iso19790Rustls,
    /// Legacy PHP-only policy, not the PHP archive.
    WebPhp,
    Development,
    LoadBalancer,
    /// Use the tester's own Cargo feature selection.
    Custom,
}

impl ConfigTesterProfile {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Wasm => "wasm",
            Self::Cache => "cache",
            Self::Proxy => "proxy",
            Self::Php => "php",
            Self::FipsOpenssl => "fips-openssl",
            Self::Iso19790Openssl => "iso19790-openssl",
            Self::FipsRustls => "fips-rustls",
            Self::Iso19790Rustls => "iso19790-rustls",
            Self::WebPhp => "web-php",
            Self::Development => "development",
            Self::LoadBalancer => "load-balancer",
            Self::Custom => "custom",
        }
    }

    fn require(self, active: bool, feature: &str, scope: &str) -> Validation {
        if active && !self.capabilities().contains(&feature) {
            let label = if feature == "proxy" {
                "reverse proxying"
            } else {
                feature
            };
            let hint = if self == Self::WebPhp && feature == "proxy" {
                "; use --profile php for the portable PHP archive"
            } else {
                ""
            };
            return Err(format!(
                "target profile does not include {label} ({scope}, profile={}){hint}",
                self.as_str()
            )
            .into());
        }
        Ok(())
    }

    fn check_tls(self, config: &Config) -> Validation {
        let tls = &config.tls;
        let required = tls.compliance_mode().required();
        let compliance_backend = match self {
            Self::FipsOpenssl | Self::Iso19790Openssl => Some((TlsBackend::Openssl, "openssl")),
            Self::FipsRustls | Self::Iso19790Rustls => Some((TlsBackend::Rustls, "rustls")),
            _ => None,
        };
        if let Some((backend, name)) = compliance_backend {
            if tls.backend != backend {
                return Err(format!(
                    "target profile {} requires [tls] backend = \"{name}\"",
                    self.as_str()
                )
                .into());
            }
            if !required {
                return Err(format!(
                    "target profile {} requires [tls.fips] required = true or [tls.iso19790] required = true",
                    self.as_str()
                ).into());
            }
        }
        let (backend, compliance) = match tls.backend {
            TlsBackend::Rustls => ("tls-rustls-backend", "tls-rustls-fips"),
            TlsBackend::Openssl => ("tls-openssl", "tls-openssl-fips"),
        };
        self.require(tls.enabled || required, backend, "tls.backend")?;
        self.require(required, compliance, "tls compliance")?;
        self.require(tls.acme.enabled, "acme", "tls.acme")?;
        Ok(())
    }

    fn scope(
        self,
        scope: &str,
        proxy: Option<&ProxyConfig>,
        web: Option<&WebConfig>,
        php: Option<&PhpConfig>,
        cache: Option<&CacheConfig>,
        compression: Option<&CompressionConfig>,
    ) -> Validation {
        self.require(web.is_some_and(WebConfig::enabled), "web", scope)?;
        self.require(php.is_some_and(PhpConfig::enabled), "php-fpm", scope)?;
        if let Some(cache) = cache {
            self.require(
                cache.enabled
                    || cache.local_static
                    || cache.memory.enabled
                    || cache.disk.enabled
                    || cache.peer_fill.enabled,
                "cache",
                scope,
            )?;
        }
        if let Some(proxy) = proxy {
            self.require(
                proxy.has_configured_upstream()
                    || proxy.auth_request.enabled
                    || proxy.mirror.enabled,
                "proxy",
                scope,
            )?;
            self.require(proxy.has_load_balancer_pool(), "load-balancer", scope)?;
            self.require(proxy.mirror.enabled, "traffic-mirror", scope)?;
            self.require(proxy.upstream_tls, "tls", scope)?;
        }
        if let Some(policy) = compression.filter(|policy| policy.enabled) {
            self.require(policy.gzip, "compression-gzip", scope)?;
            self.require(policy.zstd, "compression-zstd", scope)?;
            self.require(policy.brotli, "compression-brotli", scope)?;
        }
        Ok(())
    }
}

pub(crate) fn validate_profile_config(config: &Config, profile: ConfigTesterProfile) -> Validation {
    profile.check_tls(config)?;
    for (enabled, feature, scope) in [
        (config.cache_purger.enabled, "cache", "cache_purger"),
        (config.metrics.enabled, "metrics", "metrics"),
        (config.metrics.otlp.enabled, "metrics-otlp", "metrics.otlp"),
        (config.tracing.enabled, "otel-tracing", "tracing"),
        (config.tracing.otlp.enabled, "otel-otlp", "tracing.otlp"),
        (config.stream.enabled, "stream-proxy", "stream"),
        (config.udp.enabled, "udp-proxy", "udp"),
        (config.geoip.enabled, "geoip", "geoip"),
        (config.wasm.enabled, "wasm", "wasm"),
    ] {
        profile.require(enabled, feature, scope)?;
    }
    for plugin in &config.wasm.plugins {
        match plugin.abi {
            WasmPluginAbi::FluxheimPolicyV1 => (),
            WasmPluginAbi::ProxyWasmPreview => {
                profile.require(true, "wasm-proxy-abi", "wasm.plugins")?
            }
            WasmPluginAbi::WasiPreview => profile.require(true, "wasm-wasi", "wasm.plugins")?,
        }
    }

    // Without [proxy], deserialization supplies a default upstream. Only the
    // root router (no vhosts) can actually select that implicit upstream.
    let root_proxy = config.vhosts.is_empty() || config.proxy != ProxyConfig::default();
    profile.scope(
        "root",
        root_proxy.then_some(&config.proxy),
        Some(&config.web),
        None,
        Some(&config.cache),
        Some(&config.compression),
    )?;
    for vhost in &config.vhosts {
        profile.require(
            vhost.acme_challenge.enabled,
            "proxy",
            "vhosts.acme_challenge",
        )?;
        profile.require(vhost.tls.acme.enabled, "acme", "vhosts.tls.acme")?;
        profile.scope(
            "vhosts",
            Some(&vhost.proxy),
            Some(&vhost.web),
            Some(&vhost.php),
            Some(&vhost.cache),
            vhost.compression.as_ref(),
        )?;
        for route in &vhost.routes {
            profile.scope(
                "vhosts.routes",
                route.proxy.as_ref(),
                route.web.as_ref(),
                route.php.as_ref(),
                route.cache.as_ref(),
                route.compression.as_ref(),
            )?;
        }
    }
    Ok(())
}
