//! Per-request logging selections. The configuration is pinned to the request's generation.
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use fluxheim_config::AccessLoggingConfig;
use fluxheim_observability::event::AccessContext;

use super::CURRENT;
use crate::native_http1_route_matcher::NativeHttp1RouteMatcher;
use crate::native_http1_route_proxy::NativeHttp1RouteProxyRoute;

pub(super) struct AccessLog {
    config: Arc<AccessLoggingConfig>,
    fields: Mutex<AccessContext>,
}

impl AccessLog {
    pub(super) fn new(config: &Arc<AccessLoggingConfig>) -> Option<Box<Self>> {
        (config.enabled && config.include_context && !cfg!(feature = "privacy-mode")).then(|| {
            Box::new(Self {
                config: Arc::clone(config),
                fields: Mutex::default(),
            })
        })
    }

    pub(super) fn cache(&self, phase: &str) {
        if self.config.include_cache_phase
            && let Ok(mut fields) = self.fields.lock()
        {
            fields.set_cache_phase(phase);
        }
    }

    pub(super) fn snapshot(&self) -> Option<AccessContext> {
        self.fields.lock().ok().map(|fields| fields.clone())
    }
}

fn update(f: impl FnOnce(&AccessLoggingConfig, &mut AccessContext)) {
    let _ = CURRENT.try_with(|request| {
        if let Some(log) = &request.access
            && let Ok(mut fields) = log.fields.lock()
        {
            f(&log.config, &mut fields);
        }
    });
}

pub(crate) fn selection(vhost: &str, route: Option<&NativeHttp1RouteProxyRoute>, path: &str) {
    #[cfg(feature = "otel-otlp")]
    super::fields::selection(vhost, route.map(|route| route.name.as_str()));
    update(|config, fields| {
        if config.include_host {
            fields.set_vhost(vhost);
        }
        if config.include_route
            && let Some(route) = route
        {
            fields.set_route(&route.name);
        }
        if config.include_path {
            let pattern = match route.map(|route| &route.matcher) {
                Some(
                    NativeHttp1RouteMatcher::Exact(path) | NativeHttp1RouteMatcher::Prefix(path),
                ) => path,
                Some(NativeHttp1RouteMatcher::Regex(_)) => "regex",
                Some(NativeHttp1RouteMatcher::Fallback) | None => "fallback",
            };
            fields.set_path_pattern(pattern);
            if config.log_request_path {
                fields.set_request_path(path);
            }
        }
    });
}

pub(crate) fn client(ip: Option<IpAddr>) {
    update(|config, fields| {
        if config.include_client_ip
            && let Some(ip) = ip
        {
            fields.set_client(ip, config.log_client_ip);
        }
    });
}

#[cfg(feature = "load-balancer")]
pub(crate) fn upstream(alias: Option<&str>) {
    update(|config, fields| {
        if config.include_upstream {
            fields.set_upstream_alias(alias);
        }
    });
}
