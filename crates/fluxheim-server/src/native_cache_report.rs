//! Admin-visible cache scopes are taken from the pinned router, not from
//! process-wide registries that also contain candidates and retiring requests.
use std::collections::HashMap;
use std::sync::Mutex;

use fluxheim_cache::CacheActivityStats;

use crate::native_cache_activity::CacheActivity;
use crate::native_http1_cache::{NativeDiskCache, NativeMemoryCacheState};
use crate::native_http1_proxy_memory_cache::NativeProxyMemoryCache;
use crate::native_http1_route_action::NativeHttp1RouteAction;
use crate::{NativeCacheRuntimeTotals, NativeHttp1HostRouter};

#[derive(Debug, Default)]
pub struct NativeCacheReport {
    hosts: HashMap<String, HostStats>,
}

#[derive(Debug, Default)]
struct HostStats {
    fallback: NativeCacheScopeStats,
    routes: HashMap<String, NativeCacheScopeStats>,
}

#[derive(Debug, Default)]
pub struct NativeCacheScopeStats {
    pub occupancy: NativeCacheRuntimeTotals,
    pub memory: CacheActivityStats,
    pub disk: CacheActivityStats,
}

impl NativeCacheReport {
    pub fn scope(&self, vhost: &str, route: Option<&str>) -> Option<&NativeCacheScopeStats> {
        let host = self.hosts.get(vhost)?;
        match route {
            Some(name) => host.routes.get(name),
            None => Some(&host.fallback),
        }
    }

    pub(crate) fn collect(router: &NativeHttp1HostRouter, reset: bool) -> Self {
        let mut report = Self::default();
        for proxy in router.cache_proxies() {
            // The default, exact and wildcard names can point at the same policy.
            if report.hosts.contains_key(&proxy.metrics_vhost) {
                continue;
            }
            let mut host = HostStats::default();
            if let Some(cache) = proxy.fallback.as_ref().and_then(|p| p.cache.as_ref()) {
                host.fallback.record_proxy(cache, reset);
            }
            if let Some(web) = &proxy.fallback_web {
                web.report_cache(&mut host.fallback, reset);
            }
            #[cfg(feature = "php-fpm")]
            if let Some(php) = &proxy.fallback_php {
                php.report_cache(&mut host.fallback, reset);
            }
            for route in &proxy.routes {
                let mut stats = NativeCacheScopeStats::default();
                match &route.action {
                    NativeHttp1RouteAction::Proxy(upstream) => {
                        if let Some(cache) = &upstream.cache {
                            stats.record_proxy(cache, reset);
                        }
                    }
                    NativeHttp1RouteAction::StaticWeb(web) => web.report_cache(&mut stats, reset),
                    #[cfg(feature = "php-fpm")]
                    NativeHttp1RouteAction::PhpFpm(php) => php.report_cache(&mut stats, reset),
                    #[cfg(feature = "acme")]
                    NativeHttp1RouteAction::AcmeHttp01(_) => continue,
                    NativeHttp1RouteAction::Redirect(_) => continue,
                }
                if stats.occupancy.memory_tiers != 0 || stats.occupancy.disk_tiers != 0 {
                    host.routes.insert(route.name.clone(), stats);
                }
            }
            report.hosts.insert(proxy.metrics_vhost.clone(), host);
        }
        report
    }
}

impl NativeCacheScopeStats {
    pub(crate) fn record_proxy(&mut self, cache: &NativeProxyMemoryCache, reset: bool) {
        self.record(
            &cache.activity,
            cache
                .memory_enabled()
                .then_some((cache.state.as_ref(), cache.max_bytes)),
            cache.disk.as_deref(),
            reset,
        );
    }

    pub(crate) fn record(
        &mut self,
        activity: &CacheActivity,
        memory: Option<(&Mutex<NativeMemoryCacheState>, u64)>,
        disk: Option<&NativeDiskCache>,
        reset: bool,
    ) {
        let (memory_activity, disk_activity) = activity.snapshot(disk, reset);
        if reset {
            return;
        }
        if let Some((state, max_bytes)) = memory {
            self.occupancy.add_memory(state, max_bytes);
            self.memory.accumulate(memory_activity);
        }
        if let Some(disk) = disk {
            self.occupancy.add_disk(disk.stats());
            self.disk.accumulate(disk_activity);
        }
    }
}
