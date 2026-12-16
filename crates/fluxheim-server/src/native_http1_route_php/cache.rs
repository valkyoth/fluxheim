use std::sync::Arc;
use std::time::Duration;

use fluxheim_cache::{
    CacheRequestView, ResponseFreshness, request_cache_bypass_reason,
    response_cache_control_freshness,
};
use fluxheim_config::{CacheConfig, PhpConfig};
use sha2::{Digest, Sha256};

use super::{NativePhpFpmRoute, NativePhpRequestPlan, native_php_request_host};
use crate::native_http1_cache::{
    NativeMemoryCacheEntry, native_response_header_map, with_native_cache_status,
};
use crate::native_http1_proxy_cache_fill::{NativeCacheFillGate, NativeCacheFillWaitBudget};
use crate::native_http1_proxy_cache_headers::native_request_cache_only_if_cached;
use crate::native_http1_proxy_memory_cache::{
    NativeCacheFillWaitResult, NativeProxyCacheLookup, NativeProxyCacheStoreMetadata,
    NativeProxyMemoryCache,
};
use crate::response_retention::acquire_static_response_retention;
use crate::{NativeHttp1ProxyConfigError, NativeHttp1Request, NativeHttp1Response};

// This field exists only in an internal metadata snapshot, never on the wire.
const CONTEXT: &str = "x-fluxheim-fastcgi-context";

pub(super) fn page_cache(
    policy: Option<&CacheConfig>,
    php: &PhpConfig,
    vhost: &str,
    route: Option<&str>,
    identity: Option<&[u8; 32]>,
) -> Result<Option<Arc<NativeProxyMemoryCache>>, NativeHttp1ProxyConfigError> {
    let Some(policy) = policy.filter(|c| c.enabled && c.fastcgi) else {
        return Ok(None);
    };
    policy
        .validate_fastcgi(Some(php))
        .map_err(|_| NativeHttp1ProxyConfigError::CachePolicy)?;
    let mut scoped = match identity {
        Some(id) => crate::native_representation_cache_config(policy, id, vhost, route),
        None if policy.disk.enabled => return Err(NativeHttp1ProxyConfigError::CachePolicy),
        None => policy.clone(),
    };
    scoped.apply_preset_defaults();
    scoped.vary_request_headers.push(CONTEXT.to_owned());
    let cache = NativeProxyMemoryCache::try_from_config_with_metrics(&scoped, vhost, route)?
        .ok_or(NativeHttp1ProxyConfigError::CachePolicy)?;
    Ok(Some(Arc::new(cache)))
}

fn bypass(request: &NativeHttp1Request, config: &CacheConfig) -> Option<&'static str> {
    if request.method != "GET" {
        return Some("method");
    }
    if request.query().is_some() {
        return Some("request-query");
    }
    if !fluxheim_cache::plain_page_path(request.path()) {
        return Some("request-path");
    }
    if request.body.received_len() != 0
        || !request.trailers.is_empty()
        || request.tls_identity.is_some()
    {
        return Some("request-context");
    }
    if request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .count()
        != 1
        || native_php_request_host(request).is_none_or(str::is_empty)
    {
        return Some("request-host");
    }
    if request.contains_header("cookie") {
        return Some("request-cookie");
    }
    // Checked before policy changes and again on the final FastCGI input.
    if request.headers.iter().any(|(name, _)| {
        !matches!(
            name.to_ascii_lowercase().as_str(),
            "host"
                | "accept"
                | "accept-encoding"
                | "accept-language"
                | "user-agent"
                | "connection"
                | "content-length"
                | "cache-control"
                | "forwarded"
                | "x-forwarded-host"
                | "x-forwarded-proto"
                | "x-forwarded-for"
                | "x-real-ip"
                | "x-request-id"
                | "x-correlation-id"
                | "traceparent"
                | "tracestate"
        )
    }) {
        return Some("request-header");
    }
    if request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cache-control")
            && value
                .split(',')
                .any(|v| !v.trim().eq_ignore_ascii_case("only-if-cached"))
    }) {
        return Some("request-cache-control");
    }
    request_cache_bypass_reason(request, config)
}

fn lookup_request(
    request: &NativeHttp1Request,
    public_path: &str,
    plan: &NativePhpRequestPlan,
) -> NativeHttp1Request {
    let mut snapshot = request.metadata_snapshot();
    let mut hash = Sha256::new();
    hash.update(b"fluxheim-fastcgi-context-v3\0");
    hash.update([u8::from(request.downstream_tls)]);
    for value in [
        native_php_request_host(request).unwrap_or_default(),
        &request.target,
        &plan.script_filename,
        &plan.script_name,
        &plan.path_info,
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    // Bind all remaining application inputs, including repeated values and
    // their order. The only allowed cache-control is a lookup-only directive.
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case("cache-control") {
            for field in [name, value] {
                hash.update((field.len() as u64).to_be_bytes());
                hash.update(field.as_bytes());
            }
        }
    }
    snapshot.target = public_path.to_owned();
    snapshot.headers.push((
        CONTEXT.to_owned(),
        hash.finalize().iter().map(|b| format!("{b:02x}")).collect(),
    ));
    snapshot
}

impl NativePhpFpmRoute {
    pub(crate) fn report_cache(&self, stats: &mut crate::NativeCacheScopeStats, reset: bool) {
        if let Some(cache) = self.cache.as_deref() {
            stats.record_proxy(cache, reset);
        }
    }

    pub(crate) fn preserve_cache_bypass(&self, request: &mut NativeHttp1Request) {
        if let Some(cache) = &self.cache {
            request.body.php_cache_bypass = bypass(request, &cache.config);
        }
    }

    pub(super) async fn cached(
        &self,
        cache: &NativeProxyMemoryCache,
        request: &mut NativeHttp1Request,
        public_url: (&str, Option<&str>),
        plan: &mut NativePhpRequestPlan,
    ) -> NativeHttp1Response {
        let only_cached = native_request_cache_only_if_cached(request);
        let reason = request
            .body
            .php_cache_bypass
            .or_else(|| (!plan.path_info.is_empty()).then_some("php-path-info"))
            .or_else(|| public_url.1.map(|_| "request-query"))
            .or_else(|| bypass(request, &cache.config));
        if let Some(reason) = reason {
            return self
                .uncached(cache, request, plan, reason, only_cached)
                .await;
        }
        // A public fill must not depend on the caller's network or browser.
        // Both views already exist: sanitize the lookup AND the FastCGI input.
        let vary_agent = cache
            .config
            .vary_request_headers
            .iter()
            .any(|name| name.eq_ignore_ascii_case("user-agent"));
        request.headers.retain(|(field, _)| {
            (vary_agent || !field.eq_ignore_ascii_case("user-agent"))
                && !matches!(
                    field.to_ascii_lowercase().as_str(),
                    "x-request-id"
                        | "x-correlation-id"
                        | "traceparent"
                        | "tracestate"
                        | "forwarded"
                        | "x-forwarded-for"
                        | "x-real-ip"
                )
        });
        plan.params.retain(|(field, _)| {
            (vary_agent || field != "HTTP_USER_AGENT")
                && !matches!(
                    field.as_str(),
                    "REMOTE_ADDR"
                        | "REMOTE_PORT"
                        | "HTTP_FORWARDED"
                        | "HTTP_X_FORWARDED_FOR"
                        | "HTTP_X_REAL_IP"
                        | "HTTP_X_REQUEST_ID"
                        | "HTTP_X_CORRELATION_ID"
                        | "HTTP_TRACEPARENT"
                        | "HTTP_TRACESTATE"
                )
        });
        let snapshot = lookup_request(request, public_url.0, plan);
        let key = match cache.lookup_with_key_components(&snapshot, &[]).await {
            NativeProxyCacheLookup::Hit { entry, .. } => return hit(cache, entry).await,
            _ if only_cached => return not_cached(cache),
            NativeProxyCacheLookup::Bypass(reason) => {
                return self.uncached(cache, request, plan, reason, false).await;
            }
            NativeProxyCacheLookup::Unavailable(reason) => return busy(cache, reason),
            NativeProxyCacheLookup::Miss { key, .. }
            | NativeProxyCacheLookup::Revalidate { key, .. }
            | NativeProxyCacheLookup::StaleWhileRevalidate { key, .. } => key,
        };
        let mut budget = NativeCacheFillWaitBudget::new();
        let _fill = loop {
            match cache.cache_fill_gate(&key) {
                NativeCacheFillGate::Disabled => break None,
                NativeCacheFillGate::Writer(permit) => break Some(permit),
                NativeCacheFillGate::Waiter(waiter) => {
                    match cache
                        .wait_for_cache_fill(waiter, &mut budget, &key, &snapshot)
                        .await
                    {
                        Ok(NativeCacheFillWaitResult::Hit(entry)) => {
                            return hit(cache, entry).await;
                        }
                        Ok(NativeCacheFillWaitResult::Miss) => continue,
                        Ok(NativeCacheFillWaitResult::TimedOut) => {
                            return busy(cache, "lock-timeout");
                        }
                        Err(error) => return busy(cache, error.reason()),
                    }
                }
            }
        };
        let Some(_origin) = cache.acquire_origin_fill_permit() else {
            return busy(cache, "origin-protected");
        };
        let (response, can_store) = self.execute(request, plan).await;
        let stored = match page_ttl(cache, &response, can_store) {
            Ok(ttl) => {
                cache
                    .store_with_metadata(
                        &key,
                        &snapshot,
                        &response,
                        NativeProxyCacheStoreMetadata {
                            ttl_override: Some(ttl),
                            ..Default::default()
                        },
                    )
                    .await
            }
            Err(reason) => Err(reason),
        };
        match stored {
            Ok(()) => decorate(response, cache, "MISS", None, None),
            Err(reason) => decorate(response, cache, "BYPASS", Some(reason), None),
        }
    }

    async fn uncached(
        &self,
        cache: &NativeProxyMemoryCache,
        request: &mut NativeHttp1Request,
        plan: &NativePhpRequestPlan,
        reason: &'static str,
        only_cached: bool,
    ) -> NativeHttp1Response {
        if only_cached {
            return not_cached(cache);
        }
        let response = self.execute(request, plan).await.0;
        decorate(response, cache, "BYPASS", Some(reason), None)
    }
}

fn page_ttl(
    cache: &NativeProxyMemoryCache,
    response: &NativeHttp1Response,
    can_store: bool,
) -> Result<Duration, &'static str> {
    if !can_store || response.status() != 200 || response.body().is_empty() {
        return Err("php-response");
    }
    let headers = native_response_header_map(response);
    if [
        "pragma",
        "expires",
        "age",
        "content-range",
        "location",
        "www-authenticate",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
        || headers.get_all("content-type").iter().count() != 1
    {
        return Err("response-header");
    }
    let limit = *cache.config.status_ttls.get(&200).ok_or("ttl-missing")?;
    let seconds = match response_cache_control_freshness(&headers) {
        ResponseFreshness::Invalid => return Err("ttl-invalid"),
        ResponseFreshness::Seconds(ttl) => ttl.min(limit),
        ResponseFreshness::Absent => limit,
    };
    Ok(Duration::from_secs(u64::from(seconds)))
}

async fn hit(cache: &NativeProxyMemoryCache, entry: NativeMemoryCacheEntry) -> NativeHttp1Response {
    let Ok(retention) = acquire_static_response_retention(entry.body.len()).await else {
        return busy(cache, "response-capacity");
    };
    decorate(
        entry.to_response().with_retention(retention),
        cache,
        "HIT",
        None,
        Some(entry.age_secs()),
    )
}

fn busy(cache: &NativeProxyMemoryCache, reason: &'static str) -> NativeHttp1Response {
    decorate(
        NativeHttp1Response::new(503, "Service Unavailable", Vec::new()).with_retry_after_secs(1),
        cache,
        "BYPASS",
        Some(reason),
        None,
    )
}

fn not_cached(cache: &NativeProxyMemoryCache) -> NativeHttp1Response {
    decorate(
        NativeHttp1Response::new(504, "Gateway Timeout", Vec::new()),
        cache,
        "MISS",
        Some("only-if-cached-miss"),
        None,
    )
}

fn decorate(
    mut response: NativeHttp1Response,
    cache: &NativeProxyMemoryCache,
    status: &'static str,
    reason: Option<&'static str>,
    age: Option<u64>,
) -> NativeHttp1Response {
    let config = &cache.config;
    for name in config
        .hide_response_headers
        .iter()
        .chain(&config.status_header)
        .chain(&config.status_reason_header)
    {
        response.remove_header(name);
    }
    with_native_cache_status(response, config, status, reason, age)
}

#[cfg(test)]
mod tests {
    use super::super::metrics_tests::request;
    use super::*;

    #[test]
    fn php_execution_identity_is_internal_and_isolates_scheme_target_and_script() {
        let mut req = request("GET");
        let mut plan = NativePhpRequestPlan {
            script_filename: "/public/index.php".into(),
            script_name: "/index.php".into(),
            path_info: String::new(),
            path_translated: None,
            params: Vec::new(),
            dropped_custom_params: Vec::new(),
        };
        let identity = |req: &NativeHttp1Request, plan: &NativePhpRequestPlan| {
            let metadata = lookup_request(req, "/page", plan);
            assert_eq!(metadata.target, "/page");
            assert!(!req.contains_header(CONTEXT));
            let (field, digest) = metadata.headers.last().unwrap();
            assert_eq!(field, CONTEXT);
            assert_eq!(digest.len(), 64);
            digest.clone()
        };
        let base = identity(&req, &plan);
        req.downstream_tls = true;
        assert_ne!(base, identity(&req, &plan));
        req.downstream_tls = false;
        req.target = "/rewrite".into();
        assert_ne!(base, identity(&req, &plan));
        req.target = "/index.php".into();
        assert_eq!(base, identity(&req, &plan));
        plan.script_filename = "/other/index.php".into();
        assert_ne!(base, identity(&req, &plan));
    }
}
