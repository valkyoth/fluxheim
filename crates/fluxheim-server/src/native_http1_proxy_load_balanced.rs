use crate::native_http1_cache::NativeMemoryCacheEntry;
use crate::native_http1_proxy::NativeHttp1Proxy;
use crate::native_http1_proxy_cache_fill::{NativeCacheFillGate, NativeCacheFillWaitBudget};
use crate::native_http1_proxy_cache_headers::{
    cache_origin_request, native_request_cache_only_if_cached,
};
use crate::native_http1_proxy_cache_policy::native_cache_stale_event_for_error;
use crate::native_http1_proxy_cache_response::native_cached_hit_response;
use crate::native_http1_proxy_error_page::{
    native_error_page_response, native_proxy_status_reason,
};
#[cfg(feature = "wasm")]
use crate::native_http1_proxy_memory_cache::NativeProxyCacheKeyComponent;
use crate::native_http1_proxy_memory_cache::{
    NativeCacheFillWaitResult, NativePeerFillDecision, NativeProxyCacheLookup,
    NativeProxyMemoryCache,
};
use crate::native_http1_proxy_request::native_proxy_error_is_timeout;
use crate::native_http1_response_metadata::native_proxy_status_error;
#[cfg(feature = "wasm")]
use crate::native_http1_route_wasm::{
    NativeWasmCacheLookupContext, NativeWasmCacheLookupOutcome, NativeWasmCacheStoreContext,
    NativeWasmCacheStoreOutcome, NativeWasmHooks, status_reason,
};
use crate::{NativeHttp1Request, NativeHttp1Response};
use fluxheim_cache::CacheStaleEvent;
use fluxheim_config::CacheConfig;

impl NativeHttp1Proxy {
    pub(crate) async fn handle_load_balanced(
        &self,
        mut request: NativeHttp1Request,
        #[cfg(feature = "wasm")] wasm_hooks: Option<&NativeWasmHooks>,
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        compression_request: Option<&NativeHttp1Request>,
    ) -> NativeHttp1Response {
        let Some(load_balancer) = &self.load_balancer else {
            return NativeHttp1Response::new(502, "Bad Gateway", b"bad gateway\n")
                .close_connection();
        };
        let client_ip = request
            .effective_client_addr
            .or(request.peer_addr)
            .map(|address| address.ip());
        let mut proxy_cache_fill = None::<(
            NativeProxyMemoryCache,
            String,
            &'static str,
            Option<&'static str>,
            Option<NativeMemoryCacheEntry>,
        )>;
        let mut proxy_cache_status = None::<(
            &CacheConfig,
            &'static str,
            Option<&'static str>,
            Option<u64>,
        )>;
        #[cfg(feature = "wasm")]
        let mut wasm_cache_key_components = Vec::<NativeProxyCacheKeyComponent>::new();
        if let Some(cache) = &self.cache {
            #[cfg(feature = "wasm")]
            if let Some(hooks) = wasm_hooks {
                let decision = hooks
                    .cache_lookup_decision(NativeWasmCacheLookupContext::from_request(&request))
                    .await;
                wasm_cache_key_components = decision.key_components;
                match decision.outcome {
                    NativeWasmCacheLookupOutcome::Continue => {}
                    NativeWasmCacheLookupOutcome::Pass(reason) => {
                        cache.record_policy_activity("pass");
                        proxy_cache_status = Some((&cache.config, "BYPASS", Some(reason), None));
                    }
                    NativeWasmCacheLookupOutcome::Bypass(reason) => {
                        cache.record_policy_activity("bypass");
                        proxy_cache_status = Some((&cache.config, "BYPASS", Some(reason), None));
                    }
                    NativeWasmCacheLookupOutcome::Deny { status, reason } => {
                        let response = NativeHttp1Response::new(
                            status,
                            status_reason(status),
                            format!("{reason}\n").into_bytes(),
                        )
                        .close_connection();
                        return self
                            .finish_response(
                                &request,
                                response,
                                Some((&cache.config, "BYPASS", Some("wasm-deny"), None)),
                                #[cfg(any(
                                    feature = "compression-brotli",
                                    feature = "compression-gzip",
                                    feature = "compression-zstd"
                                ))]
                                compression_request,
                            )
                            .await;
                    }
                }
            }
            if proxy_cache_status.is_none() && !native_request_cache_only_if_cached(&request) {
                match cache
                    .slice_response(
                        &request,
                        self,
                        #[cfg(feature = "wasm")]
                        &wasm_cache_key_components,
                    )
                    .await
                {
                    Ok(Some(slice)) => {
                        return self
                            .finish_response(
                                &request,
                                slice.response,
                                Some((
                                    &cache.config,
                                    if slice.filled { "MISS" } else { "HIT" },
                                    Some(if slice.filled { "slice-fill" } else { "slice" }),
                                    None,
                                )),
                                #[cfg(any(
                                    feature = "compression-brotli",
                                    feature = "compression-gzip",
                                    feature = "compression-zstd"
                                ))]
                                compression_request,
                            )
                            .await;
                    }
                    Ok(None) => {}
                    Err(reason) => {
                        cache.record_policy_activity("error");
                        return self
                            .finish_response(
                                &request,
                                NativeHttp1Response::new(
                                    503,
                                    "Service Unavailable",
                                    b"slice cache unavailable\n",
                                )
                                .with_retry_after_secs(1)
                                .close_connection(),
                                Some((&cache.config, "BYPASS", Some(reason), None)),
                                #[cfg(any(
                                    feature = "compression-brotli",
                                    feature = "compression-gzip",
                                    feature = "compression-zstd"
                                ))]
                                compression_request,
                            )
                            .await;
                    }
                }
            }
            if proxy_cache_status.is_none() {
                match cache
                    .lookup_with_key_components(
                        &request,
                        #[cfg(feature = "wasm")]
                        &wasm_cache_key_components,
                        #[cfg(not(feature = "wasm"))]
                        &[],
                    )
                    .await
                {
                    NativeProxyCacheLookup::Hit { entry, range } => {
                        let response = native_cached_hit_response(&entry, &request, range);
                        return self
                            .finish_response(
                                &request,
                                response,
                                Some((&cache.config, "HIT", None, Some(entry.age_secs()))),
                                #[cfg(any(
                                    feature = "compression-brotli",
                                    feature = "compression-gzip",
                                    feature = "compression-zstd"
                                ))]
                                compression_request,
                            )
                            .await;
                    }
                    NativeProxyCacheLookup::StaleWhileRevalidate { key, entry } => {
                        cache.record_policy_activity("stale");
                        if !native_request_cache_only_if_cached(&request) {
                            self.spawn_cache_revalidation(
                                cache.clone(),
                                key,
                                request.metadata_snapshot(),
                                entry.clone(),
                            );
                        }
                        return self
                            .finish_response(
                                &request,
                                entry.to_response(),
                                Some((
                                    &cache.config,
                                    "STALE-UPDATING",
                                    Some("stale-while-revalidate"),
                                    Some(entry.age_secs()),
                                )),
                                #[cfg(any(
                                    feature = "compression-brotli",
                                    feature = "compression-gzip",
                                    feature = "compression-zstd"
                                ))]
                                compression_request,
                            )
                            .await;
                    }
                    NativeProxyCacheLookup::Miss {
                        key,
                        status,
                        reason,
                    } => {
                        if status == "REVALIDATED" {
                            cache.record_policy_activity("revalidate");
                        }
                        proxy_cache_fill = Some((cache.clone(), key, status, reason, None));
                    }
                    NativeProxyCacheLookup::Revalidate { key, entry } => {
                        cache.record_policy_activity("revalidate");
                        proxy_cache_fill = Some((cache.clone(), key, "EXPIRED", None, Some(entry)));
                    }
                    NativeProxyCacheLookup::Bypass(reason) => {
                        cache.record_policy_activity("bypass");
                        proxy_cache_status = Some((&cache.config, "BYPASS", Some(reason), None));
                    }
                    NativeProxyCacheLookup::Unavailable(reason) => {
                        cache.record_policy_activity("error");
                        let response = NativeHttp1Response::new(
                            503,
                            "Service Unavailable",
                            b"cache temporarily unavailable\n",
                        )
                        .close_connection();
                        return self
                            .finish_response(
                                &request,
                                response,
                                Some((&cache.config, "BYPASS", Some(reason), None)),
                                #[cfg(any(
                                    feature = "compression-brotli",
                                    feature = "compression-gzip",
                                    feature = "compression-zstd"
                                ))]
                                compression_request,
                            )
                            .await;
                    }
                }
            }
            if native_request_cache_only_if_cached(&request) {
                let response = NativeHttp1Response::new(504, "Gateway Timeout", b"cache miss\n")
                    .close_connection();
                return self
                    .finish_response(
                        &request,
                        response,
                        Some((&cache.config, "MISS", Some("only-if-cached-miss"), None)),
                        #[cfg(any(
                            feature = "compression-brotli",
                            feature = "compression-gzip",
                            feature = "compression-zstd"
                        ))]
                        compression_request,
                    )
                    .await;
            }
        }
        if let Some((cache, key, _, _, _)) = proxy_cache_fill.as_ref() {
            match cache.peer_fill(key, &request).await {
                NativePeerFillDecision::Skip => {}
                NativePeerFillDecision::Hit(response) => {
                    return self
                        .finish_response(
                            &request,
                            *response,
                            Some((&cache.config, "PEER-HIT", None, None)),
                            #[cfg(any(
                                feature = "compression-brotli",
                                feature = "compression-gzip",
                                feature = "compression-zstd"
                            ))]
                            compression_request,
                        )
                        .await;
                }
                NativePeerFillDecision::FailClosed(reason) => {
                    let response =
                        NativeHttp1Response::new(504, "Gateway Timeout", b"cache miss\n")
                            .close_connection();
                    return self
                        .finish_response(
                            &request,
                            response,
                            Some((&cache.config, "MISS", Some(reason), None)),
                            #[cfg(any(
                                feature = "compression-brotli",
                                feature = "compression-gzip",
                                feature = "compression-zstd"
                            ))]
                            compression_request,
                        )
                        .await;
                }
            }
        }
        let _cache_fill_permit = if let Some((cache, key, _, _, _)) = proxy_cache_fill.as_ref() {
            let mut wait_budget = NativeCacheFillWaitBudget::new();
            loop {
                match cache.cache_fill_gate(key) {
                    NativeCacheFillGate::Disabled => break None,
                    NativeCacheFillGate::Writer(permit) => break Some(permit),
                    NativeCacheFillGate::Waiter(waiter) => {
                        match cache
                            .wait_for_cache_fill(waiter, &mut wait_budget, key, &request)
                            .await
                        {
                            Ok(NativeCacheFillWaitResult::Hit(entry)) => {
                                return self
                                    .finish_response(
                                        &request,
                                        entry.to_response(),
                                        Some((&cache.config, "HIT", None, Some(entry.age_secs()))),
                                        #[cfg(any(
                                            feature = "compression-brotli",
                                            feature = "compression-gzip",
                                            feature = "compression-zstd"
                                        ))]
                                        compression_request,
                                    )
                                    .await;
                            }
                            Ok(NativeCacheFillWaitResult::Miss) => {}
                            Ok(NativeCacheFillWaitResult::TimedOut) => {
                                cache.record_policy_activity("error");
                                return self
                                    .finish_cache_fill_wait_timeout(
                                        &request,
                                        &cache.config,
                                        #[cfg(any(
                                            feature = "compression-brotli",
                                            feature = "compression-gzip",
                                            feature = "compression-zstd"
                                        ))]
                                        compression_request,
                                    )
                                    .await;
                            }
                            Err(error) => {
                                cache.record_policy_activity("error");
                                let response = NativeHttp1Response::new(
                                    503,
                                    "Service Unavailable",
                                    b"cache temporarily unavailable\n",
                                )
                                .close_connection();
                                return self
                                    .finish_response(
                                        &request,
                                        response,
                                        Some((&cache.config, "BYPASS", Some(error.reason()), None)),
                                        #[cfg(any(
                                            feature = "compression-brotli",
                                            feature = "compression-gzip",
                                            feature = "compression-zstd"
                                        ))]
                                        compression_request,
                                    )
                                    .await;
                            }
                        }
                    }
                }
            }
        } else {
            None
        };
        let _origin_fill_permit = if let Some((cache, _, _, _, _)) = proxy_cache_fill.as_ref() {
            match cache.acquire_origin_fill_permit() {
                Some(permit) => permit,
                None => {
                    let response = NativeHttp1Response::new(
                        503,
                        "Service Unavailable",
                        b"cache origin fill budget exhausted\n",
                    )
                    .close_connection();
                    return self
                        .finish_response(
                            &request,
                            response,
                            Some((&cache.config, "BYPASS", Some("origin-protected"), None)),
                            #[cfg(any(
                                feature = "compression-brotli",
                                feature = "compression-gzip",
                                feature = "compression-zstd"
                            ))]
                            compression_request,
                        )
                        .await;
                }
            }
        } else {
            None
        };
        let last_error = {
            let Some(selected) = load_balancer.select_or_wait(&request, client_ip).await else {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::AdmissionRejected,
                );
                let status = load_balancer.all_down_status();
                if let Some((cache, key, _, _, _)) = proxy_cache_fill.as_ref()
                    && let Some(stale) = cache
                        .get_stale(
                            key,
                            &request,
                            CacheStaleEvent::UpstreamError(
                                fluxheim_config::CacheStaleErrorKind::Connect,
                            ),
                        )
                        .await
                {
                    cache.record_policy_activity("stale");
                    return self
                        .finish_response(
                            &request,
                            stale.to_response(),
                            Some((
                                &cache.config,
                                "STALE",
                                Some("upstream-error"),
                                Some(stale.age_secs()),
                            )),
                            #[cfg(any(
                                feature = "compression-brotli",
                                feature = "compression-gzip",
                                feature = "compression-zstd"
                            ))]
                            compression_request,
                        )
                        .await;
                }
                let error_response = native_error_page_response(
                    &self.error_pages,
                    self.response_write_policy,
                    &request,
                    status,
                )
                .await
                .unwrap_or_else(|| {
                    NativeHttp1Response::new(
                        status,
                        native_proxy_status_reason(status),
                        b"service unavailable\n",
                    )
                    .close_connection()
                });
                return self
                    .finish_response(
                        &request,
                        error_response,
                        proxy_cache_status,
                        #[cfg(any(
                            feature = "compression-brotli",
                            feature = "compression-gzip",
                            feature = "compression-zstd"
                        ))]
                        compression_request,
                    )
                    .await;
            };
            let mut probe = proxy_cache_fill
                .as_ref()
                .and_then(|(_, _, _, _, stale)| cache_origin_request(&request, stale.as_ref()));
            let outbound = probe.as_mut().unwrap_or(&mut request);
            let (selected, result) = self.send_load_balanced(outbound, selected, None).await;
            let managed_affinity_cookie = selected
                .managed_affinity_cookie()
                .map(|cookie| cookie.header_value.clone());
            match result {
                Ok(mut response) => {
                    let mut cache_status = proxy_cache_status;
                    if let Some((cache, key, status, reason, stale)) = proxy_cache_fill.as_ref() {
                        let revalidated = if response.status() == 304 && probe.is_some() {
                            match cache
                                .refresh_or_refetch(
                                    key,
                                    &request,
                                    stale.as_ref(),
                                    &mut response,
                                    || self.retry_transport(&selected, None),
                                )
                                .await
                            {
                                Ok(entry) => entry,
                                Err(error) => return self.response_headers.rejection(*error),
                            }
                        } else {
                            None
                        };
                        if let Some(stale) = cache
                            .get_stale(
                                key,
                                &request,
                                CacheStaleEvent::UpstreamHttpStatus(response.status()),
                            )
                            .await
                        {
                            cache.record_policy_activity("stale");
                            return self
                                .finish_response(
                                    &request,
                                    stale.to_response(),
                                    Some((
                                        &cache.config,
                                        "STALE",
                                        Some("upstream-status"),
                                        Some(stale.age_secs()),
                                    )),
                                    #[cfg(any(
                                        feature = "compression-brotli",
                                        feature = "compression-gzip",
                                        feature = "compression-zstd"
                                    ))]
                                    compression_request,
                                )
                                .await;
                        }
                        if let Some(revalidated) = revalidated {
                            return self
                                .finish_response(
                                    &request,
                                    revalidated.to_response(),
                                    Some((
                                        &cache.config,
                                        "REVALIDATED",
                                        None,
                                        Some(revalidated.age_secs()),
                                    )),
                                    #[cfg(any(
                                        feature = "compression-brotli",
                                        feature = "compression-gzip",
                                        feature = "compression-zstd"
                                    ))]
                                    compression_request,
                                )
                                .await;
                        }
                        #[cfg(feature = "wasm")]
                        let store_result = if let Some(hooks) = wasm_hooks {
                            let decision = hooks
                                .cache_store_decision(
                                    NativeWasmCacheStoreContext::from_request_response(
                                        &request, &response,
                                    ),
                                )
                                .await;
                            match decision.outcome {
                                NativeWasmCacheStoreOutcome::Continue => {
                                    if *status == "REVALIDATED" {
                                        cache
                                            .store_revalidated_with_metadata(
                                                key,
                                                &request,
                                                &response,
                                                decision.metadata,
                                            )
                                            .await
                                    } else {
                                        cache
                                            .store_with_metadata(
                                                key,
                                                &request,
                                                &response,
                                                decision.metadata,
                                            )
                                            .await
                                    }
                                }
                                NativeWasmCacheStoreOutcome::Skip(reason) => Err(reason),
                                NativeWasmCacheStoreOutcome::Deny { status, reason } => {
                                    let denied = NativeHttp1Response::new(
                                        status,
                                        status_reason(status),
                                        format!("{reason}\n").into_bytes(),
                                    )
                                    .close_connection();
                                    return self
                                        .finish_response(
                                            &request,
                                            denied,
                                            Some((
                                                &cache.config,
                                                "BYPASS",
                                                Some("wasm-store-deny"),
                                                None,
                                            )),
                                            #[cfg(any(
                                                feature = "compression-brotli",
                                                feature = "compression-gzip",
                                                feature = "compression-zstd"
                                            ))]
                                            compression_request,
                                        )
                                        .await;
                                }
                            }
                        } else if *status == "REVALIDATED" {
                            cache.store_revalidated(key, &request, &response).await
                        } else {
                            cache.store(key, &request, &response).await
                        };
                        #[cfg(not(feature = "wasm"))]
                        let store_result = if *status == "REVALIDATED" {
                            cache.store_revalidated(key, &request, &response).await
                        } else {
                            cache.store(key, &request, &response).await
                        };
                        if store_result.is_err()
                            && probe.is_some()
                            && let Some(conditional) =
                                crate::native_http1_proxy_cache_response::conditional_response(
                                    &request,
                                    response.status(),
                                    response.headers(),
                                )
                        {
                            response = conditional;
                        }
                        cache_status = Some(match store_result {
                            Ok(()) => (&cache.config, *status, *reason, None),
                            Err(reason) => (&cache.config, "BYPASS", Some(reason), None),
                        });
                    }
                    if (200..400).contains(&response.status())
                        && let Some(cookie) = managed_affinity_cookie
                    {
                        response.push_header("set-cookie", cookie);
                    }
                    return self
                        .finish_response(
                            &request,
                            response,
                            cache_status,
                            #[cfg(any(
                                feature = "compression-brotli",
                                feature = "compression-gzip",
                                feature = "compression-zstd"
                            ))]
                            compression_request,
                        )
                        .await;
                }
                Err(error) if error.is_local_overload() => {
                    return self.response_headers.rejection(
                        NativeHttp1Response::new(
                            503,
                            "Service Unavailable",
                            b"response capacity unavailable\n",
                        )
                        .with_retry_after_secs(1)
                        .close_connection(),
                    );
                }
                Err(error) => {
                    log::debug!(
                        target: "fluxheim::native_http1",
                        "native load-balanced upstream attempt failed: {error:?}"
                    );
                    Some(error)
                }
            }
        };
        let status = if last_error
            .as_ref()
            .is_some_and(native_proxy_error_is_timeout)
        {
            504
        } else {
            502
        };
        if let (Some((cache, key, _, _, _)), Some(error)) =
            (proxy_cache_fill.as_ref(), last_error.as_ref())
            && let Some(stale) = cache
                .get_stale(key, &request, native_cache_stale_event_for_error(error))
                .await
        {
            cache.record_policy_activity("stale");
            return self
                .finish_response(
                    &request,
                    stale.to_response(),
                    Some((
                        &cache.config,
                        "STALE",
                        Some("upstream-error"),
                        Some(stale.age_secs()),
                    )),
                    #[cfg(any(
                        feature = "compression-brotli",
                        feature = "compression-gzip",
                        feature = "compression-zstd"
                    ))]
                    compression_request,
                )
                .await;
        }
        let mut error_response = native_error_page_response(
            &self.error_pages,
            self.response_write_policy,
            &request,
            status,
        )
        .await
        .unwrap_or_else(|| {
            if status == 504 {
                NativeHttp1Response::new(504, "Gateway Timeout", b"gateway timeout\n")
                    .close_connection()
            } else {
                NativeHttp1Response::new(502, "Bad Gateway", b"bad gateway\n").close_connection()
            }
        });
        if let Some(error) = last_error.as_ref() {
            error_response =
                error_response.with_proxy_status_error(native_proxy_status_error(error));
        }
        self.finish_response(
            &request,
            error_response,
            proxy_cache_status,
            #[cfg(any(
                feature = "compression-brotli",
                feature = "compression-gzip",
                feature = "compression-zstd"
            ))]
            compression_request,
        )
        .await
    }
}
