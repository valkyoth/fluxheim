use crate::native_http1_cache::with_native_cache_status;
use crate::native_http1_proxy::NativeHttp1Proxy;
use crate::native_http1_proxy_metrics::record_native_proxy_outcome;
use crate::native_http1_proxy_peer_fill::native_request_is_peer_fill;
use crate::native_http1_proxy_peer_fill_auth::{
    admit_peer_request, native_peer_fill_sign_response,
};
#[cfg(any(
    feature = "compression-brotli",
    feature = "compression-gzip",
    feature = "compression-zstd"
))]
use crate::native_http1_route_compression::{Source, apply_native_response_compression};
use crate::{NativeHttp1Request, NativeHttp1Response};
use fluxheim_config::CacheConfig;

impl NativeHttp1Proxy {
    pub(crate) async fn finish_response(
        &self,
        request: &NativeHttp1Request,
        mut response: NativeHttp1Response,
        cache_status: Option<(
            &CacheConfig,
            &'static str,
            Option<&'static str>,
            Option<u64>,
        )>,
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        compression_request: Option<&NativeHttp1Request>,
    ) -> NativeHttp1Response {
        if cache_status.is_some_and(|(_, status, _, _)| status != "BYPASS")
            && let Some(conditional) =
                crate::native_http1_proxy_cache_response::conditional_response(
                    request,
                    response.status(),
                    response.headers(),
                )
        {
            response = conditional;
        }
        record_native_proxy_outcome(&self.metrics_vhost, &request.method, response.status());
        if let Some((cache, status, reason, age_secs)) = cache_status {
            response = with_native_cache_status(response, cache, status, reason, age_secs);
        }
        self.response_headers
            .apply_for_request(request, &mut response);
        response = response.with_write_policy(self.response_write_policy);
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        {
            if let Some(compression) = &self.compression
                && let Some(compression_request) = compression_request
            {
                apply_native_response_compression(
                    compression_request,
                    &mut response,
                    compression,
                    Source::proxy(self),
                )
                .await;
            }
        }
        self.response_headers
            .apply_digests_for_method(&request.method, &mut response);
        if let Some(cache) = &self.cache
            && crate::native_http1_proxy_peer_context::canonical_context(&request.headers).is_some()
        {
            crate::native_http1_proxy_peer_context::prepare_response(
                request,
                &mut response,
                &cache.config,
            );
            if let Some(auth) = cache.peer_fill_auth.as_deref() {
                native_peer_fill_sign_response(auth, request, &mut response);
            }
        }
        response
    }

    pub(crate) async fn finish_cache_fill_wait_timeout(
        &self,
        request: &NativeHttp1Request,
        cache: &CacheConfig,
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        compression_request: Option<&NativeHttp1Request>,
    ) -> NativeHttp1Response {
        self.finish_response(
            request,
            NativeHttp1Response::new(503, "Service Unavailable", b"cache fill wait timed out\n")
                .with_retry_after_secs(1)
                .close_connection(),
            Some((cache, "BYPASS", Some("lock-wait-timeout"), None)),
            #[cfg(any(
                feature = "compression-brotli",
                feature = "compression-gzip",
                feature = "compression-zstd"
            ))]
            compression_request,
        )
        .await
    }

    pub(crate) fn rejects_invalid_authenticated_peer_fill(
        &self,
        request: &NativeHttp1Request,
    ) -> bool {
        if !native_request_is_peer_fill(request) {
            return false;
        }
        let Some(cache) = &self.cache else {
            return false;
        };
        if cache.peer_fill_auth.is_none()
            && !crate::native_http1_proxy_cache_headers::native_request_cache_only_if_cached(
                request,
            )
        {
            return false;
        }
        if crate::native_http1_proxy_peer_context::canonical_context(&request.headers).is_none() {
            return true;
        }
        let Some(auth) = cache.peer_fill_auth.as_deref() else {
            return true;
        };
        !admit_peer_request(auth, request)
    }
}
