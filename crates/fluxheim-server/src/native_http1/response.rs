use std::sync::Arc;
use std::time::Duration;

use crate::native_http1_response_metadata::{NativeCacheStatus, NativeProxyStatusError};
use crate::response_retention::NativeResponseRetention;

mod write;
pub(crate) use write::write_response;

/// Keep response bytes under a wipe guard even on cancellation or replacement.
#[derive(Clone, Default, Eq, PartialEq)]
pub(crate) struct ResponseBuffer(pub(crate) Vec<u8>);

impl Drop for ResponseBuffer {
    fn drop(&mut self) {
        sanitization::wipe::vec(&mut self.0);
    }
}

impl AsRef<[u8]> for ResponseBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for ResponseBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for ResponseBuffer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResponseBuffer")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NativeHttp1Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeHttp1Response")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct NativeHttp1Response {
    pub(crate) grpc: Option<crate::native_grpc_stream::Reply>,
    // A nested proxy can reject before the route's ordinary response stage.
    pub(crate) local_rejection: bool,
    pub(crate) completion: Option<crate::native_request_telemetry::Completion>,
    upstream_header_latency_nanos: Option<std::num::NonZeroU64>,
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    // Kept separate for H2 routes. The fixed-length HTTP/1 writer never promotes trailers.
    pub(crate) trailers: Option<Box<http::HeaderMap>>,
    content_length: Option<u64>,
    body: ResponseBuffer,
    body_sha256: Option<Arc<[u8; 32]>>,
    close: bool,
    cache_status: Option<NativeCacheStatus>,
    proxy_status_error: Option<NativeProxyStatusError>,
    cache_status_metadata_emitted: bool,
    proxy_status_metadata_emitted: bool,
    write_policy: NativeHttp1ResponseWritePolicy,
    retention: Option<NativeResponseRetention>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeHttp1ResponseWritePolicy {
    write_timeout: Option<Duration>,
    total_response_timeout: Option<Duration>,
    min_send_rate_bytes_per_sec: Option<usize>,
}

impl Default for NativeHttp1ResponseWritePolicy {
    fn default() -> Self {
        Self {
            write_timeout: Some(Duration::from_secs(30)),
            total_response_timeout: Some(Duration::from_secs(300)),
            min_send_rate_bytes_per_sec: Some(8 * 1024),
        }
    }
}

impl NativeHttp1Response {
    pub(crate) fn take_body_bytes(&mut self) -> bytes::Bytes {
        bytes::Bytes::from_owner(std::mem::take(&mut self.body))
    }

    pub fn new(status: u16, reason: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            completion: None,
            upstream_header_latency_nanos: None,
            reason: reason.into(),
            headers: Vec::new(),
            trailers: None,
            grpc: None,
            local_rejection: false,
            content_length: None,
            body: ResponseBuffer(body.into()),
            body_sha256: None,
            close: false,
            cache_status: None,
            proxy_status_error: None,
            cache_status_metadata_emitted: false,
            proxy_status_metadata_emitted: false,
            write_policy: NativeHttp1ResponseWritePolicy::default(),
            retention: None,
        }
    }

    pub const fn with_content_length(mut self, content_length: u64) -> Self {
        self.content_length = Some(content_length);
        self
    }

    pub(crate) fn suppress_head_body(&mut self) {
        if !self.body.is_empty() {
            self.content_length.get_or_insert(self.body.len() as u64);
            self.body = ResponseBuffer::default();
        }
        self.trailers = None;
    }

    pub(crate) fn set_upstream_header_latency(&mut self, latency: Duration) {
        self.upstream_header_latency_nanos =
            std::num::NonZeroU64::new(latency.as_nanos().clamp(1, u128::from(u64::MAX)) as u64);
    }

    #[cfg(feature = "load-balancer")]
    pub(crate) fn upstream_header_latency(&self) -> Option<Duration> {
        self.upstream_header_latency_nanos
            .map(|nanos| Duration::from_nanos(nanos.get()))
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_retry_after_secs(self, retry_after_secs: u64) -> Self {
        self.with_header("retry-after", retry_after_secs.to_string())
    }

    pub const fn close_connection(mut self) -> Self {
        self.close = true;
        self
    }

    pub const fn with_write_policy(mut self, policy: NativeHttp1ResponseWritePolicy) -> Self {
        self.write_policy = policy;
        self
    }

    pub(crate) fn with_retention(mut self, retention: NativeResponseRetention) -> Self {
        self.retention = Some(retention);
        self
    }

    pub(crate) fn retention(&self) -> Option<NativeResponseRetention> {
        self.retention.clone()
    }

    pub(crate) fn with_admission(
        mut self,
        permits: Vec<crate::native_http1_route_limits::NativeConcurrencyPermit>,
    ) -> Self {
        if !permits.is_empty() {
            self.retention = Some(NativeResponseRetention::admitted(permits, self.retention));
        }
        self
    }

    pub const fn status(&self) -> u16 {
        self.status
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub(crate) fn retain_headers(&mut self, keep: impl Fn(&str) -> bool) {
        self.headers.retain(|(name, _)| keep(name));
    }

    pub(crate) fn remove_header(&mut self, name: &str) {
        if let Some(stream) = &self.grpc {
            stream.remove_trailer(name);
        }
        if let Some(trailers) = &mut self.trailers {
            trailers.remove(name);
        }
        self.headers
            .retain(|(header_name, _)| !header_name.eq_ignore_ascii_case(name));
    }

    pub(crate) fn push_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.headers.push((name.into(), value.into()));
    }

    pub(crate) fn vary_on_encoding(&mut self) {
        let covered = self
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("vary"))
            .flat_map(|(_, value)| value.split(','))
            .any(|field| {
                field.trim() == "*" || field.trim().eq_ignore_ascii_case("accept-encoding")
            });
        if !covered {
            self.push_header("vary", "accept-encoding");
        }
    }

    pub(crate) fn enforce_content_coding(&mut self, policy: &fluxheim_protocol::AcceptEncoding) {
        if !matches!(self.status, 200 | 203 | 206 | 304) || self.grpc.is_some() {
            return;
        }
        let mut encoded = false;
        let acceptable = self
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
            .flat_map(|(_, value)| value.split(','))
            .all(|coding| {
                encoded = true;
                policy.permits(coding.trim())
            });
        if acceptable && (encoded || policy.permits("identity")) {
            return;
        }
        // Never expose the rejected payload, its validators, cookies or framing.
        self.status = 406;
        self.reason = "Not Acceptable".into();
        self.body = ResponseBuffer::default();
        self.body_sha256 = None;
        self.content_length = Some(0);
        self.trailers = None;
        self.cache_status = None;
        self.retain_headers(|name| {
            name.eq_ignore_ascii_case("vary")
                || name
                    .get(..15)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("access-control-"))
                || [
                    "content-security-policy",
                    "strict-transport-security",
                    "referrer-policy",
                    "x-frame-options",
                    "x-content-type-options",
                ]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
        });
        self.vary_on_encoding();
        self.push_header("cache-control", "private, no-store");
    }

    pub(crate) fn set_cache_status(&mut self, cache_status: NativeCacheStatus) {
        self.cache_status = Some(cache_status);
    }

    pub(crate) fn cache_status(&self) -> Option<&NativeCacheStatus> {
        self.cache_status.as_ref()
    }

    pub(crate) const fn cache_status_metadata_emitted(&self) -> bool {
        self.cache_status_metadata_emitted
    }

    pub(crate) const fn mark_cache_status_metadata_emitted(&mut self) {
        self.cache_status_metadata_emitted = true;
    }

    pub(crate) const fn with_proxy_status_error(mut self, error: NativeProxyStatusError) -> Self {
        self.proxy_status_error = Some(error);
        self
    }

    pub(crate) const fn proxy_status_error(&self) -> Option<NativeProxyStatusError> {
        self.proxy_status_error
    }

    pub(crate) const fn proxy_status_metadata_emitted(&self) -> bool {
        self.proxy_status_metadata_emitted
    }

    pub(crate) const fn mark_proxy_status_metadata_emitted(&mut self) {
        self.proxy_status_metadata_emitted = true;
    }

    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub(crate) const fn close_requested(&self) -> bool {
        self.close
    }

    #[cfg(any(
        feature = "compression-gzip",
        feature = "compression-brotli",
        feature = "compression-zstd"
    ))]
    pub(crate) fn body_capacity(&self) -> usize {
        self.body.0.capacity()
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn with_body_sha256(mut self, digest: Arc<[u8; 32]>) -> Self {
        self.body_sha256 = Some(digest);
        self
    }

    pub(crate) fn body_sha256(&self) -> Option<&[u8; 32]> {
        self.body_sha256.as_deref()
    }

    pub(crate) fn set_body_sha256(&mut self, digest: [u8; 32]) {
        self.body_sha256 = Some(Arc::new(digest));
    }

    #[cfg(any(
        feature = "compression-brotli",
        feature = "compression-gzip",
        feature = "compression-zstd"
    ))]
    pub(crate) fn replace_body(&mut self, body: impl Into<Vec<u8>>) {
        self.body = ResponseBuffer(body.into());
        self.body_sha256 = None;
        self.content_length = None;
    }
}

impl NativeHttp1ResponseWritePolicy {
    pub const fn new(
        write_timeout: Option<Duration>,
        total_response_timeout: Option<Duration>,
        min_send_rate_bytes_per_sec: Option<usize>,
    ) -> Self {
        Self {
            write_timeout,
            total_response_timeout,
            min_send_rate_bytes_per_sec,
        }
    }

    pub const fn write_timeout(self) -> Option<Duration> {
        self.write_timeout
    }

    pub const fn total_response_timeout(self) -> Option<Duration> {
        self.total_response_timeout
    }

    pub const fn min_send_rate_bytes_per_sec(self) -> Option<usize> {
        self.min_send_rate_bytes_per_sec
    }
}
