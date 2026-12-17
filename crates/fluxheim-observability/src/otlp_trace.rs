use std::time::Duration;

use fluxheim_config::OtlpTraceExportConfig;

#[derive(Debug, Clone)]
pub struct TraceExporter {
    worker: crate::ExportWorker,
    service_name: String,
}

impl TraceExporter {
    pub fn from_config(config: &OtlpTraceExportConfig) -> std::io::Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }

        if config.service_name.is_empty()
            || config.service_name.len() > 128
            || !config
                .service_name
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid OTLP service name",
            ));
        }
        let service_name = config.service_name.clone();
        let timeout = Duration::from_secs(config.timeout_secs);
        let worker = crate::ExportWorker::new(crate::ExportOptions {
            endpoint: &config.endpoint,
            ca: config.tls_ca_cert_path.as_deref(),
            token: config.bearer_token_file.as_deref(),
            signal: crate::ExportSignal::Traces,
            queue_size: config.queue_size,
            timeout,
            on_complete: None,
        })?;
        Ok(Some(Self {
            worker,
            service_name,
        }))
    }

    pub fn try_export(&self, span: TraceSpan) {
        if !bounded_span(&span) {
            self.worker.record_drop();
            return;
        }
        match encode::payload(&span, &self.service_name) {
            Ok(payload) => {
                self.worker.try_export_bytes(payload);
            }
            Err(_) => self.worker.record_drop(),
        }
    }
}

fn bounded_span(span: &TraceSpan) -> bool {
    use crate::trace_context::valid_hex_id;
    valid_hex_id(&span.trace_id, 32)
        && valid_hex_id(&span.span_id, 16)
        && span
            .parent_span_id
            .as_deref()
            .is_none_or(|id| valid_hex_id(id, 16))
        && crate::metrics_method_bucket(&span.method) == span.method
        && (matches!(span.name.as_str(), "HTTP request" | "Upstream attempt")
            || span.name.strip_prefix("HTTP ") == Some(span.method.as_str()))
        && (span.vhost.is_empty() || safe_low_cardinality_name(&span.vhost))
        && span.route.as_deref().is_none_or(safe_low_cardinality_name)
        && span
            .load_balancer_upstream_alias
            .as_deref()
            .is_none_or(safe_low_cardinality_name)
        && span.status_code.is_none_or(|s| (100..=599).contains(&s))
        && span.start_time_unix_nanos <= span.end_time_unix_nanos
        && u64::try_from(span.end_time_unix_nanos).is_ok()
        && [
            span.cache_lookup_duration_ms,
            span.cache_lock_wait_duration_ms,
        ]
        .into_iter()
        .flatten()
        .all(|v| v.is_finite() && v >= 0.0)
        && matches!(
            span.cache_phase.as_deref(),
            None | Some(
                "hit"
                    | "miss"
                    | "bypass"
                    | "revalidated"
                    | "expired"
                    | "stale"
                    | "stale-updating"
                    | "peer-hit"
            )
        )
        && matches!(
            span.compression_encoding.as_deref(),
            None | Some("gzip" | "br" | "zstd" | "identity")
        )
        && matches!(span.php_runtime.as_deref(), None | Some("php-fpm"))
        && span
            .geo_country
            .as_deref()
            .is_none_or(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
        && span.geo_asn != Some(0)
        && matches!(
            span.application_protocol.as_deref(),
            None | Some("grpc" | "grpc_streaming" | "websocket")
        )
        && (!span.client || span.application_protocol.is_none())
        && span.grpc_status.is_none_or(|n| {
            n <= 16
                && matches!(
                    span.application_protocol.as_deref(),
                    Some("grpc" | "grpc_streaming")
                )
        })
        && matches!(span.geo_policy.as_deref(), None | Some("allow" | "deny"))
        && (!span.client
            || (span.geo_country.is_none() && span.geo_asn.is_none() && span.geo_policy.is_none()))
        && matches!(
            span.php_outcome.as_deref(),
            None | Some(
                "response" | "timeout" | "error" | "cancelled" | "transport_error" | "transport_ok"
            )
        )
}

sanitization::secure_drop_struct! {
    #[derive(Clone, PartialEq)]
    pub struct TraceSpan {
        pub client: bool,
        pub attempt: Option<u32>,
        pub trace_id: String,
        pub span_id: String,
        pub parent_span_id: Option<String>,
        pub name: String,
        pub method: String,
        pub vhost: String,
        pub route: Option<String>,
        pub status_code: Option<u16>,
        pub error: bool,
        pub start_time_unix_nanos: u128,
        pub end_time_unix_nanos: u128,
        pub request_body_bytes: Option<u64>,
        pub response_body_bytes: Option<u64>,
        pub load_balancer_upstream_alias: Option<String>,
        pub load_balancer_retries: Option<u8>,
        pub cache_phase: Option<String>,
        pub cache_lookup_duration_ms: Option<f64>,
        pub cache_lock_wait_duration_ms: Option<f64>,
        pub compression_encoding: Option<String>,
        pub php_runtime: Option<String>,
        pub php_outcome: Option<String>,
        pub geo_country: Option<String>,
        pub geo_asn: Option<u32>,
        pub geo_policy: Option<String>,
        pub application_protocol: Option<String>,
        pub grpc_status: Option<u8>,
    }
}

impl std::fmt::Debug for TraceSpan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TraceSpan([REDACTED])")
    }
}

#[path = "otlp_trace_encode.rs"]
mod encode;

fn safe_low_cardinality_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[cfg(test)]
#[path = "otlp_trace_tests.rs"]
mod tests;
