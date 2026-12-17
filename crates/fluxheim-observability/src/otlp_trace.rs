use std::time::Duration;

use serde_json::json;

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
        self.worker
            .try_export(build_trace_payload(span, &self.service_name));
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
        && matches!(
            span.php_outcome.as_deref(),
            None | Some(
                "response" | "timeout" | "error" | "cancelled" | "transport_error" | "transport_ok"
            )
        )
}

#[derive(Debug, Clone, PartialEq)]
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
}

fn build_trace_payload(span: TraceSpan, service_name: &str) -> String {
    let mut attributes = vec![string_attr("http.request.method", span.method)];
    if safe_low_cardinality_name(&span.vhost) {
        attributes.push(string_attr("fluxheim.vhost", span.vhost));
    }
    attributes.push(bool_attr("error", span.error));
    if let Some(size) = span.request_body_bytes {
        attributes.push(int_attr("http.request.body.size", size));
    }
    if let Some(size) = span.response_body_bytes {
        attributes.push(int_attr("http.response.body.size", size));
    }
    let mut span_json = json!({
        "traceId": span.trace_id,
        "spanId": span.span_id,
        "name": span.name,
        "kind": if span.client { "SPAN_KIND_CLIENT" } else { "SPAN_KIND_SERVER" },
        "startTimeUnixNano": span.start_time_unix_nanos.to_string(),
        "endTimeUnixNano": span.end_time_unix_nanos.to_string(),
        "attributes": attributes,
        "status": {
            "code": if span.error { "STATUS_CODE_ERROR" } else { "STATUS_CODE_OK" }
        }
    });

    if let Some(attempt) = span.attempt
        && let Some(attributes) = span_json["attributes"].as_array_mut()
    {
        attributes.push(int_attr("fluxheim.upstream.attempt", u64::from(attempt)));
    }

    if let Some(parent_span_id) = span.parent_span_id
        && let Some(object) = span_json.as_object_mut()
    {
        object.insert("parentSpanId".to_owned(), json!(parent_span_id));
    }
    if let Some(status_code) = span.status_code
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(int_attr("http.response.status_code", status_code as u64));
    }
    if let Some(route) = span.route
        && safe_low_cardinality_name(&route)
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(string_attr("fluxheim.route", route));
    }
    if let Some(upstream_alias) = span
        .load_balancer_upstream_alias
        .filter(|value| safe_low_cardinality_name(value))
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(string_attr(
            "fluxheim.load_balancer.upstream",
            upstream_alias,
        ));
    }
    if let Some(retries) = span.load_balancer_retries
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(int_attr("fluxheim.load_balancer.retries", retries as u64));
    }
    if let Some(cache_phase) = span.cache_phase
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(string_attr("fluxheim.cache.phase", cache_phase));
    }
    if let Some(duration_ms) = span.cache_lookup_duration_ms
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(double_attr(
            "fluxheim.cache.lookup.duration_ms",
            duration_ms,
        ));
    }
    if let Some(duration_ms) = span.cache_lock_wait_duration_ms
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(double_attr(
            "fluxheim.cache.lock_wait.duration_ms",
            duration_ms,
        ));
    }
    if let Some(compression_encoding) = span.compression_encoding
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(string_attr(
            "fluxheim.compression.encoding",
            compression_encoding,
        ));
    }
    if let Some(php_runtime) = span.php_runtime
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(string_attr("fluxheim.php.runtime", php_runtime));
    }
    if let Some(php_outcome) = span.php_outcome
        && let Some(attributes) = span_json
            .as_object_mut()
            .and_then(|object| object.get_mut("attributes"))
            .and_then(|attributes| attributes.as_array_mut())
    {
        attributes.push(string_attr("fluxheim.php.outcome", php_outcome));
    }

    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    string_attr("service.name", service_name),
                    string_attr("service.version", env!("CARGO_PKG_VERSION")),
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "fluxheim",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": [span_json]
            }]
        }]
    })
    .to_string()
}

fn string_attr(key: &str, value: impl Into<String>) -> serde_json::Value {
    json!({
        "key": key,
        "value": {
            "stringValue": value.into()
        }
    })
}

fn int_attr(key: &str, value: u64) -> serde_json::Value {
    json!({
        "key": key,
        "value": {
            "intValue": value.to_string()
        }
    })
}

fn bool_attr(key: &str, value: bool) -> serde_json::Value {
    json!({
        "key": key,
        "value": {
            "boolValue": value
        }
    })
}

fn double_attr(key: &str, value: f64) -> serde_json::Value {
    json!({
        "key": key,
        "value": {
            "doubleValue": value
        }
    })
}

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
