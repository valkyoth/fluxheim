//! Borrow span fields through serialization. No intermediate owned JSON tree.
use super::{TraceSpan, safe_low_cardinality_name};
use sanitization::SecretVec;
use serde::{Serialize, Serializer};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Payload<'a> {
    resource_spans: [ResourceSpans<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans<'a> {
    resource: Resource<'a>,
    scope_spans: [ScopeSpans<'a>; 1],
}

#[derive(Serialize)]
struct Resource<'a> {
    attributes: [Attribute<'a>; 2],
}

#[derive(Serialize)]
struct ScopeSpans<'a> {
    scope: Scope,
    spans: [Span<'a>; 1],
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Span<'a> {
    trace_id: &'a str,
    span_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<&'a str>,
    name: &'a str,
    kind: &'static str,
    #[serde(serialize_with = "decimal")]
    start_time_unix_nano: u128,
    #[serde(serialize_with = "decimal")]
    end_time_unix_nano: u128,
    attributes: Vec<Attribute<'a>>,
    status: Status,
}

#[derive(Serialize)]
struct Status {
    code: &'static str,
}

#[derive(Serialize)]
struct Attribute<'a> {
    key: &'static str,
    value: Value<'a>,
}

#[derive(Serialize)]
enum Value<'a> {
    #[serde(rename = "stringValue")]
    Text(&'a str),
    #[serde(rename = "intValue")]
    Integer(#[serde(serialize_with = "decimal")] u64),
    #[serde(rename = "boolValue")]
    Flag(bool),
    #[serde(rename = "doubleValue")]
    Duration(f64),
}

// OTLP JSON encodes wide integers as decimal strings.
fn decimal<S: Serializer, T: std::fmt::Display>(n: &T, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(n)
}

fn attributes(span: &TraceSpan) -> Vec<Attribute<'_>> {
    use Value::*;
    let mut fields = Vec::with_capacity(22);
    let mut add = |key, value| fields.push(Attribute { key, value });
    add("http.request.method", Text(&span.method));
    if safe_low_cardinality_name(&span.vhost) {
        add("fluxheim.vhost", Text(&span.vhost));
    }
    add("error", Flag(span.error));
    if let Some(size) = span.request_body_bytes {
        add("http.request.body.size", Integer(size));
    }
    if let Some(size) = span.response_body_bytes {
        add("http.response.body.size", Integer(size));
    }
    if let Some(attempt) = span.attempt {
        add("fluxheim.upstream.attempt", Integer(attempt.into()));
    }
    if let Some(status) = span.status_code {
        add("http.response.status_code", Integer(status.into()));
    }
    if let Some(route) = span
        .route
        .as_deref()
        .filter(|v| safe_low_cardinality_name(v))
    {
        add("fluxheim.route", Text(route));
    }
    if let Some(alias) = span
        .load_balancer_upstream_alias
        .as_deref()
        .filter(|v| safe_low_cardinality_name(v))
    {
        add("fluxheim.load_balancer.upstream", Text(alias));
    }
    if let Some(retries) = span.load_balancer_retries {
        add("fluxheim.load_balancer.retries", Integer(retries.into()));
    }
    if let Some(phase) = &span.cache_phase {
        add("fluxheim.cache.phase", Text(phase));
    }
    if let Some(ms) = span.cache_lookup_duration_ms {
        add("fluxheim.cache.lookup.duration_ms", Duration(ms));
    }
    if let Some(ms) = span.cache_lock_wait_duration_ms {
        add("fluxheim.cache.lock_wait.duration_ms", Duration(ms));
    }
    if let Some(encoding) = &span.compression_encoding {
        add("fluxheim.compression.encoding", Text(encoding));
    }
    if let Some(runtime) = &span.php_runtime {
        add("fluxheim.php.runtime", Text(runtime));
    }
    if let Some(outcome) = &span.php_outcome {
        add("fluxheim.php.outcome", Text(outcome));
    }
    if let Some(country) = &span.geo_country {
        add("geo.country.iso_code", Text(country));
    }
    if let Some(asn) = span.geo_asn {
        add("fluxheim.geoip.asn", Integer(asn.into()));
    }
    if let Some(decision) = &span.geo_policy {
        add("fluxheim.geoip.policy", Text(decision));
    }
    if let Some(protocol) = &span.application_protocol {
        add("fluxheim.application_protocol", Text(protocol));
    }
    if let Some(code) = span.grpc_status {
        add("fluxheim.grpc.status", Integer(code.into()));
    }
    fields
}

pub(super) fn payload(span: &TraceSpan, service: &str) -> serde_json::Result<SecretVec> {
    let version = env!("CARGO_PKG_VERSION");
    let resource = Resource {
        attributes: [
            Attribute {
                key: "service.name",
                value: Value::Text(service),
            },
            Attribute {
                key: "service.version",
                value: Value::Text(version),
            },
        ],
    };
    let scope = Scope {
        name: "fluxheim",
        version,
    };
    let record = Span {
        trace_id: &span.trace_id,
        span_id: &span.span_id,
        parent_span_id: span.parent_span_id.as_deref(),
        name: &span.name,
        kind: if span.client {
            "SPAN_KIND_CLIENT"
        } else {
            "SPAN_KIND_SERVER"
        },
        start_time_unix_nano: span.start_time_unix_nanos,
        end_time_unix_nano: span.end_time_unix_nanos,
        attributes: attributes(span),
        status: Status {
            code: if span.error {
                "STATUS_CODE_ERROR"
            } else {
                "STATUS_CODE_OK"
            },
        },
    };
    let payload = Payload {
        resource_spans: [ResourceSpans {
            resource,
            scope_spans: [ScopeSpans {
                scope,
                spans: [record],
            }],
        }],
    };
    crate::otlp_encode::encode(&payload)
}
