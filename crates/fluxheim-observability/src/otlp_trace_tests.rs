use super::*;
use crate::OtlpHttpEndpoint as HttpEndpoint;

fn build_trace_payload(span: TraceSpan, service: &str) -> String {
    encode::payload(&span, service)
        .unwrap()
        .with_secret(|bytes| std::str::from_utf8(bytes).unwrap().to_owned())
}

#[test]
fn parses_http_otlp_endpoint() {
    let endpoint = HttpEndpoint::parse("http://127.0.0.1:4318/v1/traces").unwrap();

    assert_eq!(endpoint.host, "127.0.0.1");
    assert_eq!(endpoint.port, 4318);
    assert_eq!(endpoint.path, "/v1/traces");
}

#[test]
fn parses_https_otlp_endpoint() {
    let endpoint = HttpEndpoint::parse("https://collector.example.test/v1/traces").unwrap();

    assert_eq!(endpoint.host, "collector.example.test");
    assert_eq!(endpoint.port, 443);
    assert_eq!(endpoint.path, "/v1/traces");
}

#[test]
fn geographic_attributes_require_explicit_server_span_values() {
    let mut span = sample();
    let ordinary = build_trace_payload(span.clone(), "test");
    assert!(!ordinary.contains("geo."));
    span.geo_country = Some("SE".into());
    span.geo_asn = Some(64500);
    span.geo_policy = Some("deny".into());
    assert!(bounded_span(&span));
    let payload = build_trace_payload(span, "test");
    for token in [
        "geo.country.iso_code",
        "SE",
        "fluxheim.geoip.asn",
        "64500",
        "fluxheim.geoip.policy",
        "deny",
    ] {
        assert!(payload.contains(token), "missing {token}");
    }
}

fn sample() -> TraceSpan {
    TraceSpan {
        client: false,
        attempt: None,
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
        span_id: "00f067aa0ba902b7".to_owned(),
        parent_span_id: None,
        name: "HTTP GET".to_owned(),
        method: "GET".to_owned(),
        vhost: "example.test".to_owned(),
        route: Some("root".to_owned()),
        status_code: Some(200),
        error: false,
        start_time_unix_nanos: 1,
        end_time_unix_nanos: 2,
        request_body_bytes: Some(0),
        response_body_bytes: Some(42),
        load_balancer_upstream_alias: Some("origin-a".to_owned()),
        load_balancer_retries: Some(2),
        cache_phase: Some("hit".to_owned()),
        cache_lookup_duration_ms: Some(1.5),
        cache_lock_wait_duration_ms: Some(0.25),
        compression_encoding: Some("gzip".to_owned()),
        php_runtime: Some("php-fpm".to_owned()),
        php_outcome: Some("response".to_owned()),
        geo_country: None,
        geo_asn: None,
        geo_policy: None,
        application_protocol: None,
        grpc_status: None,
    }
}

#[test]
fn rejects_invalid_trace_fields_before_export() {
    let valid = sample();
    assert!(bounded_span(&valid));
    let invalid: &[fn(&mut TraceSpan)] = &[
        |s| s.trace_id = "0".repeat(32),
        |s| s.trace_id = "a".repeat(31),
        |s| s.span_id = "z".repeat(16),
        |s| s.span_id = "0".repeat(16),
        |s| s.parent_span_id = Some("0".repeat(16)),
        |s| s.name = "HTTP example".into(),
        |s| s.name = "/path?query".into(),
        |s| {
            s.method = "custom".into();
            s.name = "HTTP request".into();
        },
        |s| s.vhost = "example:443".into(),
        |s| s.route = Some("/path".into()),
        |s| s.load_balancer_upstream_alias = Some("a".repeat(65)),
        |s| s.cache_phase = Some("custom".into()),
        |s| s.compression_encoding = Some("custom".into()),
        |s| s.php_runtime = Some("custom".into()),
        |s| s.php_outcome = Some("custom".into()),
        |s| s.geo_country = Some("hostname".into()),
        |s| s.geo_country = Some("12".into()),
        |s| s.geo_asn = Some(0),
        |s| s.application_protocol = Some("custom".into()),
        |s| s.grpc_status = Some(1),
        |s| {
            s.application_protocol = Some("grpc".into());
            s.grpc_status = Some(17);
        },
        |s| s.geo_policy = Some("unbounded".into()),
        |s| {
            s.client = true;
            s.geo_country = Some("SE".into());
        },
        |s| s.status_code = Some(600),
        |s| s.end_time_unix_nanos = 0,
        |s| s.end_time_unix_nanos = u128::MAX,
        |s| s.cache_lookup_duration_ms = Some(-1.0),
        |s| s.cache_lookup_duration_ms = Some(f64::NAN),
        |s| s.cache_lock_wait_duration_ms = Some(f64::INFINITY),
    ];
    for (index, change) in invalid.iter().enumerate() {
        let mut s = valid.clone();
        change(&mut s);
        assert!(!bounded_span(&s), "case {index}");
    }
}

#[test]
fn accepts_runtime_request_and_attempt_labels() {
    let mut s = sample();
    s.vhost.clear();
    s.method = "OTHER".into();
    s.name = "HTTP request".into();
    for phase in [
        "peer-hit",
        "stale-updating",
        "stale",
        "revalidated",
        "expired",
        "miss",
        "bypass",
    ] {
        s.cache_phase = Some(phase.into());
        assert!(bounded_span(&s));
    }
    s.client = true;
    s.name = "Upstream attempt".into();
    s.parent_span_id = Some("a".repeat(16));
    for outcome in [
        "transport_ok",
        "transport_error",
        "cancelled",
        "timeout",
        "error",
    ] {
        s.php_outcome = Some(outcome.into());
        assert!(bounded_span(&s));
    }
}

#[test]
fn trace_fields_and_encoded_bytes_stay_in_clearing_owners() {
    use sanitization::{SecretVec, SecureSanitize};
    let mut span = sample();
    span.client = true;
    span.parent_span_id = Some("a".repeat(16));
    span.attempt = Some(2);
    span.error = true;
    let mut bytes: SecretVec = encode::payload(&span, "test \"service\"").unwrap();
    assert!(std::mem::needs_drop::<TraceSpan>());
    assert!(!format!("{span:?}{bytes:?}").contains(&span.trace_id));
    bytes.with_secret(|body| {
        let payload: serde_json::Value = serde_json::from_slice(body).unwrap();
        let resource = &payload["resourceSpans"][0];
        assert_eq!(
            resource["resource"]["attributes"][0]["value"]["stringValue"],
            "test \"service\""
        );
        let record = &resource["scopeSpans"][0]["spans"][0];
        assert_eq!(record["kind"], "SPAN_KIND_CLIENT");
        assert_eq!(record["status"]["code"], "STATUS_CODE_ERROR");
        assert_eq!(record["parentSpanId"], "a".repeat(16));
        assert!(
            record["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["key"] == "fluxheim.upstream.attempt"
                    && field["value"]["intValue"] == "2")
        );
    });
    span.secure_sanitize();
    assert!(span.trace_id.is_empty() && span.span_id.is_empty() && span.parent_span_id.is_none());
    assert!(span.route.is_none() && span.vhost.is_empty());
    bytes.clear_secret();
    assert!(bytes.is_empty());
}

#[test]
fn trace_payload_contains_required_otlp_fields() {
    let payload = build_trace_payload(sample(), "fluxheim");

    assert!(payload.contains(r#""resourceSpans""#));
    assert!(payload.contains(r#""traceId":"4bf92f3577b34da6a3ce929d0e0e4736""#));
    assert!(payload.contains(r#""name":"HTTP GET""#));
    assert!(payload.contains(r#""key":"fluxheim.vhost""#));
    assert!(payload.contains(r#""key":"fluxheim.load_balancer.upstream""#));
    assert!(payload.contains(r#""stringValue":"origin-a""#));
    assert!(payload.contains(r#""key":"fluxheim.load_balancer.retries""#));
    assert!(payload.contains(r#""key":"fluxheim.cache.phase""#));
    assert!(payload.contains(r#""key":"fluxheim.cache.lookup.duration_ms""#));
    assert!(payload.contains(r#""key":"fluxheim.compression.encoding""#));
    assert!(payload.contains(r#""key":"fluxheim.cache.lock_wait.duration_ms""#));
    assert!(payload.contains(r#""key":"fluxheim.php.runtime""#));
    assert!(payload.contains(r#""key":"fluxheim.php.outcome""#));
    assert!(payload.contains(r#""intValue":"200""#));
    let decoded: serde_json::Value = serde_json::from_str(&payload).unwrap();
    let span = &decoded["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/observability/trace-span.json"
    ))
    .unwrap();
    assert_eq!(span, &expected);
}

#[test]
fn trace_payload_rejects_raw_load_balancer_upstream_attribute() {
    let payload = build_trace_payload(
        TraceSpan {
            client: false,
            attempt: None,
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            span_id: "00f067aa0ba902b7".to_owned(),
            parent_span_id: None,
            name: "HTTP GET".to_owned(),
            method: "GET".to_owned(),
            vhost: String::new(),
            route: Some("secret-canary/path".to_owned()),
            status_code: Some(200),
            error: false,
            start_time_unix_nanos: 1,
            end_time_unix_nanos: 2,
            request_body_bytes: None,
            response_body_bytes: None,
            load_balancer_upstream_alias: Some(
                "http://secret-canary:password@10.0.0.5:8080".to_owned(),
            ),
            load_balancer_retries: Some(0),
            cache_phase: None,
            cache_lookup_duration_ms: None,
            cache_lock_wait_duration_ms: None,
            compression_encoding: None,
            php_runtime: None,
            php_outcome: None,
            geo_country: None,
            geo_asn: None,
            geo_policy: None,
            application_protocol: None,
            grpc_status: None,
        },
        "fluxheim",
    );

    assert!(!payload.contains("http://10.0.0.5:8080"));
    assert!(!payload.contains("secret-canary"));
    assert!(!payload.contains("password"));
    assert!(!payload.contains("fluxheim.vhost"));
    assert!(!payload.contains("fluxheim.route"));
    assert!(!payload.contains("body.size"));
    assert!(!payload.contains(r#""key":"fluxheim.load_balancer.upstream""#));
    assert!(payload.contains(r#""key":"fluxheim.load_balancer.retries""#));
}
