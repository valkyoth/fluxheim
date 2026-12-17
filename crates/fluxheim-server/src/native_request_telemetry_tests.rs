use super::*;

const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

pub(super) fn request(headers: &[(&str, &str)]) -> NativeHttp1Request {
    NativeHttp1Request {
        method: "GET".into(),
        peer_addr: Some("127.0.0.1:1234".parse().unwrap()),
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: false,
        tls_identity: None,
        geo_context: None,
        target: "/secret?token=secret".into(),
        version: fluxheim_protocol::Http1Version::Http11,
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
        body: crate::NativeHttp1RequestBody::empty(),
        trailers: Vec::new(),
    }
}

fn telemetry(trusted: bool) -> RequestTelemetry {
    let mut config = fluxheim_config::Config::default();
    config.tracing.enabled = true;
    RequestTelemetry::new(
        &config,
        if trusted {
            vec![ProxyProtocolTrustedSource::Ip("127.0.0.1".parse().unwrap())]
        } else {
            Vec::new()
        },
    )
    .unwrap()
}

#[test]
#[cfg(all(feature = "otel-tracing", not(feature = "privacy-mode")))]
fn only_transport_peer_can_authorize_inbound_context() {
    let mut request = request(&[
        ("traceparent", PARENT),
        ("x-request-id", "trusted-id"),
        ("x-forwarded-for", "127.0.0.1"),
    ]);
    let completion = telemetry(false).begin(&mut request);
    let context = &completion.0.context;
    assert_ne!(context.request_id.as_deref(), Some("trusted-id"));
    assert_ne!(context.trace.unwrap().trace_id_hex(), &PARENT[3..35]);
    assert!(!context.trace.unwrap().sampled());
    let mut request =
        super::tests::request(&[("traceparent", PARENT), ("x-request-id", "trusted-id")]);
    let completion = telemetry(true).begin(&mut request);
    assert_eq!(
        completion.0.context.request_id.as_deref(),
        Some("trusted-id")
    );
    assert_eq!(
        completion
            .0
            .context
            .trace
            .unwrap()
            .parent_span_id_hex()
            .as_deref(),
        Some(&PARENT[36..52])
    );
    assert!(completion.0.context.trace.unwrap().sampled());
}

#[test]
#[cfg(not(feature = "privacy-mode"))]
fn duplicate_oversized_and_malformed_ids_are_replaced_without_shortening() {
    let oversized = "a".repeat(4096);
    for values in [
        vec!["one", "two"],
        vec!["same", "same"],
        vec!["bad id"],
        vec![oversized.as_str()],
        vec![""],
    ] {
        let mut headers = values
            .iter()
            .map(|v| ("x-request-id", *v))
            .collect::<Vec<_>>();
        headers.extend([
            ("traceparent", PARENT),
            ("TraceParent", PARENT),
            ("baggage", "secret"),
            ("tracestate", "secret"),
        ]);
        let mut request = request(&headers);
        let completion = telemetry(true).begin(&mut request);
        let id = completion.0.context.request_id.as_deref().unwrap();
        assert!(id.starts_with("fh-"));
        assert!(fluxheim_observability::access_log_request_id_valid(id));
        assert_eq!(unique_header(&request, "x-request-id"), Some(id));
        assert!(unique_header(&request, "baggage").is_none());
        assert!(unique_header(&request, "tracestate").is_none());
        if let Some(trace) = completion.0.context.trace {
            assert_ne!(trace.trace_id_hex(), &PARENT[3..35]);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scopes_are_isolated_and_not_inherited_by_background_tasks() {
    let a = telemetry(true).begin(&mut request(&[("x-request-id", "one")]));
    let b = telemetry(true).begin(&mut request(&[("x-request-id", "two")]));
    let run = |completion: Completion| async move {
        completion
            .scope(async {
                tokio::task::yield_now().await;
                assert!(
                    CURRENT
                        .try_with(|c| Arc::ptr_eq(c, &completion.0.context))
                        .unwrap()
                );
                assert!(
                    tokio::spawn(async { CURRENT.try_with(|_| ()).is_err() })
                        .await
                        .unwrap()
                );
            })
            .await;
    };
    let (a, b) = tokio::join!(tokio::spawn(run(a)), tokio::spawn(run(b)));
    a.unwrap();
    b.unwrap();
    assert!(current_trace().is_none());
}

#[tokio::test]
async fn completion_survives_response_clones_and_writes_once() {
    let completion = telemetry(true).begin(&mut request(&[]));
    let response = completion
        .clone()
        .attach(NativeHttp1Response::new(200, "OK", b"ok"));
    drop(response.clone());
    assert!(!completion.0.finished.load(Ordering::Acquire));
    completion.finish(Some(200), 2, true);
    completion.finish(Some(500), 0, false);
    assert!(completion.0.finished.load(Ordering::Acquire));
    drop(response);
}

#[tokio::test]
#[cfg(all(feature = "otel-tracing", not(feature = "privacy-mode")))]
async fn attempts_and_safe_retries_get_distinct_children() {
    let completion = telemetry(true).begin(&mut request(&[("traceparent", PARENT)]));
    completion
        .scope(async {
            upstream_attempt(
                async {
                    let first = attempt_traceparent().unwrap();
                    retry_attempt();
                    let second = attempt_traceparent().unwrap();
                    assert_eq!(&first[3..35], &second[3..35]);
                    assert_ne!(&first[36..52], &second[36..52]);
                    assert_ne!(
                        &first[36..52],
                        completion.0.context.trace.unwrap().span_id_hex()
                    );
                    Ok(NativeHttp1Response::new(200, "OK", b"ok"))
                },
                #[cfg(feature = "otel-otlp")]
                fields::Target::Other,
            )
            .await
            .unwrap();
        })
        .await;
    assert_eq!(completion.0.context.attempts.load(Ordering::Relaxed), 2);
    assert!(attempt_traceparent().is_none());
}

#[cfg(all(feature = "otel-otlp", not(feature = "privacy-mode")))]
#[tokio::test]
async fn sampled_fields_are_bounded_request_local_and_not_inherited_by_background_tasks() {
    let mut completion = telemetry(true).begin(&mut request(&[("traceparent", PARENT)]));
    let context = Arc::get_mut(&mut Arc::get_mut(&mut completion.0).unwrap().context).unwrap();
    assert!(context.fields.is_none(), "no exporter");
    let trace = context.trace.unwrap();
    context.fields = fields::Fields::sampled(Some(trace), true);
    completion
        .scope(async {
            fields::selection("tenant", Some("app"));
            fields::lookup(std::time::Duration::from_micros(250));
            fields::lookup(std::time::Duration::from_micros(750));
            tokio::spawn(async {
                fields::selection("detached", None);
                fields::wait(std::time::Duration::from_secs(2));
            })
            .await
            .unwrap();
            let span = request_span(&completion.0.context, trace, Some(200), 3, false, 1, None);
            assert_eq!(span.vhost, "tenant");
            assert_eq!(span.route.as_deref(), Some("app"));
            assert_eq!(span.cache_lookup_duration_ms, Some(1.0));
            assert_eq!(span.cache_lock_wait_duration_ms, None);
            fields::selection(&"x".repeat(65), Some("/path"));
            fields::selected(&fields::Target::origin(Some("alias:999"), None));
            let span = request_span(&completion.0.context, trace, None, 0, true, 1, None);
            assert!(span.vhost.is_empty());
            assert!(span.route.is_none() && span.load_balancer_upstream_alias.is_none());
            assert_eq!(span.response_body_bytes, None);
        })
        .await;
}

#[test]
fn disabled_correlation_has_no_identifiers() {
    let mut telemetry = telemetry(true);
    Arc::make_mut(&mut telemetry.access).request_id = false;
    telemetry.trace = false;
    let completion = telemetry.begin(&mut request(&[("traceparent", PARENT)]));
    assert!(completion.0.context.request_id.is_none());
    assert!(completion.0.context.trace.is_none());
}

#[test]
fn legacy_disabled_and_private_requests_allocate_no_access_fields() {
    let mut config = fluxheim_config::Config::default();
    for (enabled, include_context) in [(true, false), (false, true), (true, true)] {
        config.logging.access.enabled = enabled;
        config.logging.access.include_context = include_context;
        let telemetry = RequestTelemetry::new(&config, Vec::new());
        if cfg!(feature = "privacy-mode") && enabled && telemetry.is_err() {
            assert!(config.logging.access.validate().is_err());
            continue;
        }
        let completion = telemetry.unwrap().begin(&mut request(&[]));
        assert_eq!(
            completion.0.context.access.is_some(),
            enabled && include_context && !cfg!(feature = "privacy-mode")
        );
        assert_eq!(
            completion.0.context.request_id.is_some(),
            !cfg!(feature = "privacy-mode")
        );
    }
}

#[tokio::test]
#[cfg(not(feature = "privacy-mode"))]
async fn every_logging_selector_is_independent_and_pinned_to_the_request() {
    use crate::native_http1_response_metadata::NativeCacheStatus;
    use crate::native_http1_route_proxy::NativeHttp1RouteProxyRoute;
    let proxy = crate::NativeHttp1Proxy::new(crate::NativeHttp1Upstream::new("127.0.0.1:1234"));
    let mut route = NativeHttp1RouteProxyRoute::prefix("/api/", vec![], proxy);
    route.name = "api".into();
    for mask in 0u8..64 {
        let mut config = fluxheim_config::Config::default();
        let access = &mut config.logging.access;
        access.include_context = true;
        access.include_host = mask & 1 != 0;
        access.include_client_ip = mask & 2 != 0;
        access.include_route = mask & 4 != 0;
        access.include_path = mask & 8 != 0;
        access.include_upstream = mask & 16 != 0;
        access.include_cache_phase = mask & 32 != 0;
        let old = RequestTelemetry::new(&config, Vec::new())
            .unwrap()
            .begin(&mut request(&[]));
        config.logging.access.include_context = false;
        let new = RequestTelemetry::new(&config, Vec::new())
            .unwrap()
            .begin(&mut request(&[]));
        old.scope(async {
            access::selection("named-vhost", Some(&route), "/api/private");
            access::client(Some("::1".parse().unwrap()));
            #[cfg(feature = "load-balancer")]
            {
                access::upstream(Some("first"));
                access::upstream(Some("last"));
            }
            new.scope(async {
                access::selection("replacement", None, "/");
            })
            .await;
        })
        .await;
        let mut response = NativeHttp1Response::new(200, "OK", b"ok");
        response.set_cache_status(NativeCacheStatus::new("MISS", None));
        let _response = old.clone().attach(response);
        assert!(new.0.context.access.is_none());
        let fields =
            serde_json::to_value(old.0.context.access.as_ref().unwrap().snapshot()).unwrap();
        let mut expected = serde_json::Map::new();
        for (bit, field, value) in [
            (1, "vhost", "named-vhost"),
            (2, "client_ip_family", "ipv6"),
            (4, "route", "api"),
            (8, "path_pattern", "/api/"),
            #[cfg(feature = "load-balancer")]
            (16, "upstream_alias", "last"),
            (32, "cache_phase", "MISS"),
        ] {
            if mask & bit != 0 {
                expected.insert(field.into(), value.into());
            }
        }
        assert_eq!(fields, serde_json::Value::Object(expected), "mask {mask}");
    }
}

#[test]
fn upstream_telemetry_future_does_not_inline_large_transport_state() {
    let upstream = crate::NativeHttp1Upstream::new("127.0.0.1:1");
    let mut request = request(&[]);
    let future = upstream.send(&mut request);
    let bytes = std::mem::size_of_val(&future);
    assert!(
        bytes <= 8192,
        "upstream telemetry future grew to {bytes} bytes"
    );
}

#[test]
fn telemetry_rejects_unvalidated_identity_header_configuration() {
    for name in [
        "x-authenticated-user",
        "x-ssl-client-cert",
        "x-client-ip",
        "x-envoy-external-address",
    ] {
        let mut config = fluxheim_config::Config::default();
        config.logging.access.enabled = false;
        config.logging.access.request_id_header = name.into();
        let result = RequestTelemetry::new(&config, Vec::new());
        assert!(result.is_err(), "accepted unsafe request-ID header: {name}");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[test]
#[cfg(not(feature = "privacy-mode"))]
fn correlation_headers_do_not_create_or_replace_identity_headers() {
    for name in ["x-request-id", "X-Correlation-ID"] {
        for trusted in [false, true] {
            let mut telemetry = telemetry(trusted);
            Arc::make_mut(&mut telemetry.access).request_id_header = name.into();
            let mut request = request(&[
                (name, "inbound-id"),
                ("x-authenticated-user", "original-user"),
            ]);
            let completion = telemetry.begin(&mut request);
            assert_eq!(
                unique_header(&request, "x-authenticated-user"),
                Some("original-user")
            );
            assert!(unique_header(&request, "x-ssl-client-cert").is_none());
            assert!(unique_header(&request, "x-client-ip").is_none());
            let id = completion.0.context.request_id.as_deref().unwrap();
            assert_eq!(id == "inbound-id", trusted);
            assert_eq!(unique_header(&request, name), Some(id));
        }
    }
}

#[tokio::test]
#[cfg(all(feature = "otel-tracing", not(feature = "privacy-mode")))]
async fn outbound_header_removal_does_not_remove_local_context_or_reinsert_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() < 4096);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(!head.contains("traceparent:"));
        assert!(!head.contains("x-request-id:"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let mut request = request(&[("traceparent", PARENT), ("x-request-id", "local-only")]);
    let completion = telemetry(true).begin(&mut request);
    let policy =
        crate::native_http1_route_request_headers::NativeRouteRequestHeaderPolicy::from_overlay(
            &fluxheim_config::RequestHeaderPolicyOverlayConfig {
                enabled: Some(true),
                unset: vec!["traceparent".into(), "x-request-id".into()],
                ..Default::default()
            },
        );
    policy.apply(&mut request, None);
    let upstream = crate::NativeHttp1Upstream::new(address.to_string());
    let response = completion.scope(upstream.send(&mut request)).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        completion.0.context.request_id.as_deref(),
        Some("local-only")
    );
    assert_eq!(completion.0.context.attempts.load(Ordering::Relaxed), 1);
    origin.await.unwrap();
}

#[test]
#[cfg(feature = "privacy-mode")]
fn privacy_build_never_generates_correlation() {
    let completion = telemetry(true).begin(&mut request(&[
        ("traceparent", PARENT),
        ("x-request-id", "secret"),
    ]));
    assert!(completion.0.context.request_id.is_none());
    assert!(completion.0.context.trace.is_none());
}
