use super::*;
use crate::{NativeHttp1RequestBody, NativeHttp1TlsClientIdentity};

fn request() -> NativeHttp1Request {
    NativeHttp1Request {
        method: "GET".into(),
        peer_addr: Some("127.0.0.1:1234".parse().unwrap()),
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: true,
        tls_identity: Some(NativeHttp1TlsClientIdentity {
            cipher: Some("TLS_AES_128_GCM_SHA256".into()),
            version: Some("TLSv1.3".into()),
            organization: Some("Fixture Organization".into()),
            serial_number: Some("1234".into()),
            cert_sha256: Some("ab".repeat(32)),
        }),
        geo_context: None,
        target: "/item?q=1".into(),
        version: fluxheim_protocol::Http1Version::Http11,
        headers: vec![
            ("host".into(), "public.example.test".into()),
            ("user-agent".into(), "fixture".into()),
            ("x-request-id".into(), "inbound-diagnostic".into()),
            ("x-real-ip".into(), "198.51.100.9".into()),
        ],
        body: NativeHttp1RequestBody::empty(),
        trailers: Vec::new(),
    }
}

#[test]
fn supported_request_variables_have_native_values() {
    let request = request();
    for (variable, expected) in [
        ("tls.cipher", "TLS_AES_128_GCM_SHA256"),
        ("tls.client_cert_organization", "Fixture Organization"),
        ("http.user-agent", "fixture"),
        ("http.upgrade", ""),
        ("host", "public.example.test"),
        ("path", "/item"),
        ("scheme", "https"),
        ("uri", "/item?q=1"),
        ("query", "q=1"),
        ("request_id", "inbound-diagnostic"),
    ] {
        let template = format!("{{{variable}}}");
        fluxheim_config::config_header::validate_dynamic_header_template(
            "headers.request",
            "x-test",
            &template,
        )
        .unwrap();
        assert_eq!(
            render_native_request_header_template(&template, &request, None).unwrap(),
            expected
        );
    }
    assert_eq!(
        render_native_request_header_template(
            "{tls.version}:{tls.client_cert_serial}",
            &request,
            None
        )
        .unwrap(),
        "TLSv1.3:1234"
    );
    assert_eq!(
        render_native_request_header_template("{tls.client_cert_sha256}", &request, None).unwrap(),
        "ab".repeat(32)
    );
}

#[test]
fn same_header_template_reads_after_removal_not_original_request() {
    let mut request = request();
    let mut config = RequestHeaderPolicyConfig::default();
    config.add.insert("host".into(), "{host}".into());
    config.add.insert("x-later-host".into(), "{host}".into());
    NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut request, None);
    assert!(request_header_value(&request, "host").is_none());
    assert!(request_header_value(&request, "x-later-host").is_none());
}

#[test]
fn diagnostic_template_is_a_header_read_not_independent_identity() {
    assert_eq!(
        render_native_request_header_template("{request_id}", &request(), None).unwrap(),
        "inbound-diagnostic"
    );
}

#[cfg(feature = "privacy-mode")]
#[test]
fn privacy_strips_known_identity_fields_but_is_not_a_custom_header_anonymizer() {
    for enabled in [false, true] {
        let mut request = request();
        request
            .headers
            .push(("x-custom-client".into(), "application-value".into()));
        let config = RequestHeaderPolicyConfig {
            enabled,
            strip_inbound_client_ip_headers: false,
            ..Default::default()
        };
        NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut request, None);
        assert!(request_header_value(&request, "x-real-ip").is_none());
        assert_eq!(
            request_header_value(&request, "x-custom-client"),
            Some("application-value")
        );
        assert_eq!(
            render_native_request_header_template("{remote_addr}", &request, None).unwrap(),
            ""
        );
    }
}

#[test]
fn template_input_and_rendering_limits_are_enforced_without_truncation() {
    let mut request = request();
    let render = |template: &str, request: &NativeHttp1Request| {
        render_native_request_header_template(template, request, None)
    };
    for value in [
        "{http.cookie}",
        "{http.authorization}",
        "{http.custom}",
        "}{host}",
        "{unknown}",
        "bad\nvalue",
    ] {
        assert!(render(value, &request).is_none());
    }
    assert_eq!(render("text-{http.upgrade}", &request).unwrap(), "text-");
    request
        .headers
        .push(("User-Agent".into(), "another".into()));
    assert!(render("{http.user-agent}", &request).is_none());
    request.headers.pop();
    request.headers[1].1 = "value\tsecond".into();
    assert!(render("{http.user-agent}", &request).is_none());
    request.headers[1].1 = "x".repeat(4096);
    assert_eq!(
        render("{http.user-agent}{http.user-agent}", &request)
            .unwrap()
            .len(),
        8192
    );
    assert!(render("{http.user-agent}{http.user-agent}x", &request).is_none());
    assert!(render(&"{http.upgrade}".repeat(65), &request).is_none());
}

#[test]
fn absent_tls_context_clears_all_supplied_identity_headers() {
    let mut config = RequestHeaderPolicyConfig::default();
    let mut request = request();
    request.downstream_tls = false;
    for variable in [
        "cipher",
        "version",
        "client_cert_sha256",
        "client_cert_organization",
        "client_cert_serial",
    ] {
        let name = format!("x-{variable}");
        config
            .add
            .insert(name.clone(), format!("{{tls.{variable}}}"));
        request.headers.push((name, "untrusted".into()));
    }
    assert!(NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut request, None));
    for name in config.add.keys() {
        assert!(request_header_value(&request, name).is_none());
    }
}

#[test]
fn aggregate_request_header_budget_includes_replacements_and_appends() {
    let mut config = RequestHeaderPolicyConfig::default();
    for index in 0..7 {
        config
            .add
            .insert(format!("x-field-{index}"), "a".repeat(8192));
    }
    assert!(NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut request(), None));
    config
        .append
        .insert("x-example".into(), HeaderValues::One("a".repeat(8192)));
    assert!(!NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut request(), None));
}
