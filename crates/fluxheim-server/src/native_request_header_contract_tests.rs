use super::*;
use crate::{NativeHttp1RequestBody, NativeHttp1TlsClientIdentity};

fn render_native_request_header_template(
    value: &str,
    request: &NativeHttp1Request,
    context: Option<&RouteCaptures<'_>>,
) -> Option<String> {
    render_request_template(value, request, context, &[])
}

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
fn custom_identity_aliases_are_stripped_before_mutations_even_when_disabled() {
    for enabled in [false, true] {
        let config = RequestHeaderPolicyConfig {
            enabled,
            strip_inbound_client_ip_headers: false,
            additional_identity_headers: vec!["Vendor-IP".into()],
            ..Default::default()
        };
        let policy = NativeRouteRequestHeaderPolicy::from_policy(&config);
        let mut req = request();
        req.headers.extend([
            ("Vendor-IP".into(), "a".into()),
            ("VENDOR-ip".into(), "b".into()),
            ("Vendor_Ip".into(), "alias".into()),
        ]);
        req.trailers.push(("vendor-ip".into(), "c".into()));
        req.trailers.push(("Vendor_IP".into(), "alias".into()));
        assert!(policy.apply(&mut req, None));
        assert!(
            !req.headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("vendor-ip")
                    || name.eq_ignore_ascii_case("vendor_ip"))
        );
        assert!(req.trailers.is_empty());
        assert_eq!(request_header_value(&req, "user-agent"), Some("fixture"));
    }
}

#[test]
fn protected_header_equivalents_are_removed_but_never_read_as_trusted() {
    let mut req = request();
    let mut config = RequestHeaderPolicyConfig::default();
    config.remove.push("X-Private".into());
    config.add.insert("X-Account".into(), "trusted".into());
    config.add.insert("X_Identity".into(), "ignored".into());
    for field in ["X_PrIvAtE", "X_aCcOuNt"] {
        req.headers.push((field.into(), "discard".into()));
        req.trailers.push((field.into(), "discard".into()));
    }
    req.headers.push(("x-identity".into(), "authorizer".into()));
    assert!(
        NativeRouteRequestHeaderPolicy::from_policy(&config).apply_except(
            &mut req,
            None,
            &["x-identity".into()]
        )
    );
    assert_eq!(request_header_value(&req, "x-account"), Some("trusted"));
    assert_eq!(request_header_value(&req, "x-identity"), Some("authorizer"));
    assert!(
        req.headers
            .iter()
            .chain(&req.trailers)
            .all(|(_, v)| v != "discard" && v != "ignored")
    );
}

#[test]
fn connection_cannot_nominate_generated_or_owned_fields() {
    let mut config = RequestHeaderPolicyConfig::default();
    config.add.insert("x-account".into(), "fixture".into());
    config
        .append
        .insert("x-edge".into(), HeaderValues::Many(vec!["fixture".into()]));
    let policy = NativeRouteRequestHeaderPolicy::from_policy(&config);
    for token in [
        "X-Real-IP",
        "Forwarded",
        "X-Account",
        "X-Edge",
        "X-Auth",
        "X_Auth",
        "X_Account",
        "bad/name",
    ] {
        let mut req = request();
        req.headers
            .push(("Connection".into(), format!("close, {token}")));
        assert!(
            !policy.apply_except(&mut req, None, &["x-auth".into()]),
            "{token}"
        );
    }
}

#[test]
fn forwarding_namespace_and_identity_aliases_are_removed_from_fields_and_trailers() {
    for enabled in [true, false] {
        let mut req = request();
        for name in [
            "X-Forwarded-Custom",
            "X_Forwarded-Custom",
            "Cf_Connecting_Ip",
            "CF-IPCountry",
            "X-Original-URL",
            "X-ARR-SSL",
            "X-Client-Cert",
            "X-Remote-Addr",
        ] {
            req.headers.push((name.into(), "untrusted".into()));
            req.trailers.push((name.into(), "untrusted".into()));
        }
        let policy = NativeRouteRequestHeaderPolicy::from_policy(&RequestHeaderPolicyConfig {
            enabled,
            ..Default::default()
        });
        assert!(policy.apply(&mut req, None));
        assert!(
            req.headers
                .iter()
                .chain(&req.trailers)
                .all(|(_, v)| v != "untrusted")
        );
        assert_eq!(request_header_value(&req, "user-agent"), Some("fixture"));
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
fn self_replacement_keeps_the_public_host_for_all_templates() {
    let mut request = request();
    let mut config = RequestHeaderPolicyConfig::default();
    config.add.insert("host".into(), "{host}".into());
    config.add.insert("x-later-host".into(), "{host}".into());
    NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut request, None);
    assert_eq!(
        request_header_value(&request, "host"),
        Some("public.example.test")
    );
    assert_eq!(
        request_header_value(&request, "x-later-host"),
        Some("public.example.test")
    );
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

#[test]
fn replacements_and_appends_have_one_source_independent_of_field_order() {
    for reverse in [false, true] {
        let mut req = request();
        let mut config = RequestHeaderPolicyConfig::default();
        let mut entries = [
            ("a-first", "{host}|{http.user-agent}|{request_id}"),
            ("host", "private.example.test"),
            ("user-agent", "changed"),
            ("x-request-id", "replacement"),
            ("z-last", "{host}|{http.user-agent}|{request_id}"),
        ];
        if reverse {
            entries.reverse();
        }
        for (name, value) in entries {
            config.add.insert(name.into(), value.into());
        }
        config.append.insert(
            "x-result".into(),
            HeaderValues::One("{host}|{http.user-agent}|{request_id}".into()),
        );
        assert!(NativeRouteRequestHeaderPolicy::from_policy(&config).apply(&mut req, None));
        for name in ["a-first", "z-last", "x-result"] {
            assert_eq!(
                request_header_value(&req, name),
                Some("public.example.test|fixture|inbound-diagnostic")
            );
        }
        assert_eq!(
            request_header_value(&req, "host"),
            Some("private.example.test")
        );
        assert_eq!(request_header_value(&req, "user-agent"), Some("changed"));
        assert_eq!(
            request_header_value(&req, "x-request-id"),
            Some("replacement")
        );
    }
}

#[test]
fn template_inputs_do_not_restore_removed_fields_or_copy_authorizer_outputs() {
    let mut req = request();
    let mut config = RequestHeaderPolicyConfig::default();
    config.remove.push("USER-agent".into());
    config
        .add
        .insert("x-copy".into(), "{http.user-agent}".into());
    config
        .add
        .insert("x-diagnostic".into(), "{request_id}".into());
    config.add.insert("x-request-id".into(), "ignored".into());
    assert!(
        NativeRouteRequestHeaderPolicy::from_policy(&config).apply_except(
            &mut req,
            None,
            &["X-Request-ID".into()]
        )
    );
    assert_eq!(
        request_header_value(&req, "x-request-id"),
        Some("inbound-diagnostic")
    );
    for field in ["x-copy", "x-diagnostic", "user-agent"] {
        assert!(request_header_value(&req, field).is_none());
    }
}

#[cfg(feature = "privacy-mode")]
#[test]
fn forwarding_privacy_does_not_promote_the_socket_peer_to_proxy_metadata() {
    let policy = NativeRouteRequestHeaderPolicy::from_policy(&RequestHeaderPolicyConfig::default());
    let mut req = request();
    let client = policy.resolve_client(&req).unwrap();
    assert_eq!(client.address, req.peer_addr);
    assert!(policy.apply_resolved(&mut req, None, &[], &client));
    assert!(req.effective_client_addr.is_none());
    assert!(request_header_value(&req, "x-real-ip").is_none());
    let source = Some("192.0.2.10:5555".parse().unwrap());
    req.effective_client_addr = source;
    assert!(policy.apply(&mut req, None));
    assert_eq!(req.effective_client_addr, source);
}

#[cfg(not(feature = "privacy-mode"))]
#[test]
fn forwarding_ignores_untrusted_fields_without_stripping_and_respects_listener_source() {
    let mut policy = NativeRouteRequestHeaderPolicy::from_policy(&RequestHeaderPolicyConfig {
        x_forwarded_for: ForwardedClientIpHeaderMode::Append,
        strip_inbound_client_ip_headers: false,
        forwarded: true,
        ..Default::default()
    });
    let spoofed = || {
        let mut req = request();
        req.headers
            .push(("x-forwarded-for".into(), "192.0.2.10".into()));
        req.headers
            .push(("cf-connecting-ip".into(), "192.0.2.10".into()));
        req
    };
    let mut req = spoofed();
    assert!(policy.apply(&mut req, None));
    assert_eq!(
        request_header_value(&req, "x-forwarded-for"),
        Some("127.0.0.1")
    );
    assert!(request_header_value(&req, "cf-connecting-ip").is_none());
    policy.set_trusted_sources(vec![
        ProxyProtocolTrustedSource::parse("127.0.0.1").unwrap(),
    ]);
    let mut req = spoofed();
    req.effective_client_addr = Some("[2001:db8::42]:5555".parse().unwrap());
    assert!(policy.apply(&mut req, None));
    assert_eq!(
        request_header_value(&req, "x-forwarded-for"),
        Some("2001:db8::42, 127.0.0.1")
    );
    assert_eq!(
        request_header_value(&req, "x-real-ip"),
        Some("2001:db8::42")
    );
    assert_eq!(
        request_header_value(&req, "forwarded"),
        Some("for=\"[2001:db8::42]\";host=\"public.example.test\";proto=https")
    );
    assert_eq!(req.peer_addr.unwrap().port(), 1234);
    assert_eq!(req.effective_client_addr.unwrap().port(), 5555);
    let mut req = spoofed();
    req.peer_addr = None;
    assert!(policy.apply(&mut req, None));
    for field in [
        "x-real-ip",
        "x-forwarded-for",
        "forwarded",
        "cf-connecting-ip",
    ] {
        assert!(request_header_value(&req, field).is_none());
    }
}
