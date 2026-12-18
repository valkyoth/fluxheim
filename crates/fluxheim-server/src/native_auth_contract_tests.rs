use super::*;

#[path = "native_auth_timeout_tests.rs"]
mod timeout_tests;

fn auth() -> NativeAuthRequest {
    NativeAuthRequest::from_config(&fluxheim_config::AuthRequestConfig {
        enabled: true,
        url: Some("http://127.0.0.1:4180/auth".into()),
        forward_headers: [
            "X-Real-IP",
            "x-forwarded-for",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "x-original-uri",
            "cookie",
        ]
        .map(str::to_owned)
        .into(),
        ..Default::default()
    })
    .unwrap()
}

fn request() -> NativeHttp1Request {
    NativeHttp1Request {
        method: "GET".into(),
        target: "/private".into(),
        peer_addr: None,
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: false,
        tls_identity: None,
        geo_context: None,
        version: fluxheim_protocol::Http1Version::Http11,
        headers: vec![("host".into(), "proxy.test".into())],
        body: crate::NativeHttp1RequestBody::empty(),
        trailers: Vec::new(),
    }
}

#[test]
fn auth_projection_rejects_repeated_credentials_and_custom_singletons() {
    let mut policy = auth();
    for name in ["Authorization", "X-Account"] {
        policy.forward_headers = vec![name.into()];
        let mut req = request();
        req.headers.push((name.into(), "".into()));
        req.headers
            .push((name.to_ascii_lowercase(), "second".into()));
        assert!(policy.input(&req).is_err());
    }
    let mut req = request();
    policy.forward_headers = vec!["x-forwarded-prefix".into()];
    req.headers
        .push(("X-Forwarded-Prefix".into(), "/ignored".into()));
    assert!(policy.input(&req).unwrap().headers.is_empty());
}

#[test]
fn auth_context_omits_unavailable_metadata_without_inbound_fallback() {
    let mut request = request();
    request.headers.clear();
    request.effective_client_addr = Some("192.0.2.12:1000".parse().unwrap());
    for name in [
        "x-real-ip",
        "X-Real-Ip",
        "X-Forwarded-For",
        "x-forwarded-for",
        "X-Forwarded-Host",
        "x-forwarded-proto",
        "x-original-uri",
    ] {
        request.headers.push((name.into(), "untrusted".into()));
    }
    request.headers.extend([
        ("Cookie".into(), "a=1".into()),
        ("cookie".into(), "b=2".into()),
    ]);
    let expected = vec![
        ("X-Forwarded-Proto".to_owned(), "http".to_owned()),
        ("x-original-uri".into(), "/private".into()),
        ("cookie".into(), "a=1; b=2".into()),
    ];
    assert_eq!(project(&request), expected);
    request.headers.push(("Host".into(), "".into()));
    assert_eq!(project(&request), expected);
    request
        .headers
        .extend([("Host".into(), "a".into()), ("host".into(), "b".into())]);
    assert_eq!(project(&request), expected);
}

fn project(request: &NativeHttp1Request) -> Vec<(String, String)> {
    auth()
        .input(request)
        .unwrap()
        .headers
        .into_iter()
        .map(|(name, value)| (name, value.try_with_secret(str::to_owned).unwrap()))
        .collect()
}

#[test]
fn auth_context_uses_transport_not_effective_client_or_forwarded_scheme() {
    let mut request = request();
    request.peer_addr = Some("127.0.0.1:12345".parse().unwrap());
    request.effective_client_addr = Some("192.0.2.12:1000".parse().unwrap());
    request.downstream_tls = true;
    for name in [
        "x-real-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ] {
        request.headers.push((name.into(), "untrusted".into()));
    }
    let output: std::collections::BTreeMap<_, _> = project(&request).into_iter().collect();
    for field in ["X-Real-IP", "x-forwarded-for"] {
        assert_eq!(
            output.get(field).map(String::as_str),
            if cfg!(feature = "privacy-mode") {
                None
            } else {
                Some("127.0.0.1")
            }
        );
    }
    assert_eq!(output["X-Forwarded-Host"], "proxy.test");
    assert_eq!(output["X-Forwarded-Proto"], "https");
}

#[test]
fn auth_timeout_preserves_distinct_phase_budgets_in_transport_policy() {
    let make = |connect_timeout_secs, read_timeout_secs| {
        NativeAuthRequest::from_config(&fluxheim_config::AuthRequestConfig {
            enabled: true,
            url: Some("http://127.0.0.1:4180/auth".into()),
            connect_timeout_secs,
            read_timeout_secs,
            ..Default::default()
        })
        .unwrap()
    };
    assert_ne!(make(1, 5), make(5, 1));
    for (connect, read) in [(1, 5), (5, 1)] {
        let deadlines = make(connect, read).client_config().timeouts();
        let seconds = |n| Some(Duration::from_secs(n));
        assert_eq!(deadlines.global, seconds(6));
        assert_eq!(deadlines.resolve, seconds(connect));
        assert_eq!(deadlines.connect, seconds(connect));
        assert_eq!(deadlines.send_request, seconds(read));
        assert_eq!(deadlines.recv_response, seconds(read));
        assert_eq!(deadlines.recv_body, seconds(read));
    }
}
