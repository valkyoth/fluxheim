use super::*;

fn mirror() -> NativeTrafficMirror {
    NativeTrafficMirror::from_config(&fluxheim_config::TrafficMirrorConfig {
        enabled: true,
        base_url: Some("http://127.0.0.1:9002/shadow".into()),
        forward_headers: vec!["cookie".into()],
        ..Default::default()
    })
    .unwrap()
}

fn request() -> NativeHttp1Request {
    NativeHttp1Request {
        method: "GET".into(),
        target: "/shadow".into(),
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
fn mirror_requires_safe_method_and_proven_empty_framing() {
    let mut policy = mirror();
    for method in ["GET", "HEAD", "OPTIONS", "TRACE", "POST"] {
        policy.methods = vec![method.into()];
        let mut req = request();
        req.method = method.into();
        assert_eq!(policy.request(&req).is_some(), method != "POST");
        req.body = crate::NativeHttp1RequestBody::from_vec(vec![42]);
        assert!(policy.request(&req).is_none());
    }
    let policy = mirror();
    for fields in [
        vec![("Transfer-Encoding", "chunked")],
        vec![("Content-Length", "1")],
        vec![("content-length", "0"), ("Content-Length", "1")],
        vec![("content-length", "0, 0")],
        vec![("Trailer", "x-check")],
    ] {
        let mut req = request();
        req.headers
            .extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
        assert!(policy.request(&req).is_none());
    }
    let mut req = request();
    req.headers.push(("Content-Length".into(), "0".into()));
    assert!(policy.request(&req).is_some());
    req.trailers.push(("x-check".into(), "done".into()));
    assert!(policy.request(&req).is_none());
}

#[test]
fn mirror_projects_only_end_to_end_allowlisted_values() {
    let mut request = request();
    let mut policy = mirror();
    for name in [
        "Host",
        "Content-Length",
        "Cache-Control",
        "Expect",
        "Connection",
        "TE",
        "X-Fluxheim-Mirror",
        "X-Fluxheim-Mirror-Signature",
        "X-Hop",
        "X-Forwarded-Prefix",
        "Accept",
    ] {
        policy.forward_headers.push(name.into());
    }
    request.headers.extend([
        ("cookie".into(), "a=1".into()),
        ("COOKIE".into(), "b=2".into()),
        ("connection".into(), "close, x-hop".into()),
        ("x-hop".into(), "ignore".into()),
        ("x-forwarded-prefix".into(), "/ignore".into()),
        ("Content-Length".into(), "0".into()),
        ("cache-control".into(), "public".into()),
        ("expect".into(), "100-continue".into()),
        ("te".into(), "trailers".into()),
        ("x-fluxheim-mirror".into(), "1".into()),
        ("x-fluxheim-mirror-signature".into(), "client".into()),
        ("accept".into(), "one".into()),
        ("accept".into(), "two".into()),
    ]);
    let selected = policy.request(&request).unwrap();
    assert_eq!(
        selected
            .headers
            .into_iter()
            .map(|(name, value)| (name, value.try_with_secret(str::to_owned).unwrap()))
            .collect::<Vec<_>>(),
        [
            ("cookie".into(), "a=1; b=2".into()),
            ("Accept".into(), "one, two".into())
        ]
    );
    policy.forward_headers.push("authorization".into());
    request.headers.extend([
        ("Authorization".into(), "".into()),
        ("authorization".into(), "second".into()),
    ]);
    assert!(policy.request(&request).is_none());
}

#[test]
fn mirror_budget_key_is_shared_by_equal_destinations() {
    let first = mirror();
    let second = mirror();
    assert_eq!(first.slot_key, second.slot_key);
    assert_eq!(first.slot_key, "http://127.0.0.1:9002/shadow");
}
