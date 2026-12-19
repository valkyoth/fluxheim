use super::*;

#[test]
fn stream_trusted_sources_match_exact_and_cidr() {
    let exact = StreamSourceMatcher::parse("127.0.0.1", "trusted proxy").unwrap();
    assert!(exact.matches("127.0.0.1".parse().unwrap()));
    assert!(!exact.matches("127.0.0.2".parse().unwrap()));

    let cidr = StreamSourceMatcher::parse("10.0.0.0/24", "trusted proxy").unwrap();
    assert!(cidr.matches("10.0.0.42".parse().unwrap()));
    assert!(!cidr.matches("10.0.1.42".parse().unwrap()));

    assert!(StreamSourceMatcher::parse("10.0.0.0/64", "trusted proxy").is_err());
}

#[test]
fn stream_source_policy_denies_before_allowing() {
    let policy = StreamSourcePolicy::from_route(&StreamRouteConfig {
        name: "tcp".to_owned(),
        listen: vec!["127.0.0.1:12345".to_owned()],
        upstream: Some("127.0.0.1:5432".to_owned()),
        allow_sources: vec!["10.0.0.0/8".to_owned()],
        deny_sources: vec!["10.0.0.13".to_owned()],
        ..StreamRouteConfig::default()
    })
    .unwrap();

    assert!(policy.source_allowed(Some("10.0.0.12:1234".parse().unwrap())));
    assert!(!policy.source_allowed(Some("10.0.0.13:1234".parse().unwrap())));
    assert!(!policy.source_allowed(Some("192.0.2.10:1234".parse().unwrap())));
    assert!(!policy.source_allowed(None));

    let policy = StreamSourcePolicy::from_route(&StreamRouteConfig {
        name: "tcp".to_owned(),
        listen: vec!["127.0.0.1:12345".to_owned()],
        upstream: Some("127.0.0.1:5432".to_owned()),
        deny_sources: vec!["192.0.2.0/24".to_owned()],
        ..StreamRouteConfig::default()
    })
    .unwrap();
    assert!(!policy.source_allowed(None));
    assert!(policy.source_allowed(Some("10.0.0.12:1234".parse().unwrap())));
    assert!(!policy.source_allowed(Some("192.0.2.10:1234".parse().unwrap())));
}

#[test]
fn stream_source_policy_needs_an_identity_only_when_filtering() {
    for (allow, deny) in [(false, false), (true, false), (false, true), (true, true)] {
        let policy = StreamSourcePolicy::from_route(&StreamRouteConfig {
            allow_sources: allow
                .then(|| "198.51.100.0/24".to_owned())
                .into_iter()
                .collect(),
            deny_sources: deny
                .then(|| "198.51.100.9".to_owned())
                .into_iter()
                .collect(),
            ..Default::default()
        })
        .unwrap();
        for missing in [
            None,
            Some("0.0.0.0:1"),
            Some("[::]:1"),
            Some("[::ffff:0.0.0.0]:1"),
        ] {
            assert_eq!(
                policy.source_allowed(missing.map(|s| s.parse().unwrap())),
                !allow && !deny
            );
        }
        let allowed = |addr: &str| policy.source_allowed(Some(addr.parse().unwrap()));
        assert!(allowed("198.51.100.1:1234"));
        assert_eq!(allowed("198.51.100.9:1234"), !deny);
        assert_eq!(allowed("[::ffff:198.51.100.9]:1234"), !deny);
        assert_eq!(allowed("203.0.113.1:1234"), !allow);
    }
}

#[test]
fn stream_dns_rebind_guard_rejects_private_resolved_addresses() {
    assert!(!stream_dns_resolved_address_allowed(
        "127.0.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "10.0.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "169.254.169.254".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "100.64.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "198.18.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "240.0.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed("::1".parse().unwrap()));
    assert!(!stream_dns_resolved_address_allowed(
        "fc00::1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "2001:db8::1".parse().unwrap()
    ));
    for address in [
        "192.0.0.8",
        "192.0.0.170",
        "64:ff9b::1",
        "64:ff9b:1::1",
        "100::1",
        "100:0:0:1::1",
        "2001:2::1",
        "2002::1",
        "3fff::1",
        "5f00::1",
        "fec0::1",
    ] {
        assert!(
            !stream_dns_resolved_address_allowed(address.parse().unwrap()),
            "special-purpose address {address} must not pass DNS admission"
        );
    }
    assert!(!stream_dns_resolved_address_allowed(
        "::ffff:127.0.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "::ffff:10.0.0.1".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "::ffff:169.254.169.254".parse().unwrap()
    ));
    assert!(!stream_dns_resolved_address_allowed(
        "::127.0.0.1".parse().unwrap()
    ));
    assert!(stream_dns_resolved_address_allowed(
        "1.1.1.1".parse().unwrap()
    ));
    assert!(stream_dns_resolved_address_allowed(
        "192.0.0.9".parse().unwrap()
    ));
    assert!(stream_dns_resolved_address_allowed(
        "192.0.0.10".parse().unwrap()
    ));
    assert!(stream_dns_resolved_address_allowed(
        "::ffff:1.1.1.1".parse().unwrap()
    ));
    assert!(stream_dns_resolved_address_allowed(
        "2606:4700:4700::1111".parse().unwrap()
    ));
}

#[test]
fn mapped_stream_source_matches_ipv4_deny_and_trusted_peer_scope() {
    let route = StreamRouteConfig {
        name: "mapped".into(),
        listen: vec!["127.0.0.1:18080".into()],
        upstream: Some("127.0.0.1:19001".into()),
        deny_sources: vec!["192.0.2.0/24".into()],
        ..Default::default()
    };
    route.validate().unwrap();
    let policy = StreamSourcePolicy::from_route(&route).unwrap();
    assert!(!policy.source_allowed(Some("192.0.2.1:5000".parse().unwrap())));
    assert!(!policy.source_allowed(Some("[::ffff:192.0.2.1]:5000".parse().unwrap())));
    let mut route = route;
    route.deny_sources = vec!["::ffff:192.0.2.0/120".into()];
    route.allow_sources = vec!["192.0.0.0/16".into()];
    route.downstream_proxy_protocol = DownstreamProxyProtocol::V1;
    route.trusted_proxies = vec!["::ffff:127.0.0.1/128".into()];
    route.validate().unwrap();
    let policy = StreamSourcePolicy::from_route(&route).unwrap();
    assert!(!policy.source_allowed(Some("192.0.2.1:5000".parse().unwrap())));
    assert!(policy.source_allowed(Some("[::ffff:192.0.3.1]:5000".parse().unwrap())));
    let sources = parse_stream_trusted_sources(&route).unwrap();
    assert!(sources[0].contains("127.0.0.1".parse().unwrap()));
    assert!(!sources[0].contains("127.0.0.2".parse().unwrap()));
    route.trusted_proxies = vec!["::ffff:0.0.0.0/96".into()];
    assert!(route.validate().is_err());
    assert!(parse_stream_trusted_sources(&route).is_err());
}

#[test]
fn stream_trusted_matchers_have_a_bounded_list() {
    let mut route = StreamRouteConfig {
        name: "bounded".into(),
        listen: vec!["127.0.0.1:18080".into()],
        upstream: Some("127.0.0.1:19001".into()),
        downstream_proxy_protocol: DownstreamProxyProtocol::V1,
        trusted_proxies: (0..256).map(|i| format!("192.0.2.{i}")).collect(),
        ..Default::default()
    };
    route.validate().unwrap();
    route.trusted_proxies.push("2001:db8::1".into());
    assert!(route.validate().is_err());
}

#[test]
fn padded_stream_matcher_is_rejected_at_validation_and_construction() {
    let route = StreamRouteConfig {
        name: "padded".into(),
        listen: vec!["127.0.0.1:18080".into()],
        upstream: Some("127.0.0.1:19001".into()),
        allow_sources: vec![" 127.0.0.1/32 ".into()],
        ..Default::default()
    };
    assert!(route.validate().is_err());
    assert!(StreamSourcePolicy::from_route(&route).is_err());
}
