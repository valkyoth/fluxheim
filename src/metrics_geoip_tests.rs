use super::*;
use prometheus::Encoder;

fn db(bytes: u64) -> GeoIpDatabaseInfo {
    GeoIpDatabaseInfo {
        provider: fluxheim_config::GeoIpProvider::Maxmind,
        bytes,
        build_epoch: 100,
    }
}

fn scrape(geo: &Geography) -> String {
    let registry = prometheus::Registry::new();
    registry.register(Box::new(geo.clone())).unwrap();
    let mut buffer = vec![];
    prometheus::TextEncoder::new()
        .encode(&registry.gather(), &mut buffer)
        .unwrap();
    String::from_utf8(buffer).unwrap()
}

fn event() -> GeoIpRequest<'static> {
    GeoIpRequest {
        vhost: "shop",
        country: Some("SE"),
        asn: GeoIpAsn::Listed(64500),
        decision: Some("deny"),
        status: Some(403),
        bytes: 42,
        completed: true,
    }
}

#[test]
fn active_generation_reports_verified_sizes_age_and_bounded_dimensions() {
    let geo = Geography::new().unwrap();
    assert!(scrape(&geo).is_empty());
    let recorder = geo.activate(&[db(777), db(222)], &[64500]).unwrap();
    recorder.lookup("country_asn", Duration::from_micros(20));
    recorder.request(event());
    recorder.request(GeoIpRequest {
        status: Some(500),
        country: None,
        decision: None,
        asn: GeoIpAsn::Listed(123456),
        ..event()
    });
    recorder.request(GeoIpRequest {
        status: None,
        completed: false,
        decision: None,
        asn: GeoIpAsn::Unknown,
        country: Some("invalid"),
        ..event()
    });
    recorder.reload_failed();
    let text = scrape(&geo);
    for expected in [
        r#"fluxheim_geoip_database_bytes{database="1",provider="maxmind"} 777"#,
        r#"fluxheim_geoip_database_bytes{database="2",provider="maxmind"} 222"#,
        "fluxheim_geoip_reload_failures_total 1",
        r#"fluxheim_geoip_requests_total{country="SE",vhost="shop"} 1"#,
        r#"fluxheim_geoip_requests_total{country="unknown",vhost="shop"} 2"#,
        r#"fluxheim_geoip_response_body_bytes_total{country="unknown",vhost="shop"} 42"#,
        r#"fluxheim_geoip_lookups_total{result="country_asn"} 1"#,
        r#"fluxheim_geoip_lookup_duration_seconds_count{result="country_asn"} 1"#,
        r#"fluxheim_geoip_policy_decisions_total{country="SE",outcome="deny",vhost="shop"} 1"#,
        r#"fluxheim_geoip_errors_total{country="SE",status_class="4xx",vhost="shop"} 1"#,
        r#"fluxheim_geoip_errors_total{country="unknown",status_class="5xx",vhost="shop"} 1"#,
        r#"fluxheim_geoip_errors_total{country="unknown",status_class="incomplete",vhost="shop"} 1"#,
        r#"fluxheim_geoip_asn_requests_total{asn="64500",vhost="shop"} 1"#,
        r#"fluxheim_geoip_asn_requests_total{asn="other",vhost="shop"} 1"#,
        r#"fluxheim_geoip_asn_requests_total{asn="unknown",vhost="shop"} 1"#,
    ] {
        assert!(text.contains(expected), "missing {expected}");
    }
    assert!(!text.contains(r#"asn="123456""#) && !text.contains(r#"country="invalid""#));
    let active = geo.active.load_full().unwrap();
    for (now, age) in [(7, 0), (1000, 900)] {
        active.update_age(now);
        assert_eq!(active.age.with_label_values(&["1", "maxmind"]).get(), age);
    }
}

#[test]
fn disable_and_allowlist_changes_cannot_republish_old_asns() {
    let geo = Geography::new().unwrap();
    let old = geo.activate(&[db(100), db(200)], &[64500]).unwrap();
    old.request(event());
    let same = geo.activate(&[db(333)], &[64500]).unwrap();
    same.request(event());
    let text = scrape(&geo);
    assert!(!text.contains(r#"database="2""#));
    assert!(text.contains(r#"asn="64500",vhost="shop"} 2"#));
    let restricted = geo.activate(&[db(400)], &[]).unwrap();
    old.request(event());
    restricted.request(event());
    assert!(!scrape(&geo).contains("asn_requests_total"));
    assert!(geo.activate(&[], &[]).is_none());
    restricted.request(event());
    assert!(scrape(&geo).is_empty());
    geo.activate(&[db(500)], &[64501]).unwrap();
    assert!(!scrape(&geo).contains("64500"));
}

#[cfg(feature = "metrics-otlp")]
#[test]
fn full_country_distribution_remains_exportable() {
    let geo = Geography::new().unwrap();
    let recorder = geo.activate(&[db(777)], &[]).unwrap();
    for code in 0u8..250 {
        let bytes = [b'A' + code / 26, b'A' + code % 26];
        recorder.request(GeoIpRequest {
            country: std::str::from_utf8(&bytes).ok(),
            ..event()
        });
    }
    let payload = fluxheim_observability::build_metrics_payload(geo.collect(), "test").unwrap();
    assert!(payload.contains("fluxheim_geoip_requests_total"));
    assert!(payload.contains("fluxheim_geoip_policy_decisions_total"));
    assert!(payload.len() <= 4 * 1024 * 1024);
}
