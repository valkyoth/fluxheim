#![cfg(feature = "runtime")]

use fluxheim_config::{ByteSize, GeoIpConfig, GeoIpDatabaseConfig, GeoIpProvider};
use fluxheim_geoip::{GeoIpLookupError, GeoIpPolicyUsage, GeoIpRuntime};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

// These tests share the same process-wide capacity counter.
static LOAD: Mutex<()> = Mutex::new(());

const BOTH: GeoIpPolicyUsage = GeoIpPolicyUsage {
    country: true,
    asn: true,
};

// One IPv4 node. Both halves point at the same record after the MMDB separator.
fn database(kind: &str, record: &[u8]) -> GeoIpDatabaseConfig {
    ipv4_database(kind, record, true)
}

fn ipv4_database(kind: &str, record: &[u8], both_halves: bool) -> GeoIpDatabaseConfig {
    // Pointer 1 (node count) represents a network with no record.
    let mut bytes = vec![0, 0, 17, 0, 0, if both_halves { 17 } else { 1 }];
    bytes.extend([0; 16]);
    bytes.extend(record);
    bytes.extend(b"\xab\xcd\xefMaxMind.com\xe9");
    bytes.extend(b"\x5bbinary_format_major_version\xa1\x02\x5bbinary_format_minor_version\xa0");
    bytes.extend(b"\x4bbuild_epoch\x01\x02\x2a\x4ddatabase_type");
    bytes.push(0x40 + u8::try_from(kind.len()).unwrap());
    bytes.extend(kind.as_bytes());
    bytes.extend(b"\x4bdescription\xe0\x4aip_version\xa1\x04\x49languages\x00\x04");
    bytes.extend(b"\x4anode_count\xc1\x01\x4brecord_size\xa1\x18");
    let root = fluxheim_common::test_support::unique_temp_path("geoip-pinned");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("fixture.mmdb");
    std::fs::write(&path, &bytes).unwrap();
    GeoIpDatabaseConfig {
        path,
        provider: GeoIpProvider::Maxmind,
        min_build_epoch: 42,
        sha256: Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect(),
    }
}

fn split_config() -> GeoIpConfig {
    GeoIpConfig {
        enabled: true,
        databases: vec![
            database("GeoLite2-Country", b"\xe1\x47country\xe1\x48iso_code\x42SE"),
            database(
                "GeoLite2-ASN",
                b"\xe1\x58autonomous_system_number\xc2\xfc\x01",
            ),
        ],
        ..Default::default()
    }
}

#[test]
fn reload_preserves_active_data_and_charges_draining_generations() {
    let _guard = LOAD.lock().unwrap();
    let mut config = split_config();
    let size: u64 = config
        .databases
        .iter()
        .map(|db| db.path.metadata().unwrap().len())
        .sum();
    config.max_resident_bytes = ByteSize::from_bytes(size * 2);
    let load = |cfg: &GeoIpConfig| GeoIpRuntime::from_config(cfg, BOTH);
    let active = Arc::new(load(&config).unwrap().unwrap());
    let draining = active.clone();
    drop(active);
    let mut bad = config.clone();
    bad.databases[1].sha256 = "0".repeat(64);
    assert_eq!(
        load(&bad).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    let replacement = load(&config).unwrap().unwrap();
    assert_eq!(
        load(&config).unwrap_err().kind(),
        std::io::ErrorKind::OutOfMemory
    );
    assert_eq!(
        draining
            .lookup("192.0.2.1".parse().unwrap())
            .unwrap()
            .unwrap()
            .asn(),
        Some(64513)
    );
    drop(draining);
    assert!(load(&config).unwrap().is_some());
    drop(replacement);
    config.max_database_bytes = ByteSize::from_bytes(1);
    assert!(
        load(&config)
            .unwrap_err()
            .to_string()
            .contains("exceeds 1 bytes")
    );
    config.max_database_bytes = ByteSize::from_bytes(513 << 20);
    assert_eq!(
        load(&config).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn pin_rejects_replacement_with_identical_size_and_modified_time() {
    let _guard = LOAD.lock().unwrap();
    let config = split_config();
    let path = &config.databases[0].path;
    let before = path.metadata().unwrap();
    let replacement = database("GeoLite2-Country", b"\xe1\x47country\xe1\x48iso_code\x42FI");
    std::fs::write(path, std::fs::read(replacement.path).unwrap()).unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(before.modified().unwrap())
        .unwrap();
    let after = path.metadata().unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    let error = GeoIpRuntime::from_config(&config, BOTH).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("SHA-256 mismatch"));
}

#[test]
fn policy_distinguishes_missing_fields_from_unsupported_address_families() {
    let _guard = LOAD.lock().unwrap();
    let mut config = split_config();
    let runtime = GeoIpRuntime::from_config(&config, BOTH).unwrap().unwrap();
    let v6 = "2001:db8::1".parse().unwrap();
    assert!(
        matches!(runtime.lookup(v6), Err(GeoIpLookupError::Database(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    let v4 = "192.0.2.1".parse().unwrap();
    assert!(runtime.lookup(v4).unwrap().is_some());
    let original_country = config.databases[0].clone();
    config.databases[0] = ipv4_database(
        "GeoLite2-Country",
        b"\xe1\x47country\xe1\x48iso_code\x42SE",
        false,
    );
    let strict = GeoIpRuntime::from_config(&config, BOTH).unwrap().unwrap();
    assert!(strict.lookup("1.2.3.4".parse().unwrap()).unwrap().is_some());
    assert!(
        matches!(strict.lookup(v4), Err(GeoIpLookupError::MissingRequired(Some(ctx))) if ctx.asn() == Some(64513) && ctx.country_iso().is_none())
    );
    config.databases[1] = ipv4_database(
        "GeoLite2-ASN",
        b"\xe1\x58autonomous_system_number\xc2\xfc\x01",
        false,
    );
    let missing = GeoIpRuntime::from_config(&config, BOTH).unwrap().unwrap();
    assert!(matches!(
        missing.lookup(v4),
        Err(GeoIpLookupError::MissingRequired(None))
    ));
    config.databases[0] = original_country;
    let country_only = GeoIpRuntime::from_config(
        &config,
        GeoIpPolicyUsage {
            country: true,
            asn: false,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        country_only.lookup(v4).unwrap().unwrap().country_iso(),
        Some("SE")
    );
    let strict = GeoIpRuntime::from_config(&config, BOTH).unwrap().unwrap();
    assert!(
        matches!(strict.lookup(v4), Err(GeoIpLookupError::MissingRequired(Some(ctx))) if ctx.country_iso() == Some("SE") && ctx.asn().is_none())
    );
    config.databases[0] = database("GeoLite2-Country", b"\xe0");
    let load = |config: &GeoIpConfig| {
        GeoIpRuntime::from_config(config, Default::default())
            .unwrap()
            .unwrap()
    };
    config.fallback_enabled = false;
    assert_eq!(load(&config).lookup(v4).unwrap(), None);
}

#[test]
fn geoopen_unknown_markers_allow_fallback_but_bad_values_do_not() {
    let _guard = LOAD.lock().unwrap();
    for (country, valid) in [
        (&b"\x44None"[..], true),
        (&b"\x47Unknown"[..], true),
        (&b"\x43BAD"[..], false),
    ] {
        let mut record = b"\xe1\x47country\xe2\x48iso_code".to_vec();
        record.extend(country);
        record.extend(b"\x56AutonomousSystemNumber\x410");
        let mut first = database("GeoOpen-Country-ASN", &record);
        first.provider = GeoIpProvider::CirclGeoOpen;
        let mut config = split_config();
        config.databases.insert(0, first);
        let runtime = GeoIpRuntime::from_config(&config, Default::default())
            .unwrap()
            .unwrap();
        let result = runtime.lookup("192.0.2.1".parse().unwrap());
        if valid {
            assert_eq!(result.unwrap().unwrap().country_iso(), Some("SE"));
        } else {
            assert!(matches!(result, Err(GeoIpLookupError::Database(_))));
        }
    }
}

#[test]
fn malformed_record_is_not_a_miss_or_permission_to_fall_back() {
    let _guard = LOAD.lock().unwrap();
    for bad in [
        database(
            "GeoLite2-Country",
            b"\xe1\x47country\xe1\x48iso_code\xc1\x01",
        ),
        database("GeoLite2-ASN", b"\xe1\x58autonomous_system_number\x42SE"),
    ] {
        let mut config = split_config();
        config.databases.insert(0, bad);
        assert_eq!(
            GeoIpRuntime::from_config(&config, BOTH).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        let runtime = GeoIpRuntime::from_config(&config, Default::default())
            .unwrap()
            .unwrap();
        assert!(
            matches!(runtime.lookup("192.0.2.1".parse().unwrap()), Err(GeoIpLookupError::Database(error)) if error.kind() == std::io::ErrorKind::InvalidData)
        );
    }
}

#[test]
fn coverage_requires_usable_records_in_reachable_databases() {
    let _guard = LOAD.lock().unwrap();
    let mut config = split_config();
    let runtime = GeoIpRuntime::from_config(&config, BOTH).unwrap().unwrap();
    let context = runtime
        .lookup("192.0.2.1".parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(context.country_iso(), Some("SE"));
    assert_eq!(context.asn(), Some(64513));
    config.fallback_enabled = false;
    assert!(
        GeoIpRuntime::from_config(&config, BOTH)
            .unwrap_err()
            .to_string()
            .contains("ASN policy")
    );
    config.databases.reverse();
    assert!(
        GeoIpRuntime::from_config(&config, BOTH)
            .unwrap_err()
            .to_string()
            .contains("country policy")
    );
    config.fallback_enabled = true;
    config.databases[0] = database("GeoLite2-ASN", b"\xe0");
    assert!(
        GeoIpRuntime::from_config(&config, BOTH)
            .unwrap_err()
            .to_string()
            .contains("ASN policy")
    );
    config.enabled = false;
    assert!(GeoIpRuntime::from_config(&config, BOTH).is_err());
    assert!(
        GeoIpRuntime::from_config(&config, GeoIpPolicyUsage::default())
            .unwrap()
            .is_none()
    );
}

#[test]
fn pins_provider_and_build_floor_apply_to_every_file_before_activation() {
    let _guard = LOAD.lock().unwrap();
    let mut config = split_config();
    config.fallback_enabled = false;
    let load_error = |cfg: &GeoIpConfig| {
        GeoIpRuntime::from_config(cfg, GeoIpPolicyUsage::default())
            .unwrap_err()
            .to_string()
    };
    config.databases[1].min_build_epoch = 43;
    assert!(load_error(&config).contains("min_build_epoch"));
    config.databases[1].min_build_epoch = 42;
    config.databases[1].provider = GeoIpProvider::CirclGeoOpen;
    assert!(load_error(&config).contains("provider"));
    config.databases[1] = database("Not-ASN", b"\xe0");
    assert!(load_error(&config).contains("provider"));
    config.databases[1] = database("GeoLite2-ASN", b"\xe0");
    std::fs::write(&config.databases[1].path, b"changed").unwrap();
    assert!(load_error(&config).contains("SHA-256 mismatch"));
}
