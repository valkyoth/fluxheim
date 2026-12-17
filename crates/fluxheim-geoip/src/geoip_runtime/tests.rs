use super::{
    GeoIpPolicyUsage, GeoIpRuntime, admitted_geoip_total, normalized_asn, normalized_country,
    open_verified_mmdb, read_verified_mmdb_with_post_read,
};
use fluxheim_config::{GeoIpConfig, GeoIpDatabaseConfig, GeoIpProvider};

fn test_database(path: &std::path::Path) -> GeoIpDatabaseConfig {
    GeoIpDatabaseConfig {
        provider: GeoIpProvider::Maxmind,
        path: path.to_path_buf(),
        sha256: "a".repeat(64),
        min_build_epoch: 1,
    }
}

fn trusted_test_file(label: &str, contents: &[u8]) -> std::path::PathBuf {
    let directory = fluxheim_common::test_support::unique_temp_path(label);
    std::fs::create_dir_all(&directory).unwrap();
    let path = fluxheim_common::test_support::safe_child_path(&directory, "test.mmdb");
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn normalizes_country_codes() {
    assert_eq!(normalized_country("se").as_deref(), Some("SE"));
    assert_eq!(normalized_country(" USA "), None);
    assert_eq!(normalized_country("1A"), None);
    assert_eq!(normalized_country(&"A".repeat(4096)), None);
}

#[test]
fn normalizes_circl_asn_strings() {
    assert_eq!(normalized_asn("13335"), Some(13_335));
    assert_eq!(normalized_asn("0"), None);
    assert_eq!(normalized_asn("+13335"), None);
    assert_eq!(normalized_asn("13335 "), None);
    assert_eq!(normalized_asn("4294967296"), None);
    assert_eq!(normalized_asn(&"1".repeat(11)), None);
}

#[test]
fn aggregate_limit_rejects_before_mmdb_parse() {
    let path = trusted_test_file("geoip-aggregate-limit", b"not-a-valid-mmdb");
    let config = GeoIpConfig {
        enabled: true,
        fallback_enabled: true,
        databases: vec![test_database(&path), test_database(&path)],
        max_resident_bytes: fluxheim_config::ByteSize::from_bytes(24),
        ..Default::default()
    };

    let error = GeoIpRuntime::from_config(&config, GeoIpPolicyUsage::default()).unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("total GeoIP database size"));
    assert!(!error.to_string().contains("failed to parse"));
    let mut single = config;
    single.databases.truncate(1);
    let error = GeoIpRuntime::from_config(&single, GeoIpPolicyUsage::default()).unwrap_err();
    assert!(error.to_string().contains("SHA-256 mismatch"));
    single.databases[0].sha256.clear();
    assert_eq!(
        GeoIpRuntime::from_config(&single, GeoIpPolicyUsage::default())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn aggregate_limit_rejects_database_exceeding_remaining_allowance() {
    assert_eq!(admitted_geoip_total(6, 4, 10).unwrap(), 10);
    let error = admitted_geoip_total(6, 5, 10).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(windows)]
#[test]
fn ordinary_and_verbatim_drive_paths_open_the_same_database() {
    let bytes = b"fixture database";
    let file = trusted_test_file("geoip-drive-paths", bytes);
    let canonical = file.canonicalize().unwrap();
    let name = canonical.to_str().unwrap();
    let ordinary = std::path::Path::new(name.strip_prefix(r"\\?\").unwrap());
    for path in [ordinary, canonical.as_path()] {
        let verified = open_verified_mmdb(path, 64).unwrap();
        let actual = read_verified_mmdb_with_post_read(verified, |_| {}).unwrap();
        assert_eq!(actual, bytes);
    }
}

#[test]
fn runtime_boundary_rejects_excessive_database_count() {
    let config = GeoIpConfig {
        enabled: true,
        fallback_enabled: true,
        databases: (0..=fluxheim_config::config_geoip::MAX_GEOIP_DATABASES)
            .map(|_| test_database(std::path::Path::new("/missing.mmdb")))
            .collect(),
        ..Default::default()
    };

    let error = GeoIpRuntime::from_config(&config, GeoIpPolicyUsage::default()).unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("GeoIP requires 1..=8 databases"));
}

#[cfg(unix)]
#[test]
fn rejects_writable_database_and_parent() {
    use std::os::unix::fs::PermissionsExt as _;

    let file = trusted_test_file("geoip-writable-file", b"database");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let file_error = open_verified_mmdb(&file, 64).unwrap_err();
    assert_eq!(file_error.kind(), std::io::ErrorKind::PermissionDenied);

    let parent = fluxheim_common::test_support::unique_temp_path("geoip-writable-parent");
    std::fs::create_dir_all(&parent).unwrap();
    let child = fluxheim_common::test_support::safe_child_path(&parent, "test.mmdb");
    std::fs::write(&child, b"database").unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
    let parent_error = open_verified_mmdb(&child, 64).unwrap_err();
    assert_eq!(parent_error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn rejects_database_modified_during_read() {
    let path = trusted_test_file("geoip-read-change", b"first-database");
    // Two writes can share a filesystem clock tick. Give the first write a
    // distinct timestamp so the metadata-change check is deterministic.
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    let verified = open_verified_mmdb(&path, 64).unwrap();
    let error = read_verified_mmdb_with_post_read(verified, |_| {
        std::fs::write(&path, b"other-database").unwrap();
    })
    .unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("changed while reading"));
}

#[test]
fn rejects_database_growth_without_growing_admitted_buffer() {
    use std::io::Write as _;

    let path = trusted_test_file("geoip-read-growth", b"database");
    let verified = open_verified_mmdb(&path, 64).unwrap();
    let admitted_len = usize::try_from(verified.byte_len).unwrap();
    let observed_capacity = std::cell::Cell::new(usize::MAX);
    let error = read_verified_mmdb_with_post_read(verified, |capacity| {
        observed_capacity.set(capacity);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"x").unwrap();
    })
    .unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("grew while reading"));
    assert_eq!(observed_capacity.get(), admitted_len);
}

#[test]
fn rejects_database_that_becomes_shorter_before_exact_read() {
    let path = trusted_test_file("geoip-read-shorter", b"database");
    let verified = open_verified_mmdb(&path, 64).unwrap();
    std::fs::write(&path, b"short").unwrap();
    let error = read_verified_mmdb_with_post_read(verified, |_| {}).unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("became shorter while reading"));
}
