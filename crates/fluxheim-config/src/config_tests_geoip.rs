use super::*;
use crate::GeoIpConfig;

const GEOIP_GUIDE_BASE: &str = include_str!("../../../examples/geoip/local.toml");

#[test]
fn geoip_observability_requires_explicit_outputs_and_bounded_asns() {
    let mut config = Config::default();
    let mut options = config.geoip.observability.clone();
    assert_eq!(options, Default::default());
    options.validate(&config).unwrap();
    options.metrics = true;
    assert!(options.validate(&config).is_err());
    config.geoip.enabled = true;
    assert!(options.validate(&config).is_err());
    config.metrics.enabled = true;
    let supported = cfg!(all(feature = "geoip", not(feature = "privacy-mode")));
    assert_eq!(
        options.validate(&config).is_ok(),
        supported && cfg!(feature = "metrics")
    );
    config.metrics.enabled = false;
    config.metrics.otlp.enabled = true;
    assert!(options.validate(&config).is_err());
    options.metrics = false;
    options.traces = true;
    config.tracing.enabled = true;
    assert!(options.validate(&config).is_err());
    config.tracing.otlp.enabled = true;
    assert_eq!(
        options.validate(&config).is_ok(),
        supported && cfg!(feature = "otel-otlp")
    );
    options.traces = false;
    options.access_log = true;
    config.logging.access.enabled = true;
    assert!(options.validate(&config).is_err());
    config.logging.access.include_context = true;
    options.asn_allowlist = (1..=32).collect();
    assert_eq!(options.validate(&config).is_ok(), supported);
    for bad in [vec![0], vec![1, 1], (1..=33).collect()] {
        options.asn_allowlist = bad;
        assert!(options.validate(&config).is_err());
    }
    options.asn_allowlist = vec![64500];
    options.access_log = false;
    assert!(options.validate(&config).is_err());
}

#[test]
fn geoip_outputs_compose_individually_and_round_trip() {
    let mut config = GeoIpConfig::default();
    assert!(!toml::to_string(&config).unwrap().contains("observability"));
    for fragment in [
        "[observability]\nmetrics = true\nasn_allowlist = [64500]",
        "[observability]\ntraces = true\nasn_allowlist = []",
    ] {
        toml::from_str::<crate::config_policy_fragment::GeoIpFragment>(fragment)
            .unwrap()
            .apply(&mut config);
    }
    assert!(config.observability.metrics && config.observability.traces);
    assert!(!config.observability.access_log);
    assert!(config.observability.asn_allowlist.is_empty());
    let saved = toml::to_string(&config).unwrap();
    assert_eq!(toml::from_str::<GeoIpConfig>(&saved).unwrap(), config);
    assert!(toml::from_str::<GeoIpConfig>("[observability]\nclient_ip = true").is_err());
}

fn guide_config(source: &str) -> (Config, TestDir) {
    let mut config: Config = toml::from_str(source).unwrap();
    let root = prepare_guide_process_paths(&mut config);
    stage_databases(&mut config, &root);
    (config, root)
}

fn stage_databases(config: &mut Config, root: &TestDir) {
    for (index, db) in config.geoip.databases.iter_mut().enumerate() {
        db.path = root.child(&format!("db-{index}.mmdb"));
        fs::write(&db.path, b"config checks file trust, not the MMDB format").unwrap();
    }
}

#[test]
fn geoip_guide_base_matches_feature_contract() {
    let (config, _root) = guide_config(GEOIP_GUIDE_BASE);
    #[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
    config.validate().unwrap();
    #[cfg(not(feature = "geoip"))]
    assert_eq!(config.validate(), Err(ConfigError::GeoIpNotCompiled));
    #[cfg(all(feature = "geoip", feature = "privacy-mode"))]
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidGeoIpPolicy {
            field: "geoip.enabled",
            ..
        })
    ));
}

#[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
#[test]
fn geoip_guide_fragments_validate_with_the_complete_base() {
    let (base, _root) = guide_config(GEOIP_GUIDE_BASE);
    let deny: toml::Value =
        toml::from_str(include_str!("../../../examples/geoip/deny-only.toml")).unwrap();
    let mut config = base.clone();
    config.vhosts[0].access = deny["vhosts"]["access"].clone().try_into().unwrap();
    config.validate().unwrap();
    let databases: toml::Value =
        toml::from_str(include_str!("../../../examples/geoip/two-databases.toml")).unwrap();
    config.geoip = databases["geoip"].clone().try_into().unwrap();
    stage_databases(&mut config, &_root);
    config.validate().unwrap();
    config.geoip.fallback_enabled = false;
    config.validate().unwrap();
    let with_route = format!(
        "{GEOIP_GUIDE_BASE}\n{}",
        include_str!("../../../examples/geoip/route.toml")
    );
    let (mut config, _route_root) = guide_config(&with_route);
    config.validate().unwrap();
    config.vhosts[0].routes[0].access.enabled = false;
    config.validate().unwrap();
}

#[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
#[test]
fn geoip_guide_disabling_policy_does_not_skip_validation() {
    let (mut config, _root) = guide_config(GEOIP_GUIDE_BASE);
    config.vhosts[0].access.enabled = false;
    config.geoip.enabled = false;
    assert!(config.validate().is_err());
    config.vhosts[0].access.allow_countries.clear();
    config.vhosts[0].access.allow_asns.clear();
    config.validate().unwrap();
}

#[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
#[test]
fn geoip_guide_rejects_invalid_policy_values_and_database_counts() {
    let (base, _root) = guide_config(GEOIP_GUIDE_BASE);
    for countries in [vec!["us"], vec!["USA"], vec!["US", "US"]] {
        let mut config = base.clone();
        config.vhosts[0].access.allow_countries =
            countries.into_iter().map(str::to_owned).collect();
        assert!(config.validate().is_err());
    }
    for asns in [vec![0], vec![13335, 13335], (1..=2049).collect()] {
        let mut config = base.clone();
        config.vhosts[0].access.allow_asns = asns;
        assert!(config.validate().is_err());
    }
    let mut config = base.clone();
    config.vhosts[0].access.allow_asns = vec![1, u32::MAX];
    config.validate().unwrap();
    for count in [0, 9] {
        let mut config = base.clone();
        config.geoip.databases = vec![base.geoip.databases[0].clone(); count];
        assert!(config.validate().is_err());
    }
    let mut config = base;
    config.geoip.databases[0].path = PathBuf::new();
    assert!(config.validate().is_err());
}

#[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
#[test]
fn geoip_config_accepts_local_mmdb_providers() {
    let mut config: Config = toml::from_str(
        r#"
            [geoip]
            enabled = true
            fallback_enabled = true

            [[geoip.databases]]
            provider = "maxmind"
            path = "/var/lib/fluxheim/geo/GeoLite2-Country.mmdb"
            sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            min_build_epoch = 1

            [[geoip.databases]]
            provider = "circl-geo-open"
            path = "/var/lib/fluxheim/geo/circl-country.mmdb"
            sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            min_build_epoch = 1
            "#,
    )
    .unwrap();

    let root = TestDir::new("geoip-providers");
    stage_databases(&mut config, &root);
    config.validate().unwrap();
}

#[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
#[test]
fn geoip_requires_pins_and_bounded_memory_on_load_and_reload() {
    let (config, _root) = guide_config(GEOIP_GUIDE_BASE);
    assert_eq!(config.geoip.max_database_bytes.as_u64(), 128 << 20);
    assert_eq!(config.geoip.max_resident_bytes.as_u64(), 256 << 20);
    let assert_invalid = |cfg: &Config, field| {
        let snapshot = toml::to_string(cfg).unwrap();
        assert!(
            matches!(cfg.validate(), Err(ConfigError::InvalidGeoIpPolicy {field: actual,..}) if actual == field)
        );
        assert!(Config::load_snapshot_bytes(snapshot.as_bytes()).is_err());
    };
    for pin in [
        String::new(),
        "a".repeat(63),
        "g".repeat(64),
        "a".repeat(65),
    ] {
        let mut cfg = config.clone();
        cfg.geoip.databases[0].sha256 = pin;
        assert_invalid(&cfg, "geoip.databases.sha256");
    }
    let mut cfg = config.clone();
    cfg.geoip.databases[0].min_build_epoch = 0;
    assert_invalid(&cfg, "geoip.databases.min_build_epoch");
    for limit in [0, (512 << 20) + 1] {
        let mut cfg = config.clone();
        cfg.geoip.max_database_bytes = crate::ByteSize::from_bytes(limit);
        assert_invalid(&cfg, "geoip.max_database_bytes");
    }
    for limit in [0, (1024 << 20) + 1] {
        let mut cfg = config.clone();
        cfg.geoip.max_resident_bytes = crate::ByteSize::from_bytes(limit);
        assert_invalid(&cfg, "geoip.max_resident_bytes");
    }
}

#[cfg(all(feature = "geoip", not(feature = "privacy-mode")))]
#[test]
fn geoip_requires_a_trusted_regular_database_on_load_and_reload() {
    let (mut config, root) = guide_config(GEOIP_GUIDE_BASE);
    let path = config.geoip.databases[0].path.clone();
    let snapshot = toml::to_string(&config).unwrap();
    Config::load_snapshot_bytes(snapshot.as_bytes()).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(Config::load_snapshot_bytes(snapshot.as_bytes()).is_err());
    config.geoip.databases[0].path = root.path().to_owned();
    assert!(config.validate().is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let parent = root.child("provider");
        fs::create_dir(&parent).unwrap();
        let db = root.child("provider/db.mmdb");
        fs::write(&db, b"fixture").unwrap();
        symlink(&db, &path).unwrap();
        assert!(Config::load_snapshot_bytes(snapshot.as_bytes()).is_err());
        config.geoip.databases[0].path = db.clone();
        config.validate().unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(config.validate().is_err());
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(config.validate().is_err());
    }
}

#[cfg(all(feature = "geoip", feature = "privacy-mode"))]
#[test]
fn privacy_mode_allows_dormant_geoip_configuration_but_not_lookup() {
    let mut config = Config::default();
    let example: Config = toml::from_str(GEOIP_GUIDE_BASE).unwrap();
    config.geoip = example.geoip;
    config.geoip.enabled = false;
    config.validate().unwrap();
    config.geoip.enabled = true;
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidGeoIpPolicy {
            field: "geoip.enabled",
            ..
        })
    ));
}

#[cfg(not(feature = "geoip"))]
#[test]
fn geoip_enabled_requires_geoip_feature() {
    let config: Config = toml::from_str(
        r#"
            [geoip]
            enabled = true
            fallback_enabled = true

            [[geoip.databases]]
            provider = "maxmind"
            path = "/var/lib/fluxheim/geo/GeoLite2-Country.mmdb"
            "#,
    )
    .unwrap();

    assert!(matches!(
        config.validate(),
        Err(ConfigError::GeoIpNotCompiled)
    ));
}

#[test]
fn geoip_access_rules_require_global_geoip() {
    let config: Config = toml::from_str(
        r#"
            [[vhosts]]
            name = "app"
            hosts = ["example.test"]

            [vhosts.access]
            deny_countries = ["RU"]
            "#,
    )
    .unwrap();

    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidGeoIpPolicy {
            field: "vhosts.access",
            ..
        })
    ));
}
