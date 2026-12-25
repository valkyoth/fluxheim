use super::*;

fn inventory_config(root: &std::path::Path, names: &[&str]) -> Config {
    let mut config = Config::default();
    config.tls.enabled = true;
    config.tls.acme.enabled = true;
    config.tls.acme.renewal.enabled = false;
    config.tls.acme.storage = Some(root.into());
    let roots = root.with_extension("signing.pem");
    let fixture = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&roots, fixture.cert.pem()).unwrap();
    for issuer in &mut config.tls.acme.issuers {
        issuer.served_ca_bundle_file = Some(roots.clone());
    }
    for &name in names {
        let mut vhost: fluxheim_config::VhostConfig = toml::from_str("name = 'fixture'").unwrap();
        vhost.name = name.into();
        vhost.hosts = vec!["localhost".into()];
        vhost.tls.enabled = true;
        vhost.tls.acme.enabled = true;
        config.vhosts.push(vhost);
    }
    config
}

fn inventory(config: &Config, vhost: Option<&str>, now: i64) -> (bool, String) {
    let mut out = Vec::new();
    let result = off_status::write_inventory(config, vhost, now, &mut out);
    (result.is_ok(), String::from_utf8(out).unwrap())
}

#[test]
fn off_status_lists_every_managed_leaf_and_filters_before_reading() {
    let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let root = dir.path().join("storage");
    let mut config = inventory_config(
        &root,
        &["missing", "bad", "blocked", "healthy", "unmanaged"],
    );
    config.vhosts.last_mut().unwrap().tls.acme.enabled = false;
    let (ok, output) = inventory(&config, Some("missing"), 1800000000);
    assert!(!ok);
    assert!(
        output.contains("target: missing status=missing renewal=off not_after=missing"),
        "{output}"
    );
    assert!(!root.exists());
    let cert = |name| fluxheim_acme::managed_certificate_paths(&root, name).cert_path;
    for name in ["bad", "healthy"] {
        std::fs::create_dir_all(cert(name).parent().unwrap()).unwrap();
    }
    std::fs::write(cert("bad"), b"not a certificate").unwrap();
    std::fs::create_dir_all(cert("blocked")).unwrap();
    std::fs::copy(root.with_extension("signing.pem"), cert("healthy")).unwrap();
    let (ok, output) = inventory(&config, None, 1800000000);
    assert!(!ok);
    for marker in [
        "acme status targets: 4",
        "target: bad status=invalid",
        "target: blocked status=unreadable",
        "target: healthy status=valid",
    ] {
        assert!(output.contains(marker), "{output}");
    }
    assert!(!output.contains("unmanaged"));
    let (ok, output) = inventory(&config, Some("healthy"), 1800000000);
    assert!(ok && output.contains("acme status targets: 1") && !output.contains("target: bad"));
    assert!(!inventory(&config, Some("unknown"), 1800000000).0);
    config.vhosts.clear();
    assert!(inventory(&config, None, 1800000000).0);
}

#[test]
fn off_status_uses_leaf_dates_including_exact_warning_and_expiry_boundaries() {
    let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let config = inventory_config(&dir.path().join("storage"), &["dates"]);
    let target = fluxheim_acme::managed_acme_targets(&config).pop().unwrap();
    let path = &target.certificate.cert_path;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::copy(target.served_ca_bundle_file.as_ref().unwrap(), path).unwrap();
    let (start, end) = fluxheim_acme::inspect_managed_leaf_validity(&target)
        .unwrap()
        .unwrap();
    for (now, expected) in [
        (start - 1, "not-yet-valid"),
        (start, "valid"),
        (end - 7 * 86400 - 1, "valid"),
        (end - 7 * 86400, "expiring"),
        (end - 1, "expiring"),
        (end, "expired"),
        (end + 1, "expired"),
    ] {
        let (ok, output) = inventory(&config, None, now);
        assert_eq!(ok, expected == "valid");
        assert!(
            output.contains(&format!("status={expected} renewal=off not_after={end}")),
            "{output}"
        );
    }
}

#[cfg(feature = "acme-client")]
#[test]
fn mismatched_chain_is_unhealthy_even_when_held_or_off() {
    let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let storage = dir.path().join("storage");
    let mut config = inventory_config(&storage, &["example", "other"]);
    let domains = vec!["localhost".to_owned()];
    let pair = rcgen::generate_simple_self_signed(domains.clone()).unwrap();
    let roots = dir.path().join("initial.pem");
    let chain = pair.cert.pem();
    std::fs::write(&roots, &chain).unwrap();
    let key = sanitization::SecretVec::from_vec(pair.signing_key.serialize_pem().into_bytes());
    let paths = key
        .with_secret(|bytes| {
            fluxheim_acme::install_managed_certificate_with_roots(
                &storage,
                "example",
                chain.as_bytes(),
                bytes,
                &domains,
                Some(&roots),
            )
        })
        .unwrap();
    config.tls.acme.renewal.enabled = true;
    let status = |config: &Config, name| {
        let mut out = Vec::new();
        let result = write_enabled_status(config, name, &mut out);
        (result.is_ok(), String::from_utf8(out).unwrap())
    };
    let (ok, output) = status(&config, Some("example"));
    assert!(
        !ok && output.contains("status=trust-mismatch due_now=true"),
        "{output}"
    );
    assert!(status(&config, Some("other")).0);
    config.tls.acme.renewal.hold_mode = fluxheim_config::AcmeHoldMode::Absolute;
    config.tls.acme.renewal.renew_after = Some("2099-01-01T00:00:00Z".parse().unwrap());
    let (ok, output) = status(&config, None);
    assert!(
        !ok && output.contains("status=trust-mismatch due_now=false"),
        "{output}"
    );
    assert!(output.contains("target: other status=held"));
    config.tls.acme.renewal.enabled = false;
    std::fs::remove_file(paths.key_path).unwrap();
    let (ok, output) = inventory(&config, Some("example"), 1800000000);
    assert!(
        !ok && output.contains("status=trust-mismatch renewal=off"),
        "{output}"
    );
    for issuer in &mut config.tls.acme.issuers {
        issuer.served_ca_bundle_file = Some(roots.clone());
    }
    assert!(inventory(&config, Some("example"), 1800000000).0);
}

#[test]
fn incident_inventory_remains_available_without_opening_renewal_admission() {
    let mut config: Config = toml::from_str(
        r#"
[tls]
enabled = true
[tls.acme]
enabled = true
storage = "unused-test-storage"
[[vhosts]]
name = "incident"
hosts = ["incident.example.test"]
[vhosts.tls]
enabled = true
[vhosts.tls.acme]
enabled = true
"#,
    )
    .unwrap();
    require_named_target(fluxheim_acme::renewal_targets(&config), "incident").unwrap();
    config.tls.acme.renewal.enabled = false;
    let incident_targets = fluxheim_acme::managed_acme_targets(&config);
    assert_eq!(incident_targets.len(), 1);
    assert_eq!(incident_targets[0].vhost_name, "incident");
    assert!(require_named_target(incident_targets, "unknown").is_err());
    require_named_target(fluxheim_acme::managed_acme_targets(&config), "incident").unwrap();
    assert!(require_named_target(fluxheim_acme::renewal_targets(&config), "incident").is_err());
    config.vhosts[0].tls.acme.enabled = false;
    assert!(
        require_named_target(fluxheim_acme::managed_acme_targets(&config), "incident").is_err()
    );
    config.vhosts[0].tls.acme.enabled = true;
    config.tls.acme.enabled = false;
    assert!(
        require_named_target(fluxheim_acme::managed_acme_targets(&config), "incident").is_err()
    );
}
