use super::*;

#[test]
fn documented_service_lifecycle_example_loads_with_relative_paths() {
    let dir = TestDir::new("process-guide-example");
    fs::create_dir(dir.child("site")).unwrap();
    fs::write(
        dir.child("fluxheim.toml"),
        include_str!("../../../examples/service-lifecycle/fluxheim.toml"),
    )
    .unwrap();
    let config = Config::load(Some(&dir.child("fluxheim.toml"))).unwrap();
    let process = &config.server.process;
    assert_eq!(process.threads, 2);
    assert_eq!(process.upstream_keepalive_pool_size, 128);
    assert_eq!(process.grace_period_seconds, Some(2));
    assert_eq!(process.graceful_shutdown_timeout_seconds, Some(5));
    assert_eq!(process.pid_file, dir.child("fluxheim.pid"));
    assert_eq!(process.upgrade_sock, dir.child("upgrade.sock"));
    assert_eq!(process.certificate_reload_sock, dir.child("reload.sock"));
    assert_eq!(config.vhosts[0].web.root, Some(dir.child("site")));
    assert!(!config.cache.enabled);
}

#[test]
fn drain_failure_is_opt_in_and_survives_fragments_and_snapshots() {
    use crate::reload::{ReloadReason, classify_reload};

    let dir = TestDir::new("drain-failure");
    let source = dir.child("fluxheim.toml");
    let extra = dir.child("conf.d");
    fs::create_dir(&extra).unwrap();
    fs::write(
        &source,
        "include_conf_d = true\n[server.process]\nthreads = 2",
    )
    .unwrap();
    let original = Config::load(Some(&source)).unwrap();
    assert!(!original.server.process.fail_on_drain_timeout);
    assert!(
        !toml::to_string(&original.server.process)
            .unwrap()
            .contains("fail_on_drain_timeout")
    );
    let path = extra.join("10-drain.toml");
    fs::write(&path, "[server.process]\nfail_on_drain_timeout = true").unwrap();
    let strict = Config::load(Some(&source)).unwrap();
    assert_eq!(strict.server.process.threads, 2);
    assert!(strict.server.process.fail_on_drain_timeout);
    assert_eq!(
        classify_reload(&original, &strict).reasons(),
        &[ReloadReason::ProcessSettingsChanged]
    );
    let snapshot = toml::to_string(&strict).unwrap();
    let restored = Config::load_snapshot_bytes(snapshot.as_bytes()).unwrap();
    assert!(restored.server.process.fail_on_drain_timeout);
    fs::write(&path, "[server.process]\nfail_on_drain_timeout = 'true'").unwrap();
    assert!(Config::load(Some(&source)).is_err());
}

#[test]
fn documented_process_numeric_bounds_are_enforced() {
    for (field, low, high) in [
        ("threads", 1, 1024),
        ("upstream_keepalive_pool_size", 1, 16384),
    ] {
        for value in [low, high] {
            let config: Config =
                toml::from_str(&format!("[server.process]\n{field} = {value}")).unwrap();
            config.validate().unwrap();
        }
        for value in [low - 1, high + 1] {
            let source = format!("[server.process]\n{field} = {value}");
            if value < 0 {
                assert!(toml::from_str::<Config>(&source).is_err());
            } else {
                let config: Config = toml::from_str(&source).unwrap();
                assert!(matches!(
                    config.validate(),
                    Err(ConfigError::InvalidProcessSetting { .. })
                ));
            }
        }
    }
    for field in ["grace_period_seconds", "graceful_shutdown_timeout_seconds"] {
        for (value, accepted) in [(0, false), (1, true), (3600, true)] {
            let config: Config =
                toml::from_str(&format!("[server.process]\n{field} = {value}")).unwrap();
            assert_eq!(config.validate().is_ok(), accepted, "{field}={value}");
        }
    }
    let process = ServerConfig::default().process;
    assert_eq!(process.grace_period_seconds, None);
    assert_eq!(process.graceful_shutdown_timeout_seconds, None);
}

#[test]
fn native_process_rejects_unsupported_settings_across_loader_scopes() {
    let dir = TestDir::new("unsupported-process");
    let source = dir.child("fluxheim.toml");
    let extras = dir.child("conf.d");
    fs::create_dir(&extras).unwrap();
    fs::write(
        &source,
        "include_conf_d = true\n[server.process]\nthreads = 2",
    )
    .unwrap();
    for (field, value) in [
        ("daemon", "true"),
        ("error_log", "'unused.log'"),
        ("listener_tasks_per_fd", "2"),
        ("work_stealing", "false"),
        ("max_retries", "0"),
        ("max_retries", "15"),
        ("max_retries", "17"),
    ] {
        let contents = format!("[server.process]\n{field} = {value}\n");
        fs::write(extras.join("10-process.toml"), &contents).unwrap();
        let raw: Config = toml::from_str(&contents).unwrap();
        for error in [
            Config::load(Some(&source)).unwrap_err(),
            Config::load_without_runtime_paths(Some(&source)).unwrap_err(),
            Config::load_snapshot_bytes(toml::to_string(&raw).unwrap().as_bytes()).unwrap_err(),
        ] {
            let message = error.to_string();
            assert!(
                message.contains(&format!("server.process.{field}")),
                "{message}"
            );
            assert!(message.contains("unsupported"), "{message}");
            assert!(!message.contains("unused.log"));
        }
        let acme = Config::load_for_scope(Some(&source), crate::ValidationScope::Acme).unwrap();
        assert_eq!(acme.server.process.threads, 2);
        acme.validate_certificate_reload_path().unwrap();
    }
}

#[test]
fn native_process_legacy_defaults_and_omissions_are_equivalent() {
    let dir = TestDir::new("legacy-process-defaults");
    let source = dir.child("fluxheim.toml");
    fs::write(&source, "[server.process]").unwrap();
    let omitted = Config::load(Some(&source)).unwrap();
    fs::write(
        &source,
        r#"
[server.process]
daemon = false
listener_tasks_per_fd = 1
work_stealing = true
max_retries = 16
"#,
    )
    .unwrap();
    let explicit = Config::load(Some(&source)).unwrap();
    assert_eq!(explicit, omitted);
    let restored =
        Config::load_snapshot_bytes(toml::to_string(&explicit).unwrap().as_bytes()).unwrap();
    assert_eq!(restored, explicit);
}

#[test]
fn native_process_opt_ins_merge_and_require_process_replacement() {
    use crate::reload::{ReloadImpact, ReloadReason, classify_reload};
    let dir = TestDir::new("opt-in-process");
    let source = dir.child("fluxheim.toml");
    let extras = dir.child("conf.d");
    fs::create_dir(&extras).unwrap();
    fs::write(
        &source,
        r#"include_conf_d = true
[server]
listen = ["127.0.0.1:8080"]
[server.process]
pid_file = "gateway.pid"
upgrade_sock = "gateway.sock"
certificate_reload_sock = "cert.sock"
"#,
    )
    .unwrap();
    let original = Config::load_without_runtime_paths(Some(&source)).unwrap();
    assert!(!original.server.process.write_pid_file);
    assert_eq!(original.server.process.handoff_slot, None);
    let fragment = extras.join("00-process.toml");
    fs::write(
        &fragment,
        "[server.process]\nwrite_pid_file = true\nhandoff_slot = 'a'",
    )
    .unwrap();
    let next = Config::load_without_runtime_paths(Some(&source)).unwrap();
    assert!(next.server.process.write_pid_file);
    assert_eq!(
        next.server.process.handoff_slot,
        Some(crate::HandoffSlot::A)
    );
    assert_eq!(next.server.process.pid_file, dir.child("gateway.pid"));
    let restored: Config = toml::from_str(&toml::to_string(&next).unwrap()).unwrap();
    assert_eq!(restored, next);
    let mut switched = next.clone();
    switched.server.process.handoff_slot = Some(crate::HandoffSlot::B);
    for (a, b) in [(&original, &next), (&next, &switched)] {
        assert_eq!(
            classify_reload(a, b),
            ReloadImpact::ProcessUpgrade {
                reasons: vec![ReloadReason::ProcessSettingsChanged],
            }
        );
    }
    fs::write(&fragment, "[server.process]\nhandoff_slot = 'other'").unwrap();
    assert!(Config::load_without_runtime_paths(Some(&source)).is_err());
    assert!(!dir.child("gateway.pid").exists());
    assert!(!dir.child("gateway.sock").exists());
}

#[test]
fn native_handoff_rejects_exclusive_resources_in_all_scopes() {
    let source = r#"
[server]
listen = ["127.0.0.1:8080"]
[server.process]
handoff_slot = "a"
[[vhosts]]
name = "local"
hosts = ["localhost"]
[[vhosts.routes]]
name = "api"
path_prefix = "/api"
"#;
    let mut config: Config = toml::from_str(source).unwrap();
    let base = std::env::current_dir().unwrap();
    config.server.process.upgrade_sock = base.join("gateway.sock");
    config.validate_process_control(false).unwrap();
    for change in [
        "admin",
        "ops",
        "metrics",
        "udp",
        "stream",
        "log",
        "acme",
        "vhost_acme",
        "disk",
        "vhost_disk",
        "route_disk",
        "pool",
        "vhost_pool",
        "route_pool",
        "path",
        "port",
        "pid",
    ] {
        let mut candidate = config.clone();
        let vhost = &mut candidate.vhosts[0];
        let pool = || ProxyConfig {
            upstreams: vec!["127.0.0.1:8090".into(), "127.0.0.1:8091".into()],
            ..Default::default()
        };
        match change {
            "admin" => candidate.admin.enabled = true,
            "ops" => candidate.admin.ops_socket.enabled = true,
            "metrics" => candidate.metrics.enabled = true,
            "udp" => candidate.udp.enabled = true,
            "stream" => candidate.stream.enabled = true,
            "log" => candidate.logging.file.enabled = true,
            "acme" => candidate.tls.acme.enabled = true,
            "vhost_acme" => vhost.tls.acme.enabled = true,
            "disk" => candidate.cache.disk.enabled = true,
            "vhost_disk" => vhost.cache.disk.enabled = true,
            "route_disk" => {
                vhost.routes[0]
                    .cache
                    .get_or_insert_with(Default::default)
                    .disk
                    .enabled = true
            }
            "pool" => candidate.proxy = pool(),
            "vhost_pool" => vhost.proxy = pool(),
            "route_pool" => vhost.routes[0].proxy = Some(pool()),
            "path" => candidate.server.process.upgrade_sock = base.join("gateway.txt"),
            "port" => candidate.server.listen = vec!["127.0.0.1:0".into()],
            _ => {
                candidate.server.process.write_pid_file = true;
                candidate.server.process.pid_file = base.join("upgrade.sock");
            }
        }
        assert!(
            candidate.validate_process_control(false).is_err(),
            "{change}"
        );
    }
}
