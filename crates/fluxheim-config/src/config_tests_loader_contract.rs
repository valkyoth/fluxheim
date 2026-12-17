use super::*;

fn fragments(main: &str, extra: &str) -> (TestDir, Config) {
    let dir = TestDir::new("loader-guide-fragments");
    fs::create_dir(dir.child("conf.d")).unwrap();
    fs::write(
        dir.child("fluxheim.toml"),
        format!("include_conf_d = true\n{main}"),
    )
    .unwrap();
    fs::write(dir.child("conf.d/10-extra.toml"), extra).unwrap();
    let config = Config::load(Some(&dir.child("fluxheim.toml"))).unwrap();
    (dir, config)
}

#[test]
fn documented_single_and_split_configuration_examples_load() {
    let dir = TestDir::new("loader-guide-examples");
    fs::create_dir_all(dir.child("site")).unwrap();
    fs::create_dir_all(dir.child("split/conf.d/site")).unwrap();
    for (path, contents) in [
        (
            "single.toml",
            include_str!("../../../examples/configuration/single.toml"),
        ),
        (
            "split/fluxheim.toml",
            include_str!("../../../examples/configuration/split/fluxheim.toml"),
        ),
        (
            "split/conf.d/10-site.toml",
            include_str!("../../../examples/configuration/split/conf.d/10-site.toml"),
        ),
    ] {
        fs::write(dir.child(path), contents).unwrap();
    }
    let single = Config::load(Some(&dir.child("single.toml"))).unwrap();
    assert_eq!(single.vhosts[0].web.root, Some(dir.child("site")));
    let file = Config::load(Some(&dir.child("split/fluxheim.toml"))).unwrap();
    let directory = Config::load(Some(&dir.child("split"))).unwrap();
    assert_eq!(file, directory);
    assert_eq!(
        file.vhosts[0].web.root,
        Some(dir.child("split/conf.d/site"))
    );
}

#[test]
fn documented_consolidated_limit_fragment_preserves_both_settings() {
    let guide = include_str!("../../../docs/guides/configuration.md");
    let fragment = guide
        .split("# Replace the earlier server.limits table with this complete policy.\n")
        .nth(1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    let dir = TestDir::new("loader-guide-consolidated-limits");
    fs::create_dir(dir.child("site")).unwrap();
    fs::write(
        dir.child("fluxheim.toml"),
        format!(
            "{}\n{fragment}",
            include_str!("../../../examples/configuration/single.toml")
        ),
    )
    .unwrap();
    let config = Config::load(Some(&dir.child("fluxheim.toml"))).unwrap();
    assert_eq!(config.server.limits.max_request_headers, 25);
    assert_eq!(
        config.server.limits.max_request_body_bytes.as_u64(),
        4 * 1024 * 1024
    );
}

#[test]
fn named_file_include_limit_counts_children_separately_from_main() {
    let dir = TestDir::new("loader-guide-include-bound");
    fs::create_dir(dir.child("conf.d")).unwrap();
    fs::write(dir.child("fluxheim.toml"), "include_conf_d = true\n").unwrap();
    for index in 0..crate::config_loader::MAX_CONFIG_DIRECTORY_FILES {
        fs::write(
            dir.child(&format!("conf.d/{index:03}.toml")),
            "# empty fragment\n",
        )
        .unwrap();
    }
    assert!(Config::load(Some(&dir.child("fluxheim.toml"))).is_ok());
    assert!(Config::load(Some(dir.path())).is_err());
    fs::write(dir.child("conf.d/999.toml"), "# one too many\n").unwrap();
    assert!(Config::load(Some(&dir.child("fluxheim.toml"))).is_err());
}

#[test]
fn directory_order_is_top_level_then_child_without_recursive_includes() {
    let dir = TestDir::new("loader-guide-order");
    fs::create_dir_all(dir.child("conf.d/conf.d")).unwrap();
    fs::write(
        dir.child("99-main.toml"),
        "[server]\nlisten = ['127.0.0.1:18080']",
    )
    .unwrap();
    fs::write(
        dir.child("conf.d/00-child.TOML"),
        "include_conf_d = true\n[server]\nlisten = ['127.0.0.1:18081']",
    )
    .unwrap();
    for ignored in [".hidden.toml", "backup.toml.bak", "conf.d/conf.d/bad.toml"] {
        fs::write(dir.child(ignored), "not valid TOML").unwrap();
    }
    let config = Config::load(Some(dir.path())).unwrap();
    assert_eq!(config.server.listen, ["127.0.0.1:18081"]);
}

#[test]
fn named_file_does_not_read_sibling_top_level_toml() {
    let dir = TestDir::new("loader-guide-siblings");
    fs::write(dir.child("fluxheim.toml"), "include_conf_d = true\n").unwrap();
    fs::write(dir.child("backup.toml"), "not valid TOML").unwrap();
    assert!(Config::load(Some(&dir.child("fluxheim.toml"))).is_ok());
    assert!(Config::load(Some(dir.path())).is_err());
}

#[test]
fn repeated_vhost_declarations_are_not_patches() {
    let dir = TestDir::new("loader-guide-duplicate-vhost");
    for name in ["10-site.toml", "20-site.toml"] {
        fs::write(
            dir.child(name),
            "[[vhosts]]\nname = 'site'\nhosts = ['site.test']",
        )
        .unwrap();
    }
    assert!(matches!(
        Config::load(Some(dir.path())),
        Err(ConfigLoadError::Validate(_))
    ));
}

#[test]
fn empty_trusted_proxy_fragment_does_not_clear_earlier_entries() {
    let (_dir, config) = fragments(
        "[server]\ntrusted_proxies = ['127.0.0.1']",
        "[server]\ntrusted_proxies = []",
    );
    assert_eq!(config.server.trusted_proxies, ["127.0.0.1"]);
}

#[test]
fn relative_paths_are_literal_and_resolved_per_fragment() {
    let (dir, config) = fragments("", "[web]\nroot = '${SITE_ROOT}/public'");
    assert_eq!(
        config.web.root,
        Some(dir.child("conf.d").join("${SITE_ROOT}/public"))
    );
}

#[test]
fn partial_server_limits_fragment_preserves_omitted_body_limit() {
    let (_dir, config) = fragments(
        "[server.limits]\nmax_request_body_bytes = 4",
        "[server.limits]\nmax_request_headers = 25",
    );
    assert_eq!(config.server.limits.max_request_headers, 25);
    assert_eq!(config.server.limits.max_request_body_bytes.as_u64(), 4);
}

#[test]
fn partial_metrics_fragment_preserves_omitted_token_setting() {
    let (dir, config) = fragments(
        "[metrics]\ntoken_file = 'metrics.token'",
        "[metrics]\nlisten = '127.0.0.1:19091'",
    );
    assert_eq!(config.metrics.listen, "127.0.0.1:19091");
    assert_eq!(config.metrics.token_file, Some(dir.child("metrics.token")));
}

#[test]
fn partial_logging_fragment_preserves_omitted_format() {
    let (_dir, config) = fragments("[logging]\nformat = 'text'", "[logging]\nlevel = 'warn'");
    assert_eq!(config.logging.format, crate::LoggingFormat::Text);
    assert_eq!(config.logging.level, crate::LoggingLevel::Warn);
}

#[test]
fn partial_process_fragment_preserves_explicit_pid_path() {
    let (dir, config) = fragments(
        "[server.process]\npid_file = 'custom.pid'",
        "[server.process]\nthreads = 2",
    );
    assert_eq!(config.server.process.threads, 2);
    assert_eq!(config.server.process.pid_file, dir.child("custom.pid"));
}

#[test]
fn nested_server_fragments_preserve_paths_and_accept_explicit_defaults() {
    let (dir, cfg) = fragments(
        r#"
[server.process]
threads = 3
work_stealing = false
pid_file = "early.pid"
certificate_reload_sock = "early.sock"
grace_period_seconds = 22
[server.host_routing]
strict = true
[server.https_redirect]
status = 301
target_port = 9443
[server.limits]
max_request_body_bytes = 12
max_request_headers = 16
"#,
        r#"
[server.process]
threads = 1
work_stealing = true
pid_file = "override.pid"
upgrade_sock = "later.sock"
[server.host_routing]
[server.https_redirect]
status = 308
[server.limits]
max_request_headers = 100
"#,
    );
    let process = &cfg.server.process;
    assert_eq!(process.error_log, None);
    assert_eq!(process.certificate_reload_sock, dir.child("early.sock"));
    assert_eq!(process.pid_file, dir.child("conf.d/override.pid"));
    assert_eq!(process.upgrade_sock, dir.child("conf.d/later.sock"));
    assert_eq!(process.threads, 1);
    assert!(process.work_stealing);
    assert_eq!(process.grace_period_seconds, Some(22));
    assert!(cfg.server.host_routing.strict);
    assert_eq!(cfg.server.https_redirect.status, 308);
    assert_eq!(cfg.server.https_redirect.target_port, Some(9443));
    assert_eq!(cfg.server.limits.max_request_headers, 100);
    assert_eq!(cfg.server.limits.max_request_body_bytes.as_u64(), 12);
}

#[test]
fn nested_telemetry_fragments_rebase_only_declared_paths_and_survive_snapshot() {
    let (dir, cfg) = fragments(
        r#"
[logging]
format = "text"
[logging.file]
path = "original.log"
append = false
[logging.access]
include_context = true
log_client_ip = true
include_path = false
request_id_header = "x-correlation-id"
[metrics]
token_file = "metrics.token"
[metrics.otlp]
tls_ca_cert_path = "metrics-ca.pem"
service_name = "original"
interval_secs = 45
[tracing]
log_trace_id = false
[tracing.otlp]
bearer_token_file = "traces.token"
queue_size = 100
"#,
        r#"
[logging.file]
[logging.access]
include_host = false
[metrics.otlp]
bearer_token_file = "export.token"
service_name = "replacement"
[tracing.otlp]
tls_ca_cert_path = "traces-ca.pem"
"#,
    );
    assert_eq!(cfg.logging.file.path, Some(dir.child("original.log")));
    assert!(!cfg.logging.file.append);
    assert!(cfg.logging.access.include_context);
    assert!(cfg.logging.access.log_client_ip);
    assert!(!cfg.logging.access.log_request_path);
    assert!(!cfg.logging.access.include_host);
    assert!(!cfg.logging.access.include_path);
    assert_eq!(cfg.logging.access.request_id_header, "x-correlation-id");
    assert_eq!(cfg.metrics.token_file, Some(dir.child("metrics.token")));
    assert_eq!(
        cfg.metrics.otlp.tls_ca_cert_path,
        Some(dir.child("metrics-ca.pem"))
    );
    assert_eq!(
        cfg.metrics.otlp.bearer_token_file,
        Some(dir.child("conf.d/export.token"))
    );
    assert_eq!(cfg.metrics.otlp.service_name, "replacement");
    assert_eq!(cfg.metrics.otlp.interval_secs, 45);
    assert!(!cfg.tracing.log_trace_id);
    assert_eq!(cfg.tracing.otlp.queue_size, 100);
    assert_eq!(
        cfg.tracing.otlp.bearer_token_file,
        Some(dir.child("traces.token"))
    );
    assert_eq!(
        cfg.tracing.otlp.tls_ca_cert_path,
        Some(dir.child("conf.d/traces-ca.pem"))
    );
    let snapshot = toml::to_string(&cfg).unwrap();
    let loaded = Config::load_snapshot_bytes(snapshot.as_bytes()).unwrap();
    assert_eq!(loaded.logging, cfg.logging);
    assert_eq!(loaded.metrics, cfg.metrics);
    assert_eq!(loaded.tracing, cfg.tracing);
    assert_eq!(loaded.server, cfg.server);
}

#[test]
fn nested_header_fragments_merge_tables_but_replace_supplied_collections() {
    let (_dir, cfg) = fragments(
        r#"
[headers.request]
x_forwarded_host = false
remove = ["x-old"]
set = { x-old-value = "old" }
[headers.request.operations]
remove = ["x-deprecated"]
[headers.response]
add = { x-a = "a", x-b = "b" }
append = { x-extra = ["one", "two"] }
[headers.response.hsts]
max_age_secs = 99
[headers.response.permissions_policy]
profile = "deny-all"
[headers.response.metadata]
identifier = "gateway"
[headers.response.hardening]
profile = "baseline"
[headers.response.rewrite]
cookie_path = [{ from = "/old", to = "/new" }]
[headers.cors]
allow_origins = ["https://client.test"]
allow_methods = ["PUT"]
allow_credentials = true
max_age_secs = 300
"#,
        r#"
[headers.request]
remove = []
set = { x-only = "new" }
[headers.request.operations]
add = { x-op = "new" }
[headers.response]
add = {}
[headers.response.hsts]
include_subdomains = true
[headers.response.permissions_policy]
enabled = false
[headers.response.metadata]
cache_status = true
[headers.response.hardening]
[headers.response.rewrite]
location = []
[headers.cors]
allow_methods = ["GET", "POST"]
allow_credentials = false
max_age_secs = 0
"#,
    );
    let request = &cfg.headers.request;
    assert!(!request.x_forwarded_host);
    assert!(request.remove.is_empty());
    assert_eq!(request.set.len(), 1);
    assert_eq!(request.set["x-only"], "new");
    assert_eq!(request.operations.remove, ["x-deprecated"]);
    assert_eq!(request.operations.add["x-op"], "new");
    let response = &cfg.headers.response;
    assert!(response.add.is_empty());
    assert_eq!(response.append["x-extra"].len(), 2);
    assert_eq!(response.hsts.as_ref().unwrap().max_age_secs, 99);
    assert!(response.hsts.as_ref().unwrap().include_subdomains);
    let permissions = response.permissions_policy.as_ref().unwrap();
    assert!(!permissions.enabled);
    assert_eq!(
        permissions.profile,
        crate::ResponsePermissionsPolicyProfile::DenyAll
    );
    assert_eq!(
        response.hardening.profile,
        crate::ResponseHardeningProfile::Baseline
    );
    assert_eq!(response.rewrite.cookie_path.len(), 1);
    assert_eq!(response.metadata.identifier.as_deref(), Some("gateway"));
    assert!(response.metadata.cache_status);
    assert_eq!(cfg.headers.cors.allow_origins, ["https://client.test"]);
    assert_eq!(cfg.headers.cors.allow_methods, ["GET", "POST"]);
    assert_eq!(cfg.headers.cors.max_age_secs, Some(0));
    assert!(!cfg.headers.cors.allow_credentials);
    let saved = toml::to_string(&cfg).unwrap();
    assert_eq!(
        Config::load_snapshot_bytes(saved.as_bytes())
            .unwrap()
            .headers,
        cfg.headers
    );
}

#[test]
fn database_fragments_preserve_replace_and_clear_lists_with_source_paths() {
    let (_, limits) = fragments(
        "[geoip]\nmax_database_bytes = '32MiB'\nmax_resident_bytes = '80MiB'",
        "[geoip]\nmax_resident_bytes = '96MiB'",
    );
    assert_eq!(limits.geoip.max_database_bytes.as_u64(), 32 << 20);
    assert_eq!(limits.geoip.max_resident_bytes.as_u64(), 96 << 20);
    let base = "[geoip]\nfallback_enabled = false\n[[geoip.databases]]\nprovider = 'maxmind'\npath = 'one.mmdb'";
    let (dir, cfg) = fragments(base, "[geoip]");
    assert!(!cfg.geoip.fallback_enabled);
    assert_eq!(cfg.geoip.databases[0].path, dir.child("one.mmdb"));
    let (dir, cfg) = fragments(
        base,
        "[[geoip.databases]]\nprovider = 'maxmind'\npath = 'two.mmdb'",
    );
    assert!(!cfg.geoip.fallback_enabled);
    assert_eq!(cfg.geoip.databases.len(), 1);
    assert_eq!(cfg.geoip.databases[0].path, dir.child("conf.d/two.mmdb"));
    let (_dir, cfg) = fragments(base, "[geoip]\ndatabases = []");
    assert!(cfg.geoip.databases.is_empty());
}

#[test]
fn fragment_file_order_is_explicit_and_unknown_or_duplicate_fields_are_rejected() {
    let dir = TestDir::new("fragment-order");
    let first = dir.child("10-base.toml");
    let second = dir.child("20-next.toml");
    let base = "[server.host_routing]\nstrict = true\n[server.limits]\nmax_request_body_bytes = 4";
    let next = "[server.host_routing]\nstrict = false\n[server.limits]\nmax_request_headers = 25";
    for (a, b, strict) in [(base, next, false), (next, base, true)] {
        fs::write(&first, a).unwrap();
        fs::write(&second, b).unwrap();
        let cfg = Config::load(Some(dir.path())).unwrap();
        assert_eq!(cfg.server.host_routing.strict, strict);
        assert_eq!(cfg.server.limits.max_request_body_bytes.as_u64(), 4);
        assert_eq!(cfg.server.limits.max_request_headers, 25);
    }
    for bad in [
        "[server.limits]\nunknown = 1",
        "[metrics.otlp]\ninterval_secs = 2\ninterval_secs = 5",
        "[logging.access]\ninclude_host = 'yes'",
        "[headers.response.hsts]\nmax_age = 1",
        "[geoip]\nunknown = []",
        "[tracing]\n[tracing]",
        "[udp]\nroute = []",
    ] {
        fs::write(&second, bad).unwrap();
        assert!(
            matches!(
                Config::load(Some(dir.path())),
                Err(ConfigLoadError::Parse { .. })
            ),
            "{bad}"
        );
    }
    for bad in [
        "[server.limits]\nmax_request_body_bytes = 0",
        "[server.process]\npid_file = ''",
        "[metrics]\ntoken_file = ''",
        "[metrics]\ntoken_env = 'DISABLED'",
    ] {
        fs::write(&second, bad).unwrap();
        assert!(
            matches!(
                Config::load(Some(dir.path())),
                Err(ConfigLoadError::Validate(_))
            ),
            "{bad}"
        );
    }
}

#[cfg(feature = "udp-proxy")]
#[test]
fn udp_routes_merge_by_field_not_by_name() {
    let base = include_str!("../../../examples/udp/local.toml");
    let (_dir, cfg) = fragments(base, "[udp]");
    assert!(cfg.udp.enabled);
    assert_eq!(cfg.udp.routes.len(), 1);
    let replacement = "[[udp.routes]]\nname = 'second'\nlisten = ['127.0.0.1:15354']\nupstream = '127.0.0.1:19054'";
    let (_dir, cfg) = fragments(base, replacement);
    assert!(cfg.udp.enabled);
    assert_eq!(cfg.udp.routes.len(), 1);
    assert_eq!(cfg.udp.routes[0].name, "second");
    let (_dir, cfg) = fragments(
        base,
        "[server]\nlisten = ['127.0.0.1:8888']\n[udp]\nenabled = false\nroutes = []",
    );
    assert!(!cfg.udp.enabled);
    assert!(cfg.udp.routes.is_empty());
}
