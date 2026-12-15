use super::super::*;

#[test]
fn parses_php_fpm_vhost_config() {
    let root = unique_temp_path("config-php-fpm-root");
    std::fs::create_dir_all(&root).unwrap();
    let spool_dir = unique_temp_path("config-php-fpm-spool");
    std::fs::create_dir_all(&spool_dir).unwrap();
    #[cfg(windows)]
    let fpm_root = r"C:\app\public";
    #[cfg(not(windows))]
    let fpm_root = "/app/public";
    let config: Config = toml::from_str(&format!(
        r#"
            {}

            [[vhosts]]
            name = "php"
            hosts = ["php.example.test"]

            [vhosts.php]
            preset = "wordpress"
            enabled = true
            runtime = "php-fpm"
            root = '{}'
            resolve_root_symlink = true
            fpm_root = '{}'
            index = "index.php"
            allowed_extensions = ["php"]
            deny_path_prefixes = ["/wp-content/uploads/", "/uploads"]
            try_files = "wordpress"
            pass_request_headers = false
            pass_request_body = false
            stderr_log = false
            stderr_log_level = "error"
            stderr_max_bytes = "4KiB"
            stderr_failure_patterns = ["PHP Fatal error:"]
            hide_response_headers = ["x-powered-by", "x-internal"]
            ignore_origin_cache_headers = true
            intercept_error_statuses = [404, 500, 502]
            request_timeout_secs = 30
            max_in_flight = 6
            max_request_body_bytes = "16MiB"
            request_body_spool_threshold_bytes = "1MiB"
            request_body_spool_dir = '{}'
            max_response_bytes = "8MiB"
            max_response_header_bytes = "32KiB"
            path_info = "split"

            [[vhosts.php.error_pages]]
            status = 502
            path = "/502.html"

            [vhosts.php.error_pages.web]
            root = '{}'
            index_files = ["index.html"]

            [vhosts.php.params]
            APP_ENV = "production"
            APP_MEMORY_LIMIT = "256M"

            [vhosts.php.fpm]
            tcp = "127.0.0.1:9000"
            allow_private_tcp_upstreams = true
            keepalive = true
            pool_max_idle = 4
            idle_timeout_secs = 45
            max_retries = 2
            retry_timeout_secs = 5
            retry_methods = ["GET", "HEAD"]
            retry_invalid_response = true
            retry_statuses = [500, 502, 503]
            "#,
        test_process_config_toml("config-php-fpm-process"),
        root.display(),
        fpm_root,
        spool_dir.display(),
        root.display()
    ))
    .unwrap();

    config.validate().unwrap();
    let php = &config.vhosts[0].php;
    assert_eq!(php.preset, crate::PhpPreset::WordPress);
    assert!(php.enabled);
    assert_eq!(php.runtime, crate::PhpRuntime::PhpFpm);
    assert_eq!(php.root.as_deref(), Some(root.as_path()));
    assert!(php.resolve_root_symlink);
    assert_eq!(
        php.fpm_root.as_deref(),
        Some(std::path::Path::new(fpm_root))
    );
    assert_eq!(
        php.deny_path_prefixes,
        ["/wp-content/uploads/".to_owned(), "/uploads".to_owned()]
    );
    assert_eq!(php.try_files, crate::PhpTryFilesMode::WordPress);
    assert!(!php.pass_request_headers);
    assert!(!php.pass_request_body);
    assert!(!php.stderr_log);
    assert_eq!(php.stderr_log_level, crate::PhpStderrLogLevel::Error);
    assert_eq!(php.stderr_max_bytes.as_u64(), 4 * 1024);
    assert_eq!(php.stderr_failure_patterns, ["PHP Fatal error:".to_owned()]);
    assert_eq!(
        php.hide_response_headers,
        ["x-powered-by".to_owned(), "x-internal".to_owned()]
    );
    assert!(php.ignore_origin_cache_headers);
    assert_eq!(php.intercept_error_statuses, [404, 500, 502]);
    assert_eq!(php.max_in_flight, 6);
    assert_eq!(php.error_pages.len(), 1);
    assert_eq!(php.error_pages[0].status, 502);
    assert_eq!(php.error_pages[0].path, "/502.html");
    assert_eq!(php.allowed_extensions, ["php"]);
    assert_eq!(
        php.max_request_body_bytes.unwrap().as_u64(),
        16 * 1024 * 1024
    );
    assert_eq!(
        php.request_body_spool_threshold_bytes.unwrap().as_u64(),
        1024 * 1024
    );
    assert_eq!(
        php.request_body_spool_dir.as_deref(),
        Some(spool_dir.as_path())
    );
    assert_eq!(php.max_response_bytes.as_u64(), 8 * 1024 * 1024);
    assert_eq!(php.max_response_header_bytes.as_u64(), 32 * 1024);
    assert_eq!(php.path_info, crate::PhpPathInfoMode::Split);
    assert_eq!(
        php.params.get("APP_ENV").map(String::as_str),
        Some("production")
    );
    assert_eq!(
        php.params.get("APP_MEMORY_LIMIT").map(String::as_str),
        Some("256M")
    );
    assert_eq!(php.fpm.tcp.as_deref(), Some("127.0.0.1:9000"));
    assert!(php.fpm.tcp_upstreams.is_empty());
    assert!(php.fpm.keepalive);
    assert_eq!(php.fpm.pool_max_idle, 4);
    assert_eq!(php.fpm.idle_timeout_secs, 45);
    assert_eq!(php.fpm.max_retries, 2);
    assert_eq!(php.fpm.retry_timeout_secs, Some(5));
    assert_eq!(php.fpm.retry_methods, ["GET", "HEAD"]);
    assert!(php.fpm.retry_invalid_response);
    assert_eq!(php.fpm.retry_statuses, [500, 502, 503]);

    let mut wordpress_php = php.clone();
    wordpress_php.apply_preset_defaults();
    assert_eq!(wordpress_php.try_files, crate::PhpTryFilesMode::WordPress);
    assert!(
        wordpress_php
            .deny_path_prefixes
            .contains(&"/wp-content/uploads/".to_owned())
    );
    assert!(
        wordpress_php
            .deny_path_prefixes
            .contains(&"/files/".to_owned())
    );
}

#[test]
fn external_php_fpm_root_does_not_require_local_write_trust() {
    let root = unique_temp_path("config-php-external-root");
    std::fs::create_dir_all(&root).unwrap();
    let remote_root = std::env::temp_dir().join("fluxheim-remote-php-root-that-does-not-exist");
    let mut php = crate::PhpConfig {
        enabled: true,
        root: Some(root),
        fpm_root: Some(remote_root),
        ..crate::PhpConfig::default()
    };
    php.fpm.tcp = Some("127.0.0.1:9000".to_owned());
    php.fpm.allow_private_tcp_upstreams = true;

    php.validate("vhosts.php").unwrap();
}

#[test]
fn external_php_fpm_root_rejects_parent_traversal() {
    let root = unique_temp_path("config-php-external-traversal-root");
    std::fs::create_dir_all(&root).unwrap();
    let mut php = crate::PhpConfig {
        enabled: true,
        root: Some(root),
        fpm_root: Some(std::env::temp_dir().join("app").join("..").join("public")),
        ..crate::PhpConfig::default()
    };
    php.fpm.tcp = Some("127.0.0.1:9000".to_owned());
    php.fpm.allow_private_tcp_upstreams = true;

    assert!(matches!(
        php.validate("vhosts.php"),
        Err(crate::ConfigError::UnsafePath { field, .. })
            if field == "vhosts.php.fpm_root"
    ));
}

#[test]
fn parses_php_fpm_tcp_upstreams() {
    let root = unique_temp_path("config-php-fpm-upstreams-root");
    std::fs::create_dir_all(&root).unwrap();
    let config: Config = toml::from_str(&format!(
        r#"
            {}

            [[vhosts]]
            name = "php"
            hosts = ["php.example.test"]

            [vhosts.php]
            enabled = true
            root = '{}'

            [vhosts.php.fpm]
            tcp_upstreams = ["127.0.0.1:9000", "127.0.0.1:9001"]
            allow_private_tcp_upstreams = true
            "#,
        test_process_config_toml("config-php-fpm-upstreams-process"),
        root.display()
    ))
    .unwrap();

    config.validate().unwrap();
    assert_eq!(
        config.vhosts[0].php.fpm.tcp_upstreams,
        ["127.0.0.1:9000".to_owned(), "127.0.0.1:9001".to_owned()]
    );
}

#[cfg(unix)]
#[test]
fn parses_managed_php_fpm_config() {
    let root = secure_test_dir("config-php-fpm-managed-root");
    let socket_dir = secure_test_dir("config-php-fpm-managed-socket");
    let php_fpm_binary = secure_test_executable("config-php-fpm-managed-executable");
    let session_dir = secure_test_dir("config-php-fpm-managed-session");
    let upload_dir = secure_test_dir("config-php-fpm-managed-upload");
    let config: Config = toml::from_str(&format!(
        r#"
            {}

            [[vhosts]]
            name = "php"
            hosts = ["php.example.test"]

            [vhosts.php]
            enabled = true
            root = '{}'

            [vhosts.php.fpm]
            mode = "managed"
            php_fpm_binary = '{}'
            socket_dir = '{}'
            workers = 4
            max_requests_per_worker = 250
            process_manager = "dynamic"
            start_servers = 2
            min_spare_servers = 1
            max_spare_servers = 3
            max_spawn_rate = 8
            listen_backlog = 128
            listen_owner = "fluxheim"
            listen_group = "php"
            listen_mode = "0660"
            request_terminate_timeout_secs = 30
            request_terminate_timeout_track_finished = true
            request_slowlog_timeout_secs = 5
            request_slowlog_trace_depth = 16
            decorate_workers_output = false
            session_save_path = '{}'
            upload_tmp_dir = '{}'
            user = "fluxheim"
            group = "fluxheim"
            "#,
        test_process_config_toml("config-php-fpm-managed-process"),
        root.display(),
        php_fpm_binary.display(),
        socket_dir.display(),
        session_dir.display(),
        upload_dir.display()
    ))
    .unwrap();

    config.validate().unwrap();
    let php = &config.vhosts[0].php;
    assert_eq!(php.fpm.mode, crate::PhpFpmMode::Managed);
    assert_eq!(
        php.fpm.php_fpm_binary.as_deref(),
        Some(php_fpm_binary.as_path())
    );
    assert_eq!(php.fpm.socket_dir.as_deref(), Some(socket_dir.as_path()));
    assert_eq!(php.fpm.workers, 4);
    assert_eq!(php.fpm.max_requests_per_worker, 250);
    assert_eq!(
        php.fpm.process_manager,
        crate::PhpFpmProcessManager::Dynamic
    );
    assert_eq!(php.fpm.start_servers, Some(2));
    assert_eq!(php.fpm.min_spare_servers, Some(1));
    assert_eq!(php.fpm.max_spare_servers, Some(3));
    assert_eq!(php.fpm.max_spawn_rate, Some(8));
    assert_eq!(php.fpm.listen_backlog, Some(128));
    assert_eq!(php.fpm.listen_owner.as_deref(), Some("fluxheim"));
    assert_eq!(php.fpm.listen_group.as_deref(), Some("php"));
    assert_eq!(php.fpm.listen_mode.as_deref(), Some("0660"));
    assert_eq!(php.fpm.request_terminate_timeout_secs, Some(30));
    assert!(php.fpm.request_terminate_timeout_track_finished);
    assert_eq!(php.fpm.request_slowlog_timeout_secs, Some(5));
    assert_eq!(php.fpm.request_slowlog_trace_depth, 16);
    assert!(!php.fpm.decorate_workers_output);
    assert_eq!(
        php.fpm.session_save_path.as_deref(),
        Some(session_dir.as_path())
    );
    assert_eq!(
        php.fpm.upload_tmp_dir.as_deref(),
        Some(upload_dir.as_path())
    );
    assert_eq!(php.fpm.user.as_deref(), Some("fluxheim"));
    assert_eq!(php.fpm.group.as_deref(), Some("fluxheim"));
    assert!(php.fpm.socket.is_none());
    assert!(php.fpm.tcp.is_none());
    assert!(php.fpm.tcp_upstreams.is_empty());
}

#[cfg(not(unix))]
#[test]
fn rejects_managed_php_fpm_without_unix_process_support() {
    let root = secure_test_dir("config-php-managed-unsupported-root");
    let config: Config = toml::from_str(&format!(
        r#"
            [[vhosts]]
            name = "php"
            hosts = ["php.example.test"]

            [vhosts.php]
            enabled = true
            root = '{}'

            [vhosts.php.fpm]
            mode = "managed"
        "#,
        root.display()
    ))
    .unwrap();

    assert_eq!(
        config.validate().unwrap_err(),
        ConfigError::VhostSection {
            vhost: "php".to_owned(),
            section: "php",
            source: Box::new(ConfigError::InvalidPhpConfig {
                field: "php.fpm.mode",
                reason: "managed php-fpm requires Unix sockets",
            }),
        }
    );
}

#[test]
fn php_methods_default_and_narrow_allowlist_are_validated() {
    use crate::PhpConfig;
    let defaults = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    let config: PhpConfig = toml::from_str("").unwrap();
    assert_eq!(config.allowed_methods, defaults);
    assert_eq!(PhpConfig::default().allowed_methods, defaults);
    let narrow: PhpConfig = toml::from_str(r#"allowed_methods = ["GET", "HEAD"]"#).unwrap();
    narrow.validate_allowed_methods().unwrap();
    assert_eq!(narrow.allowed_methods, ["GET", "HEAD"]);
    for methods in [
        vec![],
        vec!["POST", "POST"],
        vec!["get"],
        vec!["GET "],
        vec!["TRACE"],
        vec!["CONNECT"],
        vec!["*"],
        vec!["OPTIONS\r\n"],
        vec!["GET"; 8],
    ] {
        let config = PhpConfig {
            allowed_methods: methods.into_iter().map(String::from).collect(),
            ..Default::default()
        };
        assert!(matches!(
            config.validate_allowed_methods(),
            Err(ConfigError::InvalidPhpConfig {
                field: "php.allowed_methods",
                ..
            })
        ));
    }
}

#[test]
fn php_offload_needs_both_allowlists_and_never_uses_script_extensions() {
    let mut php = crate::PhpConfig::default();
    php.validate_offload().unwrap();
    php.offload_path_prefixes = vec!["/store/downloads/".into()];
    assert!(php.validate_offload().is_err());
    php.offload_extensions = vec!["pdf".into(), "PNG".into()];
    php.validate_offload().unwrap();
    for prefix in [
        "",
        "/",
        "/files",
        "files/",
        "//a/",
        "/a//",
        "/../",
        "/.hidden/",
        "/x%2f/",
    ] {
        php.offload_path_prefixes = vec![prefix.into()];
        assert!(php.validate_offload().is_err(), "{prefix}");
    }
    php.offload_path_prefixes = vec!["/pub/".into(); 33];
    assert!(php.validate_offload().is_err());
    php.offload_path_prefixes.truncate(1);
    php.allowed_extensions = vec!["app".into()];
    for ext in [
        "", "Php", "php7", "phAr", "phtml", "APP", ".pdf", "*", "exe/",
    ] {
        php.offload_extensions = vec![ext.into()];
        assert!(php.validate_offload().is_err(), "{ext}");
    }
    php.offload_extensions = vec!["zip".into(), "ZIP".into()];
    assert!(php.validate_offload().is_err());
    php.offload_extensions.truncate(1);
    php.offload_path_prefixes.clear();
    assert!(php.validate_offload().is_err());
}

#[test]
fn php_page_cache_requires_matching_action_and_explicit_cache_policy() {
    use crate::PhpConfig;
    let mut cache = CacheConfig {
        enabled: true,
        ..Default::default()
    };
    let mut php = PhpConfig {
        enabled: true,
        ..Default::default()
    };
    cache.validate_fastcgi(None).unwrap();
    cache.fastcgi = true;
    assert!(cache.validate_fastcgi(Some(&php)).is_err());
    cache.memory.enabled = true;
    assert!(cache.validate_fastcgi(Some(&php)).is_err());
    cache.status_ttls.insert(200, 30);
    assert!(cache.validate_fastcgi(None).is_err());
    assert!(cache.validate_fastcgi(Some(&PhpConfig::default())).is_err());
    cache.validate_fastcgi(Some(&php)).unwrap();
    let changes: &[fn(&mut CacheConfig)] = &[
        |c| {
            c.status_ttls.insert(200, 0);
        },
        |c| {
            c.status_ttls.insert(404, 60);
        },
        |c| c.methods.clear(),
        |c| c.key_parts.clear(),
        |c| c.local_static = true,
        |c| c.allow_client_cache_refresh = true,
        |c| c.stale_while_revalidate_secs = Some(5),
        |c| c.stale_if_error_secs = Some(1),
        |c| c.range.enabled = true,
        |c| c.peer_fill.enabled = true,
        |c| c.ignore_origin_cache_headers = true,
        |c| c.hide_response_headers.push("Set-Cookie".into()),
        |c| c.status_header = Some("Content-Length".into()),
        |c| {
            c.vary_request_headers
                .push("X-Fluxheim-FastCGI-Context".into())
        },
    ];
    for change in changes {
        let mut modified = cache.clone();
        change(&mut modified);
        assert!(modified.validate_fastcgi(Some(&php)).is_err());
    }
    cache.no_store_response_headers.push("x-never".into());
    for name in ["Set-Cookie", "cache-Control", "vary", "X-NEVER"] {
        php.hide_response_headers = vec![name.into()];
        assert!(cache.validate_fastcgi(Some(&php)).is_err());
    }
    php.hide_response_headers.clear();
    php.ignore_origin_cache_headers = true;
    assert!(cache.validate_fastcgi(Some(&php)).is_err());
}
