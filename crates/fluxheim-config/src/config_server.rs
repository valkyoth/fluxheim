use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{ByteSize, ConfigError, validate_config_list_len};
use crate::config_net::{trusted_proxy_ipv6_prefix_broader_than_32, valid_trusted_proxy};
use crate::config_path::validate_required_process_path;
use crate::config_policy_fragment::{
    HostRoutingFragment, LimitsFragment, ProcessFragment, RedirectFragment,
};
use crate::config_server_defaults::{
    default_https_redirect_status, default_listen, default_max_buffered_request_body_bytes,
    default_max_request_body_bytes, default_max_request_header_bytes, default_max_request_headers,
    default_max_uri_bytes, default_process_certificate_reload_sock,
    default_process_listener_tasks_per_fd, default_process_max_retries, default_process_pid_file,
    default_process_threads, default_process_upgrade_sock,
    default_process_upstream_keepalive_pool_size, default_true, validate_process_optional_duration,
    validate_process_usize,
};

pub const MAX_SERVER_LISTENERS: usize = 64;
pub const MAX_TRUSTED_PROXIES: usize = 512;
pub const MAX_PROCESS_UPSTREAM_KEEPALIVE_POOL_SIZE: usize = 16_384;

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: Vec<String>,
    #[serde(default)]
    pub tls_listen: Vec<String>,
    #[serde(default)]
    pub default_vhost: Option<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub proxy_protocol: DownstreamProxyProtocol,
    #[serde(default)]
    pub regex_enabled: bool,
    #[serde(default)]
    pub limits: ServerLimitsConfig,
    #[serde(default)]
    pub process: ServerProcessConfig,
    #[serde(default)]
    pub https_redirect: HttpsRedirectConfig,
    #[serde(default)]
    pub host_routing: HostRoutingConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            tls_listen: Vec::new(),
            default_vhost: None,
            trusted_proxies: Vec::new(),
            proxy_protocol: DownstreamProxyProtocol::Off,
            regex_enabled: false,
            limits: ServerLimitsConfig::default(),
            process: ServerProcessConfig::default(),
            https_redirect: HttpsRedirectConfig::default(),
            host_routing: HostRoutingConfig::default(),
        }
    }
}

impl ServerConfig {
    pub fn merge(&mut self, fragment: ServerConfigFragment) {
        if let Some(listen) = fragment.listen {
            self.listen = listen;
        }
        if let Some(tls_listen) = fragment.tls_listen {
            self.tls_listen = tls_listen;
        }
        if let Some(default_vhost) = fragment.default_vhost {
            self.default_vhost = Some(default_vhost);
        }
        if let Some(trusted_proxies) = fragment.trusted_proxies {
            for trusted_proxy in trusted_proxies {
                if !self.trusted_proxies.contains(&trusted_proxy) {
                    self.trusted_proxies.push(trusted_proxy);
                }
            }
        }
        if let Some(proxy_protocol) = fragment.proxy_protocol {
            self.proxy_protocol = proxy_protocol;
        }
        if let Some(regex_enabled) = fragment.regex_enabled {
            self.regex_enabled = regex_enabled;
        }
        if let Some(limits) = fragment.limits {
            limits.apply(&mut self.limits);
        }
        if let Some(process) = fragment.process {
            process.apply(&mut self.process);
        }
        if let Some(https_redirect) = fragment.https_redirect {
            https_redirect.apply(&mut self.https_redirect);
        }
        if let Some(host_routing) = fragment.host_routing {
            host_routing.apply(&mut self.host_routing);
        }
    }

    pub fn validate_with_runtime_path_validation(
        &self,
        validate_runtime_paths: bool,
        allow_empty_http_listeners: bool,
    ) -> Result<(), ConfigError> {
        if self.listen.is_empty() && self.tls_listen.is_empty() && !allow_empty_http_listeners {
            return Err(ConfigError::EmptyListeners);
        }
        validate_config_list_len("server.listen", self.listen.len(), MAX_SERVER_LISTENERS)?;
        validate_config_list_len(
            "server.tls_listen",
            self.tls_listen.len(),
            MAX_SERVER_LISTENERS,
        )?;
        validate_config_list_len(
            "server.trusted_proxies",
            self.trusted_proxies.len(),
            MAX_TRUSTED_PROXIES,
        )?;

        for listen in &self.listen {
            if listen.parse::<SocketAddr>().is_err() {
                return Err(ConfigError::InvalidListenAddress {
                    address: listen.clone(),
                });
            }
        }
        for listen in &self.tls_listen {
            if listen.parse::<SocketAddr>().is_err() {
                return Err(ConfigError::InvalidListenAddress {
                    address: listen.clone(),
                });
            }
        }
        if self.https_redirect.enabled && self.tls_listen.is_empty() {
            return Err(ConfigError::HttpsRedirectWithoutTlsListener);
        }

        if let Some(default_vhost) = &self.default_vhost
            && default_vhost.trim().is_empty()
        {
            return Err(ConfigError::EmptyDefaultVhost);
        }
        for proxy in &self.trusted_proxies {
            if !valid_trusted_proxy(proxy) {
                return Err(ConfigError::InvalidTrustedProxy {
                    value: proxy.clone(),
                });
            }
            if trusted_proxy_ipv6_prefix_broader_than_32(proxy).is_some() {
                log::warn!(
                    target: "fluxheim::security",
                    "server.trusted_proxies contains an IPv6 prefix broader than /32; verify the allocation is fully controlled by the intended provider"
                );
            }
        }
        if self.proxy_protocol != DownstreamProxyProtocol::Off && self.trusted_proxies.is_empty() {
            return Err(ConfigError::InvalidServerProxyProtocolPolicy {
                reason: "server.proxy_protocol requires server.trusted_proxies so client identity cannot be spoofed by direct peers",
            });
        }

        self.validate_trusted_proxy_connection_limit()?;
        self.limits.validate()?;
        self.process
            .validate_with_runtime_path_validation(validate_runtime_paths)?;
        self.https_redirect.validate()?;
        Ok(())
    }

    /// Also used by native launch plans constructed without the file loader.
    pub fn validate_trusted_proxy_connection_limit(&self) -> Result<(), ConfigError> {
        if let Some(limit) = self.limits.max_connections_per_trusted_proxy {
            if !(1..=1024).contains(&limit) {
                return Err(ConfigError::InvalidServerProxyProtocolPolicy {
                    reason: "server.limits.max_connections_per_trusted_proxy must be between 1 and 1024",
                });
            }
            if self.trusted_proxies.is_empty()
                || self.proxy_protocol != DownstreamProxyProtocol::Off
            {
                return Err(ConfigError::InvalidServerProxyProtocolPolicy {
                    reason: "server.limits.max_connections_per_trusted_proxy requires server.trusted_proxies and server.proxy_protocol = off",
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownstreamProxyProtocol {
    #[default]
    Off,
    V1,
    V2,
}

#[derive(Debug, Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfigFragment {
    #[serde(default)]
    listen: Option<Vec<String>>,
    #[serde(default)]
    tls_listen: Option<Vec<String>>,
    #[serde(default)]
    default_vhost: Option<String>,
    #[serde(default)]
    trusted_proxies: Option<Vec<String>>,
    #[serde(default)]
    proxy_protocol: Option<DownstreamProxyProtocol>,
    #[serde(default)]
    regex_enabled: Option<bool>,
    #[serde(default)]
    limits: Option<LimitsFragment>,
    #[serde(default)]
    process: Option<ProcessFragment>,
    #[serde(default)]
    https_redirect: Option<RedirectFragment>,
    #[serde(default)]
    host_routing: Option<HostRoutingFragment>,
}

impl ServerConfigFragment {
    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
        if let Some(process) = &mut self.process {
            process.resolve_relative_paths(base_dir);
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostRoutingConfig {
    #[serde(default)]
    pub strict: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsRedirectConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_https_redirect_status")]
    pub status: u16,
    #[serde(default)]
    pub target_port: Option<u16>,
}

impl Default for HttpsRedirectConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            status: default_https_redirect_status(),
            target_port: None,
        }
    }
}

impl HttpsRedirectConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !matches!(self.status, 301 | 302 | 307 | 308) {
            return Err(ConfigError::InvalidHttpsRedirectStatus {
                status: self.status,
            });
        }
        if self.target_port == Some(0) {
            return Err(ConfigError::InvalidHttpsRedirectTargetPort);
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerProcessConfig {
    #[serde(default)]
    pub write_pid_file: bool,
    #[serde(default)]
    pub handoff_slot: Option<HandoffSlot>,
    #[serde(default)]
    pub daemon: bool,
    #[serde(default)]
    pub error_log: Option<PathBuf>,
    #[serde(default = "default_process_pid_file")]
    pub pid_file: PathBuf,
    #[serde(default = "default_process_upgrade_sock")]
    pub upgrade_sock: PathBuf,
    #[serde(default = "default_process_certificate_reload_sock")]
    pub certificate_reload_sock: PathBuf,
    #[serde(default = "default_process_threads")]
    pub threads: usize,
    #[serde(default = "default_process_listener_tasks_per_fd")]
    pub listener_tasks_per_fd: usize,
    #[serde(default = "default_true")]
    pub work_stealing: bool,
    #[serde(default = "default_process_upstream_keepalive_pool_size")]
    pub upstream_keepalive_pool_size: usize,
    #[serde(default = "ServerProcessConfig::default_max_grpc_streams")]
    pub max_grpc_streams: usize,
    #[serde(default = "ServerProcessConfig::default_max_php_uploads")]
    pub max_php_uploads: usize,
    #[serde(default = "default_process_max_retries")]
    pub max_retries: usize,
    #[serde(default)]
    pub grace_period_seconds: Option<u64>,
    #[serde(default)]
    pub graceful_shutdown_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fail_on_drain_timeout: bool,
}

impl Default for ServerProcessConfig {
    fn default() -> Self {
        Self {
            write_pid_file: false,
            handoff_slot: None,
            daemon: false,
            error_log: None,
            pid_file: default_process_pid_file(),
            upgrade_sock: default_process_upgrade_sock(),
            certificate_reload_sock: default_process_certificate_reload_sock(),
            threads: default_process_threads(),
            listener_tasks_per_fd: default_process_listener_tasks_per_fd(),
            work_stealing: true,
            upstream_keepalive_pool_size: default_process_upstream_keepalive_pool_size(),
            max_grpc_streams: Self::default_max_grpc_streams(),
            max_php_uploads: Self::default_max_php_uploads(),
            max_retries: default_process_max_retries(),
            grace_period_seconds: None,
            graceful_shutdown_timeout_seconds: None,
            fail_on_drain_timeout: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HandoffSlot {
    A,
    B,
}

impl ServerProcessConfig {
    pub const MAX_PHP_UPLOADS: usize = 256;

    const fn default_max_grpc_streams() -> usize {
        256
    }

    const fn default_max_php_uploads() -> usize {
        64
    }

    /// Also used by callers constructing a native server plan without a file loader.
    pub fn validate_native_settings(&self) -> Result<(), ConfigError> {
        validate_process_usize(
            "server.process.max_grpc_streams",
            self.max_grpc_streams,
            1,
            1024,
        )?;
        validate_process_usize(
            "server.process.max_php_uploads",
            self.max_php_uploads,
            1,
            Self::MAX_PHP_UPLOADS,
        )?;
        let (field, migration) = if self.daemon {
            (
                "server.process.daemon",
                "run in the foreground under a supervisor",
            )
        } else if self.error_log.is_some() {
            (
                "server.process.error_log",
                "remove it and configure [logging] or [logging.file]",
            )
        } else if self.listener_tasks_per_fd != default_process_listener_tasks_per_fd() {
            (
                "server.process.listener_tasks_per_fd",
                "remove it; the native accept loop is not configurable",
            )
        } else if !self.work_stealing {
            (
                "server.process.work_stealing",
                "remove it; the runtime manages scheduling",
            )
        } else if self.max_retries != default_process_max_retries() {
            (
                "server.process.max_retries",
                "remove it; configure HTTP retries in [proxy.load_balance.retry]",
            )
        } else {
            return Ok(());
        };
        Err(ConfigError::UnsupportedProcessSetting { field, migration })
    }

    fn validate_with_runtime_path_validation(
        &self,
        validate_runtime_paths: bool,
    ) -> Result<(), ConfigError> {
        self.validate_native_settings()?;
        if validate_runtime_paths {
            validate_required_process_path("server.process.pid_file", &self.pid_file)?;
            // An active Windows AF_UNIX socket is a reparse point. Validate
            // its private directory here and its socket type at bind/connect.
            if self.handoff_slot.is_none() {
                validate_required_process_path("server.process.upgrade_sock", &self.upgrade_sock)?;
            }
            validate_required_process_path(
                "server.process.certificate_reload_sock",
                &self.certificate_reload_sock,
            )?;
        }
        validate_process_usize("server.process.threads", self.threads, 1, 1024)?;
        validate_process_usize(
            "server.process.upstream_keepalive_pool_size",
            self.upstream_keepalive_pool_size,
            1,
            MAX_PROCESS_UPSTREAM_KEEPALIVE_POOL_SIZE,
        )?;
        validate_process_optional_duration(
            "server.process.grace_period_seconds",
            self.grace_period_seconds,
        )?;
        validate_process_optional_duration(
            "server.process.graceful_shutdown_timeout_seconds",
            self.graceful_shutdown_timeout_seconds,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerLimitsConfig {
    #[serde(default)]
    pub allow_underscore_headers: bool,
    #[serde(default = "default_upstream_response_body")]
    pub max_upstream_response_bytes: ByteSize,
    #[serde(default = "default_upstream_buffer_total")]
    pub upstream_buffer_total_bytes: ByteSize,
    #[serde(default = "default_upstream_buffer_per_client")]
    pub upstream_buffer_per_client_bytes: ByteSize,
    #[serde(default)]
    pub handler_timeout_secs: Option<u64>,
    #[serde(default = "default_client_connections")]
    pub max_connections_per_client: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections_per_trusted_proxy: Option<usize>,
    #[serde(default = "default_max_request_header_bytes")]
    pub max_request_header_bytes: ByteSize,
    #[serde(default = "default_max_uri_bytes")]
    pub max_uri_bytes: ByteSize,
    #[serde(default = "default_max_request_headers")]
    pub max_request_headers: usize,
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: ByteSize,
    #[serde(default = "default_max_buffered_request_body_bytes")]
    pub max_buffered_request_body_bytes: ByteSize,
}

fn default_upstream_buffer_total() -> ByteSize {
    ByteSize::from_bytes(512 * 1024 * 1024)
}

fn default_upstream_buffer_per_client() -> ByteSize {
    ByteSize::from_bytes(64 * 1024 * 1024)
}

fn default_upstream_response_body() -> ByteSize {
    ByteSize::from_bytes(64 * 1024 * 1024)
}

fn default_client_connections() -> usize {
    128
}

impl Default for ServerLimitsConfig {
    fn default() -> Self {
        Self {
            allow_underscore_headers: false,
            max_upstream_response_bytes: default_upstream_response_body(),
            upstream_buffer_total_bytes: default_upstream_buffer_total(),
            upstream_buffer_per_client_bytes: default_upstream_buffer_per_client(),
            handler_timeout_secs: None,
            max_connections_per_client: default_client_connections(),
            max_connections_per_trusted_proxy: None,
            max_request_header_bytes: default_max_request_header_bytes(),
            max_uri_bytes: default_max_uri_bytes(),
            max_request_headers: default_max_request_headers(),
            max_request_body_bytes: default_max_request_body_bytes(),
            max_buffered_request_body_bytes: default_max_buffered_request_body_bytes(),
        }
    }
}

impl ServerLimitsConfig {
    /// Validate before converting to the KiB permit counts used by the process.
    pub fn upstream_buffer_kib(&self) -> Result<(usize, usize), ConfigError> {
        let total = self.upstream_buffer_total_bytes.as_u64();
        let client = self.upstream_buffer_per_client_bytes.as_u64();
        if !(1024 * 1024..=64 * 1024 * 1024 * 1024).contains(&total)
            || !total.is_multiple_of(1024)
            || !client.is_multiple_of(1024)
            || client == 0
            || client > total / 2
        {
            return Err(ConfigError::InvalidUpstreamBufferLimits);
        }
        if self.max_upstream_response_bytes.as_u64() == 0 {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.max_upstream_response_bytes",
            });
        }
        if client < self.max_upstream_response_bytes.as_u64() {
            return Err(ConfigError::InvalidLimitRelationship {
                field: "server.limits.upstream_buffer_per_client_bytes",
                minimum_field: "server.limits.max_upstream_response_bytes",
            });
        }
        Ok(((total / 1024) as usize, (client / 1024) as usize))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self
            .handler_timeout_secs
            .is_some_and(|s| !(1..=86400).contains(&s))
        {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.handler_timeout_secs",
            });
        }
        if !(1..=1024).contains(&self.max_connections_per_client) {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.max_connections_per_client",
            });
        }
        if self.max_request_header_bytes.as_u64() == 0 {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.max_request_header_bytes",
            });
        }
        if self.max_uri_bytes.as_u64() == 0 {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.max_uri_bytes",
            });
        }
        if self.max_request_headers == 0 {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.max_request_headers",
            });
        }
        if self.max_request_body_bytes.as_u64() == 0 {
            return Err(ConfigError::InvalidLimit {
                field: "server.limits.max_request_body_bytes",
            });
        }
        if self.max_buffered_request_body_bytes.as_u64() < self.max_request_body_bytes.as_u64() {
            return Err(ConfigError::InvalidLimitRelationship {
                field: "server.limits.max_buffered_request_body_bytes",
                minimum_field: "server.limits.max_request_body_bytes",
            });
        }
        self.upstream_buffer_kib()?;

        Ok(())
    }
}

#[test]
fn upstream_buffer_limits_validate_capacity_and_alignment() {
    let defaults = ServerLimitsConfig::default();
    assert_eq!(
        defaults.upstream_buffer_kib().unwrap(),
        (512 * 1024, 64 * 1024)
    );
    let upload: ServerLimitsConfig =
        toml::from_str(r#"max_request_body_bytes = "100MiB""#).unwrap();
    upload.validate().unwrap();
    assert!(!upload.allow_underscore_headers);
    assert_eq!(
        upload.max_upstream_response_bytes.as_u64(),
        64 * 1024 * 1024
    );
    assert!(
        ServerLimitsConfig {
            max_upstream_response_bytes: ByteSize::from_bytes(0),
            ..upload
        }
        .validate()
        .is_err()
    );
    let valid: ServerLimitsConfig = toml::from_str(
        r#"
        upstream_buffer_total_bytes = "1GiB"
        upstream_buffer_per_client_bytes = "128MiB"
        max_upstream_response_bytes = "128MiB"
        max_request_body_bytes = "128MiB"
        max_buffered_request_body_bytes = "256MiB"
    "#,
    )
    .unwrap();
    valid.validate().unwrap();
    assert_eq!(
        valid.upstream_buffer_kib().unwrap(),
        (1024 * 1024, 128 * 1024)
    );
    let mib = 1024 * 1024;
    for (total, client) in [
        (0, 0),
        (512 * mib, 0),
        (512 * mib, 127 * mib),
        (512 * mib, 257 * mib),
        (512 * mib + 1, 128 * mib),
        (512 * mib, 128 * mib + 1),
        (65 * 1024 * mib, 128 * mib),
    ] {
        let limits = ServerLimitsConfig {
            upstream_buffer_total_bytes: ByteSize::from_bytes(total),
            upstream_buffer_per_client_bytes: ByteSize::from_bytes(client),
            ..valid
        };
        assert!(limits.validate().is_err());
    }
}

#[test]
fn trusted_proxy_connection_limit_requires_header_only_trust_and_restart() {
    let mut old = crate::Config::default();
    old.server.trusted_proxies = vec!["192.0.2.1".into()];
    let mut new = old.clone();
    for (limit, valid) in [(0, false), (1, true), (1024, true), (1025, false)] {
        new.server.limits =
            toml::from_str(&format!("max_connections_per_trusted_proxy = {limit}")).unwrap();
        assert_eq!(
            new.server
                .validate_with_runtime_path_validation(false, true)
                .is_ok(),
            valid
        );
    }
    new.server.limits.max_connections_per_trusted_proxy = Some(512);
    assert!(
        crate::reload::classify_reload(&old, &new)
            .reasons()
            .contains(&crate::reload::ReloadReason::ListenerSecurityChanged)
    );
    for mode in [DownstreamProxyProtocol::V1, DownstreamProxyProtocol::V2] {
        new.server.proxy_protocol = mode;
        assert!(
            new.server
                .validate_with_runtime_path_validation(false, true)
                .is_err()
        );
    }
    new.server.proxy_protocol = DownstreamProxyProtocol::Off;
    new.server.trusted_proxies.clear();
    assert!(
        new.server
            .validate_with_runtime_path_validation(false, true)
            .is_err()
    );
}

#[test]
fn handler_and_client_limits_validate_toml_bounds() {
    for (seconds, connections, valid) in [
        (0, 1, false),
        (1, 0, false),
        (86401, 1, false),
        (30, 1025, false),
        (1, 1, true),
        (86400, 1024, true),
    ] {
        let limits: ServerLimitsConfig = toml::from_str(&format!(
            "handler_timeout_secs = {seconds}\nmax_connections_per_client = {connections}"
        ))
        .unwrap();
        assert_eq!(limits.validate().is_ok(), valid);
    }
}
