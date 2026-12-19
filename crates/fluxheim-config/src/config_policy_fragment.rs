//! File composition only. Vhost overlays and authenticated full snapshots have
//! their own semantics and must not go through these fragments.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{
    AccessLoggingConfig, ByteSize, CorsPolicyConfig, CrossOriginEmbedderPolicy,
    CrossOriginOpenerPolicy, CrossOriginResourcePolicy, ForwardedClientIpHeaderMode, GeoIpConfig,
    GeoIpDatabaseConfig, HandoffSlot, HeaderOperationsConfig, HeaderPolicyConfig, HeaderValues,
    HostRoutingConfig, HttpsRedirectConfig, LoggingConfig, LoggingFileConfig, LoggingFormat,
    LoggingLevel, LoggingTarget, MetricsConfig, MetricsOtlpExportConfig, OtlpTraceExportConfig,
    PermittedCrossDomainPolicies, RequestHeaderPolicyConfig, ResponseHardeningConfig,
    ResponseHardeningProfile, ResponseHeaderPolicyConfig, ResponseHeaderRewriteConfig,
    ResponseHeaderRewriteRuleConfig, ResponseHstsConfig, ResponseMetadataConfig,
    ResponsePermissionsPolicyConfig, ResponsePermissionsPolicyProfile, ServerLimitsConfig,
    ServerProcessConfig, TracingConfig, TracingMode, UdpConfig, UdpRouteConfig,
};

// Decode only the values actually supplied. Destructuring without ".." makes
// every added policy field require an explicit composition rule. Collections
// are values (replace even when empty), not recursively merged TOML tables.
macro_rules! policy_fragment {
    ($fragment:ident => $policy:ident {
        $(values { $($value:ident : $ty:ty,)* })?
        $(optional { $($option:ident : $inner:ty,)* })?
        $(tables { $($table:ident : $nested:ty,)* })?
        $(optional_tables { $($maybe:ident : $part:ty,)* })?
    }) => {
        #[derive(Debug, Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        pub(crate) struct $fragment {
            $($( $value: Option<$ty>, )*)?
            $($( $option: Option<$inner>, )*)?
            $($( $table: Option<$nested>, )*)?
            $($( $maybe: Option<$part>, )*)?
        }

        impl $fragment {
            pub(crate) fn apply(self, target: &mut $policy) {
                let $policy {
                    $($( $value, )*)?
                    $($( $option, )*)?
                    $($( $table, )*)?
                    $($( $maybe, )*)?
                } = target;
                $($( if let Some(v) = self.$value { *$value = v; } )*)?
                $($( if let Some(v) = self.$option { *$option = Some(v); } )*)?
                $($( if let Some(v) = self.$table { v.apply($table); } )*)?
                $($( if let Some(v) = self.$maybe { v.apply($maybe.get_or_insert_default()); } )*)?
            }
        }
    };
}

policy_fragment!(LimitsFragment => ServerLimitsConfig {
    values {
        allow_underscore_headers: bool,
        max_upstream_response_bytes: ByteSize,
        upstream_buffer_total_bytes: ByteSize,
        upstream_buffer_per_client_bytes: ByteSize,
        max_request_header_bytes: ByteSize,
        max_uri_bytes: ByteSize,
        max_request_headers: usize,
        max_request_body_bytes: ByteSize,
        max_buffered_request_body_bytes: ByteSize,
        max_connections_per_client: usize,
    }
    optional {
        handler_timeout_secs: u64,
        max_connections_per_trusted_proxy: usize,
    }
});

policy_fragment!(ProcessFragment => ServerProcessConfig {
    values {
        write_pid_file: bool,
        daemon: bool,
        pid_file: PathBuf,
        upgrade_sock: PathBuf,
        certificate_reload_sock: PathBuf,
        threads: usize,
        listener_tasks_per_fd: usize,
        work_stealing: bool,
        upstream_keepalive_pool_size: usize,
        max_grpc_streams: usize,
        max_php_uploads: usize,
        max_retries: usize,
        fail_on_drain_timeout: bool,
    }
    optional {
        handoff_slot: HandoffSlot,
        error_log: PathBuf,
        grace_period_seconds: u64,
        graceful_shutdown_timeout_seconds: u64,
    }
});

policy_fragment!(RedirectFragment => HttpsRedirectConfig {
    values { enabled: bool, status: u16, }
    optional { target_port: u16, }
});

policy_fragment!(HostRoutingFragment => HostRoutingConfig {
    values { strict: bool, }
});

policy_fragment!(MetricsFragment => MetricsConfig {
    values { enabled: bool, listen: String, require_loopback: bool, }
    optional { token_env: String, token_file: PathBuf, }
    tables { otlp: MetricsExportFragment, }
});

policy_fragment!(MetricsExportFragment => MetricsOtlpExportConfig {
    values {
        enabled: bool,
        endpoint: String,
        service_name: String,
        interval_secs: u64,
        timeout_secs: u64,
    }
    optional { tls_ca_cert_path: PathBuf, bearer_token_file: PathBuf, }
});

policy_fragment!(TracingFragment => TracingConfig {
    values { enabled: bool, mode: TracingMode, traceparent: bool, log_trace_id: bool, }
    tables { otlp: TraceExportFragment, }
});

policy_fragment!(TraceExportFragment => OtlpTraceExportConfig {
    values {
        enabled: bool,
        endpoint: String,
        service_name: String,
        queue_size: usize,
        timeout_secs: u64,
    }
    optional { tls_ca_cert_path: PathBuf, bearer_token_file: PathBuf, }
});

policy_fragment!(LoggingFragment => LoggingConfig {
    values { level: LoggingLevel, format: LoggingFormat, target: LoggingTarget, }
    optional { crash_file: PathBuf, }
    tables { file: LogFileFragment, access: AccessLogFragment, }
});

policy_fragment!(LogFileFragment => LoggingFileConfig {
    values { enabled: bool, append: bool, }
    optional { path: PathBuf, }
});

policy_fragment!(AccessLogFragment => AccessLoggingConfig {
    values {
        enabled: bool,
        include_context: bool,
        log_client_ip: bool,
        log_request_path: bool,
        include_host: bool,
        include_client_ip: bool,
        include_cache_phase: bool,
        include_path: bool,
        include_route: bool,
        include_upstream: bool,
        request_id: bool,
        request_id_header: String,
    }
});

use crate::config_geoip::GeoIpObservabilityConfig;

policy_fragment!(GeoIpObservabilityFragment => GeoIpObservabilityConfig {
    values { metrics: bool, access_log: bool, traces: bool, asn_allowlist: Vec<u32>, }
});

policy_fragment!(GeoIpFragment => GeoIpConfig {
    values {
        enabled: bool, fallback_enabled: bool, max_database_bytes: ByteSize,
        max_resident_bytes: ByteSize, databases: Vec<GeoIpDatabaseConfig>,
    }
    tables { observability: GeoIpObservabilityFragment, }
});

policy_fragment!(UdpFragment => UdpConfig {
    values { enabled: bool, routes: Vec<UdpRouteConfig>, }
});

policy_fragment!(HeadersFragment => HeaderPolicyConfig {
    tables {
        request: RequestHeadersFragment,
        response: ResponseHeadersFragment,
        cors: CorsFragment,
    }
});

policy_fragment!(RequestHeadersFragment => RequestHeaderPolicyConfig {
    values {
        enabled: bool,
        strip_inbound_client_ip_headers: bool,
        additional_identity_headers: Vec<String>,
        x_forwarded_for: ForwardedClientIpHeaderMode,
        x_real_ip: bool,
        x_forwarded_host: bool,
        x_forwarded_proto: bool,
        forwarded: bool,
        unset: Vec<String>,
        remove: Vec<String>,
        set: BTreeMap<String, String>,
        add: BTreeMap<String, String>,
        append: BTreeMap<String, HeaderValues>,
    }
    tables { operations: OperationsFragment, }
});

policy_fragment!(OperationsFragment => HeaderOperationsConfig {
    values { remove: Vec<String>, add: BTreeMap<String, String>, }
});

policy_fragment!(ResponseHeadersFragment => ResponseHeaderPolicyConfig {
    values {
        enabled: bool,
        reporting_endpoints: BTreeMap<String, String>,
        unset: Vec<String>,
        remove: Vec<String>,
        set: BTreeMap<String, String>,
        add: BTreeMap<String, String>,
        append: BTreeMap<String, HeaderValues>,
    }
    optional {
        strict_transport_security: String,
        content_security_policy: String,
        content_security_policy_report_only: String,
        cross_origin_opener_policy: CrossOriginOpenerPolicy,
        cross_origin_resource_policy: CrossOriginResourcePolicy,
        cross_origin_embedder_policy: CrossOriginEmbedderPolicy,
        x_permitted_cross_domain_policies: PermittedCrossDomainPolicies,
        x_content_type_options: String,
        x_frame_options: String,
        referrer_policy: String,
    }
    tables {
        hardening: HardeningFragment,
        metadata: MetadataFragment,
        operations: OperationsFragment,
        rewrite: RewriteFragment,
    }
    optional_tables { hsts: HstsFragment, permissions_policy: PermissionsFragment, }
});

policy_fragment!(HardeningFragment => ResponseHardeningConfig {
    values { profile: ResponseHardeningProfile, }
});

policy_fragment!(MetadataFragment => ResponseMetadataConfig {
    values { cache_status: bool, proxy_status: bool, content_digest: bool, repr_digest: bool, }
    optional { identifier: String, }
});

policy_fragment!(RewriteFragment => ResponseHeaderRewriteConfig {
    values {
        location: Vec<ResponseHeaderRewriteRuleConfig>,
        refresh: Vec<ResponseHeaderRewriteRuleConfig>,
        cookie_domain: Vec<ResponseHeaderRewriteRuleConfig>,
        cookie_path: Vec<ResponseHeaderRewriteRuleConfig>,
    }
});

policy_fragment!(HstsFragment => ResponseHstsConfig {
    values { enabled: bool, max_age_secs: u64, include_subdomains: bool, preload: bool, }
});

policy_fragment!(PermissionsFragment => ResponsePermissionsPolicyConfig {
    values { enabled: bool, profile: ResponsePermissionsPolicyProfile, }
});

policy_fragment!(CorsFragment => CorsPolicyConfig {
    values {
        enabled: bool,
        allow_origins: Vec<String>,
        allow_methods: Vec<String>,
        allow_headers: Vec<String>,
        expose_headers: Vec<String>,
        allow_credentials: bool,
    }
    optional { max_age_secs: u64, }
});

// Never resolve inherited paths relative to a later file. Leave empty path
// values intact for final validation instead of turning them into directories.
fn resolve(base: &Path, path: &mut PathBuf) {
    if !path.as_os_str().is_empty() && path.is_relative() {
        *path = base.join(&*path);
    }
}

impl ProcessFragment {
    pub(crate) fn resolve_relative_paths(&mut self, base: &Path) {
        for path in [
            &mut self.error_log,
            &mut self.pid_file,
            &mut self.upgrade_sock,
            &mut self.certificate_reload_sock,
        ]
        .into_iter()
        .flatten()
        {
            resolve(base, path);
        }
    }
}

impl MetricsFragment {
    pub(crate) fn resolve_relative_paths(&mut self, base: &Path) {
        if let Some(path) = &mut self.token_file {
            resolve(base, path);
        }
        if let Some(export) = &mut self.otlp {
            for path in [&mut export.tls_ca_cert_path, &mut export.bearer_token_file]
                .into_iter()
                .flatten()
            {
                resolve(base, path);
            }
        }
    }
}

impl TracingFragment {
    pub(crate) fn resolve_relative_paths(&mut self, base: &Path) {
        if let Some(export) = &mut self.otlp {
            for path in [&mut export.tls_ca_cert_path, &mut export.bearer_token_file]
                .into_iter()
                .flatten()
            {
                resolve(base, path);
            }
        }
    }
}

impl LoggingFragment {
    pub(crate) fn resolve_relative_paths(&mut self, base: &Path) {
        if let Some(path) = &mut self.crash_file {
            resolve(base, path);
        }
        if let Some(path) = self.file.as_mut().and_then(|file| file.path.as_mut()) {
            resolve(base, path);
        }
    }
}

impl GeoIpFragment {
    pub(crate) fn resolve_relative_paths(&mut self, base: &Path) {
        for database in self.databases.iter_mut().flatten() {
            resolve(base, &mut database.path);
        }
    }
}
