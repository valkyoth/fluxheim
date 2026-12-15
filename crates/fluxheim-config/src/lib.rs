#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::expect_used, clippy::panic, clippy::unwrap_used)
)]

pub mod config;
pub mod config_access;
pub mod config_acme;
pub mod config_acme_challenge;
pub mod config_acme_issuer;
pub mod config_admin;
pub mod config_admin_health;
pub mod config_admin_socket;
pub mod config_admin_transport;
pub mod config_cache;
pub mod config_cache_controls;
pub mod config_cache_disk;
pub mod config_cache_encryption;
pub mod config_cache_memory;
pub mod config_cache_peer;
pub mod config_cache_policy;
pub mod config_cache_purger;
pub mod config_cache_range;
pub mod config_cache_storage_bin;
pub mod config_cache_validate;
pub mod config_compression;
pub mod config_error;
pub mod config_fragment;
pub mod config_geoip;
pub mod config_header;
pub mod config_header_cors;
pub mod config_header_hardening;
pub mod config_header_metadata;
pub mod config_header_response;
pub mod config_header_validation;
pub mod config_http;
pub mod config_load_balance;
pub mod config_load_balance_health;
mod config_load_balance_health_validate;
pub mod config_load_balance_passive_health;
pub mod config_load_balance_persistence;
pub mod config_load_balance_queue;
pub mod config_load_balance_retry;
pub mod config_load_balance_slow_start;
pub mod config_loader;
pub mod config_logging;
pub mod config_metrics_summary;
pub mod config_net;
pub mod config_observability;
pub mod config_path;
pub mod config_php;
pub mod config_php_defaults;
pub mod config_php_fpm_validate;
pub mod config_php_limits;
#[cfg(unix)]
pub mod config_php_managed;
pub mod config_php_paths;
pub mod config_php_preset;
mod config_php_types;
pub mod config_php_validation;
mod config_policy_fragment;
mod config_process_control;
pub mod config_proxy;
pub mod config_proxy_auth;
pub mod config_proxy_discovery;
pub mod config_proxy_error_page;
pub mod config_proxy_fragment;
pub mod config_proxy_protocol;
pub mod config_proxy_traffic_mirror;
mod config_proxy_transport;
mod config_proxy_upstream_attributes;
mod config_proxy_upstream_policy;
mod config_proxy_validate;
pub mod config_root_load;
pub mod config_root_validate;
pub mod config_route;
pub mod config_server;
mod config_server_defaults;
pub mod config_stream;
mod config_stream_defaults;
#[cfg(all(test, feature = "stream-proxy"))]
mod config_stream_example_tests;
pub mod config_stream_slots;
#[cfg(all(test, feature = "stream-proxy"))]
mod config_stream_tests;
pub mod config_stream_tls;
pub mod config_tls;
pub mod config_types;
pub mod config_udp;
#[cfg(test)]
mod config_udp_example_tests;
#[cfg(test)]
mod config_udp_tests;
pub mod config_vhost;
pub mod config_wasm;
pub mod config_web;
pub mod fs_trust;
pub mod internal_crypto;
pub mod otlp_http;
pub mod reload;
#[cfg(all(test, feature = "load-balancer"))]
mod reload_load_balancer_tests;
#[cfg(test)]
mod reload_security_tests;
#[cfg(test)]
mod reload_tests;

pub use config::*;

#[cfg(test)]
mod test_support {
    pub use fluxheim_common::test_support::*;
}
pub mod acme_publication;
