use crate::{Config, ConfigError, LoggingTarget, PhpConfig, PhpFpmMode, ProxyConfig};
use std::path::{Component, Path};

const HANDOFF: &str = "server.process.handoff_slot";

fn unsupported(migration: &'static str) -> ConfigError {
    ConfigError::UnsupportedProcessSetting {
        field: HANDOFF,
        migration,
    }
}

fn control_path(
    field: &'static str,
    path: &Path,
    suffix: &str,
    inspect: bool,
) -> Result<(), ConfigError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || name.len() > 100
        || !name.ends_with(suffix)
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
    {
        return Err(ConfigError::UnsupportedProcessSetting {
            field,
            migration: "use a resolved absolute path with a simple .pid or .sock filename in a private runtime directory",
        });
    }
    if inspect {
        let parent = path
            .parent()
            .ok_or(ConfigError::EmptyProcessPath { field })?;
        crate::fs_trust::check_process_directory(parent).map_err(|_| {
            ConfigError::UnsupportedProcessSetting {
                field, migration: "create the service-owned private runtime directory first (0700 on Unix, private inherited ACL on Windows)",
            }
        })?;
    }
    Ok(())
}

fn check_proxy(proxy: &ProxyConfig) -> Result<(), ConfigError> {
    if proxy.load_balance.runtime_state_file.is_some()
        || (proxy.has_load_balancer_pool() && proxy.load_balance.health_check.enabled)
    {
        return Err(unsupported(
            "use external supervision for persisted load-balancer state or active health checks",
        ));
    }
    Ok(())
}

fn check_php(php: &PhpConfig) -> Result<(), ConfigError> {
    if php.enabled && php.fpm.mode == PhpFpmMode::Managed {
        return Err(unsupported(
            "use external PHP-FPM or an external supervisor",
        ));
    }
    Ok(())
}

impl Config {
    /// A handoff overlaps two complete workers. Only the public TCP listeners
    /// are transferred; neither generation may own other exclusive resources.
    pub fn validate_process_control(&self, inspect: bool) -> Result<(), ConfigError> {
        let p = &self.server.process;
        if p.write_pid_file {
            control_path("server.process.pid_file", &p.pid_file, ".pid", inspect)?;
        }
        if p.handoff_slot.is_none() {
            return Ok(());
        }
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(unsupported(
                "native handoff requires Linux, macOS or Windows",
            ));
        }
        control_path(
            "server.process.upgrade_sock",
            &p.upgrade_sock,
            ".sock",
            inspect,
        )?;
        let mut listeners = self.server.listen.iter().chain(&self.server.tls_listen);
        if listeners.clone().next().is_none()
            || listeners.any(|address| {
                address
                    .parse::<std::net::SocketAddr>()
                    .ok()
                    .is_none_or(|addr| addr.port() == 0)
            })
        {
            return Err(unsupported(
                "use fixed public HTTP/HTTPS TCP addresses with nonzero ports",
            ));
        }
        if self.admin.enabled
            || self.admin.ops_socket.enabled
            || self.metrics.enabled
            || self.stream.enabled
            || self.udp.enabled
        {
            return Err(unsupported(
                "only public HTTP/HTTPS TCP listeners can be handed off; use an external supervisor for admin, metrics, TCP stream or UDP listeners",
            ));
        }
        if self.logging.target != LoggingTarget::Stderr
            || self.logging.file.enabled
            || self.logging.crash_file.is_some()
        {
            return Err(unsupported(
                "use stderr logging without shared log or crash files",
            ));
        }
        if self.tls.acme.enabled || self.vhosts.iter().any(|v| v.tls.acme.enabled) {
            return Err(unsupported(
                "use externally managed certificates, without automatic ACME services",
            ));
        }
        if self.cache.disk.enabled
            || self.cache_purger.enabled
            || self.vhosts.iter().any(|v| {
                v.cache.disk.enabled
                    || v.routes
                        .iter()
                        .any(|r| r.cache.as_ref().is_some_and(|c| c.disk.enabled))
            })
        {
            return Err(unsupported(
                "use in-memory caching only; do not share a disk cache or run a cache purger across generations",
            ));
        }
        check_proxy(&self.proxy)?;
        for v in &self.vhosts {
            check_proxy(&v.proxy)?;
            check_php(&v.php)?;
            for route in &v.routes {
                if let Some(proxy) = &route.proxy {
                    check_proxy(proxy)?;
                }
                if let Some(php) = &route.php {
                    check_php(php)?;
                }
            }
        }
        Ok(())
    }
}
