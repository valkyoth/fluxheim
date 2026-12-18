use crate::config::ConfigError;
use crate::config_header::valid_http_header_name;
use crate::config_path::{validate_non_world_writable_parent, validate_path};

use super::{
    LoadBalanceConfig, LoadBalanceConfigFragment, LoadBalanceSelection,
    MAX_BOUNDED_LOAD_FACTOR_PER_MILLE, MIN_BOUNDED_LOAD_FACTOR_PER_MILLE,
    default_bounded_load_factor_per_mille,
};

impl LoadBalanceConfig {
    pub fn merge(&mut self, fragment: LoadBalanceConfigFragment) {
        if let Some(selection) = fragment.selection {
            self.selection = selection;
        }
        if let Some(header) = fragment.hash_header {
            self.hash_header = Some(header);
        }
        if let Some(cookie) = fragment.hash_cookie {
            self.hash_cookie = Some(cookie);
        }
        if let Some(max_iterations) = fragment.max_iterations {
            self.max_iterations = max_iterations;
        }
        if let Some(status) = fragment.all_down_status {
            self.all_down_status = status;
        }
        if let Some(factor) = fragment.bounded_load_factor_per_mille {
            self.bounded_load_factor_per_mille = factor;
        }
        if let Some(health_check) = fragment.health_check {
            self.health_check.merge(health_check);
        }
        if let Some(passive_health) = fragment.passive_health {
            self.passive_health.merge(passive_health);
        }
        if let Some(slow_start) = fragment.slow_start {
            self.slow_start.merge(slow_start);
        }
        if let Some(retry) = fragment.retry {
            self.retry.merge(retry);
        }
        if let Some(persistence) = fragment.persistence {
            self.persistence.merge(persistence);
        }
        if let Some(allow) = fragment.runtime_allow_private_backends {
            self.runtime_allow_private_backends = allow;
        }
        if let Some(secs) = fragment.checkpoint_secs {
            self.checkpoint_secs = secs;
        }
        if let Some(path) = fragment.runtime_state_file {
            self.runtime_state_file = Some(path);
        }
        if let Some(queue) = fragment.queue {
            self.queue.merge(queue);
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.selection.requires_hash_header() {
            let Some(header) = self.hash_header.as_deref() else {
                return Err(ConfigError::InvalidLoadBalanceSelection {
                    reason: "header-hash selections require proxy.load_balance.hash_header",
                });
            };
            if !valid_http_header_name(header) {
                return Err(ConfigError::InvalidHeaderName {
                    field: "proxy.load_balance.hash_header",
                    name: header.to_owned(),
                });
            }
        } else if self.hash_header.is_some() {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "proxy.load_balance.hash_header can only be used with header-hash selections",
            });
        }
        if self.selection.requires_hash_cookie() {
            let Some(cookie) = self.hash_cookie.as_deref() else {
                return Err(ConfigError::InvalidLoadBalanceSelection {
                    reason: "cookie-hash selections require proxy.load_balance.hash_cookie",
                });
            };
            if !valid_http_header_name(cookie) {
                return Err(ConfigError::InvalidLoadBalanceSelection {
                    reason: "proxy.load_balance.hash_cookie must be a valid cookie name",
                });
            }
        } else if self.hash_cookie.is_some() {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "proxy.load_balance.hash_cookie can only be used with cookie-hash selections",
            });
        }
        if self.max_iterations == 0 {
            return Err(ConfigError::InvalidLoadBalanceMaxIterations);
        }
        if self.selection == LoadBalanceSelection::LeastSessions && !self.persistence.enabled {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "least-sessions selection requires proxy.load_balance.persistence.enabled = true",
            });
        }
        if self.selection == LoadBalanceSelection::LeastSessions
            && self.persistence.mode == crate::LoadBalancePersistenceMode::ManagedCookie
        {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "least-sessions requires table-backed persistence; use source-ip, header or cookie",
            });
        }
        if !(500..=599).contains(&self.all_down_status) {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "proxy.load_balance.all_down_status must be an HTTP 5xx status",
            });
        }
        if !(MIN_BOUNDED_LOAD_FACTOR_PER_MILLE..=MAX_BOUNDED_LOAD_FACTOR_PER_MILLE)
            .contains(&self.bounded_load_factor_per_mille)
        {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "proxy.load_balance.bounded_load_factor_per_mille must be between 1000 and 10000",
            });
        }
        if self.bounded_load_factor_per_mille != default_bounded_load_factor_per_mille()
            && !self.selection.uses_bounded_load()
        {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "proxy.load_balance.bounded_load_factor_per_mille can only be used with bounded-load consistent-hash selections",
            });
        }

        if !(5..=3600).contains(&self.checkpoint_secs) {
            return Err(ConfigError::InvalidLoadBalanceSelection {
                reason: "proxy.load_balance.checkpoint_secs must be between 5 and 3600",
            });
        }
        self.health_check.validate()?;
        self.passive_health.validate()?;
        self.slow_start.validate()?;
        self.retry.validate()?;
        self.persistence.validate()?;
        if let Some(path) = &self.runtime_state_file {
            validate_path("proxy.load_balance.runtime_state_file", Some(path))?;
            validate_non_world_writable_parent(
                "proxy.load_balance.runtime_state_file",
                Some(path),
            )?;
        }
        self.queue.validate()?;
        Ok(())
    }
}

#[test]
fn least_sessions_needs_table_backed_affinity() {
    let mut config = LoadBalanceConfig {
        selection: LoadBalanceSelection::LeastSessions,
        ..Default::default()
    };
    config.persistence.enabled = true;
    config.persistence.mode = crate::LoadBalancePersistenceMode::ManagedCookie;
    config.persistence.cookie = Some("sid".into());
    assert!(
        matches!(config.validate(),Err(ConfigError::InvalidLoadBalanceSelection{reason}) if reason.contains("table-backed"))
    );
}
