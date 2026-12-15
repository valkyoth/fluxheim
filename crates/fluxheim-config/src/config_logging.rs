use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;
use crate::config_header::validate_header_name;
use crate::config_path::{validate_non_world_writable_parent, validate_path};

#[derive(Debug, Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default)]
    pub level: LoggingLevel,
    #[serde(default)]
    pub format: LoggingFormat,
    #[serde(default)]
    pub target: LoggingTarget,
    #[serde(default)]
    pub file: LoggingFileConfig,
    /// Optional dedicated synchronous fatal-invariant diagnostics (restart only).
    #[serde(default)]
    pub crash_file: Option<PathBuf>,
    #[serde(default)]
    pub access: AccessLoggingConfig,
}

impl LoggingConfig {
    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
        if let Some(path) = &mut self.crash_file
            && path.is_relative()
        {
            *path = base_dir.join(&path);
        }
        if let Some(path) = &mut self.file.path
            && path.is_relative()
        {
            *path = base_dir.join(&path);
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        #[cfg(feature = "privacy-mode")]
        if self.crash_file.is_some() {
            return Err(ConfigError::PrivacyModeFileLogging);
        }
        crate::config_path::validate_optional_process_path(
            "logging.crash_file",
            self.crash_file.as_deref(),
        )?;
        self.file.validate()?;
        self.access.validate()
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingFileConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub append: bool,
}

impl Default for LoggingFileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            append: true,
        }
    }
}

impl LoggingFileConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        #[cfg(feature = "privacy-mode")]
        if self.enabled {
            return Err(ConfigError::PrivacyModeFileLogging);
        }

        if self.enabled && self.path.is_none() {
            return Err(ConfigError::MissingLoggingFilePath);
        }

        if self
            .path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(ConfigError::EmptyLoggingFilePath);
        }

        validate_path("logging.file.path", self.path.as_deref())?;
        validate_non_world_writable_parent("logging.file.path", self.path.as_deref())?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggingLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
    Off,
}

impl LoggingLevel {
    pub fn as_filter(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggingFormat {
    Text,
    #[default]
    Json,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LoggingTarget {
    Stdout,
    #[default]
    Stderr,
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessLoggingConfig {
    #[serde(default = "default_access_logging_enabled")]
    pub enabled: bool,
    /// Existing default-true selectors are dormant until this explicit opt-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_context: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_client_ip: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_request_path: bool,
    #[serde(default = "default_true")]
    pub include_host: bool,
    #[serde(default = "default_true")]
    pub include_client_ip: bool,
    #[serde(default = "default_true")]
    pub include_cache_phase: bool,
    #[serde(default = "default_true")]
    pub include_path: bool,
    #[serde(default = "default_true")]
    pub include_route: bool,
    #[serde(default = "default_true")]
    pub include_upstream: bool,
    #[serde(default = "default_true")]
    pub request_id: bool,
    #[serde(default = "default_request_id_header")]
    pub request_id_header: String,
}

impl Default for AccessLoggingConfig {
    fn default() -> Self {
        Self {
            enabled: default_access_logging_enabled(),
            include_context: false,
            log_client_ip: false,
            log_request_path: false,
            include_host: true,
            include_client_ip: true,
            include_cache_phase: true,
            include_path: true,
            include_route: true,
            include_upstream: true,
            request_id: true,
            request_id_header: default_request_id_header(),
        }
    }
}

impl AccessLoggingConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        #[cfg(feature = "privacy-mode")]
        if self.enabled {
            return Err(ConfigError::PrivacyModeAccessLogging);
        }

        if self.log_client_ip && !(self.include_context && self.include_client_ip) {
            return Err(ConfigError::InvalidAccessContext {
                field: "log_client_ip",
                selector: "include_client_ip",
            });
        }
        if self.log_request_path && !(self.include_context && self.include_path) {
            return Err(ConfigError::InvalidAccessContext {
                field: "log_request_path",
                selector: "include_path",
            });
        }
        if self.request_id {
            validate_header_name("logging.access.request_id_header", &self.request_id_header)?;
            // Correlation owns this field before routing. A prefix/denylist cannot
            // distinguish arbitrary application identity headers from diagnostics.
            let name = self.request_id_header.to_ascii_lowercase();
            if !matches!(name.as_str(), "x-request-id" | "x-correlation-id") {
                return Err(ConfigError::InvalidHeaderName {
                    field: "logging.access.request_id_header (must be x-request-id or x-correlation-id)",
                    name: self.request_id_header.clone(),
                });
            }
        }

        Ok(())
    }
}

fn default_access_logging_enabled() -> bool {
    !cfg!(feature = "privacy-mode")
}

fn default_request_id_header() -> String {
    "x-request-id".to_owned()
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod correlation_tests {
    use super::*;

    #[test]
    fn request_id_cannot_take_over_protocol_or_authentication_headers() {
        for name in [
            "host",
            "authorization",
            "cookie",
            "content-length",
            "connection",
            "traceparent",
            "baggage",
            "x-forwarded-for",
            "X-Real-IP",
            "x-api-key",
            "x-client-ip",
            "x-envoy-external-address",
            "x-proxyuser-ip",
            "x-authenticated-user",
            "X-SSL-Client-Cert",
            "x-arbitrary-custom-header",
            "x-request-id-extra",
            "x-correlation-id-extra",
        ] {
            let config = AccessLoggingConfig {
                request_id_header: name.to_owned(),
                ..Default::default()
            };
            assert!(config.validate().is_err(), "{name}");
        }
        for name in [
            "x-request-id",
            "X-Request-ID",
            "x-correlation-id",
            "X-Correlation-ID",
        ] {
            let config = AccessLoggingConfig {
                request_id_header: name.to_owned(),
                ..Default::default()
            };
            assert!(config.validate().is_ok(), "{name}");
        }
    }

    #[test]
    fn disabled_access_output_does_not_allow_identity_header_capture() {
        let config = AccessLoggingConfig {
            enabled: false,
            request_id: true,
            request_id_header: "x-authenticated-user".into(),
            ..Default::default()
        };
        assert!(config.validate().is_err());
        assert!(
            AccessLoggingConfig {
                request_id: false,
                ..config
            }
            .validate()
            .is_ok()
        );
    }
}
