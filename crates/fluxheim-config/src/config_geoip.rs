use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[cfg(feature = "geoip")]
use crate::config::validate_config_list_len;
use crate::config::{ByteSize, ConfigError};

#[cfg(feature = "geoip")]
pub const MAX_GEOIP_DATABASES: usize = 8;

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_geoip_fallback_enabled")]
    pub fallback_enabled: bool,
    #[serde(default = "default_database_limit")]
    pub max_database_bytes: ByteSize,
    #[serde(default = "default_resident_limit")]
    pub max_resident_bytes: ByteSize,
    #[serde(default)]
    pub databases: Vec<GeoIpDatabaseConfig>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fallback_enabled: default_geoip_fallback_enabled(),
            max_database_bytes: default_database_limit(),
            max_resident_bytes: default_resident_limit(),
            databases: Vec::new(),
        }
    }
}

impl GeoIpConfig {
    #[cfg(feature = "geoip")]
    pub fn validate_limits(&self) -> Result<(), ConfigError> {
        if !(1..=512 * 1024 * 1024).contains(&self.max_database_bytes.as_u64()) {
            return Err(ConfigError::InvalidGeoIpPolicy {
                field: "geoip.max_database_bytes",
                reason: "database limit must be between 1 byte and 512 MiB",
            });
        }
        if !(1..=1024 * 1024 * 1024).contains(&self.max_resident_bytes.as_u64()) {
            return Err(ConfigError::InvalidGeoIpPolicy {
                field: "geoip.max_resident_bytes",
                reason: "resident limit must be between 1 byte and 1 GiB",
            });
        }
        Ok(())
    }

    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
        for database in &mut self.databases {
            if database.path.is_relative() {
                database.path = base_dir.join(&database.path);
            }
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        #[cfg(not(feature = "geoip"))]
        {
            Err(ConfigError::GeoIpNotCompiled)
        }
        #[cfg(feature = "geoip")]
        {
            if cfg!(feature = "privacy-mode") {
                return Err(ConfigError::InvalidGeoIpPolicy {
                    field: "geoip.enabled",
                    reason: "GeoIP lookup is not available in privacy-mode builds",
                });
            }
            self.validate_limits()?;
            validate_config_list_len(
                "geoip.databases".to_owned(),
                self.databases.len(),
                MAX_GEOIP_DATABASES,
            )?;
            if self.databases.is_empty() {
                return Err(ConfigError::InvalidGeoIpPolicy {
                    field: "geoip.databases",
                    reason: "geoip.enabled requires at least one local MMDB database",
                });
            }
            for database in &self.databases {
                database.validate()?;
            }
            Ok(())
        }
    }
}

fn default_database_limit() -> ByteSize {
    ByteSize::from_bytes(128 * 1024 * 1024)
}

fn default_resident_limit() -> ByteSize {
    ByteSize::from_bytes(256 * 1024 * 1024)
}

fn default_geoip_fallback_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpDatabaseConfig {
    pub provider: GeoIpProvider,
    pub path: PathBuf,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub min_build_epoch: u64,
}

impl GeoIpDatabaseConfig {
    #[cfg(feature = "geoip")]
    pub fn validate_pins(&self) -> Result<(), ConfigError> {
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(ConfigError::InvalidGeoIpPolicy {
                field: "geoip.databases.sha256",
                reason: "each enabled database needs a 64-digit hexadecimal SHA-256 pin",
            });
        }
        if self.min_build_epoch == 0 {
            return Err(ConfigError::InvalidGeoIpPolicy {
                field: "geoip.databases.min_build_epoch",
                reason: "set the minimum approved MMDB build timestamp in Unix seconds",
            });
        }
        Ok(())
    }

    #[cfg(feature = "geoip")]
    fn validate(&self) -> Result<(), ConfigError> {
        if self.path.as_os_str().is_empty() {
            return Err(ConfigError::InvalidGeoIpPolicy {
                field: "geoip.databases.path",
                reason: "database path cannot be empty",
            });
        }
        self.validate_pins()?;
        let field = "geoip.databases.path";
        crate::config_path::validate_path(field, Some(&self.path))?;
        crate::fs_trust::open_regular_file(&self.path)
            .map(drop)
            .map_err(|error| crate::config_path::path_inspection_failed(field, &self.path, error))
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GeoIpProvider {
    Maxmind,
    CirclGeoOpen,
}

impl GeoIpProvider {
    #[cfg(feature = "geoip")]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Maxmind => "maxmind",
            Self::CirclGeoOpen => "circl-geo-open",
        }
    }
}
