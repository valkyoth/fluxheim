#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::expect_used, clippy::panic, clippy::unwrap_used)
)]

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GeoContext {
    country_iso: Option<String>,
    asn: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeoContextError {
    InvalidCountry,
    InvalidAsn,
}

impl std::fmt::Display for GeoContextError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCountry => {
                formatter.write_str("country must contain exactly two ASCII letters")
            }
            Self::InvalidAsn => formatter.write_str("ASN must be greater than zero"),
        }
    }
}

impl std::error::Error for GeoContextError {}

impl GeoContext {
    pub fn try_new(country_iso: Option<String>, asn: Option<u32>) -> Result<Self, GeoContextError> {
        let country_iso = match country_iso {
            Some(value)
                if value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_alphabetic()) =>
            {
                Some(value.to_ascii_uppercase())
            }
            Some(_) => return Err(GeoContextError::InvalidCountry),
            None => None,
        };
        if asn == Some(0) {
            return Err(GeoContextError::InvalidAsn);
        }
        Ok(Self { country_iso, asn })
    }

    pub fn country_iso(&self) -> Option<&str> {
        self.country_iso.as_deref()
    }

    pub fn asn(&self) -> Option<u32> {
        self.asn
    }

    pub fn is_empty(&self) -> bool {
        self.country_iso.is_none() && self.asn.is_none()
    }
}

#[cfg(feature = "runtime")]
mod geoip_runtime {
    use std::fs::{self, File, Metadata};
    use std::io::{self, Read};
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};

    use fluxheim_config::config_geoip::MAX_GEOIP_DATABASES;
    use fluxheim_config::{GeoIpConfig, GeoIpProvider};
    use maxminddb::{Reader, geoip2, path};

    use crate::GeoContext;

    mod admission;
    mod coverage;
    mod file_path;
    #[cfg(test)]
    mod tests;
    mod value;

    use file_path::path_contains_symlink;
    use value::{admitted_geoip_total, normalized_asn, normalized_country};

    use admission::ResidentBytes;

    #[derive(Clone, Copy, Debug, Default)]
    pub struct GeoIpPolicyUsage {
        pub country: bool,
        pub asn: bool,
    }

    /// Metadata from the verified bytes held in this generation, never a path or a digest.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct GeoIpDatabaseInfo {
        pub provider: GeoIpProvider,
        pub bytes: u64,
        pub build_epoch: u64,
    }

    #[derive(Debug)]
    pub struct GeoIpRuntime {
        databases: Vec<GeoIpDatabase>,
        fallback_enabled: bool,
        required: GeoIpPolicyUsage,
        // Drop the database buffers before returning their capacity.
        _reservation: ResidentBytes<'static>,
    }

    #[derive(Debug)]
    pub enum GeoIpLookupError {
        /// A lookup failed. No data from this address can be used.
        Database(io::Error),
        /// Only for routers that independently enforce each matched policy:
        /// a valid record may satisfy a subset of the configured rules.
        MissingRequired(Option<GeoContext>),
    }

    impl std::fmt::Display for GeoIpLookupError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Database(error) => write!(f, "{error}"),
                Self::MissingRequired(_) => f.write_str("required GeoIP data unavailable"),
            }
        }
    }

    impl std::error::Error for GeoIpLookupError {}

    impl GeoIpRuntime {
        pub fn from_config(
            config: &GeoIpConfig,
            policy_usage: GeoIpPolicyUsage,
        ) -> io::Result<Option<Self>> {
            if !config.enabled {
                if policy_usage.country || policy_usage.asn {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "GeoIP policies require enabled GeoIP databases",
                    ));
                }
                return Ok(None);
            }
            config
                .validate_limits()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
            let maximum = config.max_resident_bytes.as_u64();
            let database_count = config.databases.len();
            if database_count == 0 || database_count > MAX_GEOIP_DATABASES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "GeoIP requires 1..={} databases; got {database_count}",
                        MAX_GEOIP_DATABASES
                    ),
                ));
            }
            let mut pending = Vec::with_capacity(database_count);
            let mut total_bytes = 0u64;
            for configured in &config.databases {
                configured.validate_pins().map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
                })?;
                let verified =
                    open_verified_mmdb(&configured.path, config.max_database_bytes.as_u64())?;
                total_bytes = admitted_geoip_total(total_bytes, verified.byte_len, maximum)?;
                pending.push((configured, verified));
            }
            let reservation = admission::reserve(total_bytes, maximum)?;
            // Locals drop in reverse declaration order on a failed load.
            // Keep the reservation until all partially loaded databases drop.
            let mut databases = Vec::new();
            databases
                .try_reserve_exact(database_count)
                .map_err(|error| {
                    io::Error::other(format!("failed to reserve GeoIP database list: {error}"))
                })?;
            for (configured, verified) in pending {
                databases.push(GeoIpDatabase::from_open_file(configured, verified)?);
            }
            coverage::validate(&databases, config.fallback_enabled, policy_usage)?;
            Ok(Some(Self {
                databases,
                fallback_enabled: config.fallback_enabled,
                required: policy_usage,
                _reservation: reservation,
            }))
        }

        pub fn database_info(&self) -> impl Iterator<Item = GeoIpDatabaseInfo> + '_ {
            self.databases.iter().map(|db| GeoIpDatabaseInfo {
                provider: db.provider,
                bytes: db.bytes,
                build_epoch: db.reader.metadata().build_epoch,
            })
        }

        /// Enforce the policy requirements supplied to from_config on every lookup.
        /// Only a runtime without required fields can return Ok(None).
        pub fn lookup(&self, ip: IpAddr) -> Result<Option<GeoContext>, GeoIpLookupError> {
            let context = self.try_lookup(ip).map_err(GeoIpLookupError::Database)?;
            let required = self.required;
            if (required.country && context.as_ref().and_then(GeoContext::country_iso).is_none())
                || (required.asn && context.as_ref().and_then(GeoContext::asn).is_none())
            {
                return Err(GeoIpLookupError::MissingRequired(context));
            }
            Ok(context)
        }

        /// Fallback fills absent fields, never a failed lookup or invalid record.
        fn try_lookup(&self, ip: IpAddr) -> io::Result<Option<GeoContext>> {
            let mut country = None;
            let mut asn = None;

            for database in &self.databases {
                let (database_country, database_asn) = database.try_lookup(ip)?;
                if country.is_none() {
                    country = database_country;
                }
                if asn.is_none() {
                    asn = database_asn;
                }
                if country.is_some() && asn.is_some() {
                    break;
                }
                if !self.fallback_enabled {
                    break;
                }
            }

            let context = GeoContext::try_new(country, asn)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            Ok((!context.is_empty()).then_some(context))
        }
    }

    #[derive(Debug)]
    struct GeoIpDatabase {
        provider: GeoIpProvider,
        bytes: u64,
        reader: Reader<Vec<u8>>,
        capabilities: GeoIpPolicyUsage,
    }

    impl GeoIpDatabase {
        fn from_open_file(
            config: &fluxheim_config::GeoIpDatabaseConfig,
            verified: VerifiedMmdbFile,
        ) -> io::Result<Self> {
            let provider = config.provider;
            let bytes = verified.byte_len;
            let contents = read_verified_mmdb(verified)?;
            coverage::verify_digest(&contents, &config.sha256)?;
            let reader = Reader::from_source(contents).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "failed to parse {} GeoIP database: {error}",
                        provider.as_str()
                    ),
                )
            })?;
            let capabilities = coverage::capabilities(
                provider,
                &reader.metadata().database_type,
                reader.metadata().build_epoch,
                config.min_build_epoch,
            )?;
            Ok(Self {
                provider,
                bytes,
                reader,
                capabilities,
            })
        }

        fn try_lookup(&self, ip: IpAddr) -> io::Result<(Option<String>, Option<u32>)> {
            let lookup = self.reader.lookup(ip).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "GeoIP database lookup failed")
            })?;
            self.decode(&lookup)
        }

        fn decode(
            &self,
            lookup: &maxminddb::LookupResult<'_, Vec<u8>>,
        ) -> io::Result<(Option<String>, Option<u32>)> {
            let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid GeoIP record");
            let country = if self.capabilities.country {
                let code = match lookup
                    .decode_path::<&str>(&path!["country", "iso_code"])
                    .map_err(|_| invalid())?
                {
                    Some(code) => Some(code),
                    None => lookup
                        .decode_path::<&str>(&path!["registered_country", "iso_code"])
                        .map_err(|_| invalid())?,
                };
                // GeoOpen uses explicit sentinels for networks with unknown data.
                code.filter(|s| {
                    self.provider != GeoIpProvider::CirclGeoOpen
                        || !matches!(*s, "None" | "Unknown")
                })
                .map(|s| normalized_country(s).ok_or_else(invalid))
                .transpose()?
            } else {
                None
            };
            let asn = if !self.capabilities.asn {
                None
            } else if self.provider == GeoIpProvider::CirclGeoOpen {
                lookup
                    .decode_path::<&str>(&path!["country", "AutonomousSystemNumber"])
                    .map_err(|_| invalid())?
                    .filter(|s| *s != "0")
                    .map(|s| normalized_asn(s).ok_or_else(invalid))
                    .transpose()?
            } else {
                lookup
                    .decode::<geoip2::Asn<'_>>()
                    .map_err(|_| invalid())?
                    .and_then(|record| record.autonomous_system_number)
            };
            if asn == Some(0) {
                return Err(invalid());
            }
            Ok((country, asn))
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    struct MmdbFileState {
        len: u64,
        modified: Option<std::time::SystemTime>,
        #[cfg(unix)]
        device: u64,
        #[cfg(unix)]
        inode: u64,
        #[cfg(unix)]
        change_seconds: i64,
        #[cfg(unix)]
        change_nanoseconds: i64,
    }

    impl MmdbFileState {
        fn from_metadata(metadata: &Metadata) -> Self {
            #[cfg(unix)]
            use std::os::unix::fs::MetadataExt as _;

            Self {
                len: metadata.len(),
                modified: metadata.modified().ok(),
                #[cfg(unix)]
                device: metadata.dev(),
                #[cfg(unix)]
                inode: metadata.ino(),
                #[cfg(unix)]
                change_seconds: metadata.ctime(),
                #[cfg(unix)]
                change_nanoseconds: metadata.ctime_nsec(),
            }
        }
    }

    #[derive(Debug)]
    struct VerifiedMmdbFile {
        file: File,
        path: PathBuf,
        byte_len: u64,
        state: MmdbFileState,
    }

    fn open_verified_mmdb(path: &Path, max_bytes: u64) -> io::Result<VerifiedMmdbFile> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("GeoIP database path must be absolute: {}", path.display()),
            ));
        }
        if path_contains_symlink(path)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "GeoIP database path must not contain symlinks: {}",
                    path.display()
                ),
            ));
        }
        let path_metadata = fs::symlink_metadata(path)?;
        if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("GeoIP database must be a regular file: {}", path.display()),
            ));
        }
        let file = fluxheim_config::fs_trust::open_regular_file(path)?;
        let opened_metadata = file.metadata()?;
        if !opened_metadata.is_file()
            || !same_mmdb_file(path, &file, &path_metadata, &opened_metadata)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "GeoIP database identity changed while opening: {}",
                    path.display()
                ),
            ));
        }
        validate_mmdb_permissions(&file, path)?;
        let byte_len = opened_metadata.len();
        if byte_len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "GeoIP database exceeds {max_bytes} bytes: {}",
                    path.display()
                ),
            ));
        }
        Ok(VerifiedMmdbFile {
            file,
            path: path.to_path_buf(),
            byte_len,
            state: MmdbFileState::from_metadata(&opened_metadata),
        })
    }

    #[cfg(unix)]
    fn same_mmdb_file(
        _path: &Path,
        _file: &File,
        path_metadata: &Metadata,
        opened_metadata: &Metadata,
    ) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt as _;

        Ok(path_metadata.dev() == opened_metadata.dev()
            && path_metadata.ino() == opened_metadata.ino())
    }

    #[cfg(windows)]
    fn same_mmdb_file(
        path: &Path,
        file: &File,
        _path_metadata: &Metadata,
        _opened_metadata: &Metadata,
    ) -> io::Result<bool> {
        let path_handle = same_file::Handle::from_path(path)?;
        let opened_handle = same_file::Handle::from_file(file.try_clone()?)?;
        Ok(path_handle == opened_handle)
    }

    #[cfg(all(not(unix), not(windows)))]
    fn same_mmdb_file(
        _path: &Path,
        _file: &File,
        path_metadata: &Metadata,
        opened_metadata: &Metadata,
    ) -> io::Result<bool> {
        Ok(path_metadata.len() == opened_metadata.len()
            && path_metadata.modified().ok() == opened_metadata.modified().ok())
    }

    #[cfg(unix)]
    fn validate_mmdb_permissions(file: &File, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let process_uid = rustix::process::geteuid().as_raw();
        let root_uid = fs::symlink_metadata(Path::new("/"))?.uid();
        let metadata = file.metadata()?;
        validate_mmdb_owner(metadata.uid(), process_uid, root_uid, path, "database")?;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "GeoIP database must not be group- or world-writable: {}",
                    path.display()
                ),
            ));
        }
        let Some(parent) = path.parent() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GeoIP database path has no parent directory",
            ));
        };
        for directory in parent.ancestors() {
            let metadata = fs::symlink_metadata(directory)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "GeoIP parent is not a trusted directory: {}",
                        directory.display()
                    ),
                ));
            }
            validate_mmdb_owner(
                metadata.uid(),
                process_uid,
                root_uid,
                directory,
                "parent directory",
            )?;
            if metadata.permissions().mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "GeoIP parent directory must not be group- or world-writable: {}",
                        directory.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn validate_mmdb_owner(
        owner_uid: u32,
        process_uid: u32,
        root_uid: u32,
        path: &Path,
        kind: &str,
    ) -> io::Result<()> {
        if owner_uid == 0 || owner_uid == process_uid || owner_uid == root_uid {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("GeoIP {kind} has an untrusted owner: {}", path.display()),
        ))
    }

    #[cfg(windows)]
    fn validate_mmdb_permissions(file: &File, path: &Path) -> io::Result<()> {
        let path_is_insecure =
            fluxheim_config::fs_trust::existing_path_or_parent_has_insecure_write_permissions(
                path,
            )?;
        let opened_file_is_insecure =
            fluxheim_config::fs_trust::opened_file_has_insecure_owner_or_write_permissions(file)?;
        if path_is_insecure || opened_file_is_insecure {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "GeoIP database has an untrusted Windows owner or writable ACL: {}",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    #[cfg(all(not(unix), not(windows)))]
    fn validate_mmdb_permissions(_file: &File, _path: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "GeoIP database permission validation is not implemented on this platform",
        ))
    }

    fn read_verified_mmdb(verified: VerifiedMmdbFile) -> io::Result<Vec<u8>> {
        read_verified_mmdb_with_post_read(verified, |_| {})
    }

    fn read_verified_mmdb_with_post_read(
        mut verified: VerifiedMmdbFile,
        post_read: impl FnOnce(usize),
    ) -> io::Result<Vec<u8>> {
        let expected = usize::try_from(verified.byte_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "GeoIP database size cannot be represented on this platform",
            )
        })?;
        let mut contents = Vec::new();
        contents.try_reserve_exact(expected).map_err(|error| {
            io::Error::other(format!("failed to reserve GeoIP database buffer: {error}"))
        })?;
        // Touch only the bytes read, never pre-zero a database-sized buffer.
        let mut chunk = [0u8; 16 * 1024];
        while contents.len() < expected {
            let len = (expected - contents.len()).min(chunk.len());
            verified
                .file
                .read_exact(&mut chunk[..len])
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "GeoIP database became shorter while reading {}: {error}",
                            verified.path.display()
                        ),
                    )
                })?;
            contents.extend_from_slice(&chunk[..len]);
        }
        post_read(contents.capacity());
        let mut extra = [0_u8; 1];
        if verified.file.read(&mut extra)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "GeoIP database grew while reading: {}",
                    verified.path.display()
                ),
            ));
        }
        let final_state = MmdbFileState::from_metadata(&verified.file.metadata()?);
        if final_state != verified.state {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "GeoIP database changed while reading: {}",
                    verified.path.display()
                ),
            ));
        }
        Ok(contents)
    }
}

#[cfg(feature = "runtime")]
pub use geoip_runtime::{GeoIpDatabaseInfo, GeoIpLookupError, GeoIpPolicyUsage, GeoIpRuntime};

#[cfg(test)]
mod geo_context_tests {
    use super::{GeoContext, GeoContextError};

    #[test]
    fn public_constructor_normalizes_valid_security_context() {
        let context = GeoContext::try_new(Some("se".to_owned()), Some(64_512)).unwrap();

        assert_eq!(context.country_iso(), Some("SE"));
        assert_eq!(context.asn(), Some(64_512));
        assert!(!context.is_empty());
        assert!(GeoContext::try_new(None, None).unwrap().is_empty());
    }

    #[test]
    fn public_constructor_rejects_invalid_security_context() {
        for country in ["", "S", "USA", "S1", "SÉ", " SE"] {
            assert_eq!(
                GeoContext::try_new(Some(country.to_owned()), None),
                Err(GeoContextError::InvalidCountry)
            );
        }
        assert_eq!(
            GeoContext::try_new(Some("SE".to_owned()), Some(0)),
            Err(GeoContextError::InvalidAsn)
        );
    }
}
