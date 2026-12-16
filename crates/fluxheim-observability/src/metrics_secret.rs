use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::Path;

use sanitization::SecretString;
use zeroize::Zeroizing;

const MAX_METRICS_TOKEN_BYTES: usize = 8 * 1024;
const MAX_METRICS_TOKEN_FILE_BYTES: u64 = MAX_METRICS_TOKEN_BYTES as u64;

pub fn load_native_metrics_token(
    config: &fluxheim_config::MetricsConfig,
) -> Result<Option<SecretString>, Box<dyn Error + Send + Sync>> {
    let raw = match (&config.token_env, &config.token_file) {
        (Some(_), None) => {
            return Err(
                "metrics.token_env is disabled; use metrics.token_file for bearer auth".into(),
            );
        }
        (None, Some(path)) => Some(read_metrics_secret_file(path)?),
        (None, None) => None,
        (Some(_), Some(_)) => return Err("metrics token source is invalid".into()),
    };
    let Some(raw) = raw else {
        return Ok(None);
    };
    let token = raw.trim();
    if token.is_empty() {
        Err("metrics token cannot be empty".into())
    } else if token.len() > MAX_METRICS_TOKEN_BYTES {
        Err(format!("metrics token cannot exceed {MAX_METRICS_TOKEN_BYTES} bytes").into())
    } else {
        Ok(Some(SecretString::from_secret_str(token)))
    }
}

fn read_metrics_secret_file(
    path: &Path,
) -> Result<Zeroizing<String>, Box<dyn Error + Send + Sync>> {
    if metrics_secret_parent_path_contains_symlink(path).map_err(|error| {
        format!(
            "failed to inspect metrics token parent path {}: {error}",
            path.display()
        )
    })? {
        return Err(format!(
            "metrics token file {} must not be below a symlinked directory",
            path.display()
        )
        .into());
    }

    if fluxheim_config::fs_trust::existing_parent_has_insecure_write_permissions(path).map_err(
        |error| {
            format!(
                "failed to inspect metrics token parent path {}: {error}",
                path.display()
            )
        },
    )? {
        return Err(format!(
            "metrics token file {} must not be below a group- or world-writable directory",
            path.display()
        )
        .into());
    }

    let file = fluxheim_config::fs_trust::open_confidential_file(path).map_err(|error| {
        format!(
            "failed to securely open metrics token file {}: {error}",
            path.display()
        )
    })?;
    let metadata = file.metadata().map_err(|error| {
        format!(
            "failed to inspect metrics token file {}: {error}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "metrics token file {} must be a regular file",
            path.display()
        )
        .into());
    }
    if metadata.len() > MAX_METRICS_TOKEN_FILE_BYTES {
        return Err(format!(
            "metrics token file {} is too large; limit is {MAX_METRICS_TOKEN_FILE_BYTES} bytes",
            path.display()
        )
        .into());
    }

    read_bounded_metrics_secret_file(file, path, MAX_METRICS_TOKEN_FILE_BYTES)
}

fn read_bounded_metrics_secret_file(
    file: fs::File,
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, Box<dyn Error + Send + Sync>> {
    let mut token = Zeroizing::new(String::new());
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_string(&mut token).map_err(|error| {
        format!(
            "failed to read metrics token file {}: {error}",
            path.display()
        )
    })?;
    if token.len() as u64 > max_bytes {
        return Err(format!(
            "metrics token file {} changed while reading and exceeded {max_bytes} bytes",
            path.display(),
        )
        .into());
    }
    Ok(token)
}

fn metrics_secret_parent_path_contains_symlink(path: &Path) -> std::io::Result<bool> {
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    if parent.as_os_str().is_empty() {
        return Ok(false);
    }

    fluxheim_config::config_path::path_existing_prefix_contains_symlink(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxheim_common::test_support::unique_temp_path;

    #[cfg(unix)]
    #[test]
    fn metrics_file_requires_private_handle_and_parents() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let parent = unique_temp_path("metrics-private");
        fs::create_dir(&parent).unwrap();
        let path = parent.join("token");
        let link = parent.join("link");
        fs::write(&path, "fixture\n").unwrap();
        for mode in [0o644, 0o660, 0o640, 0o601] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_metrics_secret_file(&path).is_err());
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_metrics_secret_file(&path).unwrap().trim(), "fixture");
        symlink(&path, &link).unwrap();
        assert!(read_metrics_secret_file(&link).is_err());
        assert!(read_metrics_secret_file(&parent).is_err());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(read_metrics_secret_file(&path).is_err());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn metrics_read_stays_bounded_after_inspection() {
        let path = unique_temp_path("metrics-changing");
        fs::write(&path, "one").unwrap();
        let file = fs::File::open(&path).unwrap();
        let limit = file.metadata().unwrap().len();
        fs::write(&path, "private-fixture").unwrap();
        let error = read_bounded_metrics_secret_file(file, &path, limit).unwrap_err();
        fs::remove_file(path).unwrap();
        assert!(error.to_string().contains("exceeded"));
        assert!(!error.to_string().contains("private-fixture"));
    }

    #[test]
    fn canonical_metrics_token_path_is_inspectable() {
        let token = unique_temp_path("canonical-metrics-token");
        fs::write(&token, b"fixture-token\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let canonical = token.canonicalize().unwrap();
        let inspected = metrics_secret_parent_path_contains_symlink(&canonical);
        let result = read_metrics_secret_file(&canonical);
        fs::remove_file(&token).unwrap();
        assert!(!inspected.unwrap());
        assert_eq!(result.unwrap().as_str(), "fixture-token\n");
    }

    #[cfg(unix)]
    #[test]
    fn metrics_token_below_a_symlink_is_still_rejected() {
        let target = unique_temp_path("metrics-token-directory");
        let link = unique_temp_path("metrics-token-link");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let result = read_metrics_secret_file(&link.join("token"));
        fs::remove_file(&link).unwrap();
        fs::remove_dir(&target).unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("symlinked directory")
        );
    }
}
