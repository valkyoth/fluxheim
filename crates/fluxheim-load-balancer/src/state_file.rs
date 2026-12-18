use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use super::LoadBalancerRuntimeStateSnapshot;

const MAX_RUNTIME_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

// Persist only the random MAC key, never the client inputs. A missing key
// intentionally starts affinity cold; a damaged or insecure key is an error.
pub(super) fn affinity_secret(path: &Path) -> io::Result<sanitization::SecretVec> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let mut name = name.to_os_string();
    name.push(".affinity-key");
    let path = path.with_file_name(name);
    let mut secret = sanitization::SecretVec::from_fn(32, |_| 0);
    if !path_exists_without_following_symlinks(&path)? {
        secret
            .with_secret_mut(getrandom::fill)
            .map_err(|_| io::Error::other("affinity entropy unavailable"))?;
        match secret.with_secret(|bytes| publish(&path, bytes, false)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
    }
    let mut file = fluxheim_config::fs_trust::open_confidential_file(&path)?;
    secret.with_secret_mut(|buf| file.read_exact(buf))?;
    if file.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(secret)
}

pub(super) fn load_runtime_state_file(
    path: &Path,
) -> io::Result<Option<LoadBalancerRuntimeStateSnapshot>> {
    if !path_exists_without_following_symlinks(path)? {
        return Ok(None);
    }
    let mut file = fluxheim_config::fs_trust::open_confidential_file(path)?;
    let len = file.metadata()?.len();
    if len > MAX_RUNTIME_STATE_FILE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // A v1 file may contain raw client identifiers. Skip those rows without
    // materializing them and retain the independent administrative overrides.
    let mut bytes = sanitization::SecretVec::from_fn(len as usize, |_| 0);
    bytes.with_secret_mut(|buf| file.read_exact(buf))?;
    if file.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[derive(serde::Deserialize)]
    struct Policy {
        version: u16,
        runtime_overrides: super::policy::RuntimeBackendPolicySnapshot,
    }
    bytes.with_secret(|buf| {
        let policy: Policy = serde_json::from_slice(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if policy.version == 1 {
            return Ok(Some(LoadBalancerRuntimeStateSnapshot {
                version: super::runtime_state::LOAD_BALANCER_RUNTIME_STATE_VERSION,
                runtime_overrides: policy.runtime_overrides,
                persistence: None,
            }));
        }
        serde_json::from_slice(buf)
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    })
}

pub(super) fn write_runtime_state_file(
    path: &Path,
    snapshot: &LoadBalancerRuntimeStateSnapshot,
) -> io::Result<()> {
    let mut raw = serde_json::to_vec(snapshot)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    raw.push(b'\n');
    if raw.len() as u64 > MAX_RUNTIME_STATE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "load balancer runtime state file exceeds size limit",
        ));
    }
    publish(path, &raw, true)
}

pub(super) fn publish(path: &Path, contents: &[u8], replace: bool) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "load balancer runtime state path has no parent",
        )
    })?;
    require_real_directory(parent)?;
    require_plain_write_destination(path)?;

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, linkat, openat, renameat, unlinkat};
        let directory = fluxheim_config::fs_trust::open_listener_directory(parent)?;
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let nonce = getrandom::u64().map_err(|_| io::Error::other("temporary name unavailable"))?;
        let temp = format!(".load-balancer-{nonce:016x}.tmp");
        let mut file = File::from(openat(
            &directory,
            temp.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )?);
        let result = (|| -> io::Result<()> {
            file.write_all(contents)?;
            file.sync_all()?;
            if replace {
                renameat(&directory, temp.as_str(), &directory, name)?;
            } else {
                linkat(
                    &directory,
                    temp.as_str(),
                    &directory,
                    name,
                    AtFlags::empty(),
                )?;
            }
            Ok(())
        })();
        if result.is_err() || !replace {
            let removed = unlinkat(&directory, temp.as_str(), AtFlags::empty());
            result?;
            removed?;
        }
        rustix::fs::fsync(&directory)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        let temp = write_confidential_temp(parent, |file| file.write_all(contents))?;
        if replace {
            temp.persist(path)
        } else {
            temp.persist_noclobber(path)
        }
        .map_err(|error| error.error)?;
        fluxheim_config::fs_trust::sync_directory(parent)
    }
    #[cfg(not(any(unix, windows)))]
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(windows)]
fn write_confidential_temp(
    parent: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<tempfile::TempPath> {
    // The confidential creator requests WRITE_DAC and verifies the parent
    // and protected file ACL before any state or key bytes are written.
    let (mut file, temp) = tempfile::Builder::new()
        .prefix(".load-balancer-")
        .make_in(parent, fluxheim_config::fs_trust::create_confidential_file)?
        .into_parts();
    let result = write(&mut file).and_then(|()| file.sync_all());
    // The exclusive handle must close before either cleanup or publication.
    drop(file);
    result?;
    Ok(temp)
}

fn require_real_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "load balancer runtime state parent is not a real directory",
        ));
    }
    Ok(())
}

fn require_plain_write_destination(path: &Path) -> io::Result<()> {
    let Some(metadata) = optional_symlink_metadata(path)? else {
        return Ok(());
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "load balancer runtime state destination is not a regular file",
        ));
    }
    Ok(())
}

fn path_exists_without_following_symlinks(path: &Path) -> io::Result<bool> {
    optional_symlink_metadata(path).map(|metadata| metadata.is_some())
}

fn optional_symlink_metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy;
    use fluxheim_common::test_support::{safe_child_path, unique_temp_path};

    #[cfg(windows)]
    #[test]
    fn failed_state_write_removes_exclusive_temporary_file() {
        let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
        let error = write_confidential_temp(dir.path(), |file| {
            file.write_all(b"partial")?;
            Err(io::ErrorKind::WriteZero.into())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn affinity_key_publication_is_confidential_and_never_clobbers() {
        let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
        let state = dir.path().join("state.json");
        let key = dir.path().join("state.json.affinity-key");
        let first = affinity_secret(&state).unwrap();
        assert_eq!(
            publish(&key, &[0; 32], false).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let reopened = affinity_secret(&state).unwrap();
        assert!(first.with_secret(|a| reopened.with_secret(|b| a == b)));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn affinity_key_is_stable_and_rejects_insecure_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_temp_path("lb-affinity-key");
        fs::create_dir_all(&dir).unwrap();
        let path = safe_child_path(&dir, "state.json");
        let first = affinity_secret(&path).unwrap();
        let second = affinity_secret(&path).unwrap();
        assert!(first.with_secret(|a| second.with_secret(|b| a == b)));
        let file = safe_child_path(&dir, "state.json.affinity-key");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(affinity_secret(&path).is_err());
        assert!(load_runtime_state_file(&file).is_err());
    }

    #[test]
    fn legacy_snapshot_keeps_admin_policy_but_drops_client_rows() {
        let dir = unique_temp_path("lb-legacy");
        fs::create_dir_all(&dir).unwrap();
        let path = safe_child_path(&dir, "state.json");
        publish(&path,br#"{"version":1,"runtime_overrides":{"states":[],"weights":[{"key":5,"weight":3,"changed_at_unix_secs":1}]},"persistence":{"entries":[{"key":[65,66],"backend_key":5,"ttl_remaining_secs":1}]}}"#,true).unwrap();
        let migrated = load_runtime_state_file(&path).unwrap().unwrap();
        assert_eq!(migrated.version, 2);
        assert!(migrated.persistence.is_none());
        assert_eq!(migrated.runtime_overrides.weights[0].weight, 3);
    }

    #[test]
    fn runtime_state_file_round_trips_json_snapshot() {
        let dir = unique_temp_path("lb-runtime-state-file");
        std::fs::create_dir_all(&dir).unwrap();
        let path = safe_child_path(&dir, "state.json");
        let snapshot = LoadBalancerRuntimeStateSnapshot {
            version: 2,
            runtime_overrides: policy::RuntimeBackendPolicySnapshot {
                states: Vec::new(),
                weights: Vec::new(),
            },
            persistence: None,
        };

        write_runtime_state_file(&path, &snapshot).unwrap();
        assert_eq!(
            load_runtime_state_file(&path).unwrap().as_ref(),
            Some(&snapshot)
        );

        let replacement = LoadBalancerRuntimeStateSnapshot {
            version: 3,
            runtime_overrides: policy::RuntimeBackendPolicySnapshot {
                states: Vec::new(),
                weights: Vec::new(),
            },
            persistence: None,
        };
        write_runtime_state_file(&path, &replacement).unwrap();
        assert_eq!(
            load_runtime_state_file(&path).unwrap().as_ref(),
            Some(&replacement)
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_state_file_rejects_symlink_destination() {
        let dir = unique_temp_path("lb-runtime-state-symlink");
        std::fs::create_dir_all(&dir).unwrap();
        let outside = safe_child_path(&dir, "outside.json");
        std::fs::write(&outside, "{}").unwrap();
        let link = safe_child_path(&dir, "state.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let snapshot = LoadBalancerRuntimeStateSnapshot {
            version: 1,
            runtime_overrides: policy::RuntimeBackendPolicySnapshot {
                states: Vec::new(),
                weights: Vec::new(),
            },
            persistence: None,
        };

        let error = write_runtime_state_file(&link, &snapshot).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(outside).unwrap(), "{}");
    }

    #[cfg(unix)]
    #[test]
    fn runtime_state_file_rejects_symlink_parent() {
        let dir = unique_temp_path("lb-runtime-state-symlink-parent");
        std::fs::create_dir_all(&dir).unwrap();
        let outside = unique_temp_path("lb-runtime-state-outside-parent");
        std::fs::create_dir_all(&outside).unwrap();
        let link = unique_temp_path("lb-runtime-state-linked-parent");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let snapshot = LoadBalancerRuntimeStateSnapshot {
            version: 1,
            runtime_overrides: policy::RuntimeBackendPolicySnapshot {
                states: Vec::new(),
                weights: Vec::new(),
            },
            persistence: None,
        };

        let error = write_runtime_state_file(&link.join("state.json"), &snapshot).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(link);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(outside);
    }
}
