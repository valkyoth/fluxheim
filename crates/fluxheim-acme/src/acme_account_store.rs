use std::fs;
use std::io;
use std::io::Read;
use std::path::Path;

#[cfg(feature = "acme-client")]
use std::path::PathBuf;

use sanitization::SecretVec;

#[cfg(feature = "acme-client")]
#[path = "acme_account_bootstrap.rs"]
mod bootstrap;
#[path = "acme_account_store_fs.rs"]
mod fs_ops;
#[cfg(all(feature = "acme-client", test))]
pub(crate) use bootstrap::begin_account_bootstrap;
#[cfg(feature = "acme-client")]
pub(crate) use bootstrap::{
    AccountBootstrap, PendingAccountBootstrap, try_begin_account_bootstrap,
};
#[cfg(not(unix))]
use fs_ops::reject_existing_symlink_in_account_path;
use fs_ops::{
    account_store_io_error, open_regular_account_credentials_file, sync_account_directory,
    write_account_credentials_file,
};

use super::{
    AcmeAccountCredentialsPath, AcmeAccountStoreError, AcmeMutationLock,
    MAX_ACCOUNT_CREDENTIALS_BYTES, managed_certificate_segment, reject_pending_account_bootstrap,
    reject_pending_account_deactivation, reject_pending_account_mutation,
};

const ACME_ACCOUNT_DIR: &str = "accounts";
const ACME_ACCOUNT_CREDENTIALS_FILE: &str = "credentials.json";

#[cfg(feature = "acme-client")]
pub(crate) enum AccountStoreAttempt<T> {
    Acquired(T),
    Contended,
}

#[cfg(feature = "acme-client")]
pub(crate) struct AccountDeactivationTransaction {
    directory: PathBuf,
    active: PathBuf,
    pending: PathBuf,
    _lock: AcmeMutationLock,
}

pub fn account_credentials_path(storage: &Path, issuer_name: &str) -> AcmeAccountCredentialsPath {
    AcmeAccountCredentialsPath {
        path: storage
            .join(ACME_ACCOUNT_DIR)
            .join(managed_certificate_segment(issuer_name))
            .join(ACME_ACCOUNT_CREDENTIALS_FILE),
    }
}

/// Loads persisted ACME account credentials.
///
/// # Blocking
///
/// Retries issuer lifecycle lock contention for up to 10 seconds. Async code should use
/// `load_account_credentials_async` instead.
pub fn load_account_credentials(
    storage: &Path,
    issuer_name: &str,
) -> Result<Option<instant_acme::AccountCredentials>, AcmeAccountStoreError> {
    let path = account_credentials_path(storage, issuer_name).path;
    let directory = path
        .parent()
        .ok_or_else(|| AcmeAccountStoreError::UnsafePath {
            path: path.clone(),
            message: "credentials path has no parent directory".to_owned(),
        })?;
    reject_legacy_account(directory)?;
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(AcmeAccountStoreError::UnsafePath {
                path: directory.to_path_buf(),
                message: "account directory is not a real directory".to_owned(),
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(account_store_io_error(directory, error)),
    }
    let _lock = AcmeMutationLock::acquire(directory)
        .map_err(|error| account_store_io_error(&directory.join(".fluxheim-acme.lock"), error))?;
    load_account_credentials_locked(&path, directory, false)
}

#[cfg(feature = "acme-client")]
pub(crate) fn try_load_account_credentials(
    storage: &Path,
    issuer_name: &str,
) -> Result<AccountStoreAttempt<Option<instant_acme::AccountCredentials>>, AcmeAccountStoreError> {
    let path = account_credentials_path(storage, issuer_name).path;
    let directory = path
        .parent()
        .ok_or_else(|| AcmeAccountStoreError::UnsafePath {
            path: path.clone(),
            message: "credentials path has no parent directory".to_owned(),
        })?;
    reject_legacy_account(directory)?;
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(AcmeAccountStoreError::UnsafePath {
                path: directory.to_path_buf(),
                message: "account directory is not a real directory".to_owned(),
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(AccountStoreAttempt::Acquired(None));
        }
        Err(error) => return Err(account_store_io_error(directory, error)),
    }
    let Some(_lock) = AcmeMutationLock::try_acquire(directory)
        .map_err(|error| account_store_io_error(&directory.join(".fluxheim-acme.lock"), error))?
    else {
        return Ok(AccountStoreAttempt::Contended);
    };
    load_account_credentials_locked(&path, directory, false).map(AccountStoreAttempt::Acquired)
}

fn load_account_credentials_locked(
    path: &Path,
    directory: &Path,
    allow_bootstrap_recovery: bool,
) -> Result<Option<instant_acme::AccountCredentials>, AcmeAccountStoreError> {
    reconcile_temporary_files(directory)?;
    reject_pending_account_deactivation(directory)?;
    if !allow_bootstrap_recovery {
        reject_pending_account_bootstrap(directory)?;
    }
    read_account_credentials_file(path)
}

fn read_account_credentials_file(
    path: &Path,
) -> Result<Option<instant_acme::AccountCredentials>, AcmeAccountStoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(account_store_io_error(path, error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AcmeAccountStoreError::UnsafePath {
            path: path.to_path_buf(),
            message: "credentials path is not a real file".to_owned(),
        });
    }
    if metadata.len() > MAX_ACCOUNT_CREDENTIALS_BYTES {
        return Err(AcmeAccountStoreError::Oversized {
            path: path.to_path_buf(),
            max_bytes: MAX_ACCOUNT_CREDENTIALS_BYTES,
        });
    }

    let mut file = open_regular_account_credentials_file(path)
        .map_err(|error| account_store_io_error(path, error))?;
    let admitted =
        usize::try_from(metadata.len()).map_err(|_| AcmeAccountStoreError::Oversized {
            path: path.to_path_buf(),
            max_bytes: MAX_ACCOUNT_CREDENTIALS_BYTES,
        })?;
    let mut contents = SecretVec::from_fn(admitted, |_| 0);
    contents
        .with_secret_mut(|contents| file.read_exact(contents))
        .map_err(|error| account_store_io_error(path, error))?;
    let mut growth_probe = [0_u8; 1];
    let grew = file
        .read(&mut growth_probe)
        .map_err(|error| account_store_io_error(path, error))?
        != 0;
    sanitization::SecureSanitize::secure_sanitize(&mut growth_probe);
    if grew {
        return Err(AcmeAccountStoreError::Oversized {
            path: path.to_path_buf(),
            max_bytes: MAX_ACCOUNT_CREDENTIALS_BYTES,
        });
    }

    contents
        .with_secret(|contents| serde_json::from_slice(contents))
        .map(Some)
        .map_err(|error| AcmeAccountStoreError::Deserialize {
            path: path.to_path_buf(),
            message: format!(
                "invalid JSON ({:?}) at line {}, column {}",
                error.classify(),
                error.line(),
                error.column()
            ),
        })
}

#[cfg(all(feature = "acme-client", test))]
pub(crate) fn begin_account_deactivation(
    storage: &Path,
    issuer_name: &str,
) -> Result<AccountDeactivationTransaction, AcmeAccountStoreError> {
    let active = account_credentials_path(storage, issuer_name).path;
    let directory = active
        .parent()
        .ok_or_else(|| AcmeAccountStoreError::UnsafePath {
            path: active.clone(),
            message: "credentials path has no parent directory".to_owned(),
        })?
        .to_path_buf();
    ensure_safe_account_directory(&directory)?;
    let lock = AcmeMutationLock::acquire(&directory)
        .map_err(|error| account_store_io_error(&directory.join(".fluxheim-acme.lock"), error))?;
    begin_account_deactivation_locked(active, &directory, lock)
}

#[cfg(feature = "acme-client")]
pub(crate) fn try_begin_account_deactivation(
    storage: &Path,
    issuer_name: &str,
    resume_pending: bool,
) -> Result<
    AccountStoreAttempt<(
        AccountDeactivationTransaction,
        instant_acme::AccountCredentials,
    )>,
    AcmeAccountStoreError,
> {
    let active = account_credentials_path(storage, issuer_name).path;
    let directory = active
        .parent()
        .ok_or_else(|| AcmeAccountStoreError::UnsafePath {
            path: active.clone(),
            message: "credentials path has no parent directory".to_owned(),
        })?
        .to_path_buf();
    ensure_safe_account_directory(&directory)?;
    let Some(lock) = AcmeMutationLock::try_acquire(&directory)
        .map_err(|error| account_store_io_error(&directory.join(".fluxheim-acme.lock"), error))?
    else {
        return Ok(AccountStoreAttempt::Contended);
    };
    reconcile_temporary_files(&directory)?;
    reject_pending_account_bootstrap(&directory)?;
    let pending = directory.join(super::acme_account_state::ACCOUNT_DEACTIVATION_PENDING_FILE);
    let source = if resume_pending {
        match fs::symlink_metadata(&active) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(account_store_io_error(&active, error)),
            Ok(_) => {
                return Err(AcmeAccountStoreError::UnsafePath {
                    path: active,
                    message: "cannot reconcile with active credentials present".to_owned(),
                });
            }
        }
        &pending
    } else {
        reject_pending_account_deactivation(&directory)?;
        &active
    };
    let credentials = read_account_credentials_file(source)?.ok_or_else(|| {
        AcmeAccountStoreError::UnsafePath {
            path: source.clone(),
            message: "no matching account credentials for this operation".to_owned(),
        }
    })?;
    let transaction = if resume_pending {
        AccountDeactivationTransaction {
            active,
            pending,
            directory,
            _lock: lock,
        }
    } else {
        begin_account_deactivation_locked(active, &directory, lock)?
    };
    Ok(AccountStoreAttempt::Acquired((transaction, credentials)))
}

#[cfg(feature = "acme-client")]
pub fn confirm_account_deactivated(
    storage: &Path,
    issuer_name: &str,
) -> Result<(), AcmeAccountStoreError> {
    match try_begin_account_deactivation(storage, issuer_name, true)? {
        AccountStoreAttempt::Acquired((transaction, _)) => transaction.complete(),
        AccountStoreAttempt::Contended => Err(AcmeAccountStoreError::Io {
            path: account_credentials_path(storage, issuer_name).path,
            error: io::ErrorKind::WouldBlock.into(),
        }),
    }
}

#[cfg(feature = "acme-client")]
fn begin_account_deactivation_locked(
    active: PathBuf,
    directory: &Path,
    lock: AcmeMutationLock,
) -> Result<AccountDeactivationTransaction, AcmeAccountStoreError> {
    ensure_safe_account_destination(&active)?;
    let pending = directory.join(super::acme_account_state::ACCOUNT_DEACTIVATION_PENDING_FILE);
    match fs::symlink_metadata(&pending) {
        Ok(_) => {
            return Err(AcmeAccountStoreError::UnsafePath {
                path: pending,
                message: "account deactivation transaction already exists".to_owned(),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(account_store_io_error(&pending, error)),
    }
    fs::rename(&active, &pending).map_err(|error| account_store_io_error(&active, error))?;
    sync_account_directory(directory)?;
    Ok(AccountDeactivationTransaction {
        directory: directory.to_path_buf(),
        active,
        pending,
        _lock: lock,
    })
}

#[cfg(feature = "acme-client")]
impl AccountDeactivationTransaction {
    #[cfg(test)]
    pub(crate) fn abandon(self) {}

    pub(crate) fn rollback(self) -> Result<(), AcmeAccountStoreError> {
        fs::rename(&self.pending, &self.active)
            .map_err(|error| account_store_io_error(&self.active, error))?;
        sync_account_directory(&self.directory)
    }

    pub(crate) fn complete(self) -> Result<(), AcmeAccountStoreError> {
        if !retire_secret(&self.directory, &self.pending)? {
            return Err(account_store_io_error(
                &self.pending,
                io::ErrorKind::NotFound.into(),
            ));
        }
        Ok(())
    }
}

/// Persists ACME account credentials atomically.
///
/// # Blocking
///
/// Retries issuer lifecycle lock contention for up to 10 seconds. Async code should use
/// `store_account_credentials_async` instead.
pub fn store_account_credentials(
    storage: &Path,
    issuer_name: &str,
    credentials: &instant_acme::AccountCredentials,
) -> Result<AcmeAccountCredentialsPath, AcmeAccountStoreError> {
    let credentials_path = account_credentials_path(storage, issuer_name);
    let directory =
        credentials_path
            .path
            .parent()
            .ok_or_else(|| AcmeAccountStoreError::UnsafePath {
                path: credentials_path.path.clone(),
                message: "credentials path has no parent directory".to_owned(),
            })?;
    ensure_safe_account_directory(directory)?;
    let _mutation_lock = AcmeMutationLock::acquire(directory)
        .map_err(|error| account_store_io_error(&directory.join(".fluxheim-acme.lock"), error))?;
    reject_pending_account_mutation(directory)?;
    bind_account_name(directory, issuer_name)?;
    store_account_credentials_locked(&credentials_path, directory, credentials)
}

pub(crate) fn store_account_credentials_locked(
    credentials_path: &AcmeAccountCredentialsPath,
    directory: &Path,
    credentials: &instant_acme::AccountCredentials,
) -> Result<AcmeAccountCredentialsPath, AcmeAccountStoreError> {
    ensure_safe_account_destination(&credentials_path.path)?;

    reconcile_temporary_files(directory)?;
    // Serialize directly into the protected allocation without growing a Vec.
    let mut buffer = SecretVec::from_fn(MAX_ACCOUNT_CREDENTIALS_BYTES as usize, |_| 0);
    let used = buffer
        .with_secret_mut(|bytes| {
            let mut writer = io::Cursor::new(bytes);
            serde_json::to_writer(&mut writer, credentials).map(|()| writer.position() as usize)
        })
        .map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::WriteZero) {
                AcmeAccountStoreError::Oversized {
                    path: credentials_path.path.clone(),
                    max_bytes: MAX_ACCOUNT_CREDENTIALS_BYTES,
                }
            } else {
                AcmeAccountStoreError::Serialize {
                    message: error.to_string(),
                }
            }
        })?;
    let tmp_path = directory.join(".credentials.pending.tmp");
    buffer.with_secret(|bytes| {
        write_account_credentials_file(&tmp_path, &credentials_path.path, &bytes[..used])
    })?;
    sync_account_directory(directory)?;
    Ok(credentials_path.clone())
}

/// Removes persisted ACME account credentials.
///
/// # Blocking
///
/// Retries issuer lifecycle lock contention for up to 10 seconds. Async code should use
/// `remove_account_credentials_async` instead.
pub fn remove_account_credentials(
    storage: &Path,
    issuer_name: &str,
) -> Result<bool, AcmeAccountStoreError> {
    let credentials_path = account_credentials_path(storage, issuer_name);
    let directory =
        credentials_path
            .path
            .parent()
            .ok_or_else(|| AcmeAccountStoreError::UnsafePath {
                path: credentials_path.path.clone(),
                message: "credentials path has no parent directory".to_owned(),
            })?;
    ensure_safe_account_directory(directory)?;
    let _mutation_lock = AcmeMutationLock::acquire(directory)
        .map_err(|error| account_store_io_error(&directory.join(".fluxheim-acme.lock"), error))?;
    remove_account_credentials_locked(directory, &credentials_path.path)
}

pub(super) fn remove_account_credentials_locked(
    directory: &Path,
    path: &Path,
) -> Result<bool, AcmeAccountStoreError> {
    reject_pending_account_mutation(directory)?;
    retire_secret(directory, path)
}

// Under the issuer lock, durably retire the live name before modifying any
// bytes. A crash during cleanup leaves only a sweepable temporary file.
fn retire_secret(directory: &Path, path: &Path) -> Result<bool, AcmeAccountStoreError> {
    reconcile_temporary_files(directory)?;
    ensure_safe_account_destination(path)?;
    let retired = directory.join(".credentials.pending.tmp");
    #[cfg(windows)]
    let result = fluxheim_windows_security::rename_regular_file(path, &retired);
    #[cfg(not(windows))]
    let result = fs::rename(path, &retired);
    match result {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(account_store_io_error(path, error)),
    }
    sync_account_directory(directory)?;
    crate::acme_secret_file::remove(&retired, MAX_ACCOUNT_CREDENTIALS_BYTES, None)
        .map_err(|error| account_store_io_error(&retired, error))?;
    sync_account_directory(directory)?;
    Ok(true)
}

fn reject_legacy_account(directory: &Path) -> Result<(), AcmeAccountStoreError> {
    crate::acme_names::reject_legacy(directory).map_err(|e| account_store_io_error(directory, e))
}

pub(crate) fn bind_account_name(
    directory: &Path,
    issuer: &str,
) -> Result<(), AcmeAccountStoreError> {
    if !crate::acme_names::check_binding(directory, Some(issuer))
        .map_err(|e| account_store_io_error(directory, e))?
    {
        reconcile_temporary_files(directory)?;
        let temporary = directory.join(".credentials.pending.tmp");
        let destination = directory.join(crate::acme_names::NAME_FILE);
        write_account_credentials_file(&temporary, &destination, issuer.as_bytes())?;
        sync_account_directory(directory)?;
    }
    Ok(())
}

pub(crate) fn ensure_safe_account_directory(directory: &Path) -> Result<(), AcmeAccountStoreError> {
    reject_legacy_account(directory)?;
    #[cfg(unix)]
    {
        crate::acme_directory::create_private_directory_all(directory)
            .map_err(|error| account_store_io_error(directory, error))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        reject_existing_symlink_in_account_path(directory)?;
        #[cfg(windows)]
        if directory.exists()
            && fluxheim_config::fs_trust::existing_path_or_parent_has_insecure_write_permissions(
                directory,
            )
            .map_err(|error| account_store_io_error(directory, error))?
        {
            return Err(AcmeAccountStoreError::UnsafePath {
                path: directory.to_path_buf(),
                message: "existing account directory has an untrusted ACL".to_owned(),
            });
        }
        #[cfg(windows)]
        fluxheim_config::fs_trust::create_private_directory_all(directory)
            .map_err(|error| account_store_io_error(directory, error))?;
        #[cfg(not(windows))]
        fs::create_dir_all(directory).map_err(|error| account_store_io_error(directory, error))?;
        reject_existing_symlink_in_account_path(directory)?;
        let metadata = fs::symlink_metadata(directory)
            .map_err(|error| account_store_io_error(directory, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(AcmeAccountStoreError::UnsafePath {
                path: directory.to_path_buf(),
                message: "path is not a real directory".to_owned(),
            });
        }

        #[cfg(windows)]
        fluxheim_config::fs_trust::harden_private_directory(directory)
            .map_err(|error| account_store_io_error(directory, error))?;

        Ok(())
    }
}

pub(crate) fn ensure_safe_account_destination(path: &Path) -> Result<(), AcmeAccountStoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(AcmeAccountStoreError::UnsafePath {
                path: path.to_path_buf(),
                message: "credentials path is not a real file".to_owned(),
            })
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(account_store_io_error(path, error)),
    }
}

// Only files reserved by the old randomized writer or the current locked
// writer can be retired. Never touch lifecycle journals or active credentials.
fn reconcile_temporary_files(directory: &Path) -> Result<(), AcmeAccountStoreError> {
    let mut removed = false;
    let entries = fs::read_dir(directory).map_err(|e| account_store_io_error(directory, e))?;
    for (index, entry) in entries.enumerate() {
        if index >= 1024 {
            return Err(account_store_io_error(
                directory,
                io::ErrorKind::InvalidData.into(),
            ));
        }
        let entry = entry.map_err(|e| account_store_io_error(directory, e))?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_prefix(".credentials."))
            .and_then(|s| s.strip_suffix(".tmp"))
        else {
            continue;
        };
        let id = id.strip_prefix("bootstrap.").unwrap_or(id);
        if id != "pending" && !(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())) {
            continue;
        }
        let path = entry.path();
        crate::acme_secret_file::remove(&path, MAX_ACCOUNT_CREDENTIALS_BYTES, None)
            .map_err(|e| account_store_io_error(&path, e))?;
        removed = true;
    }
    if removed {
        sync_account_directory(directory)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod temporary_file_tests {
    use super::*;

    #[test]
    fn removes_reserved_credential_leftovers_without_touching_other_files() {
        let directory = fluxheim_common::test_support::unique_temp_path("acme-account-leftovers");
        fs::create_dir(&directory).unwrap();
        let old = directory.join(".credentials.0123456789abcdef0123456789abcdef.tmp");
        let pending = directory.join(".credentials.pending.tmp");
        let unrelated = directory.join(".credentials.other.tmp");
        for path in [&old, &pending, &unrelated] {
            fs::write(path, b"fixture secret").unwrap();
        }
        let witness = fs::File::open(&old).unwrap();

        reconcile_temporary_files(&directory).unwrap();

        assert!(!old.exists());
        assert!(!pending.exists());
        assert_eq!(witness.metadata().unwrap().len(), 0);
        assert_eq!(fs::read(&unrelated).unwrap(), b"fixture secret");
    }
}
