use super::backup::{backup_existing_file, cleanup_backup, retire_published_key};
use super::fs_ops::{
    CertificateDirectoryFd, ManagedCertificateOwner, certificate_metadata_is_link,
    rename_certificate_file, sync_directory, write_new_file,
};
use super::*;
use serde::{Deserialize, Serialize};

pub(super) const INSTALL_JOURNAL_FILE: &str = ".install.transaction";
const MAX_INSTALL_JOURNAL_BYTES: u64 = 4096;

#[cfg(test)]
#[path = "acme_install_recovery_contract_tests.rs"]
mod contract_tests;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum CertificateInstallPhase {
    Prepared,
    Publishing,
    Published,
    PublishedReload,
    RolledBack,
}

impl CertificateInstallPhase {
    fn published(self) -> bool {
        matches!(self, Self::Published | Self::PublishedReload)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CertificateInstallJournal {
    transaction: String,
    cert_existed: bool,
    key_existed: bool,
    phase: CertificateInstallPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<PairIdentity>,
}

pub(super) fn begin_certificate_install(
    directory: &Path,
    transaction: &str,
    cert_existed: bool,
    key_existed: bool,
    owner: ManagedCertificateOwner,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    write_journal(
        directory,
        &CertificateInstallJournal {
            transaction: transaction.to_owned(),
            cert_existed,
            key_existed,
            phase: CertificateInstallPhase::Prepared,
            identity: None,
        },
        owner,
        directory_fd,
    )
}

pub(super) fn update_certificate_install_phase(
    directory: &Path,
    transaction: &str,
    cert_existed: bool,
    key_existed: bool,
    phase: CertificateInstallPhase,
    owner: ManagedCertificateOwner,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    write_journal(
        directory,
        &CertificateInstallJournal {
            transaction: transaction.to_owned(),
            cert_existed,
            key_existed,
            identity: Some(pair_identity(directory, phase, cert_existed, key_existed)?),
            phase,
        },
        owner,
        directory_fd,
    )
}

pub(super) fn complete_certificate_install(
    directory: &Path,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    cleanup_backup(
        directory,
        &directory.join(INSTALL_JOURNAL_FILE),
        directory_fd,
    )?;
    sync_directory(directory, directory_fd)
}

pub(super) fn recover_interrupted_install(
    lock: &mut InstallLock,
    directory: &Path,
    paths: &AcmeCertificatePaths,
    owner: ManagedCertificateOwner,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    let journal_path = directory.join(INSTALL_JOURNAL_FILE);
    let Some(mut journal) = read_journal(&journal_path)? else {
        return Ok(());
    };
    validate_transaction_id(&journal.transaction, &journal_path)?;
    let cert_tmp = directory.join(format!(".fullchain.{}.tmp", journal.transaction));
    let key_tmp = directory.join(format!(".privkey.{}.tmp", journal.transaction));
    let cert_backup = directory.join(".fullchain.pem.previous");
    let key_backup = directory.join(".privkey.pem.previous");

    if journal.phase != CertificateInstallPhase::Prepared {
        if matches!(
            journal.phase,
            CertificateInstallPhase::RolledBack | CertificateInstallPhase::PublishedReload
        ) && journal.identity.is_none()
        {
            return Err(AcmeCertificateInstallError::Transaction(
                "missing certificate transaction identity".into(),
            ));
        }
        let identity = pair_identity(
            directory,
            journal.phase,
            journal.cert_existed,
            journal.key_existed,
        )?;
        if journal
            .identity
            .as_ref()
            .is_some_and(|expected| expected != &identity)
        {
            return Err(AcmeCertificateInstallError::Transaction(
                "certificate recovery identity mismatch".into(),
            ));
        }
        if journal.phase.published() {
            lock.record(
                directory,
                &journal.transaction,
                journal.phase,
                owner,
                directory_fd,
            )?;
        }
        if journal.phase == CertificateInstallPhase::Publishing {
            // Publication replaces names atomically. Both going missing when
            // a pair existed can indicate a completed legacy revocation.
            if journal.cert_existed
                && journal.key_existed
                && !paths.cert_path.try_exists().map_err(|error| {
                    AcmeCertificateInstallError::Io {
                        path: paths.cert_path.clone(),
                        error,
                    }
                })?
                && !paths.key_path.try_exists().map_err(|error| {
                    AcmeCertificateInstallError::Io {
                        path: paths.key_path.clone(),
                        error,
                    }
                })?
            {
                return Err(AcmeCertificateInstallError::Transaction(
                    "active certificate pair disappeared during installation; operator recovery required".into()
                ));
            }
            restore_original(
                directory,
                &cert_backup,
                &cert_tmp,
                &paths.cert_path,
                journal.cert_existed,
                false,
                directory_fd,
            )?;
            restore_original(
                directory,
                &key_backup,
                &key_tmp,
                &paths.key_path,
                journal.key_existed,
                true,
                directory_fd,
            )?;
            sync_directory(directory, directory_fd)?;
            journal.phase = CertificateInstallPhase::RolledBack;
            journal.identity = Some(identity);
            write_journal(directory, &journal, owner, directory_fd)?;
        }
    }
    cleanup_backup(directory, &cert_backup, directory_fd)?;
    if journal.phase.published() {
        retire_published_key(&key_backup, directory_fd)?;
    } else {
        // The backup can still be a link to the live key during rollback.
        cleanup_backup(directory, &key_backup, directory_fd)?;
    }
    cleanup_backup(directory, &cert_tmp, directory_fd)?;
    retire_published_key(&key_tmp, directory_fd)?;
    retire_published_key(&key_tmp.with_extension("rejected"), directory_fd)?;
    cleanup_backup(
        directory,
        &directory.join(format!(".install.{}.journal.tmp", journal.transaction)),
        directory_fd,
    )?;
    sync_directory(directory, directory_fd)?;
    cleanup_backup(directory, &journal_path, directory_fd)?;
    sync_directory(directory, directory_fd)
}

// A writer can exit after the durable commit but before replacing the
// generation file. Never use an older generation over an unresolved journal.
#[cfg(feature = "acme-client")]
pub(super) fn journal_generation(
    directory: &Path,
) -> Result<Option<String>, AcmeCertificateInstallError> {
    let path = directory.join(INSTALL_JOURNAL_FILE);
    let Some(journal) = read_journal(&path)? else {
        return Ok(None);
    };
    validate_transaction_id(&journal.transaction, &path)?;
    if journal.phase == CertificateInstallPhase::PublishedReload
        && journal.identity == Some(pair_identity(directory, journal.phase, true, true)?)
    {
        return Ok(Some(journal.transaction));
    }
    Err(AcmeCertificateInstallError::Transaction(
        "certificate transaction needs recovery before activation".into(),
    ))
}

fn restore_original(
    directory: &Path,
    backup: &Path,
    scratch: &Path,
    destination: &Path,
    existed: bool,
    secret_key: bool,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    if existed {
        if secret_key {
            retire_published_key(scratch, directory_fd)?;
        } else {
            cleanup_backup(directory, scratch, directory_fd)?;
        }
        if !backup_existing_file(directory, backup, scratch, directory_fd)? {
            return Err(AcmeCertificateInstallError::Transaction(
                "certificate recovery backup disappeared".into(),
            ));
        }
        if !secret_key {
            return rename_certificate_file(directory, scratch, destination, directory_fd);
        }
        // Keep a handle by name for wiping without first unlinking the live key.
        // On replay the rejected link may still alias the live key; retirement
        // unlinks shared names without overwriting their contents.
        let rejected = scratch.with_extension("rejected");
        retire_published_key(&rejected, directory_fd)?;
        if backup_existing_file(directory, destination, &rejected, directory_fd)? {
            sync_directory(directory, directory_fd)?;
        }
        rename_certificate_file(directory, scratch, destination, directory_fd)?;
        sync_directory(directory, directory_fd)?;
        retire_published_key(&rejected, directory_fd)
    } else {
        if secret_key {
            retire_published_key(destination, directory_fd)
        } else {
            cleanup_backup(directory, destination, directory_fd)
        }
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PairIdentity {
    cert: Option<[u8; 32]>,
    key: Option<[u8; 32]>,
}

// Fingerprint bounded files through checked handles. The journal is private;
// neither recovery errors nor logs contain the identity or key bytes.
fn pair_identity(
    directory: &Path,
    phase: CertificateInstallPhase,
    cert: bool,
    key: bool,
) -> Result<PairIdentity, AcmeCertificateInstallError> {
    use sha2::{Digest, Sha256};
    let fingerprint = |name: &str, exists: bool, limit: usize| {
        let path = directory.join(name);
        if !exists {
            return match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                _ => Err(AcmeCertificateInstallError::Transaction(
                    "unexpected certificate recovery file".into(),
                )),
            };
        }
        let result = (|| -> io::Result<_> {
            let mut file = fluxheim_config::fs_trust::open_regular_file(&path)?;
            let size =
                usize::try_from(file.metadata()?.len()).map_err(|_| io::ErrorKind::InvalidData)?;
            if size > limit {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut bytes = SecretVec::from_fn(size, |_| 0);
            bytes.with_secret_mut(|buf| file.read_exact(buf))?;
            if file.read(&mut [0_u8; 1])? != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(Some(bytes.with_secret(|buf| Sha256::digest(buf).into())))
        })();
        result.map_err(|error| AcmeCertificateInstallError::Io { path, error })
    };
    let backups = phase == CertificateInstallPhase::Publishing;
    Ok(PairIdentity {
        cert: fingerprint(
            if backups {
                ".fullchain.pem.previous"
            } else {
                MANAGED_FULLCHAIN_FILE
            },
            cert || phase.published(),
            MAX_CERTIFICATE_CHAIN_BYTES,
        )?,
        key: fingerprint(
            if backups {
                ".privkey.pem.previous"
            } else {
                MANAGED_PRIVATE_KEY_FILE
            },
            key || phase.published(),
            MAX_PRIVATE_KEY_BYTES,
        )?,
    })
}

fn write_journal(
    directory: &Path,
    journal: &CertificateInstallJournal,
    owner: ManagedCertificateOwner,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    validate_transaction_id(&journal.transaction, directory)?;
    let bytes = serde_json::to_vec(journal)
        .map_err(|error| AcmeCertificateInstallError::Transaction(error.to_string()))?;
    if bytes.len() as u64 > MAX_INSTALL_JOURNAL_BYTES {
        return Err(AcmeCertificateInstallError::UnsafePath {
            path: directory.join(INSTALL_JOURNAL_FILE),
            message: "ACME install journal is too large".to_owned(),
        });
    }
    let temporary = directory.join(format!(".install.{}.journal.tmp", journal.transaction));
    let journal_path = directory.join(INSTALL_JOURNAL_FILE);
    cleanup_backup(directory, &temporary, directory_fd)?;
    let file = write_new_file(directory, &temporary, &bytes, 0o600, owner, directory_fd)?;
    super::fs_ops::publish_certificate_file(
        file,
        directory,
        &temporary,
        &journal_path,
        directory_fd,
    )?;
    sync_directory(directory, directory_fd)
}

fn read_journal(
    path: &Path,
) -> Result<Option<CertificateInstallJournal>, AcmeCertificateInstallError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(AcmeCertificateInstallError::Io {
                path: path.to_path_buf(),
                error,
            });
        }
    };
    if certificate_metadata_is_link(&metadata) || !metadata.is_file() {
        return Err(AcmeCertificateInstallError::UnsafePath {
            path: path.to_path_buf(),
            message: "ACME install journal is not a regular file".to_owned(),
        });
    }
    let file = match open_journal_no_follow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(AcmeCertificateInstallError::Io {
                path: path.to_path_buf(),
                error,
            });
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_INSTALL_JOURNAL_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| AcmeCertificateInstallError::Io {
            path: path.to_path_buf(),
            error,
        })?;
    if bytes.len() as u64 > MAX_INSTALL_JOURNAL_BYTES {
        return Err(AcmeCertificateInstallError::UnsafePath {
            path: path.to_path_buf(),
            message: "ACME install journal is too large".to_owned(),
        });
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|error| {
        AcmeCertificateInstallError::UnsafePath {
            path: path.to_path_buf(),
            message: format!("ACME install journal is invalid: {error}"),
        }
    })
}

fn open_journal_no_follow(path: &Path) -> io::Result<fs::File> {
    fluxheim_config::fs_trust::open_regular_file(path)
}

fn validate_transaction_id(
    transaction: &str,
    path: &Path,
) -> Result<(), AcmeCertificateInstallError> {
    if transaction.len() == 32 && transaction.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(AcmeCertificateInstallError::UnsafePath {
            path: path.to_path_buf(),
            message: "ACME install journal transaction ID is invalid".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::backup::backup_existing_file;
    #[cfg(unix)]
    use super::super::fs_ops::open_safe_certificate_directory;
    use super::super::fs_ops::{ensure_safe_directory, managed_certificate_ownership};
    use super::*;

    fn interrupted_publication() -> (PathBuf, AcmeCertificatePaths) {
        let storage = fluxheim_common::test_support::unique_temp_path("acme-install-recovery");
        let paths = managed_certificate_paths(&storage, "example");
        let directory = paths.cert_path.parent().unwrap().to_path_buf();
        let ownership = managed_certificate_ownership(&storage).unwrap();
        let owner = ownership.file_owner();
        ensure_safe_directory(&directory, &ownership).unwrap();
        fs::write(&paths.cert_path, b"old certificate").unwrap();
        #[cfg(unix)]
        let directory_fd = open_safe_certificate_directory(&directory).unwrap();
        #[cfg(unix)]
        let directory_fd = Some(&directory_fd);
        #[cfg(not(unix))]
        let directory_fd = None;
        drop(
            write_new_file(
                &directory,
                &paths.key_path,
                b"old key",
                0o600,
                owner,
                directory_fd,
            )
            .unwrap(),
        );
        let cert_backup = directory.join(".fullchain.pem.previous");
        let key_backup = directory.join(".privkey.pem.previous");
        assert!(
            backup_existing_file(&directory, &paths.cert_path, &cert_backup, directory_fd).unwrap()
        );
        assert!(
            backup_existing_file(&directory, &paths.key_path, &key_backup, directory_fd).unwrap()
        );
        let transaction = "0123456789abcdef0123456789abcdef";
        update_certificate_install_phase(
            &directory,
            transaction,
            true,
            true,
            CertificateInstallPhase::Publishing,
            owner,
            directory_fd,
        )
        .unwrap();
        let replacement = directory.join("replacement.tmp");
        fs::write(&replacement, b"new certificate").unwrap();
        fs::rename(replacement, &paths.cert_path).unwrap();
        (storage, paths)
    }

    #[test]
    fn publishing_recovery_restores_the_complete_previous_pair() {
        let (storage, paths) = interrupted_publication();
        let directory = paths.cert_path.parent().unwrap();
        recover_managed_certificate_transaction(&storage, "example").unwrap();

        assert_eq!(fs::read(&paths.cert_path).unwrap(), b"old certificate");
        assert_eq!(fs::read(&paths.key_path).unwrap(), b"old key");
        assert!(!directory.join(INSTALL_JOURNAL_FILE).exists());
    }

    #[cfg(feature = "acme-client")]
    #[test]
    fn revocation_recovers_interrupted_publication_before_quarantine() {
        let (storage, paths) = interrupted_publication();
        let directory = paths.cert_path.parent().unwrap();
        let mut quarantine = crate::begin_managed_certificate_quarantine(&paths).unwrap();
        assert_eq!(
            quarantine.read_quarantined_certificate().unwrap(),
            b"old certificate"
        );
        assert!(!directory.join(INSTALL_JOURNAL_FILE).exists());
        assert!(!directory.join(".privkey.pem.previous").exists());
        quarantine.mark_compromised().unwrap();
        quarantine.mark_remote_confirmed().unwrap();
        quarantine.complete().unwrap();
        for _ in 0..2 {
            recover_managed_certificate_transaction(&storage, "example").unwrap();
            assert!(!paths.cert_path.exists() && !paths.key_path.exists());
        }
    }

    #[test]
    fn legacy_retired_pair_is_not_restored_from_publishing_journal() {
        let (storage, paths) = interrupted_publication();
        for path in [&paths.cert_path, &paths.key_path] {
            fs::rename(path, path.with_extension("retired")).unwrap();
        }
        assert!(recover_managed_certificate_transaction(&storage, "example").is_err());
        assert!(!paths.cert_path.exists() && !paths.key_path.exists());
    }
}
