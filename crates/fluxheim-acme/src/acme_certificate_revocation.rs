use super::backup::cleanup_backup;
#[cfg(all(feature = "acme-client", unix))]
use super::fs_ops::open_safe_certificate_directory;
use super::fs_ops::{CertificateDirectoryFd, rename_certificate_file, sync_directory};
#[cfg(feature = "acme-client")]
use super::fs_ops::{
    ManagedCertificateOwner, certificate_directory, managed_certificate_owner, write_new_file,
};
#[cfg(feature = "acme-client")]
use super::revocation_fs::read_bounded_regular_file;
use super::revocation_fs::{
    certificate_file_exists_regular, ensure_certificate_slot_absent, ensure_existing_regular_file,
    revocation_file_names_valid,
};
use super::*;
use serde::{Deserialize, Serialize};

#[cfg(all(test, feature = "acme-client"))]
#[path = "acme_certificate_revocation_test_support.rs"]
mod test_support;
#[cfg(all(test, feature = "acme-client"))]
pub(crate) use test_support::{
    assert_unconfirmed_receipt, revocation_transaction, simulate_prepared_revocation_crash,
};
pub(super) const REVOCATION_JOURNAL_FILE: &str = ".revocation.transaction";
const MAX_REVOCATION_JOURNAL_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum RevocationPhase {
    Prepared,
    PairQuarantined,
    RemotePending,
    RemoteConfirmed,
    AbandonedCompromised,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RevocationJournal {
    #[serde(default)]
    key_compromise: bool,
    transaction: String,
    certificate_name: String,
    private_key_name: String,
    phase: RevocationPhase,
}

#[cfg(feature = "acme-client")]
pub(crate) struct ManagedCertificateQuarantine {
    paths: AcmeCertificatePaths,
    directory: PathBuf,
    journal: RevocationJournal,
    _mutation_lock: InstallLock,
    #[cfg(unix)]
    directory_fd: CertificateDirectoryFd,
    active: bool,
}

#[cfg(feature = "acme-client")]
pub(crate) fn begin_managed_certificate_quarantine(
    paths: &AcmeCertificatePaths,
) -> Result<ManagedCertificateQuarantine, AcmeCertificateInstallError> {
    open_quarantine(paths, None, false)
}

#[cfg(feature = "acme-client")]
pub(crate) fn begin_compromised_certificate_quarantine(
    paths: &AcmeCertificatePaths,
) -> Result<ManagedCertificateQuarantine, AcmeCertificateInstallError> {
    open_quarantine(paths, None, true)
}

#[cfg(feature = "acme-client")]
pub(crate) fn open_quarantine(
    paths: &AcmeCertificatePaths,
    pending: Option<&str>,
    compromised: bool,
) -> Result<ManagedCertificateQuarantine, AcmeCertificateInstallError> {
    let directory = certificate_directory(paths)?;
    reject_legacy_certificate(&directory)?;
    let owner = managed_certificate_owner(&directory)?;
    let mut mutation_lock = InstallLock::acquire(&directory)?;
    #[cfg(unix)]
    let directory_fd = open_safe_certificate_directory(&directory)?;
    #[cfg(unix)]
    let directory_fd_ref = Some(&directory_fd);
    #[cfg(not(unix))]
    let directory_fd_ref: Option<&CertificateDirectoryFd> = None;
    if let Some(transaction) = pending {
        let invalid = || {
            AcmeCertificateInstallError::Transaction(
                "pending revocation transaction mismatch".into(),
            )
        };
        let mut journal =
            read_revocation_journal(&directory, directory_fd_ref)?.ok_or_else(invalid)?;
        validate_revocation_journal(&directory, &journal)?;
        reject_overlapping_install(&directory)?;
        if journal.transaction != transaction {
            return Err(invalid());
        }
        resume_compromised_quarantine(&directory, paths, &mut journal, directory_fd_ref)?;
        if journal.phase != RevocationPhase::RemotePending {
            return Err(invalid());
        }
        ensure_quarantined_pair(&directory, paths, &journal, directory_fd_ref)?;
        return Ok(ManagedCertificateQuarantine {
            paths: paths.clone(),
            directory,
            journal,
            _mutation_lock: mutation_lock,
            #[cfg(unix)]
            directory_fd,
            active: true,
        });
    }
    recover_interrupted_revocation(&directory, paths, directory_fd_ref)?;
    recover_interrupted_install(
        &mut mutation_lock,
        &directory,
        paths,
        owner,
        directory_fd_ref,
    )?;
    ensure_existing_regular_file(&directory, &paths.cert_path, directory_fd_ref)?;
    ensure_existing_regular_file(&directory, &paths.key_path, directory_fd_ref)?;
    if !compromised {
        issuance::clear(&directory, directory_fd_ref)?;
    }

    let transaction = unique_transaction_id().map_err(|error| AcmeCertificateInstallError::Io {
        path: directory.clone(),
        error,
    })?;
    let journal = RevocationJournal {
        key_compromise: compromised,
        certificate_name: format!(".revoked-{transaction}-fullchain.pem"),
        private_key_name: format!(".revoked-{transaction}-privkey.pem"),
        transaction,
        phase: RevocationPhase::Prepared,
    };
    write_revocation_journal(&directory, &journal, owner, directory_fd_ref)?;
    // Arm rollback before the first rename, including failures at sync or phase update.
    let mut quarantine = ManagedCertificateQuarantine {
        paths: paths.clone(),
        directory,
        journal,
        _mutation_lock: mutation_lock,
        #[cfg(unix)]
        directory_fd,
        active: true,
    };
    let (certificate, private_key) = quarantine.quarantine_paths();
    let fd = quarantine.directory_fd();
    rename_certificate_file(&quarantine.directory, &paths.cert_path, &certificate, fd)?;
    rename_certificate_file(&quarantine.directory, &paths.key_path, &private_key, fd)?;
    sync_directory(&quarantine.directory, fd)?;
    quarantine.update_phase(RevocationPhase::PairQuarantined)?;
    // A compromised key must leave the active slot before any fallible
    // cleanup. The revocation journal fences installs until retirement.
    if compromised {
        retire_order_after_quarantine(
            &quarantine.directory,
            &quarantine.journal,
            quarantine.directory_fd(),
        );
    }
    Ok(quarantine)
}

#[cfg(feature = "acme-client")]
impl ManagedCertificateQuarantine {
    pub(crate) fn transaction(&self) -> &str {
        &self.journal.transaction
    }

    pub(crate) fn read_quarantined_certificate(
        &self,
    ) -> Result<Vec<u8>, AcmeCertificateInstallError> {
        read_bounded_regular_file(
            &self.directory,
            &self.directory.join(&self.journal.certificate_name),
            self.directory_fd(),
            MAX_CERTIFICATE_CHAIN_BYTES,
        )
    }

    pub(crate) fn mark_remote_pending(&mut self) -> Result<(), AcmeCertificateInstallError> {
        self.update_phase(RevocationPhase::RemotePending)
    }

    pub(crate) fn mark_compromised(&mut self) -> Result<(), AcmeCertificateInstallError> {
        self.journal.key_compromise = true;
        self.mark_remote_pending()
    }

    pub(crate) fn mark_remote_confirmed(&mut self) -> Result<(), AcmeCertificateInstallError> {
        self.update_phase(RevocationPhase::RemoteConfirmed)
    }

    pub(crate) fn complete(
        mut self,
    ) -> Result<(PathBuf, Option<PathBuf>), AcmeCertificateInstallError> {
        if self.journal.phase != RevocationPhase::RemoteConfirmed {
            return Err(AcmeCertificateInstallError::Transaction(
                "ACME revocation cannot complete before remote confirmation".to_owned(),
            ));
        }
        retire_quarantined_key(
            &self.directory,
            &self.paths,
            &self.journal,
            self.directory_fd(),
        )?;
        self.active = false;
        Ok((self.quarantine_paths().0, None))
    }

    pub(crate) fn restore_after_refusal(mut self) -> Result<(), AcmeCertificateInstallError> {
        if self.journal.phase != RevocationPhase::RemotePending || self.journal.key_compromise {
            return Err(AcmeCertificateInstallError::Transaction(
                "no pending revocation".into(),
            ));
        }
        // Make restoration crash-recoverable before moving either file.
        self.update_phase(RevocationPhase::PairQuarantined)?;
        self.rollback()
    }

    pub(crate) fn rollback(mut self) -> Result<(), AcmeCertificateInstallError> {
        if self.journal.key_compromise
            || !matches!(
                self.journal.phase,
                RevocationPhase::Prepared | RevocationPhase::PairQuarantined
            )
        {
            return Err(AcmeCertificateInstallError::Transaction(
                "ACME revocation cannot automatically restore after remote contact".to_owned(),
            ));
        }
        restore_quarantined_pair(
            &self.directory,
            &self.paths,
            &self.journal,
            self.directory_fd(),
        )?;
        clear_revocation_journal(&self.directory, self.directory_fd())?;
        self.active = false;
        Ok(())
    }

    fn update_phase(&mut self, phase: RevocationPhase) -> Result<(), AcmeCertificateInstallError> {
        let mut updated = self.journal.clone();
        updated.phase = phase;
        write_revocation_journal(
            &self.directory,
            &updated,
            managed_certificate_owner(&self.directory)?,
            self.directory_fd(),
        )?;
        self.journal = updated;
        Ok(())
    }

    pub(crate) fn quarantine_paths(&self) -> (PathBuf, PathBuf) {
        (
            self.directory.join(&self.journal.certificate_name),
            self.directory.join(&self.journal.private_key_name),
        )
    }

    #[cfg(test)]
    pub(crate) fn abandon(mut self) -> (PathBuf, PathBuf) {
        self.active = false;
        self.quarantine_paths()
    }

    #[cfg(unix)]
    fn directory_fd(&self) -> Option<&CertificateDirectoryFd> {
        Some(&self.directory_fd)
    }

    #[cfg(not(unix))]
    fn directory_fd(&self) -> Option<&CertificateDirectoryFd> {
        None
    }
}

#[cfg(feature = "acme-client")]
impl Drop for ManagedCertificateQuarantine {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if !self.journal.key_compromise
            && matches!(
                self.journal.phase,
                RevocationPhase::Prepared | RevocationPhase::PairQuarantined
            )
        {
            if let Err(error) = restore_quarantined_pair(
                &self.directory,
                &self.paths,
                &self.journal,
                self.directory_fd(),
            )
            .and_then(|()| clear_revocation_journal(&self.directory, self.directory_fd()))
            {
                log::error!(
                    target: "fluxheim::security",
                    "failed to restore pre-remote ACME revocation transaction at {}: {error}",
                    self.directory.display()
                );
            }
        } else {
            log::error!(
                target: "fluxheim::security",
                "ACME revocation outcome is pending or confirmed at {}; certificate remains quarantined",
                self.directory.display()
            );
        }
    }
}

// Old releases could leave both journals. Never restore an install backup
// across a revocation boundary when the intended generation is ambiguous.
fn reject_overlapping_install(directory: &Path) -> Result<(), AcmeCertificateInstallError> {
    let path = directory.join(super::recovery::INSTALL_JOURNAL_FILE);
    match fs::symlink_metadata(&path) {
        Ok(_) => Err(AcmeCertificateInstallError::Transaction(
            "overlapping install and revocation journals require operator recovery".into(),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(AcmeCertificateInstallError::Io { path, error }),
    }
}

pub(super) fn recover_interrupted_revocation(
    directory: &Path,
    paths: &AcmeCertificatePaths,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    let Some(journal) = read_revocation_journal(directory, directory_fd)? else {
        return Ok(());
    };
    validate_revocation_journal(directory, &journal)?;
    reject_overlapping_install(directory)?;
    match journal.phase {
        RevocationPhase::Prepared | RevocationPhase::PairQuarantined => {
            if journal.key_compromise {
                finish_compromised_quarantine(directory, paths, &journal, directory_fd)?;
                return Err(AcmeCertificateInstallError::Transaction(
                    "compromised certificate remains quarantined; retry revocation".into(),
                ));
            }
            restore_quarantined_pair(directory, paths, &journal, directory_fd)?;
            clear_revocation_journal(directory, directory_fd)
        }
        RevocationPhase::RemotePending => {
            ensure_quarantined_pair(directory, paths, &journal, directory_fd)?;
            Err(AcmeCertificateInstallError::UnsafePath {
                path: directory.join(REVOCATION_JOURNAL_FILE),
                message: format!(
                    "ACME revocation outcome is ambiguous; certificate remains quarantined as {} and {}; operator resolution is required",
                    journal.certificate_name, journal.private_key_name
                ),
            })
        }
        RevocationPhase::RemoteConfirmed | RevocationPhase::AbandonedCompromised => {
            retire_quarantined_key(directory, paths, &journal, directory_fd)?;
            log::error!(
                target: "fluxheim::security",
                "ACME key retired: transaction={} phase={:?}; replacement certificate is required",
                journal.transaction, journal.phase
            );
            Ok(())
        }
    }
}

#[cfg(feature = "acme-client")]
fn resume_compromised_quarantine(
    directory: &Path,
    paths: &AcmeCertificatePaths,
    journal: &mut RevocationJournal,
    fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    if journal.key_compromise
        && matches!(
            journal.phase,
            RevocationPhase::Prepared | RevocationPhase::PairQuarantined
        )
    {
        finish_compromised_quarantine(directory, paths, journal, fd)?;
        journal.phase = RevocationPhase::RemotePending;
    }
    Ok(())
}

fn retire_order_after_quarantine(
    directory: &Path,
    journal: &RevocationJournal,
    fd: Option<&CertificateDirectoryFd>,
) {
    if issuance::retire_exposed_order(directory, &journal.transaction, fd).is_err() {
        log::error!(target: "fluxheim::security",
            "pending ACME order cleanup failed; continuing compromise quarantine; transaction={}", journal.transaction);
    }
}

fn finish_compromised_quarantine(
    directory: &Path,
    paths: &AcmeCertificatePaths,
    journal: &RevocationJournal,
    fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    for (active, name) in [
        (&paths.cert_path, &journal.certificate_name),
        (&paths.key_path, &journal.private_key_name),
    ] {
        let quarantined = directory.join(name);
        let active_exists = certificate_file_exists_regular(directory, active, fd)?;
        let quarantined_exists = certificate_file_exists_regular(directory, &quarantined, fd)?;
        match (active_exists, quarantined_exists) {
            (true, false) => rename_certificate_file(directory, active, &quarantined, fd)?,
            (false, true) => (),
            _ => {
                return Err(AcmeCertificateInstallError::Transaction(
                    "ambiguous compromised certificate quarantine".into(),
                ));
            }
        }
    }
    sync_directory(directory, fd)?;
    retire_order_after_quarantine(directory, journal, fd);
    #[cfg(feature = "acme-client")]
    {
        let mut pending = journal.clone();
        pending.phase = RevocationPhase::RemotePending;
        write_revocation_journal(
            directory,
            &pending,
            managed_certificate_owner(directory)?,
            fd,
        )?;
    }
    Ok(())
}

fn purge_key(
    directory: &Path,
    path: &Path,
    fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    acme_secret_file::remove(path, MAX_PRIVATE_KEY_BYTES as u64, fd).map_err(|error| {
        AcmeCertificateInstallError::Io {
            path: path.to_owned(),
            error,
        }
    })?;
    sync_directory(directory, fd)
}

fn retire_quarantined_key(
    directory: &Path,
    paths: &AcmeCertificatePaths,
    journal: &RevocationJournal,
    fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    ensure_certificate_slot_absent(directory, &paths.cert_path, fd)?;
    ensure_certificate_slot_absent(directory, &paths.key_path, fd)?;
    ensure_existing_regular_file(directory, &directory.join(&journal.certificate_name), fd)?;
    let key = directory.join(&journal.private_key_name);
    if certificate_file_exists_regular(directory, &key, fd)? {
        purge_key(directory, &key, fd)?;
    } else {
        // A crash may have occurred after unlink and before the directory sync.
        sync_directory(directory, fd)?;
    }
    if journal.key_compromise {
        // Also runs after a crash. Never remove the recovery barrier while
        // a pre-compromise order can still be resumed.
        issuance::retire_exposed_order(directory, &journal.transaction, fd)?;
    }
    if journal.phase == RevocationPhase::AbandonedCompromised {
        // Keep a durable, explicitly unconfirmed record instead of clearing
        // the transaction as if the issuer had confirmed revocation.
        let receipt = unconfirmed_receipt(directory, journal);
        ensure_certificate_slot_absent(directory, &receipt, fd)?;
        rename_certificate_file(
            directory,
            &directory.join(REVOCATION_JOURNAL_FILE),
            &receipt,
            fd,
        )?;
        sync_directory(directory, fd)
    } else {
        clear_revocation_journal(directory, fd)
    }
}

fn unconfirmed_receipt(directory: &Path, journal: &RevocationJournal) -> PathBuf {
    directory.join(format!(
        ".revocation-unconfirmed-{}.json",
        journal.transaction
    ))
}

#[cfg(feature = "acme-client")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationAction {
    ConfirmRevoked,
    ConfirmNotRevoked,
    AbandonCompromised,
    PurgeRetiredKey,
}

/// Local operator attestation only. Never sends or retries a CA mutation.
#[cfg(feature = "acme-client")]
pub fn resolve_revocation(
    storage: &Path,
    vhost: &str,
    transaction: &str,
    action: RevocationAction,
) -> Result<(), AcmeCertificateInstallError> {
    let invalid = || {
        AcmeCertificateInstallError::Transaction("revocation transaction or phase mismatch".into())
    };
    if transaction.len() != 32 || !transaction.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let paths = managed_certificate_paths(storage, vhost);
    let directory = certificate_directory(&paths)?;
    reject_legacy_certificate(&directory)?;
    let owner = managed_certificate_owner(&directory)?;
    let _lock =
        AcmeMutationLock::acquire(&directory).map_err(|error| AcmeCertificateInstallError::Io {
            path: directory.clone(),
            error,
        })?;
    #[cfg(unix)]
    let handle = open_safe_certificate_directory(&directory)?;
    #[cfg(unix)]
    let fd = Some(&handle);
    #[cfg(not(unix))]
    let fd = None;
    let journal = read_revocation_journal(&directory, fd)?;
    if action == RevocationAction::PurgeRetiredKey {
        if journal.is_some() {
            return Err(invalid());
        }
        let key = directory.join(format!(".revoked-{transaction}-privkey.pem"));
        ensure_existing_regular_file(
            &directory,
            &directory.join(format!(".revoked-{transaction}-fullchain.pem")),
            fd,
        )?;
        ensure_existing_regular_file(&directory, &key, fd)?;
        return purge_key(&directory, &key, fd);
    }
    let mut journal = journal.ok_or_else(invalid)?;
    reject_overlapping_install(&directory)?;
    validate_revocation_journal(&directory, &journal)?;
    if journal.transaction != transaction {
        return Err(invalid());
    }
    if action == RevocationAction::AbandonCompromised {
        if !journal.key_compromise {
            return Err(invalid());
        }
        if journal.phase == RevocationPhase::AbandonedCompromised {
            return recover_interrupted_revocation(&directory, &paths, fd);
        }
        ensure_certificate_slot_absent(&directory, &unconfirmed_receipt(&directory, &journal), fd)?;
    }
    resume_compromised_quarantine(&directory, &paths, &mut journal, fd)?;
    if journal.phase != RevocationPhase::RemotePending {
        return Err(invalid());
    }
    if journal.key_compromise && action == RevocationAction::ConfirmNotRevoked {
        return Err(AcmeCertificateInstallError::Transaction(
            "a compromised key cannot be restored; retry revocation".into(),
        ));
    }
    ensure_quarantined_pair(&directory, &paths, &journal, fd)?;
    journal.phase = match action {
        RevocationAction::ConfirmRevoked => RevocationPhase::RemoteConfirmed,
        RevocationAction::ConfirmNotRevoked => RevocationPhase::PairQuarantined,
        RevocationAction::AbandonCompromised => RevocationPhase::AbandonedCompromised,
        RevocationAction::PurgeRetiredKey => return Err(invalid()),
    };
    write_revocation_journal(&directory, &journal, owner, fd)?;
    recover_interrupted_revocation(&directory, &paths, fd)
}

fn ensure_quarantined_pair(
    directory: &Path,
    paths: &AcmeCertificatePaths,
    journal: &RevocationJournal,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    ensure_certificate_slot_absent(directory, &paths.cert_path, directory_fd)?;
    ensure_certificate_slot_absent(directory, &paths.key_path, directory_fd)?;
    ensure_existing_regular_file(
        directory,
        &directory.join(&journal.certificate_name),
        directory_fd,
    )?;
    ensure_existing_regular_file(
        directory,
        &directory.join(&journal.private_key_name),
        directory_fd,
    )
}

fn restore_quarantined_pair(
    directory: &Path,
    paths: &AcmeCertificatePaths,
    journal: &RevocationJournal,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    restore_quarantined_file(
        directory,
        &directory.join(&journal.certificate_name),
        &paths.cert_path,
        directory_fd,
    )?;
    restore_quarantined_file(
        directory,
        &directory.join(&journal.private_key_name),
        &paths.key_path,
        directory_fd,
    )?;
    ensure_existing_regular_file(directory, &paths.cert_path, directory_fd)?;
    ensure_existing_regular_file(directory, &paths.key_path, directory_fd)?;
    sync_directory(directory, directory_fd)
}

fn restore_quarantined_file(
    directory: &Path,
    quarantine: &Path,
    active: &Path,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    let active_exists = certificate_file_exists_regular(directory, active, directory_fd)?;
    let quarantine_exists = certificate_file_exists_regular(directory, quarantine, directory_fd)?;
    match (active_exists, quarantine_exists) {
        (true, false) => Ok(()),
        (false, true) => {
            ensure_certificate_slot_absent(directory, active, directory_fd)?;
            rename_certificate_file(directory, quarantine, active, directory_fd)
        }
        (true, true) => Err(AcmeCertificateInstallError::UnsafePath {
            path: active.to_path_buf(),
            message: "both active and quarantined ACME certificate files exist".to_owned(),
        }),
        (false, false) => Err(AcmeCertificateInstallError::UnsafePath {
            path: active.to_path_buf(),
            message: "both active and quarantined ACME certificate files are missing".to_owned(),
        }),
    }
}

#[cfg(feature = "acme-client")]
fn write_revocation_journal(
    directory: &Path,
    journal: &RevocationJournal,
    owner: ManagedCertificateOwner,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    validate_revocation_journal(directory, journal)?;
    let bytes = serde_json::to_vec(journal)
        .map_err(|error| AcmeCertificateInstallError::Transaction(error.to_string()))?;
    if bytes.len() as u64 > MAX_REVOCATION_JOURNAL_BYTES {
        return Err(AcmeCertificateInstallError::UnsafePath {
            path: directory.join(REVOCATION_JOURNAL_FILE),
            message: "ACME revocation journal is too large".to_owned(),
        });
    }
    let temporary = directory.join(format!(".revocation.{}.tmp", journal.transaction));
    let journal_path = directory.join(REVOCATION_JOURNAL_FILE);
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

fn read_revocation_journal(
    directory: &Path,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<Option<RevocationJournal>, AcmeCertificateInstallError> {
    #[cfg(not(unix))]
    let _ = directory_fd;
    let path = directory.join(REVOCATION_JOURNAL_FILE);
    #[cfg(unix)]
    let file = {
        let directory_fd = directory_fd.ok_or_else(|| AcmeCertificateInstallError::UnsafePath {
            path: directory.to_path_buf(),
            message: "managed certificate directory fd is unavailable".to_owned(),
        })?;
        match rustix::fs::openat(
            directory_fd,
            REVOCATION_JOURNAL_FILE,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(file) => Some(fs::File::from(file)),
            Err(error) if error == rustix::io::Errno::NOENT => None,
            Err(error) => {
                return Err(AcmeCertificateInstallError::Io {
                    path,
                    error: error.into(),
                });
            }
        }
    };
    #[cfg(windows)]
    let file = match fluxheim_windows_security::open_existing_regular_file(&path, false) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(AcmeCertificateInstallError::Io { path, error }),
    };
    #[cfg(not(any(unix, windows)))]
    let file = match fs::symlink_metadata(&path) {
        Ok(metadata)
            if super::fs_ops::certificate_metadata_is_link(&metadata) || !metadata.is_file() =>
        {
            return Err(AcmeCertificateInstallError::UnsafePath {
                path,
                message: "ACME revocation journal is not a regular file".to_owned(),
            });
        }
        Ok(_) => match fs::OpenOptions::new().read(true).open(&path) {
            Ok(file) => Some(file),
            Err(error) => return Err(AcmeCertificateInstallError::Io { path, error }),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(AcmeCertificateInstallError::Io { path, error }),
    };
    let Some(file) = file else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .map_err(|error| AcmeCertificateInstallError::Io {
            path: path.clone(),
            error,
        })?;
    if !metadata.is_file() || metadata.len() > MAX_REVOCATION_JOURNAL_BYTES {
        return Err(AcmeCertificateInstallError::UnsafePath {
            path,
            message: "ACME revocation journal is not a bounded regular file".to_owned(),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_REVOCATION_JOURNAL_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| AcmeCertificateInstallError::Io {
            path: path.clone(),
            error,
        })?;
    if bytes.len() as u64 > MAX_REVOCATION_JOURNAL_BYTES {
        return Err(AcmeCertificateInstallError::UnsafePath {
            path,
            message: "ACME revocation journal exceeds its byte limit".to_owned(),
        });
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|error| {
        AcmeCertificateInstallError::UnsafePath {
            path,
            message: format!("ACME revocation journal is invalid: {error}"),
        }
    })
}

fn clear_revocation_journal(
    directory: &Path,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    cleanup_backup(
        directory,
        &directory.join(REVOCATION_JOURNAL_FILE),
        directory_fd,
    )?;
    sync_directory(directory, directory_fd)
}

fn validate_revocation_journal(
    directory: &Path,
    journal: &RevocationJournal,
) -> Result<(), AcmeCertificateInstallError> {
    if (journal.phase != RevocationPhase::AbandonedCompromised || journal.key_compromise)
        && revocation_file_names_valid(
            &journal.transaction,
            &journal.certificate_name,
            &journal.private_key_name,
        )
    {
        Ok(())
    } else {
        Err(AcmeCertificateInstallError::UnsafePath {
            path: directory.join(REVOCATION_JOURNAL_FILE),
            message: "ACME revocation journal contains invalid file names".to_owned(),
        })
    }
}
