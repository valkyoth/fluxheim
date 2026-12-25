use super::*;

// Use the same bounded file reader and filename validation as recovery.
pub(crate) fn revocation_transaction(paths: &AcmeCertificatePaths, remote_pending: bool) -> String {
    let dir = paths.cert_path.parent().unwrap();
    #[cfg(unix)]
    let fd = open_safe_certificate_directory(dir).unwrap();
    #[cfg(unix)]
    let fd = Some(&fd);
    #[cfg(not(unix))]
    let fd = None;
    let journal = read_revocation_journal(dir, fd).unwrap().unwrap();
    validate_revocation_journal(dir, &journal).unwrap();
    if remote_pending {
        assert_eq!(journal.phase, RevocationPhase::RemotePending);
    }
    journal.transaction
}

pub(crate) fn assert_unconfirmed_receipt(path: &Path, id: &str) {
    let expected = RevocationJournal {
        key_compromise: true,
        transaction: id.to_owned(),
        certificate_name: format!(".revoked-{id}-fullchain.pem"),
        private_key_name: format!(".revoked-{id}-privkey.pem"),
        phase: RevocationPhase::AbandonedCompromised,
    };
    assert_eq!(
        fs::read(path).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
}

#[test]
fn interrupted_local_retirement_preserves_unconfirmed_receipt() {
    for key_removed in [false, true] {
        let storage = fluxheim_common::test_support::unique_temp_path("acme-abandon-recovery");
        let paths = managed_certificate_paths(&storage, "example");
        let dir = paths.key_path.parent().unwrap();
        let ownership = super::super::fs_ops::managed_certificate_ownership(&storage).unwrap();
        super::super::fs_ops::ensure_safe_directory(dir, &ownership).unwrap();
        #[cfg(unix)]
        let fd = open_safe_certificate_directory(dir).unwrap();
        #[cfg(unix)]
        let fd = Some(&fd);
        #[cfg(not(unix))]
        let fd = None;
        let owner = ownership.file_owner();
        drop(write_new_file(dir, &paths.cert_path, b"fixture", 0o644, owner, fd).unwrap());
        drop(write_new_file(dir, &paths.key_path, b"fixture", 0o600, owner, fd).unwrap());
        let mut quarantine = begin_compromised_certificate_quarantine(&paths).unwrap();
        quarantine.mark_remote_pending().unwrap();
        quarantine
            .update_phase(RevocationPhase::AbandonedCompromised)
            .unwrap();
        let receipt = unconfirmed_receipt(dir, &quarantine.journal);
        let (certificate, key) = quarantine.abandon();
        if key_removed {
            purge_key(dir, &key, fd).unwrap();
        }
        for _ in 0..2 {
            recover_managed_certificate_transaction(&storage, "example").unwrap();
            assert!(receipt.is_file() && certificate.is_file());
            assert!(!key.exists() && !paths.key_path.exists() && !paths.cert_path.exists());
            assert!(!dir.join(REVOCATION_JOURNAL_FILE).exists());
        }
        fs::remove_dir_all(storage).unwrap();
    }
}

pub(crate) fn simulate_prepared_revocation_crash(
    paths: &AcmeCertificatePaths,
    compromised: bool,
) -> Result<PathBuf, AcmeCertificateInstallError> {
    let directory = certificate_directory(paths)?;
    let owner = managed_certificate_owner(&directory)?;
    let _lock =
        AcmeMutationLock::acquire(&directory).map_err(|error| AcmeCertificateInstallError::Io {
            path: directory.join(".fluxheim-acme.lock"),
            error,
        })?;
    #[cfg(unix)]
    let directory_fd = open_safe_certificate_directory(&directory)?;
    #[cfg(unix)]
    let directory_fd = Some(&directory_fd);
    #[cfg(not(unix))]
    let directory_fd: Option<&CertificateDirectoryFd> = None;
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
    write_revocation_journal(&directory, &journal, owner, directory_fd)?;
    let quarantine = directory.join(&journal.certificate_name);
    rename_certificate_file(&directory, &paths.cert_path, &quarantine, directory_fd)?;
    sync_directory(&directory, directory_fd)?;
    Ok(quarantine)
}
