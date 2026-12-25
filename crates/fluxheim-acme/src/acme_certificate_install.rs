use super::*;

#[path = "acme_certificate_activation.rs"]
pub(crate) mod activation;
#[path = "acme_certificate_install_backup.rs"]
mod backup;
#[path = "acme_certificate_install_fs.rs"]
pub(crate) mod fs_ops;
#[path = "acme_issuance.rs"]
pub(crate) mod issuance;
#[path = "acme_certificate_install_recovery.rs"]
mod recovery;
#[path = "acme_certificate_revocation.rs"]
mod revocation;
#[path = "acme_certificate_revocation_fs.rs"]
mod revocation_fs;

use activation::InstallLock;
use backup::{backup_existing_file, cleanup_backup};
#[cfg(not(unix))]
use fs_ops::CertificateDirectoryFd;
#[cfg(unix)]
use fs_ops::open_safe_certificate_directory;
#[cfg(not(any(unix, windows)))]
pub(crate) use fs_ops::reject_existing_symlink_in_path;
use fs_ops::{
    ManagedCertificateOwnership, certificate_directory, ensure_safe_destination,
    ensure_safe_directory, managed_certificate_ownership, sync_directory, write_new_file,
};
use recovery::{
    CertificateInstallPhase, begin_certificate_install, complete_certificate_install,
    recover_interrupted_install, update_certificate_install_phase,
};
use revocation::recover_interrupted_revocation;
#[cfg(feature = "acme-client")]
pub use revocation::{RevocationAction, resolve_revocation};
#[cfg(all(feature = "acme-client", test))]
pub(crate) use revocation::{
    assert_unconfirmed_receipt, revocation_transaction, simulate_prepared_revocation_crash,
};
#[cfg(feature = "acme-client")]
pub(crate) use revocation::{
    begin_compromised_certificate_quarantine, begin_managed_certificate_quarantine, open_quarantine,
};
#[cfg(all(feature = "acme-client", test))]
pub(crate) use revocation_fs::revocation_file_names_valid;

pub fn install_managed_certificate(
    storage: &Path,
    vhost_name: &str,
    fullchain_pem: &[u8],
    private_key_pem: &[u8],
    expected_domains: &[String],
) -> Result<AcmeCertificatePaths, AcmeCertificateInstallError> {
    install_managed_certificate_with_roots(
        storage,
        vhost_name,
        fullchain_pem,
        private_key_pem,
        expected_domains,
        None,
    )
}

pub fn install_managed_certificate_with_roots(
    storage: &Path,
    vhost_name: &str,
    fullchain_pem: &[u8],
    private_key_pem: &[u8],
    expected_domains: &[String],
    served_roots: Option<&Path>,
) -> Result<AcmeCertificatePaths, AcmeCertificateInstallError> {
    install_for_renewal(
        storage,
        vhost_name,
        fullchain_pem,
        private_key_pem,
        expected_domains,
        served_roots,
        Publication::default(),
    )
}

#[derive(Default)]
pub(crate) struct Publication<'a> {
    pub reload: bool,
    pub order_id: Option<&'a str>,
}

pub(crate) fn install_for_renewal(
    storage: &Path,
    vhost_name: &str,
    fullchain_pem: &[u8],
    private_key_pem: &[u8],
    expected_domains: &[String],
    served_roots: Option<&Path>,
    publication: Publication<'_>,
) -> Result<AcmeCertificatePaths, AcmeCertificateInstallError> {
    validate_issued_material(fullchain_pem, private_key_pem, expected_domains)?;
    acme_trust::verify(fullchain_pem, expected_domains, served_roots)?;

    let paths = managed_certificate_paths(storage, vhost_name);
    let ownership = managed_certificate_ownership(storage)?;
    install_certificate_files(
        &paths,
        Some(vhost_name),
        fullchain_pem,
        private_key_pem,
        ownership,
        publication,
    )?;
    Ok(paths)
}

pub fn recover_managed_certificate_transaction(
    storage: &Path,
    vhost_name: &str,
) -> Result<(), AcmeCertificateInstallError> {
    recover_storage(storage, vhost_name, false)
}

pub(super) fn preflight_storage(
    storage: &Path,
    vhost_name: &str,
) -> Result<(), AcmeCertificateInstallError> {
    recover_storage(storage, vhost_name, true)
}

fn recover_storage(
    storage: &Path,
    vhost_name: &str,
    check_write: bool,
) -> Result<(), AcmeCertificateInstallError> {
    let paths = managed_certificate_paths(storage, vhost_name);
    let ownership = managed_certificate_ownership(storage)?;
    let directory = certificate_directory(&paths)?;
    reject_legacy_certificate(&directory)?;
    ensure_safe_directory(&directory, &ownership)?;
    let mut lock = InstallLock::acquire(&directory)?;
    #[cfg(unix)]
    let directory_fd = open_safe_certificate_directory(&directory)?;
    #[cfg(unix)]
    let directory_fd = Some(&directory_fd);
    #[cfg(not(unix))]
    let directory_fd: Option<&CertificateDirectoryFd> = None;
    if check_write {
        bind_certificate_name(&directory, vhost_name, ownership.file_owner(), directory_fd)?;
    }
    recover_interrupted_revocation(&directory, &paths, directory_fd)?;
    recover_interrupted_install(
        &mut lock,
        &directory,
        &paths,
        ownership.file_owner(),
        directory_fd,
    )?;
    if check_write {
        for path in [&paths.cert_path, &paths.key_path] {
            ensure_safe_destination(path)?;
        }
        for name in [".fullchain.pem.previous", ".privkey.pem.previous"] {
            backup::ensure_backup_slot_is_empty(&directory, &directory.join(name), directory_fd)?;
        }
        // Check for a full or read-only filesystem even for TLS-ALPN. This
        // is not a reservation: installation rechecks under its own lock.
        let probe = directory.join(".install.preflight");
        cleanup_backup(&directory, &probe, directory_fd)?;
        let write = write_new_file(
            &directory,
            &probe,
            b"1",
            0o600,
            ownership.file_owner(),
            directory_fd,
        )
        .map(drop);
        cleanup_backup(&directory, &probe, directory_fd)?;
        fs_ops::sync_directory(&directory, directory_fd)?;
        write?;
    }
    Ok(())
}

fn reject_legacy_certificate(directory: &Path) -> Result<(), AcmeCertificateInstallError> {
    crate::acme_names::reject_legacy(directory).map_err(|error| AcmeCertificateInstallError::Io {
        path: directory.to_owned(),
        error,
    })
}

fn bind_certificate_name(
    directory: &Path,
    name: &str,
    owner: fs_ops::ManagedCertificateOwner,
    fd: Option<&fs_ops::CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    let destination = directory.join(crate::acme_names::NAME_FILE);
    if !crate::acme_names::check_binding(directory, Some(name)).map_err(|error| {
        AcmeCertificateInstallError::Io {
            path: destination.clone(),
            error,
        }
    })? {
        let temporary = directory.join(".fluxheim-name.tmp");
        cleanup_backup(directory, &temporary, fd)?;
        let file = write_new_file(directory, &temporary, name.as_bytes(), 0o600, owner, fd)?;
        fs_ops::publish_certificate_file(file, directory, &temporary, &destination, fd)?;
        sync_directory(directory, fd)?;
    }
    Ok(())
}

pub(super) fn install_certificate_files(
    paths: &AcmeCertificatePaths,
    managed_name: Option<&str>,
    fullchain_pem: &[u8],
    private_key_pem: &[u8],
    ownership: ManagedCertificateOwnership,
    publication: Publication<'_>,
) -> Result<(), AcmeCertificateInstallError> {
    let directory = certificate_directory(paths)?;
    reject_legacy_certificate(&directory)?;
    ensure_safe_directory(&directory, &ownership)?;
    let owner = ownership.file_owner();
    let mut lock = InstallLock::acquire(&directory)?;
    #[cfg(unix)]
    let directory_fd = open_safe_certificate_directory(&directory)?;
    #[cfg(unix)]
    let directory_fd = Some(&directory_fd);
    #[cfg(not(unix))]
    let directory_fd: Option<&CertificateDirectoryFd> = None;
    if let Some(name) = managed_name {
        bind_certificate_name(&directory, name, owner, directory_fd)?;
    }
    recover_interrupted_revocation(&directory, paths, directory_fd)?;
    recover_interrupted_install(&mut lock, &directory, paths, owner, directory_fd)?;
    if let Some(id) = publication.order_id {
        issuance::check_current(&directory, id)?;
    }

    let transaction = unique_transaction_id().map_err(|error| AcmeCertificateInstallError::Io {
        path: directory.clone(),
        error,
    })?;
    let cert_tmp = directory.join(format!(".fullchain.{transaction}.tmp"));
    let key_tmp = directory.join(format!(".privkey.{transaction}.tmp"));
    let cert_backup = directory.join(".fullchain.pem.previous");
    let key_backup = directory.join(".privkey.pem.previous");
    let mut journal_started = false;

    let result = (|| {
        backup::ensure_backup_slot_is_empty(&directory, &cert_backup, directory_fd)?;
        backup::ensure_backup_slot_is_empty(&directory, &key_backup, directory_fd)?;
        ensure_safe_destination(&paths.cert_path)?;
        ensure_safe_destination(&paths.key_path)?;
        begin_certificate_install(&directory, &transaction, false, false, owner, directory_fd)?;
        journal_started = true;
        let certificate = write_new_file(
            &directory,
            &cert_tmp,
            fullchain_pem,
            0o644,
            owner,
            directory_fd,
        )?;
        let key = write_new_file(
            &directory,
            &key_tmp,
            private_key_pem,
            0o600,
            owner,
            directory_fd,
        )?;
        let cert_backed_up =
            backup_existing_file(&directory, &paths.cert_path, &cert_backup, directory_fd)?;
        let key_backed_up =
            backup_existing_file(&directory, &paths.key_path, &key_backup, directory_fd)?;
        fs_ops::sync_directory(&directory, directory_fd)?;
        update_certificate_install_phase(
            &directory,
            &transaction,
            cert_backed_up,
            key_backed_up,
            CertificateInstallPhase::Publishing,
            owner,
            directory_fd,
        )?;
        fs_ops::publish_certificate_file(
            certificate,
            &directory,
            &cert_tmp,
            &paths.cert_path,
            directory_fd,
        )?;
        fs_ops::publish_certificate_file(key, &directory, &key_tmp, &paths.key_path, directory_fd)?;
        fs_ops::sync_directory(&directory, directory_fd)?;
        let published = if publication.reload {
            CertificateInstallPhase::PublishedReload
        } else {
            CertificateInstallPhase::Published
        };
        update_certificate_install_phase(
            &directory,
            &transaction,
            cert_backed_up,
            key_backed_up,
            published,
            owner,
            directory_fd,
        )?;
        lock.record(&directory, &transaction, published, owner, directory_fd)
            .and_then(|()| cleanup_backup(&directory, &cert_backup, directory_fd))
            .and_then(|()| backup::retire_published_key(&key_backup, directory_fd))
            .and_then(|()| sync_directory(&directory, directory_fd))
            .and_then(|()| complete_certificate_install(&directory, directory_fd))
            .map_err(|_| AcmeCertificateInstallError::PublishedCleanupPending)?;
        Ok(())
    })();

    if result.is_err() {
        let recovery = if journal_started {
            recover_interrupted_install(&mut lock, &directory, paths, owner, directory_fd)
        } else {
            cleanup_backup(&directory, &cert_tmp, directory_fd)
                .and_then(|()| backup::retire_published_key(&key_tmp, directory_fd))
        };
        if let Err(error) = recovery {
            log_acme_certificate_recovery_error(
                "recovering interrupted certificate transaction",
                &directory,
                &error,
            );
        }
    }

    result
}

fn log_acme_certificate_recovery_error(_action: &str, _path: &Path, _error: &dyn fmt::Display) {
    log::error!(
        target: "fluxheim::security",
        "ACME certificate install recovery failed; operator intervention may be required"
    );
}
