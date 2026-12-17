use super::*;
use fs_ops::{CertificateDirectoryFd, ManagedCertificateOwner, sync_directory};

const GENERATION: &str = ".reload-generation";

#[cfg(feature = "acme-client")]
static INSTALLED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Wake-up hint only. Check durable generations on startup and periodically
/// as well: other processes cannot send this notification.
#[cfg(feature = "acme-client")]
pub async fn certificate_install_notification() {
    INSTALLED.notified().await;
}

// Called with the mutation lock held, after the published journal is durable.
// Recovery repeats this operation before removing that journal.
pub(super) fn record(
    directory: &Path,
    transaction: &str,
    phase: CertificateInstallPhase,
    owner: ManagedCertificateOwner,
    directory_fd: Option<&CertificateDirectoryFd>,
) -> Result<(), AcmeCertificateInstallError> {
    let destination = directory.join(GENERATION);
    if phase == CertificateInstallPhase::PublishedReload {
        let temporary = directory.join(".reload-generation.tmp");
        cleanup_backup(directory, &temporary, directory_fd)?;
        ensure_safe_destination(&destination)?;
        write_new_file(
            directory,
            &temporary,
            transaction.as_bytes(),
            0o600,
            owner,
            directory_fd,
        )?;
        rename_certificate_file(directory, &temporary, &destination, directory_fd)?;
        sync_directory(directory, directory_fd)?;
        #[cfg(feature = "acme-client")]
        INSTALLED.notify_one();
    } else {
        // A later install-only pair supersedes any previous activation intent.
        cleanup_backup(directory, &destination, directory_fd)?;
        sync_directory(directory, directory_fd)?;
    }
    Ok(())
}

/// Read the latest automatic activation request for a managed pair.
/// This performs blocking filesystem work. Compare per listener and only
/// acknowledge the observed generation after a successful reload.
#[cfg(feature = "acme-client")]
pub fn certificate_reload_generation(paths: &AcmeCertificatePaths) -> io::Result<Option<[u8; 32]>> {
    let directory = certificate_directory(paths).map_err(io::Error::other)?;
    let _lease = match lock_managed_certificate_pair(&paths.cert_path, &paths.key_path) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if let Some(id) = recovery::journal_generation(&directory).map_err(io::Error::other)? {
        return id
            .as_bytes()
            .try_into()
            .map(Some)
            .map_err(|_| io::ErrorKind::InvalidData.into());
    }
    let mut file = match fluxheim_config::fs_trust::open_regular_file(&directory.join(GENERATION)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut id = [0; 32];
    file.read_exact(&mut id)?;
    if !id.iter().all(u8::is_ascii_hexdigit) || file.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(id))
}
