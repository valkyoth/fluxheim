use super::*;
use fs_ops::{CertificateDirectoryFd, ManagedCertificateOwner, sync_directory};

const GENERATION: &str = ".reload-generation";

#[cfg(feature = "acme-client")]
static INSTALLED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Wake-up hint only. Check durable generations on startup and periodically
/// as well: other processes cannot send this notification. Use
/// [certificate_reload_generation_async] to read a pair on Tokio.
#[cfg(feature = "acme-client")]
pub async fn certificate_install_notification() {
    INSTALLED.notified().await;
}

// Fields drop in declaration order: release the file lock before waking
// readers, including on early returns during journal recovery or cleanup.
pub(super) struct InstallLock {
    _lock: AcmeMutationLock,
    #[cfg(feature = "acme-client")]
    wake: WakeAfterUnlock,
}

#[cfg(feature = "acme-client")]
#[derive(Default)]
struct WakeAfterUnlock {
    pending: Option<&'static tokio::sync::Notify>,
}

#[cfg(feature = "acme-client")]
impl Drop for WakeAfterUnlock {
    fn drop(&mut self) {
        if let Some(signal) = self.pending {
            signal.notify_one();
        }
    }
}

impl InstallLock {
    pub(super) fn acquire(directory: &Path) -> Result<Self, AcmeCertificateInstallError> {
        let lock = AcmeMutationLock::acquire(directory).map_err(|error| {
            AcmeCertificateInstallError::Io {
                path: directory.join(".fluxheim-acme.lock"),
                error,
            }
        })?;
        Ok(Self {
            _lock: lock,
            #[cfg(feature = "acme-client")]
            wake: WakeAfterUnlock::default(),
        })
    }

    // Recovery repeats this operation before removing the published journal.
    pub(super) fn record(
        &mut self,
        directory: &Path,
        transaction: &str,
        phase: CertificateInstallPhase,
        owner: ManagedCertificateOwner,
        directory_fd: Option<&CertificateDirectoryFd>,
    ) -> Result<(), AcmeCertificateInstallError> {
        // The published install journal makes this cleanup replayable after a crash.
        issuance::clear(directory, directory_fd)?;
        let destination = directory.join(GENERATION);
        if phase == CertificateInstallPhase::PublishedReload {
            let temporary = directory.join(".reload-generation.tmp");
            cleanup_backup(directory, &temporary, directory_fd)?;
            ensure_safe_destination(&destination)?;
            let file = write_new_file(
                directory,
                &temporary,
                transaction.as_bytes(),
                0o600,
                owner,
                directory_fd,
            )?;
            fs_ops::publish_certificate_file(
                file,
                directory,
                &temporary,
                &destination,
                directory_fd,
            )?;
            sync_directory(directory, directory_fd)?;
        } else {
            // A later install-only pair supersedes any previous activation intent.
            cleanup_backup(directory, &destination, directory_fd)?;
            sync_directory(directory, directory_fd)?;
        }
        #[cfg(feature = "acme-client")]
        {
            self.wake.pending =
                (phase == CertificateInstallPhase::PublishedReload).then_some(&INSTALLED);
        }
        Ok(())
    }
}

/// Read the latest automatic activation request for a managed pair.
/// File locking, journal verification and all filesystem reads run on a
/// blocking worker. Only acknowledge the result after a successful reload.
#[cfg(feature = "acme-client")]
pub async fn certificate_reload_generation_async(
    paths: &AcmeCertificatePaths,
) -> io::Result<Option<[u8; 32]>> {
    let paths = paths.clone();
    tokio::task::spawn_blocking(move || certificate_reload_generation_blocking(&paths))
        .await
        .map_err(io::Error::other)?
}

/// For synchronous callers or a batch already running on a blocking worker.
/// Tokio tasks should use [certificate_reload_generation_async] instead.
#[cfg(feature = "acme-client")]
pub fn certificate_reload_generation_blocking(
    paths: &AcmeCertificatePaths,
) -> io::Result<Option<[u8; 32]>> {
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
    if !id.iter().all(u8::is_ascii_hexdigit) || file.read(&mut [0_u8; 1])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(id))
}

#[cfg(all(test, feature = "acme-client"))]
#[test]
fn generation_marker_rejects_even_one_trailing_byte() {
    let storage = fluxheim_common::test_support::unique_temp_path("acme-marker-size");
    let paths = crate::managed_certificate_paths(&storage, "example");
    let dir = paths.cert_path.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(GENERATION), [b'a'; 32]).unwrap();
    assert_eq!(
        certificate_reload_generation_blocking(&paths).unwrap(),
        Some([b'a'; 32])
    );
    std::fs::write(dir.join(GENERATION), [b'a'; 33]).unwrap();
    assert_eq!(
        certificate_reload_generation_blocking(&paths)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    std::fs::remove_dir_all(storage).unwrap();
}

#[cfg(all(test, feature = "acme-client"))]
#[test]
fn install_wakes_readers_only_after_releasing_the_mutation_lock() {
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};

    struct CheckUnlocked(PathBuf);
    impl Wake for CheckUnlocked {
        fn wake(self: Arc<Self>) {
            assert!(AcmeMutationLock::try_acquire(&self.0).unwrap().is_some());
        }
    }

    // Use an isolated signal so other concurrent installations cannot wake
    // this waiter. Its waker runs synchronously inside notify_one().
    static SIGNAL: tokio::sync::Notify = tokio::sync::Notify::const_new();
    let dir = fluxheim_common::test_support::unique_temp_path("activation-wakeup");
    fs::create_dir_all(&dir).unwrap();
    let waker = Waker::from(Arc::new(CheckUnlocked(dir.clone())));
    let mut context = Context::from_waker(&waker);
    let mut waiter = std::pin::pin!(SIGNAL.notified());
    let owner = managed_certificate_ownership(&dir).unwrap().file_owner();
    #[cfg(unix)]
    let fd = open_safe_certificate_directory(&dir).unwrap();
    #[cfg(unix)]
    let fd = Some(&fd);
    #[cfg(not(unix))]
    let fd = None;
    let mut lock = InstallLock::acquire(&dir).unwrap();
    lock.record(
        &dir,
        "0123456789abcdef0123456789abcdef",
        CertificateInstallPhase::PublishedReload,
        owner,
        fd,
    )
    .unwrap();
    assert!(lock.wake.pending.replace(&SIGNAL).is_some());
    assert!(waiter.as_mut().poll(&mut context).is_pending());
    drop(lock);
    assert!(waiter.as_mut().poll(&mut context).is_ready());
    fs::remove_dir_all(dir).unwrap();
}
