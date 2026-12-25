use std::fs::File;
use std::io;
use std::path::Path;

const ACME_MUTATION_LOCK_FILE: &str = ".fluxheim-acme.lock";

#[cfg(unix)]
fn open_mutation_lock(directory: &Path) -> io::Result<rustix::fd::OwnedFd> {
    let directory = crate::acme_directory::open_directory_no_symlinks(directory)?;
    let flags = rustix::fs::OFlags::RDWR
        | rustix::fs::OFlags::NONBLOCK
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    // Separate creation from opening an existing lock: concurrent O_CREAT
    // opens can return ENOENT on macOS even though the parent remains pinned.
    match rustix::fs::openat(
        &directory,
        ACME_MUTATION_LOCK_FILE,
        flags | rustix::fs::OFlags::CREATE | rustix::fs::OFlags::EXCL,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    ) {
        Ok(lock) => Ok(lock),
        Err(rustix::io::Errno::EXIST) => rustix::fs::openat(
            &directory,
            ACME_MUTATION_LOCK_FILE,
            flags,
            rustix::fs::Mode::empty(),
        )
        .map_err(Into::into),
        Err(error) => Err(error.into()),
    }
}

pub(crate) struct AcmeMutationLock {
    file: File,
}

pub struct AcmeCertificateReadLock {
    file: File,
}

pub fn lock_managed_certificate_pair(
    certificate: &Path,
    private_key: &Path,
) -> io::Result<AcmeCertificateReadLock> {
    let directory = certificate.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "certificate path has no parent",
        )
    })?;
    if private_key.parent() != Some(directory) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed certificate and key do not share a directory",
        ));
    }
    AcmeCertificateReadLock::acquire(directory)
}

const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

fn wait_for_lock<T>(
    timeout: std::time::Duration,
    mut attempt: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    let start = std::time::Instant::now();
    loop {
        if let Some(lock) = attempt()? {
            return Ok(lock);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ACME file lock deadline exceeded",
            ));
        }
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(25)));
    }
}

fn open_lock_file(directory: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        let file = File::from(open_mutation_lock(directory)?);
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(file)
    }
    #[cfg(windows)]
    {
        fluxheim_config::fs_trust::open_or_create_confidential_file(
            &directory.join(ACME_MUTATION_LOCK_FILE),
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(ACME_MUTATION_LOCK_FILE))
    }
}

#[cfg(any(windows, test))]
fn windows_lock_open(result: io::Result<File>) -> io::Result<Option<File>> {
    // Confidential creation holds an exclusive handle until ACL validation
    // finishes. A concurrent opener can contend before reaching try_lock.
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match result {
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        other => other.map(Some),
    }
}

fn try_open_lock_file(directory: &Path) -> io::Result<Option<File>> {
    #[cfg(windows)]
    return windows_lock_open(open_lock_file(directory));
    #[cfg(not(windows))]
    open_lock_file(directory).map(Some)
}

fn acquire_lock_file(
    timeout: std::time::Duration,
    shared: bool,
    mut open: impl FnMut() -> io::Result<Option<File>>,
) -> io::Result<File> {
    // Opening and locking share a single deadline. Once opened, keep the
    // validated handle pinned across all subsequent lock attempts.
    let mut file = None;
    wait_for_lock(timeout, || {
        if file.is_none() {
            file = open()?;
        }
        if let Some(handle) = &file
            && try_lock(handle, shared)?.is_some()
        {
            return Ok(file.take());
        }
        Ok(None)
    })
}

fn try_lock(file: &File, shared: bool) -> io::Result<Option<()>> {
    let result = if shared {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    match result {
        Ok(()) => Ok(Some(())),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

impl AcmeCertificateReadLock {
    fn acquire(directory: &Path) -> io::Result<Self> {
        let file = acquire_lock_file(LOCK_WAIT, true, || try_open_lock_file(directory))?;
        crate::acme_names::check_binding(directory, None)?;
        Ok(Self { file })
    }
}

impl Drop for AcmeCertificateReadLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl AcmeMutationLock {
    pub(crate) fn acquire(directory: &Path) -> io::Result<Self> {
        let file = acquire_lock_file(LOCK_WAIT, false, || try_open_lock_file(directory))?;
        crate::acme_names::check_binding(directory, None)?;
        Ok(Self { file })
    }

    pub(crate) fn try_acquire(directory: &Path) -> io::Result<Option<Self>> {
        let Some(file) = try_open_lock_file(directory)? else {
            return Ok(None);
        };
        if try_lock(&file, false)?.is_none() {
            return Ok(None);
        }
        crate::acme_names::check_binding(directory, None)?;
        Ok(Some(Self { file }))
    }
}

impl Drop for AcmeMutationLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub(crate) fn unique_transaction_id() -> io::Result<String> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let mut id = String::with_capacity(random.len() * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in random {
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_sharing_conflicts_retry_within_lock_deadline_only() {
        let dir = fluxheim_common::test_support::unique_temp_path("acme-open-contention");
        std::fs::create_dir_all(&dir).unwrap();
        let busy = || windows_lock_open(Err(io::Error::from_raw_os_error(32)));
        for shared in [true, false] {
            let mut attempts = 0;
            let file = acquire_lock_file(LOCK_WAIT, shared, || {
                attempts += 1;
                if attempts == 1 {
                    busy()
                } else {
                    windows_lock_open(open_lock_file(&dir))
                }
            })
            .unwrap();
            assert_eq!(attempts, 2);
            assert!(AcmeMutationLock::try_acquire(&dir).unwrap().is_none());
            drop(file);
            let timeout = std::time::Duration::ZERO;
            assert_eq!(
                acquire_lock_file(timeout, shared, busy).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            let denied = acquire_lock_file(timeout, shared, || {
                windows_lock_open(Err(io::Error::from_raw_os_error(5)))
            })
            .unwrap_err();
            assert_eq!(denied.raw_os_error(), Some(5));
        }
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_windows_creation_handle_reports_contention_before_locking() {
        let dir = fluxheim_common::test_support::unique_temp_path("acme-create-sharing");
        fluxheim_config::fs_trust::create_private_directory_all(&dir).unwrap();
        let creator =
            fluxheim_config::fs_trust::create_confidential_file(&dir.join(ACME_MUTATION_LOCK_FILE))
                .unwrap();
        assert!(AcmeMutationLock::try_acquire(&dir).unwrap().is_none());
        drop(creator);
        assert!(AcmeMutationLock::try_acquire(&dir).unwrap().is_some());
    }

    #[test]
    fn contended_read_and_write_locks_time_out_and_recover() {
        let dir = fluxheim_common::test_support::unique_temp_path("acme-lock-deadline");
        std::fs::create_dir_all(&dir).unwrap();
        let held = AcmeMutationLock::acquire(&dir).unwrap();
        let file = open_lock_file(&dir).unwrap();
        for shared in [false, true] {
            let error = wait_for_lock(std::time::Duration::from_millis(35), || {
                try_lock(&file, shared)
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        drop(held);
        assert!(AcmeMutationLock::try_acquire(&dir).unwrap().is_some());
        assert!(AcmeCertificateReadLock::acquire(&dir).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_lock_creation_keeps_one_inode() {
        let root = fluxheim_common::test_support::unique_temp_path("acme-lock-creation");
        std::fs::create_dir_all(&root).unwrap();
        for round in 0..32 {
            let directory = root.join(round.to_string());
            std::fs::create_dir(&directory).unwrap();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    let directory = directory.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        open_mutation_lock(&directory)
                    })
                })
                .collect();
            let results: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
            let locks: Vec<_> = results
                .into_iter()
                .map(|result| result.unwrap().unwrap())
                .collect();
            let expected = rustix::fs::fstat(&locks[0]).unwrap();
            for lock in &locks {
                let actual = rustix::fs::fstat(lock).unwrap();
                assert_eq!(
                    (actual.st_dev, actual.st_ino),
                    (expected.st_dev, expected.st_ino)
                );
                assert_eq!(actual.st_mode & 0o777, 0o600);
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lock_creation_preserves_existing_file_and_rejects_symlinks() {
        let directory = fluxheim_common::test_support::unique_temp_path("acme-lock-link");
        std::fs::create_dir_all(&directory).unwrap();
        let lock_path = directory.join(ACME_MUTATION_LOCK_FILE);
        let target = directory.join("target");
        std::fs::write(&lock_path, b"existing lock").unwrap();
        drop(open_mutation_lock(&directory).unwrap());
        assert_eq!(std::fs::read(&lock_path).unwrap(), b"existing lock");
        std::fs::rename(&lock_path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &lock_path).unwrap();
        assert!(AcmeMutationLock::acquire(&directory).is_err());
        assert!(AcmeMutationLock::try_acquire(&directory).is_err());
        assert!(AcmeCertificateReadLock::acquire(&directory).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"existing lock");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn certificate_read_lease_blocks_a_writer() {
        let directory =
            fluxheim_common::test_support::unique_temp_path("acme-certificate-read-lock");
        std::fs::create_dir_all(&directory).unwrap();
        let certificate = directory.join("fullchain.pem");
        let key = directory.join("privkey.pem");
        let read_lock = lock_managed_certificate_pair(&certificate, &key).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let writer_directory = directory.clone();
        let writer = std::thread::spawn(move || {
            let _lock = AcmeMutationLock::acquire(&writer_directory).unwrap();
            sender.send(()).unwrap();
        });

        assert!(
            receiver
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err()
        );
        drop(read_lock);
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        writer.join().unwrap();
    }

    #[test]
    fn nonblocking_mutation_lock_reports_contention() {
        let directory = fluxheim_common::test_support::unique_temp_path("acme-try-lock");
        std::fs::create_dir_all(&directory).unwrap();
        let lock = AcmeMutationLock::acquire(&directory).unwrap();

        assert!(AcmeMutationLock::try_acquire(&directory).unwrap().is_none());
        drop(lock);
        assert!(AcmeMutationLock::try_acquire(&directory).unwrap().is_some());
    }
}
