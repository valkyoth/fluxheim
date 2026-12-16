use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketType};
use std::ffi::OsStr;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::Path;

const BACKLOG: i32 = 128;
const LEAF: &str = "s";

impl crate::AdminOpsSocketPlan {
    pub fn bind(&self) -> io::Result<UnixListener> {
        replace_listener(self.path(), self.mode_bits())
    }
}

pub fn replace_private_unix_listener(path: &Path) -> io::Result<UnixListener> {
    replace_listener(path, 0o600)
}

fn replace_listener(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if mode & 0o600 != 0o600 || mode & !0o770 != 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    SocketAddrUnix::new(path)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = fluxheim_config::fs_trust::open_listener_directory(parent)?;
    let stage = Stage::new(directory.as_fd())?;
    let listener = stage.prepare(parent, mode)?;
    stage.publish(name, path)?;
    Ok(listener)
}

// bind(2) derives mode from the process-wide umask. Never change that mask:
// another worker may be creating a file or directory at the same time. Bind
// behind a private directory, check the exact mode, then publish the inode.
struct Stage<'a> {
    parent: BorrowedFd<'a>,
    name: String,
    directory: OwnedFd,
}

impl<'a> Stage<'a> {
    fn new(parent: BorrowedFd<'a>) -> io::Result<Self> {
        let nonce =
            getrandom::u32().map_err(|_| io::Error::other("socket staging name unavailable"))?;
        let name = format!(".{nonce:08x}");
        fs::mkdirat(parent, &name, Mode::RWXU)?;
        let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC;
        let directory = match fs::openat(parent, &name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(error) => {
                let _ = fs::unlinkat(parent, &name, AtFlags::REMOVEDIR);
                return Err(error.into());
            }
        };
        let stage = Self {
            parent,
            name,
            directory,
        };
        let stat = fs::fstat(&stage.directory)?;
        if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stage)
    }

    fn prepare(&self, parent: &Path, mode: u32) -> io::Result<UnixListener> {
        let address = SocketAddrUnix::new(parent.join(&self.name).join(LEAF))?;
        let socket = net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        net::bind(&socket, &address)?;
        let stat = self.socket_stat()?;
        // The freshly created directory is pinned and only the service can
        // access its contents. Never chmod the public or a pre-existing path.
        let mode = Mode::from_raw_mode(mode as _);
        fs::chmodat(&self.directory, LEAF, mode, AtFlags::empty())?;
        let current = self.socket_stat()?;
        if current.st_mode & 0o7777 != mode.bits()
            || current.st_ino != stat.st_ino
            || current.st_dev != stat.st_dev
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "incorrect Unix listener identity or mode",
            ));
        }
        net::listen(&socket, BACKLOG)?;
        let listener = UnixListener::from(socket);
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    fn socket_stat(&self) -> io::Result<fs::Stat> {
        let stat = fs::statat(&self.directory, LEAF, AtFlags::SYMLINK_NOFOLLOW)?;
        if !FileType::from_raw_mode(stat.st_mode).is_socket()
            || stat.st_uid != rustix::process::geteuid().as_raw()
            || stat.st_nlink != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stat)
    }

    fn publish(&self, name: &OsStr, path: &Path) -> io::Result<()> {
        match fs::statat(self.parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat)
                if FileType::from_raw_mode(stat.st_mode).is_socket()
                    && stat.st_uid == rustix::process::geteuid().as_raw() =>
            {
                // Serialize stale-name reclamation by cooperating publishers.
                // The lock is released when the pinned directory is dropped.
                lock_for_reclaim(self.parent, || {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                })?;
                let probe =
                    socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
                probe.set_nonblocking(true)?;
                if !matches!(probe.connect(&socket2::SockAddr::unix(path)?),
                    Err(err) if err.kind() == io::ErrorKind::ConnectionRefused)
                {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                let current = fs::statat(self.parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
                if current.st_dev != stat.st_dev || current.st_ino != stat.st_ino {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                fs::unlinkat(self.parent, name, AtFlags::empty())?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Unix listener path is not a service-owned socket",
                ));
            }
            Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        fs::renameat_with(
            &self.directory,
            LEAF,
            self.parent,
            name,
            fs::RenameFlags::NOREPLACE,
        )?;
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        fs::linkat(&self.directory, LEAF, self.parent, name, AtFlags::empty())?;
        Ok(())
    }
}

fn lock_for_reclaim(parent: BorrowedFd<'_>, mut pause: impl FnMut()) -> io::Result<()> {
    // Independent stale sockets can share a directory during startup.
    let mut retries = 4;
    loop {
        match fs::flock(parent, fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::AGAIN) if retries > 0 => {
                retries -= 1;
                pause();
            }
            Err(_) => return Err(io::ErrorKind::AddrInUse.into()),
        }
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        let _ = fs::unlinkat(&self.directory, LEAF, AtFlags::empty());
        let _ = fs::unlinkat(self.parent, &self.name, AtFlags::REMOVEDIR);
    }
}

#[cfg(test)]
#[test]
fn private_stage_does_not_change_concurrent_creation_or_overwrite_a_new_file() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let root = tempfile::tempdir_in(".").unwrap();
    let fd = fluxheim_config::fs_trust::open_listener_directory(root.path()).unwrap();
    let dest = root.path().join("ops");
    {
        let stage = Stage::new(fd.as_fd()).unwrap();
        let _listener = stage.prepare(root.path(), 0o660).unwrap();
        assert!(!dest.exists());
        assert_eq!(fs::fstat(&stage.directory).unwrap().st_mode & 0o777, 0o700);
        assert_eq!(stage.socket_stat().unwrap().st_mode & 0o777, 0o660);
        std::thread::scope(|s| {
            s.spawn(|| {
                let path = root.path().join("parallel");
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .unwrap();
                assert_eq!(
                    std::fs::metadata(path).unwrap().permissions().mode() & 0o700,
                    0o700
                );
                std::fs::write(&dest, b"keep").unwrap();
            });
        });
        assert_eq!(
            stage.publish(OsStr::new("ops"), &dest).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }
    assert_eq!(std::fs::read(dest).unwrap(), b"keep");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
}

#[cfg(test)]
#[test]
fn reclaim_retries_brief_contention_but_never_waits_indefinitely() {
    let root = tempfile::tempdir_in(".").unwrap();
    let holder = fluxheim_config::fs_trust::open_listener_directory(root.path()).unwrap();
    let other = fluxheim_config::fs_trust::open_listener_directory(root.path()).unwrap();
    fs::flock(&holder, fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let mut pauses = 0;
    let error = lock_for_reclaim(other.as_fd(), || pauses += 1).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert_eq!(pauses, 4);
    lock_for_reclaim(other.as_fd(), || {
        fs::flock(&holder, fs::FlockOperation::Unlock).unwrap();
    })
    .unwrap();
    assert_eq!(
        fs::flock(&holder, fs::FlockOperation::NonBlockingLockExclusive),
        Err(rustix::io::Errno::AGAIN)
    );
}

#[cfg(test)]
#[test]
fn live_listener_is_retained_and_closed_listener_can_be_reclaimed() {
    let root = tempfile::tempdir_in(".").unwrap();
    let path = root.path().join("ops");
    let first = replace_private_unix_listener(&path).unwrap();
    assert_eq!(
        replace_private_unix_listener(&path).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    first.accept().unwrap(); // control probe
    let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    first.accept().unwrap();
    drop(first);
    let next = replace_private_unix_listener(&path).unwrap();
    let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    next.accept().unwrap();
}
