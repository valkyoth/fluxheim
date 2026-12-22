//! Bounded best-effort overwrite, followed by removal under the caller's mutation lock.
use std::{
    fs::File,
    io::{self, Seek, Write},
    path::Path,
};

#[cfg(unix)]
type Directory = rustix::fd::OwnedFd;
#[cfg(not(unix))]
type Directory = ();

pub(super) fn wipe(file: &mut File, limit: u64) -> io::Result<()> {
    let metadata = file.metadata()?;
    let mut remaining = metadata.len();
    if !metadata.is_file() || remaining > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.rewind()?;
    let zeros = [0_u8; 4096];
    while remaining != 0 {
        let length = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..length])?;
        remaining -= length as u64;
    }
    file.sync_all()?;
    file.set_len(0)?;
    file.sync_all()
}

fn warn_linked() {
    log::warn!(target: "fluxheim::security",
        "retired ACME key has other hard links; removing only the managed name, other copies remain");
}

fn wipe_retired(file: &mut File, limit: u64) {
    if let Err(error) = wipe(file, limit) {
        log::warn!(target: "fluxheim::security",
            "could not overwrite retired ACME secret ({:?}); removing the managed name", error.kind());
    }
}

/// Only for irrevocably retired names. Caller syncs the directory before
/// clearing any recovery record. Never overwrite another link's bytes.
pub(super) fn remove(path: &Path, limit: u64, directory: Option<&Directory>) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, fstat, openat, statat, unlinkat};
        let owned;
        let dir = match directory {
            Some(dir) => dir,
            None => {
                owned = crate::acme_directory::open_directory_no_symlinks(
                    path.parent().ok_or(io::ErrorKind::InvalidInput)?,
                )?;
                &owned
            }
        };
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let flags = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        // A retired key may be read-only. Pin and validate that file too,
        // but never change its permissions just to attempt an overwrite.
        let (opened, writable) = match openat(dir, name, flags | OFlags::WRONLY, Mode::empty()) {
            Ok(fd) => (fd, true),
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::NOSPC) => (
                openat(dir, name, flags | OFlags::RDONLY, Mode::empty())?,
                false,
            ),
            Err(error) => return Err(error.into()),
        };
        let mut file = File::from(opened);
        let stat = fstat(&file)?;
        if stat.st_uid != fstat(dir)?.st_uid && stat.st_uid != rustix::process::geteuid().as_raw() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if stat.st_nlink != 1 {
            warn_linked();
        } else if writable {
            wipe_retired(&mut file, limit);
        } else {
            log::warn!(target: "fluxheim::security",
                "retired ACME secret could not be opened for overwrite; removing only the managed name");
        }
        let current = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if (stat.st_dev, stat.st_ino) != (current.st_dev, current.st_ino) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        unlinkat(dir, name, AtFlags::empty())?;
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = directory;
        let mut file =
            match fluxheim_config::fs_trust::open_confidential_file_for_removal(path, true) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    let linked = fluxheim_windows_security::open_regular_file_for_mutation(path)?;
                    if fluxheim_windows_security::regular_file_has_single_link(&linked)? {
                        return Err(error);
                    }
                    warn_linked();
                    return fluxheim_windows_security::remove_open_regular_file(&linked);
                }
                Err(error) => return Err(error),
            };
        wipe_retired(&mut file, limit);
        fluxheim_windows_security::remove_open_regular_file(&file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, limit, directory);
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn removal_sanitizes_open_file_before_unlink() {
        let path = fluxheim_common::test_support::unique_temp_path("acme-secret-remove");
        std::fs::write(&path, b"private fixture").unwrap();
        let witness = File::open(&path).unwrap();
        remove(&path, 64, None).unwrap();
        assert!(!path.exists());
        assert_eq!(witness.metadata().unwrap().len(), 0);
    }

    #[test]
    fn retired_name_is_unlinked_even_when_overwrite_limit_is_exceeded() {
        let path = fluxheim_common::test_support::unique_temp_path("acme-secret-wipe-limit");
        std::fs::write(&path, b"fixture").unwrap();
        let witness = File::open(&path).unwrap();
        remove(&path, 1, None).unwrap();
        assert!(!path.exists());
        assert_eq!(witness.metadata().unwrap().len(), 7);
    }

    #[test]
    fn read_only_retired_link_does_not_block_replacement() {
        use std::os::unix::fs::PermissionsExt;
        let path = fluxheim_common::test_support::unique_temp_path("acme-readonly-link");
        let backup = path.with_extension("backup");
        std::fs::write(&path, b"fixture").unwrap();
        std::fs::hard_link(&path, &backup).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        remove(&path, 64, None).unwrap();
        assert!(!path.exists());
        assert_eq!(std::fs::read(&backup).unwrap(), b"fixture");
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o400
        );
        std::fs::remove_file(backup).unwrap();
    }

    #[test]
    fn multiply_linked_file_is_not_modified() {
        let path = fluxheim_common::test_support::unique_temp_path("acme-secret-linked");
        let link = path.with_extension("link");
        std::fs::write(&path, b"private fixture").unwrap();
        std::fs::hard_link(&path, &link).unwrap();
        assert_eq!(
            wipe(&mut File::options().write(true).open(&path).unwrap(), 64)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        remove(&path, 64, None).unwrap();
        assert!(!path.exists());
        assert_eq!(std::fs::read(&link).unwrap(), b"private fixture");
        std::fs::remove_file(&link).unwrap();
    }
}
