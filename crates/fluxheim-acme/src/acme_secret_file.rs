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

/// Caller syncs the directory before clearing any recovery record.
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
        let flags = OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let mut file = File::from(openat(dir, name, flags, Mode::empty())?);
        let stat = fstat(&file)?;
        if stat.st_uid != fstat(dir)?.st_uid && stat.st_uid != rustix::process::geteuid().as_raw() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        wipe(&mut file, limit)?;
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
        let mut file = fluxheim_config::fs_trust::open_confidential_file_for_removal(path, true)?;
        wipe(&mut file, limit)?;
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
    fn multiply_linked_file_is_not_modified() {
        let path = fluxheim_common::test_support::unique_temp_path("acme-secret-linked");
        let link = path.with_extension("link");
        std::fs::write(&path, b"private fixture").unwrap();
        std::fs::hard_link(&path, &link).unwrap();
        assert_eq!(
            remove(&path, 64, None).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(&link).unwrap(), b"private fixture");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&link).unwrap();
    }
}
