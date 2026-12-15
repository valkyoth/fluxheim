//! PID publication and control socket ownership. The lock file is never
//! unlinked: changing its identity could admit two owners simultaneously.
use fluxheim_config::{ServerProcessConfig, fs_trust};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

fn private_parent(path: &Path) -> io::Result<()> {
    fs_trust::check_process_directory(path.parent().ok_or(io::ErrorKind::InvalidInput)?)
}

fn identity(file: &File) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        if !fluxheim_windows_security::regular_file_has_single_link(file)?
            || fs_trust::opened_file_has_insecure_confidential_permissions(file)?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fluxheim_windows_security::file_identity(file)
    }
}

fn open(path: &Path, new: bool) -> io::Result<File> {
    private_parent(path)?;
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let mut flags =
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if new {
            flags |= OFlags::EXCL;
        }
        File::from(rustix::fs::open(path, flags, Mode::RUSR | Mode::WUSR)?)
    };
    #[cfg(windows)]
    let file = if new {
        fs_trust::create_regular_file(path, true)?
    } else {
        fs_trust::open_or_create_regular_file(path)?
    };
    identity(&file)?;
    Ok(file)
}

pub(super) fn acquire_lock(path: &Path) -> io::Result<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".fluxheim.lock");
    let file = open(Path::new(&name), false)?;
    file.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => io::Error::other("process control path is already in use"),
        fs::TryLockError::Error(error) => error,
    })?;
    Ok(file)
}

fn marker(id: (u64, u64), contents: &str) -> String {
    format!("fluxheim-pid-v1 {} {} {contents}", id.0, id.1)
}

fn read_record(file: &mut File) -> io::Result<String> {
    let mut data = String::new();
    file.take(81).read_to_string(&mut data)?;
    if data.len() > 80 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

fn previous_pid(path: &Path) -> io::Result<String> {
    private_parent(path)?;
    let mut file = fs_trust::open_confidential_file(path)?;
    let id = identity(&file)?;
    let data = read_record(&mut file)?;
    let value = data
        .trim_end_matches('\n')
        .parse::<u32>()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    if value == 0 || data != format!("{value}\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(marker(id, &data))
}

pub(super) struct PidFile {
    path: PathBuf,
    lock: File,
    owned: String,
}

impl PidFile {
    pub(super) fn acquire(process: &ServerProcessConfig) -> io::Result<Option<Self>> {
        if !process.write_pid_file {
            return Ok(None);
        }
        let path = &process.pid_file;
        let mut lock = acquire_lock(path)?;
        let previous = read_record(&mut lock)?;
        // Only a matching record left under this same lock after an abrupt
        // process exit may be retired. A bare number is not proof of ownership.
        match previous_pid(path) {
            Ok(record) if previous == record => fs::remove_file(path)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound && previous.is_empty() => (),
            _ => {
                return Err(io::Error::other(
                    "PID file or lock is not owned by this service",
                ));
            }
        }
        let mut file = open(path, true)?;
        let data = format!("{}\n", std::process::id());
        let owned = marker(identity(&file)?, &data);
        {
            lock.rewind()?;
            lock.set_len(0)?;
            lock.write_all(owned.as_bytes())?;
            file.write_all(data.as_bytes())?;
            file.sync_all()?;
            lock.sync_all()?;
        }
        Ok(Some(Self {
            path: path.clone(),
            lock,
            owned,
        }))
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if previous_pid(&self.path).is_ok_and(|record| record == self.owned)
            && fs::remove_file(&self.path).is_ok()
        {
            let _ = self.lock.set_len(0);
        }
    }
}
