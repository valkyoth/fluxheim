#[cfg(not(windows))]
use std::path::Path;

#[cfg(unix)]
const MAX_PERMISSION_INSPECTION_DEPTH: usize = 256;

#[cfg(unix)]
#[path = "fs_trust_acl.rs"]
mod acl;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "fs_trust_acl_tests.rs"]
mod acl_tests;

#[cfg(windows)]
#[path = "fs_trust_windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::{
    create_confidential_file, create_private_directory_all, create_regular_file,
    create_shared_confidential_file, existing_path_is_non_regular_file, harden_confidential_file,
    harden_private_directory, open_confidential_file, open_confidential_file_for_removal,
    open_or_create_confidential_file, open_or_create_regular_file, open_regular_file,
    open_regular_file_for_update, opened_file_has_insecure_confidential_permissions,
    opened_file_has_insecure_owner_or_write_permissions, sync_directory,
};

pub(crate) fn platform_io_path(path: &std::path::Path) -> &std::path::Path {
    #[cfg(windows)]
    {
        dunce::simplified(path)
    }
    #[cfg(not(windows))]
    {
        path
    }
}
#[cfg(windows)]
pub use windows::{
    existing_parent_has_insecure_write_permissions,
    existing_path_or_parent_has_insecure_write_permissions,
};

#[cfg(unix)]
pub fn existing_parent_has_insecure_write_permissions(path: &Path) -> std::io::Result<bool> {
    let current = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    existing_path_has_insecure_write_permissions(&current)
}

#[cfg(not(any(unix, windows)))]
pub fn existing_parent_has_insecure_write_permissions(_path: &Path) -> std::io::Result<bool> {
    Err(unsupported_filesystem_trust_error())
}

#[cfg(unix)]
pub fn existing_path_or_parent_has_insecure_write_permissions(
    path: &Path,
) -> std::io::Result<bool> {
    existing_path_has_insecure_write_permissions(path)
}

#[cfg(not(any(unix, windows)))]
pub fn existing_path_or_parent_has_insecure_write_permissions(
    _path: &Path,
) -> std::io::Result<bool> {
    Err(unsupported_filesystem_trust_error())
}

#[cfg(unix)]
fn existing_path_has_insecure_write_permissions(current: &Path) -> std::io::Result<bool> {
    let mut current = if current.is_absolute() {
        current.to_path_buf()
    } else {
        std::env::current_dir()?.join(current)
    };

    let mut inspected_depth = 0usize;
    loop {
        check_inspection_depth(&mut inspected_depth)?;
        match path_stat_no_follow(&current) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !current.pop() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "path has no existing ancestor",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }

    let process_uid = rustix::process::geteuid().as_raw();
    let root_uid = path_stat_no_follow(Path::new("/"))?.st_uid;
    loop {
        check_inspection_depth(&mut inspected_depth)?;
        let stat = path_stat_no_follow(&current)?;
        if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_symlink()
            || stat_has_insecure_owner_or_write_permissions(&stat, process_uid, root_uid)
        {
            return Ok(true);
        }
        if !current.pop() {
            return Ok(false);
        }
    }
}

#[cfg(unix)]
fn path_stat_no_follow(path: &Path) -> std::io::Result<rustix::fs::Stat> {
    rustix::fs::statat(rustix::fs::CWD, path, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(std::io::Error::from)
}

#[cfg(unix)]
fn stat_has_insecure_owner_or_write_permissions(
    stat: &rustix::fs::Stat,
    process_uid: u32,
    root_uid: u32,
) -> bool {
    (stat.st_uid != 0 && stat.st_uid != process_uid && stat.st_uid != root_uid)
        || stat.st_mode & 0o022 != 0
}

#[cfg(unix)]
pub fn opened_file_has_insecure_owner_or_write_permissions(
    file: &std::fs::File,
) -> std::io::Result<bool> {
    let metadata = file.metadata()?;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let process_uid = rustix::process::geteuid().as_raw();
    let root_uid = path_stat_no_follow(Path::new("/"))?.st_uid;
    Ok(
        (metadata.uid() != 0 && metadata.uid() != process_uid && metadata.uid() != root_uid)
            || metadata.permissions().mode() & 0o022 != 0,
    )
}

#[cfg(unix)]
pub fn open_regular_file(path: &Path) -> std::io::Result<std::fs::File> {
    open_trusted_regular_file(path, false)
}

#[cfg(unix)]
pub fn open_confidential_file(path: &Path) -> std::io::Result<std::fs::File> {
    open_trusted_regular_file(path, true)
}

#[cfg(unix)]
fn walk_trusted_directory(
    path: &Path,
    traversal_only: bool,
) -> std::io::Result<(rustix::fd::OwnedFd, u32)> {
    use rustix::fs::{Mode, OFlags, fstat, open, openat};
    use std::os::fd::AsFd as _;
    use std::path::Component;

    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "expected file path");
    let denied =
        || std::io::Error::new(std::io::ErrorKind::PermissionDenied, "untrusted file path");
    let parent = std::path::absolute(path)?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let dirs = flags | OFlags::DIRECTORY;
    let uid = rustix::process::geteuid().as_raw();
    let mut directory = open("/", dirs, Mode::empty())?;
    let root = fstat(&directory)?;
    if stat_has_insecure_owner_or_write_permissions(&root, uid, root.st_uid) {
        return Err(denied());
    }
    #[cfg(target_os = "linux")]
    acl::check_root(directory.as_fd(), root.st_uid, uid)?;
    #[cfg(not(target_os = "linux"))]
    acl::check(directory.as_fd(), true, false)?;
    let mut depth = 0;
    for component in parent.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            Component::ParentDir => std::ffi::OsStr::new(".."),
            Component::Prefix(_) => return Err(invalid()),
        };
        check_inspection_depth(&mut depth)?;
        directory = openat(&directory, name, dirs, Mode::empty())?;
        if stat_has_insecure_owner_or_write_permissions(&fstat(&directory)?, uid, root.st_uid) {
            return Err(denied());
        }
        acl::check(directory.as_fd(), true, false)?;
    }
    if depth == 0 && !traversal_only {
        acl::check(directory.as_fd(), true, false)?;
    }
    Ok((directory, root.st_uid))
}

#[cfg(unix)]
pub(crate) fn check_config_directory(path: &Path) -> std::io::Result<()> {
    walk_trusted_directory(path, false).map(|_| ())
}

/// Pin a listener directory without requiring owner-only traversal. Other
/// identities may connect to an explicitly shared socket but must not mutate
/// its directory, inherit grants on new entries, or replace its ancestors.
#[cfg(unix)]
pub fn open_listener_directory(path: &Path) -> std::io::Result<rustix::fd::OwnedFd> {
    walk_trusted_directory(path, false).map(|(fd, _)| fd)
}

#[cfg(unix)]
pub fn check_process_directory(path: &Path) -> std::io::Result<()> {
    let (directory, _) = walk_trusted_directory(path, false)?;
    let stat = rustix::fs::fstat(&directory)?;
    if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o777 != 0o700 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(windows)]
pub use windows::check_process_directory;

#[cfg(not(any(windows, unix)))]
pub fn check_process_directory(_path: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn open_trusted_regular_file(path: &Path, confidential: bool) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, fstat, openat};
    use std::os::fd::AsFd as _;

    let leaf = path.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let (directory, root_uid) = walk_trusted_directory(parent, true)?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let descriptor = openat(&directory, leaf, flags, Mode::empty()).map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        } else {
            std::io::Error::from(error)
        }
    })?;
    let file = std::fs::File::from(descriptor);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "trusted file path is not a regular file",
        ));
    }
    let stat = fstat(&file)?;
    let insecure = stat_has_insecure_owner_or_write_permissions(
        &stat,
        rustix::process::geteuid().as_raw(),
        root_uid,
    ) || (confidential && stat.st_mode & 0o077 != 0);
    if insecure {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            if confidential {
                "confidential file has untrusted permissions"
            } else {
                "file has untrusted owner or write permissions"
            },
        ));
    }
    acl::check(file.as_fd(), false, confidential)?;
    Ok(file)
}

#[cfg(unix)]
pub fn opened_file_has_insecure_confidential_permissions(
    file: &std::fs::File,
) -> std::io::Result<bool> {
    let metadata = file.metadata()?;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let process_uid = rustix::process::geteuid().as_raw();
    let root_uid = path_stat_no_follow(Path::new("/"))?.st_uid;
    Ok(
        (metadata.uid() != 0 && metadata.uid() != process_uid && metadata.uid() != root_uid)
            || metadata.permissions().mode() & 0o077 != 0,
    )
}

#[cfg(not(any(unix, windows)))]
pub fn opened_file_has_insecure_owner_or_write_permissions(
    _file: &std::fs::File,
) -> std::io::Result<bool> {
    Err(unsupported_filesystem_trust_error())
}

#[cfg(not(any(unix, windows)))]
pub fn open_regular_file(_path: &Path) -> std::io::Result<std::fs::File> {
    Err(unsupported_filesystem_trust_error())
}

#[cfg(not(any(unix, windows)))]
pub fn open_confidential_file(_path: &Path) -> std::io::Result<std::fs::File> {
    Err(unsupported_filesystem_trust_error())
}

#[cfg(not(any(unix, windows)))]
pub fn opened_file_has_insecure_confidential_permissions(
    _file: &std::fs::File,
) -> std::io::Result<bool> {
    Err(unsupported_filesystem_trust_error())
}

#[cfg(not(any(unix, windows)))]
fn unsupported_filesystem_trust_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "filesystem ownership and ACL trust checks are not implemented for this platform",
    )
}

#[cfg(unix)]
fn check_inspection_depth(inspected_depth: &mut usize) -> std::io::Result<()> {
    *inspected_depth = inspected_depth.saturating_add(1);
    if *inspected_depth > MAX_PERMISSION_INSPECTION_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path exceeds maximum depth for permission inspection",
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::{existing_path_has_insecure_write_permissions, open_regular_file};
    use fluxheim_common::test_support::unique_temp_path;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    #[test]
    fn follows_symlinked_path_for_permission_checks() {
        let target = unique_temp_path("fs-trust-world-writable-target");
        let link = unique_temp_path("fs-trust-world-writable-link");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o777)).unwrap();
        symlink(&target, &link).unwrap();

        assert!(existing_path_has_insecure_write_permissions(&link).unwrap());
    }

    #[test]
    fn rejects_writable_higher_ancestor() {
        let ancestor = unique_temp_path("fs-trust-writable-higher-ancestor");
        let leaf = fluxheim_common::test_support::safe_child_path(&ancestor, "safe");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o777)).unwrap();

        assert!(existing_path_has_insecure_write_permissions(&leaf).unwrap());
    }

    #[test]
    fn rejects_excessive_path_depth_for_permission_checks() {
        let mut current = PathBuf::from("missing-root");
        for _ in 0..=super::MAX_PERMISSION_INSPECTION_DEPTH {
            // Exercise our depth limit before macOS's smaller pathname limit.
            current.push("x");
        }

        let error = existing_path_has_insecure_write_permissions(&current).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn trusted_regular_file_open_rejects_writable_leaf_and_symlink() {
        let root = unique_temp_path("fs-trust-secure-open");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = root.join("upstreams.txt");
        std::fs::write(&file, "127.0.0.1:3000\n").unwrap();
        assert!(open_regular_file(&file).is_ok());

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        let error = open_regular_file(&file).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("upstreams-link.txt");
        symlink(&file, &link).unwrap();
        let error = open_regular_file(&link).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn trusted_regular_file_open_rejects_fifo_without_blocking() {
        let root = unique_temp_path("fs-trust-secure-open-fifo");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fifo = root.join("upstreams.txt");
        #[cfg(not(target_os = "macos"))]
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        #[cfg(target_os = "macos")]
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .args(["-m", "600"])
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        use std::os::unix::fs::FileTypeExt as _;
        assert!(
            std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );

        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(open_regular_file(&fifo)).unwrap());
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("trusted file open blocked on a FIFO");
        let error = result.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn trusted_regular_file_open_rejects_unix_domain_socket() {
        let unique = unique_temp_path("fs-trust-secure-open-socket");
        let socket = PathBuf::from("target").join(unique.file_name().unwrap());
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

        assert!(open_regular_file(&socket).is_err());
        drop(listener);
        std::fs::remove_file(socket).unwrap();
    }
}

#[cfg(all(test, not(any(unix, windows))))]
mod non_unix_tests {
    use super::{
        existing_parent_has_insecure_write_permissions,
        existing_path_or_parent_has_insecure_write_permissions,
    };
    use std::path::Path;

    #[test]
    fn filesystem_trust_checks_fail_closed_when_platform_support_is_absent() {
        let path = Path::new("fluxheim.toml");

        for error in [
            existing_parent_has_insecure_write_permissions(path).unwrap_err(),
            existing_path_or_parent_has_insecure_write_permissions(path).unwrap_err(),
        ] {
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
            assert!(
                error
                    .to_string()
                    .contains("filesystem ownership and ACL trust checks")
            );
        }
    }
}
