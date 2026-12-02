use super::{open_confidential_file, open_regular_file};
use std::fs::{File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let temp = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let path = temp.path().join("material");
    File::create(&path).unwrap();
    std::fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    assert!(open_confidential_file(&path).is_ok());
    (temp, path)
}

#[cfg(target_os = "macos")]
fn chmod(path: &Path, args: &[&str]) {
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(args)
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_grants_override_safe_modes_on_leaf_and_ancestors() {
    let (temp, path) = fixture();
    chmod(&path, &["+a", "everyone allow read"]);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        open_confidential_file(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    chmod(&path, &["-N"]);
    assert!(open_confidential_file(&path).is_ok());
    chmod(temp.path(), &["+a", "everyone deny delete"]);
    assert!(open_regular_file(&path).is_ok());
    chmod(temp.path(), &["+a", "everyone allow add_file"]);
    assert_eq!(
        open_regular_file(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    chmod(temp.path(), &["-N"]);
    assert!(open_regular_file(&path).is_ok());
    chmod(&path, &["+a", "everyone allow writesecurity"]);
    assert_eq!(
        open_regular_file(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[cfg(target_os = "linux")]
fn set_acl(path: &Path, attr: &str, grant: u16, mask: u16) {
    use rustix::fs::{XattrFlags, fsetxattr};
    let mut acl = 2u32.to_le_bytes().to_vec();
    // Use a mapped principal so the fixture also works in a user namespace.
    for (tag, perms, id) in [
        (1u16, 7u16, u32::MAX),
        (2, grant, rustix::process::geteuid().as_raw()),
        (4, 0, u32::MAX),
        (16, mask, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perms.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    fsetxattr(File::open(path).unwrap(), attr, &acl, XattrFlags::empty()).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_acl_on_any_component_is_checked_even_when_mode_masks_the_grant() {
    use rustix::fs::fremovexattr;
    const ACCESS: &str = "system.posix_acl_access";
    const DEFAULT: &str = "system.posix_acl_default";
    let (temp, path) = fixture();
    set_acl(&path, ACCESS, 4, 0);
    std::fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        open_confidential_file(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(open_regular_file(&path).is_ok());
    fremovexattr(File::open(&path).unwrap(), ACCESS).unwrap();
    assert!(open_confidential_file(&path).is_ok());
    set_acl(temp.path(), ACCESS, 7, 5);
    assert_eq!(
        open_regular_file(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    set_acl(temp.path(), ACCESS, 1, 1);
    assert!(open_regular_file(&path).is_ok());
    set_acl(temp.path(), DEFAULT, 7, 7);
    assert_eq!(
        open_regular_file(&path).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fremovexattr(File::open(temp.path()).unwrap(), DEFAULT).unwrap();
    assert!(open_confidential_file(&path).is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_unknown_acl_model_does_not_fall_back_to_mode_checks() {
    use std::os::fd::AsFd as _;
    let fd = File::open("/proc/self/status").unwrap();
    assert_eq!(
        super::acl::check(fd.as_fd(), false, false)
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
}

#[test]
fn configuration_load_checks_acl_on_main_fragment_and_empty_include_directory() {
    let temp = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let main = temp.path().join("fluxheim.toml");
    let dir = temp.path().join("conf.d");
    let fragment = dir.join("site.toml");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(&main, "include_conf_d = true\n").unwrap();
    for path in [&main, &dir, &fragment] {
        if path == &fragment {
            std::fs::write(path, "# valid fragment\n").unwrap();
        }
        assert!(crate::Config::load(Some(&main)).is_ok());
        #[cfg(target_os = "linux")]
        set_acl(path, "system.posix_acl_access", 7, 5);
        #[cfg(target_os = "macos")]
        chmod(
            path,
            &[
                "+a",
                if path == &dir {
                    "everyone allow add_file"
                } else {
                    "everyone allow write"
                },
            ],
        );
        for source in [main.as_path(), temp.path()] {
            assert!(matches!(crate::Config::load(Some(source)),
                Err(crate::config_loader::ConfigLoadError::Read(e)) if e.kind() == ErrorKind::PermissionDenied));
        }
        #[cfg(target_os = "linux")]
        rustix::fs::fremovexattr(File::open(path).unwrap(), "system.posix_acl_access").unwrap();
        #[cfg(target_os = "macos")]
        chmod(path, &["-N"]);
        assert!(crate::Config::load(Some(&main)).is_ok());
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated overlay-root container with the ACL smoke mounts"]
fn overlay_inputs_fail_closed_but_direct_private_mounts_work() {
    use std::os::fd::AsFd as _;
    let root = File::open("/").unwrap();
    assert_eq!(
        rustix::fs::fstatfs(&root).unwrap().f_type,
        libc::OVERLAYFS_SUPER_MAGIC as _
    );
    assert_eq!(
        super::acl::check(root.as_fd(), true, false)
            .unwrap_err()
            .kind(),
        ErrorKind::Unsupported
    );
    // The smoke uses a disposable, writable image layer and no host secrets.
    let path = Path::new("/fh-overlay-leaf");
    let leaf = File::open(path).unwrap();
    assert_eq!(leaf.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        super::acl::check_root(root.as_fd(), 1234, 0)
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        rustix::fs::fstatfs(&leaf).unwrap().f_type,
        libc::OVERLAYFS_SUPER_MAGIC as _
    );
    for confidential in [false, true] {
        assert_eq!(
            super::acl::check(leaf.as_fd(), false, confidential)
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );
    }
    for read in [open_regular_file, open_confidential_file] {
        assert_eq!(read(path).unwrap_err().kind(), ErrorKind::Unsupported);
        for dir in ["/fh-private", "/etc/fh-nested"] {
            let file = tempfile::NamedTempFile::new_in(dir).unwrap();
            if dir == "/fh-private" {
                read(file.path()).unwrap();
                std::fs::set_permissions(file.path(), Permissions::from_mode(0o666)).unwrap();
                assert_eq!(
                    read(file.path()).unwrap_err().kind(),
                    ErrorKind::PermissionDenied
                );
            } else {
                assert_eq!(
                    read(file.path()).unwrap_err().kind(),
                    ErrorKind::Unsupported
                );
            }
        }
    }
    for dir in ["/fh-private", "/etc/fh-nested", "/"] {
        let config = tempfile::Builder::new()
            .prefix("config-")
            .suffix(".toml")
            .tempfile_in(dir)
            .unwrap();
        let result = crate::Config::load(Some(config.path()));
        if dir == "/fh-private" {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(crate::config_loader::ConfigLoadError::Read(e)) if e.kind() == ErrorKind::Unsupported)
            );
        }
    }
}
