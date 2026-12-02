use std::io;
use std::os::fd::BorrowedFd;

#[cfg(target_os = "linux")]
pub(super) fn check(fd: BorrowedFd<'_>, directory: bool, confidential: bool) -> io::Result<()> {
    use rustix::fs::fstatfs;

    // POSIX ACL xattrs are not evidence of the absence of NFSv4/SMB ACLs.
    // Only use this interpretation on known kernel POSIX-mode filesystems.
    let kind = fstatfs(fd)?.f_type;
    if ![
        libc::EXT4_SUPER_MAGIC,
        libc::BTRFS_SUPER_MAGIC,
        libc::XFS_SUPER_MAGIC,
        libc::TMPFS_MAGIC,
    ]
    .iter()
    .any(|&v| kind == v as _)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unqualified filesystem ACL semantics",
        ));
    }

    check_posix_xattrs(fd, directory, confidential)
}

// Only called for the pinned namespace root. A direct child on a qualified
// mount can be opened from here; check() still rejects every overlay child.
// Never derive a trusted UID from an overlay backing layer.
#[cfg(target_os = "linux")]
pub(super) fn check_root(fd: BorrowedFd<'_>, owner: u32, service: u32) -> io::Result<()> {
    if rustix::fs::fstatfs(fd)?.f_type == libc::OVERLAYFS_SUPER_MAGIC as _ {
        if owner != 0 && owner != service {
            return Err(denied());
        }
        return check_posix_xattrs(fd, true, false);
    }
    check(fd, true, false)
}

#[cfg(target_os = "linux")]
fn check_posix_xattrs(fd: BorrowedFd<'_>, directory: bool, confidential: bool) -> io::Result<()> {
    use rustix::fs::{fgetxattr, fgetxattr_query};
    use rustix::io::Errno;

    if directory {
        match fgetxattr_query(fd, "system.posix_acl_default") {
            Err(Errno::NODATA) => (),
            Ok(_) => return Err(denied()),
            Err(error) => return Err(error.into()),
        }
    }
    // Kernel POSIX ACL xattr v2: little-endian version and 8-byte entries.
    // Do not allocate based on the on-disk length or trust a masked write grant.
    let mut buffer = [0u8; 4096];
    match fgetxattr(fd, "system.posix_acl_access", &mut buffer[..]) {
        Err(Errno::NODATA) => Ok(()),
        Err(error) => Err(error.into()),
        Ok(len) if !confidential && non_granting_write_acl(&buffer[..len]) => Ok(()),
        Ok(_) => Err(denied()),
    }
}

#[cfg(target_os = "linux")]
fn non_granting_write_acl(bytes: &[u8]) -> bool {
    let Some(entries) = bytes.strip_prefix(&2u32.to_le_bytes()) else {
        return false;
    };
    // The kernel validates POSIX ACL structure before storing it. Refuse
    // unknown tags/permissions even for an ACL returned by a qualified mount.
    let (entries, trailing) = entries.as_chunks::<8>();
    !entries.is_empty()
        && trailing.is_empty()
        && entries.iter().all(|entry| {
            let tag = u16::from_le_bytes([entry[0], entry[1]]);
            let perms = u16::from_le_bytes([entry[2], entry[3]]);
            perms <= 7
                && match tag {
                    1 => true, // trusted inode owner
                    2 | 4 | 8 | 16 | 32 => perms & 2 == 0,
                    _ => false,
                }
        })
}

#[cfg(target_os = "linux")]
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "extended ACL outside trusted file policy",
    )
}

#[cfg(target_os = "macos")]
pub(super) fn check(fd: BorrowedFd<'_>, _: bool, _: bool) -> io::Result<()> {
    fluxheim_macos_security::require_non_granting_acl(fd)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn check(_: BorrowedFd<'_>, _: bool, _: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "descriptor ACL inspection unavailable",
    ))
}
