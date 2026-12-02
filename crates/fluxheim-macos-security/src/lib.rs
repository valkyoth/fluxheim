#![cfg(target_os = "macos")]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr::{self, NonNull};

// Darwin <sys/acl.h>. Entries are borrowed from the opaque ACL object.
unsafe extern "C" {
    fn acl_get_fd(fd: c_int) -> *mut c_void;
    fn acl_valid(acl: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, id: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut u32) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

struct Acl(NonNull<c_void>);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns the allocation from acl_get_fd.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

/// Deny entries can only restrict mode permissions. Refuse every other entry,
/// rather than attempting to resolve principals or interpret inheritance.
pub fn require_non_granting_acl(fd: BorrowedFd<'_>) -> io::Result<()> {
    let fs = rustix::fs::fstatfs(fd)?;
    let name = fs.f_fstypename.map(|byte| byte as u8);
    if fs.f_flags & libc::MNT_LOCAL as u32 == 0
        || !matches!(name.split(|byte| *byte == 0).next(), Some(b"apfs" | b"hfs"))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unqualified filesystem ACL semantics",
        ));
    }

    // SAFETY: fd remains open for the entire call. A non-null result is owned.
    let raw = unsafe { acl_get_fd(fd.as_raw_fd()) };
    let Some(acl) = NonNull::new(raw).map(Acl) else {
        let error = io::Error::last_os_error();
        // On local APFS/HFS, FILESEC_ACL is absent when there is no extended ACL.
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(error)
        };
    };
    const FIRST: c_int = 0;
    const NEXT: c_int = -1;
    const EXTENDED_DENY: u32 = 2;
    // SAFETY: this is the object returned by acl_get_fd. Distinguish invalid
    // ACL objects from the iterator's EINVAL end-of-list convention.
    if unsafe { acl_valid(acl.0.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for index in 0..=128 {
        let mut entry = ptr::null_mut();
        // SAFETY: ACL is live, first/next are valid selectors, entry is writable.
        if unsafe {
            acl_get_entry(
                acl.0.as_ptr(),
                if index == 0 { FIRST } else { NEXT },
                &mut entry,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            // Darwin uses -1/EINVAL for end-of-list on a valid ACL and selector.
            return if error.raw_os_error() == Some(libc::EINVAL) {
                Ok(())
            } else {
                Err(error)
            };
        }
        let mut tag = 0;
        if entry.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ACL entry",
            ));
        }
        // SAFETY: the successful iterator call borrowed this entry from acl.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if tag != EXTENDED_DENY {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "extended ACL grants access",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "ACL entry limit exceeded",
    ))
}
