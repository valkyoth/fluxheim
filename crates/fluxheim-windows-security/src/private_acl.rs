use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct Local(*mut std::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: both conversion APIs transfer a LocalFree allocation to us.
        unsafe { LocalFree(self.0) };
    }
}

pub(super) struct PrivateAcl(Local);

pub fn private_acl_sddl(directory: bool) -> io::Result<String> {
    let current = process_sid()?;
    let flags = if directory { "OICI" } else { "" };
    Ok(format!(
        "D:P(A;{flags};FA;;;{current})(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)"
    ))
}

impl PrivateAcl {
    pub(super) fn new(directory: bool) -> io::Result<Self> {
        let sddl: Vec<_> = private_acl_sddl(directory)?
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor = null_mut();
        // SAFETY: sddl is terminated and the output pointer receives the allocation.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Local(descriptor)))
    }

    pub(super) fn as_ptr(&self) -> *const windows_sys::Win32::Security::SECURITY_DESCRIPTOR {
        self.0.0.cast()
    }
}

pub fn process_sid() -> io::Result<String> {
    let mut raw = null_mut();
    // SAFETY: the process pseudo-handle is valid and raw is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call transferred ownership of the token.
    let token = unsafe { OwnedHandle::from_raw_handle(raw.cast()) };
    // TOKEN_USER followed by a variable-sized SID; keep pointer alignment.
    let mut buffer = [0usize; 64];
    let mut written = 0;
    // SAFETY: the buffer is aligned and the supplied length is its size in bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle().cast(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut written,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut text = null_mut();
    // SAFETY: TokenUser succeeded, and the token SID remains in the live buffer.
    if unsafe {
        ConvertSidToStringSidW((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _owned = Local(text.cast());
    // SAFETY: ConvertSidToStringSidW returns a terminated UTF-16 string.
    let sid = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(text, len)
    };
    String::from_utf16(sid).map_err(|_| io::ErrorKind::InvalidData.into())
}
