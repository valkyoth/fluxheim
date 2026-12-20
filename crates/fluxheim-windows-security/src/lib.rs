#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};

use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN, FILE_OPEN_IF};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE, WRITE_DAC,
};

mod file_mutation;
pub mod listener;
mod path_handles;
mod private_acl;
pub use private_acl::{private_acl_sddl, process_sid};
mod relative_open;

/// Inspect the directory entry itself, not the target of a reparse point.
pub fn is_local_socket(path: &Path) -> io::Result<bool> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo};
    let file = open_absolute_path(
        path,
        RequiredPathType::SocketEntry,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )?
    .into_target()?;
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: FileAttributeTagInfo writes exactly FILE_ATTRIBUTE_TAG_INFO.
    unsafe { query_info(&file, FileAttributeTagInfo, &mut tag) }?;
    const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;
    Ok(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && tag.ReparseTag == IO_REPARSE_TAG_AF_UNIX)
}
/// Checks link count on the retained handle, not on a separately reopened path.
pub fn regular_file_has_single_link(file: &File) -> io::Result<bool> {
    Ok(file.metadata()?.is_file() && handle_information(file)?.nNumberOfLinks == 1)
}

/// Full volume serial and 128-bit file ID, including on ReFS.
/// Requires FileIdInfo support. FAT and exFAT are unsupported. Propagate
/// failures as a refusal, never as evidence that the file is unchanged.
pub fn file_identity(file: &File) -> io::Result<(u64, u128)> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo};
    let mut info = FILE_ID_INFO::default();
    // SAFETY: FileIdInfo writes exactly FILE_ID_INFO.
    unsafe { query_info(file, FileIdInfo, &mut info) }?;
    Ok((
        info.VolumeSerialNumber,
        u128::from_le_bytes(info.FileId.Identifier),
    ))
}

// The caller must match the information class with its output type.
unsafe fn query_info<T>(file: &File, class: i32, info: &mut T) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandleEx;
    // SAFETY: the caller supplies the matching record; both borrows remain live.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle().cast(),
            class,
            std::ptr::from_mut(info).cast(),
            size_of::<T>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn handle_information(
    file: &File,
) -> io::Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file is live and the output points to the exact API structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
}
pub use file_mutation::{
    create_hard_link_open_regular_file, create_hard_link_regular_file, create_private_directory,
    open_regular_file_for_mutation, remove_open_regular_file, remove_regular_file,
    rename_open_regular_file, rename_regular_file, replace_open_regular_file, replace_regular_file,
};
pub use path_handles::RetainedPathHandles;
use relative_open::{RequiredPathType, open_relative_component};

const TRAVERSE_ACCESS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
// Retained ancestors also need READ_CONTROL for ACL verification, not listing.
const ANCESTOR_ACCESS: u32 = TRAVERSE_ACCESS | READ_CONTROL;

/// Opens a regular file beneath `root` without following a reparse point in
/// any component of the absolute root or relative path. Each directory handle
/// remains live until its child has been opened.
pub fn open_regular_file_beneath(root: &Path, relative: &Path) -> io::Result<File> {
    let (drive, parent) = absolute_root_and_optional_relative(root)?;
    let directories = if parent.as_os_str().is_empty() {
        Vec::new()
    } else {
        validated_relative_components(&parent)?
    };
    let mut components = validated_relative_components(relative)?;
    if directories.len().saturating_add(components.len()) > MAX_COMPONENTS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if components.iter().any(|name| looks_like_short_name(name)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let leaf = components.pop().ok_or(io::ErrorKind::InvalidInput)?;
    let directory = traverse_directories(&drive, directories.into_iter().chain(components))?;
    open_relative_component(
        &directory,
        leaf,
        RequiredPathType::RegularFile,
        FILE_READ_ATTRIBUTES | FILE_READ_DATA | SYNCHRONIZE,
        FILE_OPEN,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

pub fn open_existing_regular_file(path: &Path, write: bool) -> io::Result<File> {
    open_existing_regular_file_with_ancestors(path, write)?.into_target()
}

/// Ordinary file with inherited permissions. Not for secrets or cached responses.
pub fn create_new_regular_file(path: &Path, read: bool) -> io::Result<File> {
    create_new_regular_file_with_ancestors(path, read)?.into_target()
}

pub fn create_new_regular_file_with_ancestors(
    path: &Path,
    read: bool,
) -> io::Result<RetainedPathHandles> {
    // The caller may reject the creation after inspecting the retained parent
    // handles. DELETE access makes that fail-closed rollback reliable.
    let access = GENERIC_WRITE | DELETE_ACCESS | if read { GENERIC_READ } else { 0 };
    open_absolute_regular_path(
        path,
        access,
        FILE_CREATE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

/// Existing or new ordinary file. Creation inherits the parent ACL.
pub fn open_or_create_regular_file(path: &Path) -> io::Result<File> {
    open_absolute_regular_file_with_access(path, GENERIC_READ | GENERIC_WRITE, FILE_OPEN_IF)
}

pub fn inspect_absolute_path(path: &Path) -> io::Result<RetainedPathHandles> {
    open_absolute_path(
        path,
        RequiredPathType::Any,
        READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        true,
    )
}

pub fn open_existing_regular_file_with_ancestors(
    path: &Path,
    write: bool,
) -> io::Result<RetainedPathHandles> {
    let access = GENERIC_READ | READ_CONTROL | if write { GENERIC_WRITE } else { 0 };
    open_absolute_regular_path(
        path,
        access,
        FILE_OPEN,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

/// Retain the verified object through inspection and deletion. Writable access
/// is only needed when the caller must overwrite the contents before removal.
pub fn open_for_removal_with_ancestors(
    path: &Path,
    write: bool,
) -> io::Result<RetainedPathHandles> {
    let access = GENERIC_READ | DELETE_ACCESS | if write { GENERIC_WRITE } else { 0 };
    open_absolute_regular_path(path, access, FILE_OPEN, 0)
}

/// Create with a protected DACL before any bytes can be written or shared.
pub fn create_new_exclusive_regular_file_with_ancestors(
    path: &Path,
) -> io::Result<RetainedPathHandles> {
    create_private_file(path, 0)
}

/// Protected at creation like the exclusive variant, but allows concurrent
/// opens by authorized processes (needed for shared cache bin extents).
/// Processes running as the same service account are trusted equally.
/// Use a dedicated account and the exclusive variant for secret material.
pub fn create_new_shared_private_file_with_ancestors(
    path: &Path,
) -> io::Result<RetainedPathHandles> {
    create_private_file(path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
}

fn create_private_file(path: &Path, share: u32) -> io::Result<RetainedPathHandles> {
    let (mut parent, relative) = absolute_root_and_relative(path)?;
    let mut components = validated_relative_components(&relative)?;
    let name = components.pop().ok_or(io::ErrorKind::InvalidInput)?;
    parent.extend(components);
    let mut retained = open_existing_directory_with_ancestors(&parent, ANCESTOR_ACCESS)?;
    let acl = private_acl::PrivateAcl::new(false)?;
    let file = relative_open::open_relative_component_with_security(
        retained.target()?,
        name,
        RequiredPathType::RegularFile,
        GENERIC_READ
            | GENERIC_WRITE
            | DELETE_ACCESS
            | READ_CONTROL
            | WRITE_DAC
            | FILE_READ_ATTRIBUTES
            | SYNCHRONIZE,
        FILE_CREATE,
        share,
        Some(&acl),
    )?;
    retained.handles.push(file);
    Ok(retained)
}

/// Opens an existing directory for ACL inspection and replacement without
/// following a reparse point in any path component.
pub fn open_existing_directory_for_acl_update(path: &Path) -> io::Result<File> {
    open_existing_directory_with_ancestors(path, READ_CONTROL | WRITE_DAC)?.into_target()
}

pub fn open_existing_directory_for_sync(path: &Path) -> io::Result<RetainedPathHandles> {
    open_existing_directory_with_ancestors(path, GENERIC_WRITE | READ_CONTROL)
}

const DELETE_ACCESS: u32 = 0x0001_0000;

fn aligned_native_buffer(byte_len: usize) -> io::Result<Vec<usize>> {
    let word_size = std::mem::size_of::<usize>();
    let word_count = byte_len
        .checked_add(word_size - 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "native buffer is too long"))?
        / word_size;
    Ok(vec![0; word_count])
}

fn open_absolute_regular_file_with_access(
    path: &Path,
    access: u32,
    disposition: u32,
) -> io::Result<File> {
    open_absolute_regular_path(
        path,
        access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        disposition,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
    .and_then(RetainedPathHandles::into_target)
}

fn open_absolute_regular_path(
    path: &Path,
    access: u32,
    disposition: u32,
    share_mode: u32,
) -> io::Result<RetainedPathHandles> {
    open_absolute_path(
        path,
        RequiredPathType::RegularFile,
        access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        disposition,
        share_mode,
        false,
    )
}

fn open_existing_directory_with_ancestors(
    path: &Path,
    target_access: u32,
) -> io::Result<RetainedPathHandles> {
    open_absolute_path(
        path,
        RequiredPathType::Directory,
        target_access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
}

fn open_absolute_path(
    path: &Path,
    target_type: RequiredPathType,
    target_access: u32,
    target_disposition: u32,
    target_share_mode: u32,
    allow_missing: bool,
) -> io::Result<RetainedPathHandles> {
    let (root, relative) = absolute_root_and_optional_relative(path)?;
    if relative.as_os_str().is_empty() {
        // A service-private DACL must never replace a volume root ACL.
        if target_access & WRITE_DAC != 0
            || !matches!(
                target_type,
                RequiredPathType::Directory | RequiredPathType::Any
            )
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let handles = vec![open_root_directory(&root, target_access)?];
        return Ok(RetainedPathHandles {
            handles,
            target_exists: true,
        });
    }
    let components = validated_relative_components(&relative)?;
    let mut handles = vec![open_root_directory(&root, ANCESTOR_ACCESS)?];
    for (index, component) in components.iter().enumerate() {
        let final_component = index + 1 == components.len();
        let result = open_relative_component(
            handles
                .last()
                .ok_or_else(|| io::Error::other("retained path lost its parent handle"))?,
            component,
            if final_component {
                target_type
            } else {
                RequiredPathType::Directory
            },
            if final_component {
                target_access
            } else {
                ANCESTOR_ACCESS
            },
            if final_component {
                target_disposition
            } else {
                FILE_OPEN
            },
            if final_component {
                target_share_mode
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            },
        );
        match result {
            Ok(handle) => handles.push(handle),
            Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => {
                return Ok(RetainedPathHandles {
                    handles,
                    target_exists: false,
                });
            }
            Err(error) => return Err(error),
        }
    }
    Ok(RetainedPathHandles {
        handles,
        target_exists: true,
    })
}

fn open_absolute_parent(path: &Path) -> io::Result<(File, std::ffi::OsString)> {
    let (root, relative) = absolute_root_and_relative(path)?;
    let mut components = validated_relative_components(&relative)?;
    let name = components
        .pop()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_os_string();
    Ok((traverse_directories(&root, components)?, name))
}

// Only traverse known components. The leaf operation performs its own
// access check; neither serving nor publishing requires enumerating parents.
fn traverse_directories<'a>(
    root: &Path,
    components: impl IntoIterator<Item = &'a OsStr>,
) -> io::Result<File> {
    let mut directory = open_root_directory(root, TRAVERSE_ACCESS)?;
    for component in components {
        directory = open_relative_component(
            &directory,
            component,
            RequiredPathType::Directory,
            TRAVERSE_ACCESS,
            FILE_OPEN,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )?;
    }
    Ok(directory)
}

fn absolute_root_and_relative(path: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let (root, relative) = absolute_root_and_optional_relative(path)?;
    if relative.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secure Windows path has no rooted file name",
        ));
    }
    Ok((root, relative))
}

fn absolute_root_and_optional_relative(path: &Path) -> io::Result<(PathBuf, PathBuf)> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secure Windows path must be absolute",
        ));
    }
    let mut root = PathBuf::new();
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                let (std::path::Prefix::Disk(letter) | std::path::Prefix::VerbatimDisk(letter)) =
                    prefix.kind()
                else {
                    return Err(io::ErrorKind::InvalidInput.into());
                };
                require_local_drive(letter)?;
                root.push(component.as_os_str());
            }
            Component::RootDir => root.push(component.as_os_str()),
            Component::Normal(name) => {
                // In verbatim paths a slash can be part of a single component.
                // Validate before PathBuf can reinterpret it as a separator.
                validated_name_wide(name)?;
                relative.push(name);
            }
            Component::CurDir => return Err(io::ErrorKind::InvalidInput.into()),
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "secure Windows path contains parent traversal",
                ));
            }
        }
    }
    if root.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secure Windows path has no root",
        ));
    }
    Ok((root, relative))
}

fn require_local_drive(letter: u8) -> io::Result<()> {
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
    };
    let drive = [u16::from(letter), 58, 92, 0];
    // SAFETY: drive is a terminated local drive root, not a user-supplied path.
    let kind = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(drive.as_ptr()) };
    if matches!(
        kind,
        DRIVE_FIXED | DRIVE_RAMDISK | DRIVE_REMOVABLE | DRIVE_CDROM
    ) {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn looks_like_short_name(name: &OsStr) -> bool {
    let units: Vec<_> = name.encode_wide().collect();
    let mut parts = units.split(|&c| c == u16::from(b'.'));
    let base = parts.next().unwrap_or_default();
    base.len() <= 8
        && parts.next().is_none_or(|ext| ext.len() <= 3)
        && parts.next().is_none()
        && base
            .iter()
            .rposition(|&c| c == u16::from(b'~'))
            .is_some_and(|i| {
                let digits = &base[i + 1..];
                !digits.is_empty() && digits.iter().all(|c| (0x30..=0x39).contains(c))
            })
}

fn validated_name_wide(name: &OsStr) -> io::Result<Vec<u16>> {
    let wide = name.encode_wide().collect::<Vec<_>>();
    if wide.is_empty()
        || wide.iter().any(|unit| {
            matches!(*unit, 0 | 34 | 42 | 60 | 62 | 63 | 124)
                || *unit == u16::from(b'/')
                || *unit == u16::from(b'\\')
                || *unit == u16::from(b':')
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains a forbidden Windows character",
        ));
    }
    Ok(wide)
}

const MAX_COMPONENTS: usize = 256;

fn validated_relative_components(relative: &Path) -> io::Result<Vec<&OsStr>> {
    let mut components = Vec::new();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must contain only relative normal components",
            ));
        };
        if components.len() == MAX_COMPONENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "secure Windows path exceeds component limit",
            ));
        }
        validated_name_wide(name)?;
        components.push(name);
    }
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative path is empty",
        ));
    }
    Ok(components)
}

fn open_root_directory(root: &Path, access: u32) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS
                | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);
    let directory = options.open(root)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "root is a reparse point or is not a directory",
        ));
    }
    Ok(directory)
}

#[cfg(test)]
#[path = "windows_security_tests.rs"]
mod tests;
