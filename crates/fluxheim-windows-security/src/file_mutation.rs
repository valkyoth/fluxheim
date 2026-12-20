use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_LINK_INFORMATION, FILE_OPEN, FILE_RENAME_INFORMATION, FileLinkInformation,
    FileRenameInformation, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{HANDLE, RtlNtStatusToDosError};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_INFO, FILE_READ_ATTRIBUTES, FileDispositionInfo, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::relative_open::create_relative_private_directory;
use super::{
    DELETE_ACCESS, aligned_native_buffer, open_absolute_parent,
    open_absolute_regular_file_with_access, validated_name_wide,
};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DISPOSITION_DELETE, FILE_DISPOSITION_POSIX_SEMANTICS, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformationEx,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO_EX, FileDispositionInfoEx};

pub fn create_private_directory(path: &Path) -> io::Result<()> {
    let descriptor = super::private_acl::PrivateAcl::new(true)?;
    let (parent, name) = open_absolute_parent(path)?;
    create_relative_private_directory(&parent, &name, &descriptor)?;
    Ok(())
}

pub fn open_regular_file_for_mutation(source: &Path) -> io::Result<File> {
    open_absolute_regular_file_with_access(
        source,
        DELETE_ACCESS | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
    )
}

pub fn rename_regular_file(source: &Path, destination: &Path) -> io::Result<()> {
    rename_open_regular_file(&open_regular_file_for_mutation(source)?, destination)
}

pub fn replace_regular_file(source: &Path, destination: &Path) -> io::Result<()> {
    replace_open_regular_file(&open_regular_file_for_mutation(source)?, destination)
}

pub fn create_hard_link_regular_file(source: &Path, destination: &Path) -> io::Result<()> {
    create_hard_link_open_regular_file(&open_regular_file_for_mutation(source)?, destination)
}

pub fn rename_open_regular_file(source: &File, destination: &Path) -> io::Result<()> {
    publish(source, destination, Operation::Rename)
}

pub fn replace_open_regular_file(source: &File, destination: &Path) -> io::Result<()> {
    publish(source, destination, Operation::Replace)
}

pub fn create_hard_link_open_regular_file(source: &File, destination: &Path) -> io::Result<()> {
    publish(source, destination, Operation::Link)
}

#[derive(Clone, Copy)]
enum Operation {
    Rename,
    Replace,
    Link,
}

fn unsupported(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    };
    matches!(
        error.raw_os_error().map(|n| n as u32),
        Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
    )
}

fn check_source(file: &File) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & super::FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[test]
fn legacy_fallback_is_only_for_unsupported_operations() {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION,
    };
    assert!(unsupported(&io::Error::from_raw_os_error(
        ERROR_NOT_SUPPORTED as i32
    )));
    for code in [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION] {
        assert!(!unsupported(&io::Error::from_raw_os_error(code as i32)));
    }
}

fn publish(source: &File, destination: &Path, operation: Operation) -> io::Result<()> {
    check_source(source)?;
    let (parent, name) = open_absolute_parent(destination)?;
    let wide = validated_name_wide(&name)?;
    let (offset, minimum) = match operation {
        Operation::Link => (
            std::mem::offset_of!(FILE_LINK_INFORMATION, FileName),
            size_of::<FILE_LINK_INFORMATION>(),
        ),
        _ => (
            std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName),
            size_of::<FILE_RENAME_INFORMATION>(),
        ),
    };
    let bytes = size_of_val(wide.as_slice());
    let size = offset
        .checked_add(bytes)
        .ok_or(io::ErrorKind::InvalidInput)?
        .max(minimum);
    let mut buffer = aligned_native_buffer(size)?;
    let length = u32::try_from(bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
    let size = u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
    let ptr = buffer.as_mut_ptr();
    let mut extended = matches!(operation, Operation::Replace);
    loop {
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: the aligned, zeroed allocation covers the full struct and
        // variable tail. Copy through the allocation, not the one-element field.
        // Both handles and the allocation remain live until the call returns.
        let status = unsafe {
            let class = match operation {
                Operation::Link => {
                    let info = ptr.cast::<FILE_LINK_INFORMATION>();
                    (*info).Anonymous.ReplaceIfExists = false;
                    (*info).RootDirectory = parent.as_raw_handle().cast();
                    (*info).FileNameLength = length;
                    FileLinkInformation
                }
                Operation::Rename | Operation::Replace => {
                    let info = ptr.cast::<FILE_RENAME_INFORMATION>();
                    (*info).RootDirectory = parent.as_raw_handle().cast();
                    (*info).FileNameLength = length;
                    if extended {
                        (*info).Anonymous.Flags =
                            FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
                        FileRenameInformationEx
                    } else {
                        (*info).Anonymous.Flags = 0;
                        (*info).Anonymous.ReplaceIfExists = matches!(operation, Operation::Replace);
                        FileRenameInformation
                    }
                }
            };
            std::ptr::copy_nonoverlapping(
                wide.as_ptr(),
                ptr.byte_add(offset).cast::<u16>(),
                wide.len(),
            );
            NtSetInformationFile(
                source.as_raw_handle().cast(),
                &mut status_block,
                ptr.cast(),
                size,
                class,
            )
        };
        if status >= 0 {
            return Ok(());
        }
        // SAFETY: conversion of the NTSTATUS returned above takes no pointers.
        let error = io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32);
        if !extended || !unsupported(&error) {
            return Err(error);
        }
        extended = false;
    }
}

pub fn remove_regular_file(path: &Path) -> io::Result<()> {
    remove_open_regular_file(&open_regular_file_for_mutation(path)?)
}

pub fn remove_open_regular_file(file: &File) -> io::Result<()> {
    check_source(file)?;
    let extended = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
    };
    // SAFETY: the live file and sized, initialized disposition record match the class.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle().cast(),
            FileDispositionInfoEx,
            (&raw const extended).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } != 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !unsupported(&error) {
        return Err(error);
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `disposition` is the exact structure required by
    // `FileDispositionInfo`, and `file` remains live for the call.
    let result = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle() as HANDLE,
            FileDispositionInfo,
            (&raw const disposition).cast(),
            u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(u32::MAX),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
