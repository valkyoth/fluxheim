use std::io::Read as _;
use std::os::windows::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

const NATIVE_DISK_CACHE_READ_OVERHEAD_BYTES: u64 = 1024 * 1024;

pub(crate) fn prepare_native_disk_cache_root(root: &Path) -> std::io::Result<PathBuf> {
    if native_configured_cache_path_contains_symlink(root)? {
        return Err(unsafe_path_error(
            "native disk cache root must not cross reparse points",
        ));
    }
    create_native_cache_dir_all(root)?;
    if native_configured_cache_path_contains_symlink(root)? {
        return Err(unsafe_path_error(
            "native disk cache root must not cross reparse points",
        ));
    }
    let canonical = root.canonicalize()?;
    if fluxheim_config::fs_trust::existing_path_or_parent_has_insecure_write_permissions(
        &canonical,
    )? {
        return Err(unsafe_path_error(
            "native disk cache root has an untrusted writable ACL",
        ));
    }
    Ok(canonical)
}

pub(super) fn create_native_cache_dir_all(path: &Path) -> std::io::Result<()> {
    fluxheim_config::fs_trust::create_private_directory_all(path)
}

fn native_configured_cache_path_contains_symlink(path: &Path) -> std::io::Result<bool> {
    path_contains_reparse_point(path)
}

pub(super) fn native_cache_path_contains_symlink(
    root: &Path,
    path: &Path,
) -> std::io::Result<bool> {
    let Ok(relative) = path.strip_prefix(root) else {
        return Ok(true);
    };
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return Ok(true);
        }
    }
    path_contains_reparse_point(path)
}

pub(super) fn native_disk_cache_read_limit(max_object_bytes: fluxheim_config::ByteSize) -> u64 {
    max_object_bytes
        .as_u64()
        .saturating_add(NATIVE_DISK_CACHE_READ_OVERHEAD_BYTES)
}

pub(super) fn read_native_disk_cache_file(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let file = NativeSafeDiskCachePath::from_path(path.to_path_buf()).open_existing_file()?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "native disk cache object exceeds read limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "native disk cache object changed while reading and exceeds read limit",
        ));
    }
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub(super) struct NativeSafeDiskCachePath {
    path: PathBuf,
}

impl NativeSafeDiskCachePath {
    pub(super) fn from_path(path: PathBuf) -> Self {
        Self { path }
    }

    fn parent(&self) -> std::io::Result<&Path> {
        self.path
            .parent()
            .ok_or_else(|| unsafe_path_error("native disk cache path has no parent"))
    }

    fn validate_parent(&self) -> std::io::Result<()> {
        let parent = self.parent()?;
        if fluxheim_config::fs_trust::existing_path_or_parent_has_insecure_write_permissions(
            parent,
        )? {
            return Err(unsafe_path_error(
                "native disk cache parent has an untrusted writable ACL",
            ));
        }
        if path_contains_reparse_point(parent)? {
            return Err(unsafe_path_error(
                "native disk cache parent contains a reparse point",
            ));
        }
        let inspected = fluxheim_windows_security::inspect_absolute_path(&absolute_path(parent)?)?;
        let metadata = inspected.target()?.metadata()?;
        if metadata_is_reparse_point(&metadata) || !metadata.is_dir() {
            return Err(unsafe_path_error(
                "native disk cache parent is not a real directory",
            ));
        }
        Ok(())
    }

    fn open(
        &self,
        read: bool,
        write: bool,
        create: bool,
        create_new: bool,
    ) -> std::io::Result<std::fs::File> {
        self.validate_parent()?;
        let file = match (read, write, create, create_new) {
            (true, false, false, false) => {
                fluxheim_config::fs_trust::open_regular_file(&self.path)?
            }
            (true, true, true, false) => {
                fluxheim_config::fs_trust::open_or_create_regular_file(&self.path)?
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unsupported native cache file open mode",
                ));
            }
        };
        let metadata = file.metadata()?;
        if metadata_is_reparse_point(&metadata) || !metadata.is_file() {
            return Err(unsafe_path_error(
                "native disk cache path is not a real file",
            ));
        }
        if write {
            validate_single_link_file(&file)?;
        }
        Ok(file)
    }

    pub(super) fn open_existing_file(&self) -> std::io::Result<std::fs::File> {
        self.open(true, false, false, false)
    }

    pub(super) fn create_new_file(&self) -> std::io::Result<std::fs::File> {
        self.validate_parent()?;
        let file = fluxheim_config::fs_trust::create_confidential_file(&self.path)?;
        let metadata = file.metadata()?;
        if metadata_is_reparse_point(&metadata) || !metadata.is_file() {
            return Err(unsafe_path_error(
                "native disk cache path is not a real file",
            ));
        }
        Ok(file)
    }

    pub(super) fn open_or_create_read_write_file(&self) -> std::io::Result<std::fs::File> {
        self.open(true, true, true, false)
    }

    pub(super) fn child_paths(&self) -> std::io::Result<Vec<PathBuf>> {
        self.child_paths_bounded(usize::MAX)
    }

    pub(super) fn child_paths_bounded(&self, limit: usize) -> std::io::Result<Vec<PathBuf>> {
        if path_contains_reparse_point(&self.path)? {
            return Err(unsafe_path_error(
                "native disk cache directory contains a reparse point",
            ));
        }
        let canonical = self.path.canonicalize()?;
        if canonical != self.path {
            return Err(unsafe_path_error(
                "native disk cache directory path is not canonical",
            ));
        }
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(&self.path)? {
            if paths.len() == limit {
                return Err(std::io::Error::other(
                    "cache recovery directory entry limit exceeded",
                ));
            }
            paths.push(entry?.path());
        }
        Ok(paths)
    }

    pub(super) fn replace_open(&self, file: &std::fs::File) -> std::io::Result<()> {
        self.validate_parent()?;
        reject_existing_reparse_point_if_present(&self.path)?;
        fluxheim_windows_security::replace_open_regular_file(file, &self.path)
    }

    pub(super) fn rename_from(&self, source: &Self) -> std::io::Result<()> {
        self.validate_parent()?;
        source.validate_parent()?;
        reject_existing_reparse_point_if_present(&self.path)?;
        fluxheim_windows_security::rename_regular_file(&source.path, &self.path)
    }

    pub(super) fn sync_parent_dir(&self) -> std::io::Result<()> {
        let parent = self.parent()?;
        self.validate_parent()?;
        fluxheim_config::fs_trust::sync_directory(parent)
    }

    pub(super) fn remove_file(&self) -> std::io::Result<()> {
        self.validate_parent()?;
        fluxheim_windows_security::remove_regular_file(&self.path)
    }
}

pub(super) fn validate_single_link_file(file: &std::fs::File) -> std::io::Result<()> {
    if !fluxheim_windows_security::regular_file_has_single_link(file)? {
        return Err(unsafe_path_error(
            "cache file must be regular and singly linked",
        ));
    }
    Ok(())
}

fn path_contains_reparse_point(path: &Path) -> std::io::Result<bool> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Ok(true);
    }
    let absolute = absolute_path(path)?;
    match fluxheim_windows_security::inspect_absolute_path(&absolute) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Ok(true),
        Err(error) => Err(error),
    }
}

fn absolute_path(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "native disk cache path must not contain parent traversal",
                ));
            }
        }
    }
    Ok(normalized)
}

fn metadata_is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn reject_existing_reparse_point(path: &Path) -> std::io::Result<()> {
    let inspected = fluxheim_windows_security::inspect_absolute_path(&absolute_path(path)?)?;
    if !inspected.target_exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "native disk cache path does not exist",
        ));
    }
    let metadata = inspected.target()?.metadata()?;
    if metadata_is_reparse_point(&metadata) || !metadata.is_file() {
        return Err(unsafe_path_error(
            "native disk cache path is not a real file",
        ));
    }
    Ok(())
}

fn reject_existing_reparse_point_if_present(path: &Path) -> std::io::Result<()> {
    match reject_existing_reparse_point(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn unsafe_path_error(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use super::{
        NativeSafeDiskCachePath, path_contains_reparse_point, prepare_native_disk_cache_root,
    };

    #[test]
    fn absolute_native_cache_root_skips_bare_windows_prefix() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("cache");

        let prepared = prepare_native_disk_cache_root(&root).unwrap();

        assert_eq!(prepared, root.canonicalize().unwrap());
        assert!(!path_contains_reparse_point(&prepared).unwrap());
    }

    #[test]
    fn parent_traversal_is_treated_as_unsafe() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("cache/../outside");

        assert!(path_contains_reparse_point(&path).unwrap());
    }

    #[test]
    fn safe_temp_file_is_created_handle_relative() {
        let directory = tempfile::tempdir().unwrap();
        let temporary = directory.path().join("state.tmp");
        let file = NativeSafeDiskCachePath::from_path(temporary.clone())
            .create_new_file()
            .unwrap();

        assert!(file.metadata().unwrap().is_file());
        assert!(
            !fluxheim_config::fs_trust::opened_file_has_insecure_confidential_permissions(&file)
                .unwrap()
        );
        assert!(std::fs::File::open(&temporary).is_err());
        assert!(temporary.is_file());
    }

    #[test]
    fn cache_root_with_everyone_modify_acl_is_rejected() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("cache");
        std::fs::create_dir(&root).unwrap();
        let current = windows_permissions::utilities::current_process_sid().unwrap();
        let descriptor: windows_permissions::LocalBox<windows_permissions::SecurityDescriptor> =
            format!("D:P(A;;FA;;;{current})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)")
                .parse()
                .unwrap();
        windows_permissions::wrappers::SetNamedSecurityInfo(
            &root,
            windows_permissions::constants::SeObjectType::SE_FILE_OBJECT,
            windows_permissions::constants::SecurityInformation::Dacl,
            None,
            None,
            descriptor.dacl(),
            None,
        )
        .unwrap();

        let error = prepare_native_disk_cache_root(&root).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
