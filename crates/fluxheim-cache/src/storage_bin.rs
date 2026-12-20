use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::storage_bin_admission::{BinAdmission, BinPermit};

pub use crate::storage_bin_alloc::{StorageBinFreeMap, StorageBinFreeRange};
use crate::storage_bin_fs::{
    StorageBinSafePath, prepare_storage_bin_data_dir, storage_bin_temp_path,
};
#[cfg(windows)]
use crate::storage_bin_fs::{
    create_storage_bin_dir_all, storage_bin_configured_path_contains_symlink,
    storage_bin_path_contains_symlink, storage_bin_path_file_type_no_follow,
};
pub use crate::storage_bin_index::{
    STORAGE_BIN_INDEX_FILENAME, StorageBinIndexBudget, StorageBinIndexEntry,
    read_storage_bin_index, storage_bin_index_path, write_storage_bin_index,
};
pub use crate::storage_bin_manifest::{
    STORAGE_BIN_DATA_DIR, STORAGE_BIN_MANIFEST_FILENAME, StorageBinLayoutPlan, StorageBinManifest,
    StorageBinObjectLocation,
};

const MAX_STORAGE_BIN_MANIFEST_BYTES: u64 = 4096;

impl StorageBinSafePath {
    pub(crate) fn publish_temporary(
        &self,
        temporary: &Self,
        write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut file = temporary.create_new_file()?;
        let result = write(&mut file)
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                #[cfg(windows)]
                return self.replace_open(&file);
                #[cfg(not(windows))]
                self.rename_from(temporary)
            });
        if result.is_err() {
            #[cfg(windows)]
            let _ = fluxheim_windows_security::remove_open_regular_file(&file);
            #[cfg(not(windows))]
            let _ = temporary.remove_file();
        }
        result?;
        drop(file);
        self.sync_parent_directory()
    }
}

#[path = "storage_bin_lifecycle.rs"]
mod lifecycle;
#[path = "storage_bin_scrub.rs"]
mod scrub;
pub use lifecycle::StorageBinAllocationStats;

#[cfg(test)]
#[path = "storage_bin_handles_tests.rs"]
mod handles_tests;

#[derive(Debug, Clone)]
pub struct StorageBinFileSet {
    layout: StorageBinLayoutPlan,
    admission: Arc<BinAdmission>,
    allocator: Arc<Mutex<lifecycle::Allocator>>,
    #[cfg(not(windows))]
    directory: Arc<std::sync::OnceLock<crate::storage_bin_fs::BinDirectory>>,
}

// Fields drop in declaration order: close the file before returning capacity.
#[derive(Debug)]
struct BinHandle {
    file: std::fs::File,
    _permit: BinPermit,
}

#[derive(Debug)]
enum StorageBinWriteError {
    Unwritten(std::io::Error),
    PossiblyPartial(std::io::Error),
}

impl StorageBinFileSet {
    #[cfg(feature = "test-support")]
    pub fn hold_reader_for_test(
        &self,
        bin_id: u64,
    ) -> std::io::Result<impl std::fmt::Debug + use<>> {
        self.open_bin_for_read(bin_id)
    }

    #[cfg(test)]
    pub(crate) fn write_object(
        &self,
        location: StorageBinObjectLocation,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        self.write_reserved_object(location, bytes)
            .map_err(|error| match error {
                StorageBinWriteError::Unwritten(e) | StorageBinWriteError::PossiblyPartial(e) => e,
            })
    }

    /// Distinguish an untouched reservation from one that may contain data.
    fn write_reserved_object(
        &self,
        location: StorageBinObjectLocation,
        bytes: &[u8],
    ) -> Result<(), StorageBinWriteError> {
        use StorageBinWriteError::{PossiblyPartial, Unwritten};
        if bytes.len() as u64 != location.len {
            return Err(Unwritten(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin write length does not match object location",
            )));
        }
        let location = location
            .validate(self.layout.bin_size_bytes)
            .map_err(Unwritten)?;
        let mut file = self
            .open_bin_for_write(location.bin_id)
            .map_err(Unwritten)?;
        write_storage_bin_range(&mut file.file, location.offset, bytes).map_err(PossiblyPartial)
    }

    pub fn read_object(&self, location: StorageBinObjectLocation) -> std::io::Result<Vec<u8>> {
        let location = location.validate(self.layout.bin_size_bytes)?;
        let mut file = self.open_bin_for_read(location.bin_id)?;
        read_storage_bin_range(&mut file.file, location.offset, location.len)
    }

    /// Never create or extend a bin when unwinding a failed or partial write.
    fn overwrite_range(&self, location: StorageBinObjectLocation) -> std::io::Result<()> {
        let path = self.safe_bin_path(location.bin_id, false)?;
        let mut file = match path.open_read_write_file() {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let available = file.metadata()?.len().saturating_sub(location.offset);
        scrub::clear_range(&mut file, location.offset, location.len.min(available))?;
        file.sync_data()
    }

    /// Reclaim a fully free tail bin. Live extents must be cleared individually
    /// before release; unlinking a file is not a substitute for clearing them.
    #[cfg(test)]
    fn remove_bin(&self, bin_id: u64) -> std::io::Result<()> {
        self.unlink_reserved(self.admission.reserve(bin_id, true)?)
    }

    fn unlink_reserved(&self, permit: BinPermit) -> std::io::Result<()> {
        match self
            .safe_bin_path(permit.bin_id(), false)
            .and_then(|path| path.remove_file())
        {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn open_bin_for_write(&self, bin_id: u64) -> std::io::Result<BinHandle> {
        let permit = self.admission.reserve(bin_id, false)?;
        let safe_path = self.safe_bin_path(bin_id, true)?;
        let file = match safe_path.open_read_write_file() {
            Ok(file) => Ok(file),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let file = match safe_path.create_new_read_write_file() {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return safe_path.open_read_write_file().map(|file| BinHandle {
                            file,
                            _permit: permit,
                        });
                    }
                    Err(error) => return Err(error),
                };
                if self.layout.preallocate {
                    file.set_len(self.layout.bin_size_bytes.as_u64())?;
                    file.sync_all()?;
                }
                Ok(file)
            }
            Err(error) => Err(error),
        }?;
        Ok(BinHandle {
            file,
            _permit: permit,
        })
    }

    fn open_bin_for_read(&self, bin_id: u64) -> std::io::Result<BinHandle> {
        let permit = self.admission.reserve(bin_id, false)?;
        let file = self.safe_bin_path(bin_id, false)?.open_existing_file()?;
        Ok(BinHandle {
            file,
            _permit: permit,
        })
    }

    fn safe_bin_path(&self, bin_id: u64, create: bool) -> std::io::Result<StorageBinSafePath> {
        if bin_id >= self.layout.max_bins() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin id exceeds configured cache budget",
            ));
        }
        let path = self.layout.bin_path(bin_id);
        if self.layout.data_dir != self.layout.root.join(STORAGE_BIN_DATA_DIR) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        #[cfg(windows)]
        if storage_bin_path_contains_symlink(&self.layout.root, &path)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("storage-bin path is unsafe: {}", path.display()),
            ));
        }
        #[cfg(windows)]
        return StorageBinSafePath::bin(&self.layout.root, path, create);
        #[cfg(not(windows))]
        self.bin_directory(create)?.leaf(&path)
    }

    #[cfg(not(windows))]
    fn bin_directory(&self, create: bool) -> std::io::Result<&crate::storage_bin_fs::BinDirectory> {
        if let Some(dir) = self.directory.get() {
            return Ok(dir);
        }
        let opened = crate::storage_bin_fs::BinDirectory::open(&self.layout.root, create)?;
        Ok(self.directory.get_or_init(|| opened))
    }
}

pub fn prepare_storage_bin_layout(
    layout: &StorageBinLayoutPlan,
) -> std::io::Result<StorageBinManifest> {
    let root = prepare_storage_bin_root(&layout.root)
        .map_err(|error| storage_bin_io_context("prepare root", error))?;
    let canonical_layout = StorageBinLayoutPlan {
        root: root.clone(),
        manifest_path: root.join(STORAGE_BIN_MANIFEST_FILENAME),
        data_dir: root.join(STORAGE_BIN_DATA_DIR),
        bin_size_bytes: layout.bin_size_bytes,
        max_size_bytes: layout.max_size_bytes,
        preallocate: layout.preallocate,
        max_open_bins: layout.max_open_bins,
    };

    prepare_storage_bin_data_dir(&root, &canonical_layout.data_dir)
        .map_err(|error| storage_bin_io_context("prepare data directory", error))?;
    match read_storage_bin_manifest(&root, &canonical_layout.manifest_path)
        .map_err(|error| storage_bin_io_context("read manifest", error))?
    {
        Some(manifest) => {
            manifest.ensure_matches_layout(&canonical_layout)?;
            Ok(manifest)
        }
        None => {
            let manifest = StorageBinManifest::from_layout(&canonical_layout);
            write_storage_bin_manifest(&root, &canonical_layout.manifest_path, &manifest)
                .map_err(|error| storage_bin_io_context("write manifest", error))?;
            Ok(manifest)
        }
    }
}

#[cfg(not(windows))]
fn prepare_storage_bin_root(root: &Path) -> std::io::Result<PathBuf> {
    let root = std::path::absolute(root)?;
    crate::storage_bin_fs::open_storage_bin_root(&root, true)?;
    Ok(root)
}

#[cfg(windows)]
fn prepare_storage_bin_root(root: &Path) -> std::io::Result<PathBuf> {
    if storage_bin_configured_path_contains_symlink(root)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("storage-bin root contains symlink: {}", root.display()),
        ));
    }
    match storage_bin_path_file_type_no_follow(root)? {
        Some(file_type) if file_type.is_symlink() || !file_type.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "storage-bin root is not a real directory: {}",
                    root.display()
                ),
            ));
        }
        Some(_) => {}
        None => {
            create_storage_bin_dir_all(root)?;
        }
    }
    if storage_bin_configured_path_contains_symlink(root)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("storage-bin root contains symlink: {}", root.display()),
        ));
    }
    root.canonicalize()
}

fn read_storage_bin_manifest(
    root: &Path,
    path: &Path,
) -> std::io::Result<Option<StorageBinManifest>> {
    if path != root.join(STORAGE_BIN_MANIFEST_FILENAME) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(windows)]
    if storage_bin_path_contains_symlink(root, path)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "storage-bin manifest path contains symlink: {}",
                path.display()
            ),
        ));
    }
    let file = match StorageBinSafePath::checked(path.to_owned())?.open_existing_file() {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_STORAGE_BIN_MANIFEST_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "storage-bin manifest must be a bounded regular file",
        ));
    }
    let mut contents = String::new();
    file.take(MAX_STORAGE_BIN_MANIFEST_BYTES.saturating_add(1))
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_STORAGE_BIN_MANIFEST_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "storage-bin manifest exceeds the supported file-size limit",
        ));
    }
    StorageBinManifest::decode(&contents).map(Some)
}

fn write_storage_bin_manifest(
    root: &Path,
    path: &Path,
    manifest: &StorageBinManifest,
) -> std::io::Result<()> {
    if path != root.join(STORAGE_BIN_MANIFEST_FILENAME) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(windows)]
    if storage_bin_path_contains_symlink(root, path)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("storage-bin manifest path is unsafe: {}", path.display()),
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "storage-bin manifest path has no parent: {}",
                path.display()
            ),
        )
    })?;
    let temp_path = storage_bin_temp_path(parent, "manifest")?;
    let path = StorageBinSafePath::checked(path.to_path_buf())?;
    let temp_path = path.sibling(temp_path)?;
    path.publish_temporary(&temp_path, |file| {
        file.write_all(manifest.encode().as_bytes())
    })
    .map_err(|error| storage_bin_io_context("publish manifest", error))
}

fn storage_bin_io_context(context: &str, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("{context}: {error}"))
}

fn write_storage_bin_range(
    file: &mut std::fs::File,
    offset: u64,
    bytes: &[u8],
) -> std::io::Result<()> {
    file.seek(std::io::SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn read_storage_bin_range(
    file: &mut std::fs::File,
    offset: u64,
    len: u64,
) -> std::io::Result<Vec<u8>> {
    let capacity = usize::try_from(len).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "storage-bin object is too large for this platform",
        )
    })?;
    file.seek(std::io::SeekFrom::Start(offset))?;
    let mut bytes = vec![0; capacity];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
