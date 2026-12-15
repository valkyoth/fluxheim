use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::WasmSandboxLimits;

#[cfg(unix)]
const WASM_PLUGIN_OPEN_FLAGS: i32 = (rustix::fs::OFlags::NOFOLLOW.bits()
    | rustix::fs::OFlags::NONBLOCK.bits()
    | rustix::fs::OFlags::NOCTTY.bits()) as i32;
#[cfg(windows)]
const WASM_PLUGIN_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WASM_PLUGIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct WasmPluginFile {
    path: PathBuf,
    bytes: Vec<u8>,
    sha256_hex: String,
}

impl WasmPluginFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }
}

#[derive(Debug, Error)]
pub enum WasmPluginError {
    #[error("wasm plugin path must be absolute: {path}")]
    RelativePath { path: PathBuf },
    #[error("wasm plugin path contains a non-normal component: {path}")]
    NonNormalComponent { path: PathBuf },
    #[error("wasm plugin path is outside approved plugin roots: {path}")]
    OutsideApprovedRoots { path: PathBuf },
    #[error("wasm plugin path is unsafe: {path}: {message}")]
    UnsafePath {
        path: PathBuf,
        message: &'static str,
    },
    #[error("wasm plugin file is too large: {path}: max {max_bytes} bytes")]
    Oversized { path: PathBuf, max_bytes: u64 },
    #[error("invalid wasm sandbox limit {field}: {reason}")]
    InvalidLimit {
        field: &'static str,
        reason: &'static str,
    },
    #[error("wasm plugin filesystem error: {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

struct ValidatedPluginPath {
    requested: PathBuf,
    metadata: fs::Metadata,
    file: fs::File,
}

pub fn load_plugin_file(
    path: &Path,
    approved_roots: &[PathBuf],
    limits: WasmSandboxLimits,
) -> Result<WasmPluginFile, WasmPluginError> {
    let limits = limits.validate()?;
    let validated = validated_plugin_path(path, approved_roots)?;
    load_validated_plugin_file(validated, limits)
}

fn load_validated_plugin_file(
    validated: ValidatedPluginPath,
    limits: WasmSandboxLimits,
) -> Result<WasmPluginFile, WasmPluginError> {
    if validated.metadata.len() > limits.max_module_bytes {
        return Err(WasmPluginError::Oversized {
            path: validated.requested,
            max_bytes: limits.max_module_bytes,
        });
    }

    let mut bytes = Vec::new();
    validated
        .file
        .take(limits.max_module_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| WasmPluginError::Io {
            path: validated.requested.clone(),
            source,
        })?;
    if bytes.len() as u64 > limits.max_module_bytes {
        return Err(WasmPluginError::Oversized {
            path: validated.requested,
            max_bytes: limits.max_module_bytes,
        });
    }

    let sha256_hex = sha256_hex(&bytes);
    Ok(WasmPluginFile {
        path: validated.requested,
        bytes,
        sha256_hex,
    })
}

fn open_plugin_file(
    canonical: &Path,
    requested: &Path,
    approved_root: &Path,
) -> Result<(fs::File, fs::Metadata), WasmPluginError> {
    reject_non_normal_components(canonical)?;
    reject_non_normal_components(approved_root)?;
    if !canonical.is_absolute()
        || !approved_root.is_absolute()
        || !canonical.starts_with(approved_root)
    {
        return Err(WasmPluginError::OutsideApprovedRoots {
            path: requested.to_path_buf(),
        });
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Check the opened handle without waiting for a FIFO writer, even if
        // the leaf changes after path validation. Regular-file reads are unchanged.
        options.custom_flags(WASM_PLUGIN_OPEN_FLAGS);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(WASM_PLUGIN_OPEN_REPARSE_POINT);
    }

    let file = options
        .open(canonical)
        .map_err(|source| WasmPluginError::Io {
            path: requested.to_path_buf(),
            source,
        })?;
    let metadata = file.metadata().map_err(|source| WasmPluginError::Io {
        path: requested.to_path_buf(),
        source,
    })?;
    if metadata_is_link(&metadata) || !metadata.is_file() {
        return Err(WasmPluginError::UnsafePath {
            path: requested.to_path_buf(),
            message: "plugin handle must be a regular file",
        });
    }
    Ok((file, metadata))
}

pub fn validate_plugin_path(
    path: &Path,
    approved_roots: &[PathBuf],
) -> Result<(), WasmPluginError> {
    validated_plugin_path(path, approved_roots).map(|_| ())
}

fn validated_plugin_path(
    path: &Path,
    approved_roots: &[PathBuf],
) -> Result<ValidatedPluginPath, WasmPluginError> {
    if !path.is_absolute() {
        return Err(WasmPluginError::RelativePath {
            path: path.to_path_buf(),
        });
    }
    reject_non_normal_components(path)?;
    reject_symlink_components(path)?;

    let plugin_canonical = path.canonicalize().map_err(|source| WasmPluginError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    for root in approved_roots {
        if !root.is_absolute() {
            continue;
        }
        reject_non_normal_components(root)?;
        reject_symlink_components(root)?;
        let root_metadata = fs::symlink_metadata(root).map_err(|source| WasmPluginError::Io {
            path: root.clone(),
            source,
        })?;
        if metadata_is_link(&root_metadata) || !root_metadata.is_dir() {
            return Err(WasmPluginError::UnsafePath {
                path: root.clone(),
                message: "approved root must be a real directory",
            });
        }
        let root_canonical = root.canonicalize().map_err(|source| WasmPluginError::Io {
            path: root.clone(),
            source,
        })?;
        if plugin_canonical.starts_with(&root_canonical) {
            let (file, metadata) = open_plugin_file(&plugin_canonical, path, &root_canonical)?;
            return Ok(ValidatedPluginPath {
                requested: path.to_path_buf(),
                metadata,
                file,
            });
        }
    }

    Err(WasmPluginError::OutsideApprovedRoots {
        path: path.to_path_buf(),
    })
}

fn reject_non_normal_components(path: &Path) -> Result<(), WasmPluginError> {
    if path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(WasmPluginError::NonNormalComponent {
            path: path.to_path_buf(),
        });
    }
    #[cfg(windows)]
    if !crate::windows_plugin_disk_path(path) {
        return Err(WasmPluginError::UnsafePath {
            path: path.to_path_buf(),
            message: "expected a regular drive-based path",
        });
    }
    Ok(())
}

fn reject_symlink_components(path: &Path) -> Result<(), WasmPluginError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        // A Windows prefix is not a filesystem root until RootDir is appended.
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        let metadata = fs::symlink_metadata(&current).map_err(|source| WasmPluginError::Io {
            path: current.clone(),
            source,
        })?;
        if metadata_is_link(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
            return Err(WasmPluginError::UnsafePath {
                path: current,
                message: "path contains a link or special file",
            });
        }
    }
    Ok(())
}

fn metadata_is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        metadata.file_attributes() & WASM_PLUGIN_FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
#[cfg(unix)]
#[path = "file_contract_tests.rs"]
mod contract_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn plugin_loader_accepts_regular_file_under_approved_root() {
        let directory = tempfile::tempdir().unwrap();
        let plugin = directory.path().join("plugin.wasm");
        fs::write(&plugin, b"\0asm\x01\0\0\0").unwrap();

        let loaded = load_plugin_file(
            &plugin,
            &[directory.path().to_path_buf()],
            WasmSandboxLimits::default(),
        )
        .unwrap();

        assert_eq!(loaded.path(), plugin.as_path());
        assert_eq!(loaded.bytes(), b"\0asm\x01\0\0\0");
        assert_eq!(
            loaded.sha256_hex(),
            "93a44bbb96c751218e4c00d479e4c14358122a389acca16205b1e4d0dc5f9476"
        );
    }

    #[test]
    fn open_helper_rejects_outside_and_parent_traversal_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let approved = root.join("approved");
        let sibling = root.join("approved-sibling");
        fs::create_dir(&approved).unwrap();
        fs::create_dir(&sibling).unwrap();
        let plugin = sibling.join("plugin.wasm");
        fs::write(&plugin, b"\0asm\x01\0\0\0").unwrap();
        assert!(matches!(
            open_plugin_file(&plugin, &plugin, &approved),
            Err(WasmPluginError::OutsideApprovedRoots { .. })
        ));
        // PathBuf::push normalizes parent components in Windows verbatim paths.
        let mut traversal = approved.as_os_str().to_os_string();
        for component in ["..", "approved-sibling", "plugin.wasm"] {
            traversal.push(std::path::MAIN_SEPARATOR_STR);
            traversal.push(component);
        }
        let traversal = PathBuf::from(traversal);
        assert!(matches!(
            open_plugin_file(&traversal, &traversal, &approved),
            Err(WasmPluginError::NonNormalComponent { .. })
        ));
    }

    #[test]
    fn plugin_loader_accepts_canonical_regular_file_under_canonical_root() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let plugin = root.join("canonical.wasm");
        fs::write(&plugin, b"\0asm\x01\0\0\0").unwrap();
        let loaded = load_plugin_file(&plugin, &[root], WasmSandboxLimits::default()).unwrap();
        assert_eq!(loaded.bytes(), b"\0asm\x01\0\0\0");
    }

    #[cfg(windows)]
    #[test]
    fn plugin_loader_rejects_drive_relative_path() {
        assert!(matches!(
            load_plugin_file(
                Path::new(r"C:plugin.wasm"),
                &[PathBuf::from(r"C:\")],
                WasmSandboxLimits::default(),
            ),
            Err(WasmPluginError::RelativePath { .. })
        ));
    }

    #[test]
    fn validated_plugin_load_reads_retained_handle_after_path_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let plugin = directory.path().join("plugin.wasm");
        let displaced = directory.path().join("plugin-original.wasm");
        fs::write(&plugin, b"original plugin bytes").unwrap();
        let validated = validated_plugin_path(&plugin, &[directory.path().to_path_buf()]).unwrap();

        fs::rename(&plugin, &displaced).unwrap();
        fs::write(&plugin, b"replacement plugin bytes").unwrap();
        let loaded = load_validated_plugin_file(validated, WasmSandboxLimits::default()).unwrap();

        assert_eq!(loaded.bytes(), b"original plugin bytes");
        assert_eq!(fs::read(plugin).unwrap(), b"replacement plugin bytes");
    }

    #[test]
    fn plugin_loader_rejects_symlinked_plugin() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let real = directory.path().join("real.wasm");
        #[cfg(unix)]
        let link = directory.path().join("link.wasm");
        #[cfg(unix)]
        fs::write(&real, b"\0asm\x01\0\0\0").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        let link = {
            let real_root = directory.path().join("real");
            let junction = directory.path().join("link");
            fs::create_dir(&real_root).unwrap();
            fs::write(real_root.join("plugin.wasm"), b"\0asm\x01\0\0\0").unwrap();
            create_directory_junction(&junction, &real_root);
            junction.join("plugin.wasm")
        };

        let error = load_plugin_file(
            &link,
            &[directory.path().to_path_buf()],
            WasmSandboxLimits::default(),
        )
        .unwrap_err();
        #[cfg(windows)]
        fs::remove_dir(link.parent().unwrap()).unwrap();

        assert!(matches!(error, WasmPluginError::UnsafePath { .. }));
    }

    #[test]
    fn plugin_loader_rejects_symlinked_approved_root() {
        let directory = tempfile::tempdir().unwrap();
        let real_root = directory.path().join("plugins");
        let root_link = directory.path().join("plugins-link");
        fs::create_dir(&real_root).unwrap();
        let plugin = real_root.join("plugin.wasm");
        fs::write(&plugin, b"\0asm\x01\0\0\0").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_root, &root_link).unwrap();
        #[cfg(windows)]
        create_directory_junction(&root_link, &real_root);

        let error = load_plugin_file(
            &plugin,
            std::slice::from_ref(&root_link),
            WasmSandboxLimits::default(),
        )
        .unwrap_err();
        #[cfg(windows)]
        fs::remove_dir(&root_link).unwrap();

        assert!(matches!(error, WasmPluginError::UnsafePath { .. }));
    }

    #[cfg(windows)]
    fn create_directory_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "failed to create test directory junction");
    }

    #[test]
    fn plugin_loader_rejects_outside_approved_roots() {
        let approved = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let plugin = outside.path().join("plugin.wasm");
        fs::write(&plugin, b"\0asm\x01\0\0\0").unwrap();

        let error = load_plugin_file(
            &plugin,
            &[approved.path().to_path_buf()],
            WasmSandboxLimits::default(),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            WasmPluginError::OutsideApprovedRoots { .. }
        ));
    }

    #[test]
    fn plugin_loader_rejects_oversized_file() {
        let directory = tempfile::tempdir().unwrap();
        let plugin = directory.path().join("plugin.wasm");
        fs::write(&plugin, b"\0asm\x01\0\0\0").unwrap();

        let error = load_plugin_file(
            &plugin,
            &[directory.path().to_path_buf()],
            WasmSandboxLimits {
                max_module_bytes: 4,
                ..WasmSandboxLimits::default()
            },
        )
        .unwrap_err();

        assert!(matches!(error, WasmPluginError::Oversized { .. }));
    }
}
