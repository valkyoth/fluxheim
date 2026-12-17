use std::path::{Component, Path, Prefix};

/// Check syntax only. A successful check does not replace inspecting the opened handle.
pub fn windows_plugin_disk_path(path: &Path) -> bool {
    let mut components = path.components();
    matches!(
        components.next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    ) && components.next() == Some(Component::RootDir)
        && components.all(|component| match component {
            Component::Normal(name) => name.to_str().is_some_and(ordinary_name),
            _ => false,
        })
}

/// Match the two drive-prefix spellings without changing the path passed to
/// the filesystem. The caller also checks both canonical paths independently.
pub(crate) fn within_drive_root(path: &Path, root: &Path) -> bool {
    fn split(path: &Path) -> Option<(u8, &Path)> {
        let mut components = path.components();
        let Component::Prefix(prefix) = components.next()? else {
            return None;
        };
        let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
            return None;
        };
        if components.next()? != Component::RootDir {
            return None;
        }
        Some((drive.to_ascii_uppercase(), components.as_path()))
    }

    matches!((split(path), split(root)), (Some((drive, tail)), Some((base, dir)))
        if drive == base && tail.starts_with(dir))
}

fn ordinary_name(name: &str) -> bool {
    if name.ends_with(['.', ' '])
        || name.contains([':', '/', '\\'])
        || name.chars().any(|c| c.is_control())
    {
        return false;
    }
    // A DOS device name remains reserved when followed by an extension.
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(suffix.as_bytes(), [b'1'..=b'9'])
                || matches!(suffix, "\u{00b9}" | "\u{00b2}" | "\u{00b3}")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WasmPluginError, WasmSandboxLimits, load_plugin_file, validate_plugin_path};

    #[test]
    fn requested_path_comparison_only_normalizes_the_drive_prefix() {
        for root in [r"C:\service\plugins", r"\\?\C:\service\plugins"] {
            let root = Path::new(root);
            for path in [
                r"c:\service\plugins\approved.wasm",
                r"\\?\C:\service\plugins\approved.wasm",
            ] {
                assert!(within_drive_root(Path::new(path), root));
            }
            for path in [
                r"\\?\D:\service\plugins\approved.wasm",
                r"C:\service\plugins-old\approved.wasm",
                r"\\?\C:\other\plugins\approved.wasm",
                r"C:service\plugins\approved.wasm",
                r"\\other\service\plugins\approved.wasm",
            ] {
                assert!(!within_drive_root(Path::new(path), root), "{path}");
            }
        }
        let short = Path::new(r"C:\Users\RUNNER~1\plugins");
        let long = Path::new(r"\\?\C:\Users\runneradmin\plugins");
        assert!(!within_drive_root(&long.join("approved.wasm"), short));
        assert!(!within_drive_root(&short.join("approved.wasm"), long));
    }

    #[test]
    fn nested_disk_and_verbatim_paths_enforce_the_same_root() {
        let directory = tempfile::tempdir().unwrap();
        // TEMP can contain 8.3 aliases. Start both spellings from the same
        // resolved directory so this test changes only the drive prefix.
        let canonical_dir = directory.path().canonicalize().unwrap();
        let disk_dir = Path::new(
            canonical_dir
                .to_str()
                .unwrap()
                .strip_prefix(r"\\?\")
                .unwrap(),
        );
        assert!(matches!(
            disk_dir.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
        ));
        let root = disk_dir.join("approved");
        let nested = root.join("policy versions");
        let sibling = disk_dir.join("approved-previous");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        let plugin = nested.join("access.wasm");
        let outside = sibling.join("access.wasm");
        let bytes = b"\0asm\x01\0\0\0";
        std::fs::write(&plugin, bytes).unwrap();
        std::fs::write(&outside, bytes).unwrap();

        let canonical = root.canonicalize().unwrap();
        assert!(matches!(
            canonical.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_))
        ));
        for approved in [root, canonical] {
            let roots = std::slice::from_ref(&approved);
            for path in [&plugin, &plugin.canonicalize().unwrap()] {
                let loaded = load_plugin_file(path, roots, WasmSandboxLimits::default()).unwrap();
                assert_eq!(loaded.path(), path);
                assert_eq!(loaded.bytes(), bytes);
            }
            for path in [&outside, &outside.canonicalize().unwrap()] {
                assert!(matches!(
                    validate_plugin_path(path, roots),
                    Err(WasmPluginError::OutsideApprovedRoots { .. })
                ));
            }
        }
    }

    #[test]
    fn only_dos_drive_and_canonical_drive_forms_are_accepted() {
        for path in [
            r"C:\service\plugins\test.wasm",
            r"\\?\D:\service\plugins\COM10.wasm",
        ] {
            assert!(windows_plugin_disk_path(Path::new(path)), "{path}");
        }
        for path in [
            r"C:test.wasm",
            r"\\.\pipe\demo",
            r"\\server\share\plugins\test.wasm",
            r"\\?\UNC\server\share\plugins\test.wasm",
            r"\\?\GLOBALROOT\Device\demo",
            r"\\?\C:\service\plugins\nul.wasm",
            r"C:\service\COM1\test.wasm",
            r"C:\service\plugins\CoN .wasm",
            r"C:\service\plugins\test.wasm:stream",
            r"C:\service\plugins\test.wasm.",
            "C:\\service\\plugins\\Lpt\u{00b9}.wasm",
        ] {
            // Lexical checks must not contact the filesystem.
            assert!(!windows_plugin_disk_path(Path::new(path)), "{path}");
        }
        assert!(matches!(
            validate_plugin_path(Path::new(r"C:\service\plugins\test.wasm:stream"), &[]),
            Err(WasmPluginError::UnsafePath { .. })
        ));
    }
}
