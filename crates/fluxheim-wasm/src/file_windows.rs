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
    use crate::{WasmPluginError, validate_plugin_path};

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
