use sha2::{Digest, Sha256};
use std::{
    io::{self, Read as _},
    path::Path,
};

use super::MAX_HTTP_01_KEY_AUTHORIZATION_BYTES;

pub(super) fn normalized_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(super) use fluxheim_config::acme_publication::managed_certificate_segment;

pub(super) const NAME_FILE: &str = ".fluxheim-name";
const NAME_LIMIT: usize = 4096;

fn managed_segment(directory: &Path) -> Option<&str> {
    let name = directory.file_name()?.to_str()?;
    let (_, hash) = name.rsplit_once('-')?;
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(name)
}

/// Never infer ownership from a short suffix or silently start a second
/// account/issuance lifecycle alongside legacy transaction journals.
pub(super) fn reject_legacy(directory: &Path) -> io::Result<()> {
    let Some(segment) = managed_segment(directory) else {
        return Ok(());
    };
    let old = directory.with_file_name(&segment[..segment.len() - 48]);
    match std::fs::symlink_metadata(old) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::other(
            "legacy ACME directory requires offline migration; see docs/guides/acme-recovery.md",
        )),
    }
}

/// Called under the directory's lifecycle lock. A migrated directory can
/// lack the binding until its first write. Never overwrite an existing one.
pub(super) fn check_binding(directory: &Path, expected: Option<&str>) -> io::Result<bool> {
    let Some(segment) = managed_segment(directory) else {
        return Ok(false);
    };
    if let Some(name) = expected
        && (name.len() > NAME_LIMIT || managed_certificate_segment(name) != segment)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = directory.join(NAME_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_file() => return Err(io::ErrorKind::InvalidData.into()),
        Ok(_) => {}
    }
    let mut name = String::new();
    fluxheim_config::fs_trust::open_regular_file(&path)?
        .take(NAME_LIMIT as u64 + 1)
        .read_to_string(&mut name)?;
    if name.len() > NAME_LIMIT
        || managed_certificate_segment(&name) != segment
        || expected.is_some_and(|expected| expected != name)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACME directory name mismatch",
        ));
    }
    Ok(true)
}

pub(super) fn short_sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut value = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(value, "{byte:02x}");
    }
    value
}

pub(super) fn valid_http_01_key_authorization(value: &str) -> bool {
    let value = value.trim_end_matches(['\r', '\n']);
    !value.is_empty()
        && value.len() as u64 <= MAX_HTTP_01_KEY_AUTHORIZATION_BYTES
        && !value.bytes().any(|byte| {
            byte == b'\0' || byte == b'\r' || byte == b'\n' || byte < 0x20 || byte == 0x7f
        })
}
