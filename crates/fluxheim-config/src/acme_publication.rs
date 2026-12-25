//! Shared disk layout for a managed challenge and its publisher's OS lease.
use std::{fs::File, io, path::Path};

pub const ORDER_DIR: &str = ".fluxheim-order";
pub const ACTIVE_DIR: &str = "active";
pub const LEASE: &str = ".fluxheim-acme.lock";
pub const MAX_HTTP_01_TOKEN_BYTES: usize = 255;

/// Shared by the gateway and companion. Only the readable slug is normalized;
/// the full digest binds the exact configured name, including case.
#[cfg(feature = "acme")]
pub fn managed_certificate_segment(vhost_name: &str) -> String {
    let normalized = vhost_name.trim().to_ascii_lowercase();
    let mut slug = String::with_capacity(normalized.len().min(48));
    let mut last_was_separator = false;

    for character in normalized.chars() {
        let safe = character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-');
        let next = if safe { character } else { '-' };
        if next == '-' && last_was_separator {
            continue;
        }
        last_was_separator = next == '-';
        slug.push(next);
        if slug.len() >= 48 {
            break;
        }
    }

    let slug = slug.trim_matches(['.', '_', '-']);
    let slug = if slug.is_empty() { "vhost" } else { slug };
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let mut segment = format!("{slug}-");
    segment.reserve(64);
    for byte in Sha256::digest(vhost_name.as_bytes()) {
        let _ = write!(segment, "{byte:02x}");
    }
    segment
}

pub fn valid_http_01_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_HTTP_01_TOKEN_BYTES
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Return a published file only while the owner of this generation is alive.
/// Readers never create directories or locks. A reader of an abandoned lease
/// takes a shared lock, so it cannot impersonate an exclusive publisher.
pub fn open_live_file(root: &Path, name: &str) -> io::Result<Option<File>> {
    if name != "fullchain.pem" && !valid_http_01_token(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let active = root.join(ORDER_DIR).join(ACTIVE_DIR);
    let lock_path = active.join(LEASE);
    if let Err(e) = std::fs::symlink_metadata(&lock_path) {
        return absent(e);
    }
    let lease = match crate::fs_trust::open_regular_file(&lock_path) {
        Ok(file) => file,
        Err(e) => return absent(e),
    };
    let payload = match crate::fs_trust::open_regular_file(&active.join(name)) {
        Ok(file) => file,
        Err(e) => return absent(e),
    };
    match lease.try_lock_shared() {
        Ok(()) => Ok(None),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Some(payload)),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

fn absent(e: io::Error) -> io::Result<Option<File>> {
    if e.kind() == io::ErrorKind::NotFound {
        Ok(None)
    } else {
        Err(e)
    }
}

#[cfg(test)]
mod tests {
    use super::{open_live_file, valid_http_01_token};

    #[test]
    fn token_limit_applies_to_publication_reader() {
        let root = tempfile::tempdir().unwrap();
        let maximum = "a".repeat(255);
        let oversized = "a".repeat(256);
        assert!(valid_http_01_token(&maximum));
        assert!(!valid_http_01_token(&oversized));
        assert!(open_live_file(root.path(), &maximum).unwrap().is_none());
        assert_eq!(
            open_live_file(root.path(), &oversized).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
