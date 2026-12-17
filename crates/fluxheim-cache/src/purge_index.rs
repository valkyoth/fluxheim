use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

#[path = "purge_admission.rs"]
mod admission;
pub use admission::PurgeReservation;

#[path = "purge_scan.rs"]
mod scan;
pub use scan::{CachePurgeMode, CachePurgeScanResult, CachePurgeSelector, CachePurgeVisit};
pub const MAX_SOFT_PURGE_BATCH: usize = 32;

#[derive(Debug, Clone)]
pub struct CachePurgeIndex {
    inner: Arc<RwLock<CachePurgeIndexInner>>,
    scans: Arc<scan::Scans>,
    max_entries: usize,
    max_bytes: usize,
}

#[derive(Debug, Default)]
struct CachePurgeIndexInner {
    entries: HashMap<String, CachePurgeIndexEntry>,
    order: BTreeMap<u64, String>,
    positions: HashMap<String, u64>,
    sequence: u64,
    exhausted: bool,
    pending: std::collections::HashSet<String>,
    charged: usize,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CachePurgeIndexEntry {
    pub combined_key: String,
    pub primary_key: String,
    pub user_tag: String,
    pub path: Option<String>,
    pub cache_tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct CacheIndexedPurgeResult {
    pub examined: usize,
    pub matched: usize,
    pub purged: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct DiskInspectionCounts {
    pub expired: usize,
    pub invalid: usize,
    pub missing: usize,
    pub unreadable: usize,
}

impl DiskInspectionCounts {
    pub fn accumulate(&mut self, other: Self) {
        self.expired = self.expired.saturating_add(other.expired);
        self.invalid = self.invalid.saturating_add(other.invalid);
        self.missing = self.missing.saturating_add(other.missing);
        self.unreadable = self.unreadable.saturating_add(other.unreadable);
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct CacheStalePurgeResult {
    pub disk_inspection: DiskInspectionCounts,
    pub examined: usize,
    pub scanned: usize,
    pub stale: usize,
    pub purged: usize,
    pub truncated: bool,
}

impl CachePurgeIndex {
    pub const MAX_ENTRIES: usize = 1_000_000;
    const MAX_BYTES: usize = 128 * 1024 * 1024;

    /// Scale metadata with the configured tier while retaining global hard
    /// ceilings. Small tiers still need room for a full key and its tags.
    pub fn for_storage(storage_bytes: u64, row_limit: usize) -> Self {
        let bytes = usize::try_from(storage_bytes).unwrap_or(usize::MAX);
        Self::with_limits(
            row_limit.min(bytes / 64 + 1),
            bytes.saturating_mul(4).max(1024 * 1024),
        )
    }

    pub fn new() -> Self {
        Self::with_limits(Self::MAX_ENTRIES, Self::MAX_BYTES)
    }

    pub fn with_limits(entries: usize, bytes: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(CachePurgeIndexInner::default())),
            scans: Arc::new(scan::Scans::new()),
            max_entries: entries.min(Self::MAX_ENTRIES),
            max_bytes: bytes.min(Self::MAX_BYTES),
        }
    }

    pub fn insert(
        &self,
        combined_key: String,
        primary_key: String,
        user_tag: String,
    ) -> std::io::Result<()> {
        let path = cache_primary_component(&primary_key, "path");
        self.insert_with_path_and_tags(combined_key, primary_key, user_tag, path, Vec::new())
    }

    pub fn insert_with_path(
        &self,
        combined_key: String,
        primary_key: String,
        user_tag: String,
        path: Option<String>,
    ) -> std::io::Result<()> {
        self.insert_with_path_and_tags(combined_key, primary_key, user_tag, path, Vec::new())
    }

    pub fn insert_with_path_and_tags(
        &self,
        combined_key: String,
        primary_key: String,
        user_tag: String,
        path: Option<String>,
        cache_tags: Vec<String>,
    ) -> std::io::Result<()> {
        self.reserve(CachePurgeIndexEntry {
            combined_key,
            primary_key,
            user_tag,
            path,
            cache_tags,
        })?
        .commit()
    }

    pub fn remove_combined(&self, combined_key: &str) -> bool {
        let Ok(mut inner) = self.inner.write() else {
            return false;
        };
        let Some(removed) = inner.entries.remove(combined_key) else {
            return false;
        };
        inner.charged = inner.charged.saturating_sub(removed.charge());
        if let Some(position) = inner.positions.remove(combined_key) {
            inner.order.remove(&position);
        }
        true
    }

    pub fn contains_combined(&self, combined_key: &str) -> bool {
        let Ok(inner) = self.inner.read() else {
            return false;
        };
        inner.entries.contains_key(combined_key)
    }

    pub fn contains_entry(&self, entry: &CachePurgeIndexEntry) -> bool {
        self.inner
            .read()
            .is_ok_and(|inner| inner.entries.get(&entry.combined_key) == Some(entry))
    }

    #[doc(hidden)]
    pub fn move_combined_keys_to_back(&self, combined_keys: &[String]) {
        if combined_keys.is_empty() {
            return;
        }
        let Ok(mut inner) = self.inner.write() else {
            return;
        };
        for key in combined_keys {
            if !inner.entries.contains_key(key) {
                continue;
            }
            if inner
                .sequence
                .checked_add(inner.pending.len() as u64)
                .and_then(|n| n.checked_add(1))
                .is_none()
            {
                inner.exhausted = true;
                return;
            }
            let sequence = inner.sequence.saturating_add(1);
            inner.sequence = sequence;
            if let Some(previous) = inner.positions.insert(key.clone(), sequence) {
                inner.order.remove(&previous);
            }
            inner.order.insert(sequence, key.clone());
        }
    }

    pub fn combined_keys_for_primary(&self, primary_key: &str) -> Vec<String> {
        let Ok(inner) = self.inner.read() else {
            return Vec::new();
        };
        inner
            .entries
            .values()
            .filter(|entry| entry.primary_key == primary_key)
            .map(|entry| entry.combined_key.clone())
            .collect()
    }

    pub fn entries_with_prefix(&self, prefix: &str, limit: usize) -> Vec<CachePurgeIndexEntry> {
        if prefix.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.entries_matching(limit, |entry| entry.combined_key.starts_with(prefix))
    }

    pub fn entries_for_user_tag(&self, user_tag: &str, limit: usize) -> Vec<CachePurgeIndexEntry> {
        if user_tag.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.entries_matching(limit, |entry| entry.user_tag == user_tag)
    }

    pub fn entries_for_user_tag_path_prefix(
        &self,
        user_tag: &str,
        path_prefix: &str,
        limit: usize,
    ) -> Vec<CachePurgeIndexEntry> {
        if user_tag.is_empty() || path_prefix.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.entries_matching(limit, |entry| {
            entry.user_tag == user_tag
                && entry
                    .path
                    .as_deref()
                    .is_some_and(|path| path.starts_with(path_prefix))
        })
    }

    pub fn entries_for_user_tag_path_exact(
        &self,
        user_tag: &str,
        path_exact: &str,
        limit: usize,
    ) -> Vec<CachePurgeIndexEntry> {
        if user_tag.is_empty() || path_exact.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.entries_matching(limit, |entry| {
            entry.user_tag == user_tag
                && entry.path.as_deref().is_some_and(|path| path == path_exact)
        })
    }

    pub fn entries_for_user_tag_path_pattern(
        &self,
        user_tag: &str,
        path_pattern: &str,
        limit: usize,
    ) -> Vec<CachePurgeIndexEntry> {
        if user_tag.is_empty() || path_pattern.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.entries_matching(limit, |entry| {
            entry.user_tag == user_tag
                && entry
                    .path
                    .as_deref()
                    .is_some_and(|path| cache_path_wildcard_matches(path_pattern, path))
        })
    }

    pub fn entries_for_user_tag_cache_tag(
        &self,
        user_tag: &str,
        cache_tag: &str,
        limit: usize,
    ) -> Vec<CachePurgeIndexEntry> {
        if user_tag.is_empty() || cache_tag.is_empty() || limit == 0 {
            return Vec::new();
        }
        self.entries_matching(limit, |entry| {
            entry.user_tag == user_tag && entry.cache_tags.iter().any(|tag| tag == cache_tag)
        })
    }

    fn entries_matching(
        &self,
        limit: usize,
        matches: impl Fn(&CachePurgeIndexEntry) -> bool,
    ) -> Vec<CachePurgeIndexEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let Ok(inner) = self.inner.read() else {
            return Vec::new();
        };
        inner
            .order
            .values()
            .filter_map(|key| inner.entries.get(key))
            .filter(|entry| matches(entry))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        let Ok(inner) = self.inner.read() else {
            return 0;
        };
        inner.entries.len()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for CachePurgeIndex {
    fn default() -> Self {
        Self::new()
    }
}

#[doc(hidden)]
pub fn cache_path_wildcard_matches(pattern: &str, path: &str) -> bool {
    let Some((prefix, tail)) = pattern.split_once('*') else {
        return pattern == path;
    };
    // Reserve the final occurrence of the suffix before consuming any
    // interior literals. Neither anchor can overlap the other matches.
    let mut parts = tail.split('*');
    let suffix = parts.next_back().unwrap_or_default();
    let Some(mut rest) = path
        .strip_prefix(prefix)
        .and_then(|p| p.strip_suffix(suffix))
    else {
        return false;
    };
    for part in parts.filter(|part| !part.is_empty()) {
        let Some((_, after)) = rest.split_once(part) else {
            return false;
        };
        rest = after;
    }
    true
}

#[doc(hidden)]
pub fn cache_primary_component(primary_key: &str, name: &str) -> Option<String> {
    let mut rest = primary_key
        .strip_prefix("fluxheim-image-v1;")
        .or_else(|| primary_key.strip_prefix("fluxheim-fastcgi-v1;"))
        .unwrap_or(primary_key);
    while !rest.is_empty() {
        let (component, after_component) = rest.split_once(':')?;
        let (len, after_len) = after_component.split_once(':')?;
        let len = len.parse::<usize>().ok()?;
        let bytes = after_len.as_bytes();
        if bytes.len() < len {
            return None;
        }
        let value = std::str::from_utf8(&bytes[..len]).ok()?;
        let after_value = &after_len[len..];
        rest = after_value.strip_prefix(';')?;
        if component == name {
            return Some(value.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{CachePurgeIndex, cache_path_wildcard_matches, cache_primary_component};

    #[test]
    fn wildcard_matches_absolute_path_patterns() {
        assert!(cache_path_wildcard_matches(
            "/media/*/thumb.png",
            "/media/a/thumb.png"
        ));
        assert!(cache_path_wildcard_matches(
            "/media/*",
            "/media/a/thumb.png"
        ));
        assert!(!cache_path_wildcard_matches(
            "/media/*/thumb.png",
            "/asset/thumb.png"
        ));
        assert!(!cache_path_wildcard_matches(
            "/media/*/thumb.png",
            "/media/a/full.png"
        ));
    }

    #[test]
    fn wildcard_reserves_both_anchors_before_matching_interior_literals() {
        for (pattern, path, expected) in [
            ("*/admin", "/admin/x/admin", true),
            ("*/admin", "/admin/x/admin/", false),
            ("/a*/a", "/a/a/a", true),
            ("/a*/a", "/a", false),
            ("/a*/a", "/b/a/a", false),
            ("*ab*ab", "ababab", true),
            ("*ab*ab", "ab", false),
            ("*aba*aba", "ababa", false),
            ("/foo**bar***end", "/foobarendend", true),
            ("/foo*bar*baz*", "/foobazbar", false),
            ("/a*b", "/ab", true),
            ("*\u{e9}", "/\u{e9}/\u{e9}", true),
            ("**", "", true),
            ("/exact", "/exact", true),
            ("/exact", "/exact/exact", false),
            ("", "x", false),
        ] {
            assert_eq!(
                cache_path_wildcard_matches(pattern, path),
                expected,
                "{pattern:?} against {path:?}"
            );
        }
    }

    #[test]
    fn primary_component_reads_length_delimited_path() {
        let primary = "fluxheim-image-v1;namespace:14:cache-vhost-v1;method:3:GET;host:10:cache.test;path:10:/a:b;c.png;query:0:;";
        assert_eq!(
            cache_primary_component(primary, "path").as_deref(),
            Some("/a:b;c.png")
        );
        assert_eq!(
            cache_primary_component(primary, "method").as_deref(),
            Some("GET")
        );
        assert_eq!(cache_primary_component(primary, "missing"), None);
    }

    #[test]
    fn purge_index_preserves_insertion_order() {
        let index = CachePurgeIndex::new();
        index
            .insert_with_path(
                "combined-a".to_owned(),
                "primary-a".to_owned(),
                "tag".to_owned(),
                Some("/a".to_owned()),
            )
            .unwrap();
        index
            .insert_with_path(
                "combined-b".to_owned(),
                "primary-b".to_owned(),
                "tag".to_owned(),
                Some("/b".to_owned()),
            )
            .unwrap();

        let entries = index.entries_for_user_tag("tag", 10);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.combined_key.as_str())
                .collect::<Vec<_>>(),
            ["combined-a", "combined-b"]
        );
    }
}
