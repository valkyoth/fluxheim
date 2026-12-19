use std::time::Instant;

use fluxheim_cache::purge_index::{
    CacheIndexedPurgeResult, CachePurgeMode, CachePurgeSelector, CachePurgeVisit,
    CacheStalePurgeResult,
};

use super::{NativeDiskCache, NativeDiskCacheBackend, NativeDiskCacheLocation};

impl NativeDiskCache {
    pub(super) fn purge_primary(&self, primary_key: &str, combined_key: &str) -> bool {
        let mut purged = self.remove_combined(combined_key);
        let variant_keys =
            self.with_state(|state| state.purge_index.combined_keys_for_primary(primary_key));
        for variant_key in variant_keys {
            purged |= self.remove_combined(&variant_key);
        }
        purged
    }

    pub(super) fn purge_user_tag(
        &self,
        user_tag: &str,
        limit: usize,
        soft: bool,
    ) -> CacheIndexedPurgeResult {
        self.purge_indexed_entries(CachePurgeSelector::Scope(user_tag), limit, soft)
    }

    pub(super) fn purge_path_prefix(
        &self,
        user_tag: &str,
        path_prefix: &str,
        limit: usize,
        soft: bool,
    ) -> CacheIndexedPurgeResult {
        self.purge_indexed_entries(
            CachePurgeSelector::Prefix(user_tag, path_prefix),
            limit,
            soft,
        )
    }

    pub(super) fn purge_path_exact(
        &self,
        user_tag: &str,
        path_exact: &str,
        limit: usize,
        soft: bool,
    ) -> CacheIndexedPurgeResult {
        self.purge_indexed_entries(CachePurgeSelector::Exact(user_tag, path_exact), limit, soft)
    }

    pub(super) fn purge_cache_tag(
        &self,
        user_tag: &str,
        cache_tag: &str,
        limit: usize,
        soft: bool,
    ) -> CacheIndexedPurgeResult {
        self.purge_indexed_entries(CachePurgeSelector::Tag(user_tag, cache_tag), limit, soft)
    }

    pub(super) fn purge_path_pattern(
        &self,
        user_tag: &str,
        path_pattern: &str,
        limit: usize,
        soft: bool,
    ) -> CacheIndexedPurgeResult {
        self.purge_indexed_entries(
            CachePurgeSelector::Pattern(user_tag, path_pattern),
            limit,
            soft,
        )
    }

    pub(super) fn purge_stale(
        &self,
        user_tag: &str,
        limit: usize,
        dry_run: bool,
    ) -> CacheStalePurgeResult {
        self.purge_stale_entries(CachePurgeSelector::Scope(user_tag), limit, dry_run)
    }

    fn purge_indexed_entries(
        &self,
        selector: CachePurgeSelector<'_>,
        limit: usize,
        soft: bool,
    ) -> CacheIndexedPurgeResult {
        let now = Instant::now();
        let index = self.with_state(|state| state.purge_index.clone());
        let mode = if soft {
            CachePurgeMode::Soft
        } else {
            CachePurgeMode::Hard
        };
        let result = if soft && matches!(self.backend, NativeDiskCacheBackend::StorageBin(_)) {
            self.scan_soft_bin(&index, selector, limit)
        } else {
            index.scan(selector, mode, limit, |entry| {
                let Ok(_mutation) = self.try_lock_key_mutation(&entry.combined_key) else {
                    return CachePurgeVisit {
                        retry: true,
                        ..Default::default()
                    };
                };
                if !index.contains_entry(entry) {
                    return CachePurgeVisit {
                        retry: true,
                        ..Default::default()
                    };
                }
                if soft {
                    let Some(record) =
                        self.with_state(|state| state.objects.get(&entry.combined_key).cloned())
                    else {
                        self.with_state(|state| {
                            state.purge_index.remove_combined(&entry.combined_key);
                        });
                        return CachePurgeVisit::default();
                    };
                    let changed = self
                        .encode_soft_purge(entry, &record, now)
                        .and_then(|encoded| {
                            let NativeDiskCacheLocation::Filesystem(path) = &record.location else {
                                return Err(std::io::Error::other("unexpected soft purge backend"));
                            };
                            if let Some(bytes) = encoded {
                                self.write_object_atomically(path, &bytes)?;
                                return Ok(true);
                            }
                            Ok(false)
                        });
                    match changed {
                        Ok(purged) => {
                            return CachePurgeVisit {
                                purged,
                                ..Default::default()
                            };
                        }
                        Err(_) => {
                            return CachePurgeVisit {
                                retry: true,
                                ..Default::default()
                            };
                        }
                    }
                }
                let purged = self.remove_combined_locked(&entry.combined_key);
                let retry = !purged
                    && self.with_state(|state| state.objects.contains_key(&entry.combined_key));
                CachePurgeVisit {
                    purged,
                    retry,
                    ..Default::default()
                }
            })
        };
        CacheIndexedPurgeResult {
            examined: result.examined,
            matched: result.matched,
            purged: result.purged,
            truncated: result.truncated,
        }
    }

    fn purge_stale_entries(
        &self,
        selector: CachePurgeSelector<'_>,
        limit: usize,
        dry_run: bool,
    ) -> CacheStalePurgeResult {
        use fluxheim_cache::{
            CacheObjectFreshnessState as Freshness, purge_index::CachePurgeScanResult,
        };
        use std::io::ErrorKind;
        let index = self.with_state(|state| state.purge_index.clone());
        let mode = if dry_run {
            CachePurgeMode::DryRun
        } else {
            CachePurgeMode::Stale
        };
        let mut counts = CacheStalePurgeResult::default();
        let result = index.scan_batch(selector, mode, limit, |entries| {
            let mut result = CachePurgeScanResult::default();
            for (sequence, entry) in entries {
                let key = &entry.combined_key;
                let Ok(guard) = self.try_lock_key_read(key) else {
                    result.truncated = true;
                    continue;
                };
                if !index.is_current_generation(key, sequence) {
                    result.truncated = true;
                    continue;
                }
                let Some(record) = self.with_state(|s| s.objects.get(key).cloned()) else {
                    counts.disk_inspection.missing += 1;
                    continue;
                };
                // Pin the extent through reading and classification, never through removal.
                let inspected = self.inspect_stale_record(key, &record);
                drop(guard);
                match inspected {
                    Ok(state) => {
                        counts.scanned += 1;
                        if state == Freshness::Fresh {
                            continue;
                        }
                        result.stale += 1;
                        counts.disk_inspection.expired += usize::from(state == Freshness::Expired);
                        if !dry_run {
                            if self.remove_if_unchanged(key, &record).unwrap_or(false) {
                                result.purged += 1;
                            } else {
                                result.truncated = true;
                            }
                        }
                    }
                    Err(e) => match e.kind() {
                        ErrorKind::WouldBlock => result.truncated = true,
                        ErrorKind::InvalidData | ErrorKind::UnexpectedEof => {
                            counts.disk_inspection.invalid += 1
                        }
                        ErrorKind::NotFound => counts.disk_inspection.missing += 1,
                        _ => counts.disk_inspection.unreadable += 1,
                    },
                }
            }
            result
        });
        CacheStalePurgeResult {
            examined: result.examined,
            stale: result.stale,
            purged: result.purged,
            truncated: result.truncated,
            ..counts
        }
    }

    fn inspect_stale_record(
        &self,
        key: &str,
        record: &super::NativeDiskCacheRecord,
    ) -> std::io::Result<fluxheim_cache::CacheObjectFreshnessState> {
        use super::native_http1_cache_meta::{decode_disk_entry, freshness};
        let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        if matches!(record.location, NativeDiskCacheLocation::StorageBin(loc) if loc.len > super::native_disk_cache_read_limit(self.max_object_bytes))
        {
            return Err(invalid());
        }
        let object = self.read_record(record, key)?;
        if object.combined_key.as_deref() != Some(key) {
            return Err(invalid());
        }
        let entry = decode_disk_entry(&object).ok_or_else(invalid)?;
        if *entry.body_sha256 != super::native_cache_body_sha256(&entry.body) {
            return Err(invalid());
        }
        Ok(freshness(&entry))
    }
}
