use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use fluxheim_cache::{StorageBinObjectLocation, write_storage_bin_index};

use super::{
    NativeDiskCache, NativeDiskCacheLocation, PURGE_CHECKPOINT_INTERVAL, SOFT_CHECKPOINT,
    native_storage_bin_index_entries, native_storage_bin_index_entries_with,
};

impl NativeDiskCache {
    pub(in crate::native_http1_cache) fn checkpoint_hard_purge(
        &self,
        changed: bool,
    ) -> std::io::Result<()> {
        let Some(flush) = &self.index_flush else {
            return Ok(());
        };
        let task = &flush.task;
        let mut publication = task
            .flush_lock
            .lock()
            .map_err(|_| std::io::Error::other("cache index unavailable"))?;
        if task.cold_published.load(Ordering::Acquire) || publication.empty {
            return Ok(());
        }
        let pending = task.removals_pending.swap(false, Ordering::AcqRel);
        let disabled = self.with_state(|s| s.bin_index.as_ref().is_some_and(|i| i.disabled));
        if !changed && !pending && !disabled {
            return Ok(());
        }
        task.dirty.swap(false, Ordering::AcqRel);
        let now = Instant::now();
        let result = if disabled {
            task.publish_cold()
        } else if publication
            .last_hard_snapshot
            .is_some_and(|t| now.saturating_duration_since(t) < PURGE_CHECKPOINT_INTERVAL)
        {
            // Bulk and repeated purges must not force a full index rewrite per
            // key. An empty durable index covers the batch until the worker
            // checkpoints the survivors. The live cache stays warm.
            write_storage_bin_index(&task.layout, &[]).map(|()| {
                publication.empty = true;
                task.dirty.store(true, Ordering::Release);
            })
        } else {
            publication.last_hard_snapshot = Some(now);
            self.with_state(|s| native_storage_bin_index_entries(s, task.index_key.as_deref()))
                .and_then(|entries| write_storage_bin_index(&task.layout, &entries))
        };
        if let Err(error) = result {
            log::error!(target: "fluxheim::security", "hard purge index publication failed; disabling fills: {error}");
            self.with_state_mut(|s| {
                if let Some(index) = &mut s.bin_index {
                    index.disabled = true;
                }
            });
            task.dirty.store(true, Ordering::Release);
            if !disabled && let Err(error) = task.publish_cold() {
                log::error!(target: "fluxheim::security", "hard purge empty recovery index could not be synced: {error}");
            }
            return Err(std::io::Error::other(
                "storage-bin purge durability could not be confirmed",
            ));
        }
        Ok(())
    }

    pub(in crate::native_http1_cache) fn scan_soft_bin(
        &self,
        index: &fluxheim_cache::CachePurgeIndex,
        selector: fluxheim_cache::purge_index::CachePurgeSelector<'_>,
        limit: usize,
    ) -> fluxheim_cache::purge_index::CachePurgeScanResult {
        use fluxheim_cache::purge_index::{
            CachePurgeMode, CachePurgeScanResult, MAX_SOFT_PURGE_BATCH,
        };
        let deferred = || CachePurgeScanResult {
            truncated: true,
            ..Default::default()
        };
        let Ok(mut last) = SOFT_CHECKPOINT.try_lock() else {
            return deferred();
        };
        let now = Instant::now();
        if last.is_some_and(|t| now.saturating_duration_since(t) < PURGE_CHECKPOINT_INTERVAL)
            || self.with_state(|s| s.bin_index.as_ref().is_some_and(|i| i.disabled))
        {
            return deferred();
        }
        // Denial precedes cursor advancement, body reads and scratch allocation.
        // Retain the process-wide slot through publication or rollback.
        index.scan_batch(
            selector,
            CachePurgeMode::Soft,
            limit.min(MAX_SOFT_PURGE_BATCH),
            |entries| self.soft_purge_bin_group(index, entries.collect(), now, &mut last),
        )
    }

    fn soft_purge_bin_group(
        &self,
        index: &fluxheim_cache::CachePurgeIndex,
        mut entries: Vec<(u64, &fluxheim_cache::CachePurgeIndexEntry)>,
        now: Instant,
        last: &mut Option<Instant>,
    ) -> fluxheim_cache::purge_index::CachePurgeScanResult {
        use crate::native_http1_cache::native_http1_cache_state::native_disk_cache_mutation_lock_stripe as stripe;
        use fluxheim_cache::purge_index::CachePurgeScanResult;
        let mut result = CachePurgeScanResult::default();
        entries.sort_unstable_by_key(|(_, e)| stripe(&e.combined_key));
        let mut guards = Vec::new();
        let mut staged = std::collections::HashMap::new();
        for group in
            entries.chunk_by(|(_, a), (_, b)| stripe(&a.combined_key) == stripe(&b.combined_key))
        {
            let Some((_, first)) = group.first() else {
                continue;
            };
            let Ok(guard) = self.try_lock_key_mutation(&first.combined_key) else {
                result.truncated = true;
                continue;
            };
            guards.push(guard);
            for &(sequence, entry) in group {
                let key = &entry.combined_key;
                if !index.is_current_generation(key, sequence) {
                    continue;
                }
                let Some(record) = self.with_state(|s| s.objects.get(key).cloned()) else {
                    result.truncated = true;
                    continue;
                };
                let NativeDiskCacheLocation::StorageBin(old) = record.location else {
                    result.truncated = true;
                    continue;
                };
                // Encode/write only one body at a time. Retain locations, not buffers.
                match self.encode_soft_purge(entry, &record, now) {
                    Ok(Some(bytes)) => {
                        *last = Some(Instant::now());
                        match self.write_encoded_object(key, &bytes) {
                            Ok(Some(NativeDiskCacheLocation::StorageBin(new))) => {
                                staged.insert(key.as_str(), (old, new));
                            }
                            _ => result.truncated = true,
                        }
                    }
                    Ok(None) => {}
                    Err(_) => result.truncated = true,
                }
            }
        }
        if !staged.is_empty() {
            if self.checkpoint_soft_group(&staged).is_ok() {
                result.purged = staged.len();
                for (old, _) in staged.values() {
                    result.truncated |= self.release_storage_bin_location(*old).is_err();
                }
            } else {
                result.truncated = true;
                self.persist_storage_bin_index();
                for (_, new) in staged.values() {
                    let _ = self.release_storage_bin_location(*new);
                }
            }
        }
        drop(guards);
        result
    }

    fn checkpoint_soft_group(
        &self,
        staged: &std::collections::HashMap<
            &str,
            (StorageBinObjectLocation, StorageBinObjectLocation),
        >,
    ) -> std::io::Result<()> {
        let task = &self
            .index_flush
            .as_ref()
            .ok_or_else(|| std::io::Error::other("missing bin index"))?
            .task;
        let mut publication = task
            .flush_lock
            .try_lock()
            .map_err(|_| std::io::Error::other("bin index busy"))?;
        let entries = self.with_state(|state| {
            if state.bin_index.as_ref().is_some_and(|i| i.disabled) {
                return Err(std::io::Error::other("storage-bin admission disabled"));
            }
            native_storage_bin_index_entries_with(state, task.index_key.as_deref(), |key, old| {
                staged.get(key).map_or(old, |(_, new)| *new)
            })
        })?;
        #[cfg(test)]
        task.soft_checkpoints.fetch_add(1, Ordering::Relaxed);
        publication.empty = false;
        write_storage_bin_index(&task.layout, &entries)?;
        self.with_state_mut(|state| {
            for (key, (_, new)) in staged {
                if let Some(record) = state.objects.get_mut(*key) {
                    record.location = NativeDiskCacheLocation::StorageBin(*new);
                    record.identity = Arc::new(());
                    state.bytes = state
                        .bytes
                        .saturating_sub(record.weight)
                        .saturating_add(new.len);
                    record.weight = new.len;
                }
            }
        });
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::native_http1_cache) fn suspend_periodic_checkpoint_for_test(&self) {
        if let Some(flush) = &self.index_flush {
            *flush.task.suspend_periodic.lock().unwrap() = true;
        }
    }

    #[cfg(test)]
    pub(in crate::native_http1_cache) fn checkpoint_for_test(&self) {
        self.persist_storage_bin_index();
        self.index_flush.as_ref().unwrap().task.flush(false);
    }

    #[cfg(test)]
    pub(in crate::native_http1_cache) fn soft_checkpoints(&self) -> usize {
        self.index_flush
            .as_ref()
            .map_or(0, |f| f.task.soft_checkpoints.load(Ordering::Relaxed))
    }
}
