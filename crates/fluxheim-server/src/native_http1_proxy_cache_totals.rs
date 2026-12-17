use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::native_http1_cache::{
    NativeDiskCache, NativeDiskCacheStats, NativeMemoryCacheState, lock_native_memory_cache,
};

static NATIVE_CACHE_STATS_REGISTRY: OnceLock<Mutex<Vec<NativeCacheStatsHandle>>> = OnceLock::new();

#[derive(Clone, Debug)]
struct NativeCacheStatsHandle {
    memory_enabled: bool,
    memory_max_bytes: u64,
    memory_state: Weak<Mutex<NativeMemoryCacheState>>,
    disk: Option<Weak<NativeDiskCache>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeCacheRuntimeTotals {
    pub memory_tiers: u64,
    pub memory_entries: u64,
    pub memory_weighted_size_bytes: u64,
    pub memory_max_size_bytes: u64,
    pub memory_purge_index_entries: u64,
    pub memory_purge_index_max_entries: u64,
    pub disk_tiers: u64,
    pub disk_entries: u64,
    pub disk_size_bytes: u64,
    pub disk_allocated_size_bytes: u64,
    pub disk_free_size_bytes: u64,
    pub disk_free_range_count: u64,
    pub disk_largest_free_range_bytes: u64,
    pub disk_bin_files: u64,
    pub disk_max_size_bytes: u64,
    pub disk_purge_index_entries: u64,
    pub disk_purge_index_max_entries: u64,
}

pub fn native_cache_runtime_totals() -> NativeCacheRuntimeTotals {
    let Some(registry) = NATIVE_CACHE_STATS_REGISTRY.get() else {
        return NativeCacheRuntimeTotals::default();
    };
    let mut registry = match registry.lock() {
        Ok(registry) => registry,
        Err(error) => {
            log::error!(
                target: "fluxheim::security",
                "native cache stats registry mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CacheStatsRegistryPoisoned,
            );
        }
    };
    totals_from_handles(&mut registry)
}

fn totals_from_handles(registry: &mut Vec<NativeCacheStatsHandle>) -> NativeCacheRuntimeTotals {
    let mut totals = NativeCacheRuntimeTotals::default();
    let mut counted_disks = Vec::new();
    registry.retain(|handle| {
        let memory_state = handle.memory_state.upgrade();
        let disk = handle.disk.as_ref().and_then(Weak::upgrade);
        if memory_state.is_none() {
            return false;
        }
        if handle.memory_enabled
            && let Some(memory_state) = memory_state
        {
            totals.add_memory(&memory_state, handle.memory_max_bytes);
        }
        if let Some(disk) = disk
            && !counted_disks
                .iter()
                .any(|previous| Arc::ptr_eq(previous, &disk))
        {
            totals.add_disk(disk.stats());
            counted_disks.push(disk);
        }
        true
    });
    totals
}

impl NativeCacheRuntimeTotals {
    pub(crate) fn add_memory(
        &mut self,
        memory_state: &Mutex<NativeMemoryCacheState>,
        max_bytes: u64,
    ) {
        let state = lock_native_memory_cache(memory_state, "proxy stats");
        self.memory_tiers = self.memory_tiers.saturating_add(1);
        self.memory_entries = self
            .memory_entries
            .saturating_add(state.objects.len() as u64);
        self.memory_weighted_size_bytes =
            self.memory_weighted_size_bytes.saturating_add(state.bytes);
        self.memory_max_size_bytes = self.memory_max_size_bytes.saturating_add(max_bytes);
        self.memory_purge_index_entries = self
            .memory_purge_index_entries
            .saturating_add(state.purge_index.len() as u64);
        self.memory_purge_index_max_entries = self
            .memory_purge_index_max_entries
            .saturating_add(state.purge_index.max_entries() as u64);
    }

    pub(crate) fn add_disk(&mut self, disk: NativeDiskCacheStats) {
        self.disk_tiers = self.disk_tiers.saturating_add(1);
        self.disk_entries = self.disk_entries.saturating_add(disk.entries);
        self.disk_size_bytes = self.disk_size_bytes.saturating_add(disk.size_bytes);
        self.disk_allocated_size_bytes = self
            .disk_allocated_size_bytes
            .saturating_add(disk.allocated_size_bytes);
        self.disk_free_size_bytes = self
            .disk_free_size_bytes
            .saturating_add(disk.free_size_bytes);
        self.disk_free_range_count = self
            .disk_free_range_count
            .saturating_add(disk.free_range_count);
        self.disk_largest_free_range_bytes = self
            .disk_largest_free_range_bytes
            .max(disk.largest_free_range_bytes);
        self.disk_bin_files = self.disk_bin_files.saturating_add(disk.bin_files);
        self.disk_max_size_bytes = self.disk_max_size_bytes.saturating_add(disk.max_size_bytes);
        self.disk_purge_index_entries = self
            .disk_purge_index_entries
            .saturating_add(disk.purge_index_entries);
        self.disk_purge_index_max_entries = self
            .disk_purge_index_max_entries
            .saturating_add(disk.purge_index_max_entries);
    }
}

pub(crate) fn register_native_cache_stats_handle(
    memory_enabled: bool,
    memory_max_bytes: u64,
    state: &Arc<Mutex<NativeMemoryCacheState>>,
    disk: Option<&Arc<NativeDiskCache>>,
) {
    let registry = NATIVE_CACHE_STATS_REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
    let mut registry = match registry.lock() {
        Ok(registry) => registry,
        Err(error) => {
            log::error!(
                target: "fluxheim::native_http1",
                "native cache stats registry mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CacheStatsRegistryPoisoned,
            );
        }
    };
    registry.push(NativeCacheStatsHandle {
        memory_enabled,
        memory_max_bytes,
        memory_state: Arc::downgrade(state),
        disk: disk.map(Arc::downgrade),
    });
}

#[cfg(test)]
mod lifecycle_stats_tests {
    use super::*;

    #[test]
    fn shared_disk_is_counted_once_and_retired_generation_is_removed() {
        let root = tempfile::tempdir().unwrap();
        let mut policy = fluxheim_config::CacheConfig::default();
        policy.disk.enabled = true;
        policy.disk.path = Some(root.path().canonicalize().unwrap());
        let disk = Arc::new(NativeDiskCache::try_from_config(&policy).unwrap().unwrap());
        let memory = || {
            Arc::new(Mutex::new(NativeMemoryCacheState {
                purge_index: fluxheim_cache::CachePurgeIndex::for_storage(1024, 100),
                ..Default::default()
            }))
        };
        let first = memory();
        let second = memory();
        let mut handles = [&first, &second]
            .into_iter()
            .map(|state| NativeCacheStatsHandle {
                memory_enabled: true,
                memory_max_bytes: 1024,
                memory_state: Arc::downgrade(state),
                disk: Some(Arc::downgrade(&disk)),
            })
            .collect();
        let totals = totals_from_handles(&mut handles);
        assert_eq!(totals.disk_tiers, 1);
        assert_eq!(totals.memory_tiers, 2);
        assert_eq!(totals.memory_purge_index_max_entries, 34);
        assert!(totals.disk_purge_index_max_entries > 0);
        assert_eq!(
            totals.disk_purge_index_max_entries,
            disk.stats().purge_index_max_entries
        );
        drop(first);
        let totals = totals_from_handles(&mut handles);
        assert_eq!(totals.disk_tiers, 1);
        assert_eq!(totals.memory_tiers, 1);
        assert_eq!(totals.memory_purge_index_max_entries, 17);
        assert_eq!(handles.len(), 1);
        drop(second);
        assert_eq!(totals_from_handles(&mut handles).disk_tiers, 0);
        assert!(handles.is_empty());
    }
}
