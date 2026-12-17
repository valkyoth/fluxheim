#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use fluxheim_cache::{
    StorageBinFreeMap, StorageBinIndexEntry, StorageBinLayoutPlan, StorageBinObjectLocation,
    parse_disk_cache_object, read_storage_bin_index, write_storage_bin_index,
};
use sanitization::SecretBytes;

use super::native_http1_cache_disk_path::NativeSafeDiskCachePath;
use super::native_http1_cache_encryption::native_cache_confidential_index_identity;
use super::native_http1_cache_meta::{NativeDiskCacheMeta, native_memory_entry_from_disk_object};
use super::{
    NativeDiskCache, NativeDiskCacheBackend, NativeDiskCacheLocation, NativeDiskCacheRecord,
    NativeDiskCacheState, NativeMemoryCacheVariant,
};

const NATIVE_STORAGE_BIN_INDEX_DEBOUNCE: Duration = Duration::from_secs(1);
const PURGE_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(5);
static SOFT_CHECKPOINT: Mutex<Option<Instant>> = Mutex::new(None);
static NATIVE_STORAGE_BIN_INDEX_SERVICE: OnceLock<
    Result<Arc<NativeStorageBinIndexService>, String>,
> = OnceLock::new();
#[cfg(test)]
static NATIVE_STORAGE_BIN_INDEX_WORKERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct NativeStorageBinIndexService {
    tasks: Arc<Mutex<Vec<Weak<NativeStorageBinIndexTask>>>>,
}

#[derive(Debug)]
pub(super) struct NativeStorageBinIndexFlush {
    task: Arc<NativeStorageBinIndexTask>,
}

#[derive(Debug)]
struct NativeStorageBinIndexTask {
    #[cfg(test)]
    soft_checkpoints: AtomicUsize,
    #[cfg(test)]
    suspend_periodic: Mutex<bool>,
    layout: StorageBinLayoutPlan,
    state: Arc<Mutex<NativeDiskCacheState>>,
    dirty: AtomicBool,
    removals_pending: AtomicBool,
    cold_published: AtomicBool,
    // The final synchronous flush closes the task while holding this lock.
    flush_lock: Mutex<Publication>,
    index_key: Option<Arc<SecretBytes<32>>>,
}

#[derive(Debug, Default)]
struct Publication {
    closed: bool,
    // True only after a successful, synced empty publication. A failed rename
    // or directory sync has an uncertain outcome and must invalidate this hint.
    empty: bool,
    last_hard_snapshot: Option<Instant>,
}

impl NativeStorageBinIndexFlush {
    pub(super) fn start(
        backend: &NativeDiskCacheBackend,
        state: &Arc<Mutex<NativeDiskCacheState>>,
        index_key: Option<Arc<SecretBytes<32>>>,
    ) -> std::io::Result<Option<Self>> {
        let NativeDiskCacheBackend::StorageBin(storage_bin) = backend else {
            return Ok(None);
        };
        let service = native_storage_bin_index_service()?;
        let task = Arc::new(NativeStorageBinIndexTask {
            #[cfg(test)]
            soft_checkpoints: AtomicUsize::new(0),
            #[cfg(test)]
            suspend_periodic: Mutex::default(),
            layout: storage_bin.layout.clone(),
            state: Arc::clone(state),
            dirty: AtomicBool::new(false),
            removals_pending: AtomicBool::new(false),
            cold_published: AtomicBool::new(false),
            flush_lock: Mutex::default(),
            index_key,
        });
        let entries = task
            .state
            .lock()
            .map_err(|_| std::io::Error::other("cache index state is unavailable"))
            .and_then(|state| {
                native_storage_bin_index_entries(&state, task.index_key.as_deref())
            })?;
        write_storage_bin_index(&task.layout, &entries)?;
        service.register(&task);
        Ok(Some(Self { task }))
    }

    pub(super) fn mark_dirty(&self) {
        self.task.dirty.store(true, Ordering::Release);
    }

    pub(super) fn mark_removal(&self) {
        self.task.removals_pending.store(true, Ordering::Release);
        self.mark_dirty();
    }
}

impl Drop for NativeStorageBinIndexFlush {
    fn drop(&mut self) {
        self.task.flush(true);
    }
}

impl NativeStorageBinIndexService {
    fn start() -> Result<Arc<Self>, String> {
        let tasks = Arc::new(Mutex::new(Vec::<Weak<NativeStorageBinIndexTask>>::new()));
        let worker_tasks = Arc::clone(&tasks);
        let worker = thread::Builder::new()
            .name("fluxheim-cache-index".to_owned())
            .spawn(move || native_storage_bin_index_flush_worker(&worker_tasks))
            .map_err(|error| format!("start process-wide cache index worker: {error}"))?;
        drop(worker);
        #[cfg(test)]
        NATIVE_STORAGE_BIN_INDEX_WORKERS.fetch_add(1, Ordering::AcqRel);
        Ok(Arc::new(Self { tasks }))
    }

    fn register(&self, task: &Arc<NativeStorageBinIndexTask>) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|error| {
            log::error!(
                target: "fluxheim::security",
                "native storage-bin index registry lock poisoned: {error}; aborting"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::StorageBinRegistryPoisoned,
            );
        });
        tasks.retain(|task| task.strong_count() > 0);
        tasks.push(Arc::downgrade(task));
    }
}

#[cfg(test)]
pub(super) fn native_storage_bin_index_worker_count() -> usize {
    NATIVE_STORAGE_BIN_INDEX_WORKERS.load(Ordering::Acquire)
}

impl NativeStorageBinIndexTask {
    fn state(&self) -> std::sync::MutexGuard<'_, NativeDiskCacheState> {
        self.state.lock().unwrap_or_else(|error| {
            log::error!(target: "fluxheim::security", "storage-bin index state lock poisoned: {error}");
            fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::StorageBinStatePoisoned);
        })
    }

    fn flush(&self, force: bool) {
        let mut publication = self.flush_lock.lock().unwrap_or_else(|error| {
            log::error!(
                target: "fluxheim::security",
                "native storage-bin index flush lock poisoned: {error}; aborting"
            );
            fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::StorageBinFlushPoisoned);
        });
        if publication.closed {
            return;
        }
        if force {
            publication.closed = true;
        }
        let was_dirty = self.dirty.swap(false, Ordering::AcqRel);
        if self.cold_published.load(Ordering::Acquire) || (!force && !was_dirty) {
            return;
        }
        publication.empty = false;
        let had_removals = self.removals_pending.swap(false, Ordering::AcqRel);
        let entries = {
            let state = self.state();
            if state.bin_index.as_ref().is_some_and(|i| i.disabled) {
                None
            } else {
                Some(native_storage_bin_index_entries(
                    &state,
                    self.index_key.as_deref(),
                ))
            }
        };
        let publish = entries.map(|entries| {
            entries.and_then(|entries| write_storage_bin_index(&self.layout, &entries))
        });
        let result = match publish {
            Some(Err(error)) if error.kind() == std::io::ErrorKind::InvalidData => {
                if let Some(index) = &mut self.state().bin_index {
                    index.disabled = true;
                }
                log::error!(target: "fluxheim::security", "invalid storage-bin snapshot; disabling fills and clearing recovery index: {error}");
                self.publish_cold()
            }
            // Retry only the empty checkpoint after a failed cold publication.
            None => self.publish_cold(),
            Some(result) => result,
        };
        if let Err(error) = result {
            if had_removals {
                self.removals_pending.store(true, Ordering::Release);
            }
            self.dirty.store(true, Ordering::Release);
            log::warn!(
                target: "fluxheim::native_http1",
                "native storage-bin index write {}: {error}",
                self.layout.root.display()
            );
        }
    }

    fn publish_cold(&self) -> std::io::Result<()> {
        write_storage_bin_index(&self.layout, &[])?;
        self.cold_published.store(true, Ordering::Release);
        Ok(())
    }
}

fn native_storage_bin_index_service() -> std::io::Result<Arc<NativeStorageBinIndexService>> {
    match NATIVE_STORAGE_BIN_INDEX_SERVICE.get_or_init(NativeStorageBinIndexService::start) {
        Ok(service) => Ok(Arc::clone(service)),
        Err(error) => Err(std::io::Error::other(error.clone())),
    }
}

pub(crate) fn ensure_native_storage_bin_index_service() -> std::io::Result<()> {
    native_storage_bin_index_service().map(drop)
}

fn native_storage_bin_index_flush_worker(
    registry: &Arc<Mutex<Vec<Weak<NativeStorageBinIndexTask>>>>,
) {
    loop {
        thread::sleep(NATIVE_STORAGE_BIN_INDEX_DEBOUNCE);
        let tasks = {
            let mut registry = registry.lock().unwrap_or_else(|error| {
                log::error!(
                    target: "fluxheim::security",
                    "native storage-bin index registry lock poisoned: {error}; aborting"
                );
                fluxheim_common::fatal::abort(
                    fluxheim_common::fatal::Reason::StorageBinRegistryPoisoned,
                );
            });
            let tasks = registry
                .iter()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>();
            registry.retain(|task| task.strong_count() > 0);
            tasks
        };
        for task in tasks {
            // Hold the test-only guard across the tick so suspending a fixture
            // waits for in-flight work and future ticks never take its flush lock.
            #[cfg(test)]
            let suspended = task.suspend_periodic.lock().unwrap();
            #[cfg(test)]
            if *suspended {
                continue;
            }
            task.flush(false);
        }
    }
}

fn native_storage_bin_index_entries(
    state: &NativeDiskCacheState,
    index_key: Option<&SecretBytes<32>>,
) -> std::io::Result<Vec<StorageBinIndexEntry>> {
    native_storage_bin_index_entries_with(state, index_key, |_, location| location)
}

fn native_storage_bin_index_entries_with(
    state: &NativeDiskCacheState,
    index_key: Option<&SecretBytes<32>>,
    replace: impl Fn(&str, StorageBinObjectLocation) -> StorageBinObjectLocation,
) -> std::io::Result<Vec<StorageBinIndexEntry>> {
    let mut budget = fluxheim_cache::StorageBinIndexBudget::default();
    let mut entries = Vec::new();
    for (combined_key, record) in &state.objects {
        let NativeDiskCacheLocation::StorageBin(location) = &record.location else {
            continue;
        };
        let location = replace(combined_key, *location);
        let key_bytes = if index_key.is_some() {
            64
        } else {
            combined_key.len()
        };
        budget.charge(key_bytes, location, record.accessed_at)?;
        entries.push(StorageBinIndexEntry {
            combined_key: if let Some(index_key) = index_key {
                native_cache_confidential_index_identity(index_key, combined_key)
            } else {
                combined_key.clone()
            },
            location,
            accessed: record.accessed_at,
        });
    }
    Ok(entries)
}

#[path = "native_http1_cache_checkpoints.rs"]
mod checkpoints;

impl NativeDiskCache {
    pub(super) fn allocate_storage_bin_location(
        &self,
        len: u64,
    ) -> std::io::Result<Option<StorageBinObjectLocation>> {
        // The caller may own a key stripe. Allocation must never acquire a
        // second stripe through eviction (including a colliding stripe).
        match &self.backend {
            NativeDiskCacheBackend::StorageBin(storage_bin) => {
                let mut free_map = storage_bin.free_map.lock().map_err(|_| {
                    std::io::Error::other("native storage-bin free map mutex poisoned")
                })?;
                free_map.allocate(len)
            }
            NativeDiskCacheBackend::Filesystem => Ok(None),
        }
    }

    pub(super) fn rebuild_storage_bin_backend(
        &self,
        state: &mut NativeDiskCacheState,
    ) -> std::io::Result<()> {
        let NativeDiskCacheBackend::StorageBin(storage_bin) = &self.backend else {
            return Ok(());
        };
        let mut valid_entries = Vec::new();
        for entry in read_storage_bin_index(&storage_bin.layout)? {
            let bytes = match storage_bin.files.read_object(entry.location) {
                Ok(bytes) => sanitization::SecretVec::from_vec(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(error);
                }
                Err(_) => continue,
            };
            if bytes.with_secret(|raw| raw.starts_with(super::NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V1))
            {
                continue;
            }
            let bytes = match bytes.with_secret(|raw| self.decrypt_if_needed(raw)) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            let parsed = match parse_disk_cache_object(&bytes, self.max_object_bytes) {
                Ok(parsed) => parsed,
                Err(_) => continue,
            };
            let Some(parsed_combined_key) = parsed.combined_key.as_deref() else {
                continue;
            };
            let expected_index_key = if self.encryption.is_some() {
                self.encryption
                    .as_ref()
                    .map(|encryption| encryption.confidential_index_identity(parsed_combined_key))
                    .unwrap_or_default()
            } else {
                parsed_combined_key.to_owned()
            };
            if expected_index_key != entry.combined_key {
                continue;
            }
            if !state.bin_index_admissible(parsed_combined_key) {
                continue;
            }
            let Some(primary) = parsed.primary_key.clone() else {
                continue;
            };
            let Some(meta) = NativeDiskCacheMeta::decode(&parsed.internal_meta) else {
                continue;
            };
            if native_memory_entry_from_disk_object(&parsed).is_none() {
                continue;
            }
            let combined = parsed_combined_key.to_owned();
            if !parsed.user_tag.is_some_and(|tag| {
                state
                    .purge_index
                    .insert_with_path_and_tags(
                        combined.clone(),
                        primary.clone(),
                        tag,
                        parsed.index_path,
                        parsed.cache_tags,
                    )
                    .is_ok()
            }) {
                continue;
            }
            state.bytes = state.bytes.saturating_add(entry.location.len);
            state.insert_object(
                combined.clone(),
                NativeDiskCacheRecord {
                    identity: Arc::new(()),
                    location: NativeDiskCacheLocation::StorageBin(entry.location),
                    weight: entry.location.len,
                    accessed_at: entry.accessed,
                },
            );
            if !meta.vary_fields.is_empty() {
                state
                    .variants
                    .entry(primary.clone())
                    .or_default()
                    .push(NativeMemoryCacheVariant {
                        fields: meta.vary_fields,
                        key: combined.clone(),
                    });
            }
            valid_entries.push(entry);
        }
        let rebuilt = StorageBinFreeMap::from_occupied(&storage_bin.layout, &valid_entries)?;
        let mut free_map = storage_bin
            .free_map
            .lock()
            .map_err(|_| std::io::Error::other("native storage-bin free map mutex poisoned"))?;
        *free_map = rebuilt;
        Ok(())
    }

    pub(super) fn release_storage_bin_location(
        &self,
        location: StorageBinObjectLocation,
    ) -> std::io::Result<()> {
        let NativeDiskCacheBackend::StorageBin(storage_bin) = &self.backend else {
            return Ok(());
        };
        // The range is still allocated. Keep the overwrite and sync outside
        // the allocator lock; a failed clear must never publish free space.
        storage_bin.files.clear_object(location)?;
        self.return_unused_bin_range(location)
    }

    /// Only for an untouched reservation or a successfully cleared extent.
    pub(super) fn return_unused_bin_range(
        &self,
        location: StorageBinObjectLocation,
    ) -> std::io::Result<()> {
        let NativeDiskCacheBackend::StorageBin(storage_bin) = &self.backend else {
            return Ok(());
        };
        {
            let mut free_map = storage_bin
                .free_map
                .lock()
                .map_err(|_| std::io::Error::other("native storage-bin free map mutex poisoned"))?;
            free_map.release(location)?;
            for bin_id in free_map.reclaim_free_tail_bins() {
                if let Err(error) = storage_bin.files.remove_bin(bin_id) {
                    log::debug!(
                        target: "fluxheim::native_http1",
                        "native storage-bin tail reclaim failed for bin {bin_id}: {error}"
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_storage_bin_index(&self) {
        if let Some(index_flush) = &self.index_flush {
            index_flush.mark_dirty();
        }
    }

    pub(super) fn purge_legacy_encrypted_storage_bin(&self) -> std::io::Result<()> {
        let NativeDiskCacheBackend::StorageBin(storage_bin) = &self.backend else {
            return Ok(());
        };
        let data_dir = NativeSafeDiskCachePath::from_path(storage_bin.layout.data_dir.clone());
        for path in data_dir.child_paths()? {
            if !path.is_dir() && path.extension().and_then(|value| value.to_str()) == Some("fhbin")
            {
                NativeSafeDiskCachePath::from_path(path).remove_file()?;
            }
        }
        let index_path = fluxheim_cache::storage_bin_index_path(&storage_bin.layout.root);
        match NativeSafeDiskCachePath::from_path(index_path).remove_file() {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_http1_cache_storage_bin_tests.rs"]
mod confidential_index_tests;
