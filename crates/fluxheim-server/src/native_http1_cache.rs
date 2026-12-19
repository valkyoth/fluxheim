use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use fluxheim_cache::{
    CacheObjectFreshnessState, DiskCacheObjectKey, SerializedCacheObject, encode_disk_cache_object,
    parse_disk_cache_object,
};
use fluxheim_config::{CacheConfig, CacheDiskBackend, CacheDiskEncryptionProvider};
use sanitization::SecretVec;

#[path = "native_http1_cache_backend.rs"]
mod native_http1_cache_backend;
#[cfg(unix)]
#[path = "native_http1_cache_disk_path.rs"]
mod native_http1_cache_disk_path;
#[cfg(windows)]
#[path = "native_http1_cache_disk_path_windows.rs"]
mod native_http1_cache_disk_path;
#[path = "native_http1_cache_encryption.rs"]
mod native_http1_cache_encryption;
#[path = "native_http1_cache_filesystem.rs"]
mod native_http1_cache_filesystem;
#[path = "native_http1_cache_inspect.rs"]
mod native_http1_cache_inspect;
#[path = "native_http1_cache_memory.rs"]
mod native_http1_cache_memory;
#[path = "native_http1_cache_meta.rs"]
mod native_http1_cache_meta;
#[path = "native_http1_cache_purge.rs"]
mod native_http1_cache_purge;
#[path = "native_http1_cache_purge_scan.rs"]
mod native_http1_cache_purge_scan;
#[path = "native_http1_cache_recovery.rs"]
mod native_http1_cache_recovery;
#[path = "native_http1_cache_state.rs"]
mod native_http1_cache_state;
#[path = "native_http1_cache_storage_bin.rs"]
mod native_http1_cache_storage_bin;

pub(crate) use native_http1_cache_backend::NativeDiskCacheStoreKey;
pub(crate) use native_http1_cache_backend::prepare_native_storage_bin_root_for_lease;
use native_http1_cache_backend::{
    NativeDiskCacheBackend, NativeDiskCacheLocation, NativeDiskCacheRecord, NativeDiskCacheState,
};
pub(crate) use native_http1_cache_disk_path::prepare_native_disk_cache_root;
use native_http1_cache_disk_path::{
    native_cache_path_contains_symlink, native_disk_cache_read_limit, read_native_disk_cache_file,
};
use native_http1_cache_encryption::{
    NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V1, NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V2,
    NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V3, NativeDiskCacheEncryption,
};
pub use native_http1_cache_inspect::inspect_native_disk_cache_object;
pub(crate) use native_http1_cache_memory::{
    NativeMemoryCacheCounter, NativeMemoryCacheEntry, NativeMemoryCacheFill,
    NativeMemoryCacheState, NativeMemoryCacheVariant, lock_native_memory_cache,
    native_cache_body_sha256, native_cache_entry_weight, native_cache_ttl,
    native_peer_fill_cache_ttl, native_response_header_map, prune_native_memory_cache,
    remove_native_memory_cache_entry, remove_native_memory_cache_variants,
    with_native_cache_status,
};
use native_http1_cache_meta::{
    NativeDiskCacheMeta, native_disk_response_header_bytes, native_instant_to_unix_secs,
    native_memory_entry_from_disk_object,
};
pub(crate) use native_http1_cache_purge::register_native_disk_cache_purge_handle;
pub use native_http1_cache_purge::{
    purge_native_disk_cache_path_exact, purge_native_disk_cache_path_pattern,
    purge_native_disk_cache_path_prefix, purge_native_disk_cache_primary,
    purge_native_disk_cache_stale, purge_native_disk_cache_stale_all, purge_native_disk_cache_tag,
    purge_native_disk_cache_user_tag,
};
use native_http1_cache_state::native_disk_cache_mutation_locks;
use native_http1_cache_storage_bin::NativeStorageBinIndexFlush;
pub(crate) use native_http1_cache_storage_bin::ensure_native_storage_bin_index_service;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDiskCacheObjectMetadata {
    pub status: u16,
    pub fresh: bool,
    pub freshness_state: CacheObjectFreshnessState,
    pub serve_stale_while_revalidate: bool,
    pub serve_stale_if_error: bool,
    pub body_bytes: u64,
    pub weight_bytes: u64,
    pub created_unix_secs: Option<u64>,
    pub updated_unix_secs: Option<u64>,
    pub fresh_until_unix_secs: Option<u64>,
    pub age_secs: u64,
    pub fresh_ttl_secs: u64,
    pub stale_while_revalidate_secs: u32,
    pub stale_if_error_secs: u32,
    pub cache_tags: Vec<String>,
    pub header_names: Vec<String>,
    pub header_values: Vec<(String, String)>,
}

#[path = "native_http1_cache_admission.rs"]
mod native_http1_cache_admission;

#[derive(Debug)]
pub(crate) struct NativeDiskCache {
    root: PathBuf,
    max_bytes: u64,
    max_object_bytes: fluxheim_config::ByteSize,
    backend: NativeDiskCacheBackend,
    encryption: Option<NativeDiskCacheEncryption>,
    state: Arc<Mutex<NativeDiskCacheState>>,
    mutation_locks: Box<[RwLock<()>]>,
    index_flush: Option<NativeStorageBinIndexFlush>,
    purges: std::sync::atomic::AtomicU64,
    recovery_lease: Option<native_http1_cache_recovery::FilesystemRecoveryLease>,
}

impl Drop for NativeDiskCache {
    fn drop(&mut self) {
        // Close background writes and checkpoint while the backend still owns its lease.
        drop(self.index_flush.take());
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct NativeDiskCacheStats {
    pub(crate) entries: u64,
    pub(crate) size_bytes: u64,
    pub(crate) allocated_size_bytes: u64,
    pub(crate) free_size_bytes: u64,
    pub(crate) free_range_count: u64,
    pub(crate) largest_free_range_bytes: u64,
    pub(crate) bin_files: u64,
    pub(crate) max_size_bytes: u64,
    pub(crate) purge_index_entries: u64,
    pub(crate) purge_index_max_entries: u64,
}

impl NativeDiskCache {
    fn purge_legacy_encrypted_backend(&self) -> std::io::Result<()> {
        match &self.backend {
            NativeDiskCacheBackend::Filesystem => self.purge_legacy_encrypted_filesystem(),
            NativeDiskCacheBackend::StorageBin(_) => self.purge_legacy_encrypted_storage_bin(),
        }
    }

    pub(crate) fn from_config(config: &CacheConfig) -> Option<Self> {
        Self::try_from_config(config).ok().flatten()
    }

    pub(crate) fn try_from_config(config: &CacheConfig) -> std::io::Result<Option<Self>> {
        if !config.disk.enabled {
            return Ok(None);
        }
        if !native_disk_cache_supported(config) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unsupported disk cache policy",
            ));
        }
        let (root, backend) = NativeDiskCacheBackend::from_config(config)?;
        let recovery_lease = matches!(backend, NativeDiskCacheBackend::Filesystem)
            .then(|| native_http1_cache_recovery::FilesystemRecoveryLease::acquire(&root))
            .transpose()?;
        let encryption = if recovery_lease
            .as_ref()
            .is_some_and(|lease| !lease.exclusive())
        {
            NativeDiskCacheEncryption::from_existing_config(&config.disk.encryption, &root)
        } else {
            NativeDiskCacheEncryption::from_config(&config.disk.encryption, &root)
        }
        .inspect_err(|_| {
            fluxheim_observability::operational::failure(
                fluxheim_observability::event::FailureReason::CacheEncryption,
            )
        })?;
        let mut cache = Self {
            root,
            max_bytes: config.disk.max_size_bytes.as_u64(),
            max_object_bytes: config.max_object_bytes,
            backend,
            encryption,
            state: Arc::new(Mutex::new(NativeDiskCacheState::default())),
            mutation_locks: native_disk_cache_mutation_locks(),
            index_flush: None,
            purges: Default::default(),
            recovery_lease,
        };
        if cache
            .encryption
            .as_ref()
            .is_some_and(NativeDiskCacheEncryption::root_migration_required)
        {
            if !cache.filesystem_cleanup_allowed() {
                return Err(std::io::Error::other(
                    "cache migration requires an idle root",
                ));
            }
            let migration = cache.purge_legacy_encrypted_backend().and_then(|()| {
                cache
                    .encryption
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("cache encryption disappeared"))?
                    .complete_root_migration(&cache.root)
            });
            migration?;
        }
        cache.rebuild_index()?;
        if let Some(lease) = &mut cache.recovery_lease {
            lease.finish_recovery()?;
        }
        cache.index_flush = NativeStorageBinIndexFlush::start(
            &cache.backend,
            &cache.state,
            cache
                .encryption
                .as_ref()
                .map(NativeDiskCacheEncryption::index_key),
        )?;
        Ok(Some(cache))
    }

    pub(crate) fn stats(&self) -> NativeDiskCacheStats {
        let (
            entries,
            size_bytes,
            weighted_size_bytes,
            purge_index_entries,
            purge_index_max_entries,
        ) = self.with_state(|state| {
            (
                state.objects.len() as u64,
                state.bytes,
                state
                    .objects
                    .values()
                    .fold(0_u64, |total, record| total.saturating_add(record.weight)),
                state.purge_index.len() as u64,
                state.purge_index.max_entries() as u64,
            )
        });
        let mut stats = NativeDiskCacheStats {
            entries,
            size_bytes,
            allocated_size_bytes: weighted_size_bytes,
            free_size_bytes: self.max_bytes.saturating_sub(size_bytes),
            largest_free_range_bytes: self.max_bytes.saturating_sub(size_bytes),
            max_size_bytes: self.max_bytes,
            purge_index_entries,
            purge_index_max_entries,
            ..NativeDiskCacheStats::default()
        };
        if let NativeDiskCacheBackend::StorageBin(storage_bin) = &self.backend {
            let allocation = match storage_bin.files.allocation_stats() {
                Ok(allocation) => allocation,
                Err(error) => {
                    log::error!(
                        target: "fluxheim::security",
                        "native disk cache storage-bin free-map mutex poisoned: {error}"
                    );
                    fluxheim_common::fatal::abort(
                        fluxheim_common::fatal::Reason::StorageBinFreeMapPoisoned,
                    );
                }
            };
            stats.allocated_size_bytes = allocation.allocated_size_bytes;
            stats.free_size_bytes = allocation.free_size_bytes;
            stats.free_range_count = allocation.free_range_count;
            stats.largest_free_range_bytes = allocation.largest_free_range_bytes;
            stats.bin_files = allocation.bin_files;
        }
        stats
    }

    pub(crate) fn lookup<T>(
        &self,
        key: &str,
        request_variant_key: impl Fn(&[String]) -> Option<String>,
        map: impl FnOnce(NativeMemoryCacheEntry, SerializedCacheObject) -> T,
    ) -> std::io::Result<Option<T>> {
        let read =
            |key: &str| self.lookup_combined_map(key, |entry, object| Some(map(entry, object)));
        if let Some(variants) = self.with_state(|state| state.variants.get(key).cloned()) {
            for variant in variants {
                let Some(variant_key) = request_variant_key(&variant.fields) else {
                    continue;
                };
                if variant_key != variant.key {
                    continue;
                }
                return read(&variant.key);
            }
            return Ok(None);
        }
        read(key)
    }

    #[cfg(test)]
    pub(crate) fn get(
        &self,
        key: &str,
        variant: impl Fn(&[String]) -> Option<String>,
    ) -> Option<NativeMemoryCacheEntry> {
        self.lookup(key, variant, |entry, _| entry)
            .expect("test cache lookup must not be saturated")
    }

    #[cfg(test)]
    pub(crate) fn get_combined(&self, key: &str) -> Option<NativeMemoryCacheEntry> {
        self.lookup_combined(key)
            .expect("test cache lookup must not be saturated")
    }

    #[cfg(test)]
    pub(crate) fn store(
        &self,
        key: NativeDiskCacheStoreKey,
        entry: &NativeMemoryCacheEntry,
    ) -> std::io::Result<()> {
        self.store_reported(key, entry, None)
    }

    pub(crate) fn store_reported(
        &self,
        key: NativeDiskCacheStoreKey,
        entry: &NativeMemoryCacheEntry,
        activity: Option<&crate::native_cache_activity::CacheActivity>,
    ) -> std::io::Result<()> {
        let mut evictions = 0;
        let result = self.store_inner(key, entry, &mut evictions);
        if let Some(activity) = activity {
            activity.store(
                crate::native_cache_activity::Tier::Disk,
                matches!(result, Ok(true)),
                evictions,
            );
        }
        result.map(|_| ()).inspect_err(|_| {
            fluxheim_observability::operational::failure(
                fluxheim_observability::event::FailureReason::CacheWrite,
            )
        })
    }

    fn store_inner(
        &self,
        key: NativeDiskCacheStoreKey,
        entry: &NativeMemoryCacheEntry,
        evictions: &mut u64,
    ) -> std::io::Result<bool> {
        let meta = NativeDiskCacheMeta::from_entry(entry, key.vary_fields.clone());
        let disk_key = DiskCacheObjectKey {
            combined: key.combined.clone(),
            primary: key.primary.clone(),
            user_tag: key.user_tag.clone(),
            index_path: key.index_path.clone(),
            cache_tags: key.cache_tags.clone(),
        };
        let encoded = encode_disk_cache_object(
            &disk_key,
            &meta.encode(),
            &native_disk_response_header_bytes(entry),
            &entry.body,
        )?;
        let encoded = if let Some(encryption) = &self.encryption {
            encryption
                .encrypt(&key.combined, &encoded)
                .inspect_err(|_| {
                    fluxheim_observability::operational::failure(
                        fluxheim_observability::event::FailureReason::CacheEncryption,
                    )
                })?
        } else {
            encoded
        };
        let encoded_len = encoded.len() as u64;
        if let NativeDiskCacheBackend::StorageBin(storage_bin) = &self.backend
            && encoded_len
                > storage_bin
                    .layout
                    .bin_size_bytes
                    .as_u64()
                    .min(self.max_bytes)
        {
            // Body limits do not include serialized metadata or encryption.
            // An impossible allocation must not evict even an existing version.
            fluxheim_observability::operational::security(
                fluxheim_observability::event::SecurityReason::AdmissionRejected,
            );
            return Ok(false);
        }
        let mut index_evictions = native_http1_cache_admission::BIN_INDEX_EVICTIONS_PER_FILL;
        const BIN_RECLAIM_CANDIDATES: usize = 8;
        let mut bin_candidates = BIN_RECLAIM_CANDIDATES;
        loop {
            let mutation = match self.try_lock_key_mutation(&key.combined) {
                Ok(guard) => guard,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) => return Err(error),
            };
            let index_reservation = if matches!(self.backend, NativeDiskCacheBackend::StorageBin(_))
            {
                let Some(slot) =
                    self.reserve_bin_for_store(&key.combined, &mut index_evictions, evictions)?
                else {
                    fluxheim_observability::operational::security(
                        fluxheim_observability::event::SecurityReason::AdmissionRejected,
                    );
                    return Ok(false);
                };
                Some(slot)
            } else {
                None
            };
            let Some(admission) = self.reserve_admission(&key.combined, encoded_len) else {
                drop(index_reservation);
                drop(mutation);
                if !self.evict_until_admissible(&key.combined, encoded_len, evictions)? {
                    return Ok(false);
                }
                continue;
            };
            let Ok(row) = self.with_state(|s| s.purge_index.reserve(key.purge_entry())) else {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::AdmissionRejected,
                );
                return Ok(false);
            };
            self.remove_combined_locked(&key.combined);
            if self.with_state(|state| state.objects.contains_key(&key.combined)) {
                // A failed unlink must not lose accounting or overwrite a
                // still-owned object with a second charged representation.
                return Ok(false);
            }
            let Some(location) = self.write_encoded_object(&key.combined, &encoded)? else {
                // Fragmentation can require eviction even with sufficient
                // total free bytes. Release this stripe and reservation first:
                // the victim can share our stripe or be held by another store.
                drop(admission);
                drop(index_reservation);
                drop(mutation);
                if !self.reclaim_bin_space(&mut bin_candidates)? {
                    return Ok(false);
                }
                *evictions = evictions.saturating_add(1);
                continue;
            };
            let abandoned = self.with_state_mut(|state| {
                if state.bin_index.as_ref().is_some_and(|index| index.disabled)
                    || row.commit().is_err()
                {
                    return Some(location);
                }
                state.insert_object(
                    key.combined.clone(),
                    NativeDiskCacheRecord {
                        identity: Arc::new(()),
                        location,
                        weight: encoded_len,
                        accessed_at: SystemTime::now(),
                    },
                );
                if key.vary_fields.is_empty() && key.combined == key.primary {
                    state.variants.remove(&key.primary);
                } else if !key.vary_fields.is_empty() {
                    let variants = state.variants.entry(key.primary).or_default();
                    variants.retain(|variant| variant.key != key.combined);
                    variants.push(NativeMemoryCacheVariant {
                        fields: key.vary_fields.clone(),
                        key: key.combined.clone(),
                    });
                }
                state.bytes = state.bytes.saturating_add(encoded_len);
                None
            });
            if let Some(location) = abandoned {
                match location {
                    NativeDiskCacheLocation::StorageBin(loc) => {
                        self.release_storage_bin_location(loc)?
                    }
                    NativeDiskCacheLocation::Filesystem(_) => self.remove_location(&location)?,
                }
                return Ok(false);
            }
            break;
        }
        self.persist_storage_bin_index();
        Ok(true)
    }

    fn evict_until_admissible(
        &self,
        incoming_key: &str,
        incoming_weight: u64,
        evictions: &mut u64,
    ) -> std::io::Result<bool> {
        if incoming_weight > self.max_bytes {
            return Ok(false);
        }
        let mut evicted = false;
        loop {
            if self.with_state(|state| {
                state.filesystem_writes_blocked || !state.bin_index_admissible(incoming_key)
            }) {
                return Ok(false);
            }
            if self.key_admissible(incoming_key, incoming_weight) {
                if evicted {
                    self.persist_storage_bin_index();
                }
                return Ok(true);
            }
            if !self.evict_oldest()? {
                return Ok(false);
            }
            *evictions = evictions.saturating_add(1);
            evicted = true;
        }
    }

    fn key_admissible(&self, incoming_key: &str, incoming_weight: u64) -> bool {
        self.with_state(|state| state.key_admissible(incoming_key, incoming_weight, self.max_bytes))
    }

    fn write_encoded_object(
        &self,
        combined_key: &str,
        encoded: &[u8],
    ) -> std::io::Result<Option<NativeDiskCacheLocation>> {
        match &self.backend {
            NativeDiskCacheBackend::Filesystem => self
                .write_filesystem_encoded_object(combined_key, encoded)
                .map(Some),
            NativeDiskCacheBackend::StorageBin(storage_bin) => storage_bin
                .files
                .store_object(encoded)
                .map(|location| location.map(NativeDiskCacheLocation::StorageBin)),
        }
    }

    #[cfg(test)]
    pub(crate) fn lookup_combined(
        &self,
        combined_key: &str,
    ) -> std::io::Result<Option<NativeMemoryCacheEntry>> {
        self.lookup_combined_map(combined_key, |entry, _| Some(entry))
    }

    pub(crate) fn lookup_combined_map<T>(
        &self,
        combined_key: &str,
        validate: impl FnOnce(NativeMemoryCacheEntry, SerializedCacheObject) -> Option<T>,
    ) -> std::io::Result<Option<T>> {
        #[cfg(test)]
        self.with_state_mut(|state| state.lookup_attempts += 1);
        self.get_combined_with_reader_and_validation(
            combined_key,
            |record| self.read_record(record, combined_key),
            validate,
        )
    }

    #[cfg(test)]
    fn get_combined_with_reader(
        &self,
        combined_key: &str,
        read: impl FnOnce(&NativeDiskCacheRecord) -> std::io::Result<SerializedCacheObject>,
    ) -> std::io::Result<Option<NativeMemoryCacheEntry>> {
        self.get_combined_with_reader_and_validation(combined_key, read, |entry, _| Some(entry))
    }

    fn get_combined_with_reader_and_validation<T>(
        &self,
        combined_key: &str,
        read: impl FnOnce(&NativeDiskCacheRecord) -> std::io::Result<SerializedCacheObject>,
        validate: impl FnOnce(NativeMemoryCacheEntry, SerializedCacheObject) -> Option<T>,
    ) -> std::io::Result<Option<T>> {
        // Keep the allocation owned until reading finishes; purge/replacement
        // must not recycle a range beneath an active storage-bin reader.
        let read_guard = self.try_lock_key_read(combined_key)?;
        let Some(record) = self.with_state(|state| state.objects.get(combined_key).cloned()) else {
            return Ok(None);
        };
        let object = match read(&record) {
            Ok(object) => object,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Err(error),
            Err(error) => {
                fluxheim_observability::operational::failure(
                    fluxheim_observability::event::FailureReason::CacheRead,
                );
                log::debug!(
                    target: "fluxheim::native_http1",
                    "native disk cache read {}: {error}",
                    record.location.display()
                );
                drop(read_guard);
                self.remove_if_unchanged(combined_key, &record)?;
                return Ok(None);
            }
        };
        if object.combined_key.as_deref() != Some(combined_key) {
            fluxheim_observability::operational::failure(
                fluxheim_observability::event::FailureReason::CacheRead,
            );
            log::error!(
                target: "fluxheim::security",
                "native disk cache object identity mismatch; discarding requested cache record"
            );
            drop(read_guard);
            self.remove_if_unchanged(combined_key, &record)?;
            return Ok(None);
        }
        let entry = match native_memory_entry_from_disk_object(&object)
            .and_then(|entry| validate(entry, object))
        {
            Some(entry) => entry,
            None => {
                drop(read_guard);
                self.remove_if_unchanged(combined_key, &record)?;
                return Ok(None);
            }
        };
        self.with_state_mut(|state| {
            state.touch_object(combined_key, SystemTime::now());
        });
        self.persist_storage_bin_index();
        Ok(Some(entry))
    }

    fn rebuild_index(&mut self) -> std::io::Result<()> {
        let rows = match &self.backend {
            NativeDiskCacheBackend::Filesystem => {
                native_http1_cache_recovery::FILESYSTEM_OBJECT_LIMIT
            }
            NativeDiskCacheBackend::StorageBin(_) => {
                fluxheim_cache::StorageBinIndexBudget::MAX_ROWS
            }
        };
        let mut state = NativeDiskCacheState {
            purge_index: fluxheim_cache::CachePurgeIndex::for_storage(self.max_bytes, rows),
            ..Default::default()
        };
        match &self.backend {
            NativeDiskCacheBackend::Filesystem => self.rebuild_filesystem_index(&mut state)?,
            NativeDiskCacheBackend::StorageBin(_) => {
                state.bin_index = Some(native_http1_cache_admission::BinIndexAdmission::new(
                    self.encryption.is_some(),
                ));
                self.rebuild_storage_bin_backend(&mut state)?
            }
        }
        self.with_state_mut(|current| *current = state);
        if self.filesystem_cleanup_allowed() {
            self.prune();
        }
        Ok(())
    }

    fn filesystem_cleanup_allowed(&self) -> bool {
        self.recovery_lease
            .as_ref()
            .is_none_or(|lease| lease.exclusive())
    }

    fn read_record(
        &self,
        record: &NativeDiskCacheRecord,
        combined_key: &str,
    ) -> std::io::Result<SerializedCacheObject> {
        let bytes = match (&self.backend, &record.location) {
            (NativeDiskCacheBackend::Filesystem, NativeDiskCacheLocation::Filesystem(path)) => {
                if native_cache_path_contains_symlink(&self.root, path)? {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "native disk cache object path crosses symlink",
                    ));
                }
                read_native_disk_cache_file(
                    path,
                    native_disk_cache_read_limit(self.max_object_bytes),
                )?
            }
            (
                NativeDiskCacheBackend::StorageBin(storage_bin),
                NativeDiskCacheLocation::StorageBin(location),
            ) => storage_bin.files.read_object(*location)?,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "native disk cache record backend mismatch",
                ));
            }
        };
        let identity = self
            .encryption
            .as_ref()
            .map(|enc| enc.confidential_index_identity(combined_key));
        let bytes = SecretVec::from_vec(bytes).with_secret(|raw| {
            self.decrypt_if_needed(raw, identity.as_deref().unwrap_or_default())
        })?;
        bytes.with_secret(|raw| parse_disk_cache_object(raw, self.max_object_bytes))
    }

    fn decrypt_if_needed(&self, bytes: &[u8], identity: &str) -> std::io::Result<SecretVec> {
        match &self.encryption {
            Some(encryption) => encryption.decrypt(bytes, identity).inspect_err(|_| {
                fluxheim_observability::operational::failure(
                    fluxheim_observability::event::FailureReason::CacheEncryption,
                )
            }),
            None => {
                if bytes.starts_with(NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V3)
                    || bytes.get(..NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V1.len())
                        == Some(NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V1)
                    || bytes.get(..NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V2.len())
                        == Some(NATIVE_DISK_CACHE_ENCRYPTED_MAGIC_V2)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "encrypted cache object found while native disk encryption is disabled",
                    ));
                }
                Ok(SecretVec::from_vec(bytes.to_vec()))
            }
        }
    }

    fn prune(&self) {
        loop {
            let over_budget = self.with_state(|state| {
                state.bytes > self.max_bytes
                    || state
                        .filesystem_object_limit
                        .is_some_and(|limit| state.objects.len() > limit)
            });
            if !over_budget {
                break;
            }
            match self.evict_oldest() {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    log::debug!(
                        target: "fluxheim::native_http1",
                        "native disk cache prune failed: {error}"
                    );
                    break;
                }
            }
        }
        self.persist_storage_bin_index();
    }
}

pub(crate) fn native_disk_cache_supported(cache: &CacheConfig) -> bool {
    !cache.disk.enabled
        || (matches!(
            cache.disk.backend,
            CacheDiskBackend::Filesystem | CacheDiskBackend::StorageBin
        ) && (!cache.disk.encryption.enabled || native_disk_cache_encryption_supported(cache)))
}

fn native_disk_cache_encryption_supported(cache: &CacheConfig) -> bool {
    match cache.disk.encryption.provider {
        CacheDiskEncryptionProvider::Local => true,
        CacheDiskEncryptionProvider::OpenbaoTransit => cfg!(feature = "openbao-cache-encryption"),
    }
}

#[cfg(test)]
#[path = "native_http1_cache_lease_tests.rs"]
mod lease_tests;
#[cfg(test)]
pub(crate) fn private_test_root() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder
        .prefix("cache-")
        .tempdir_in(fluxheim_common::test_support::test_root())
        .unwrap()
}

#[cfg(test)]
#[path = "native_http1_cache_tests.rs"]
mod tests;
