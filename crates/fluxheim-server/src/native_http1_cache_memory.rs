use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fluxheim_cache::{
    CachePurgeIndex, ResponseFreshness, remaining_fresh_ttl_secs, response_age_secs,
    response_cache_control_freshness,
};
use fluxheim_config::CacheConfig;
use tokio::sync::Notify;

use crate::NativeHttp1Response;
use crate::native_http1_response_metadata::{NativeCacheStatus, native_body_sha256};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeMemoryCacheEntry {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) content_length: Option<u64>,
    pub(crate) body: Arc<[u8]>,
    pub(crate) body_sha256: Arc<[u8; 32]>,
    pub(crate) expires_at: Instant,
    pub(crate) stale_while_revalidate_until: Option<Instant>,
    pub(crate) stale_if_error_until: Option<Instant>,
    pub(crate) stale_reuse_forbidden: bool,
    pub(crate) stored_at: Instant,
    pub(crate) weight: u64,
}

#[derive(Debug, Default)]
pub(crate) struct NativeMemoryCacheState {
    pub(crate) activity: Option<Arc<crate::native_cache_activity::CacheActivity>>,
    pub(crate) objects: HashMap<String, NativeMemoryCacheEntry>,
    pub(crate) expiry_order: BTreeSet<(Instant, String)>,
    pub(crate) eviction_order: BTreeSet<(Instant, String)>,
    pub(crate) variants: HashMap<String, Vec<NativeMemoryCacheVariant>>,
    pub(crate) purge_index: CachePurgeIndex,
    pub(crate) min_uses: HashMap<String, NativeMemoryCacheCounter>,
    pub(crate) cache_pass: HashMap<String, NativeMemoryCacheCounter>,
    pub(crate) slice_backoff: crate::native_http1_slice_backoff::NativeSliceBackoff,
    pub(crate) revalidating: HashSet<String>,
    pub(crate) filling: HashMap<String, NativeMemoryCacheFill>,
    pub(crate) bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NativeMemoryCacheCounter {
    pub(crate) uses: u32,
    pub(crate) seen_at: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeMemoryCacheVariant {
    pub(crate) fields: Vec<String>,
    pub(crate) key: String,
}

#[derive(Clone, Debug)]
pub(crate) struct NativeMemoryCacheFill {
    pub(crate) notify: Arc<Notify>,
    pub(crate) started_at: Instant,
}

impl NativeMemoryCacheEntry {
    pub(crate) fn to_response(&self) -> NativeHttp1Response {
        let mut response =
            NativeHttp1Response::new(self.status, self.reason.clone(), self.body.to_vec())
                .with_body_sha256(Arc::clone(&self.body_sha256));
        for (name, value) in &self.headers {
            response = response.with_header(name.clone(), value.clone());
        }
        if let Some(content_length) = self.content_length {
            response = response.with_content_length(content_length);
        }
        response
    }

    pub(crate) fn age_secs(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.stored_at)
            .as_secs()
    }
}

pub(crate) fn native_cache_body_sha256(body: &[u8]) -> [u8; 32] {
    native_body_sha256(body)
}

pub(crate) fn lock_native_memory_cache<'a>(
    state: &'a Mutex<NativeMemoryCacheState>,
    label: &str,
) -> std::sync::MutexGuard<'a, NativeMemoryCacheState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(error) => {
            log::error!(
                target: "fluxheim::native_http1",
                "{label} memory cache mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::MemoryCachePoisoned);
        }
    }
}

pub(crate) fn native_response_header_map(response: &NativeHttp1Response) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    for (name, value) in response.headers() {
        let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let Ok(value) = http::HeaderValue::from_str(value) else {
            continue;
        };
        headers.append(name, value);
    }
    if let Some(content_length) = response.content_length()
        && let Ok(value) = http::HeaderValue::from_str(&content_length.to_string())
    {
        headers.insert(http::header::CONTENT_LENGTH, value);
    }
    headers
}

pub(crate) fn native_cache_ttl(
    status: u16,
    headers: &http::HeaderMap,
    cache: &CacheConfig,
) -> Option<Duration> {
    let configured = cache
        .status_ttls
        .get(&status)
        .copied()
        .or(cache.default_status_ttl_secs);
    match response_cache_control_freshness(headers) {
        ResponseFreshness::Invalid => None,
        ResponseFreshness::Seconds(seconds) => configured.or(Some(seconds)),
        ResponseFreshness::Absent => configured,
    }
    .map(u64::from)
    .map(Duration::from_secs)
}

pub(crate) fn native_peer_fill_cache_ttl(
    status: u16,
    headers: &http::HeaderMap,
    cache: &CacheConfig,
) -> Option<Duration> {
    let configured = cache
        .status_ttls
        .get(&status)
        .copied()
        .or(cache.default_status_ttl_secs);
    let ttl_secs = match response_cache_control_freshness(headers) {
        ResponseFreshness::Invalid => return None,
        ResponseFreshness::Seconds(seconds) => configured.or(Some(seconds)),
        ResponseFreshness::Absent => configured,
    }?;
    remaining_fresh_ttl_secs(ttl_secs, response_age_secs(headers))
        .map(u64::from)
        .map(Duration::from_secs)
}

pub(crate) fn native_cache_entry_weight(
    key: &str,
    response: &NativeHttp1Response,
    body_len: u64,
) -> u64 {
    const ENTRY_OVERHEAD: u64 = 256;

    response.headers().iter().fold(
        body_len
            .saturating_add(ENTRY_OVERHEAD)
            .saturating_add(key.len() as u64)
            .saturating_add(response.reason().len() as u64),
        |weight, (name, value)| {
            weight
                .saturating_add(name.len() as u64)
                .saturating_add(value.len() as u64)
                .saturating_add(4)
        },
    )
}

impl NativeMemoryCacheEntry {
    fn retain_until(&self) -> Instant {
        self.stale_while_revalidate_until
            .max(self.stale_if_error_until)
            .unwrap_or(self.expires_at)
    }
}

impl NativeMemoryCacheState {
    pub(crate) fn insert_object(
        &mut self,
        key: String,
        entry: NativeMemoryCacheEntry,
    ) -> Option<NativeMemoryCacheEntry> {
        if let Some(old) = self.objects.get(&key) {
            self.eviction_order.remove(&(old.stored_at, key.clone()));
            self.expiry_order.remove(&(old.retain_until(), key.clone()));
        }
        self.eviction_order.insert((entry.stored_at, key.clone()));
        self.expiry_order
            .insert((entry.retain_until(), key.clone()));
        self.objects.insert(key, entry)
    }

    pub(crate) fn expire(&mut self, key: &str, now: Instant) -> Option<bool> {
        let entry = self.objects.get_mut(key)?;
        if entry.expires_at <= now {
            return Some(false);
        }
        self.expiry_order
            .remove(&(entry.retain_until(), key.to_owned()));
        entry.expires_at = now;
        self.expiry_order
            .insert((entry.retain_until(), key.to_owned()));
        Some(true)
    }

    fn evict_one(&mut self, expired_only: bool) -> bool {
        let victim = self
            .expiry_order
            .first()
            .filter(|(until, _)| *until <= Instant::now())
            .or_else(|| {
                if expired_only {
                    None
                } else {
                    self.eviction_order.first()
                }
            });
        let Some((_, key)) = victim.cloned() else {
            return false;
        };
        let Some(old) = remove_native_memory_cache_entry(self, &key) else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(old.weight);
        true
    }

    pub(crate) fn reserve_row(
        &mut self,
        index: fluxheim_cache::CachePurgeIndexEntry,
    ) -> std::io::Result<fluxheim_cache::PurgeReservation> {
        const MAX_VARIANTS: usize = 64;
        if index.combined_key != index.primary_key
            && !self.objects.contains_key(&index.combined_key)
            && let Some(variants) = self.variants.get(&index.primary_key)
            && variants.len() >= MAX_VARIANTS
        {
            // A lookup only visits the requested variant. Reclaim a sibling
            // here when its last stale window has expired.
            let now = Instant::now();
            let victim = variants
                .iter()
                .find(|variant| {
                    self.objects
                        .get(&variant.key)
                        .is_some_and(|e| e.retain_until() <= now)
                })
                .ok_or(std::io::ErrorKind::QuotaExceeded)?
                .key
                .clone();
            if let Some(old) = remove_native_memory_cache_entry(self, &victim) {
                self.bytes = self.bytes.saturating_sub(old.weight);
            }
        }
        // Only capacity pressure justifies evicting an unrelated row.
        for _ in 0..64 {
            match self.purge_index.reserve(index.clone()) {
                Err(e)
                    if e.kind() == std::io::ErrorKind::QuotaExceeded && self.evict_one(false) => {}
                result => return result,
            }
        }
        self.purge_index.reserve(index)
    }
}

pub(crate) fn prune_native_memory_cache(state: &mut NativeMemoryCacheState, max_bytes: u64) -> u64 {
    for _ in 0..64 {
        if !state.evict_one(true) {
            break;
        }
    }
    let before = state.objects.len();
    while state.bytes > max_bytes && state.evict_one(false) {}
    if state.objects.is_empty() {
        state.bytes = 0;
    }
    before.saturating_sub(state.objects.len()) as u64
}

pub(crate) fn remove_native_memory_cache_entry(
    state: &mut NativeMemoryCacheState,
    key: &str,
) -> Option<NativeMemoryCacheEntry> {
    let removed = state.objects.remove(key);
    if let Some(entry) = &removed {
        state
            .eviction_order
            .remove(&(entry.stored_at, key.to_owned()));
        state
            .expiry_order
            .remove(&(entry.retain_until(), key.to_owned()));
        state.purge_index.remove_combined(key);
        prune_native_memory_cache_variants_for_key(state, key);
    }
    removed
}

pub(crate) fn remove_native_memory_cache_variants(
    state: &mut NativeMemoryCacheState,
    base_key: &str,
) -> u64 {
    let Some(variants) = state.variants.remove(base_key) else {
        return 0;
    };
    variants.into_iter().fold(0_u64, |removed_bytes, variant| {
        let Some(entry) = remove_native_memory_cache_entry(state, &variant.key) else {
            return removed_bytes;
        };
        removed_bytes.saturating_add(entry.weight)
    })
}

fn prune_native_memory_cache_variants_for_key(state: &mut NativeMemoryCacheState, key: &str) {
    if let Some((base, _)) = key.rsplit_once(";vary-sha256:")
        && let Some(variants) = state.variants.get_mut(base)
    {
        variants.retain(|variant| variant.key != key);
        if variants.is_empty() {
            state.variants.remove(base);
        }
    }
}

pub(crate) fn with_native_cache_status(
    mut response: NativeHttp1Response,
    cache: &CacheConfig,
    status: &str,
    reason: Option<&str>,
    age_secs: Option<u64>,
) -> NativeHttp1Response {
    response.set_cache_status(NativeCacheStatus::new(status, reason));
    if let Some(header) = &cache.status_header {
        response.push_header(header.clone(), status.to_owned());
    }
    if let (Some(header), Some(reason)) = (&cache.status_reason_header, reason) {
        response.push_header(header.clone(), reason.to_owned());
    }
    if let Some(age_secs) = age_secs {
        response.remove_header("age");
        response.push_header("age", age_secs.to_string());
    }
    response
}
