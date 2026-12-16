use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

use fluxheim_cache::purge_index::{
    CacheIndexedPurgeResult, CachePurgeMode, CachePurgeSelector, CachePurgeVisit,
    CacheStalePurgeResult,
};

use crate::native_http1_cache::{
    NativeMemoryCacheState, lock_native_memory_cache, remove_native_memory_cache_entry,
    remove_native_memory_cache_variants,
};

static NATIVE_MEMORY_CACHE_PURGE_REGISTRY: OnceLock<Mutex<Vec<NativeMemoryCachePurgeHandle>>> =
    OnceLock::new();

#[derive(Clone, Debug)]
struct NativeMemoryCachePurgeHandle {
    vhost: Arc<str>,
    route: Option<Arc<str>>,
    state: Weak<Mutex<NativeMemoryCacheState>>,
}

#[path = "native_http1_proxy_cache_totals.rs"]
mod totals;
pub(crate) use totals::register_native_cache_stats_handle;
pub use totals::{NativeCacheRuntimeTotals, native_cache_runtime_totals};

pub fn purge_native_memory_cache_primary(
    vhost: &str,
    route: Option<&str>,
    primary_key: &str,
    combined_key: &str,
) -> bool {
    let Some(registry) = NATIVE_MEMORY_CACHE_PURGE_REGISTRY.get() else {
        return false;
    };
    let mut registry = match registry.lock() {
        Ok(registry) => registry,
        Err(error) => {
            log::error!(
                target: "fluxheim::native_http1",
                "native memory cache purge registry mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CachePurgeRegistryPoisoned,
            );
        }
    };
    let mut purged = false;
    registry.retain(|handle| {
        let Some(state) = handle.state.upgrade() else {
            return false;
        };
        if handle.vhost.as_ref() != vhost || handle.route.as_deref() != route {
            return true;
        }
        let mut state = lock_native_memory_cache(&state, "proxy purge");
        if purge_native_memory_state_primary(&mut state, primary_key, combined_key) {
            purged = true;
            if let Some(activity) = &state.activity {
                activity.memory_purged();
            }
        }
        true
    });
    purged
}

pub fn purge_native_memory_cache_user_tag(
    vhost: &str,
    route: Option<&str>,
    user_tag: &str,
    limit: usize,
    soft: bool,
) -> CacheIndexedPurgeResult {
    purge_native_memory_cache_indexed(vhost, route, limit, |state, limit| {
        purge_native_memory_indexed_entries(state, CachePurgeSelector::Scope(user_tag), limit, soft)
    })
}

pub fn purge_native_memory_cache_path_prefix(
    vhost: &str,
    route: Option<&str>,
    user_tag: &str,
    path_prefix: &str,
    limit: usize,
    soft: bool,
) -> CacheIndexedPurgeResult {
    purge_native_memory_cache_indexed(vhost, route, limit, |state, limit| {
        purge_native_memory_indexed_entries(
            state,
            CachePurgeSelector::Prefix(user_tag, path_prefix),
            limit,
            soft,
        )
    })
}

pub fn purge_native_memory_cache_path_exact(
    vhost: &str,
    route: Option<&str>,
    user_tag: &str,
    path_exact: &str,
    limit: usize,
    soft: bool,
) -> CacheIndexedPurgeResult {
    purge_native_memory_cache_indexed(vhost, route, limit, |state, limit| {
        purge_native_memory_indexed_entries(
            state,
            CachePurgeSelector::Exact(user_tag, path_exact),
            limit,
            soft,
        )
    })
}

pub fn purge_native_memory_cache_tag(
    vhost: &str,
    route: Option<&str>,
    user_tag: &str,
    cache_tag: &str,
    limit: usize,
    soft: bool,
) -> CacheIndexedPurgeResult {
    purge_native_memory_cache_indexed(vhost, route, limit, |state, limit| {
        purge_native_memory_indexed_entries(
            state,
            CachePurgeSelector::Tag(user_tag, cache_tag),
            limit,
            soft,
        )
    })
}

pub fn purge_native_memory_cache_path_pattern(
    vhost: &str,
    route: Option<&str>,
    user_tag: &str,
    path_pattern: &str,
    limit: usize,
    soft: bool,
) -> CacheIndexedPurgeResult {
    purge_native_memory_cache_indexed(vhost, route, limit, |state, limit| {
        purge_native_memory_indexed_entries(
            state,
            CachePurgeSelector::Pattern(user_tag, path_pattern),
            limit,
            soft,
        )
    })
}

pub fn purge_native_memory_cache_stale(
    vhost: &str,
    route: Option<&str>,
    user_tag: &str,
    limit: usize,
    dry_run: bool,
) -> CacheStalePurgeResult {
    purge_native_memory_cache_stale_indexed(vhost, route, limit, |state, limit| {
        if !dry_run {
            state.slice_backoff.clear();
        }
        purge_native_memory_stale_entries(
            state,
            CachePurgeSelector::Scope(user_tag),
            limit,
            dry_run,
        )
    })
}

fn purge_native_memory_cache_indexed(
    vhost: &str,
    route: Option<&str>,
    mut remaining: usize,
    mut purge: impl FnMut(&mut NativeMemoryCacheState, usize) -> CacheIndexedPurgeResult,
) -> CacheIndexedPurgeResult {
    let Some(registry) = NATIVE_MEMORY_CACHE_PURGE_REGISTRY.get() else {
        return CacheIndexedPurgeResult::default();
    };
    let mut registry = match registry.lock() {
        Ok(registry) => registry,
        Err(error) => {
            log::error!(
                target: "fluxheim::native_http1",
                "native memory cache purge registry mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CachePurgeRegistryPoisoned,
            );
        }
    };
    let mut result = CacheIndexedPurgeResult::default();
    registry.retain(|handle| {
        let Some(state) = handle.state.upgrade() else {
            return false;
        };
        if handle.vhost.as_ref() != vhost || handle.route.as_deref() != route {
            return true;
        }
        let mut state = lock_native_memory_cache(&state, "proxy purge");
        if remaining == 0 {
            result.truncated = true;
            return true;
        }
        let scoped = purge(&mut state, remaining);
        if scoped.purged > 0
            && let Some(activity) = &state.activity
        {
            activity.memory_purged();
        }
        remaining = remaining.saturating_sub(scoped.examined.max(1));
        result.examined = result.examined.saturating_add(scoped.examined);
        // Negative slice marks have no object/tag index. Any scoped mutating
        // purge resets this small policy hint; response purge counts stay exact.
        state.slice_backoff.clear();
        result.matched = result.matched.saturating_add(scoped.matched);
        result.purged = result.purged.saturating_add(scoped.purged);
        result.truncated |= scoped.truncated;
        true
    });
    if !registry.is_empty() {
        registry.rotate_left(1);
    }
    result
}

fn purge_native_memory_cache_stale_indexed(
    vhost: &str,
    route: Option<&str>,
    mut remaining: usize,
    mut purge: impl FnMut(&mut NativeMemoryCacheState, usize) -> CacheStalePurgeResult,
) -> CacheStalePurgeResult {
    let Some(registry) = NATIVE_MEMORY_CACHE_PURGE_REGISTRY.get() else {
        return CacheStalePurgeResult::default();
    };
    let mut registry = match registry.lock() {
        Ok(registry) => registry,
        Err(error) => {
            log::error!(
                target: "fluxheim::native_http1",
                "native memory cache purge registry mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CachePurgeRegistryPoisoned,
            );
        }
    };
    let mut result = CacheStalePurgeResult::default();
    registry.retain(|handle| {
        let Some(state) = handle.state.upgrade() else {
            return false;
        };
        if handle.vhost.as_ref() != vhost || handle.route.as_deref() != route {
            return true;
        }
        let mut state = lock_native_memory_cache(&state, "proxy purge");
        if remaining == 0 {
            result.truncated = true;
            return true;
        }
        let scoped = purge(&mut state, remaining);
        if scoped.purged > 0
            && let Some(activity) = &state.activity
        {
            activity.memory_purged();
        }
        remaining = remaining.saturating_sub(scoped.examined.max(1));
        result.examined = result.examined.saturating_add(scoped.examined);
        result.scanned = result.scanned.saturating_add(scoped.scanned);
        result.stale = result.stale.saturating_add(scoped.stale);
        result.purged = result.purged.saturating_add(scoped.purged);
        result.truncated |= scoped.truncated;
        true
    });
    if !registry.is_empty() {
        registry.rotate_left(1);
    }
    result
}

fn purge_native_memory_indexed_entries(
    state: &mut NativeMemoryCacheState,
    selector: CachePurgeSelector<'_>,
    limit: usize,
    soft: bool,
) -> CacheIndexedPurgeResult {
    let now = Instant::now();
    let index = state.purge_index.clone();
    let mode = if soft {
        CachePurgeMode::Soft
    } else {
        CachePurgeMode::Hard
    };
    let result = index.scan(selector, mode, limit, |entry| {
        if soft {
            let Some(object) = state.objects.get_mut(&entry.combined_key) else {
                state.purge_index.remove_combined(&entry.combined_key);
                return CachePurgeVisit::default();
            };
            if object.expires_at <= now {
                return CachePurgeVisit::default();
            }
            object.expires_at = now;
            return CachePurgeVisit {
                purged: true,
                ..Default::default()
            };
        }
        if let Some(object) = remove_native_memory_cache_entry(state, &entry.combined_key) {
            state.bytes = state.bytes.saturating_sub(object.weight);
            return CachePurgeVisit {
                purged: true,
                ..Default::default()
            };
        } else {
            state.purge_index.remove_combined(&entry.combined_key);
        }
        CachePurgeVisit::default()
    });
    CacheIndexedPurgeResult {
        examined: result.examined,
        matched: result.matched,
        purged: result.purged,
        truncated: result.truncated,
    }
}

fn purge_native_memory_stale_entries(
    state: &mut NativeMemoryCacheState,
    selector: CachePurgeSelector<'_>,
    limit: usize,
    dry_run: bool,
) -> CacheStalePurgeResult {
    let now = Instant::now();
    let mut scanned = 0_usize;
    let index = state.purge_index.clone();
    let mode = if dry_run {
        CachePurgeMode::DryRun
    } else {
        CachePurgeMode::Stale
    };
    let result = index.scan(selector, mode, limit, |entry| {
        let Some(object) = state.objects.get(&entry.combined_key) else {
            if !dry_run {
                state.purge_index.remove_combined(&entry.combined_key);
            }
            return CachePurgeVisit::default();
        };
        scanned = scanned.saturating_add(1);
        if object.expires_at > now {
            return CachePurgeVisit::default();
        }
        if dry_run {
            return CachePurgeVisit {
                stale: true,
                ..Default::default()
            };
        }
        let weight = object.weight;
        if remove_native_memory_cache_entry(state, &entry.combined_key).is_some() {
            state.bytes = state.bytes.saturating_sub(weight);
            return CachePurgeVisit {
                stale: true,
                purged: true,
                ..Default::default()
            };
        }
        CachePurgeVisit {
            stale: true,
            ..Default::default()
        }
    });
    CacheStalePurgeResult {
        disk_inspection: Default::default(),
        examined: result.examined,
        scanned,
        stale: result.stale,
        purged: result.purged,
        truncated: result.truncated,
    }
}

pub(crate) fn register_native_memory_cache_purge_handle(
    vhost: Arc<str>,
    route: Option<Arc<str>>,
    state: &Arc<Mutex<NativeMemoryCacheState>>,
) {
    let registry = NATIVE_MEMORY_CACHE_PURGE_REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
    let mut registry = match registry.lock() {
        Ok(registry) => registry,
        Err(error) => {
            log::error!(
                target: "fluxheim::native_http1",
                "native memory cache purge registry mutex poisoned: {error}"
            );
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CachePurgeRegistryPoisoned,
            );
        }
    };
    registry.push(NativeMemoryCachePurgeHandle {
        vhost,
        route,
        state: Arc::downgrade(state),
    });
}

fn purge_native_memory_state_primary(
    state: &mut NativeMemoryCacheState,
    primary_key: &str,
    combined_key: &str,
) -> bool {
    state.slice_backoff.clear_primary(primary_key);
    let mut purged = false;
    for key in state.purge_index.combined_keys_for_primary(primary_key) {
        if let Some(entry) = remove_native_memory_cache_entry(state, &key) {
            state.bytes = state.bytes.saturating_sub(entry.weight);
            purged = true;
        }
    }
    if let Some(entry) = remove_native_memory_cache_entry(state, combined_key) {
        state.bytes = state.bytes.saturating_sub(entry.weight);
        purged = true;
    }
    if primary_key != combined_key
        && let Some(entry) = remove_native_memory_cache_entry(state, primary_key)
    {
        state.bytes = state.bytes.saturating_sub(entry.weight);
        purged = true;
    }
    let removed_variant_bytes = remove_native_memory_cache_variants(state, primary_key);
    if removed_variant_bytes > 0 {
        state.bytes = state.bytes.saturating_sub(removed_variant_bytes);
        purged = true;
    }
    state.filling.remove(primary_key);
    if primary_key != combined_key {
        state.filling.remove(combined_key);
    }
    purged
}
