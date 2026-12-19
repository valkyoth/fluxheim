use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(unix)]
use tempfile::TempDir;

use super::native_static_cache_expires_at;
#[cfg(unix)]
use super::open_static_body_file;
use crate::NativeHttp1Response;
use crate::native_http1_cache::{
    NativeMemoryCacheEntry, NativeMemoryCacheState, native_cache_entry_weight,
    prune_native_memory_cache,
};
#[path = "native_static_identity_contract_tests.rs"]
mod identity_contract;

#[test]
fn static_cache_entry_weight_includes_entry_overhead() {
    let response =
        NativeHttp1Response::new(200, "OK", b"hello").with_header("cache-control", "max-age=60");
    let raw_bytes = 5_u64 + "cache-control".len() as u64 + "max-age=60".len() as u64 + 4;
    let weight = native_cache_entry_weight("cache-key", &response, 5);
    assert!(weight >= raw_bytes + 256 + "cache-key".len() as u64 + "OK".len() as u64);
}

#[test]
fn static_cache_expiry_rejects_unrepresentable_ttl() {
    assert!(native_static_cache_expires_at(Instant::now(), Duration::MAX).is_none());
}

#[test]
fn prune_static_cache_removes_expired_and_oldest_entries() {
    let now = Instant::now();
    let mut state = NativeMemoryCacheState::default();
    state.insert_object(
        "expired".to_owned(),
        cache_entry(
            now - Duration::from_secs(30),
            now - Duration::from_secs(1),
            100,
        ),
    );
    state.insert_object(
        "old".to_owned(),
        cache_entry(
            now - Duration::from_secs(20),
            now + Duration::from_secs(60),
            100,
        ),
    );
    state.insert_object(
        "new".to_owned(),
        cache_entry(
            now - Duration::from_secs(10),
            now + Duration::from_secs(60),
            100,
        ),
    );
    state.bytes = 300;
    prune_native_memory_cache(&mut state, 150);
    assert!(!state.objects.contains_key("expired"));
    assert!(!state.objects.contains_key("old"));
    assert!(state.objects.contains_key("new"));
    assert_eq!(state.bytes, 100);
}

#[test]
fn memory_index_reclaims_expired_then_oldest_and_bounds_variants() {
    let mut state = NativeMemoryCacheState {
        purge_index: fluxheim_cache::CachePurgeIndex::with_limits(2, 65536),
        ..Default::default()
    };
    let now = Instant::now();
    let row = |k: &str| {
        crate::native_http1_cache::NativeDiskCacheStoreKey {
            combined: k.into(),
            primary: "base".into(),
            user_tag: "tag".into(),
            index_path: None,
            cache_tags: vec![],
            vary_fields: vec![],
        }
        .purge_entry()
    };
    for (n, key) in ["old", "expired", "new", "newer"].iter().enumerate() {
        state.reserve_row(row(key)).unwrap().commit().unwrap();
        let expiry = if *key == "expired" {
            now
        } else {
            now + Duration::from_secs(60)
        };
        state.insert_object(
            key.to_string(),
            cache_entry(now + Duration::from_millis(n as u64), expiry, 10),
        );
        state.bytes += 10;
        if *key == "new" {
            assert!(state.objects.contains_key("old"));
            assert!(!state.objects.contains_key("expired"));
        }
    }
    assert_eq!(state.bytes, 20);
    assert_eq!(state.eviction_order.len(), 2);
    assert_eq!(state.expiry_order.len(), 2);
    assert!(!state.objects.contains_key("old"));
    let mut state = NativeMemoryCacheState::default();
    state.variants.insert(
        "base".into(),
        (0..64)
            .map(|i| crate::native_http1_cache::NativeMemoryCacheVariant {
                fields: vec![],
                key: format!("base;vary-sha256:{i}"),
            })
            .collect(),
    );
    for expire in [true, false] {
        let mut table = NativeMemoryCacheState {
            variants: state.variants.clone(),
            ..Default::default()
        };
        for i in 0..64 {
            table.insert_object(
                format!("base;vary-sha256:{i}"),
                cache_entry(
                    now + Duration::from_millis(i),
                    now + Duration::from_secs(60),
                    10,
                ),
            );
            table.bytes += 10;
        }
        if expire {
            assert_eq!(table.expire("base;vary-sha256:42", now), Some(true));
        }
        assert!(table.reserve_row(row("base;vary-sha256:65")).is_ok());
        let victim = if expire { 42 } else { 0 };
        assert!(
            !table
                .objects
                .contains_key(&format!("base;vary-sha256:{victim}"))
        );
        assert_eq!(table.variants["base"].len(), 63);
        assert_eq!(table.bytes, 630);
    }
}

fn cache_entry(stored_at: Instant, expires_at: Instant, weight: u64) -> NativeMemoryCacheEntry {
    NativeMemoryCacheEntry {
        status: 200,
        reason: "OK".to_owned(),
        headers: Vec::new(),
        content_length: Some(1),
        body: Arc::from(*b"x"),
        body_sha256: Arc::new(crate::native_http1_cache::native_cache_body_sha256(b"x")),
        expires_at,
        stale_while_revalidate_until: None,
        stale_if_error_until: None,
        stale_reuse_forbidden: false,
        stored_at,
        weight,
    }
}

#[cfg(unix)]
#[test]
fn open_static_body_file_rejects_symlink_swapped_after_resolution() {
    let root = TempDir::new().unwrap();
    let asset = root.path().join("asset.txt");
    let outside = root.path().join("outside.txt");
    std::fs::write(&asset, b"safe").unwrap();
    std::fs::write(&outside, b"outside").unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let path = root_path.join("asset.txt");
    std::fs::remove_file(&asset).unwrap();
    std::os::unix::fs::symlink(&outside, &asset).unwrap();
    assert!(open_static_body_file(&root_path, &path).is_err());
    root.close().unwrap();
}
