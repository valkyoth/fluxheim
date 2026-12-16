#[cfg(feature = "cache")]
#[test]
fn cache_activity_json_reports_request_count_and_hit_ratio() {
    let body = super::super::cache_activity_json(&fluxheim_cache::CacheActivityStats {
        hits: 7,
        misses: 3,
        stores: 4,
        store_refusals: 2,
        evictions: 5,
        purges: 1,
    });

    assert_eq!(
        body,
        serde_json::json!({
            "hits": 7,
            "misses": 3,
            "requests": 10,
            "hit_ratio_per_mille": 700,
            "miss_ratio_per_mille": 300,
            "stores": 4,
            "store_refusals": 2,
            "store_attempts": 6,
            "store_ratio_per_mille": 666,
            "store_refusal_ratio_per_mille": 333,
            "evictions": 5,
            "eviction_ratio_per_mille": 1250,
            "purges": 1,
        })
    );
}

#[cfg(feature = "cache")]
#[test]
fn cache_ratio_per_mille_handles_empty_and_full_capacity() {
    assert_eq!(super::super::ratio_per_mille(0, 0), 0);
    assert_eq!(super::super::ratio_per_mille(0, 1024), 0);
    assert_eq!(super::super::ratio_per_mille(512, 2048), 250);
    assert_eq!(super::super::ratio_per_mille(2048, 2048), 1000);
    assert_eq!(super::super::ratio_per_mille(4096, 2048), 2000);
}

#[cfg(feature = "cache")]
#[test]
fn cache_ratio_per_mille_usize_handles_empty_and_full_capacity() {
    assert_eq!(super::super::ratio_per_mille_usize(0, 0), 0);
    assert_eq!(super::super::ratio_per_mille_usize(0, 1024), 0);
    assert_eq!(super::super::ratio_per_mille_usize(512, 2048), 250);
    assert_eq!(super::super::ratio_per_mille_usize(2048, 2048), 1000);
    assert_eq!(super::super::ratio_per_mille_usize(4096, 2048), 2000);
}

#[cfg(feature = "cache")]
#[test]
fn stale_purge_batching_repeats_while_progressing() {
    let mut calls = 0;
    let result = super::super::repeat_cache_stale_purge(4, false, || {
        calls += 1;
        Ok(fluxheim_cache::CacheStalePurgeResult {
            disk_inspection: Default::default(),
            vhost: "cached".to_owned(),
            route: None,
            memory_scanned: 1,
            memory_stale: 1,
            memory_purged: 1,
            memory_truncated: calls == 1,
            disk_scanned: 0,
            disk_stale: 0,
            disk_purged: 0,
            disk_truncated: false,
        })
    })
    .unwrap();

    assert_eq!(calls, 2);
    assert_eq!(result.batches, 2);
    assert_eq!(result.scanned(), 2);
    assert_eq!(result.stale(), 2);
    assert_eq!(result.purged(), 2);
    assert!(!result.truncated());
    assert!(!result.increase_limit_required);
}

#[cfg(feature = "cache")]
#[test]
fn stale_purge_batching_advances_dry_runs_within_batch_bound() {
    let mut calls = 0;
    let result = super::super::repeat_cache_stale_purge(4, true, || {
        calls += 1;
        Ok(fluxheim_cache::CacheStalePurgeResult {
            disk_inspection: fluxheim_cache::purge_index::DiskInspectionCounts {
                invalid: 1,
                missing: 2,
                unreadable: 3,
                ..Default::default()
            },
            vhost: "cached".to_owned(),
            route: None,
            memory_scanned: 1,
            memory_stale: 1,
            memory_purged: 0,
            memory_truncated: true,
            disk_scanned: 0,
            disk_stale: 0,
            disk_purged: 0,
            disk_truncated: false,
        })
    })
    .unwrap();

    assert_eq!(calls, 4);
    assert_eq!(result.batches, 4);
    assert_eq!(result.disk_inspection.invalid, 4);
    assert_eq!(result.disk_inspection.missing, 8);
    assert_eq!(result.disk_inspection.unreadable, 12);
    assert_eq!(result.scanned(), 4);
    assert_eq!(result.stale(), 4);
    assert_eq!(result.purged(), 0);
    assert!(result.truncated());
    assert!(!result.increase_limit_required);
}

#[cfg(feature = "cache")]
#[test]
fn stale_purge_batching_continues_after_a_fresh_prefix() {
    let mut calls = 0;
    let result = super::super::repeat_cache_stale_purge(3, false, || {
        calls += 1;
        Ok(fluxheim_cache::CacheStalePurgeResult {
            disk_inspection: Default::default(),
            vhost: "cached".into(),
            route: None,
            memory_scanned: 1,
            memory_stale: usize::from(calls == 2),
            memory_purged: usize::from(calls == 2),
            memory_truncated: calls == 1,
            disk_scanned: 0,
            disk_stale: 0,
            disk_purged: 0,
            disk_truncated: false,
        })
    })
    .unwrap();
    assert_eq!(result.batches, 2);
    assert_eq!(result.purged(), 1);
    assert!(!result.truncated());
}

#[cfg(feature = "cache")]
#[test]
fn cache_average_bytes_handles_empty_and_partial_capacity() {
    assert_eq!(super::super::average_bytes(0, 0), 0);
    assert_eq!(super::super::average_bytes(0, 8), 0);
    assert_eq!(super::super::average_bytes(1024, 4), 256);
    assert_eq!(super::super::average_bytes(1025, 4), 256);
}
