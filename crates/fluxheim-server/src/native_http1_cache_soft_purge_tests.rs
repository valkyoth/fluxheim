use super::*;

// Take this before creating TTL-sensitive fixtures. Unrelated tests must
// not spend their objects' freshness windows competing for the same slot.
static BIN_SOFT_FIXTURES: Mutex<()> = Mutex::new(());

// Other roots share the real process-wide admission slot. Retry
// only a deferred scan, never hide a failed mutation after examination.
fn admitted_soft_purge(
    scope: &str,
    tag: &str,
    limit: usize,
) -> fluxheim_cache::purge_index::CacheIndexedPurgeResult {
    let deadline = Instant::now() + Duration::from_secs(100);
    loop {
        let result = purge_native_disk_cache_user_tag(scope, None, tag, limit, true).unwrap();
        if result.examined != 0 || !result.truncated {
            return result;
        }
        assert!(
            Instant::now() < deadline,
            "storage-bin soft checkpoint admission timed out"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn soft_purge_retains_stale_body_deadlines_and_validators_on_restart() {
    let _fixture = BIN_SOFT_FIXTURES.lock().unwrap();
    for backend in [CacheDiskBackend::Filesystem, CacheDiskBackend::StorageBin] {
        for encrypted in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut config = storage_bin_config(&directory.path().join("cache"));
            config.disk.backend = backend;
            if encrypted {
                super::super::store_admission::configure_encryption(&mut config, directory.path());
            }
            let cache = Arc::new(NativeDiskCache::from_config(&config).unwrap());
            let scope = &format!("soft-purge-{}", directory.path().display());
            cache.suspend_periodic_checkpoint_for_test();
            register_native_disk_cache_purge_handle(Arc::from(scope.as_str()), None, &cache);
            let mut entry = disk_cache_entry(b"retained-body");
            entry.headers.push(("etag".into(), "\"v1\"".into()));
            entry.stale_if_error_until = Some(Instant::now() + Duration::from_secs(120));
            store(&cache, scope, "asset", &entry);
            let tag = fluxheim_cache::cache_user_tag(scope, None);
            let result = admitted_soft_purge(scope, &tag, 10);
            assert_eq!((result.matched, result.purged), (1, 1));
            assert_eq!(admitted_soft_purge(scope, &tag, 10).purged, 0);
            drop(cache);
            let cache = NativeDiskCache::from_config(&config).unwrap();
            let retained = cache.get("asset", |_| None).unwrap();
            assert_eq!(&*retained.body, b"retained-body");
            assert_eq!(retained.headers, entry.headers);
            assert!(retained.expires_at <= Instant::now());
            assert!(retained.stale_if_error_until.unwrap() <= entry.stale_if_error_until.unwrap());
        }
    }
}

#[test]
fn soft_purge_does_not_make_mandatory_revalidation_eligible_for_stale_reuse() {
    let _fixture = BIN_SOFT_FIXTURES.lock().unwrap();
    for backend in [CacheDiskBackend::Filesystem, CacheDiskBackend::StorageBin] {
        let (_directory, cache, scope) = fixture(backend);
        let mut entry = disk_cache_entry(b"requires-validation");
        cache.suspend_periodic_checkpoint_for_test();
        entry.stale_if_error_until = Some(Instant::now() + Duration::from_secs(120));
        entry.stale_reuse_forbidden = true;
        store(&cache, &scope, "private", &entry);
        let tag = fluxheim_cache::cache_user_tag(&scope, None);
        assert_eq!(admitted_soft_purge(&scope, &tag, 2).purged, 1);
        assert!(cache.get("private", |_| None).is_none());
    }
}

#[test]
fn bin_soft_purge_checkpoints_once_per_group_even_with_colliding_stripes() {
    let _fixture = BIN_SOFT_FIXTURES.lock().unwrap();
    for encrypted in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let mut config = storage_bin_config(&directory.path().join("cache"));
        if encrypted {
            super::super::store_admission::configure_encryption(&mut config, directory.path());
        }
        let cache = Arc::new(NativeDiskCache::from_config(&config).unwrap());
        let scope = format!("group-soft-{}", directory.path().display());
        cache.suspend_periodic_checkpoint_for_test();
        register_native_disk_cache_purge_handle(Arc::from(scope.as_str()), None, &cache);
        let mut keys = vec!["first".to_owned()];
        let stripe =
            super::super::super::native_http1_cache_state::native_disk_cache_mutation_lock_stripe;
        keys.extend(
            (0..20000)
                .map(|n| format!("collision-{n}"))
                .filter(|k| stripe(k) == stripe("first"))
                .take(39),
        );
        assert_eq!(keys.len(), 40);
        let mut item = disk_cache_entry(b"body");
        item.stale_if_error_until = Some(Instant::now() + Duration::from_secs(120));
        for key in &keys {
            store(&cache, &scope, key, &item);
        }
        let tag = fluxheim_cache::cache_user_tag(&scope, None);
        for (expected, truncated, writes) in [(32, true, 1), (8, false, 2), (0, true, 2)] {
            let result = admitted_soft_purge(&scope, &tag, 10000);
            assert_eq!(
                (result.purged, result.truncated, cache.soft_checkpoints()),
                (expected, truncated, writes)
            );
        }
        drop(cache);
        let reopened = NativeDiskCache::from_config(&config).unwrap();
        for key in keys {
            let object = reopened.get(&key, |_| None).unwrap();
            assert!(object.expires_at <= Instant::now());
            assert_eq!(&*object.body, b"body");
        }
    }
}

#[test]
fn bin_soft_purge_checkpoint_error_leaves_the_old_location_and_accounting() {
    let _fixture = BIN_SOFT_FIXTURES.lock().unwrap();
    let (directory, cache, scope) = fixture(CacheDiskBackend::StorageBin);
    let (_other_dir, other, other_scope) = fixture(CacheDiskBackend::StorageBin);
    cache.suspend_periodic_checkpoint_for_test();
    other.suspend_periodic_checkpoint_for_test();
    store(&other, &other_scope, "asset", &disk_cache_entry(b"fresh"));
    store(&cache, &scope, "asset", &disk_cache_entry(b"old"));
    store(&cache, &scope, "second", &disk_cache_entry(b"other"));
    let old = cache.with_state(|s| (s.objects.clone(), s.bytes));
    let free = cache.stats().free_size_bytes;
    let path = fluxheim_cache::storage_bin_index_path(directory.path());
    let saved = directory.path().join("saved-index");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    let tag = fluxheim_cache::cache_user_tag(&scope, None);
    let result = admitted_soft_purge(&scope, &tag, 32);
    assert_eq!(result.purged, 0);
    assert!(result.truncated);
    let deferred = purge_native_disk_cache_user_tag(
        &other_scope,
        None,
        &fluxheim_cache::cache_user_tag(&other_scope, None),
        32,
        true,
    )
    .unwrap();
    assert_eq!(
        (deferred.examined, deferred.purged, deferred.truncated),
        (0, 0, true)
    );
    assert_eq!(other.soft_checkpoints(), 0);
    assert_eq!(cache.with_state(|s| (s.objects.clone(), s.bytes)), old);
    assert_eq!(cache.stats().free_size_bytes, free);
    assert_eq!(&*cache.get("asset", |_| None).unwrap().body, b"old");
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(saved, path).unwrap();
    assert_eq!(admitted_soft_purge(&scope, &tag, 32).purged, 2);
}

#[test]
fn full_bin_soft_purge_preserves_fresh_entry_until_a_retry_can_commit() {
    let _fixture = BIN_SOFT_FIXTURES.lock().unwrap();
    let (_directory, cache, scope) = fixture(CacheDiskBackend::StorageBin);
    cache.suspend_periodic_checkpoint_for_test();
    store(&cache, &scope, "asset", &disk_cache_entry(b"original"));
    let record = cache.with_state(|state| state.objects["asset"].clone());
    let mut reserved = Vec::new();
    while let Some(location) = cache.allocate_storage_bin_location(record.weight).unwrap() {
        reserved.push(location);
    }
    let tag = fluxheim_cache::cache_user_tag(&scope, None);
    let failed = admitted_soft_purge(&scope, &tag, 4);
    assert_eq!(failed.purged, 0);
    assert!(failed.truncated);
    let original = cache.get("asset", |_| None).unwrap();
    assert!(original.expires_at > Instant::now());
    assert_eq!(&*original.body, b"original");
    for location in reserved {
        cache.release_storage_bin_location(location).unwrap();
    }
    let retry = admitted_soft_purge(&scope, &tag, 4);
    assert_eq!(retry.purged, 1);
    assert!(!retry.truncated);
}
