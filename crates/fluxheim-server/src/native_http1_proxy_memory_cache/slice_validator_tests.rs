use super::*;

#[tokio::test]
async fn slice_backoff_is_variant_specific_and_strong_full_response_clears_it() {
    let root = tempfile::tempdir().unwrap();
    let config = config(root.path(), CacheDiskBackend::Filesystem, false, false);
    let scope = root.path().display().to_string();
    let cache = NativeProxyMemoryCache::from_config_with_metrics(&config, &scope, None).unwrap();
    let mut en = request("en");
    en.headers.retain(|(name, _)| name != "range");
    let primary = cache.key_with_components(&en, &[]).unwrap();
    let en_key = native_vary_cache_key(&primary, &cache.config.vary_request_headers, &en).unwrap();
    let sv_key =
        native_vary_cache_key(&primary, &cache.config.vary_request_headers, &request("sv"))
            .unwrap();
    lock_native_memory_cache(&cache.state, "test")
        .slice_backoff
        .record(&primary, &en_key, std::time::Instant::now());
    assert!(cache.slice_probe_suppressed(&en_key));
    assert!(!cache.slice_probe_suppressed(&sv_key));
    crate::purge_native_memory_cache_stale(&scope, None, &scope, 100, true);
    assert!(cache.slice_probe_suppressed(&en_key));
    crate::purge_native_memory_cache_stale(&scope, None, &scope, 100, false);
    assert!(!cache.slice_probe_suppressed(&en_key));
    lock_native_memory_cache(&cache.state, "test")
        .slice_backoff
        .record(&primary, &en_key, std::time::Instant::now());
    let mut full = NativeHttp1Response::new(200, "OK", b"abcdefgh".to_vec())
        .with_header("content-type", "image/png")
        .with_header("cache-control", "max-age=120")
        .with_header("vary", "Accept-Language");
    cache.store(&primary, &en, &full).await.unwrap();
    assert!(
        cache.slice_probe_suppressed(&en_key),
        "unproven full response must not reset the mark"
    );
    full.push_header("etag", "\"new\"");
    lock_native_memory_cache(&cache.state, "test")
        .slice_backoff
        .record(&primary, &sv_key, std::time::Instant::now());
    cache.store(&primary, &en, &full).await.unwrap();
    assert!(!cache.slice_probe_suppressed(&en_key));
    assert!(
        cache.slice_probe_suppressed(&sv_key),
        "another representation must keep its backoff"
    );
    lock_native_memory_cache(&cache.state, "test")
        .slice_backoff
        .record(&primary, &en_key, std::time::Instant::now());
    cache.store_revalidated(&primary, &en, &full).await.unwrap();
    assert!(!cache.slice_probe_suppressed(&en_key));
    assert!(cache.slice_probe_suppressed(&sv_key));
}

fn invalid_etags() -> Vec<Vec<&'static str>> {
    vec![
        vec![],
        vec!["W/\"v1\""],
        vec!["v1"],
        vec!["\""],
        vec!["\"v1\", \"v2\""],
        vec!["\"v1\"", "\"v1\""],
        vec!["\"v1\"", "\"v2\""],
        vec!["\"with space\""],
        vec!["\"with\ttab\""],
        vec!["\"with\x7fcontrol\""],
        vec!["\"embedded\"quote\""],
    ]
}

fn replace_etags(headers: &mut Vec<(String, String)>, values: &[&str]) {
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
    headers.extend(values.iter().map(|value| ("ETag".into(), (*value).into())));
}

#[tokio::test]
async fn slice_admission_requires_one_valid_strong_etag() {
    let root = tempfile::tempdir().unwrap();
    let config = config(root.path(), CacheDiskBackend::Filesystem, true, false);
    let cache = NativeProxyMemoryCache::from_config(&config).unwrap();
    let req = request("en");
    let (primary, key) = keys(&cache, &req);
    for values in invalid_etags() {
        let mut origin = response(b"abcd", "bytes 0-3/8", "\"v1\"");
        origin.remove_header("etag");
        origin.push_header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT");
        for value in &values {
            origin.push_header("ETag", *value);
        }
        assert!(
            cache
                .store_origin_slice(&primary, &key, &req, bounds(), &origin)
                .await
                .is_none(),
            "{values:?}"
        );
        assert_eq!(cache.disk.as_ref().unwrap().stats().entries, 0);
        assert!(
            lock_native_memory_cache(&cache.state, "test")
                .objects
                .is_empty()
        );
    }
    for value in ["\"v1\"", "\"\"", "\"comma,inside\"", " \"v1\"\t"] {
        assert!(
            cache
                .store_origin_slice(
                    &primary,
                    &key,
                    &req,
                    bounds(),
                    &response(b"abcd", "bytes 0-3/8", value)
                )
                .await
                .is_some(),
            "{value:?}"
        );
    }
}

async fn restart_slice_cache(
    mut cache: NativeProxyMemoryCache,
    config: &CacheConfig,
) -> NativeProxyMemoryCache {
    use std::sync::Arc;
    use std::time::Duration;

    // Parallel purge scans can temporarily pin this cache through the global
    // registry. Take the last reference atomically so the checkpoint and lease
    // release finish here, before the next open can reuse the old allocator.
    let mut disk = cache.disk.take().expect("disk cache enabled");
    drop(cache);
    tokio::time::timeout(Duration::from_secs(5), async move {
        while let Err(shared) = Arc::try_unwrap(disk) {
            disk = shared;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("disk cache still referenced during slice restart");

    NativeProxyMemoryCache::try_from_config_with_metrics(config, "native", None)
        .expect("reopen slice cache after restart")
        .expect("disk cache enabled")
}

#[tokio::test]
async fn slice_restart_waits_for_outstanding_disk_reference() {
    for encrypted in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let config = config(root.path(), CacheDiskBackend::StorageBin, true, encrypted);
        let cache = NativeProxyMemoryCache::from_config(&config).unwrap();
        let held = cache.disk.as_ref().unwrap().clone();
        let previous = std::sync::Arc::downgrade(&held);
        let (reopened, ()) = tokio::join!(biased;
            restart_slice_cache(cache, &config),
            async move {
                tokio::task::yield_now().await;
                drop(held);
            }
        );
        assert!(previous.upgrade().is_none(), "restart reused a live cache");
        assert!(reopened.disk.is_some());
    }
}

#[tokio::test]
async fn slice_legacy_invalid_validators_are_removed_from_memory_and_recovered_disk() {
    for backend in [CacheDiskBackend::Filesystem, CacheDiskBackend::StorageBin] {
        for encrypted in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let config = config(root.path(), backend, true, encrypted);
            let mut cache = NativeProxyMemoryCache::from_config(&config).unwrap();
            let req = request("en");
            let (primary, key) = keys(&cache, &req);
            let good = cache
                .store_origin_slice(
                    &primary,
                    &key,
                    &req,
                    bounds(),
                    &response(b"abcd", "bytes 0-3/8", "\"v1\""),
                )
                .await
                .unwrap()
                .entry;
            for values in invalid_etags() {
                for restart in [false, true] {
                    // Simulate a record admitted by the previous implementation.
                    let mut legacy = good.clone();
                    replace_etags(&mut legacy.headers, &values);
                    legacy.headers.push((
                        "last-modified".into(),
                        "Wed, 21 Oct 2015 07:28:00 GMT".into(),
                    ));
                    cache
                        .store_slice_entry(&primary, &key, req.path(), vec![], legacy)
                        .await;
                    assert_eq!(cache.disk.as_ref().unwrap().stats().entries, 1);
                    if restart {
                        cache = restart_slice_cache(cache, &config).await;
                    }
                    assert!(
                        cache
                            .lookup_cached_slice(&key, bounds())
                            .await
                            .unwrap()
                            .is_none(),
                        "{backend:?} {encrypted} {restart} {values:?}"
                    );
                    assert_eq!(cache.disk.as_ref().unwrap().stats().entries, 0);
                    let state = lock_native_memory_cache(&cache.state, "test");
                    assert!(state.objects.is_empty());
                    assert_eq!(state.bytes, 0);
                }
            }
        }
    }
}

#[tokio::test]
async fn slice_hidden_etag_bypasses_existing_entries_and_new_admission() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path(), CacheDiskBackend::Filesystem, true, false);
    let cache = NativeProxyMemoryCache::from_config(&config).unwrap();
    let req = request("en");
    let (primary, key) = keys(&cache, &req);
    let origin = response(b"abcd", "bytes 0-3/8", "\"v1\"");
    cache
        .store_origin_slice(&primary, &key, &req, bounds(), &origin)
        .await
        .unwrap();
    drop(cache);
    config.hide_response_headers.push("ETag".into());
    let cache = NativeProxyMemoryCache::from_config(&config).unwrap();
    assert!(
        cache
            .store_origin_slice(&primary, &key, &req, bounds(), &origin)
            .await
            .is_none()
    );
    let proxy = NativeHttp1Proxy::new(crate::NativeHttp1Upstream::new("127.0.0.1:1"));
    assert!(
        cache
            .slice_response(
                &req,
                &proxy,
                #[cfg(feature = "wasm")]
                &[]
            )
            .await
            .unwrap()
            .is_none()
    );
}
