use super::*;

#[tokio::test]
async fn slice_disk_corruption_is_a_miss_including_encrypted_objects() {
    for backend in [CacheDiskBackend::Filesystem, CacheDiskBackend::StorageBin] {
        for encrypted in [false, true] {
            let root = crate::native_http1_cache::private_test_root();
            let config = config(root.path(), backend, false, encrypted);
            let cache = open_slice_cache(&config, "native");
            let req = request("en");
            let (primary, key) = keys(&cache, &req);
            cache
                .store_origin_slice(
                    &primary,
                    &key,
                    &req,
                    bounds(),
                    &response(b"abcd", "bytes 0-3/8", "\"v1\""),
                )
                .await
                .unwrap();
            close_slice_cache(cache).await;
            let mut objects = Vec::new();
            for directory in std::fs::read_dir(root.path().join("objects")).unwrap() {
                let directory = directory.unwrap().path();
                if !directory.is_dir() {
                    continue;
                }
                for file in std::fs::read_dir(directory).unwrap() {
                    let file = file.unwrap().path();
                    if matches!(
                        file.extension().and_then(|ext| ext.to_str()),
                        Some("fhc" | "fhbin")
                    ) {
                        objects.push(file);
                    }
                }
            }
            assert_eq!(objects.len(), 1);
            let file = &objects[0];
            let mut bytes = std::fs::read(file).unwrap();
            if encrypted {
                assert!(!bytes.windows(4).any(|window| window == b"abcd"));
            }
            // Break object framing/authentication without deleting the index.
            bytes[0] ^= 0xff;
            std::fs::write(file, bytes).unwrap();
            let cache = open_slice_cache(&config, "native");
            assert!(
                cache
                    .lookup_cached_slice(&key, bounds())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(cache.disk.as_ref().unwrap().stats().entries, 0);
        }
    }
}

#[tokio::test]
async fn slice_storage_bin_missing_index_is_cold_not_unverified_salvage() {
    let root = crate::native_http1_cache::private_test_root();
    let config = config(root.path(), CacheDiskBackend::StorageBin, false, false);
    let cache = open_slice_cache(&config, "native");
    let req = request("en");
    let (primary, key) = keys(&cache, &req);
    cache
        .store_origin_slice(
            &primary,
            &key,
            &req,
            bounds(),
            &response(b"abcd", "bytes 0-3/8", "\"v1\""),
        )
        .await
        .unwrap();
    assert_eq!(cache.disk.as_ref().unwrap().stats().entries, 1);
    // Model a registry scan holding a reference on the first shutdown poll.
    let held = cache.disk.as_ref().unwrap().clone();
    let (cache, ()) = tokio::join!(biased;
        async {
            close_slice_cache(cache).await;
            let index = fluxheim_cache::storage_bin_index_path(&root.path().join("objects"));
            std::fs::remove_file(index).unwrap();
            open_slice_cache(&config, "native")
        },
        async move { drop(held) }
    );
    assert!(
        cache
            .lookup_cached_slice(&key, bounds())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(cache.disk.as_ref().unwrap().stats().entries, 0);
}
