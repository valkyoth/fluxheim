use super::*;

#[test]
fn invalid_background_snapshot_stays_cold_until_restart() {
    let root = crate::native_http1_cache::private_test_root();
    let mut config = fluxheim_config::CacheConfig::default();
    config.disk.enabled = true;
    config.disk.backend = fluxheim_config::CacheDiskBackend::StorageBin;
    config.disk.path = Some(root.path().to_path_buf());
    let cache = NativeDiskCache::try_from_config(&config).unwrap().unwrap();
    let task = &cache.index_flush.as_ref().unwrap().task;
    let record = NativeDiskCacheRecord {
        identity: Arc::new(()),
        location: NativeDiskCacheLocation::StorageBin(StorageBinObjectLocation {
            bin_id: 0,
            offset: 0,
            len: 1,
        }),
        weight: 1,
        accessed_at: std::time::SystemTime::UNIX_EPOCH,
    };
    cache.with_state_mut(|s| s.insert_object("valid".into(), record.clone()));
    cache.persist_storage_bin_index();
    task.flush(false);
    let original = read_storage_bin_index(&task.layout).unwrap();
    assert_eq!(original.len(), 1);
    let oversized = "k".repeat(32 * 1024 + 1);
    let path = fluxheim_cache::storage_bin_index_path(&task.layout.root);
    let saved = root.path().join("previous-checkpoint");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    cache.with_state_mut(|s| s.insert_object(oversized.clone(), record));
    cache.persist_storage_bin_index();
    task.flush(false);
    assert_eq!(
        cache.reserve_bin_index("later").err(),
        Some(super::super::native_http1_cache_admission::IndexRefusal::Disabled)
    );
    {
        let _flush = task.flush_lock.lock().unwrap();
        assert!(task.dirty.load(Ordering::Acquire));
        cache.with_state_mut(|s| {
            s.remove_object(&oversized);
        });
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&saved, &path).unwrap();
    }
    // No new mutation notification: retry the failed cold publication.
    task.flush(false);
    assert!(read_storage_bin_index(&task.layout).unwrap().is_empty());
    assert!(cache.reserve_bin_index("later").is_err());
}

#[test]
fn final_index_flush_finishes_before_lease_release_and_closes_retained_tasks() {
    let root = crate::native_http1_cache::private_test_root();
    let mut config = fluxheim_config::CacheConfig::default();
    config.disk.enabled = true;
    config.disk.backend = fluxheim_config::CacheDiskBackend::StorageBin;
    config.disk.path = Some(root.path().to_path_buf());
    let cache = NativeDiskCache::try_from_config(&config).unwrap().unwrap();
    let task = Arc::clone(&cache.index_flush.as_ref().unwrap().task);
    let guard = task.flush_lock.lock().unwrap();
    let (started, ready) = std::sync::mpsc::channel();
    let dropper = std::thread::spawn(move || {
        started.send(()).unwrap();
        drop(cache);
    });
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        super::super::native_http1_cache_backend::acquire_native_storage_bin_lease(root.path())
            .is_err()
    );
    drop(guard);
    dropper.join().unwrap();
    // Parallel subprocess tests can briefly inherit a Unix lease across fork,
    // until exec closes CLOEXEC descriptors. A retained worker must not own it.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match super::super::native_http1_cache_backend::acquire_native_storage_bin_lease(
            root.path(),
        ) {
            Ok(lease) => {
                drop(lease);
                break;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => {
                panic!("lease was not released after closing the index task: {error}")
            }
        }
    }
    let index = root.path().join(".fluxheim-storage-bin-index-v1");
    std::fs::write(&index, b"new generation").unwrap();
    task.dirty.store(true, Ordering::Release);
    task.flush(false);
    task.flush(true);
    assert_eq!(std::fs::read(index).unwrap(), b"new generation");
}

#[test]
fn encrypted_index_entries_do_not_persist_combined_keys() {
    let mut state = NativeDiskCacheState::default();
    let combined_key = "private.example/account?token=secret";
    state.insert_object(
        combined_key.to_owned(),
        NativeDiskCacheRecord {
            identity: Arc::new(()),
            location: NativeDiskCacheLocation::StorageBin(StorageBinObjectLocation {
                bin_id: 0,
                offset: 0,
                len: 128,
            }),
            weight: 128,
            accessed_at: std::time::SystemTime::UNIX_EPOCH,
        },
    );

    let index_key = SecretBytes::from_array([9_u8; 32]);
    let entries = native_storage_bin_index_entries(&state, Some(&index_key)).unwrap();

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].combined_key.len(), 64);
    assert_ne!(entries[0].combined_key, combined_key);
}
