use std::time::SystemTime;

use fluxheim_config::{
    ByteSize, CacheDiskBackend, CacheDiskEncryptionConfig, CacheDiskStorageBinConfig,
};

use crate::DiskTierPlan;
use crate::storage_bin::{
    STORAGE_BIN_DATA_DIR, STORAGE_BIN_MANIFEST_FILENAME, StorageBinFileSet, StorageBinFreeMap,
    StorageBinFreeRange, StorageBinIndexEntry, StorageBinLayoutPlan, StorageBinManifest,
    StorageBinObjectLocation, prepare_storage_bin_layout, read_storage_bin_index,
    storage_bin_index_path, write_storage_bin_index,
};
use crate::storage_bin_fs::StorageBinSafePath;

fn storage_bin_plan() -> DiskTierPlan {
    DiskTierPlan {
        path: std::path::PathBuf::from("/tmp/cache"),
        max_size_bytes: ByteSize::from_bytes(128),
        max_object_bytes: ByteSize::from_bytes(64),
        backend: CacheDiskBackend::StorageBin,
        storage_bin: CacheDiskStorageBinConfig {
            bin_size_bytes: ByteSize::from_bytes(32),
            preallocate: false,
            max_open_bins: 4,
        },
        encryption: CacheDiskEncryptionConfig::default(),
        cache_tag_headers: Vec::new(),
    }
}

#[test]
fn storage_bin_manifest_round_trips() {
    let manifest = StorageBinManifest {
        bin_size_bytes: ByteSize::from_bytes(64),
        max_size_bytes: ByteSize::from_bytes(512),
        preallocate: true,
        max_open_bins: 8,
    };

    let decoded = StorageBinManifest::decode(&manifest.encode()).unwrap();

    assert_eq!(decoded, manifest);
}

#[test]
fn storage_bin_manifest_rejects_oversized_persistent_file() {
    let root = tempfile::tempdir().unwrap();
    let mut plan = storage_bin_plan();
    plan.path = root.path().join("cache");
    let layout = StorageBinLayoutPlan::from_disk_plan(&plan).unwrap();
    prepare_storage_bin_layout(&layout).unwrap();
    let manifest = layout.root.join(STORAGE_BIN_MANIFEST_FILENAME);
    let file = std::fs::File::create(manifest).unwrap();
    file.set_len(4097).unwrap();

    let error = prepare_storage_bin_layout(&layout).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[cfg(unix)]
#[test]
fn storage_bin_manifest_rejects_special_file_without_blocking() {
    use std::os::unix::fs::FileTypeExt as _;

    let root = tempfile::tempdir().unwrap();
    let mut plan = storage_bin_plan();
    // macOS's temporary directory can be reached through the /var symlink.
    plan.path = root.path().canonicalize().unwrap().join("cache");
    let layout = StorageBinLayoutPlan::from_disk_plan(&plan).unwrap();
    prepare_storage_bin_layout(&layout).unwrap();
    let manifest = layout.root.join(STORAGE_BIN_MANIFEST_FILENAME);
    std::fs::remove_file(&manifest).unwrap();
    #[cfg(not(target_os = "macos"))]
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &manifest,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    #[cfg(target_os = "macos")]
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .args(["-m", "600"])
            .arg(&manifest)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::fs::symlink_metadata(&manifest)
            .unwrap()
            .file_type()
            .is_fifo()
    );

    let error = prepare_storage_bin_layout(&layout).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[cfg(unix)]
fn storage_bin_test_root_fd(root: &std::path::Path) -> std::os::fd::OwnedFd {
    rustix::fs::open(
        root,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .unwrap()
}

#[cfg(unix)]
#[test]
fn storage_bin_descriptor_walk_rejects_symlinked_component() {
    let root = tempfile::tempdir().unwrap();
    let root_fd = storage_bin_test_root_fd(root.path());
    let linked = root.path().join("linked");
    rustix::fs::mkdirat(
        &root_fd,
        "real",
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR | rustix::fs::Mode::XUSR,
    )
    .unwrap();
    rustix::fs::symlinkat("real", &root_fd, "linked").unwrap();

    assert!(StorageBinSafePath::checked(linked.join("object")).is_err());
}

#[cfg(unix)]
#[test]
fn storage_bin_descriptor_walk_allows_missing_normal_leaf() {
    let root = tempfile::tempdir().unwrap();
    let root_fd = storage_bin_test_root_fd(root.path());
    let data = root.path().join("data");
    rustix::fs::mkdirat(
        &root_fd,
        "data",
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR | rustix::fs::Mode::XUSR,
    )
    .unwrap();

    assert!(StorageBinSafePath::checked(data.join("missing")).is_ok());
}

#[cfg(unix)]
#[test]
fn storage_bin_descriptor_walk_rejects_non_directory_intermediate() {
    let root = tempfile::tempdir().unwrap();
    let root_fd = storage_bin_test_root_fd(root.path());
    let regular = root.path().join("regular");
    rustix::fs::openat(
        &root_fd,
        "regular",
        rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();

    let error = StorageBinSafePath::checked(regular.join("object")).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotADirectory);
}

#[cfg(unix)]
#[test]
fn open_cache_leaf_retains_parent_through_rename_and_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let parent = base.join("root");
    let original = base.join("original");
    let other = base.join("other");
    crate::open_storage_bin_root(&parent, true).unwrap();
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("index"), b"untouched").unwrap();
    let leaf = StorageBinSafePath::checked(parent.join("index")).unwrap();
    std::fs::rename(&parent, &original).unwrap();
    std::os::unix::fs::symlink(&other, &parent).unwrap();
    assert!(StorageBinSafePath::checked(parent.join("index")).is_err());
    let temp = leaf.sibling(parent.join("temp")).unwrap();
    temp.create_new_file().unwrap();
    leaf.rename_from(&temp).unwrap();
    leaf.sync_parent_directory().unwrap();
    assert!(original.join("index").is_file());
    assert_eq!(
        leaf.open_existing_file().unwrap().metadata().unwrap().len(),
        0
    );
    leaf.remove_file().unwrap();
    assert!(!original.join("index").exists());
    assert_eq!(std::fs::read(other.join("index")).unwrap(), b"untouched");
}

#[cfg(unix)]
#[test]
fn storage_bin_rejects_writable_components_and_unsafe_existing_leaves() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let mut plan = storage_bin_plan();
    let parent = tmp.path().canonicalize().unwrap().join("parent");
    plan.path = parent.join("cache");
    let layout = StorageBinLayoutPlan::from_disk_plan(&plan).unwrap();
    std::fs::create_dir(&parent).unwrap();
    let mode = |path: &std::path::Path, value| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(value)).unwrap()
    };
    mode(&parent, 0o770);
    assert!(prepare_storage_bin_layout(&layout).is_err());
    assert!(!layout.root.exists());
    mode(&parent, 0o700);
    prepare_storage_bin_layout(&layout).unwrap();
    let files = StorageBinFileSet::new(layout.clone());
    let loc = StorageBinObjectLocation {
        bin_id: 0,
        offset: 0,
        len: 1,
    };
    mode(&layout.data_dir, 0o777);
    assert!(files.write_object(loc, b"x").is_err());
    mode(&layout.data_dir, 0o700);
    files.write_object(loc, b"a").unwrap();
    let alias = parent.join("alias");
    std::fs::hard_link(layout.bin_path(0), &alias).unwrap();
    assert!(files.write_object(loc, b"x").is_err());
    assert!(files.read_object(loc).is_err());
    assert_eq!(std::fs::read(&alias).unwrap()[0], b'a');
    mode(&layout.root, 0o772);
    assert!(write_storage_bin_index(&layout, &[]).is_err());
    assert!(read_storage_bin_index(&layout).is_err());
    assert!(prepare_storage_bin_layout(&layout).is_err());
}

#[test]
fn storage_bin_free_map_allocates_and_reuses_ranges() {
    let layout = StorageBinLayoutPlan::from_disk_plan(&storage_bin_plan()).unwrap();
    let mut free_map = StorageBinFreeMap::new(&layout);

    let first = free_map.allocate(16).unwrap().unwrap();
    let second = free_map.allocate(8).unwrap().unwrap();

    assert_eq!(
        first,
        StorageBinObjectLocation {
            bin_id: 0,
            offset: 0,
            len: 16
        }
    );
    assert_eq!(
        second,
        StorageBinObjectLocation {
            bin_id: 0,
            offset: 16,
            len: 8
        }
    );
    assert_eq!(
        free_map.free_ranges(0),
        &[StorageBinFreeRange { offset: 24, len: 8 }]
    );

    free_map.release(first).unwrap();
    let reused = free_map.allocate(10).unwrap().unwrap();

    assert_eq!(reused.bin_id, 0);
    assert_eq!(reused.offset, 0);
    assert_eq!(reused.len, 10);
}

#[test]
fn sparse_bin_recovery_counts_and_reclaims_gaps_without_enumerating_ids() {
    let mut layout = StorageBinLayoutPlan::from_disk_plan(&storage_bin_plan()).unwrap();
    let high = 1_u64 << 40;
    layout.max_size_bytes = ByteSize::from_bytes(high * 32 + 8);
    let tail = StorageBinObjectLocation {
        bin_id: high,
        offset: 0,
        len: 8,
    };
    let entry = StorageBinIndexEntry {
        location: tail,
        combined_key: "tail".into(),
        accessed: SystemTime::UNIX_EPOCH,
    };
    let mut map = StorageBinFreeMap::from_occupied(&layout, &[entry]).unwrap();
    assert_eq!(map.allocated_size_bytes(), high * 32 + 8);
    assert_eq!(map.free_size_bytes(), high * 32);
    assert_eq!(map.free_range_count(), high);
    assert_eq!(
        map.free_ranges(high - 1),
        &[StorageBinFreeRange { offset: 0, len: 32 }]
    );
    assert!(map.free_ranges(high).is_empty());
    assert!(map.allocate(33).unwrap().is_none());
    let first = map.allocate(32).unwrap().unwrap();
    assert_eq!(first.bin_id, 0);
    assert_eq!(map.free_range_count(), high - 1);
    map.release(tail).unwrap();
    assert_eq!(map.reclaim_free_tail_bins(), vec![high]);
    assert_eq!(map.bin_files(), 1);
    assert_eq!(map.free_size_bytes(), 0);
    map.release(first).unwrap();
    assert_eq!(map.reclaim_free_tail_bins(), vec![0]);
    assert_eq!(map.allocated_size_bytes(), 0);
}

#[test]
fn storage_bin_free_map_rebuilds_from_occupied_entries() {
    let layout = StorageBinLayoutPlan::from_disk_plan(&storage_bin_plan()).unwrap();
    let entries = vec![StorageBinIndexEntry {
        combined_key: "key".to_owned(),
        location: StorageBinObjectLocation {
            bin_id: 0,
            offset: 8,
            len: 8,
        },
        accessed: SystemTime::UNIX_EPOCH,
    }];

    let free_map = StorageBinFreeMap::from_occupied(&layout, &entries).unwrap();

    assert_eq!(
        free_map.free_ranges(0)[0],
        StorageBinFreeRange { offset: 0, len: 8 }
    );
    assert_eq!(
        free_map.free_ranges(0)[1],
        StorageBinFreeRange {
            offset: 16,
            len: 16
        }
    );
}

#[test]
fn storage_bin_file_set_writes_reads_and_preallocates_bins() {
    let root = tempfile::tempdir().unwrap();
    let plan = DiskTierPlan {
        path: root.path().join("cache"),
        max_size_bytes: ByteSize::from_bytes(128),
        max_object_bytes: ByteSize::from_bytes(64),
        backend: CacheDiskBackend::StorageBin,
        storage_bin: CacheDiskStorageBinConfig {
            bin_size_bytes: ByteSize::from_bytes(64),
            preallocate: true,
            max_open_bins: 4,
        },
        encryption: CacheDiskEncryptionConfig::default(),
        cache_tag_headers: Vec::new(),
    };
    let layout = StorageBinLayoutPlan::from_disk_plan(&plan).unwrap();
    let files = StorageBinFileSet::new(layout.clone());
    let location = StorageBinObjectLocation {
        bin_id: 0,
        offset: 8,
        len: 12,
    };

    files.write_object(location, b"hello-native").unwrap();

    assert_eq!(files.read_object(location).unwrap(), b"hello-native");
    assert_eq!(std::fs::metadata(layout.bin_path(0)).unwrap().len(), 64);
}

#[test]
fn storage_bin_layout_and_index_io_round_trip() {
    let root = tempfile::tempdir().unwrap();
    let plan = DiskTierPlan {
        path: root.path().join("cache"),
        max_size_bytes: ByteSize::from_bytes(128),
        max_object_bytes: ByteSize::from_bytes(64),
        backend: CacheDiskBackend::StorageBin,
        storage_bin: CacheDiskStorageBinConfig {
            bin_size_bytes: ByteSize::from_bytes(64),
            preallocate: false,
            max_open_bins: 4,
        },
        encryption: CacheDiskEncryptionConfig::default(),
        cache_tag_headers: Vec::new(),
    };
    let mut layout = StorageBinLayoutPlan::from_disk_plan(&plan).unwrap();
    prepare_storage_bin_layout(&layout).unwrap();
    let root = layout.root.canonicalize().unwrap();
    layout = StorageBinLayoutPlan {
        root: root.clone(),
        manifest_path: root.join(STORAGE_BIN_MANIFEST_FILENAME),
        data_dir: root.join(STORAGE_BIN_DATA_DIR),
        ..layout
    };
    let entries = vec![StorageBinIndexEntry {
        combined_key: "combined-key".to_owned(),
        location: StorageBinObjectLocation {
            bin_id: 0,
            offset: 4,
            len: 12,
        },
        accessed: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(42),
    }];

    write_storage_bin_index(&layout, &entries).unwrap();

    assert!(storage_bin_index_path(&root).is_file());
    assert_eq!(read_storage_bin_index(&layout).unwrap(), entries);

    let mut large = entries[0].clone();
    large.combined_key = "k".repeat(32 * 1024 + 1);
    assert_eq!(
        write_storage_bin_index(&layout, std::slice::from_ref(&large))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    large.combined_key.pop();
    // The keys fit separately; together their hex and metadata exceed 64 MiB.
    assert_eq!(
        write_storage_bin_index(&layout, &vec![large; 1024])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(read_storage_bin_index(&layout).unwrap(), entries);
}

#[test]
fn storage_bin_index_rejects_oversized_persistent_file_before_reading_it() {
    let root = tempfile::tempdir().unwrap();
    let plan = DiskTierPlan {
        path: root.path().join("cache"),
        max_size_bytes: ByteSize::from_bytes(128),
        max_object_bytes: ByteSize::from_bytes(64),
        backend: CacheDiskBackend::StorageBin,
        storage_bin: CacheDiskStorageBinConfig {
            bin_size_bytes: ByteSize::from_bytes(64),
            preallocate: false,
            max_open_bins: 4,
        },
        encryption: CacheDiskEncryptionConfig::default(),
        cache_tag_headers: Vec::new(),
    };
    let mut layout = StorageBinLayoutPlan::from_disk_plan(&plan).unwrap();
    prepare_storage_bin_layout(&layout).unwrap();
    let canonical_root = layout.root.canonicalize().unwrap();
    layout = StorageBinLayoutPlan {
        root: canonical_root.clone(),
        manifest_path: canonical_root.join(STORAGE_BIN_MANIFEST_FILENAME),
        data_dir: canonical_root.join(STORAGE_BIN_DATA_DIR),
        ..layout
    };
    let path = storage_bin_index_path(&canonical_root);
    let file = StorageBinSafePath::checked(path)
        .unwrap()
        .create_new_file()
        .unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let error = read_storage_bin_index(&layout).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}
