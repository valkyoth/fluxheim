use super::super::handles_tests::fixture;
use super::*;
use std::io::ErrorKind;

#[test]
fn live_readers_and_writers_exclude_clearing_even_with_spare_handles() {
    let (_root, files) = fixture(4);
    let clone = files.clone();
    let first = files.store_object(b"data").unwrap().unwrap();
    let neighbor = files.store_object(b"kept").unwrap().unwrap();
    let before = files.allocation_stats().unwrap();
    for write in [false, true] {
        let held = if write {
            files.open_bin_for_write(first.bin_id).unwrap()
        } else {
            files.open_bin_for_read(first.bin_id).unwrap()
        };
        assert_eq!(
            clone.clear_and_release(first).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(clone.allocation_stats().unwrap(), before);
        assert_eq!(clone.read_object(first).unwrap(), b"data");
        drop(held);
    }
    clone.clear_and_release(first).unwrap();
    assert_eq!(files.read_object(first).unwrap(), [0; 4]);
    assert_eq!(files.read_object(neighbor).unwrap(), b"kept");
    assert_eq!(files.store_object(b"next").unwrap(), Some(first));
}

#[test]
fn clear_holds_exclusive_permit_until_release_and_other_bins_still_work() {
    let (_root, files) = fixture(4);
    let clone = files.clone();
    let first = files.store_object(b"data").unwrap().unwrap();
    let before = files.allocation_stats().unwrap();
    let cleared = files.clear_extent(first, ClearKind::Live).unwrap();
    assert_eq!(
        clone.read_object(first).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        clone.clear_and_release(first).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        clone.remove_bin(first.bin_id).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    // This store attempts a neighboring range. It must refund the untouched
    // reservation without trying to clear the busy bin.
    assert_eq!(
        clone.store_object(b"next").unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(clone.allocation_stats().unwrap(), before);
    let other = clone.store_object(&[7; 4096]).unwrap().unwrap();
    assert_ne!(other.bin_id, first.bin_id);
    assert_eq!(clone.read_object(other).unwrap(), [7; 4096]);
    files.release(cleared).unwrap();
    assert_eq!(clone.store_object(b"next").unwrap(), Some(first));
    clone.clear_and_release(other).unwrap();
    assert!(!files.layout.bin_path(other.bin_id).exists());
    assert_eq!(files.read_object(first).unwrap(), b"next");
}

#[test]
fn only_exact_live_extents_can_be_cleared() {
    let (_root, files) = fixture(4);
    let a = files.store_object(b"data").unwrap().unwrap();
    let b = files.store_object(b"kept").unwrap().unwrap();
    let before = files.allocation_stats().unwrap();
    for invalid in [
        StorageBinObjectLocation { len: 8, ..a },
        StorageBinObjectLocation { len: 1, ..a },
        StorageBinObjectLocation { offset: 1, ..a },
        StorageBinObjectLocation { bin_id: 1, ..a },
    ] {
        assert_eq!(
            files.clear_and_release(invalid).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(files.allocation_stats().unwrap(), before);
    assert_eq!(files.read_object(a).unwrap(), b"data");
    assert_eq!(files.read_object(b).unwrap(), b"kept");
    files.clear_and_release(a).unwrap();
    assert_eq!(
        files.clear_and_release(a).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    files.clear_and_release(b).unwrap();
    assert_eq!(files.allocation_stats().unwrap().bin_files, 0);
}

#[test]
fn partial_write_is_cleared_or_quarantined_never_refunded_blindly() {
    for busy in [false, true] {
        let (_root, files) = fixture(4);
        let keep = files.store_object(b"kept").unwrap().unwrap();
        let loc = files.allocator().unwrap().map.allocate(8).unwrap().unwrap();
        files
            .write_object(StorageBinObjectLocation { len: 4, ..loc }, b"part")
            .unwrap();
        let held = busy.then(|| files.open_bin_for_read(loc.bin_id).unwrap());
        let error =
            StorageBinWriteError::PossiblyPartial(io::Error::other("injected write failure"));
        let failed = files.finish_write(loc, Err(error)).unwrap_err();
        if busy {
            assert_eq!(failed.kind(), ErrorKind::WouldBlock);
            assert_ne!(files.store_object(b"new data").unwrap(), Some(loc));
            drop(held);
            files.drain_pending(1).unwrap();
            assert_eq!(files.read_object(loc).unwrap(), [0; 8]);
            assert_eq!(files.store_object(b"recovery").unwrap(), Some(loc));
        } else {
            assert_eq!(failed.kind(), ErrorKind::Other);
            assert_eq!(files.read_object(loc).unwrap(), [0; 8]);
            assert_eq!(files.store_object(b"new data").unwrap(), Some(loc));
        }
        assert_eq!(files.read_object(keep).unwrap(), b"kept");
    }
}

#[test]
fn logical_retirement_survives_same_bin_readers_and_global_saturation() {
    for (limit, held_bin) in [(4, 0), (1, 1)] {
        let (_root, files) = fixture(limit);
        let old = files.store_object(b"data").unwrap().unwrap();
        let keep = files.store_object(b"kept").unwrap().unwrap();
        let orphan = files.store_object(b"lost").unwrap().unwrap();
        let other = files.store_object(&[7; 4096]).unwrap().unwrap();
        let before = files.allocation_stats().unwrap();
        let held = files.open_bin_for_read(held_bin).unwrap();
        files.retire(old).unwrap();
        files.discard(orphan).unwrap();
        assert_eq!(
            files.retire(old).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            files.discard(orphan).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        files.drain_pending(32).unwrap();
        assert_eq!(files.allocation_stats().unwrap(), before);
        assert_eq!(files.allocator().unwrap().pending.len(), 2);
        drop(held);
        files.clone().drain_pending(1).unwrap();
        assert_eq!(
            files.allocation_stats().unwrap().free_size_bytes,
            before.free_size_bytes + 4
        );
        files.drain_pending(32).unwrap();
        for loc in [old, orphan] {
            assert_eq!(files.read_object(loc).unwrap(), [0; 4]);
        }
        assert_eq!(files.read_object(keep).unwrap(), b"kept");
        assert_eq!(files.read_object(other).unwrap(), [7; 4096]);
        assert_eq!(files.store_object(b"next").unwrap(), Some(old));
    }
}

#[test]
fn pending_cleanup_does_not_hide_capacity_pressure() {
    let (_root, files) = fixture(2);
    let first = files.store_object(&[1; 4096]).unwrap().unwrap();
    for _ in 1..8 {
        files.store_object(&[2; 4096]).unwrap().unwrap();
    }
    let reader = files.open_bin_for_read(0).unwrap();
    files.retire(first).unwrap();
    assert_eq!(files.store_object(b"new").unwrap(), None);
    drop(reader);
    assert_eq!(files.store_object(&[3; 4096]).unwrap(), Some(first));
}

#[test]
fn persistent_cleanup_error_does_not_stop_fills_in_other_bins() {
    let (_root, files) = fixture(2);
    let old = files.store_object(&[1; 4096]).unwrap().unwrap();
    let path = files.layout.bin_path(old.bin_id);
    let saved = path.with_extension("saved");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(files.discard(old).is_err());
    assert!(files.drain_pending(1).is_err());
    let other = files.store_object(b"available").unwrap().unwrap();
    assert_ne!(other.bin_id, old.bin_id);
    assert_eq!(files.allocator().unwrap().pending.len(), 1);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(saved, &path).unwrap();
    files.drain_pending(1).unwrap();
    assert_eq!(files.read_object(old).unwrap(), [0; 4096]);
    assert_eq!(files.read_object(other).unwrap(), b"available");
}
