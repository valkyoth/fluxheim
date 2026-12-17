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
        drop(held);
        if busy {
            assert_eq!(failed.kind(), ErrorKind::WouldBlock);
            assert_ne!(files.store_object(b"new data").unwrap(), Some(loc));
        } else {
            assert_eq!(failed.kind(), ErrorKind::Other);
            assert_eq!(files.read_object(loc).unwrap(), [0; 8]);
            assert_eq!(files.store_object(b"new data").unwrap(), Some(loc));
        }
        assert_eq!(files.read_object(keep).unwrap(), b"kept");
    }
}
