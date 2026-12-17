use super::{StorageBinFileSet, StorageBinFreeMap, StorageBinIndexBudget};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

impl StorageBinFileSet {
    // Enumerate actual files, not the configured maximum number of bins.
    // A cold checkpoint or a crash during cleanup can leave whole bins
    // with no index row at all.
    pub(super) fn scrub_unindexed(
        &self,
        map: &mut StorageBinFreeMap,
        live: &BTreeMap<(u64, u64), u64>,
    ) -> io::Result<()> {
        let mut remaining = StorageBinIndexBudget::MAX_ROWS;
        let mut visit = |name: &std::ffi::OsStr| -> io::Result<()> {
            if name == "." || name == ".." {
                return Ok(());
            }
            remaining = remaining.checked_sub(1).ok_or_else(|| {
                io::Error::other("storage-bin recovery directory entry limit exceeded")
            })?;
            let Some(hex) = name.to_str().and_then(|s| s.strip_suffix(".fhbin")) else {
                return Ok(());
            };
            if hex.len() != 16
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Ok(());
            }
            let id = u64::from_str_radix(hex, 16).map_err(io::Error::other)?;
            if map.bin_capacity(id).is_none() {
                return Ok(());
            }
            let _permit = self.admission.reserve(id, true)?;
            let mut file = self.safe_bin_path(id, false)?.open_read_write_file()?;
            let len = file.metadata()?.len();
            if len > self.layout.bin_size_bytes.as_u64() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut cursor = 0;
            let mut cleared = false;
            for (&(_, start), &size) in live.range((id, 0)..=(id, u64::MAX)) {
                let gap = start.min(len).saturating_sub(cursor);
                if gap > 0 {
                    clear_range(&mut file, cursor, gap)?;
                    cleared = true;
                }
                cursor = start.checked_add(size).ok_or(io::ErrorKind::InvalidData)?;
            }
            if cursor < len {
                clear_range(&mut file, cursor, len - cursor)?;
                cleared = true;
            }
            if cleared {
                file.sync_data()?;
            }
            if cursor == 0 {
                map.materialize_gap_bin(id);
            }
            Ok(())
        };
        #[cfg(not(windows))]
        {
            use std::os::unix::ffi::OsStrExt;
            for entry in self.bin_directory(false)?.entries()? {
                visit(std::ffi::OsStr::from_bytes(entry?.file_name().to_bytes()))?;
            }
        }
        #[cfg(windows)]
        {
            let dir = crate::storage_bin_fs::prepare_storage_bin_data_dir(
                &self.layout.root,
                &self.layout.data_dir,
            )?;
            for entry in std::fs::read_dir(dir)? {
                visit(&entry?.file_name())?;
            }
        }
        Ok(())
    }
}

// The caller bounds the range by EOF and syncs before releasing space.
pub(super) fn clear_range(file: &mut File, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{FallocateFlags, fallocate};
        use rustix::io::Errno;
        let flags = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
        match fallocate(&*file, flags, offset, len) {
            Ok(()) => return Ok(()),
            Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => {}
            Err(error) => return Err(error.into()),
        }
    }
    clear_portable(file, offset, len)
}

fn clear_portable(file: &mut File, offset: u64, len: u64) -> io::Result<()> {
    // Avoid materializing sparse holes with zero writes. Only temporary
    // scratch holds existing content, including on short reads and errors.
    const BLOCK: usize = 4096;
    let mut scratch = sanitization::SecretVec::from_vec(vec![0; BLOCK]);
    let mut pos = offset;
    let end = offset.checked_add(len).ok_or(io::ErrorKind::InvalidData)?;
    file.seek(SeekFrom::Start(pos))?;
    while pos < end {
        let count = (end - pos).min(BLOCK as u64 - pos % BLOCK as u64) as usize;
        scratch.with_secret_mut(|buf| -> io::Result<()> {
            let buf = &mut buf[..count];
            file.read_exact(buf)?;
            if buf.iter().any(|b| *b != 0) {
                file.seek(SeekFrom::Start(pos))?;
                file.write_all(&[0; BLOCK][..count])?;
            }
            Ok(())
        })?;
        pos += count as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_bin::{
        StorageBinIndexEntry, StorageBinObjectLocation, handles_tests::fixture,
    };

    #[test]
    fn recovery_reuses_missing_bins_without_touching_live_neighbors() {
        let (_root, files) = fixture(2);
        let mut rows = Vec::new();
        for id in [0, 3] {
            let location = StorageBinObjectLocation {
                bin_id: id,
                offset: 0,
                len: 4096,
            };
            files.write_object(location, &[7; 4096]).unwrap();
            rows.push(StorageBinIndexEntry {
                location,
                combined_key: id.to_string(),
                accessed: std::time::SystemTime::UNIX_EPOCH,
            });
        }
        let recovered = StorageBinFileSet::from_occupied(files.layout.clone(), &rows).unwrap();
        let stats = recovered.allocation_stats().unwrap();
        assert_eq!(stats.allocated_size_bytes, 4 * 4096);
        assert_eq!(stats.free_size_bytes, 2 * 4096);
        assert_eq!(stats.free_range_count, 2);
        assert_eq!(stats.largest_free_range_bytes, 4096);
        assert!(!files.layout.bin_path(1).exists());
        let first = recovered.store_object(&[4; 2048]).unwrap().unwrap();
        assert_eq!((first.bin_id, first.offset), (1, 0));
        let next = recovered.store_object(&[5; 4096]).unwrap().unwrap();
        assert_eq!(next.bin_id, 2);
        let last = recovered.store_object(&[6; 2048]).unwrap().unwrap();
        assert_eq!((last.bin_id, last.offset), (1, 2048));
        assert_eq!(recovered.allocation_stats().unwrap().free_size_bytes, 0);
        for row in rows {
            assert_eq!(recovered.read_object(row.location).unwrap(), [7; 4096]);
        }
    }

    #[test]
    fn recovery_tracks_an_orphan_between_missing_bins_exactly_once() {
        let (_root, files) = fixture(2);
        let tail = StorageBinObjectLocation {
            bin_id: 3,
            offset: 0,
            len: 4096,
        };
        files.write_object(tail, &[7; 4096]).unwrap();
        files
            .write_object(StorageBinObjectLocation { bin_id: 1, ..tail }, &[8; 4096])
            .unwrap();
        let row = StorageBinIndexEntry {
            location: tail,
            combined_key: "tail".into(),
            accessed: std::time::SystemTime::UNIX_EPOCH,
        };
        let recovered = StorageBinFileSet::from_occupied(files.layout.clone(), &[row]).unwrap();
        assert_eq!(
            recovered.allocation_stats().unwrap().free_size_bytes,
            3 * 4096
        );
        assert_eq!(std::fs::read(files.layout.bin_path(1)).unwrap(), [0; 4096]);
        assert_eq!(
            recovered.store_object(&[4; 4096]).unwrap().unwrap().bin_id,
            0
        );
        recovered.clear_and_release(tail).unwrap();
        assert_eq!(recovered.allocation_stats().unwrap().bin_files, 1);
        assert!(!files.layout.bin_path(1).exists());
        assert_eq!(
            recovered.store_object(&[5; 4096]).unwrap().unwrap().bin_id,
            1
        );
    }

    #[test]
    fn recovery_scrubs_gaps_and_unindexed_bins_preserving_live_bytes() {
        let (_root, files) = fixture(2);
        let mut rows = Vec::new();
        for id in 0..4 {
            files
                .write_object(
                    StorageBinObjectLocation {
                        bin_id: id,
                        offset: 0,
                        len: 4096,
                    },
                    &[7; 4096],
                )
                .unwrap();
            if matches!(id, 0 | 2) {
                for offset in [1, 2001] {
                    rows.push(StorageBinIndexEntry {
                        location: StorageBinObjectLocation {
                            bin_id: id,
                            offset,
                            len: 100,
                        },
                        combined_key: format!("{id}:{offset}"),
                        accessed: std::time::SystemTime::UNIX_EPOCH,
                    });
                }
            }
        }
        let unrelated = files.layout.data_dir.join("unrelated");
        std::fs::write(&unrelated, b"unchanged").unwrap();
        let recovered = StorageBinFileSet::from_occupied(files.layout.clone(), &rows).unwrap();
        for id in 0..4 {
            let mut expected = [0; 4096];
            if matches!(id, 0 | 2) {
                expected[1..101].fill(7);
                expected[2001..2101].fill(7);
            }
            assert_eq!(std::fs::read(files.layout.bin_path(id)).unwrap(), expected);
        }
        assert_eq!(std::fs::read(unrelated).unwrap(), b"unchanged");
        assert_eq!(
            recovered.store_object(&[4; 4096]).unwrap().unwrap().bin_id,
            1
        );
    }

    #[test]
    fn portable_clear_never_writes_to_an_existing_hole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sparse");
        File::create(&path).unwrap().set_len(16384).unwrap();
        // A write to any block would fail on this read-only handle.
        let mut file = File::open(path).unwrap();
        clear_portable(&mut file, 1, 16382).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 16384);
    }

    #[test]
    fn portable_clear_preserves_unaligned_neighbors_and_sparse_length() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"keep-old").unwrap();
        file.seek(SeekFrom::Start(65536)).unwrap();
        file.write_all(b"old-keep").unwrap();
        clear_portable(&mut file, 4, 65536).unwrap();
        file.rewind().unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 65544);
        assert_eq!(&bytes[..4], b"keep");
        assert!(bytes[4..65540].iter().all(|b| *b == 0));
        assert_eq!(&bytes[65540..], b"keep");
    }
}
