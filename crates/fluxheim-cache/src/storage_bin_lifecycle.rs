use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use super::{
    BinAdmission, BinPermit, StorageBinFileSet, StorageBinFreeMap, StorageBinIndexEntry,
    StorageBinLayoutPlan, StorageBinObjectLocation, StorageBinWriteError,
};

#[cfg(test)]
#[path = "storage_bin_lifecycle_tests.rs"]
mod tests;

#[derive(Debug)]
pub(super) struct Allocator {
    map: StorageBinFreeMap,
    // Only completed writes may be retired by location. Reject partial spans,
    // overlapping ranges and attempts to retire an in-flight reservation.
    live: BTreeMap<(u64, u64), u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StorageBinAllocationStats {
    pub allocated_size_bytes: u64,
    pub free_size_bytes: u64,
    pub free_range_count: u64,
    pub largest_free_range_bytes: u64,
    pub bin_files: u64,
}

enum ReclaimableExtent {
    Unwritten(StorageBinObjectLocation),
    Cleared(StorageBinObjectLocation, BinPermit),
}

enum ClearKind {
    Live,
    PartialWrite,
}

impl StorageBinFileSet {
    pub fn new(layout: StorageBinLayoutPlan) -> Self {
        let map = StorageBinFreeMap::new(&layout);
        Self::with_allocator(
            layout,
            Allocator {
                map,
                live: BTreeMap::new(),
            },
        )
    }

    /// Construct the allocator from validated recovery rows before serving requests.
    pub fn from_occupied(
        layout: StorageBinLayoutPlan,
        entries: &[StorageBinIndexEntry],
    ) -> io::Result<Self> {
        let map = StorageBinFreeMap::from_occupied(&layout, entries)?;
        let live = entries
            .iter()
            .map(|entry| {
                let loc = entry.location;
                ((loc.bin_id, loc.offset), loc.len)
            })
            .collect();
        Ok(Self::with_allocator(layout, Allocator { map, live }))
    }

    fn with_allocator(layout: StorageBinLayoutPlan, allocator: Allocator) -> Self {
        Self {
            admission: BinAdmission::new(layout.max_open_bins),
            layout,
            allocator: Arc::new(Mutex::new(allocator)),
        }
    }

    fn allocator(&self) -> io::Result<MutexGuard<'_, Allocator>> {
        self.allocator
            .lock()
            .map_err(|_| io::Error::other("storage-bin allocator poisoned"))
    }

    pub fn allocation_stats(&self) -> io::Result<StorageBinAllocationStats> {
        let map = &self.allocator()?.map;
        Ok(StorageBinAllocationStats {
            allocated_size_bytes: map.allocated_size_bytes(),
            free_size_bytes: map.free_size_bytes(),
            free_range_count: map.free_range_count(),
            largest_free_range_bytes: map.largest_free_range_bytes(),
            bin_files: map.bin_files(),
        })
    }

    /// Reserve and write as one operation. Only untouched reservations can
    /// be refunded directly; any possible write must be cleared first.
    pub fn store_object(&self, bytes: &[u8]) -> io::Result<Option<StorageBinObjectLocation>> {
        let reserved = self.allocator()?.map.allocate(bytes.len() as u64)?;
        let Some(location) = reserved else {
            return Ok(None);
        };
        self.finish_write(location, self.write_reserved_object(location, bytes))
    }

    fn finish_write(
        &self,
        location: StorageBinObjectLocation,
        result: Result<(), StorageBinWriteError>,
    ) -> io::Result<Option<StorageBinObjectLocation>> {
        match result {
            Ok(()) => {
                self.allocator()?
                    .live
                    .insert((location.bin_id, location.offset), location.len);
                Ok(Some(location))
            }
            Err(StorageBinWriteError::Unwritten(error)) => {
                self.release(ReclaimableExtent::Unwritten(location))?;
                Err(error)
            }
            Err(StorageBinWriteError::PossiblyPartial(error)) => {
                self.release(self.clear_extent(location, ClearKind::PartialWrite)?)?;
                Err(error)
            }
        }
    }

    /// Retire an exact live object. On contention the caller retains ownership.
    /// Direct free-map release and raw bin deletion are not public operations.
    ///
    /// ```compile_fail
    /// use fluxheim_cache::{StorageBinFreeMap, StorageBinObjectLocation};
    /// fn skip_clear(map: &mut StorageBinFreeMap, location: StorageBinObjectLocation) {
    ///     map.release(location).unwrap();
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// fn delete_live_bin(files: &fluxheim_cache::StorageBinFileSet) {
    ///     files.remove_bin(0).unwrap();
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use fluxheim_cache::{StorageBinFileSet, StorageBinObjectLocation};
    /// fn overwrite(files: &StorageBinFileSet, location: StorageBinObjectLocation) {
    ///     files.write_object(location, b"data").unwrap();
    /// }
    /// ```
    pub fn clear_and_release(&self, location: StorageBinObjectLocation) -> io::Result<()> {
        self.release(self.clear_extent(location, ClearKind::Live)?)
    }

    fn clear_extent(
        &self,
        location: StorageBinObjectLocation,
        kind: ClearKind,
    ) -> io::Result<ReclaimableExtent> {
        let location = location.validate(self.layout.bin_size_bytes)?;
        let permit = self.admission.reserve(location.bin_id, true)?;
        if matches!(kind, ClearKind::Live)
            && self
                .allocator()?
                .live
                .get(&(location.bin_id, location.offset))
                != Some(&location.len)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a live storage-bin extent",
            ));
        }
        // Keep the reservation charged but don't hold the map lock during I/O.
        self.overwrite_range(location)?;
        Ok(ReclaimableExtent::Cleared(location, permit))
    }

    fn release(&self, extent: ReclaimableExtent) -> io::Result<()> {
        let mut allocator = self.allocator()?;
        match extent {
            ReclaimableExtent::Unwritten(location) => allocator.map.release(location)?,
            ReclaimableExtent::Cleared(location, permit) => {
                allocator.map.release(location)?;
                allocator.live.remove(&(location.bin_id, location.offset));
                drop(permit);
            }
        }
        // Hold the map lock through best-effort unlink so these bin IDs
        // cannot be reallocated between the free-tail check and removal.
        for id in allocator.map.reclaim_free_tail_bins() {
            let _ = self.remove_bin(id);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn clear_object(&self, location: StorageBinObjectLocation) -> io::Result<()> {
        self.clear_extent(location, ClearKind::PartialWrite)
            .map(drop)
    }
}
