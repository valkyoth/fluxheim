use std::collections::{BTreeMap, VecDeque};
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
    // Disjoint from live and still charged to map. Include in-flight clears
    // in the count so concurrent stores cannot mistake pressure for eviction.
    pending: VecDeque<StorageBinObjectLocation>,
    clearing: usize,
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
    Detached,
}

impl Allocator {
    fn take_live(&mut self, location: StorageBinObjectLocation) -> io::Result<()> {
        let key = (location.bin_id, location.offset);
        if self.live.get(&key) != Some(&location.len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a live storage-bin extent",
            ));
        }
        self.live.remove(&key);
        Ok(())
    }
}

impl StorageBinFileSet {
    pub fn new(layout: StorageBinLayoutPlan) -> Self {
        let map = StorageBinFreeMap::new(&layout);
        Self::with_allocator(
            layout,
            Allocator {
                map,
                live: BTreeMap::new(),
                pending: VecDeque::new(),
                clearing: 0,
            },
        )
    }

    /// Recover exclusively before serving requests. All bytes outside the
    /// supplied, non-overlapping index rows are discarded, even for an empty index.
    pub fn from_occupied(
        layout: StorageBinLayoutPlan,
        entries: &[StorageBinIndexEntry],
    ) -> io::Result<Self> {
        let mut map = StorageBinFreeMap::from_occupied(&layout, entries)?;
        let live = entries
            .iter()
            .map(|entry| {
                let loc = entry.location;
                ((loc.bin_id, loc.offset), loc.len)
            })
            .collect();
        let files = Self::new(layout);
        files.scrub_unindexed(&mut map, &live)?;
        {
            let mut allocator = files.allocator()?;
            allocator.map = map;
            allocator.live = live;
        }
        Ok(files)
    }

    fn with_allocator(layout: StorageBinLayoutPlan, allocator: Allocator) -> Self {
        Self {
            admission: BinAdmission::new(layout.max_open_bins),
            layout,
            allocator: Arc::new(Mutex::new(allocator)),
            #[cfg(not(windows))]
            directory: Arc::default(),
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
        // A failed clear is requeued and reported by the periodic drain.
        // It must not block an allocation in an unrelated free range.
        let _ = self.drain_pending(1);
        let reserved = {
            let mut allocator = self.allocator()?;
            let pending = allocator.pending.len().saturating_add(allocator.clearing);
            if pending >= super::StorageBinIndexBudget::MAX_ROWS {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            allocator.map.allocate(bytes.len() as u64)?
        };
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
                self.clear_detached(location)?;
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

    /// Remove an indexed object even if other handles prevent immediate clearing.
    /// For non-contention errors the caller still owns the live object.
    pub fn retire(&self, location: StorageBinObjectLocation) -> io::Result<()> {
        match self.clear_and_release(location) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let mut allocator = self.allocator()?;
                allocator.take_live(location)?;
                allocator.pending.push_back(location);
                Ok(())
            }
            result => result,
        }
    }

    /// A rolled-back write or superseded checkpoint has no remaining owner
    /// to retry it. Keep it quarantined even on a filesystem error.
    pub fn discard(&self, location: StorageBinObjectLocation) -> io::Result<()> {
        self.allocator()?.take_live(location)?;
        match self.clear_detached(location) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result,
        }
    }

    fn clear_detached(&self, location: StorageBinObjectLocation) -> io::Result<()> {
        match self.clear_extent(location, ClearKind::Detached) {
            Ok(extent) => self.release(extent),
            Err(error) => {
                self.allocator()?.pending.push_back(location);
                Err(error)
            }
        }
    }

    /// Try each queued item at most once per pass. Rotate busy bins to the
    /// back so one active reader cannot stall cleanup for unrelated bins.
    pub fn drain_pending(&self, limit: usize) -> io::Result<()> {
        let attempts = self.allocator()?.pending.len().min(limit);
        let mut failure = None;
        for _ in 0..attempts {
            let location = {
                let mut allocator = self.allocator()?;
                let Some(next) = allocator.pending.pop_front() else {
                    break;
                };
                allocator.clearing += 1;
                next
            };
            let result = self.clear_detached(location);
            self.allocator()?.clearing -= 1;
            if let Err(error) = result
                && error.kind() != io::ErrorKind::WouldBlock
            {
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn clear_extent(
        &self,
        location: StorageBinObjectLocation,
        kind: ClearKind,
    ) -> io::Result<ReclaimableExtent> {
        let location = location.validate(self.layout.bin_size_bytes)?;
        let permit = self.admission.reserve(location.bin_id, true)?;
        if matches!(kind, ClearKind::Live) {
            self.allocator()?.take_live(location)?;
        }
        // Keep the reservation charged but don't hold the map lock during I/O.
        if let Err(error) = self.overwrite_range(location) {
            if matches!(kind, ClearKind::Live) {
                self.allocator()?
                    .live
                    .insert((location.bin_id, location.offset), location.len);
            }
            return Err(error);
        }
        Ok(ReclaimableExtent::Cleared(location, permit))
    }

    fn release(&self, extent: ReclaimableExtent) -> io::Result<()> {
        let mut allocator = self.allocator()?;
        match extent {
            ReclaimableExtent::Unwritten(location) => allocator.map.release(location)?,
            ReclaimableExtent::Cleared(location, permit) => {
                allocator.map.release(location)?;
                drop(permit);
            }
        }
        // Claim the IDs before unlocking. A concurrent allocation can never
        // open a newly reused bin while its previous file is being removed.
        let permits: Vec<_> = allocator
            .map
            .reclaim_free_tail_bins()
            .into_iter()
            .filter_map(|id| self.admission.reserve(id, true).ok())
            .collect();
        drop(allocator);
        for permit in permits {
            let _ = self.unlink_reserved(permit);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn clear_object(&self, location: StorageBinObjectLocation) -> io::Result<()> {
        self.clear_extent(location, ClearKind::Detached).map(drop)
    }
}
