use std::collections::BTreeMap;

use fluxheim_config::ByteSize;

use crate::storage_bin::{StorageBinIndexEntry, StorageBinLayoutPlan, StorageBinObjectLocation};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct StorageBinFreeRange {
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone)]
pub struct StorageBinFreeMap {
    whole_bin: StorageBinFreeRange,
    max_size_bytes: u64,
    next_bin_id: u64,
    // Half-open runs below the highest indexed bin. Only the last bin
    // can be short, so every ID in a gap has full capacity.
    gaps: BTreeMap<u64, u64>,
    free: BTreeMap<u64, Vec<StorageBinFreeRange>>,
}

impl StorageBinFreeMap {
    pub fn new(layout: &StorageBinLayoutPlan) -> Self {
        Self {
            whole_bin: StorageBinFreeRange {
                offset: 0,
                len: layout.bin_size_bytes.as_u64(),
            },
            max_size_bytes: layout.max_size_bytes.as_u64(),
            next_bin_id: 0,
            gaps: BTreeMap::new(),
            free: BTreeMap::new(),
        }
    }

    pub fn from_occupied(
        layout: &StorageBinLayoutPlan,
        entries: &[StorageBinIndexEntry],
    ) -> std::io::Result<Self> {
        let mut map = Self::new(layout);
        let mut occupied = BTreeMap::<u64, Vec<StorageBinFreeRange>>::new();
        for entry in entries {
            let location = entry.location.validate(layout.bin_size_bytes)?;
            let Some(capacity) = map.bin_capacity(location.bin_id) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "storage-bin index references a bin outside the configured cache budget",
                ));
            };
            if location.offset.saturating_add(location.len) > capacity {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "storage-bin index object exceeds bin capacity",
                ));
            }
            occupied
                .entry(location.bin_id)
                .or_default()
                .push(StorageBinFreeRange {
                    offset: location.offset,
                    len: location.len,
                });
        }

        for (bin_id, ranges) in occupied {
            if map.next_bin_id < bin_id {
                map.gaps.insert(map.next_bin_id, bin_id);
            }
            map.next_bin_id = bin_id.saturating_add(1);
            let capacity = map.bin_capacity(bin_id).unwrap_or(0);
            let mut ranges = ranges;
            ranges.sort_by_key(|range| range.offset);
            let mut cursor = 0_u64;
            for range in ranges {
                if range.offset < cursor {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "storage-bin index contains overlapping object ranges",
                    ));
                }
                if range.offset > cursor {
                    map.insert_free_range(
                        bin_id,
                        StorageBinFreeRange {
                            offset: cursor,
                            len: range.offset - cursor,
                        },
                    )?;
                }
                cursor = range.offset.saturating_add(range.len);
            }
            if cursor < capacity {
                map.insert_free_range(
                    bin_id,
                    StorageBinFreeRange {
                        offset: cursor,
                        len: capacity - cursor,
                    },
                )?;
            }
        }
        Ok(map)
    }

    pub(crate) fn allocate(
        &mut self,
        len: u64,
    ) -> std::io::Result<Option<StorageBinObjectLocation>> {
        if len == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin allocation length must be greater than zero",
            ));
        }
        if len > self.whole_bin.len {
            return Ok(None);
        }

        if let Some(location) = self.allocate_from_free_ranges(len)? {
            return Ok(Some(location));
        }

        let Some(capacity) = self.bin_capacity(self.next_bin_id) else {
            return Ok(None);
        };
        if len > capacity {
            return Ok(None);
        }

        let bin_id = self.next_bin_id;
        self.next_bin_id = self.next_bin_id.saturating_add(1);
        let remaining = capacity.saturating_sub(len);
        if remaining > 0 {
            self.insert_free_range(
                bin_id,
                StorageBinFreeRange {
                    offset: len,
                    len: remaining,
                },
            )?;
        }
        Ok(Some(StorageBinObjectLocation {
            bin_id,
            offset: 0,
            len,
        }))
    }

    pub(crate) fn release(&mut self, location: StorageBinObjectLocation) -> std::io::Result<()> {
        location.validate(ByteSize::from_bytes(self.whole_bin.len))?;
        let Some(capacity) = self.bin_capacity(location.bin_id) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin release references a bin outside the configured cache budget",
            ));
        };
        let end = location.offset.saturating_add(location.len);
        if end > capacity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin release exceeds the bin capacity",
            ));
        }
        self.insert_free_range(
            location.bin_id,
            StorageBinFreeRange {
                offset: location.offset,
                len: location.len,
            },
        )
    }

    fn gap_at(&self, id: u64) -> Option<(u64, u64)> {
        let (&start, &end) = self.gaps.range(..=id).next_back()?;
        (id < end).then_some((start, end))
    }

    // Track a real file separately so tail reclamation can unlink it
    // without iterating over potentially huge runs of absent files.
    pub(crate) fn materialize_gap_bin(&mut self, id: u64) {
        let Some((start, end)) = self.gap_at(id) else {
            return;
        };
        self.gaps.remove(&start);
        if start < id {
            self.gaps.insert(start, id);
        }
        if id + 1 < end {
            self.gaps.insert(id + 1, end);
        }
        self.free.insert(id, vec![self.whole_bin]);
    }

    fn gap_bins(&self) -> u64 {
        self.gaps.iter().map(|(start, end)| end - start).sum()
    }

    pub fn free_ranges(&self, bin_id: u64) -> &[StorageBinFreeRange] {
        if self.gap_at(bin_id).is_some() {
            return std::slice::from_ref(&self.whole_bin);
        }
        self.free.get(&bin_id).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn allocated_size_bytes(&self) -> u64 {
        self.next_bin_id
            .saturating_mul(self.whole_bin.len)
            .min(self.max_size_bytes)
    }

    pub fn free_size_bytes(&self) -> u64 {
        self.free.values().flatten().map(|range| range.len).fold(
            self.gap_bins().saturating_mul(self.whole_bin.len),
            u64::saturating_add,
        )
    }

    pub fn free_range_count(&self) -> u64 {
        self.free
            .values()
            .map(|ranges| u64::try_from(ranges.len()).unwrap_or(u64::MAX))
            .fold(self.gap_bins(), u64::saturating_add)
    }

    pub fn largest_free_range_bytes(&self) -> u64 {
        if !self.gaps.is_empty() {
            return self.whole_bin.len;
        }
        self.free
            .values()
            .flatten()
            .map(|range| range.len)
            .max()
            .unwrap_or(0)
    }

    pub fn bin_files(&self) -> u64 {
        self.next_bin_id
    }

    pub(crate) fn reclaim_free_tail_bins(&mut self) -> Vec<u64> {
        let mut reclaimed = Vec::new();
        while self.next_bin_id > 0 {
            if let Some((&start, &end)) = self.gaps.last_key_value()
                && end == self.next_bin_id
            {
                self.gaps.pop_last();
                self.next_bin_id = start;
                continue;
            }
            let bin_id = self.next_bin_id - 1;
            let Some(capacity) = self.bin_capacity(bin_id) else {
                break;
            };
            let Some(ranges) = self.free.get(&bin_id) else {
                break;
            };
            if ranges.len() != 1 || ranges[0].offset != 0 || ranges[0].len != capacity {
                break;
            }
            self.free.remove(&bin_id);
            self.next_bin_id -= 1;
            reclaimed.push(bin_id);
        }
        reclaimed
    }

    fn allocate_from_free_ranges(
        &mut self,
        len: u64,
    ) -> std::io::Result<Option<StorageBinObjectLocation>> {
        let mut selected = None;
        for (bin_id, ranges) in &self.free {
            if let Some(index) = ranges.iter().position(|range| range.len >= len) {
                selected = Some((*bin_id, index));
                break;
            }
        }

        if let Some((&id, _)) = self.gaps.first_key_value()
            && selected.is_none_or(|(bin, _)| id < bin)
        {
            self.materialize_gap_bin(id);
            selected = Some((id, 0));
        }
        let Some((bin_id, index)) = selected else {
            return Ok(None);
        };
        let ranges = self.free.get_mut(&bin_id).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "storage-bin free range disappeared during allocation",
            )
        })?;
        let range = ranges[index];
        let location = StorageBinObjectLocation {
            bin_id,
            offset: range.offset,
            len,
        };
        if range.len == len {
            ranges.remove(index);
        } else {
            ranges[index] = StorageBinFreeRange {
                offset: range.offset.saturating_add(len),
                len: range.len.saturating_sub(len),
            };
        }
        if ranges.is_empty() {
            self.free.remove(&bin_id);
        }
        Ok(Some(location))
    }

    fn insert_free_range(
        &mut self,
        bin_id: u64,
        range: StorageBinFreeRange,
    ) -> std::io::Result<()> {
        if range.len == 0 {
            return Ok(());
        }
        let Some(capacity) = self.bin_capacity(bin_id) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin free range references a bin outside the configured cache budget",
            ));
        };
        let end = range.offset.checked_add(range.len).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin free range overflows",
            )
        })?;
        if end > capacity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage-bin free range exceeds the bin capacity",
            ));
        }

        let ranges = self.free.entry(bin_id).or_default();
        ranges.push(range);
        ranges.sort_by_key(|range| range.offset);
        let mut merged: Vec<StorageBinFreeRange> = Vec::with_capacity(ranges.len());
        for range in ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                let last_end = last.offset.saturating_add(last.len);
                if range.offset <= last_end {
                    let range_end = range.offset.saturating_add(range.len);
                    last.len = range_end.saturating_sub(last.offset).max(last.len);
                    continue;
                }
            }
            merged.push(range);
        }
        *ranges = merged;
        Ok(())
    }

    pub(crate) fn bin_capacity(&self, bin_id: u64) -> Option<u64> {
        let start = bin_id.checked_mul(self.whole_bin.len)?;
        if start >= self.max_size_bytes {
            return None;
        }
        Some(self.whole_bin.len.min(self.max_size_bytes - start))
    }
}
