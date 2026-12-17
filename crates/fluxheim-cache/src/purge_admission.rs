use super::{CachePurgeIndex, CachePurgeIndexEntry};
use std::io::{self, ErrorKind};

impl CachePurgeIndexEntry {
    // Account for retained string allocations, three combined-key copies in
    // the maps/tree and fixed bookkeeping. The row cap also bounds map growth.
    pub(super) fn charge(&self) -> usize {
        let base = 384usize
            .saturating_add(self.combined_key.capacity())
            .saturating_add(self.combined_key.len().saturating_mul(3))
            .saturating_add(self.primary_key.capacity())
            .saturating_add(self.user_tag.capacity())
            .saturating_add(self.path.as_ref().map_or(0, String::capacity))
            .saturating_add(
                self.cache_tags
                    .capacity()
                    .saturating_mul(size_of::<String>()),
            );
        self.cache_tags
            .iter()
            .fold(base, |n, s| n.saturating_add(s.capacity()))
    }
}

/// Holds capacity, not a mutex, while the caller writes an object. Nothing
/// becomes visible to scans until commit under the cache state lock.
#[derive(Debug)]
#[must_use]
pub struct PurgeReservation {
    index: CachePurgeIndex,
    entry: Option<CachePurgeIndexEntry>,
    charge: usize,
}

impl CachePurgeIndex {
    pub fn reserve(&self, entry: CachePurgeIndexEntry) -> io::Result<PurgeReservation> {
        if entry.cache_tags.len() > crate::tags::MAX_CACHE_TAGS_PER_OBJECT {
            return Err(ErrorKind::InvalidInput.into());
        }
        let charge = entry.charge();
        if charge > self.max_bytes {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut inner = self
            .inner
            .write()
            .map_err(|_| io::Error::other("purge index poisoned"))?;
        if inner.pending.contains(&entry.combined_key) {
            return Err(ErrorKind::WouldBlock.into());
        }
        if inner.exhausted
            || inner
                .sequence
                .checked_add(inner.pending.len() as u64)
                .and_then(|n| n.checked_add(1))
                .is_none()
        {
            inner.exhausted = true;
            return Err(io::Error::other("purge index sequence exhausted"));
        }
        let old = inner.entries.get(&entry.combined_key);
        let rows = inner
            .entries
            .len()
            .saturating_sub(usize::from(old.is_some()))
            .saturating_add(inner.pending.len());
        // Charge the full incoming row while replacing. If the previous row
        // disappears during I/O no other writer can steal the reserved space.
        let charged = inner
            .charged
            .checked_add(charge)
            .ok_or(ErrorKind::QuotaExceeded)?;
        if rows >= self.max_entries
            || charged.saturating_sub(old.map_or(0, CachePurgeIndexEntry::charge)) > self.max_bytes
        {
            return Err(if inner.pending.is_empty() {
                ErrorKind::QuotaExceeded
            } else {
                ErrorKind::WouldBlock
            }
            .into());
        }
        inner.pending.insert(entry.combined_key.clone());
        inner.charged = charged;
        Ok(PurgeReservation {
            index: self.clone(),
            entry: Some(entry),
            charge,
        })
    }
}

impl PurgeReservation {
    pub fn commit(mut self) -> io::Result<()> {
        let mut inner = self
            .index
            .inner
            .write()
            .map_err(|_| io::Error::other("purge index poisoned"))?;
        let sequence = inner
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("purge sequence exhausted"))?;
        let entry = self.entry.take().ok_or(ErrorKind::InvalidData)?;
        let key = &entry.combined_key;
        inner.pending.remove(key);
        inner.sequence = sequence;
        if let Some(previous) = inner.positions.insert(key.clone(), sequence) {
            inner.order.remove(&previous);
        }
        inner.order.insert(sequence, key.clone());
        if let Some(old) = inner.entries.insert(key.clone(), entry) {
            inner.charged = inner.charged.saturating_sub(old.charge());
        }
        Ok(())
    }
}

impl Drop for PurgeReservation {
    fn drop(&mut self) {
        if let Some(entry) = &self.entry
            && let Ok(mut inner) = self.index.inner.write()
        {
            inner.pending.remove(&entry.combined_key);
            inner.charged = inner.charged.saturating_sub(self.charge);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str) -> CachePurgeIndexEntry {
        CachePurgeIndexEntry {
            combined_key: key.into(),
            primary_key: "primary".into(),
            user_tag: "scope".into(),
            path: Some("/asset".into()),
            cache_tags: vec!["tag".into()],
        }
    }

    #[test]
    fn replacement_and_abandoned_writes_preserve_capacity() {
        let charge = row("a").charge();
        let index = CachePurgeIndex::with_limits(8, charge);
        index.reserve(row("a")).unwrap().commit().unwrap();
        let pending = index.reserve(row("a")).unwrap();
        assert_eq!(
            index.reserve(row("a")).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        drop(pending);
        assert_eq!(
            index.reserve(row("b")).unwrap_err().kind(),
            ErrorKind::QuotaExceeded
        );
        let mut oversized = row("a");
        oversized.cache_tags.push("more".into());
        assert_eq!(
            index.reserve(oversized).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert!(index.contains_entry(&row("a")));
        let replacement = index.reserve(row("a")).unwrap();
        assert!(index.remove_combined("a"));
        assert!(index.reserve(row("b")).is_err());
        replacement.commit().unwrap();
        assert_eq!(index.inner.read().unwrap().charged, charge);
        assert!(index.remove_combined("a"));
        index.reserve(row("b")).unwrap().commit().unwrap();
    }

    #[test]
    fn concurrent_reservations_share_row_limit_and_refund_on_drop() {
        let index = CachePurgeIndex::with_limits(4, 65536);
        let mut pending = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..16)
                .map(|id| {
                    let index = index.clone();
                    scope.spawn(move || index.reserve(row(&id.to_string())))
                })
                .collect();
            workers
                .into_iter()
                .filter_map(|task| task.join().unwrap().ok())
                .collect::<Vec<_>>()
        });
        assert_eq!(pending.len(), 4);
        assert!(index.is_empty());
        drop(pending.pop());
        index.reserve(row("extra")).unwrap().commit().unwrap();
        for reservation in pending {
            reservation.commit().unwrap();
        }
        assert_eq!(
            index.reserve(row("other")).unwrap_err().kind(),
            ErrorKind::QuotaExceeded
        );
        let inner = index.inner.read().unwrap();
        assert!(inner.pending.is_empty());
        assert_eq!(
            (
                inner.entries.len(),
                inner.order.len(),
                inner.positions.len()
            ),
            (4, 4, 4)
        );
        assert_eq!(
            inner.charged,
            inner
                .entries
                .values()
                .map(CachePurgeIndexEntry::charge)
                .sum::<usize>()
        );
    }
}
