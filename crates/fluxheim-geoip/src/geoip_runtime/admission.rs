use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

static RESIDENT: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(super) struct ResidentBytes<'a> {
    counter: &'a AtomicU64,
    bytes: u64,
}

pub(super) fn reserve(bytes: u64, limit: u64) -> io::Result<ResidentBytes<'static>> {
    ResidentBytes::acquire(&RESIDENT, bytes, limit)
}

impl<'a> ResidentBytes<'a> {
    fn acquire(counter: &'a AtomicU64, bytes: u64, limit: u64) -> io::Result<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(bytes).filter(|total| *total <= limit)
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "GeoIP resident byte budget exceeded across live and incoming databases",
                )
            })?;
        Ok(Self { counter, bytes })
    }
}

impl Drop for ResidentBytes<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_generations_release_capacity_only_on_last_drop() {
        let counter = AtomicU64::new(0);
        let active = std::sync::Arc::new(ResidentBytes::acquire(&counter, 6, 10).unwrap());
        let draining = active.clone();
        drop(active);
        let incoming = ResidentBytes::acquire(&counter, 4, 10).unwrap();
        assert_eq!(
            ResidentBytes::acquire(&counter, 1, 10).unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
        assert!(ResidentBytes::acquire(&counter, u64::MAX, u64::MAX).is_err());
        drop(draining);
        let next = ResidentBytes::acquire(&counter, 6, 10).unwrap();
        drop((next, incoming));
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn simultaneous_loaders_cannot_overbook() {
        let counter = AtomicU64::new(0);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        let result = ResidentBytes::acquire(&counter, 4, 10);
                        barrier.wait();
                        result.is_ok()
                    })
                })
                .collect();
            assert_eq!(
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .filter(|ok| *ok)
                    .count(),
                2
            );
        });
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }
}
