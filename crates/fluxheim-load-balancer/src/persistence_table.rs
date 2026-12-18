use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

pub(super) type Key = [u8; 32];
const MAINTENANCE_BATCH: usize = 32;
// Even worst-case decimal JSON byte arrays leave room for all policy overrides.
pub(super) const CHECKPOINT_ROWS: usize = 65536;

#[derive(Clone, Copy, Debug)]
pub(super) struct Entry {
    pub(super) backend_key: u64,
    pub(super) expires_at: Instant,
}

#[derive(Default, Debug)]
pub(super) struct Table {
    entries: HashMap<Key, Entry>,
    expiry: BTreeSet<(Instant, Key)>,
    by_backend: HashMap<u64, BTreeSet<Key>>,
}

impl Table {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.entries.remove(key) {
            self.expiry.remove(&(old.expires_at, *key));
            if let Some(bucket) = self.by_backend.get_mut(&old.backend_key) {
                bucket.remove(key);
                if bucket.is_empty() {
                    self.by_backend.remove(&old.backend_key);
                }
            }
        }
    }

    pub(super) fn lookup(&mut self, key: &Key, now: Instant) -> Option<u64> {
        let entry = self.entries.get(key)?;
        if entry.expires_at > now {
            return Some(entry.backend_key);
        }
        self.remove(key);
        None
    }

    pub(super) fn insert(&mut self, key: Key, entry: Entry, capacity: usize) -> bool {
        if capacity == 0 {
            return false;
        }
        let fresh = !self.entries.contains_key(&key);
        if !fresh {
            self.remove(&key);
        } else if self.len() >= capacity
            && let Some((_, old)) = self.expiry.first().copied()
        {
            self.remove(&old);
        }
        self.expiry.insert((entry.expires_at, key));
        self.by_backend
            .entry(entry.backend_key)
            .or_default()
            .insert(key);
        self.entries.insert(key, entry);
        fresh
    }

    fn expire(&mut self, now: Instant) {
        for _ in 0..MAINTENANCE_BATCH {
            let Some(&(expiry, key)) = self.expiry.first() else {
                break;
            };
            if expiry > now {
                break;
            }
            self.remove(&key);
        }
    }

    pub(super) fn counts(&mut self, live: Option<&HashSet<u64>>) -> (usize, HashMap<u64, usize>) {
        self.expire(Instant::now());
        let counts: HashMap<_, _> = self
            .by_backend
            .iter()
            .filter(|(backend, _)| live.is_none_or(|set| set.contains(backend)))
            .map(|(backend, keys)| (*backend, keys.len()))
            .collect();
        (counts.values().sum(), counts)
    }

    pub(super) fn prune(&mut self, live: &HashSet<u64>) {
        self.expire(Instant::now());
        let stale: Vec<_> = self
            .by_backend
            .iter()
            .filter(|(id, _)| !live.contains(id))
            .flat_map(|(_, keys)| keys.iter().copied())
            .take(MAINTENANCE_BATCH)
            .collect();
        for key in stale {
            self.remove(&key);
        }
    }

    pub(super) fn recent(&self, now: Instant) -> impl Iterator<Item = (&Key, &Entry)> {
        self.expiry
            .iter()
            .rev()
            .take(CHECKPOINT_ROWS)
            .take_while(move |(deadline, _)| *deadline > now)
            .filter_map(|(_, key)| self.entries.get(key).map(|entry| (key, entry)))
    }
}

#[test]
fn replacement_eviction_and_bounded_expiry_keep_indexes_in_sync() {
    let now = Instant::now();
    let mut table = Table::default();
    let entry = |backend_key, secs| Entry {
        backend_key,
        expires_at: now + std::time::Duration::from_secs(secs),
    };
    table.insert([1; 32], entry(1, 10), 2);
    table.insert([2; 32], entry(1, 20), 2);
    assert!(!table.insert([1; 32], entry(2, 30), 2));
    table.insert([3; 32], entry(3, 40), 2);
    assert_eq!(table.lookup(&[2; 32], now), None);
    assert_eq!(table.counts(None), (2, HashMap::from([(2, 1), (3, 1)])));
    assert_eq!(table.expiry.len(), 2);
    for id in 4..70 {
        table.insert([id; 32], entry(3, 10), 100);
    }
    table.expire(entry(1, 60).expires_at);
    assert_eq!(table.len(), 68 - MAINTENANCE_BATCH);
    assert_eq!(table.expiry.len(), table.len());
}
