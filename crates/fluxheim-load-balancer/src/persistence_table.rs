use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

pub(super) type Key = [u8; 32];
const MAINTENANCE_BATCH: usize = 32;
const MAX_CONFIRMED_PER_NETWORK: usize = 64;
const MAX_CONFIRMED_PER_AGGREGATE: usize = 1024;
// Bound time spent copying rows and leave space for policy overrides.
pub(super) const CHECKPOINT_ROWS: usize = 65536;

#[derive(Clone, Copy, Debug)]
pub(super) struct Entry {
    pub(super) backend_key: u64,
    pub(super) network: u64,
    pub(super) aggregate: u64,
    pub(super) expires_at: Instant,
}

#[derive(Default, Debug)]
pub(super) struct Table {
    entries: HashMap<Key, Entry>,
    protected_limit: usize,
    confirmed_by_network: HashMap<u64, usize>,
    confirmed_by_aggregate: HashMap<u64, usize>,
    confirmed: BTreeSet<(Instant, Key)>,
    probation: BTreeSet<(Instant, Key)>,
    by_backend: HashMap<u64, BTreeSet<Key>>,
}

impl Table {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.entries.remove(key) {
            if self.confirmed.remove(&(old.expires_at, *key)) {
                for (counts, tag) in [
                    (&mut self.confirmed_by_network, old.network),
                    (&mut self.confirmed_by_aggregate, old.aggregate),
                ] {
                    if let Some(count) = counts.get_mut(&tag) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            counts.remove(&tag);
                        }
                    }
                }
            }
            self.probation.remove(&(old.expires_at, *key));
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
            // Charge both prefix levels only when a provisional row is promoted.
            let row = (entry.expires_at, *key);
            if self.confirmed.len() < self.protected_limit
                && self
                    .confirmed_by_network
                    .get(&entry.network)
                    .copied()
                    .unwrap_or_default()
                    < MAX_CONFIRMED_PER_NETWORK
                && self
                    .confirmed_by_aggregate
                    .get(&entry.aggregate)
                    .copied()
                    .unwrap_or_default()
                    < MAX_CONFIRMED_PER_AGGREGATE
                && self.probation.remove(&row)
            {
                self.confirmed.insert(row);
                *self.confirmed_by_network.entry(entry.network).or_default() += 1;
                *self
                    .confirmed_by_aggregate
                    .entry(entry.aggregate)
                    .or_default() += 1;
            }
            return Some(entry.backend_key);
        }
        self.remove(key);
        None
    }

    pub(super) fn insert(&mut self, key: Key, entry: Entry, capacity: usize) -> bool {
        if capacity == 0 {
            return false;
        }
        self.protected_limit = capacity.saturating_sub(capacity.div_ceil(10));
        let fresh = !self.entries.contains_key(&key);
        if !fresh {
            self.remove(&key);
        } else if self.len() >= capacity {
            let victim = self
                .earliest()
                .filter(|(expiry, _)| *expiry <= Instant::now())
                .or_else(|| self.probation.first().copied());
            let Some((_, old)) = victim else {
                return false;
            };
            self.remove(&old);
        }
        self.probation.insert((entry.expires_at, key));

        self.by_backend
            .entry(entry.backend_key)
            .or_default()
            .insert(key);
        self.entries.insert(key, entry);
        if !fresh {
            self.lookup(&key, Instant::now());
        }
        fresh
    }

    fn earliest(&self) -> Option<(Instant, Key)> {
        self.confirmed
            .first()
            .into_iter()
            .chain(self.probation.first())
            .min()
            .copied()
    }

    fn expire(&mut self, now: Instant) {
        for _ in 0..MAINTENANCE_BATCH {
            let Some((expiry, key)) = self.earliest() else {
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

    pub(super) fn recent(&self, now: Instant) -> impl Iterator<Item = (Key, Entry, bool)> {
        self.confirmed
            .iter()
            .rev()
            .take_while(move |(deadline, _)| *deadline > now)
            .map(|(_, key)| (key, true))
            .chain(
                self.probation
                    .iter()
                    .rev()
                    .take_while(move |(deadline, _)| *deadline > now)
                    .map(|(_, key)| (key, false)),
            )
            .take(CHECKPOINT_ROWS)
            .filter_map(|(key, confirmed)| {
                self.entries.get(key).map(|entry| (*key, *entry, confirmed))
            })
    }
}

#[test]
fn replacement_eviction_and_bounded_expiry_keep_indexes_in_sync() {
    let now = Instant::now();
    let mut table = Table::default();
    let entry = |backend_key, secs| Entry {
        network: 0,
        aggregate: 0,
        backend_key,
        expires_at: now + std::time::Duration::from_secs(secs),
    };
    table.insert([1; 32], entry(1, 10), 2);
    table.insert([2; 32], entry(1, 20), 2);
    assert!(!table.insert([1; 32], entry(2, 30), 2));
    table.insert([3; 32], entry(3, 40), 2);
    assert_eq!(table.lookup(&[2; 32], now), None);
    assert_eq!(table.counts(None), (2, HashMap::from([(2, 1), (3, 1)])));
    assert_eq!(table.probation.len() + table.confirmed.len(), 2);
    for id in 4..70 {
        table.insert([id; 32], entry(3, 10), 100);
    }
    table.expire(entry(1, 60).expires_at);
    assert_eq!(table.len(), 68 - MAINTENANCE_BATCH);
    assert_eq!(table.probation.len() + table.confirmed.len(), table.len());
}

#[test]
fn returning_sessions_survive_churn_but_still_expire() {
    let now = Instant::now();
    let mut table = Table::default();
    for id in 1..=100 {
        table.insert(
            [id; 32],
            Entry {
                backend_key: id.into(),
                network: 0,
                aggregate: 0,
                expires_at: now + std::time::Duration::from_secs(id.into()),
            },
            3,
        );
        // Even repeated new identities must not demote either initial session.
        assert_eq!(table.lookup(&[id; 32], now), Some(id.into()));
    }
    assert_eq!(table.len(), 3);
    assert_eq!(table.lookup(&[1; 32], now), Some(1));
    assert_eq!(table.lookup(&[2; 32], now), Some(2));
    assert_eq!(
        table.lookup(&[1; 32], now + std::time::Duration::from_secs(1)),
        None
    );
    table.expire(now + std::time::Duration::from_secs(101));
    assert_eq!(table.counts(None), (0, HashMap::new()));
}

#[test]
fn promotion_budgets_are_isolated_and_reclaimed() {
    let now = Instant::now();
    let mut table = Table::default();
    for id in 0..=100 {
        let network = if id < 100 { 10 } else { 20 };
        table.insert(
            [id; 32],
            Entry {
                network,
                aggregate: 1,
                backend_key: network,
                expires_at: now + std::time::Duration::from_secs(60),
            },
            128,
        );
        table.lookup(&[id; 32], now);
    }
    assert_eq!(
        table.confirmed_by_network,
        HashMap::from([(10, 64), (20, 1)])
    );
    table.remove(&[0; 32]);
    table.lookup(&[99; 32], now);
    assert_eq!(table.confirmed_by_network[&10], 64);
    for _ in 0..4 {
        table.expire(now + std::time::Duration::from_secs(61));
    }
    assert!(table.confirmed_by_network.is_empty());
    assert!(table.confirmed_by_aggregate.is_empty());
    assert_eq!(table.len(), 0);
}

#[test]
fn aggregate_limit_and_provisional_reserve_are_independent() {
    let now = Instant::now();
    let add = |table: &mut Table, id: u64, aggregate, capacity| {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&id.to_le_bytes());
        assert!(table.insert(
            key,
            Entry {
                backend_key: 1,
                network: id,
                aggregate,
                expires_at: now + std::time::Duration::from_secs(60),
            },
            capacity
        ));
        assert_eq!(table.lookup(&key, now), Some(1));
        key
    };
    let mut table = Table::default();
    for id in 0..1024 {
        add(&mut table, id, 10, 2048);
    }
    let pending = add(&mut table, 1024, 10, 2048);
    add(&mut table, 1025, 11, 2048);
    assert_eq!(
        table.confirmed_by_aggregate,
        HashMap::from([(10, 1024), (11, 1)])
    );
    assert_eq!(table.probation.len(), 1);
    table.remove(&[0; 32]);
    table.lookup(&pending, now);
    assert!(table.probation.is_empty());
    assert_eq!(table.confirmed_by_aggregate[&10], 1024);

    for capacity in [1, 10, 11, 100] {
        let mut small = Table::default();
        for id in 0..2 * capacity {
            add(&mut small, id as u64, 10, capacity);
        }
        assert_eq!(small.probation.len(), capacity.div_ceil(10));
        assert_eq!(small.len(), capacity);
    }
}
