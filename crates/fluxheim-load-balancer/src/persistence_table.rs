use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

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

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Write {
    Inserted,
    Replaced,
    Skipped,
}

// Allocate 32 KiB on the first live eviction. A network needs at most
// 64 credits, while an aggregate can use up to 1,024.
const NETWORK_BUCKETS: usize = 16_384;
const AGGREGATE_BUCKETS: usize = 8_192;
// Preserve the old worst-case bound even if every bucket takes a first turn.
const MAX_REPEAT_THRESHOLD: usize = 65_536 - NETWORK_BUCKETS;
#[derive(Debug)]
struct EvictionWindow {
    started: Instant,
    admitted: usize,
    networks: Box<[u8]>,
    aggregates: Box<[u16]>,
}

impl EvictionWindow {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            admitted: 0,
            networks: vec![0; NETWORK_BUCKETS].into_boxed_slice(),
            aggregates: vec![0; AGGREGATE_BUCKETS].into_boxed_slice(),
        }
    }

    fn admit(&mut self, now: Instant, entry: &Entry, reserve: usize) -> bool {
        if now.saturating_duration_since(self.started) >= Duration::from_secs(1) {
            self.started = now;
            self.admitted = 0;
            self.networks.fill(0);
            self.aggregates.fill(0);
        }
        let network = &mut self.networks[entry.network as usize % NETWORK_BUCKETS];
        let aggregate = &mut self.aggregates[entry.aggregate as usize % AGGREGATE_BUCKETS];
        // Reserve a first turn for unused buckets, but don't let their count
        // dictate the entire eviction budget on small tables.
        let threshold = reserve.div_ceil(2).min(MAX_REPEAT_THRESHOLD);
        let first_turn_cap = reserve.saturating_mul(2).min(NETWORK_BUCKETS);
        if self.admitted >= threshold + first_turn_cap
            || (self.admitted >= threshold && *network != 0)
            || usize::from(*network) >= reserve.div_ceil(4).min(64)
            || usize::from(*aggregate) >= reserve.div_ceil(2).min(1024)
        {
            return false;
        }
        *network += 1;
        *aggregate += 1;
        self.admitted += 1;
        true
    }
}

#[derive(Default, Debug)]
pub(super) struct Table {
    entries: HashMap<Key, Entry>,
    protected_limit: usize,
    confirmed_by_network: HashMap<u64, usize>,
    confirmed_by_aggregate: HashMap<u64, usize>,
    confirmed: BTreeSet<(Instant, Key)>,
    probation: BTreeSet<(Instant, Key)>,
    evictions: Option<EvictionWindow>,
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

    pub(super) fn insert(&mut self, key: Key, entry: Entry, capacity: usize) -> Write {
        self.insert_at(key, entry, capacity, Instant::now())
    }

    fn insert_at(&mut self, key: Key, entry: Entry, capacity: usize, now: Instant) -> Write {
        if capacity == 0 {
            return Write::Skipped;
        }
        let reserve = capacity.div_ceil(10);
        self.protected_limit = capacity.saturating_sub(reserve);
        let fresh = !self.entries.contains_key(&key);
        if !fresh {
            self.remove(&key);
        } else if self.len() >= capacity {
            let victim = self
                .earliest()
                .filter(|(expiry, _)| *expiry <= now)
                .or_else(|| self.probation.first().copied());
            let Some((expiry, old)) = victim else {
                return Write::Skipped;
            };
            if expiry > now
                && !self
                    .evictions
                    .get_or_insert_with(|| EvictionWindow::new(now))
                    .admit(now, &entry, reserve)
            {
                return Write::Skipped;
            }
            self.remove(&old);
        }
        self.probation.insert((entry.expires_at, key));

        self.by_backend
            .entry(entry.backend_key)
            .or_default()
            .insert(key);
        self.entries.insert(key, entry);
        if fresh {
            Write::Inserted
        } else {
            self.lookup(&key, now);
            Write::Replaced
        }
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
fn live_evictions_charge_both_prefix_levels_before_removal() {
    let mut table = Table::default();
    let now = Instant::now();
    let row = |network, aggregate| Entry {
        backend_key: 10,
        network,
        aggregate,
        expires_at: now + Duration::from_secs(60),
    };
    // Four reserved slots: one live eviction per network, two per aggregate.
    for id in 0..40 {
        let mut entry = row(10, 20);
        if id == 3 {
            entry.expires_at = now + Duration::from_millis(500);
        }
        assert_eq!(table.insert_at([id; 32], entry, 40, now), Write::Inserted);
    }
    assert!(table.evictions.is_none());
    assert_eq!(
        table.insert_at([40; 32], row(10, 20), 40, now),
        Write::Inserted
    );
    let before = table.probation.clone();
    assert_eq!(
        table.insert_at([41; 32], row(10, 20), 40, now),
        Write::Skipped
    );
    assert_eq!(table.probation, before);
    assert_eq!(
        table.insert_at([42; 32], row(11, 20), 40, now),
        Write::Inserted
    );
    assert_eq!(
        table.insert_at([43; 32], row(12, 20), 40, now),
        Write::Skipped
    );
    assert_eq!(
        table.insert_at([44; 32], row(13, 21), 40, now),
        Write::Inserted
    );
    assert_eq!(
        table.insert_at([40; 32], row(10, 20), 40, now),
        Write::Replaced
    );
    let end = now + Duration::from_secs(1);
    assert_eq!(
        table.insert_at([45; 32], row(10, 20), 40, end - Duration::from_millis(1)),
        Write::Skipped
    );
    assert_eq!(
        table.insert_at([45; 32], row(10, 20), 40, end),
        Write::Inserted
    );
    assert_eq!(table.len(), 40);
    assert_eq!(table.probation.len() + table.confirmed.len(), 40);
}

#[test]
fn exhausted_eviction_budget_does_not_prevent_reclaiming_expired_rows() {
    let now = Instant::now();
    let mut table = Table::default();
    let mut entry = Entry {
        backend_key: 1,
        network: 0,
        aggregate: 0,
        expires_at: now + Duration::from_millis(500),
    };
    assert_eq!(table.insert_at([1; 32], entry, 1, now), Write::Inserted);
    assert_eq!(table.insert_at([2; 32], entry, 1, now), Write::Inserted);
    assert_eq!(table.insert_at([3; 32], entry, 1, now), Write::Skipped);
    let later = entry.expires_at;
    entry.expires_at = later + Duration::from_secs(5);
    assert_eq!(table.insert_at([3; 32], entry, 1, later), Write::Inserted);
    assert_eq!(table.lookup(&[3; 32], later), Some(1));
    assert_eq!(table.insert_at([4; 32], entry, 1, later), Write::Skipped);
}

#[test]
fn former_bucket_neighbors_get_separate_eviction_budgets() {
    let now = Instant::now();
    let mut window = EvictionWindow::new(now);
    let entry = Entry {
        network: 1,
        aggregate: 2,
        backend_key: 1,
        expires_at: now + Duration::from_secs(60),
    };
    for _ in 0..64 {
        assert!(window.admit(now, &entry, 100_000));
    }
    assert!(!window.admit(now, &entry, 100_000));
    let neighbor = Entry {
        network: 1025,
        ..entry
    };
    assert!(window.admit(now, &neighbor, 100_000));
}

#[test]
fn busy_pool_limits_repeat_evictions_but_leaves_a_first_turn() {
    let now = Instant::now();
    let mut window = EvictionWindow::new(now);
    let entry = |prefix| Entry {
        network: prefix,
        aggregate: prefix,
        backend_key: 1,
        expires_at: now + Duration::from_secs(60),
    };
    // Neither per-prefix limit has been reached when the pool hits 50%.
    for prefix in 0..5 {
        for _ in 0..10 {
            assert!(window.admit(now, &entry(prefix), 100));
        }
    }
    assert!(!window.admit(now, &entry(0), 100));
    assert!(window.admit(now, &entry(5), 100));
    assert!(!window.admit(now, &entry(5), 100));
    assert!(window.admit(now, &entry(6), 100));
    let next = now + Duration::from_secs(1);
    assert!(window.admit(next, &entry(0), 100));
    assert!(window.admit(next, &entry(0), 100));
}

#[test]
fn small_pool_caps_total_live_evictions_and_recovers_next_window() {
    let now = Instant::now();
    let mut table = Table::default();
    let insert = |table: &mut Table, id: u64, at| {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&id.to_le_bytes());
        table.insert_at(
            key,
            Entry {
                network: id,
                aggregate: id,
                backend_key: 1,
                expires_at: now + Duration::from_secs(60),
            },
            1_000,
            at,
        )
    };
    // The 100 provisional slots allow 50 regular and 200 first-turn evictions.
    for id in 0..1_250 {
        assert_eq!(insert(&mut table, id, now), Write::Inserted);
    }
    let before = table.probation.clone();
    assert_eq!(
        insert(&mut table, 1_250, now + Duration::from_millis(999)),
        Write::Skipped
    );
    assert_eq!(table.probation, before);
    assert_eq!(table.len(), 1_000);
    assert_eq!(
        insert(&mut table, 1_250, now + Duration::from_secs(1)),
        Write::Inserted
    );
    assert_eq!(table.len(), 1_000);
}

#[test]
fn large_tables_cap_evictions_even_when_networks_change() {
    let now = Instant::now();
    let mut window = EvictionWindow::new(now);
    for network in 0..16 {
        let entry = Entry {
            network,
            aggregate: 7,
            backend_key: 1,
            expires_at: now + Duration::from_secs(60),
        };
        for _ in 0..64 {
            assert!(window.admit(now, &entry, 100_000));
        }
        assert!(!window.admit(now, &entry, 100_000));
    }
    let mut entry = Entry {
        network: 16,
        aggregate: 7,
        backend_key: 1,
        expires_at: now + Duration::from_secs(60),
    };
    assert!(!window.admit(now, &entry, 100_000));
    entry.aggregate = 8;
    assert!(window.admit(now, &entry, 100_000));
    entry.network = NETWORK_BUCKETS as u64;
    assert!(!window.admit(now, &entry, 100_000));
}

#[test]
fn busiest_window_retains_aggregate_and_total_bounds() {
    let now = Instant::now();
    let mut window = EvictionWindow::new(now);
    let mut entry = Entry {
        network: 0,
        aggregate: 0,
        backend_key: 1,
        expires_at: now + Duration::from_secs(60),
    };
    for network in 0..MAX_REPEAT_THRESHOLD / 64 {
        entry.network = network as u64;
        entry.aggregate = (network / 16) as u64;
        for _ in 0..64 {
            assert!(window.admit(now, &entry, 100_000));
        }
    }
    assert_eq!(window.admitted, MAX_REPEAT_THRESHOLD);
    entry.network += 1;
    // Even an unused network cannot exceed its aggregate's limit.
    assert!(!window.admit(now, &entry, 100_000));
    entry.aggregate += 1;
    assert!(window.admit(now, &entry, 100_000));
    assert!(!window.admit(now, &entry, 100_000));
    for network in 0..NETWORK_BUCKETS {
        entry.network = network as u64;
        entry.aggregate = network as u64;
        window.admit(now, &entry, 100_000);
        assert!(!window.admit(now, &entry, 100_000));
    }
    assert!(window.admitted <= 65_536);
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
    assert_eq!(table.insert([1; 32], entry(2, 30), 2), Write::Replaced);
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
    let start = Instant::now();
    let now = start + Duration::from_secs(40);
    let mut table = Table::default();
    for id in 1..=100 {
        // A three-row table can evict at most three live rows per window.
        let at = start + Duration::from_secs(u64::from(id) / 3);
        table.insert_at(
            [id; 32],
            Entry {
                backend_key: id.into(),
                network: id.into(),
                aggregate: id.into(),
                expires_at: now + std::time::Duration::from_secs(id.into()),
            },
            3,
            at,
        );
        // Even repeated new identities must not demote either initial session.
        assert_eq!(table.lookup(&[id; 32], at), Some(id.into()));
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
    let add = |table: &mut Table, id: u64, aggregate, capacity, at| {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&id.to_le_bytes());
        assert_eq!(
            table.insert_at(
                key,
                Entry {
                    backend_key: 1,
                    network: id,
                    aggregate,
                    expires_at: now + std::time::Duration::from_secs(60),
                },
                capacity,
                at
            ),
            Write::Inserted
        );
        assert_eq!(table.lookup(&key, at), Some(1));
        key
    };
    let mut table = Table::default();
    for id in 0..1024 {
        add(&mut table, id, 10, 2048, now);
    }
    let pending = add(&mut table, 1024, 10, 2048, now);
    add(&mut table, 1025, 11, 2048, now);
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
            let at = now + Duration::from_secs((id as u64).saturating_sub(capacity as u64) / 3);
            add(&mut small, id as u64, id as u64, capacity, at);
        }
        assert_eq!(small.probation.len(), capacity.div_ceil(10));
        assert_eq!(small.len(), capacity);
    }
}
