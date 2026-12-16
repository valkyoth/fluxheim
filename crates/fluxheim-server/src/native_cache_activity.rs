//! One reporting interval per live cache policy. The cache owns the counters:
//! a request on a retired router cannot increment its replacement's interval.
use std::sync::{Arc, Mutex};

use fluxheim_cache::CacheActivityStats;

use crate::native_http1_cache::NativeDiskCache;
use crate::native_http1_proxy_metrics::{
    record_native_cache_activity, record_native_cache_activity_scope, record_native_cache_evictions,
};

#[derive(Debug, Default)]
struct Interval {
    memory: CacheActivityStats,
    disk: CacheActivityStats,
    disk_purge_baseline: u64,
}

#[derive(Debug)]
pub(crate) struct CacheActivity {
    vhost: Arc<str>,
    route: Option<Arc<str>>,
    interval: Mutex<Interval>,
}

#[derive(Clone, Copy)]
pub(crate) enum Tier {
    Memory,
    Disk,
}

impl Tier {
    fn label(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Disk => "disk",
        }
    }

    fn stats(self, interval: &mut Interval) -> &mut CacheActivityStats {
        match self {
            Self::Memory => &mut interval.memory,
            Self::Disk => &mut interval.disk,
        }
    }
}

impl CacheActivity {
    pub(crate) fn new(
        vhost: Arc<str>,
        route: Option<Arc<str>>,
        disk: Option<&NativeDiskCache>,
    ) -> Arc<Self> {
        Arc::new(Self {
            vhost,
            route,
            interval: Mutex::new(Interval {
                disk_purge_baseline: disk.map_or(0, NativeDiskCache::purge_count),
                ..Interval::default()
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Interval> {
        self.interval.lock().unwrap_or_else(|_| {
            fluxheim_common::fatal::abort(
                fluxheim_common::fatal::Reason::CacheStatsRegistryPoisoned,
            )
        })
    }

    fn emit(&self, tier: Tier, event: &'static str) {
        record_native_cache_activity(tier.label(), event);
        record_native_cache_activity_scope(&self.vhost, self.route.as_deref(), tier.label(), event);
    }

    pub(crate) fn lookup(&self, tier: Tier, hit: bool) {
        {
            let mut interval = self.lock();
            let stats = tier.stats(&mut interval);
            if hit {
                stats.hits = stats.hits.saturating_add(1);
            } else {
                stats.misses = stats.misses.saturating_add(1);
            }
        }
        self.emit(tier, if hit { "hit" } else { "miss" });
    }

    pub(crate) fn store(&self, tier: Tier, admitted: bool, evictions: u64) {
        {
            let mut interval = self.lock();
            let stats = tier.stats(&mut interval);
            if admitted {
                stats.stores = stats.stores.saturating_add(1);
            } else {
                stats.store_refusals = stats.store_refusals.saturating_add(1);
            }
            stats.evictions = stats.evictions.saturating_add(evictions);
        }
        self.emit(tier, if admitted { "store" } else { "store_refusal" });
        if evictions > 0 {
            record_native_cache_evictions(
                &self.vhost,
                self.route.as_deref(),
                tier.label(),
                evictions,
            );
        }
    }

    pub(crate) fn memory_purged(&self) {
        let mut interval = self.lock();
        interval.memory.purges = interval.memory.purges.saturating_add(1);
    }

    pub(crate) fn snapshot(
        &self,
        disk: Option<&NativeDiskCache>,
        reset: bool,
    ) -> (CacheActivityStats, CacheActivityStats) {
        let mut interval = self.lock();
        // Compatible generations may share a physical disk. Purges operate on
        // that disk once, so take a delta instead of resetting a shared counter.
        let purges = disk.map_or(0, NativeDiskCache::purge_count);
        let mut disk = interval.disk;
        disk.purges = purges.saturating_sub(interval.disk_purge_baseline);
        let result = (interval.memory, disk);
        if reset {
            *interval = Interval {
                disk_purge_baseline: purges,
                ..Interval::default()
            };
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_interval_cuts_preserve_every_completed_operation() {
        let activity = CacheActivity::new(Arc::from("cache-test"), None, None);
        let mut memory = CacheActivityStats::default();
        let mut disk = CacheActivityStats::default();
        let mut cut = || {
            let (m, d) = activity.snapshot(None, true);
            assert_eq!(d.evictions, d.stores.saturating_mul(2));
            memory.accumulate(m);
            disk.accumulate(d);
        };
        let barrier = std::sync::Barrier::new(5);
        std::thread::scope(|scope| {
            let start = &barrier;
            let mut workers = Vec::new();
            for _ in 0..4 {
                let activity = activity.clone();
                workers.push(scope.spawn(move || {
                    start.wait();
                    for _ in 0..500 {
                        activity.lookup(Tier::Memory, false);
                        activity.lookup(Tier::Disk, true);
                        activity.store(Tier::Memory, false, 0);
                        activity.store(Tier::Disk, true, 2);
                        activity.memory_purged();
                    }
                }));
            }
            start.wait();
            for _ in 0..200 {
                cut();
                std::thread::yield_now();
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        cut();
        assert_eq!(memory.misses, 2000);
        assert_eq!(memory.purges, 2000);
        assert_eq!(memory.store_refusals, 2000);
        assert_eq!(disk.hits, 2000);
        assert_eq!(disk.stores, 2000);
        assert_eq!(disk.evictions, 4000);
        assert_eq!(activity.snapshot(None, false), Default::default());
    }

    #[test]
    fn activity_saturates_until_explicit_reset() {
        let activity = CacheActivity::new(Arc::from("cache-test"), None, None);
        let full = CacheActivityStats {
            hits: u64::MAX,
            stores: u64::MAX,
            purges: u64::MAX,
            evictions: u64::MAX,
            ..Default::default()
        };
        activity.lock().memory = full;
        activity.lookup(Tier::Memory, true);
        activity.store(Tier::Memory, true, 2);
        activity.memory_purged();
        assert_eq!(activity.snapshot(None, true).0, full);
        assert_eq!(activity.snapshot(None, false).0, Default::default());
    }
}
