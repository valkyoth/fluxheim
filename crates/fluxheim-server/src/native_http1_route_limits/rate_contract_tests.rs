use super::*;
use fluxheim_config::RateLimitConfig;

fn rate_policy(max: usize) -> NativeRateLimit {
    let config = RateLimitConfig {
        enabled: true,
        requests_per_second: 1,
        table_max_entries: max,
        entry_ttl_secs: 1,
        ..Default::default()
    };
    config.validate("vhosts.rate_limit").unwrap();
    NativeRateLimit::from_config(&config)
}

fn ip(id: u32) -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::from(id))
}

fn totals(limiter: &NativeRateLimit) -> usize {
    let mut total = 0;
    for shard in &limiter.state.shards {
        let buckets = shard.lock().unwrap();
        assert_eq!(buckets.prune_queue.len(), buckets.entries.len());
        total += buckets.entries.len();
    }
    assert_eq!(
        limiter.state.slots.available_permits() + total,
        limiter.table_max_entries
    );
    total
}

#[test]
fn full_table_isolates_overflow_clients_across_shards() {
    use NativeRateLimitDecision::*;
    let now = Instant::now();
    let limiter = rate_policy(1);
    assert_eq!(limiter.check_at(Some(ip(0)), now), Allow);
    let mut seen = std::collections::HashSet::new();
    for id in 1..=64 {
        let client = Some(ip(id));
        let first = seen.insert(native_rate_limit_shard(client.into()));
        assert_eq!(
            limiter.check_at(client, now),
            if first { Allow } else { Reject(429) }
        );
        assert_eq!(limiter.check_at(client, now), Reject(429));
    }
    assert_eq!(seen.len(), NATIVE_RATE_LIMIT_SHARDS);
    assert_eq!(totals(&limiter), 1);
}

#[test]
fn exact_table_budget_across_shards_and_existing_clients() {
    use NativeRateLimitDecision::*;
    let now = Instant::now();
    for max in [1, 15, 16, 17, 65_537] {
        let limiter = rate_policy(max);
        for id in 1..=max as u32 {
            assert_eq!(limiter.check_at(Some(ip(id)), now), Allow);
        }
        let mut overflow = std::collections::HashSet::new();
        for id in 1..=96 {
            let client = Some(ip(max as u32 + id));
            assert_eq!(
                limiter.check_at(client, now),
                if overflow.insert(native_rate_limit_shard(client.into())) {
                    Allow
                } else {
                    Reject(429)
                }
            );
        }
        assert_eq!(totals(&limiter), max);
        assert_eq!(limiter.check_at(Some(ip(1)), now), Reject(429));
        assert_eq!(
            limiter.check_at(Some(ip(1)), now + Duration::from_secs(1)),
            Allow
        );
    }
    let largest = rate_policy(1_000_000);
    assert_eq!(totals(&largest), 0);
    assert!(
        largest
            .state
            .shards
            .iter()
            .all(|s| s.lock().unwrap().entries.capacity() == 0)
    );
}

#[test]
fn one_shard_can_use_the_budget_and_pressure_pruning_is_bounded() {
    use NativeRateLimitDecision::*;
    let count = NATIVE_RATE_LIMIT_PRUNE_SCAN_LIMIT * 2;
    let limiter = rate_policy(count);
    let now = Instant::now();
    let ids = (1..=65536)
        .map(ip)
        .filter(|ip| native_rate_limit_shard(NativeRateLimitKey::Ip(*ip)) == 0)
        .take(count)
        .collect::<Vec<_>>();
    assert_eq!(ids.len(), count);
    for id in &ids {
        assert_eq!(limiter.check_at(Some(*id), now), Allow);
    }
    assert_eq!(totals(&limiter), count);
    let other = (1..=256)
        .map(ip)
        .find(|ip| native_rate_limit_shard(NativeRateLimitKey::Ip(*ip)) != 0)
        .unwrap();
    let later = now + Duration::from_secs(2);
    assert_eq!(limiter.check_at(Some(other), later), Allow);
    assert_eq!(
        totals(&limiter),
        count + 1 - NATIVE_RATE_LIMIT_PRUNE_SCAN_LIMIT
    );
    limiter.prune_under_pressure(later);
    assert_eq!(
        totals(&limiter),
        count + 1 - NATIVE_RATE_LIMIT_PRUNE_SCAN_LIMIT
    );
    // Both nonempty shards are eligible now, in seed-dependent order.
    for _ in 0..2 {
        limiter.prune_under_pressure(later + Duration::from_secs(1));
    }
    assert_eq!(totals(&limiter), 1);
}

#[test]
fn pressure_skips_busy_shards_without_losing_budget() {
    use NativeRateLimitDecision::*;
    let limiter = rate_policy(1);
    let now = Instant::now();
    let shard = native_rate_limit_shard(NativeRateLimitKey::Ip(ip(1)));
    let second = (2..=256)
        .map(ip)
        .find(|ip| native_rate_limit_shard(NativeRateLimitKey::Ip(*ip)) != shard)
        .unwrap();
    assert_eq!(limiter.check_at(Some(ip(1)), now), Allow);
    let later = now + Duration::from_secs(3);
    let guard = limiter.state.shards[shard].lock().unwrap();
    assert_eq!(limiter.check_at(Some(second), later), Allow);
    assert_eq!(limiter.check_at(Some(second), later), Reject(429));
    drop(guard);
    assert_eq!(limiter.check_at(Some(second), later), Allow);
    assert_eq!(totals(&limiter), 1);
}

#[test]
fn pressure_never_evicts_debt_and_rejected_checks_refresh_last_seen() {
    use NativeRateLimitDecision::*;
    let mut limiter = rate_policy(1);
    limiter.mode = RateLimitMode::Delay;
    let start = Instant::now();
    let a = Some(ip(1));
    let b = Some(ip(2));
    assert_eq!(limiter.check_at(a, start), Allow);
    assert_eq!(limiter.check_at(a, start), Delay(Duration::from_secs(1)));
    assert_eq!(
        limiter.check_at(a, start + Duration::from_millis(900)),
        Reject(429)
    );
    // Idle beyond TTL, but the delayed request still owes part of the burst.
    assert_eq!(
        limiter.check_at(b, start + Duration::from_millis(1950)),
        Allow
    );
    assert_eq!(
        limiter.check_at(a, start + Duration::from_millis(1950)),
        Delay(Duration::from_millis(50))
    );
    assert_eq!(limiter.check_at(b, start + Duration::from_secs(3)), Allow);
    assert_eq!(totals(&limiter), 1);
    let mut limiter = rate_policy(1);
    limiter.burst = 4.0;
    for _ in 0..4 {
        assert_eq!(limiter.check_at(a, start), Allow);
    }
    assert_eq!(limiter.check_at(b, start + Duration::from_secs(2)), Allow);
    assert!(
        limiter
            .state
            .lock(native_rate_limit_shard(a.into()))
            .entries
            .contains_key(&a.into())
    );
    assert_eq!(limiter.check_at(b, start + Duration::from_secs(4)), Allow);
    let limiter = rate_policy(1);
    assert_eq!(limiter.check_at(a, start), Allow);
    assert_eq!(
        limiter.check_at(a, start + Duration::from_millis(900)),
        Reject(429)
    );
    assert_eq!(
        limiter.check_at(b, start + Duration::from_millis(1500)),
        Allow
    );
    assert!(
        limiter
            .state
            .lock(native_rate_limit_shard(a.into()))
            .entries
            .contains_key(&a.into())
    );
}

#[test]
fn cloned_policy_charges_each_distinct_bucket_once_under_races() {
    use NativeRateLimitDecision::*;
    let now = Instant::now();
    for same_client in [true, false] {
        let limiter = rate_policy(17);
        let barrier = std::sync::Barrier::new(16);
        let allowed = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for worker in 0..16 {
                let (barrier, allowed) = (&barrier, &allowed);
                let limiter = limiter.clone();
                scope.spawn(move || {
                    barrier.wait();
                    for seq in 0..64 {
                        let id = if same_client { 1 } else { worker * 64 + seq };
                        if limiter.check_at(Some(ip(id)), now) == Allow {
                            allowed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        let expected = if same_client { 1 } else { 17 };
        assert_eq!(
            allowed.load(Ordering::Relaxed),
            expected
                + if same_client {
                    0
                } else {
                    NATIVE_RATE_LIMIT_SHARDS
                }
        );
        assert_eq!(totals(&limiter), expected);
    }
}

#[test]
fn indeterminate_and_mapped_identity_use_the_same_table_budget() {
    use NativeRateLimitDecision::*;
    let limiter = rate_policy(2);
    let now = Instant::now();
    assert_eq!(limiter.check_at(None, now), Allow);
    assert_eq!(limiter.check_at(Some(ip(1)), now), Allow);
    assert_eq!(
        limiter.check_at(Some("::ffff:0.0.0.1".parse().unwrap()), now),
        Reject(429)
    );
    assert_eq!(limiter.check_at(Some(ip(2)), now), Allow);
    assert_eq!(limiter.check_at(Some(ip(2)), now), Reject(429));
    assert_eq!(limiter.check_at(Some(ip(3)), now), Allow);
    assert_eq!(totals(&limiter), 2);
    for max in [0, usize::MAX] {
        let invalid = NativeRateLimit::from_config(&RateLimitConfig {
            enabled: true,
            requests_per_second: 1,
            table_max_entries: max,
            ..Default::default()
        });
        assert_eq!(invalid.check(Some(ip(3))), Reject(429));
    }
}

#[test]
fn ipv6_prefix_shares_debt_and_overflow_refills_once() {
    use NativeRateLimitDecision::*;
    let limiter = rate_policy(2);
    let now = Instant::now();
    let charge = |addr: &str, at| limiter.check_at(Some(addr.parse().unwrap()), at);
    assert_eq!(charge("2001:db8:0:1::1", now), Allow);
    assert_eq!(charge("2001:db8:0:1:ffff::1", now), Reject(429));
    assert_eq!(charge("2001:db8:0:2::1", now), Allow);
    assert_eq!(charge("2001:db8:0:3::1", now), Allow);
    assert_eq!(charge("2001:db8:0:3::2", now), Reject(429));
    assert_eq!(
        charge("2001:db8:0:3::2", now + Duration::from_secs(1)),
        Allow
    );
    assert_eq!(totals(&limiter), 2);
}

#[test]
fn zero_burst_uses_rate_and_absent_identity_has_a_shared_bucket() {
    let config = RateLimitConfig {
        enabled: true,
        requests_per_second: 2,
        ..Default::default()
    };
    let limiter = NativeRateLimit::from_config(&config);
    assert_eq!(limiter.burst, 2.0);
    assert_eq!(limiter.check(None), NativeRateLimitDecision::Allow);
    assert_eq!(limiter.check(None), NativeRateLimitDecision::Allow);
    // Freeze elapsed refill independently of scheduler speed.
    let shard = native_rate_limit_shard(NativeRateLimitKey::Indeterminate);
    limiter.state.shards[shard]
        .lock()
        .unwrap()
        .entries
        .get_mut(&NativeRateLimitKey::Indeterminate)
        .unwrap()
        .updated_at = Instant::now() + Duration::from_secs(60);
    assert_eq!(limiter.check(None), NativeRateLimitDecision::Reject(429));
    let closed = NativeRateLimit::from_config(&RateLimitConfig {
        reject_indeterminate: true,
        ..config
    });
    assert_eq!(closed.check(None), NativeRateLimitDecision::Reject(429));
}

#[test]
fn delay_reserves_future_capacity_and_respects_max_delay() {
    let config = RateLimitConfig {
        enabled: true,
        requests_per_second: 1,
        burst: 1,
        mode: RateLimitMode::Delay,
        max_delay_ms: 1000,
        ..Default::default()
    };
    let limiter = NativeRateLimit::from_config(&config);
    let key = NativeRateLimitKey::Indeterminate;
    let shard = native_rate_limit_shard(key);
    assert_eq!(limiter.check(None), NativeRateLimitDecision::Allow);
    limiter.state.shards[shard]
        .lock()
        .unwrap()
        .entries
        .get_mut(&key)
        .unwrap()
        .updated_at = Instant::now() + Duration::from_secs(60);
    assert_eq!(
        limiter.check(None),
        NativeRateLimitDecision::Delay(Duration::from_secs(1))
    );
    let mut buckets = limiter.state.shards[shard].lock().unwrap();
    assert_eq!(buckets.entries[&key].tokens, -1.0);
    buckets.entries.get_mut(&key).unwrap().updated_at = Instant::now() + Duration::from_secs(60);
    drop(buckets);
    assert_eq!(limiter.check(None), NativeRateLimitDecision::Reject(429));
}
