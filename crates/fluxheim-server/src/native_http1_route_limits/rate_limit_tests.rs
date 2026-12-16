use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn native_rate_limit_prune_is_bounded_and_incremental() {
    let now = Instant::now();
    let expired_at = now - Duration::from_secs(10);
    let fresh_at = now - Duration::from_secs(1);
    let first = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let second = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    let third = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)));
    let mut buckets = NativeRateLimitBuckets {
        overflow: None,
        entries: HashMap::from([
            (
                first,
                NativeRateLimitBucket {
                    _slot: Some(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
                    tokens: 1.0,
                    updated_at: expired_at,
                    last_seen: expired_at,
                },
            ),
            (
                second,
                NativeRateLimitBucket {
                    _slot: Some(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
                    tokens: 1.0,
                    updated_at: expired_at,
                    last_seen: expired_at,
                },
            ),
            (
                third,
                NativeRateLimitBucket {
                    _slot: Some(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
                    tokens: 1.0,
                    updated_at: fresh_at,
                    last_seen: fresh_at,
                },
            ),
        ]),
        prune_queue: VecDeque::from([first, second, third]),
        last_pruned_at: None,
    };

    prune_native_rate_limit_entries(
        &mut buckets,
        now,
        &NativeRateLimit {
            entry_ttl: Duration::from_secs(5),
            ..Default::default()
        },
        1,
    );
    assert!(!buckets.entries.contains_key(&first));
    assert!(buckets.entries.contains_key(&second));
    assert!(buckets.entries.contains_key(&third));

    prune_native_rate_limit_entries(
        &mut buckets,
        now,
        &NativeRateLimit {
            entry_ttl: Duration::from_secs(5),
            ..Default::default()
        },
        2,
    );
    assert!(!buckets.entries.contains_key(&second));
    assert!(buckets.entries.contains_key(&third));
    assert_eq!(buckets.prune_queue, VecDeque::from([third]));
}

#[test]
fn native_rate_limit_prune_tolerates_future_bucket_times() {
    let now = Instant::now();
    let future = now + Duration::from_secs(5);
    let key = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    let mut buckets = NativeRateLimitBuckets {
        overflow: None,
        entries: HashMap::from([(
            key,
            NativeRateLimitBucket {
                _slot: Some(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
                tokens: 1.0,
                updated_at: future,
                last_seen: future,
            },
        )]),
        prune_queue: VecDeque::from([key]),
        last_pruned_at: None,
    };

    prune_native_rate_limit_entries(
        &mut buckets,
        now,
        &NativeRateLimit {
            entry_ttl: Duration::from_secs(1),
            ..Default::default()
        },
        1,
    );

    assert!(buckets.entries.contains_key(&key));
    assert_eq!(buckets.prune_queue, VecDeque::from([key]));
}

#[test]
fn native_rate_limit_check_tolerates_future_bucket_update_time() {
    let limiter = NativeRateLimit {
        enabled: true,
        requests_per_second: 1.0,
        burst: 1.0,
        status: 429,
        table_max_entries: 16,
        entry_ttl: Duration::from_secs(60),
        mode: RateLimitMode::Nodelay,
        max_delay: Duration::from_millis(100),
        reject_indeterminate: false,
        state: Arc::new(NativeRateLimitState::new(16)),
    };
    let key = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)));
    let shard = native_rate_limit_shard(key);
    let future = Instant::now() + Duration::from_secs(5);
    {
        let mut buckets = limiter.state.shards[shard].lock().unwrap();
        buckets.prune_queue.push_back(key);
        buckets.entries.insert(
            key,
            NativeRateLimitBucket {
                _slot: Some(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
                tokens: 0.0,
                updated_at: future,
                last_seen: future,
            },
        );
    }

    assert_eq!(
        limiter.check(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)))),
        NativeRateLimitDecision::Reject(429)
    );
}

#[test]
fn native_rate_limit_shard_uses_full_ipv4_address() {
    let first = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)));
    let first_shard = native_rate_limit_shard(first);
    let differs = (1..=254).any(|octet| {
        let candidate = NativeRateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(octet, 51, 100, 42)));
        native_rate_limit_shard(candidate) != first_shard
    });

    assert!(differs);
}

#[test]
fn native_rate_limit_shard_uses_full_ipv6_address() {
    let first = NativeRateLimitKey::Ip(IpAddr::V6(Ipv6Addr::from([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
    ])));
    let first_shard = native_rate_limit_shard(first);
    let differs = (0..=255).any(|byte| {
        let candidate = NativeRateLimitKey::Ip(IpAddr::V6(Ipv6Addr::from([
            0x20, 0x01, 0x0d, byte, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
        ])));
        native_rate_limit_shard(candidate) != first_shard
    });

    assert!(differs);
}

#[test]
fn native_rate_limit_indeterminate_key_is_seeded() {
    assert!(native_rate_limit_shard(NativeRateLimitKey::Indeterminate) < NATIVE_RATE_LIMIT_SHARDS);
}
