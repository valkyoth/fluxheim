#![allow(unused_imports)]

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use fluxheim_config::{
    LoadBalanceConfig, LoadBalanceHealthCheckConfig, LoadBalanceHealthCheckExpectedStatusRange,
    LoadBalanceHealthCheckProtocol, LoadBalanceManagedCookieSameSite,
    LoadBalancePassiveHealthConfig, LoadBalancePersistenceConfig, LoadBalancePersistenceMode,
    LoadBalanceQueueConfig, LoadBalanceSelection, LoadBalanceSlowStartConfig, ProxyConfig,
};
use tokio::sync::watch;

#[cfg(not(feature = "privacy-mode"))]
use super::LoadBalancerCircuitState;
use super::backend::FluxBackend;
use super::persistence::{MAX_PERSISTENCE_KEY_BYTES, cookie_key, request_header_key};
use super::selection::least_connections_score_is_lower;
use super::state::PassiveBackendHealth;
use super::tests_support::{install_test_crypto_provider, request, slow_start_blocking_sample};
use super::{
    LoadBalancedUpstreamReporter, LoadBalancerDiscoveryMode, LoadBalancerPersistenceOutcome,
    LoadBalancerQueueOutcome, LoadBalancerRuntimeBackendSetOperation,
    LoadBalancerRuntimeBackendState, PassiveHealthState, SlowStartState, UpstreamLoadBalancer,
    backend_key,
};
use fluxheim_common::test_support::{safe_child_path, unique_temp_path};

#[test]
fn both_constructors_enforce_queue_and_ejection_limits() {
    let background = |config: &ProxyConfig| {
        UpstreamLoadBalancer::background_service_from_proxy_config(
            "test",
            "example.test",
            None,
            config,
        )
    };
    let mut config = ProxyConfig {
        upstreams: vec!["127.0.0.1:3000".into(), "127.0.0.1:3001".into()],
        ..Default::default()
    };
    config.load_balance.passive_health.enabled = true;
    config.load_balance.passive_health.ejection_secs = 3600;
    config.load_balance.queue = LoadBalanceQueueConfig {
        max_waiting: 100_000,
        timeout_ms: 60_000,
        retry_interval_ms: 1000,
    };
    assert!(
        UpstreamLoadBalancer::from_proxy_config(&config)
            .unwrap()
            .is_some()
    );
    assert!(background(&config).unwrap().is_some());
    for (waiting, timeout, retry, eject) in [
        (usize::MAX, 100, 1, 1),
        (100_001, 100, 1, 1),
        (1, u64::MAX, 1, 1),
        (1, 100, u64::MAX, 1),
        (1, 100, 1, u64::MAX),
        (1, 60_001, 1, 1),
        (1, 100, 1, 3601),
    ] {
        config.load_balance.queue.max_waiting = waiting;
        config.load_balance.queue.timeout_ms = timeout;
        config.load_balance.queue.retry_interval_ms = retry;
        config.load_balance.passive_health.ejection_secs = eject;
        assert!(
            matches!(UpstreamLoadBalancer::from_proxy_config(&config), Err(e) if e.kind() == ErrorKind::InvalidInput)
        );
        assert!(matches!(background(&config), Err(e) if e.kind() == ErrorKind::InvalidInput));
    }
    // Neither the no-pool shortcut nor file discovery should precede validation.
    config.upstreams.clear();
    assert!(matches!(background(&config), Err(e) if e.kind() == ErrorKind::InvalidInput));
    config.upstreams_file = Some(unique_temp_path("invalid-limits-no-discovery"));
    assert!(matches!(background(&config), Err(e) if e.kind() == ErrorKind::InvalidInput));
}

#[test]
fn passive_health_handles_unrepresentable_deadlines() {
    let health = PassiveHealthState::from_config(&LoadBalancePassiveHealthConfig {
        consecutive_failure: 1,
        ejection_secs: u64::MAX,
        ..Default::default()
    });
    assert_eq!(health.record_failure(1), None);
}

#[tokio::test]
async fn load_balancer_queue_waits_for_saturated_pool_capacity() {
    install_test_crypto_provider();
    let balancer = UpstreamLoadBalancer::from_proxy_config(&ProxyConfig {
        upstreams: vec!["127.0.0.1:3000".to_owned(), "127.0.0.1:3001".to_owned()],
        upstream_max_in_flight: vec![1, 1],
        load_balance: LoadBalanceConfig {
            max_iterations: 8,
            queue: LoadBalanceQueueConfig {
                max_waiting: 1,
                timeout_ms: 250,
                retry_interval_ms: 250,
            },
            ..LoadBalanceConfig::default()
        },
        ..ProxyConfig::default()
    })
    .unwrap()
    .unwrap();

    let held_a = balancer.select(&request(), None).unwrap();
    let held_b = balancer.select(&request(), None).unwrap();
    assert!(balancer.select(&request(), None).is_none());
    assert!(balancer.runtime_stats().queue.enabled);

    let request = request();
    let (selected, _) = tokio::join!(
        async { balancer.select_or_wait_result(&request, None).await },
        async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(held_a);
            drop(held_b);
        }
    );

    assert_eq!(
        selected.queue_outcome,
        Some(LoadBalancerQueueOutcome::Waited)
    );
    let selected = selected.selected.expect("queued selection should complete");
    assert!(
        selected.backend.addr.to_string() == "127.0.0.1:3000"
            || selected.backend.addr.to_string() == "127.0.0.1:3001"
    );
    assert_eq!(balancer.runtime_stats().queue.waiting, 0);
}

#[tokio::test]
async fn load_balancer_queue_reports_full_and_timeout() {
    install_test_crypto_provider();
    let balancer = UpstreamLoadBalancer::from_proxy_config(&ProxyConfig {
        upstreams: vec!["127.0.0.1:3000".to_owned(), "127.0.0.1:3001".to_owned()],
        upstream_max_in_flight: vec![1, 1],
        load_balance: LoadBalanceConfig {
            max_iterations: 8,
            queue: LoadBalanceQueueConfig {
                max_waiting: 1,
                timeout_ms: 25,
                retry_interval_ms: 5,
            },
            ..LoadBalanceConfig::default()
        },
        ..ProxyConfig::default()
    })
    .unwrap()
    .unwrap();

    let _held_a = balancer.select(&request(), None).unwrap();
    let _held_b = balancer.select(&request(), None).unwrap();

    let request = request();
    let (timed_out, full) = tokio::join!(
        async { balancer.select_or_wait_result(&request, None).await },
        async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            balancer.select_or_wait_result(&request, None).await
        }
    );

    assert_eq!(full.queue_outcome, Some(LoadBalancerQueueOutcome::Full));
    assert!(full.selected.is_none());
    assert_eq!(
        timed_out.queue_outcome,
        Some(LoadBalancerQueueOutcome::Timeout)
    );
    assert!(timed_out.selected.is_none());
    assert_eq!(balancer.runtime_stats().queue.waiting, 0);
}

#[tokio::test]
async fn release_wakes_the_matching_hash_waiter_before_polling() {
    install_test_crypto_provider();
    let pool = UpstreamLoadBalancer::from_proxy_config(&ProxyConfig {
        upstreams: vec!["127.0.0.1:3000".into(), "127.0.0.1:3001".into()],
        upstream_max_in_flight: vec![1, 1],
        load_balance: LoadBalanceConfig {
            selection: LoadBalanceSelection::NginxConsistentHeaderHash,
            hash_header: Some("x-session".into()),
            max_iterations: 1,
            queue: LoadBalanceQueueConfig {
                max_waiting: 2,
                timeout_ms: 2000,
                retry_interval_ms: 1000,
            },
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    let sample = |id: usize| {
        let mut r = request();
        r.insert_header("x-session", format!("session-{id}"))
            .unwrap();
        r
    };
    let first = sample(0);
    let held_a = pool.select(&first, None).unwrap();
    let (second, held_b) = (1..128)
        .find_map(|id| {
            let r = sample(id);
            pool.select(&r, None).map(|s| (r, s))
        })
        .unwrap();
    let mut a = Box::pin(pool.select_or_wait(&first, None));
    let mut b = Box::pin(pool.select_or_wait(&second, None));
    assert!(futures::poll!(&mut a).is_pending());
    assert!(futures::poll!(&mut b).is_pending());
    drop(held_b);
    assert!(futures::poll!(&mut a).is_pending());
    let selected = tokio::time::timeout(Duration::from_millis(500), b)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(selected.backend.addr, held_a.backend.addr);
    drop(a);
    assert_eq!(pool.runtime_stats().queue.waiting, 0);
}

#[tokio::test]
async fn subscriptions_fall_back_to_pool_at_ninth_distinct_member() {
    let counters = super::state::BackendConnectionCounters::default();
    for count in [1, 8, 9, 255] {
        let watching = counters.watching();
        assert!(Arc::ptr_eq(&watching.retry_leader, &counters.retry_leader));
        for n in 0..count {
            let backend = FluxBackend::new(&format!("127.0.0.1:{}", 3000 + n)).unwrap();
            for _ in 0..2 {
                assert!(!watching.has_capacity(&backend, 0));
            }
        }
        assert_eq!(
            watching.into_waits().len(),
            if count <= 8 { count } else { 0 }
        );
    }
}

#[tokio::test]
async fn broad_queue_with_disabled_member_uses_pool_notification() {
    let addresses: Vec<_> = (3000..3010).map(|p| format!("127.0.0.1:{p}")).collect();
    let pool = UpstreamLoadBalancer::from_proxy_config(&ProxyConfig {
        disabled_upstreams: vec![addresses[9].clone()],
        upstreams: addresses,
        upstream_max_in_flight: vec![1; 10],
        load_balance: LoadBalanceConfig {
            queue: LoadBalanceQueueConfig {
                max_waiting: 1,
                timeout_ms: 2000,
                retry_interval_ms: 1000,
            },
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    let request = request();
    let mut held: Vec<_> = (0..9)
        .map(|_| pool.select(&request, None).unwrap())
        .collect();
    let mut waiter = Box::pin(pool.select_or_wait(&request, None));
    assert!(futures::poll!(&mut waiter).is_pending());
    drop(held.pop());
    assert!(
        tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .unwrap()
            .is_some()
    );
}
