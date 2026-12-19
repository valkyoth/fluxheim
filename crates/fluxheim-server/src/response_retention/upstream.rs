use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use fluxheim_config::ServerLimitsConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{NativeResponseRetention, Retained};
use crate::NativeHttp1Error;

tokio::task_local! {
    pub(crate) static RESPONSE_CLIENT: Option<IpAddr>;
}

static POOLS: OnceLock<Pools> = OnceLock::new();
const SMALL_KIB: usize = 64;

pub(crate) fn configure(limits: &ServerLimitsConfig) -> bool {
    Pools::install(&POOLS, limits)
}

struct Pools {
    total: Arc<Semaphore>,
    bulk: Arc<Semaphore>,
    limits: (usize, usize),
    networks: Registry,
}

impl Pools {
    fn install(cell: &OnceLock<Self>, limits: &ServerLimitsConfig) -> bool {
        let Ok(kib) = limits.upstream_buffer_kib() else {
            return false;
        };
        cell.get_or_init(|| Self::new(kib)).limits == kib
    }

    fn new((total, client): (usize, usize)) -> Self {
        // Bulk responses must also fit a smaller pool. This leaves 1/16
        // of global capacity available to small responses, not extra memory.
        Self {
            total: Arc::new(Semaphore::new(total)),
            bulk: Arc::new(Semaphore::new(total - total / 16)),
            limits: (total, client),
            networks: Registry::default(),
        }
    }

    fn network(&self, key: Network, kib: usize) -> Arc<NetworkBudget> {
        let mut clients = self.networks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = clients.get(&key).and_then(Weak::upgrade) {
            return client;
        }
        let client = Arc::new(NetworkBudget {
            key,
            registry: self.networks.clone(),
            pool: Arc::new(Semaphore::new(kib)),
        });
        clients.insert(key, Arc::downgrade(&client));
        client
    }
}

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
enum Network {
    Client(Option<IpAddr>),
    Prefix48(u128),
}

type Registry = Arc<Mutex<HashMap<Network, Weak<NetworkBudget>>>>;

struct NetworkBudget {
    key: Network,
    registry: Registry,
    pool: Arc<Semaphore>,
}

impl Drop for NetworkBudget {
    fn drop(&mut self) {
        let mut clients = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        // Another request may already have installed the next generation.
        if clients
            .get(&self.key)
            .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
        {
            clients.remove(&self.key);
        }
    }
}

pub(crate) struct UpstreamBudget {
    held: [Option<OwnedSemaphorePermit>; 4],
    total: Arc<Semaphore>,
    bulk: Arc<Semaphore>,
    limit: usize,
    client: Arc<NetworkBudget>,
    prefix: Option<Arc<NetworkBudget>>,
}

impl UpstreamBudget {
    pub(crate) fn new() -> Self {
        let pools = POOLS.get_or_init(|| {
            let limits = ServerLimitsConfig::default();
            Pools::new(limits.upstream_buffer_kib().unwrap_or_default())
        });
        Self::from_pools(
            pools,
            RESPONSE_CLIENT.try_with(|ip| *ip).unwrap_or_default(),
        )
    }

    fn from_pools(pools: &Pools, ip: Option<IpAddr>) -> Self {
        let network = ip.map(crate::client_capacity::client_network);
        let (total, limit) = pools.limits;
        let prefix = match network {
            Some(IpAddr::V6(v6)) => Some(pools.network(
                Network::Prefix48(u128::from(v6) >> 80),
                limit.max(total / 4),
            )),
            _ => None,
        };
        Self {
            total: pools.total.clone(),
            bulk: pools.bulk.clone(),
            limit,
            client: pools.network(Network::Client(network), limit),
            prefix,
            held: Default::default(),
        }
    }

    pub(crate) async fn charge(&mut self, bytes: usize) -> Result<(), NativeHttp1Error> {
        let units = bytes.div_ceil(1024);
        if units > self.limit {
            return Err(NativeHttp1Error::local_overload());
        }
        let held = self.held[0]
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        if units <= held {
            return Ok(());
        }

        // Tokio's FIFO acquire_many can reserve free space for a large
        // waiter. Try the entire increment atomically from the caller's
        // perspective, dropping partial charges before any bounded backoff.
        let mut delay = Duration::from_millis(2);
        let extra = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if let Some(extra) = self.try_increment(units, held) {
                    return extra;
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(16));
            }
        })
        .await
        .map_err(|_| NativeHttp1Error::local_overload())?;
        for (slot, permit) in self.held.iter_mut().zip(extra) {
            if let Some(permit) = permit {
                match slot {
                    Some(existing) => existing.merge(permit),
                    None => *slot = Some(permit),
                }
            }
        }
        Ok(())
    }

    fn try_increment(
        &self,
        units: usize,
        held: usize,
    ) -> Option<[Option<OwnedSemaphorePermit>; 4]> {
        let count = u32::try_from(units - held).ok()?;
        let client = self
            .client
            .pool
            .clone()
            .try_acquire_many_owned(count)
            .ok()?;
        let prefix = if let Some(prefix) = &self.prefix {
            Some(prefix.pool.clone().try_acquire_many_owned(count).ok()?)
        } else {
            None
        };
        let bulk = if units > SMALL_KIB {
            // Crossing the threshold charges earlier chunks to bulk too.
            let charge = if held <= SMALL_KIB {
                u32::try_from(units).ok()?
            } else {
                count
            };
            Some(self.bulk.clone().try_acquire_many_owned(charge).ok()?)
        } else {
            None
        };
        let total = self.total.clone().try_acquire_many_owned(count).ok()?;
        Some([Some(total), Some(client), prefix, bulk])
    }

    pub(crate) fn finish(self) -> Option<NativeResponseRetention> {
        self.held[0].is_some().then(|| NativeResponseRetention {
            _resource: Arc::new(Retained::Upstream { _budget: self }),
        })
    }
}

#[tokio::test]
async fn upstream_budget_isolates_networks_and_recovers_after_last_clone() {
    let make = |ip: &'static str| {
        RESPONSE_CLIENT.scope(Some(ip.parse().unwrap()), async { UpstreamBudget::new() })
    };
    let mut budget = make("2001:db8:40::1").await;
    let network = budget.client.key;
    let clients = budget.client.registry.clone();
    let weak = Arc::downgrade(&budget.client);
    budget.charge(64 * 1024 * 1024).await.unwrap();
    let retained = budget.finish().unwrap();
    let mut other = make("2001:db8:41::1").await;
    other.charge(1).await.unwrap();
    let mut peer = make("2001:db8:40::2").await;
    assert!(peer.charge(1).await.unwrap_err().is_local_overload());
    drop(retained);
    peer.charge(1).await.unwrap();
    drop(peer);
    assert!(weak.upgrade().is_none());
    assert!(!clients.lock().unwrap().contains_key(&network));
}

#[tokio::test]
async fn upstream_budget_charges_incrementally_and_retains_until_last_copy() {
    let pool = Arc::new(Semaphore::new(2));
    let mut budget = UpstreamBudget {
        total: pool.clone(),
        ..UpstreamBudget::new()
    };
    budget.charge(1).await.unwrap();
    budget.charge(1024).await.unwrap();
    assert_eq!(pool.available_permits(), 1);
    budget.charge(1025).await.unwrap();
    assert!(budget.charge(2049).await.unwrap_err().is_local_overload());
    let first = budget.finish().unwrap();
    let last = first.clone();
    drop(first);
    assert_eq!(pool.available_permits(), 0);
    drop(last);
    assert_eq!(pool.available_permits(), 2);
}

#[tokio::test]
async fn configured_limits_are_shared_and_larger_objects_fit() {
    let limits = ServerLimitsConfig {
        upstream_buffer_per_client_bytes: fluxheim_config::ByteSize::from_bytes(128 * 1024 * 1024),
        ..Default::default()
    };
    let cell = OnceLock::new();
    assert!(Pools::install(&cell, &limits));
    let pools = cell.get().unwrap();
    let mut budget = UpstreamBudget::from_pools(pools, None);
    budget.charge(96 * 1024 * 1024).await.unwrap();
    assert!(Pools::install(&cell, &limits));
    assert!(!Pools::install(&cell, &ServerLimitsConfig::default()));
    assert_eq!(pools.total.available_permits(), (512 - 96) * 1024);
    assert!(budget.charge(128 * 1024 * 1024 + 1).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn ipv6_prefix_shares_capacity_across_client_networks() {
    let pools = Pools::new((1024, 128));
    let make = |ip: &str| UpstreamBudget::from_pools(&pools, Some(ip.parse().unwrap()));
    let mut one = make("2001:db8:1:1::1");
    let mut two = make("2001:db8:1:2::1");
    let mut three = make("2001:db8:1:3::1");
    let mut other = make("2001:db8:2:1::1");
    one.charge(128 * 1024).await.unwrap();
    two.charge(128 * 1024).await.unwrap();
    assert!(three.charge(1).await.unwrap_err().is_local_overload());
    other.charge(1).await.unwrap();
    drop(one);
    three.charge(1).await.unwrap();
    drop((two, three, other));
    assert!(pools.networks.lock().unwrap().is_empty());
    assert_eq!(pools.total.available_permits(), 1024);
}

#[tokio::test(start_paused = true)]
async fn oversized_waiters_leave_free_bulk_capacity_for_medium_responses() {
    const MIB: usize = 1024 * 1024;
    let pools = Pools::new((512 * 1024, 64 * 1024));
    let make = |id| UpstreamBudget::from_pools(&pools, Some(IpAddr::from([192, 0, 2, id])));
    let mut held = Vec::new();
    for id in 1..=7 {
        let mut budget = make(id);
        budget.charge(64 * MIB).await.unwrap();
        held.push(budget);
    }
    let mut waiters = Vec::new();
    for id in 8..=11 {
        let mut budget = make(id);
        waiters.push(tokio::spawn(async move {
            budget.charge(40 * MIB).await?;
            Ok::<_, NativeHttp1Error>(budget)
        }));
    }
    tokio::task::yield_now().await;
    assert_eq!(pools.bulk.available_permits(), 32 * 1024);
    let start = tokio::time::Instant::now();
    for id in 12..=31 {
        let mut budget = make(id);
        budget.charge(100 * 1024).await.unwrap();
        held.push(budget);
    }
    assert_eq!(start.elapsed(), Duration::ZERO);
    // Releasing one large response lets exactly two waiters finish.
    held.remove(0);
    let mut admitted = Vec::new();
    for waiter in waiters {
        match waiter.await.unwrap() {
            Ok(budget) => admitted.push(budget),
            Err(error) => assert!(error.is_local_overload()),
        }
    }
    assert_eq!(admitted.len(), 2);
    drop((held, admitted));
    assert_eq!(pools.total.available_permits(), 512 * 1024);
    assert_eq!(pools.bulk.available_permits(), 480 * 1024);
}

#[tokio::test(start_paused = true)]
async fn bulk_growth_preserves_small_response_capacity() {
    let pools = Pools::new((1024, 512));
    let make = |ip: &str| UpstreamBudget::from_pools(&pools, Some(ip.parse().unwrap()));
    let mut one = make("192.0.2.1");
    let mut two = make("192.0.2.2");
    let mut small = make("192.0.2.3");
    one.charge(64 * 1024).await.unwrap();
    one.charge(512 * 1024).await.unwrap();
    two.charge(448 * 1024).await.unwrap();
    assert_eq!(pools.bulk.available_permits(), 0);
    assert!(
        two.charge(449 * 1024)
            .await
            .unwrap_err()
            .is_local_overload()
    );
    small.charge(64 * 1024).await.unwrap();
    assert_eq!(pools.total.available_permits(), 0);
    drop((one, two, small));
    assert_eq!(pools.bulk.available_permits(), 960);
    assert_eq!(pools.total.available_permits(), 1024);
}
