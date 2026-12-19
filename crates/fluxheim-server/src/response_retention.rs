use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::native_http1_route_limits::NativeConcurrencyPermit;

const STATIC_RESPONSE_BUDGET_UNIT_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_STATIC_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
const STATIC_RESPONSE_ADMISSION_WAIT: Duration = Duration::from_millis(250);

static UPSTREAM_KIB: OnceLock<Arc<Semaphore>> = OnceLock::new();

const CLIENT_KIB: usize = 64 * 1024;
type Network = Option<std::net::IpAddr>;
type Clients = std::collections::HashMap<Network, std::sync::Weak<ClientBudget>>;
static CLIENTS: std::sync::LazyLock<std::sync::Mutex<Clients>> =
    std::sync::LazyLock::new(Default::default);

tokio::task_local! {
    pub(crate) static RESPONSE_CLIENT: Network;
}

struct ClientBudget {
    network: Network,
    pool: Arc<Semaphore>,
}

impl ClientBudget {
    fn get(network: Network) -> Arc<Self> {
        let mut clients = CLIENTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(client) = clients.get(&network).and_then(std::sync::Weak::upgrade) {
            return client;
        }
        let client = Arc::new(Self {
            network,
            pool: Arc::new(Semaphore::new(CLIENT_KIB)),
        });
        clients.insert(network, Arc::downgrade(&client));
        client
    }
}

impl Drop for ClientBudget {
    fn drop(&mut self) {
        let mut clients = CLIENTS.lock().unwrap_or_else(|e| e.into_inner());
        // Another request may already have installed the next generation.
        if clients
            .get(&self.network)
            .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self))
        {
            clients.remove(&self.network);
        }
    }
}

#[derive(Debug)]
struct LocalOverload;
impl fmt::Display for LocalOverload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("upstream response buffer at capacity")
    }
}
impl std::error::Error for LocalOverload {}

impl crate::NativeHttp1Error {
    pub(crate) fn local_overload() -> Self {
        Self::Io(std::io::Error::other(LocalOverload))
    }

    pub(crate) fn is_local_overload(&self) -> bool {
        matches!(self, Self::Io(e) if e.get_ref().is_some_and(|source| source.is::<LocalOverload>()))
    }
}

pub(crate) struct UpstreamBudget {
    pool: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
    client_permit: Option<OwnedSemaphorePermit>,
    client: Arc<ClientBudget>,
}

impl UpstreamBudget {
    pub(crate) fn new() -> Self {
        let network = RESPONSE_CLIENT
            .try_with(|ip| *ip)
            .unwrap_or_default()
            .map(crate::client_capacity::client_network);
        Self {
            pool: UPSTREAM_KIB
                .get_or_init(|| Arc::new(Semaphore::new(512 * 1024)))
                .clone(),
            permit: None,
            client_permit: None,
            client: ClientBudget::get(network),
        }
    }

    pub(crate) async fn charge(&mut self, bytes: usize) -> Result<(), crate::NativeHttp1Error> {
        let held = self
            .permit
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        let units = bytes.div_ceil(1024);
        if units > CLIENT_KIB {
            return Err(crate::NativeHttp1Error::local_overload());
        }
        let additional = units.saturating_sub(held);
        if additional == 0 {
            return Ok(());
        }
        let count =
            u32::try_from(additional).map_err(|_| crate::NativeHttp1Error::local_overload())?;
        // Never hold new global capacity while waiting for the client. A
        // cancelled or timed-out pair releases both reservations together.
        let (client, global) = tokio::time::timeout(Duration::from_millis(250), async {
            let client = self.client.pool.clone().acquire_many_owned(count).await?;
            let global = self.pool.clone().acquire_many_owned(count).await?;
            Ok::<_, tokio::sync::AcquireError>((client, global))
        })
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(crate::NativeHttp1Error::local_overload)?;
        for (slot, extra) in [
            (&mut self.client_permit, client),
            (&mut self.permit, global),
        ] {
            match slot {
                Some(permit) => permit.merge(extra),
                None => *slot = Some(extra),
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Option<NativeResponseRetention> {
        self.permit.is_some().then(|| NativeResponseRetention {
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
    let network = budget.client.network;
    let weak = Arc::downgrade(&budget.client);
    budget.charge(CLIENT_KIB * 1024).await.unwrap();
    let retained = budget.finish().unwrap();
    let mut other = make("2001:db8:41::1").await;
    other.charge(1).await.unwrap();
    let mut peer = make("2001:db8:40::2").await;
    assert!(peer.charge(1).await.unwrap_err().is_local_overload());
    drop(retained);
    peer.charge(1).await.unwrap();
    drop(peer);
    assert!(weak.upgrade().is_none());
    assert!(!CLIENTS.lock().unwrap().contains_key(&network));
}

#[tokio::test]
async fn upstream_budget_charges_incrementally_and_retains_until_last_copy() {
    let pool = Arc::new(Semaphore::new(2));
    let mut budget = UpstreamBudget {
        pool: pool.clone(),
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

static STATIC_RESPONSE_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Clone)]
pub(crate) struct NativeResponseRetention {
    _resource: Arc<Retained>,
}

enum Retained {
    Upstream {
        _budget: UpstreamBudget,
    },
    Buffered {
        _permit: OwnedSemaphorePermit,
    },
    Admitted {
        _permits: Vec<NativeConcurrencyPermit>,
        _buffered: Option<NativeResponseRetention>,
    },
}

impl NativeResponseRetention {
    pub(crate) fn admitted(permits: Vec<NativeConcurrencyPermit>, buffered: Option<Self>) -> Self {
        Self {
            _resource: Arc::new(Retained::Admitted {
                _permits: permits,
                _buffered: buffered,
            }),
        }
    }
}

impl From<OwnedSemaphorePermit> for NativeResponseRetention {
    fn from(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _resource: Arc::new(Retained::Buffered { _permit: permit }),
        }
    }
}

impl fmt::Debug for NativeResponseRetention {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NativeResponseRetention")
    }
}

impl PartialEq for NativeResponseRetention {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for NativeResponseRetention {}

pub(crate) async fn acquire_static_response_retention(
    bytes: usize,
) -> std::io::Result<NativeResponseRetention> {
    let slots = STATIC_RESPONSE_SLOTS
        .get_or_init(|| {
            Arc::new(Semaphore::new(
                MAX_BUFFERED_STATIC_RESPONSE_BYTES / STATIC_RESPONSE_BUDGET_UNIT_BYTES,
            ))
        })
        .clone();
    acquire_static_response_retention_from(slots, bytes).await
}

pub(crate) async fn acquire_static_response_retention_from(
    slots: Arc<Semaphore>,
    bytes: usize,
) -> std::io::Result<NativeResponseRetention> {
    let units = u32::try_from(bytes.div_ceil(STATIC_RESPONSE_BUDGET_UNIT_BYTES).max(1))
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
    tokio::time::timeout(
        STATIC_RESPONSE_ADMISSION_WAIT,
        slots.acquire_many_owned(units),
    )
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?
    .map(NativeResponseRetention::from)
    .map_err(|_| std::io::Error::other("static response admission closed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn static_response_slots_reject_overcommit_and_recover() {
        let slots = Arc::new(Semaphore::new(2));
        let first = acquire_static_response_retention_from(
            slots.clone(),
            STATIC_RESPONSE_BUDGET_UNIT_BYTES + 1,
        )
        .await
        .unwrap();
        assert_eq!(
            acquire_static_response_retention_from(slots.clone(), 1)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(first);
        assert!(
            acquire_static_response_retention_from(slots, STATIC_RESPONSE_BUDGET_UNIT_BYTES)
                .await
                .is_ok()
        );
    }
}
