use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

use fluxheim_config::ServerProcessConfig;

// Listener clones and concurrent generations in this process must share the
// same counters. Never replace live budgets when a second runtime binds.
static PROCESS: OnceLock<ProcessCapacity> = OnceLock::new();

pub(crate) struct ProcessCapacity {
    pub(crate) grpc: Capacity,
    #[cfg(feature = "php-fpm")]
    pub(crate) uploads: Capacity,
}

impl ProcessCapacity {
    fn new(process: &ServerProcessConfig) -> Self {
        Self {
            grpc: Capacity::new(process.max_grpc_streams, 16),
            #[cfg(feature = "php-fpm")]
            uploads: Capacity::new(process.max_php_uploads, 4),
        }
    }

    fn install(cell: &OnceLock<Self>, process: &ServerProcessConfig) -> bool {
        if process.validate_native_settings().is_err() {
            return false;
        }
        let current = cell.get_or_init(|| Self::new(process));
        #[cfg(feature = "php-fpm")]
        if current.uploads.total != process.max_php_uploads {
            return false;
        }
        current.grpc.total == process.max_grpc_streams
    }
}

pub(crate) fn configure(process: &ServerProcessConfig) -> bool {
    ProcessCapacity::install(&PROCESS, process)
}

pub(crate) fn process() -> &'static ProcessCapacity {
    PROCESS.get_or_init(|| ProcessCapacity::new(&ServerProcessConfig::default()))
}

pub(crate) fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        v4 => v4,
    }
}

/// One entry per active client, never per historical client. The global
/// counter and the client counter are changed together, without waiting on I/O.
pub(crate) struct Capacity {
    total: usize,
    per_client: usize,
    state: Arc<Mutex<Active>>,
}

#[derive(Default)]
struct Active {
    total: usize,
    clients: HashMap<Bucket, usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Bucket {
    Pending(IpAddr),
    TrustedProxy(IpAddr),
    Client(Option<IpAddr>),
}

#[derive(Debug)]
pub(crate) enum CapacityRejection {
    Total(usize),
    Client(usize),
    TrustedProxy(usize),
    Pending(usize),
    Unavailable,
}

impl std::fmt::Display for CapacityRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (scope, limit) = match self {
            Self::Total(limit) => ("listener", limit),
            Self::Client(limit) => ("client", limit),
            Self::TrustedProxy(limit) => ("trusted-proxy", limit),
            Self::Pending(limit) => ("pending-proxy-preamble", limit),
            Self::Unavailable => return f.write_str("capacity accounting unavailable"),
        };
        write!(f, "scope={scope}; limit={limit}")
    }
}

pub(crate) struct Slot {
    state: Arc<Mutex<Active>>,
    client: Bucket,
    per_client: usize,
}

impl Capacity {
    pub(crate) fn new(total: usize, per_client: usize) -> Self {
        Self {
            total,
            per_client,
            state: Arc::default(),
        }
    }

    pub(crate) fn acquire(&self, ip: Option<IpAddr>) -> Option<Slot> {
        self.acquire_bucket(Bucket::Client(ip.map(client_network)), self.per_client)
            .ok()
    }

    pub(crate) fn admit_socket(
        &self,
        peer: IpAddr,
        policy: &crate::ProxyProtocolPolicy,
    ) -> Result<Slot, CapacityRejection> {
        use crate::ProxyProtocolPolicy;
        match policy {
            ProxyProtocolPolicy::V1 { .. } | ProxyProtocolPolicy::V2 { .. } => self.pending(peer),
            ProxyProtocolPolicy::HeaderOnly {
                trusted_sources,
                max_connections_per_trusted_proxy,
            } if trusted_sources.iter().any(|source| source.contains(peer)) => {
                // Each trusted balancer owns its allowance, even on a shared IPv6 subnet.
                self.acquire_bucket(
                    Bucket::TrustedProxy(peer.to_canonical()),
                    *max_connections_per_trusted_proxy,
                )
            }
            _ => self.acquire_bucket(Bucket::Client(Some(client_network(peer))), self.per_client),
        }
    }

    fn pending(&self, peer: IpAddr) -> Result<Slot, CapacityRejection> {
        self.acquire_bucket(Bucket::Pending(client_network(peer)), self.per_client)
    }

    fn acquire_bucket(&self, client: Bucket, limit: usize) -> Result<Slot, CapacityRejection> {
        let mut active = self
            .state
            .lock()
            .map_err(|_| CapacityRejection::Unavailable)?;
        if active.total >= self.total {
            return Err(CapacityRejection::Total(self.total));
        }
        let count = active.clients.get(&client).copied().unwrap_or_default();
        if count >= limit {
            return Err(match client {
                Bucket::Client(_) => CapacityRejection::Client(limit),
                Bucket::TrustedProxy(_) => CapacityRejection::TrustedProxy(limit),
                Bucket::Pending(_) => CapacityRejection::Pending(limit),
            });
        }
        if count == 0 {
            active
                .clients
                .try_reserve(1)
                .map_err(|_| CapacityRejection::Unavailable)?;
        }
        active.clients.insert(client, count + 1);
        active.total += 1;
        Ok(Slot {
            state: self.state.clone(),
            client,
            per_client: self.per_client,
        })
    }
}

impl Active {
    fn release(&mut self, bucket: Bucket) {
        if let Some(n) = self.clients.get_mut(&bucket) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.clients.remove(&bucket);
            }
        }
    }
}

impl Slot {
    // Transfer only the network charge, never relinquish the listener slot.
    pub(crate) fn verify(
        &mut self,
        source: Option<std::net::SocketAddr>,
    ) -> Result<(), CapacityRejection> {
        let Bucket::Pending(peer) = self.client else {
            return Err(CapacityRejection::Unavailable);
        };
        let client = Bucket::Client(Some(source.map_or(peer, |addr| client_network(addr.ip()))));
        let mut active = self
            .state
            .lock()
            .map_err(|_| CapacityRejection::Unavailable)?;
        let count = active.clients.get(&client).copied().unwrap_or_default();
        if count >= self.per_client {
            return Err(CapacityRejection::Client(self.per_client));
        }
        if count == 0 {
            active
                .clients
                .try_reserve(1)
                .map_err(|_| CapacityRejection::Unavailable)?;
        }
        active.release(self.client);
        active.clients.insert(client, count + 1);
        self.client = client;
        Ok(())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut active) = self.state.lock() {
            active.release(self.client);
            active.total = active.total.saturating_sub(1);
        }
    }
}

#[test]
fn header_only_proxy_budgets_are_scoped_by_peer_and_share_the_listener_cap() {
    let mut config = fluxheim_config::Config::default();
    config.server.trusted_proxies = vec!["192.0.2.0/24".into(), "2001:db8::1".into()];
    config.server.limits.max_connections_per_trusted_proxy = Some(2);
    let policy = crate::proxy_protocol::proxy_protocol_policy_from_config(&config).unwrap();
    assert!(!policy.enabled());
    let capacity = Capacity::new(4, 1);
    let admit = |ip: &str| capacity.admit_socket(ip.parse().unwrap(), &policy);
    let a = admit("192.0.2.1").unwrap();
    let b = admit("::ffff:192.0.2.1").unwrap();
    assert_eq!(
        admit("192.0.2.1").err().unwrap().to_string(),
        "scope=trusted-proxy; limit=2"
    );
    let c = admit("192.0.2.2").unwrap();
    let d = admit("2001:db8::2").unwrap();
    assert_eq!(
        admit("2001:db8::1").err().unwrap().to_string(),
        "scope=listener; limit=4"
    );
    drop((a, b));
    assert_eq!(
        admit("2001:db8::3").err().unwrap().to_string(),
        "scope=client; limit=1"
    );
    let e = admit("2001:db8::1").unwrap();
    let f = admit("2001:db8::1").unwrap();
    drop((c, d, e, f));
    assert!(capacity.state.lock().unwrap().clients.is_empty());
}

#[test]
fn trusted_ipv6_proxy_allowances_are_independent_within_one_subnet() {
    let mut config = fluxheim_config::Config::default();
    config.server.trusted_proxies = vec!["2001:db8::1".into(), "2001:db8::2".into()];
    config.server.limits.max_connections_per_trusted_proxy = Some(2);
    let policy = crate::proxy_protocol::proxy_protocol_policy_from_config(&config).unwrap();
    let capacity = Capacity::new(4, 1);
    let admit = |ip: &str| capacity.admit_socket(ip.parse().unwrap(), &policy);
    let first = admit("2001:db8::1").unwrap();
    let second = admit("2001:db8::1").unwrap();
    assert!(matches!(
        admit("2001:db8::1"),
        Err(CapacityRejection::TrustedProxy(2))
    ));
    let third = admit("2001:db8::2").unwrap();
    let fourth = admit("2001:db8::2").unwrap();
    assert!(matches!(
        admit("2001:db8::3"),
        Err(CapacityRejection::Total(4))
    ));
    drop(first);
    assert!(matches!(
        admit("2001:db8::2"),
        Err(CapacityRejection::TrustedProxy(2))
    ));
    assert!(admit("2001:db8::1").is_ok());
    drop((second, third, fourth));
    assert!(capacity.state.lock().unwrap().clients.is_empty());
}

#[test]
fn proxy_transfer_preserves_global_limit_and_separates_verified_clients() {
    let capacity = Capacity::new(2, 1);
    let proxy = "192.0.2.1".parse().unwrap();
    let mut first = capacity.pending(proxy).unwrap();
    assert_eq!(
        capacity.pending(proxy).err().unwrap().to_string(),
        "scope=pending-proxy-preamble; limit=1"
    );
    first
        .verify(Some("[2001:db8::1]:80".parse().unwrap()))
        .unwrap();
    let mut second = capacity.pending(proxy).unwrap();
    assert!(matches!(
        second.verify(Some("[2001:db8::2]:80".parse().unwrap())),
        Err(CapacityRejection::Client(1))
    ));
    assert!(capacity.acquire(None).is_none());
    drop(second);
    let mut second = capacity.pending(proxy).unwrap();
    second
        .verify(Some("192.0.2.2:80".parse().unwrap()))
        .unwrap();
    assert!(matches!(
        capacity.pending(proxy),
        Err(CapacityRejection::Total(2))
    ));
    drop((first, second));
    let mut unknown = capacity.pending(proxy).unwrap();
    unknown.verify(None).unwrap();
    assert!(capacity.acquire(Some(proxy)).is_none());
    drop(unknown);
    assert!(capacity.state.lock().unwrap().clients.is_empty());
}

#[test]
fn configured_process_limits_are_shared_and_never_reinitialized() {
    static TEST: OnceLock<ProcessCapacity> = OnceLock::new();
    let mut cfg = ServerProcessConfig {
        max_grpc_streams: 0,
        max_php_uploads: 1,
        ..Default::default()
    };
    assert!(!ProcessCapacity::install(&TEST, &cfg));
    assert!(TEST.get().is_none());
    cfg.max_grpc_streams = 1;
    assert!(ProcessCapacity::install(&TEST, &cfg));
    let current = TEST.get().unwrap();
    let call = current.grpc.acquire(None).unwrap();
    assert!(ProcessCapacity::install(&TEST, &cfg));
    assert!(
        current
            .grpc
            .acquire(Some("192.0.2.1".parse().unwrap()))
            .is_none()
    );
    #[cfg(feature = "php-fpm")]
    {
        let upload = current.uploads.acquire(None).unwrap();
        assert!(
            current
                .uploads
                .acquire(Some("192.0.2.2".parse().unwrap()))
                .is_none()
        );
        cfg.max_php_uploads = 2;
        assert!(!ProcessCapacity::install(&TEST, &cfg));
        cfg.max_php_uploads = 1;
        drop(upload);
        assert!(current.uploads.acquire(None).is_some());
    }
    cfg.max_grpc_streams = 2;
    assert!(!ProcessCapacity::install(&TEST, &cfg));
    drop(call);
    assert!(current.grpc.acquire(None).is_some());
}

#[test]
fn global_and_client_limits_release_on_drop() {
    static TEST: std::sync::LazyLock<Capacity> = std::sync::LazyLock::new(|| Capacity::new(3, 2));
    let a = Some("2001:db8::1".parse().unwrap());
    let first = TEST.acquire(a).unwrap();
    let second = TEST.acquire(a).unwrap();
    assert!(TEST.acquire(Some("2001:db8::2".parse().unwrap())).is_none());
    let third = TEST.acquire(None).unwrap();
    assert!(TEST.acquire(Some("192.0.2.1".parse().unwrap())).is_none());
    drop(first);
    assert!(TEST.acquire(a).is_some());
    drop((second, third));
    assert!(TEST.state.lock().unwrap().clients.is_empty());
}
