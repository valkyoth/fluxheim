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
    clients: HashMap<Option<IpAddr>, usize>,
}

pub(crate) struct Slot {
    state: Arc<Mutex<Active>>,
    client: Option<IpAddr>,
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
        let client = ip.map(client_network);
        let mut active = self.state.lock().ok()?;
        if active.total >= self.total {
            return None;
        }
        let count = active.clients.get(&client).copied().unwrap_or_default();
        if count >= self.per_client {
            return None;
        }
        if count == 0 {
            active.clients.try_reserve(1).ok()?;
        }
        active.clients.insert(client, count + 1);
        active.total += 1;
        Some(Slot {
            state: self.state.clone(),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut active) = self.state.lock()
            && let Some(n) = active.clients.get_mut(&self.client)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                active.clients.remove(&self.client);
            }
            active.total = active.total.saturating_sub(1);
        }
    }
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
