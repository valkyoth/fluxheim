use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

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
    state: Mutex<Active>,
}

#[derive(Default)]
struct Active {
    total: usize,
    clients: HashMap<Option<IpAddr>, usize>,
}

pub(crate) struct Slot {
    owner: &'static Capacity,
    client: Option<IpAddr>,
}

impl Capacity {
    pub(crate) fn new(total: usize, per_client: usize) -> Self {
        Self {
            total,
            per_client,
            state: Mutex::default(),
        }
    }

    pub(crate) fn acquire(&'static self, ip: Option<IpAddr>) -> Option<Slot> {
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
            owner: self,
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut active) = self.owner.state.lock()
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
