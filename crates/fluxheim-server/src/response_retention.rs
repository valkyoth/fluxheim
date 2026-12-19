use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::native_http1_route_limits::NativeConcurrencyPermit;

const STATIC_RESPONSE_BUDGET_UNIT_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_STATIC_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
const STATIC_RESPONSE_ADMISSION_WAIT: Duration = Duration::from_millis(250);

#[path = "response_retention/upstream.rs"]
mod upstream;
pub(crate) use upstream::{RESPONSE_CLIENT, UpstreamBudget, configure};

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
