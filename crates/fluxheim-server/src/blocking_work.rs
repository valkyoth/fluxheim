use std::sync::{Arc, OnceLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_REQUEST_BLOCKING_WORK: usize = 256;
const MAX_NON_CRITICAL_BLOCKING_WORK: usize = 224;
#[cfg(any(test, feature = "auth-request"))]
const MAX_AUTH_BLOCKING_WORK: usize = 96;
#[cfg(any(test, feature = "wasm"))]
const MAX_WASM_BLOCKING_WORK: usize = 96;
#[cfg(any(test, feature = "wasm"))]
const MAX_WASM_PREVIEW_BLOCKING_WORK: usize = 32;
const MAX_DISK_CACHE_BLOCKING_WORK: usize = 32;
const MAX_STATIC_BLOCKING_WORK: usize = 8;
#[cfg(any(
    feature = "compression-gzip",
    feature = "compression-brotli",
    feature = "compression-zstd"
))]
const MAX_COMPRESSION_WORK: usize = 4;
#[cfg(any(test, all(feature = "traffic-mirror", not(feature = "privacy-mode"))))]
const MAX_MIRROR_BLOCKING_WORK: usize = 8;
const MAX_CRITICAL_BLOCKING_WORK: usize = 32;

static REQUEST_BLOCKING_WORK: OnceLock<NativeRequestBlockingWorkBudgets> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeBlockingWorkClass {
    #[cfg(any(test, feature = "auth-request"))]
    Auth,
    #[cfg(any(test, feature = "wasm"))]
    Wasm,
    #[cfg(any(test, feature = "wasm"))]
    WasmPreview,
    DiskCache,
    Static,
    #[cfg(any(
        feature = "compression-gzip",
        feature = "compression-brotli",
        feature = "compression-zstd"
    ))]
    Compression,
    #[cfg(any(test, all(feature = "traffic-mirror", not(feature = "privacy-mode"))))]
    Mirror,
    Critical,
}

#[derive(Debug)]
pub(crate) struct NativeRequestBlockingWorkPermit {
    _class: OwnedSemaphorePermit,
    _non_critical: Option<OwnedSemaphorePermit>,
    _total: OwnedSemaphorePermit,
}

struct NativeRequestBlockingWorkBudgets {
    total: Arc<Semaphore>,
    non_critical: Arc<Semaphore>,
    #[cfg(any(test, feature = "auth-request"))]
    auth: Arc<Semaphore>,
    #[cfg(any(test, feature = "wasm"))]
    wasm: Arc<Semaphore>,
    #[cfg(any(test, feature = "wasm"))]
    wasm_preview: Arc<Semaphore>,
    disk_cache: Arc<Semaphore>,
    static_web: Arc<Semaphore>,
    #[cfg(any(
        feature = "compression-gzip",
        feature = "compression-brotli",
        feature = "compression-zstd"
    ))]
    compression: Arc<Semaphore>,
    #[cfg(any(test, all(feature = "traffic-mirror", not(feature = "privacy-mode"))))]
    mirror: Arc<Semaphore>,
    critical: Arc<Semaphore>,
}

impl NativeRequestBlockingWorkBudgets {
    fn production() -> Self {
        Self {
            total: Arc::new(Semaphore::new(MAX_REQUEST_BLOCKING_WORK)),
            non_critical: Arc::new(Semaphore::new(MAX_NON_CRITICAL_BLOCKING_WORK)),
            #[cfg(any(test, feature = "auth-request"))]
            auth: Arc::new(Semaphore::new(MAX_AUTH_BLOCKING_WORK)),
            #[cfg(any(test, feature = "wasm"))]
            wasm: Arc::new(Semaphore::new(MAX_WASM_BLOCKING_WORK)),
            #[cfg(any(test, feature = "wasm"))]
            wasm_preview: Arc::new(Semaphore::new(MAX_WASM_PREVIEW_BLOCKING_WORK)),
            disk_cache: Arc::new(Semaphore::new(MAX_DISK_CACHE_BLOCKING_WORK)),
            static_web: Arc::new(Semaphore::new(MAX_STATIC_BLOCKING_WORK)),
            #[cfg(any(
                feature = "compression-gzip",
                feature = "compression-brotli",
                feature = "compression-zstd"
            ))]
            compression: Arc::new(Semaphore::new(MAX_COMPRESSION_WORK)),
            #[cfg(any(test, all(feature = "traffic-mirror", not(feature = "privacy-mode"))))]
            mirror: Arc::new(Semaphore::new(MAX_MIRROR_BLOCKING_WORK)),
            critical: Arc::new(Semaphore::new(MAX_CRITICAL_BLOCKING_WORK)),
        }
    }

    fn class_budget(&self, class: NativeBlockingWorkClass) -> &Arc<Semaphore> {
        match class {
            #[cfg(any(test, feature = "auth-request"))]
            NativeBlockingWorkClass::Auth => &self.auth,
            #[cfg(any(test, feature = "wasm"))]
            NativeBlockingWorkClass::Wasm => &self.wasm,
            #[cfg(any(test, feature = "wasm"))]
            NativeBlockingWorkClass::WasmPreview => &self.wasm_preview,
            NativeBlockingWorkClass::DiskCache => &self.disk_cache,
            NativeBlockingWorkClass::Static => &self.static_web,
            #[cfg(any(
                feature = "compression-gzip",
                feature = "compression-brotli",
                feature = "compression-zstd"
            ))]
            NativeBlockingWorkClass::Compression => &self.compression,
            #[cfg(any(test, all(feature = "traffic-mirror", not(feature = "privacy-mode"))))]
            NativeBlockingWorkClass::Mirror => &self.mirror,
            NativeBlockingWorkClass::Critical => &self.critical,
        }
    }

    fn try_acquire(
        &self,
        class: NativeBlockingWorkClass,
    ) -> std::io::Result<NativeRequestBlockingWorkPermit> {
        let class_permit = self
            .class_budget(class)
            .clone()
            .try_acquire_owned()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
        self.complete(class, class_permit)
    }

    async fn acquire_static(&self) -> std::io::Result<NativeRequestBlockingWorkPermit> {
        let permit = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            self.static_web.clone().acquire_owned(),
        )
        .await
        .map_err(|_| std::io::ErrorKind::WouldBlock)?
        .map_err(|_| std::io::ErrorKind::WouldBlock)?;
        self.complete(NativeBlockingWorkClass::Static, permit)
    }

    fn complete(
        &self,
        class: NativeBlockingWorkClass,
        class_permit: OwnedSemaphorePermit,
    ) -> std::io::Result<NativeRequestBlockingWorkPermit> {
        let non_critical = if class == NativeBlockingWorkClass::Critical {
            None
        } else {
            Some(
                self.non_critical
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?,
            )
        };
        let total = self
            .total
            .clone()
            .try_acquire_owned()
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
        Ok(NativeRequestBlockingWorkPermit {
            _class: class_permit,
            _non_critical: non_critical,
            _total: total,
        })
    }
}

pub(crate) async fn acquire_static_work() -> std::io::Result<NativeRequestBlockingWorkPermit> {
    REQUEST_BLOCKING_WORK
        .get_or_init(NativeRequestBlockingWorkBudgets::production)
        .acquire_static()
        .await
}

#[tokio::test]
async fn static_wait_is_bounded_and_recovers() {
    let budgets = NativeRequestBlockingWorkBudgets::production();
    let held = budgets
        .static_web
        .clone()
        .acquire_many_owned(MAX_STATIC_BLOCKING_WORK as u32)
        .await
        .unwrap();
    assert!(budgets.acquire_static().await.is_err());
    let (permit, ()) = tokio::join!(budgets.acquire_static(), async {
        tokio::task::yield_now().await;
        drop(held);
    });
    assert!(permit.is_ok());
}

pub(crate) fn try_acquire_request_blocking_work(
    class: NativeBlockingWorkClass,
) -> std::io::Result<NativeRequestBlockingWorkPermit> {
    REQUEST_BLOCKING_WORK
        .get_or_init(NativeRequestBlockingWorkBudgets::production)
        .try_acquire(class)
}

#[cfg(test)]
pub(crate) fn exhaust_disk_cache_blocking_work_for_test() -> Vec<NativeRequestBlockingWorkPermit> {
    (0..MAX_DISK_CACHE_BLOCKING_WORK)
        .map(|_| try_acquire_request_blocking_work(NativeBlockingWorkClass::DiskCache).unwrap())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_class_cannot_consume_the_shared_blocking_budget() {
        let budgets = NativeRequestBlockingWorkBudgets::production();
        let permits = (0..MAX_AUTH_BLOCKING_WORK)
            .map(|_| budgets.try_acquire(NativeBlockingWorkClass::Auth).unwrap())
            .collect::<Vec<_>>();

        assert_eq!(
            budgets
                .try_acquire(NativeBlockingWorkClass::Auth)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(budgets.try_acquire(NativeBlockingWorkClass::Wasm).is_ok());
        assert!(
            budgets
                .try_acquire(NativeBlockingWorkClass::WasmPreview)
                .is_ok()
        );
        assert!(
            budgets
                .try_acquire(NativeBlockingWorkClass::DiskCache)
                .is_ok()
        );
        assert!(budgets.try_acquire(NativeBlockingWorkClass::Static).is_ok());
        assert!(
            budgets
                .try_acquire(NativeBlockingWorkClass::Critical)
                .is_ok()
        );
        drop(permits);
    }

    #[test]
    fn non_critical_work_cannot_consume_critical_reserve() {
        let budgets = NativeRequestBlockingWorkBudgets::production();
        let mut non_critical = Vec::new();
        non_critical.extend(
            (0..MAX_AUTH_BLOCKING_WORK)
                .map(|_| budgets.try_acquire(NativeBlockingWorkClass::Auth).unwrap()),
        );
        non_critical.extend(
            (0..MAX_WASM_BLOCKING_WORK)
                .map(|_| budgets.try_acquire(NativeBlockingWorkClass::Wasm).unwrap()),
        );
        non_critical.extend((0..MAX_DISK_CACHE_BLOCKING_WORK).map(|_| {
            budgets
                .try_acquire(NativeBlockingWorkClass::DiskCache)
                .unwrap()
        }));
        assert_eq!(non_critical.len(), MAX_NON_CRITICAL_BLOCKING_WORK);
        assert!(
            budgets
                .try_acquire(NativeBlockingWorkClass::Mirror)
                .is_err()
        );

        let critical = (0..MAX_CRITICAL_BLOCKING_WORK)
            .map(|_| {
                budgets
                    .try_acquire(NativeBlockingWorkClass::Critical)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(critical.len(), MAX_CRITICAL_BLOCKING_WORK);
        assert!(
            budgets
                .try_acquire(NativeBlockingWorkClass::Critical)
                .is_err()
        );
    }

    #[test]
    fn preview_wasm_cannot_exhaust_native_wasm_blocking_work() {
        let budgets = NativeRequestBlockingWorkBudgets::production();
        let preview = (0..MAX_WASM_PREVIEW_BLOCKING_WORK)
            .map(|_| {
                budgets
                    .try_acquire(NativeBlockingWorkClass::WasmPreview)
                    .unwrap()
            })
            .collect::<Vec<_>>();

        assert!(
            budgets
                .try_acquire(NativeBlockingWorkClass::WasmPreview)
                .is_err()
        );
        assert!(budgets.try_acquire(NativeBlockingWorkClass::Wasm).is_ok());
        drop(preview);
    }
}
