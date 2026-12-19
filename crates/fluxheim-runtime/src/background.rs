use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownReason {
    Signal,
    Supervisor,
    Fatal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShutdownState {
    requested: bool,
    reason: Option<ShutdownReason>,
}

impl ShutdownState {
    pub const fn running() -> Self {
        Self {
            requested: false,
            reason: None,
        }
    }

    pub const fn requested(reason: ShutdownReason) -> Self {
        Self {
            requested: true,
            reason: Some(reason),
        }
    }

    pub const fn is_requested(self) -> bool {
        self.requested
    }

    pub const fn reason(self) -> Option<ShutdownReason> {
        self.reason
    }
}

pub trait ShutdownView {
    fn shutdown_state(&self) -> ShutdownState;

    fn is_shutdown_requested(&self) -> bool {
        self.shutdown_state().is_requested()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackgroundTaskKind {
    AcmeRenewal,
    CacheMetrics,
    CacheStalePurge,
    CertificateReload,
    LoadBalancerRefresh,
    MetricsExport,
    RuntimeWatchdog,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackgroundTaskSpec {
    name: &'static str,
    kind: BackgroundTaskKind,
    critical: bool,
}

impl BackgroundTaskSpec {
    pub const fn new(name: &'static str, kind: BackgroundTaskKind) -> Self {
        Self {
            name,
            kind,
            critical: false,
        }
    }

    pub const fn critical(mut self, critical: bool) -> Self {
        self.critical = critical;
        self
    }

    pub const fn name(self) -> &'static str {
        self.name
    }

    pub const fn kind(self) -> BackgroundTaskKind {
        self.kind
    }

    pub const fn is_critical(self) -> bool {
        self.critical
    }
}

pub trait BackgroundTaskSpawner {
    type JoinHandle;

    fn spawn_background<F>(&self, spec: BackgroundTaskSpec, task: F) -> Self::JoinHandle
    where
        F: Future<Output = ()> + Send + 'static;
}

#[must_use = "dropping this handle aborts the task"]
#[derive(Debug)]
pub struct NativeBackgroundJoinHandle {
    name: String,
    kind: Option<BackgroundTaskKind>,
    critical: bool,
    handle: Option<JoinHandle<()>>,
}

/// An ownership-checked handle accepted by the critical-task watchdog.
#[must_use = "dropping this handle aborts the critical task"]
#[derive(Debug)]
pub struct CriticalBackgroundJoinHandle(NativeBackgroundJoinHandle);

impl TryFrom<NativeBackgroundJoinHandle> for CriticalBackgroundJoinHandle {
    type Error = NativeBackgroundJoinHandle;

    fn try_from(handle: NativeBackgroundJoinHandle) -> Result<Self, Self::Error> {
        if handle.is_critical() {
            Ok(Self(handle))
        } else {
            Err(handle)
        }
    }
}

impl NativeBackgroundJoinHandle {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn kind(&self) -> Option<BackgroundTaskKind> {
        self.kind
    }

    pub const fn is_critical(&self) -> bool {
        self.critical
    }

    pub fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Abort the underlying task.
    ///
    /// # Warning
    ///
    /// Aborting a critical task requests supervisor shutdown even before
    /// watchdog registration. Prefer
    /// graceful shutdown through [`NativeBackgroundSupervisor::shutdown`] unless
    /// local cancellation is explicitly intended.
    pub fn abort(&self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }

    pub async fn join(mut self) -> Result<(), tokio::task::JoinError> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        AbortOnCancelJoin::new(handle).await
    }
}

impl Drop for NativeBackgroundJoinHandle {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

struct AbortOnCancelJoin {
    handle: Option<JoinHandle<()>>,
}

impl AbortOnCancelJoin {
    fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }
}

impl Future for AbortOnCancelJoin {
    type Output = Result<(), tokio::task::JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(handle) = self.handle.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let result = std::task::ready!(Pin::new(handle).poll(cx));
        self.handle.take();
        Poll::Ready(result)
    }
}

impl Drop for AbortOnCancelJoin {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

#[derive(Clone)]
pub struct NativeBackgroundSupervisor {
    inner: Arc<NativeBackgroundSupervisorInner>,
}

struct NativeBackgroundSupervisorInner {
    shutdown_tx: watch::Sender<bool>,
    critical_failure: OnceLock<CriticalTaskExit>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CriticalTaskOutcome {
    Returned,
    Panicked,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CriticalTaskExit {
    pub name: String,
    pub outcome: CriticalTaskOutcome,
}

struct CriticalExitGuard {
    supervisor: Weak<NativeBackgroundSupervisorInner>,
    name: String,
    returned: bool,
}

impl Drop for CriticalExitGuard {
    fn drop(&mut self) {
        let Some(inner) = self.supervisor.upgrade() else {
            return;
        };
        // Serialize the first failure with explicit shutdown, before waking waiters.
        inner.shutdown_tx.send_if_modified(|requested| {
            if *requested {
                return false;
            }
            let outcome = if std::thread::panicking() {
                CriticalTaskOutcome::Panicked
            } else if self.returned {
                CriticalTaskOutcome::Returned
            } else {
                CriticalTaskOutcome::Cancelled
            };
            let _ = inner.critical_failure.set(CriticalTaskExit {
                name: std::mem::take(&mut self.name),
                outcome,
            });
            *requested = true;
            true
        });
    }
}

impl Drop for NativeBackgroundSupervisorInner {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
    }
}

impl NativeBackgroundSupervisor {
    pub fn new() -> Self {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        Self {
            inner: Arc::new(NativeBackgroundSupervisorInner {
                shutdown_tx,
                critical_failure: OnceLock::new(),
            }),
        }
    }

    #[must_use = "returns false if shutdown was already in progress; true if this call initiated it"]
    pub fn shutdown(&self) -> bool {
        !self.inner.shutdown_tx.send_replace(true)
    }

    pub fn shutdown_view(&self) -> FluxShutdown {
        FluxShutdown::new(self.inner.shutdown_tx.subscribe())
    }

    /// The first unexpected critical exit. Exits during graceful shutdown are normal.
    pub fn critical_failure(&self) -> Option<&CriticalTaskExit> {
        self.inner.critical_failure.get()
    }

    fn spawn_task(
        &self,
        name: String,
        kind: Option<BackgroundTaskKind>,
        critical: bool,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> NativeBackgroundJoinHandle {
        let handle = if critical {
            // Construct before spawn so cancellation before the first poll is observed.
            let mut guard = CriticalExitGuard {
                supervisor: Arc::downgrade(&self.inner),
                name: name.clone(),
                returned: false,
            };
            tokio::spawn(async move {
                task.await;
                guard.returned = true;
                drop(guard);
            })
        } else {
            tokio::spawn(task)
        };
        NativeBackgroundJoinHandle {
            name,
            kind,
            critical,
            handle: Some(handle),
        }
    }

    pub fn spawn_service<T>(&self, service: FluxBackgroundService<T>) -> NativeBackgroundJoinHandle
    where
        T: FluxBackgroundTask,
    {
        self.spawn_service_with_ready(service, || {})
    }

    pub fn spawn_service_with_ready<T>(
        &self,
        service: FluxBackgroundService<T>,
        ready: impl FnOnce() + Send + 'static,
    ) -> NativeBackgroundJoinHandle
    where
        T: FluxBackgroundTask,
    {
        let name = service.name().to_owned();
        let kind = service.kind();
        let critical = service.is_critical();
        let task = service.task();
        let shutdown = self.shutdown_view();
        self.spawn_task(name, kind, critical, async move {
            task.start(shutdown, FluxBackgroundReady::new(ready)).await;
        })
    }

    /// Collect already-supervised critical tasks for a graceful drain.
    ///
    /// Dropping or aborting the collector aborts all remaining tasks. Each
    /// task signals its spawning supervisor independently of join order.
    pub fn spawn_critical_watchdog<I>(&self, handles: I) -> NativeBackgroundJoinHandle
    where
        I: IntoIterator<Item = CriticalBackgroundJoinHandle>,
    {
        let tasks = handles.into_iter().collect::<Vec<_>>();
        let handle = tokio::spawn(async move {
            for CriticalBackgroundJoinHandle(task) in tasks {
                let _ = task.join().await;
            }
        });

        NativeBackgroundJoinHandle {
            name: "critical-background-watchdog".to_owned(),
            kind: Some(BackgroundTaskKind::RuntimeWatchdog),
            critical: false,
            handle: Some(handle),
        }
    }
}

impl Default for NativeBackgroundSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownView for NativeBackgroundSupervisor {
    fn shutdown_state(&self) -> ShutdownState {
        if !*self.inner.shutdown_tx.borrow() {
            ShutdownState::running()
        } else if self.critical_failure().is_some() {
            ShutdownState::requested(ShutdownReason::Fatal)
        } else {
            ShutdownState::requested(ShutdownReason::Supervisor)
        }
    }
}

impl BackgroundTaskSpawner for NativeBackgroundSupervisor {
    type JoinHandle = NativeBackgroundJoinHandle;

    fn spawn_background<F>(&self, spec: BackgroundTaskSpec, task: F) -> Self::JoinHandle
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.spawn_task(
            spec.name().to_owned(),
            Some(spec.kind()),
            spec.is_critical(),
            task,
        )
    }
}

#[derive(Clone)]
pub struct FluxShutdown {
    inner: watch::Receiver<bool>,
}

impl FluxShutdown {
    pub fn new(inner: watch::Receiver<bool>) -> Self {
        Self { inner }
    }

    pub fn is_shutdown(&self) -> bool {
        *self.inner.borrow() || self.inner.has_changed().is_err()
    }

    /// Wait until shutdown is requested.
    ///
    /// This method is cancellation-safe for use inside `tokio::select!`: if a
    /// caller drops the wait future after a notification is delivered, the next
    /// call still observes the latest state before waiting again.
    pub async fn wait_for_shutdown(&mut self) -> bool {
        loop {
            if *self.inner.borrow_and_update() {
                return true;
            }
            if self.inner.changed().await.is_err() {
                return true;
            }
        }
    }

    pub async fn sleep_or_shutdown(&mut self, delay: Duration) -> bool {
        tokio::time::timeout(delay, self.wait_for_shutdown())
            .await
            .unwrap_or(false)
    }
}

pub struct FluxBackgroundReady {
    inner: Option<Box<dyn FnOnce() + Send + 'static>>,
}

impl FluxBackgroundReady {
    pub fn new(notify: impl FnOnce() + Send + 'static) -> Self {
        Self {
            inner: Some(Box::new(notify)),
        }
    }

    pub fn notify_ready(&mut self) {
        if let Some(notify) = self.inner.take() {
            notify();
        }
    }
}

#[async_trait]
pub trait FluxBackgroundTask: Send + Sync + 'static {
    async fn start(&self, shutdown: FluxShutdown, ready: FluxBackgroundReady);
}

pub struct FluxBackgroundService<T> {
    name: String,
    kind: Option<BackgroundTaskKind>,
    critical: bool,
    task: Arc<T>,
}

impl<T> FluxBackgroundService<T> {
    pub fn new(name: impl Into<String>, task: T) -> Self {
        Self {
            name: name.into(),
            kind: None,
            critical: false,
            task: Arc::new(task),
        }
    }

    pub fn from_spec(spec: BackgroundTaskSpec, task: T) -> Self {
        Self {
            name: spec.name().to_owned(),
            kind: Some(spec.kind()),
            critical: spec.is_critical(),
            task: Arc::new(task),
        }
    }

    pub fn with_kind(name: impl Into<String>, kind: BackgroundTaskKind, task: T) -> Self {
        Self {
            name: name.into(),
            kind: Some(kind),
            critical: false,
            task: Arc::new(task),
        }
    }

    pub fn task(&self) -> Arc<T> {
        self.task.clone()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kind(&self) -> Option<BackgroundTaskKind> {
        self.kind
    }

    pub fn is_critical(&self) -> bool {
        self.critical
    }

    /// Legacy runtime compatibility only. The native `NativeBackgroundSupervisor`
    /// ignores this value; remove after the native runtime cleanup is complete.
    #[deprecated(
        since = "1.6.21",
        note = "Legacy runtime compatibility only; native supervisor ignores thread count"
    )]
    pub fn threads(&self) -> Option<usize> {
        Some(1)
    }
}

pub fn background_service<T>(name: impl Into<String>, task: T) -> FluxBackgroundService<T> {
    FluxBackgroundService::new(name, task)
}

pub fn background_service_with_kind<T>(
    name: impl Into<String>,
    kind: BackgroundTaskKind,
    task: T,
) -> FluxBackgroundService<T> {
    FluxBackgroundService::with_kind(name, kind, task)
}

#[cfg(test)]
#[path = "background_tests.rs"]
mod tests;
