use std::error::Error;
use std::time::Duration;

pub(super) struct NativeRuntimeTasks {
    proxy: Option<fluxheim_server::NativeHttp1ProxyRuntimeHandle>,
    admin: super::runtime_admin::NativeAdminListenerTasks,
    background: Vec<fluxheim_runtime::NativeBackgroundJoinHandle>,
    watchdog: Option<fluxheim_runtime::NativeBackgroundJoinHandle>,
}

impl NativeRuntimeTasks {
    pub(super) fn new(
        proxy: Option<fluxheim_server::NativeHttp1ProxyRuntimeHandle>,
        admin: super::runtime_admin::NativeAdminListenerTasks,
        background: Vec<fluxheim_runtime::NativeBackgroundJoinHandle>,
        watchdog: fluxheim_runtime::NativeBackgroundJoinHandle,
    ) -> Self {
        Self {
            proxy,
            admin,
            background,
            watchdog: Some(watchdog),
        }
    }

    pub(super) async fn drain(
        &mut self,
        timeout: Duration,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let result = tokio::time::timeout(timeout, self.join()).await;
        match result {
            Ok(result) => result?,
            Err(_) => {
                self.abort_all();
                log::warn!(
                    target: "fluxheim::native_runtime",
                    "native runtime graceful drain timed out after {}s; remaining work aborted",
                    timeout.as_secs()
                );
            }
        }
        Ok(())
    }

    fn abort_all(&mut self) {
        if let Some(proxy) = &self.proxy {
            proxy.abort_all();
        }
        self.admin.abort_all();
        for handle in &self.background {
            handle.abort();
        }
        if let Some(watchdog) = &self.watchdog {
            watchdog.abort();
        }
    }

    async fn join(&mut self) -> Result<(), Box<dyn Error + Send + Sync>> {
        if let Some(proxy) = self.proxy.take() {
            for result in proxy.join().await {
                result?;
            }
        }
        self.admin.join().await?;
        while let Some(handle) = self.background.pop() {
            handle.join().await?;
        }
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.join().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn drain_waits_for_critical_cleanup_and_aborts_stalled_tasks_at_deadline() {
        use fluxheim_runtime::{BackgroundTaskKind, BackgroundTaskSpawner, BackgroundTaskSpec};
        for stalled in [false, true] {
            let supervisor = fluxheim_runtime::NativeBackgroundSupervisor::new();
            let mut shutdown = supervisor.shutdown_view();
            let (done, finished) = tokio::sync::oneshot::channel();
            let task = supervisor.spawn_background(
                BackgroundTaskSpec::new("critical", BackgroundTaskKind::CertificateReload)
                    .critical(true),
                async move {
                    shutdown.wait_for_shutdown().await;
                    if stalled {
                        std::future::pending::<()>().await;
                    }
                    tokio::task::yield_now().await;
                    done.send(()).unwrap();
                },
            );
            let watchdog = supervisor.spawn_critical_watchdog([task.try_into().unwrap()]);
            let admin = super::super::runtime_admin::NativeAdminListenerTasks::new();
            let mut tasks = NativeRuntimeTasks::new(None, admin, Vec::new(), watchdog);
            assert!(supervisor.shutdown());
            let deadline = if stalled {
                Duration::from_millis(10)
            } else {
                Duration::from_secs(2)
            };
            tasks.drain(deadline).await.unwrap();
            let result = tokio::time::timeout(Duration::from_secs(2), finished)
                .await
                .unwrap();
            assert_eq!(result.is_err(), stalled);
            assert!(supervisor.critical_failure().is_none());
        }
    }

    #[tokio::test]
    async fn drain_timeout_aborts_outstanding_listener_tasks() {
        let dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = dropped.clone();
        let mut admin = super::super::runtime_admin::NativeAdminListenerTasks::new();
        admin.spawn(async move {
            let _dropped = Dropped(task_dropped);
            std::future::pending::<()>().await;
            Ok(())
        });
        let supervisor = fluxheim_runtime::NativeBackgroundSupervisor::new();
        let watchdog = supervisor.spawn_critical_watchdog(Vec::new());
        let mut tasks = NativeRuntimeTasks::new(None, admin, Vec::new(), watchdog);

        tasks.drain(Duration::from_millis(10)).await.unwrap();
        tokio::task::yield_now().await;

        assert!(dropped.load(Ordering::Acquire));
    }
}
