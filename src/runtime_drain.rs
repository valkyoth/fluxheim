use std::error::Error;
use std::time::Duration;

type DrainError = Box<dyn Error + Send + Sync>;

pub(super) struct NativeRuntimeTasks {
    proxy: Option<fluxheim_server::NativeHttp1ProxyRuntimeHandle>,
    admin: super::runtime_admin::NativeAdminListenerTasks,
    background: Vec<fluxheim_runtime::NativeBackgroundJoinHandle>,
    watchdog: fluxheim_runtime::NativeBackgroundJoinHandle,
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
            watchdog,
        }
    }

    pub(super) async fn drain(
        &mut self,
        timeout: Duration,
        fail_on_timeout: bool,
    ) -> Result<(), DrainError> {
        // Keep observed failures even if the deadline cancels a later join.
        let mut first_error = None;
        if tokio::time::timeout(timeout, self.join(&mut first_error))
            .await
            .is_err()
        {
            self.abort_all();
            log::warn!(
                target: "fluxheim::native_runtime",
                "native runtime graceful drain timed out after {}s; remaining work aborted",
                timeout.as_secs()
            );
            if fail_on_timeout {
                first_error.get_or_insert_with(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "native runtime graceful drain timed out",
                    )
                    .into()
                });
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn abort_all(&mut self) {
        if let Some(proxy) = &self.proxy {
            proxy.abort_all();
        }
        self.admin.abort_all();
        for handle in &self.background {
            handle.abort();
        }
        self.watchdog.abort_collected_tasks();
        self.watchdog.abort();
    }

    async fn join(&mut self, first_error: &mut Option<DrainError>) {
        if let Some(proxy) = self.proxy.take() {
            proxy
                .join_each(|result| {
                    if let Err(error) = result {
                        first_error.get_or_insert_with(|| error.into());
                    }
                })
                .await;
        }
        while let Some(result) = self.admin.join_next().await {
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        while let Some(handle) = self.background.pop() {
            if let Err(error) = handle.join().await {
                first_error.get_or_insert_with(|| error.into());
            }
        }
        if let Err(error) = self.watchdog.wait().await {
            first_error.get_or_insert_with(|| error.into());
        }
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
            tasks.drain(deadline, false).await.unwrap();
            let result = tokio::time::timeout(Duration::from_secs(2), finished)
                .await
                .unwrap();
            assert_eq!(result.is_err(), stalled);
            assert!(supervisor.critical_failure().is_none());
        }
    }

    #[tokio::test]
    async fn listener_failure_does_not_skip_other_cleanup_or_get_lost_at_timeout() {
        use fluxheim_runtime::{BackgroundTaskKind, BackgroundTaskSpawner, BackgroundTaskSpec};
        for stalled in [false, true] {
            let supervisor = fluxheim_runtime::NativeBackgroundSupervisor::new();
            let mut admin = super::super::runtime_admin::NativeAdminListenerTasks::new();
            let (failed, failure_ready) = tokio::sync::oneshot::channel();
            admin.spawn(async move {
                failed.send(()).unwrap();
                Err(std::io::Error::other("first listener failed").into())
            });
            failure_ready.await.unwrap();
            let (release, wait) = tokio::sync::oneshot::channel();
            let (done, mut completed) = tokio::sync::oneshot::channel();
            admin.spawn(async move {
                wait.await.unwrap();
                done.send(()).unwrap();
                Err(std::io::Error::other("second listener failed").into())
            });
            let (finish, mut finished) = tokio::sync::oneshot::channel();
            let mut shutdown = supervisor.shutdown_view();
            let critical = supervisor.spawn_background(
                BackgroundTaskSpec::new("reload", BackgroundTaskKind::CertificateReload)
                    .critical(true),
                async move {
                    shutdown.wait_for_shutdown().await;
                    if stalled {
                        std::future::pending::<()>().await;
                    }
                    finish.send(()).unwrap();
                },
            );
            let watchdog = supervisor.spawn_critical_watchdog([critical.try_into().unwrap()]);
            let mut tasks = NativeRuntimeTasks::new(None, admin, Vec::new(), watchdog);
            assert!(supervisor.shutdown());
            let deadline = if stalled {
                Duration::from_millis(50)
            } else {
                Duration::from_secs(2)
            };
            let drain = tasks.drain(deadline, true);
            tokio::pin!(drain);
            assert!(futures::poll!(drain.as_mut()).is_pending());
            release.send(()).unwrap();
            let error = drain.await.unwrap_err();
            assert!(error.to_string().contains("first listener failed"));
            completed.try_recv().unwrap();
            if stalled {
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), finished)
                        .await
                        .unwrap()
                        .is_err()
                );
            } else {
                finished.try_recv().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn cancelled_background_task_does_not_skip_critical_cleanup() {
        use fluxheim_runtime::{BackgroundTaskKind, BackgroundTaskSpawner, BackgroundTaskSpec};
        let supervisor = fluxheim_runtime::NativeBackgroundSupervisor::new();
        let (held, dropped) = tokio::sync::oneshot::channel::<()>();
        let cancelled = supervisor.spawn_background(
            BackgroundTaskSpec::new("metrics", BackgroundTaskKind::CacheMetrics),
            async move {
                let _held = held;
                std::future::pending::<()>().await;
            },
        );
        cancelled.abort();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), dropped)
                .await
                .unwrap()
                .is_err()
        );
        let (release, wait) = tokio::sync::oneshot::channel();
        let (done, mut finished) = tokio::sync::oneshot::channel();
        let critical = supervisor.spawn_background(
            BackgroundTaskSpec::new("reload", BackgroundTaskKind::CertificateReload).critical(true),
            async move {
                wait.await.unwrap();
                done.send(()).unwrap();
            },
        );
        let watchdog = supervisor.spawn_critical_watchdog([critical.try_into().unwrap()]);
        let admin = super::super::runtime_admin::NativeAdminListenerTasks::new();
        let mut tasks = NativeRuntimeTasks::new(None, admin, vec![cancelled], watchdog);
        assert!(supervisor.shutdown());
        let drain = tasks.drain(Duration::from_secs(2), false);
        tokio::pin!(drain);
        assert!(futures::poll!(drain.as_mut()).is_pending());
        release.send(()).unwrap();
        let error = drain.await.unwrap_err();
        assert!(
            error
                .downcast_ref::<tokio::task::JoinError>()
                .unwrap()
                .is_cancelled()
        );
        finished.try_recv().unwrap();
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

        let error = tasks
            .drain(Duration::from_millis(10), true)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
        tokio::task::yield_now().await;

        assert!(dropped.load(Ordering::Acquire));
    }
}
