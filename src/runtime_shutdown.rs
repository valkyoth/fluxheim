use std::time::Duration;

const DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS: u64 = 30;

pub(super) fn check_critical_failure(
    supervisor: &fluxheim_runtime::NativeBackgroundSupervisor,
) -> std::io::Result<()> {
    if let Some(exit) = supervisor.critical_failure() {
        return Err(std::io::Error::other(format!(
            "critical background task {:?} exited unexpectedly: {:?}",
            exit.name, exit.outcome
        )));
    }
    Ok(())
}

/// A critical failure interrupts the signal or handoff wait without a grace period.
pub(super) async fn wait_for_stop(
    supervisor: &fluxheim_runtime::NativeBackgroundSupervisor,
    stop: impl Future<Output = bool>,
) -> bool {
    let mut shutdown = supervisor.shutdown_view();
    tokio::select! {
        biased;
        _ = shutdown.wait_for_shutdown() => false,
        normal = stop => normal,
    }
}

pub(super) fn native_runtime_shutdown_grace(
    process: &fluxheim_server::ProcessSpec,
) -> Option<Duration> {
    process.grace_period_seconds().map(Duration::from_secs)
}

pub(super) fn native_runtime_shutdown_timeout(process: &fluxheim_server::ProcessSpec) -> Duration {
    Duration::from_secs(
        process
            .graceful_shutdown_timeout_seconds()
            .unwrap_or(DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS),
    )
}

pub(super) async fn wait_native_runtime_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate = signal(SignalKind::terminate()).ok();
        let mut quit = signal(SignalKind::quit()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(signal) = &mut terminate {
                    let _ = signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(signal) = &mut quit {
                    let _ = signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c};

        let mut interrupt = ctrl_c().map_or_else(
            |error| {
                log::warn!("failed to register Windows CTRL_C shutdown handler: {error}");
                None
            },
            Some,
        );
        let mut terminate = ctrl_break().map_or_else(
            |error| {
                log::warn!("failed to register Windows CTRL_BREAK shutdown handler: {error}");
                None
            },
            Some,
        );
        tokio::select! {
            _ = async {
                if let Some(signal) = &mut interrupt {
                    let _ = signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(signal) = &mut terminate {
                    let _ = signal.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxheim_runtime::{BackgroundTaskKind, BackgroundTaskSpec, NativeBackgroundSupervisor};

    struct StopsAfterReadiness;

    #[async_trait::async_trait]
    impl fluxheim_runtime::FluxBackgroundTask for StopsAfterReadiness {
        async fn start(
            &self,
            _: fluxheim_runtime::FluxShutdown,
            mut ready: fluxheim_runtime::FluxBackgroundReady,
        ) {
            ready.notify_ready();
        }
    }

    #[tokio::test]
    async fn critical_service_interrupts_signal_wait_and_returns_failure() {
        let supervisor = NativeBackgroundSupervisor::new();
        let spec =
            BackgroundTaskSpec::new("reload", BackgroundTaskKind::CertificateReload).critical(true);
        let service = crate::background::background_service_for_spec(spec, StopsAfterReadiness);
        let task = supervisor.spawn_service(service.into_native());
        let normal = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_stop(&supervisor, std::future::pending()),
        )
        .await
        .unwrap();
        assert!(!normal);
        let error = check_critical_failure(&supervisor).unwrap_err().to_string();
        assert!(error.contains("reload") && error.contains("Returned"));
        task.join().await.unwrap();
    }

    #[tokio::test]
    async fn normal_stop_preserves_grace_without_reporting_failure() {
        let supervisor = NativeBackgroundSupervisor::new();
        assert!(wait_for_stop(&supervisor, async { true }).await);
        assert!(supervisor.shutdown());
        check_critical_failure(&supervisor).unwrap();
    }
}
