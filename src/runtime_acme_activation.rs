use super::{DownstreamCertificateReloader, events};
use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Generation = Option<[u8; 32]>;
type ReloadResult = Result<bool, Box<dyn Error + Send + Sync>>;

/// One acknowledgement per managed pair per live resolver. A companion and
/// multiple gateway processes may share storage, but not their TLS state.
#[derive(Clone)]
pub(in crate::runtime) struct ActivationMonitor {
    reloader: DownstreamCertificateReloader,
    paths: Arc<[fluxheim_acme::AcmeCertificatePaths]>,
    loaded: Arc<Mutex<Vec<Generation>>>,
}

impl ActivationMonitor {
    pub(in crate::runtime) fn new(
        config: &crate::config::Config,
        reloader: Option<DownstreamCertificateReloader>,
    ) -> Option<Self> {
        if !config.tls.acme.enabled || !config.tls.acme.renewal.reload_after_renewal {
            return None;
        }
        let paths: Arc<[_]> = fluxheim_acme::renewal_targets(config)
            .into_iter()
            .map(|target| target.certificate)
            .collect();
        Some(Self {
            reloader: reloader?,
            loaded: Arc::new(Mutex::new(vec![None; paths.len()])),
            paths,
        })
    }

    // Called only on blocking workers. Explicit socket reloads must also
    // work for manually installed certificates with no generation file.
    pub(super) fn reload_blocking(&self, explicit: bool) -> ReloadResult {
        let mut loaded = self
            .loaded
            .try_lock()
            .map_err(|_| "certificate reload busy")?;
        let observed = self
            .paths
            .iter()
            .map(fluxheim_acme::certificate_reload_generation_blocking)
            .collect::<std::io::Result<Vec<_>>>()?;
        let changed = observed
            .iter()
            .zip(loaded.iter())
            .any(|(new, old)| new.is_some() && new != old);
        if !explicit && !changed {
            return Ok(false);
        }
        self.reloader.reload()?;
        // Never acknowledge a generation published while reload was running.
        *loaded = observed;
        Ok(true)
    }

    pub(super) async fn reconcile(&self) -> ReloadResult {
        let monitor = self.clone();
        // Offload the entire scan and TLS reload together, not a task per pair.
        tokio::task::spawn_blocking(move || monitor.reload_blocking(false)).await?
    }
}

#[async_trait::async_trait]
impl crate::background::FluxBackgroundTask for ActivationMonitor {
    async fn start(
        &self,
        mut shutdown: crate::background::FluxShutdown,
        mut ready: crate::background::FluxBackgroundReady,
    ) {
        ready.notify_ready();
        while !shutdown.is_shutdown() {
            match self.reconcile().await {
                Ok(false) => {}
                Ok(true) => {
                    events::reload_outcome(true);
                    #[cfg(feature = "metrics")]
                    crate::metrics::record_acme_event("reload_success");
                    log::info!("downstream TLS certificates reloaded after ACME renewal");
                }
                Err(_) => {
                    events::reload_outcome(false);
                    #[cfg(feature = "metrics")]
                    crate::metrics::record_acme_event("reload_failed");
                    log::error!("ACME certificate activation failed; will retry");
                }
            }
            tokio::select! {
                stop = shutdown.sleep_or_shutdown(Duration::from_secs(30)) => {
                    if stop { break; }
                }
                () = fluxheim_acme::certificate_install_notification() => {}
            }
        }
    }
}
