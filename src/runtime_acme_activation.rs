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
    activation: Arc<Mutex<()>>,
}

impl ActivationMonitor {
    pub(in crate::runtime) fn service(&self) -> fluxheim_runtime::FluxBackgroundService<Self> {
        let spec = fluxheim_runtime::BackgroundTaskSpec::new(
            "ACME activation",
            fluxheim_runtime::BackgroundTaskKind::CertificateReload,
        )
        .critical(true);
        fluxheim_runtime::FluxBackgroundService::from_spec(spec, self.clone())
    }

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
            activation: Arc::new(Mutex::new(())),
            paths,
        })
    }

    // Serialize the actual resolver replacements, not the generation reads.
    fn activate(&self) -> ReloadResult {
        let _guard = self
            .activation
            .lock()
            .map_err(|_| "certificate reload poisoned")?;
        self.reloader.reload()?;
        Ok(true)
    }

    pub(super) fn reload_blocking(&self, explicit: bool) -> ReloadResult {
        if explicit {
            // Manual installs need no marker. Leave automatic acknowledgements
            // to the monitor, even if this means an extra reload on the next scan.
            return self.activate();
        }
        let mut loaded = self
            .loaded
            .try_lock()
            .map_err(|_| "certificate reload busy")?;
        let mut observed = loaded.clone();
        let mut unreadable = false;
        for (path, generation) in self.paths.iter().zip(&mut observed) {
            match fluxheim_acme::certificate_reload_generation_blocking(path) {
                Ok(value) => *generation = value,
                Err(_) => unreadable = true,
            }
        }
        if unreadable {
            log::warn!("ACME activation marker unreadable; will retry on next scan");
        }
        let changed = observed
            .iter()
            .zip(loaded.iter())
            .any(|(new, old)| new.is_some() && new != old);
        if !changed {
            if unreadable {
                return Err("ACME activation scan incomplete".into());
            }
            return Ok(false);
        }
        self.activate()?;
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

#[cfg(all(test, feature = "tls-rustls", not(feature = "tls-openssl")))]
#[path = "runtime_acme_activation_tests.rs"]
mod activation_tests;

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
                Err(error) => {
                    events::reload_outcome(false);
                    #[cfg(feature = "metrics")]
                    crate::metrics::record_acme_event("reload_failed");
                    log::error!("ACME certificate activation failed; will retry: {error}");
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
