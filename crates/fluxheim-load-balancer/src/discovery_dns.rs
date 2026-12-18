use super::backend::MAX_RUNTIME_BACKEND_COUNT;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fluxheim_common::{FluxError, FluxResult};

use super::backend::{FluxBackend, FluxBackendDiscovery, FluxBackendSet};
use super::discovery_http::restricted_discovery_ip;

pub(super) struct DnsUpstreamDiscovery {
    pub(super) upstreams: Arc<[String]>,
    pub(super) allow_private_backends: bool,
}

#[async_trait]
impl FluxBackendDiscovery for DnsUpstreamDiscovery {
    async fn discover_flux_backends(&self) -> FluxResult<FluxBackendSet> {
        let upstreams = self.upstreams.clone();
        let allow = self.allow_private_backends;
        resolve_with_deadline(Duration::from_secs(5), move || resolve(&upstreams, allow)).await
    }
}

fn resolve(upstreams: &[String], allow_private_backends: bool) -> FluxResult<FluxBackendSet> {
    let mut backends = FluxBackendSet::default();
    let mut remaining = MAX_RUNTIME_BACKEND_COUNT;
    for upstream in upstreams {
        let resolved = upstream
            .to_socket_addrs()
            .map_err(|error| FluxError::io("failed to resolve proxy upstream", error))?;
        for address in resolved {
            remaining = remaining.checked_sub(1).ok_or(FluxError::InvalidInput(
                "DNS discovery address limit exceeded",
            ))?;
            if !allow_private_backends && restricted_discovery_ip(address.ip()) {
                return Err(FluxError::InvalidInput(
                    "DNS discovery resolved a private, loopback, link-local, multicast, reserved, or documentation IP address without proxy.upstream_dns_allow_private_backends",
                ));
            }
            let backend = FluxBackend::new(&address.to_string())?;
            backends.insert(backend);
        }
    }
    if backends.is_empty() {
        return Err(FluxError::InvalidInput(
            "DNS discovery resolved no proxy upstreams",
        ));
    }
    Ok(backends)
}

async fn resolve_with_deadline(
    timeout: Duration,
    job: impl FnOnce() -> FluxResult<FluxBackendSet> + Send + 'static,
) -> FluxResult<FluxBackendSet> {
    // OS resolution cannot be interrupted. Keep the permit with the worker even
    // after timeout, and don't tie up Tokio's blocking pool or runtime shutdown.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    let permit = SLOTS
        .try_acquire()
        .map_err(|_| FluxError::InvalidInput("DNS discovery busy"))?;
    let spawn = |send: Box<dyn FnOnce(FluxResult<FluxBackendSet>) + Send>| {
        std::thread::Builder::new()
            .name("fluxheim-discovery-dns".into())
            .spawn(move || {
                let _slot = permit;
                send(job());
            })
            .map_err(|err| FluxError::io("start DNS discovery", err))
    };
    let expired = || FluxError::timeout("DNS discovery", "resolution deadline exceeded");
    if tokio::runtime::Handle::try_current().is_ok() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        spawn(Box::new(move |result| {
            let _ = tx.send(result);
        }))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| expired())?
            .map_err(|_| FluxError::InvalidInput("DNS worker lost"))?
    } else {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        spawn(Box::new(move |result| {
            let _ = tx.send(result);
        }))?;
        rx.recv_timeout(timeout).map_err(|_| expired())?
    }
}

#[tokio::test]
async fn bounds_dns_batch_and_stalled_resolver() {
    assert!(
        resolve(
            &vec!["127.0.0.1:80".to_owned(); MAX_RUNTIME_BACKEND_COUNT + 1],
            true
        )
        .is_err()
    );
    let (_tx, rx) = std::sync::mpsc::channel::<()>();
    assert!(
        resolve_with_deadline(Duration::from_millis(10), move || {
            let _ = rx.recv_timeout(Duration::from_secs(2));
            Ok(FluxBackendSet::default())
        })
        .await
        .is_err()
    );
}
