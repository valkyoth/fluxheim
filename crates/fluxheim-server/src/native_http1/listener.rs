use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::client_capacity::{Capacity, CapacityRejection};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

pub(super) async fn accepted_or_retry<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    let Err(error) = result else {
        return result.map(Some);
    };
    #[cfg(unix)]
    let invalid = matches!(
        rustix::io::Errno::from_io_error(&error),
        Some(rustix::io::Errno::BADF | rustix::io::Errno::NOTSOCK)
    );
    #[cfg(not(unix))]
    let invalid = matches!(error.raw_os_error(), Some(10038));
    if invalid || error.kind() == std::io::ErrorKind::InvalidInput {
        return Err(error);
    }
    log::warn!("listener accept failed; retrying: {error}");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    Ok(None)
}

use super::connection_tasks::NativeConnectionTasks;
use super::{
    NativeHttp1Error, NativeHttp1Handler, NativeHttp1RequestContext,
    serve_native_http1_connection_with_context, serve_native_http1_proxy_protocol_connection,
};
use crate::{DownstreamHttp1Policy, ProxyProtocolPolicy};

fn warning_due(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let Ok(mut last) = last.try_lock() else {
        return false;
    };
    if last.is_some_and(|previous| now.saturating_duration_since(previous) < Duration::from_secs(1))
    {
        return false;
    }
    *last = Some(now);
    true
}

fn record_rejection(last: &Mutex<Option<Instant>>, message: std::fmt::Arguments<'_>) {
    use fluxheim_observability::operational::metrics::{Measurement, record};

    record(Measurement::ConnectionRejected);
    if warning_due(last, Instant::now()) {
        log::warn!(target: "fluxheim::native_http1", "{message}");
    }
}

#[derive(Default)]
pub(super) struct RejectionWarnings(Mutex<Option<Instant>>);

impl RejectionWarnings {
    fn reject(
        &self,
        protocol: &'static str,
        peer: std::net::SocketAddr,
        reason: CapacityRejection,
    ) {
        record_rejection(
            &self.0,
            format_args!("{protocol} connection rejected: {reason}; peer={peer}"),
        );
    }

    pub(super) fn admit(
        self: &Arc<Self>,
        capacity: &Capacity,
        peer: std::net::SocketAddr,
        policy: &ProxyProtocolPolicy,
        protocol: &'static str,
    ) -> Option<ConnectionPermit> {
        match capacity.admit_socket(peer.ip(), policy) {
            Ok(slot) => Some(ConnectionPermit {
                slot,
                warnings: Arc::clone(self),
                peer,
                protocol,
            }),
            Err(reason) => {
                self.reject(protocol, peer, reason);
                None
            }
        }
    }
}

// Post-preamble admission must share the accepting listener's warning budget.
pub(super) struct ConnectionPermit {
    slot: crate::client_capacity::Slot,
    warnings: Arc<RejectionWarnings>,
    peer: std::net::SocketAddr,
    protocol: &'static str,
}

impl ConnectionPermit {
    pub(super) fn verify(&mut self, source: Option<std::net::SocketAddr>) -> bool {
        if let Err(reason) = self.slot.verify(source) {
            self.warnings.reject(self.protocol, self.peer, reason);
            return false;
        }
        true
    }
}

pub async fn serve_native_http1_listener<H, F>(
    listener: TcpListener,
    policy: DownstreamHttp1Policy,
    handler: Arc<H>,
    shutdown: F,
) -> Result<(), NativeHttp1Error>
where
    H: NativeHttp1Handler,
    F: Future<Output = ()> + Send,
{
    let capacity = Capacity::new(
        policy.max_connections(),
        policy.max_connections_per_client(),
    );
    let warnings = Arc::new(RejectionWarnings::default());
    let mut connections = NativeConnectionTasks::new();
    let local_addr = listener.local_addr().ok();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Some((stream, peer_addr)) = accepted_or_retry(accepted).await? else { continue; };
                let Some(permit) = warnings.admit(&capacity, peer_addr, &ProxyProtocolPolicy::Off, "HTTP/1") else {
                    continue;
                };
                let handler = handler.clone();
                connections.spawn(async move {
                    let request_context = NativeHttp1RequestContext {
                        local_addr,
                        ..NativeHttp1RequestContext::default()
                    };
                    let _ = serve_native_http1_connection_with_context(stream, Some(peer_addr), request_context, policy, handler).await;
                    drop(permit);
                });
            }
        }
    }
    drop(listener);
    connections.drain().await;
    Ok(())
}

pub async fn serve_native_http1_listener_with_proxy_protocol<H, F>(
    listener: TcpListener,
    policy: DownstreamHttp1Policy,
    proxy_protocol: ProxyProtocolPolicy,
    handler: Arc<H>,
    shutdown: F,
) -> Result<(), NativeHttp1Error>
where
    H: NativeHttp1Handler,
    F: Future<Output = ()> + Send,
{
    let capacity = Capacity::new(
        policy.max_connections(),
        policy.max_connections_per_client(),
    );
    let warnings = Arc::new(RejectionWarnings::default());
    let mut connections = NativeConnectionTasks::new();
    let local_addr = listener.local_addr().ok();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Some((stream, peer_addr)) = accepted_or_retry(accepted).await? else { continue; };
                let Some(permit) = warnings.admit(&capacity, peer_addr, &proxy_protocol, "HTTP/1") else {
                    continue;
                };
                let handler = handler.clone();
                let proxy_protocol = proxy_protocol.clone();
                connections.spawn(async move {
                    let result = serve_native_http1_proxy_protocol_connection(
                        stream,
                        peer_addr,
                        local_addr,
                        proxy_protocol,
                        permit,
                        policy,
                        handler,
                    )
                    .await;
                    if let Err(error) = result {
                        log::debug!(
                            target: "fluxheim::native_http1",
                            "HTTP/1 connection failed; peer={peer_addr}; error={error}"
                        );
                    }
                });
            }
        }
    }
    drop(listener);
    connections.drain().await;
    Ok(())
}

#[cfg(unix)]
pub async fn serve_native_http1_unix_listener<H, F>(
    listener: UnixListener,
    policy: DownstreamHttp1Policy,
    handler: Arc<H>,
    shutdown: F,
) -> Result<(), NativeHttp1Error>
where
    H: NativeHttp1Handler,
    F: Future<Output = ()> + Send,
{
    let capacity = Capacity::new(policy.max_connections(), policy.max_connections());
    let last_warning = Mutex::new(None);
    let mut connections = NativeConnectionTasks::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Some((stream, _)) = accepted_or_retry(accepted).await? else { continue; };
                let Some(permit) = capacity.acquire(None) else {
                    record_rejection(&last_warning, format_args!(
                        "HTTP/1 Unix listener connection rejected: listener at capacity; limit={}",
                        policy.max_connections()));
                    continue;
                };
                let handler = handler.clone();
                connections.spawn(async move {
                    let request_context = NativeHttp1RequestContext::default();
                    let _ = serve_native_http1_connection_with_context(
                        stream,
                        None,
                        request_context,
                        policy,
                        handler,
                    )
                    .await;
                    drop(permit);
                });
            }
        }
    }
    drop(listener);
    connections.drain().await;
    Ok(())
}

#[test]
fn rejection_warning_has_a_non_extending_monotonic_cooldown() {
    let last = Mutex::new(None);
    let start = Instant::now();
    assert!(warning_due(&last, start));
    assert!(!warning_due(&last, start));
    assert!(!warning_due(&last, start + Duration::from_millis(999)));
    assert!(warning_due(&last, start + Duration::from_secs(1)));
    assert!(!warning_due(&last, start));
    let held = last.lock().unwrap();
    assert!(!warning_due(&last, start + Duration::from_secs(2)));
    drop(held);
    assert!(warning_due(&last, start + Duration::from_secs(2)));
}

#[tokio::test]
async fn accept_failure_retries_without_hiding_invalid_listener() {
    use std::io::ErrorKind;
    assert!(
        accepted_or_retry::<()>(Err(ErrorKind::ConnectionAborted.into()))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        accepted_or_retry::<()>(Err(ErrorKind::InvalidInput.into()))
            .await
            .is_err()
    );
    assert_eq!(accepted_or_retry(Ok(42)).await.unwrap(), Some(42));
}
