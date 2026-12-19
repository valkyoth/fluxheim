use fluxheim_observability::operational::metrics::{HandshakeOutcome, Measurement, record};
use std::future::Future;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use super::connection_tasks::NativeConnectionTasks;
use super::listener::accepted_or_retry;
use super::{
    NativeHttp1Error, NativeHttp1Handler, NativeHttp1RequestContext, NativeHttp1TlsClientIdentity,
    NativeTlsHttp2Dispatch, serve_native_http1_connection_with_context, sha256_hex,
};
use crate::DownstreamHttp1Policy;

pub async fn serve_native_http1_rustls_listener<H, F>(
    listener: TcpListener,
    policy: DownstreamHttp1Policy,
    tls_config: Arc<rustls::ServerConfig>,
    handler: Arc<H>,
    shutdown: F,
) -> Result<(), NativeHttp1Error>
where
    H: NativeHttp1Handler,
    F: Future<Output = ()> + Send,
{
    serve_native_http1_and_http2_rustls_listener(
        listener,
        policy,
        tls_config,
        NativeTlsHttp2Dispatch {
            policy: Default::default(),
            http1_allowed: true,
            http2_allowed: false,
        },
        crate::ProxyProtocolPolicy::Off,
        handler,
        shutdown,
    )
    .await
}

pub async fn serve_native_http1_and_http2_rustls_listener<H, F>(
    listener: TcpListener,
    http1_policy: DownstreamHttp1Policy,
    tls_config: Arc<rustls::ServerConfig>,
    h2_dispatch: NativeTlsHttp2Dispatch,
    proxy_protocol: crate::ProxyProtocolPolicy,
    handler: Arc<H>,
    shutdown: F,
) -> Result<(), NativeHttp1Error>
where
    H: NativeHttp1Handler,
    F: Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls_config);
    let capacity = crate::client_capacity::Capacity::new(
        http1_policy.max_connections(),
        http1_policy.max_connections_per_client(),
    );
    let mut connections = NativeConnectionTasks::new();
    let local_addr = listener.local_addr().ok();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Some((mut stream, peer_addr)) = accepted_or_retry(accepted).await? else { continue; };
                let Some(mut permit) = capacity.admit_socket(peer_addr.ip(), &proxy_protocol) else {
                    record(Measurement::ConnectionRejected);
                    log::warn!(
                        target: "fluxheim::native_http1",
                        "HTTPS connection rejected: listener at capacity; peer={peer_addr}; limit={}",
                        http1_policy.max_connections());
                    continue;
                };
                let acceptor = acceptor.clone();
                let handler = handler.clone();
                let proxy_protocol = proxy_protocol.clone();
                connections.spawn(async move {
                    let Ok(source) = super::proxy_source_with_timeout(
                        &mut stream, &proxy_protocol, peer_addr, http1_policy
                    ).await else {
                        record(Measurement::ConnectionRejected);
                        return;
                    };
                    if proxy_protocol.enabled() && !permit.verify(source) {
                        record(Measurement::ConnectionRejected);
                        return;
                    }
                    let handshake = timeout(http1_policy.tls_handshake_timeout(), acceptor.accept(stream)).await;
                    match handshake {
                        Ok(Ok(stream)) => {
                            record(Measurement::TlsHandshake(HandshakeOutcome::Succeeded));
                            let mut request_context = native_rustls_request_context(&stream);
                            request_context.local_addr = local_addr;
                            request_context.effective_client_addr = source;
                            match stream.get_ref().1.alpn_protocol() {
                                Some(b"acme-tls/1") => (),
                                Some(b"h2") if h2_dispatch.http2_allowed => {
                                    let h2_handler = Arc::new(crate::NativeHttp2RouteAdapter::new(
                                        handler,
                                        Some(peer_addr),
                                        request_context,
                                    ).with_underscore_headers(http1_policy.allow_underscore_headers()));
                                    if let Err(error) = crate::serve_native_http2_connection(
                                        stream,
                                        h2_dispatch.policy,
                                        h2_handler,
                                    )
                                    .await
                                    {
                                        log::debug!(
                                            target: "fluxheim::native_http2",
                                            "HTTPS HTTP/2 connection failed; peer={peer_addr}; error={error}"
                                        );
                                    }
                                }
                                Some(b"http/1.1") | None if h2_dispatch.http1_allowed => {
                                    let _ = serve_native_http1_connection_with_context(stream, Some(peer_addr), request_context, http1_policy, handler).await;
                                }
                                selected => {
                                    log::debug!(
                                        target: "fluxheim::native_http1",
                                        "HTTPS connection negotiated unsupported ALPN; peer={peer_addr}; alpn={selected:?}"
                                    );
                                }
                            }
                        }
                        Ok(Err(error)) => {
                            record(Measurement::TlsHandshake(HandshakeOutcome::Failed));
                            log::debug!(
                                target: "fluxheim::native_http1",
                                "HTTPS TLS handshake failed; peer={peer_addr}; error={error}"
                            );
                        }
                        Err(_) => {
                            record(Measurement::TlsHandshake(HandshakeOutcome::Timeout));
                            log::debug!(
                                target: "fluxheim::native_http1",
                                "HTTPS TLS handshake timed out; peer={peer_addr}; timeout_secs={}",
                                http1_policy.tls_handshake_timeout().as_secs()
                            );
                        }
                    }
                    drop(permit);
                });
            }
        }
    }
    drop(listener);
    connections.drain().await;
    Ok(())
}

fn native_rustls_request_context<S>(
    stream: &tokio_rustls::server::TlsStream<S>,
) -> NativeHttp1RequestContext {
    let (_, connection) = stream.get_ref();
    let leaf = connection
        .peer_certificates()
        .and_then(|chain| chain.first());
    let (organization, serial_number) = leaf
        .map(|cert| client_certificate_metadata(cert.as_ref()))
        .unwrap_or_default();
    NativeHttp1RequestContext {
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: true,
        tls_identity: Some(NativeHttp1TlsClientIdentity {
            cipher: connection
                .negotiated_cipher_suite()
                .map(|suite| format!("{:?}", suite.suite())),
            version: connection
                .protocol_version()
                .map(|version| format!("{version:?}")),
            organization,
            serial_number,
            cert_sha256: leaf.map(|certificate| sha256_hex(certificate.as_ref())),
        }),
        geo_context: None,
    }
}

// Verification has already completed in Rustls. Never infer identity from
// HTTP fields, or choose between distinct subject organizations.
fn client_certificate_metadata(der: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(([], certificate)) = x509_parser::parse_x509_certificate(der) else {
        return (None, None);
    };
    let mut names = certificate.subject().iter_organization();
    let organization = names
        .next()
        .and_then(|name| name.as_str().ok())
        .filter(|value| names.next().is_none() && super::valid_organization(value))
        .map(str::to_owned);
    let bytes = certificate.raw_serial();
    let serial_number = if bytes.is_empty() || bytes.len() > 21 || bytes[0] & 0x80 != 0 {
        None
    } else {
        let bytes = if bytes.len() > 1 && bytes[0] == 0 {
            &bytes[1..]
        } else {
            bytes
        };
        let mut serial = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(serial, "{byte:02X}");
        }
        Some(serial)
    };
    (organization, serial_number)
}
