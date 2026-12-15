use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use crate::config::UpstreamProxyProtocol;
#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl"))]
use crate::stream_tls::StreamUpstreamTlsConnector;
use fluxheim_common::{FluxError, FluxResult};
use fluxheim_stream::{
    copy_bidirectional_with_limits, stream_dns_resolved_address_allowed,
    write_upstream_proxy_protocol,
};

use super::FluxStream;

pub(super) struct StreamProxyConnectionOptions {
    pub(super) connect_timeout: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) deadline: Option<Instant>,
    pub(super) max_connection_bytes: Option<u64>,
    pub(super) upstream_proxy_protocol: UpstreamProxyProtocol,
    pub(super) upstream_tls: bool,
    pub(super) upstream_dns_allow_private_addresses: bool,
    #[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl"))]
    pub(super) upstream_tls_connector: Option<StreamUpstreamTlsConnector>,
}

impl StreamProxyConnectionOptions {
    pub(super) fn expired(&self) -> bool {
        self.deadline.is_some_and(|end| Instant::now() >= end)
    }

    // Reuse the accept-time deadline even on failover. Never poll a new
    // phase if scheduling delay has already consumed the remaining time.
    pub(super) async fn bounded<T>(
        &self,
        work: impl Future<Output = FluxResult<T>>,
    ) -> FluxResult<T> {
        let Some(end) = self.deadline else {
            return work.await;
        };
        if !self.expired() {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(end) => {}
                result = work => return result,
            }
        }
        Err(FluxError::timeout(
            "stream connection lifetime",
            "stream max connection lifetime elapsed",
        ))
    }
}

#[cfg(test)]
pub(super) async fn proxy_stream_connection(
    downstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream_authority: &str,
    options: StreamProxyConnectionOptions,
    source: Option<SocketAddr>,
    destination: Option<SocketAddr>,
) -> FluxResult<(u64, u64)> {
    let mut upstream = connect_upstream(upstream_authority, &options).await?;
    proxy_connected_stream_connection(downstream, &mut upstream, &options, source, destination)
        .await
}

pub(super) async fn proxy_connected_stream_connection(
    downstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    options: &StreamProxyConnectionOptions,
    source: Option<SocketAddr>,
    destination: Option<SocketAddr>,
) -> FluxResult<(u64, u64)> {
    options
        .bounded(write_upstream_proxy_protocol(
            upstream,
            options.upstream_proxy_protocol,
            source,
            destination,
            options.idle_timeout,
        ))
        .await?;

    options
        .bounded(copy_bidirectional_with_limits(
            downstream,
            upstream,
            options.idle_timeout,
            options.max_connection_bytes,
        ))
        .await
}

pub(super) async fn connect_upstream(
    upstream_authority: &str,
    options: &StreamProxyConnectionOptions,
) -> FluxResult<FluxStream> {
    connect_with_lookup(
        upstream_authority,
        options,
        tokio::net::lookup_host(upstream_authority),
    )
    .await
}

pub(super) async fn connect_with_lookup(
    upstream_authority: &str,
    options: &StreamProxyConnectionOptions,
    lookup: impl Future<Output = std::io::Result<impl Iterator<Item = SocketAddr>>>,
) -> FluxResult<FluxStream> {
    let started = Instant::now();
    let budget = options.deadline.map_or(options.connect_timeout, |end| {
        options
            .connect_timeout
            .min(end.saturating_duration_since(started))
    });
    let connect = async {
        #[cfg(not(any(feature = "tls-rustls-backend", feature = "tls-openssl")))]
        if options.upstream_tls {
            return Err(FluxError::InvalidInput(
                "stream upstream TLS requires a TLS backend feature",
            ));
        }
        let explicit = upstream_authority.parse::<SocketAddr>().is_ok();
        let addresses = lookup
            .await
            .map_err(|error| FluxError::io("resolve stream upstream", error))?;
        let stream = connect_stream_addresses(
            addresses,
            explicit || options.upstream_dns_allow_private_addresses,
            started,
            budget,
        )
        .await?;
        #[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl"))]
        if options.upstream_tls {
            let connector =
                options
                    .upstream_tls_connector
                    .as_ref()
                    .ok_or(FluxError::InvalidInput(
                        "stream upstream TLS connector is not initialized",
                    ))?;
            return connector.connect(upstream_authority, stream).await;
        }
        Ok(Box::new(stream) as FluxStream)
    };
    options
        .bounded(async {
            tokio::time::timeout(options.connect_timeout, connect)
                .await
                .map_err(|_| {
                    FluxError::timeout(
                        "stream upstream connect timeout",
                        "stream upstream connect timeout elapsed",
                    )
                })?
        })
        .await
}

async fn connect_stream_addresses(
    addresses: impl Iterator<Item = SocketAddr>,
    allow_private: bool,
    started: tokio::time::Instant,
    budget: Duration,
) -> FluxResult<tokio::net::TcpStream> {
    fluxheim_server::upstream_addresses::connect_candidates(
        addresses,
        |addr| allow_private || stream_dns_resolved_address_allowed(addr.ip()),
        started,
        budget,
        |addr| Ok(tokio::net::TcpStream::connect(addr)),
    )
    .await
    .map_err(|err| FluxError::io("connect stream upstream", err))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stream_address_fallback_never_dials_filtered_dns_answers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let answers = [live, live];
        let budget = Duration::from_secs(8);
        assert!(
            connect_stream_addresses(
                answers.into_iter(),
                false,
                tokio::time::Instant::now(),
                budget
            )
            .await
            .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let trusted = [refused.local_addr().unwrap(), live];
        let stream = connect_stream_addresses(
            trusted.into_iter(),
            true,
            tokio::time::Instant::now(),
            budget,
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live);
    }
}
