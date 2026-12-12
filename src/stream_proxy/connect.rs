use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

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
    pub(super) max_connection_lifetime: Option<Duration>,
    pub(super) max_connection_bytes: Option<u64>,
    pub(super) upstream_proxy_protocol: UpstreamProxyProtocol,
    pub(super) upstream_tls: bool,
    pub(super) upstream_dns_allow_private_addresses: bool,
    #[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl"))]
    pub(super) upstream_tls_connector: Option<StreamUpstreamTlsConnector>,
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
    write_upstream_proxy_protocol(
        upstream,
        options.upstream_proxy_protocol,
        source,
        destination,
        options.idle_timeout,
    )
    .await?;

    let copy = copy_bidirectional_with_limits(
        downstream,
        upstream,
        options.idle_timeout,
        options.max_connection_bytes,
    );
    if let Some(max_connection_lifetime) = options.max_connection_lifetime {
        match tokio::time::timeout(max_connection_lifetime, copy).await {
            Ok(result) => result,
            Err(_) => Err(FluxError::timeout(
                "stream connection lifetime",
                "stream max connection lifetime elapsed",
            )),
        }
    } else {
        copy.await
    }
}

pub(super) async fn connect_upstream(
    upstream_authority: &str,
    options: &StreamProxyConnectionOptions,
) -> FluxResult<FluxStream> {
    let connect = async {
        #[cfg(not(any(feature = "tls-rustls-backend", feature = "tls-openssl")))]
        if options.upstream_tls {
            return Err(FluxError::InvalidInput(
                "stream upstream TLS requires a TLS backend feature",
            ));
        }
        let started = tokio::time::Instant::now();
        let explicit = upstream_authority.parse::<SocketAddr>().is_ok();
        let addresses = tokio::net::lookup_host(upstream_authority)
            .await
            .map_err(|error| FluxError::io("resolve stream upstream", error))?;
        let stream = connect_stream_addresses(
            addresses,
            explicit || options.upstream_dns_allow_private_addresses,
            started,
            options.connect_timeout,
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
    tokio::time::timeout(options.connect_timeout, connect)
        .await
        .map_err(|_| {
            FluxError::timeout(
                "stream upstream connect timeout",
                "stream upstream connect timeout elapsed",
            )
        })?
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
