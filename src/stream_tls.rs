use std::fmt;
use std::sync::Arc;

use crate::config::StreamRouteConfig;
use crate::stream_proxy::FluxStream;
#[cfg(feature = "tls-openssl")]
use crate::stream_tls_openssl::{build_openssl_connector, stream_upstream_tls_sni};
#[cfg(feature = "tls-rustls-backend")]
use crate::stream_tls_rustls::{build_rustls_connector, stream_upstream_tls_server_name};
use fluxheim_common::{FluxError, FluxResult};

#[cfg(feature = "tls-rustls-backend")]
use tokio_rustls::TlsConnector as RustlsTlsConnector;

#[cfg(feature = "tls-openssl")]
use openssl::ssl::{SslConnector, SslVerifyMode};
#[cfg(feature = "tls-openssl")]
use tokio_openssl::SslStream;

#[derive(Clone)]
pub(crate) struct StreamUpstreamTlsConnector {
    sni: Option<Arc<str>>,
    verify_cert: bool,
    verify_hostname: bool,
    alternative_cn: Option<Arc<str>>,
    #[cfg(feature = "tls-rustls-backend")]
    rustls: RustlsTlsConnector,
    #[cfg(feature = "tls-openssl")]
    openssl: Arc<SslConnector>,
}

impl StreamUpstreamTlsConnector {
    pub(crate) fn from_route(route: &StreamRouteConfig) -> FluxResult<Option<Self>> {
        route
            .validate_upstream_tls_policy()
            .map_err(|error| FluxError::invalid_input(error.to_string()))?;
        if !route.upstream_tls {
            return Ok(None);
        }

        Ok(Some(Self {
            sni: route.upstream_sni.as_deref().map(Arc::from),
            verify_cert: route.upstream_verify_cert,
            verify_hostname: route.upstream_verify_hostname,
            alternative_cn: route.upstream_alternative_cn.as_deref().map(Arc::from),
            #[cfg(feature = "tls-rustls-backend")]
            rustls: build_rustls_connector(route)?,
            #[cfg(feature = "tls-openssl")]
            openssl: Arc::new(build_openssl_connector(route)?),
        }))
    }

    pub(crate) async fn connect(
        &self,
        upstream_authority: &str,
        stream: tokio::net::TcpStream,
    ) -> FluxResult<FluxStream> {
        #[cfg(feature = "tls-rustls-backend")]
        {
            self.connect_rustls(upstream_authority, stream).await
        }
        #[cfg(all(feature = "tls-openssl", not(feature = "tls-rustls-backend")))]
        {
            self.connect_openssl(upstream_authority, stream).await
        }
    }

    #[cfg(feature = "tls-rustls-backend")]
    async fn connect_rustls(
        &self,
        upstream_authority: &str,
        stream: tokio::net::TcpStream,
    ) -> FluxResult<FluxStream> {
        let server_name = stream_upstream_tls_server_name(self.sni.as_deref(), upstream_authority)?;
        if self.verify_cert && !matches!(server_name, rustls::pki_types::ServerName::DnsName(_)) {
            return Err(FluxError::InvalidInput(
                "verified stream TLS requires a DNS name",
            ));
        }
        let stream = self
            .rustls
            .connect(server_name, stream)
            .await
            .map_err(|error| {
                FluxError::invalid_input(format!("stream upstream TLS connect failed: {error}"))
            })?;
        Ok(Box::new(stream) as FluxStream)
    }

    #[cfg(feature = "tls-openssl")]
    async fn connect_openssl(
        &self,
        upstream_authority: &str,
        stream: tokio::net::TcpStream,
    ) -> FluxResult<FluxStream> {
        let sni = stream_upstream_tls_sni(self.sni.as_deref(), upstream_authority);
        let mut config = self.openssl.configure().map_err(|error| {
            FluxError::invalid_input(format!("stream upstream TLS configure failed: {error}"))
        })?;

        if sni.is_empty() {
            if self.verify_cert {
                return Err(FluxError::InvalidInput(
                    "verified stream TLS requires a DNS name",
                ));
            }
            config.set_use_server_name_indication(false);
        }
        if self.verify_cert {
            if self.verify_hostname {
                // OpenSSL's set_host() replaces the previous hostname list; an
                // alternative CN is an explicit verification override, not an
                // additional host checked alongside SNI.
                let check_host = self.alternative_cn.as_deref().unwrap_or(&sni);
                config.param_mut().set_host(check_host).map_err(|error| {
                    FluxError::invalid_input(format!(
                        "stream upstream TLS hostname policy failed: {error}"
                    ))
                })?;
            }
            config.set_verify(SslVerifyMode::PEER);
        } else {
            config.set_verify(SslVerifyMode::NONE);
        }
        config.set_verify_hostname(false);

        let ssl = config.into_ssl(&sni).map_err(|error| {
            FluxError::invalid_input(format!("stream upstream TLS configure failed: {error}"))
        })?;
        let mut stream = SslStream::new(ssl, stream).map_err(|error| {
            FluxError::invalid_input(format!("stream upstream TLS stream setup failed: {error}"))
        })?;
        std::pin::Pin::new(&mut stream)
            .connect()
            .await
            .map_err(|error| {
                FluxError::invalid_input(format!("stream upstream TLS connect failed: {error}"))
            })?;
        Ok(Box::new(stream) as FluxStream)
    }
}

impl fmt::Debug for StreamUpstreamTlsConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamUpstreamTlsConnector")
            .field("sni", &self.sni)
            .field("verify_cert", &self.verify_cert)
            .field("verify_hostname", &self.verify_hostname)
            .field("alternative_cn", &self.alternative_cn)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "stream_tls_contract.rs"]
mod tests;
