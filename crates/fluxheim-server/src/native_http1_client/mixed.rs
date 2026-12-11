use std::sync::Arc;

use fluxheim_config::UpstreamProxyProtocol;
use tokio::time::timeout;

use super::http2::{
    native_http2_error, native_http2_error_is_connection_fatal, native_http2_error_retry_safe,
    native_http2_response_to_http1, native_http2_upstream_request,
};
use super::pool::{
    NativeHttp2PooledConnection, native_http1_retry_method_allowed,
    pooled_connection_error_can_retry,
};
use super::{NativeHttp1Stream, NativeHttp1Upstream, NativeNegotiatedHttpProtocol, timeout_error};
use crate::native_http2_client::{
    native_http2_upstream_client_on_io_with_keepalive, send_native_http2_upstream_request,
};
use crate::{NativeHttp1Error, NativeHttp1Request, NativeHttp1Response};

enum Negotiated {
    Http1(NativeHttp1Stream),
    Http2(Arc<NativeHttp2PooledConnection>),
}

impl NativeHttp1Upstream {
    async fn pooled_alpn(&self) -> Option<Negotiated> {
        if let Some(conn) = self.http2_pool.connection.lock().await.clone() {
            return Some(Negotiated::Http2(conn));
        }
        self.take_idle_http1().await.map(Negotiated::Http1)
    }

    async fn alpn_connection(
        &self,
        request: &NativeHttp1Request,
    ) -> Result<(Negotiated, bool), NativeHttp1Error> {
        if let Some(conn) = self.pooled_alpn().await {
            return Ok((conn, true));
        }
        let setup_timeout = || {
            timeout_error(
                "native upstream ALPN setup timeout",
                fluxheim_observability::event::FailureReason::ConnectionTimeout,
            )
        };
        let setup = async {
            // Only establish one cold connection at a time; the lock is never
            // held for admission, an application write or a response.
            let _setup = timeout(self.connect_timeout, self.http2_pool.setup.lock())
                .await
                .map_err(|_| setup_timeout())?;
            if let Some(conn) = self.pooled_alpn().await {
                return Ok((conn, true));
            }
            let (stream, protocol) = self.connect_negotiated_stream(request).await?;
            let conn = match protocol {
                NativeNegotiatedHttpProtocol::Http1 => Negotiated::Http1(stream),
                NativeNegotiatedHttpProtocol::Http2 => {
                    let (client, driver) = native_http2_upstream_client_on_io_with_keepalive(
                        stream,
                        self.http2_policy,
                        self.http2_keepalive_interval,
                    )
                    .await
                    .map_err(native_http2_error)?;
                    let conn = Arc::new(NativeHttp2PooledConnection { client, driver });
                    *self.http2_pool.connection.lock().await = Some(conn.clone());
                    Negotiated::Http2(conn)
                }
            };
            Ok((conn, false))
        };
        if let Some(limit) = self.total_connection_timeout {
            timeout(limit, setup).await.map_err(|_| setup_timeout())?
        } else {
            setup.await
        }
    }

    pub(super) async fn send_mixed_tls(
        &self,
        request: &mut NativeHttp1Request,
    ) -> Result<NativeHttp1Response, NativeHttp1Error> {
        if self.proxy_protocol != UpstreamProxyProtocol::Off {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "pooled ALPN cannot carry per-client PROXY headers",
            )
            .into());
        }
        let mut may_retry = self.transport_replay
            && request.body.is_empty()
            && native_http1_retry_method_allowed(&request.method);
        loop {
            let (conn, reused) = self.alpn_connection(request).await?;
            match conn {
                Negotiated::Http1(mut stream) => {
                    if self.pool.max_idle == 0 {
                        return self.send_on_stream(stream, request).await;
                    }
                    match self.send_on_pooled_stream(&mut stream, request).await {
                        Ok((response, keep)) => {
                            if keep {
                                self.return_connection(stream).await;
                            }
                            return Ok(response);
                        }
                        Err(error)
                            if may_retry && reused && pooled_connection_error_can_retry(&error) => {
                        }
                        Err(error) => return Err(error),
                    }
                }
                Negotiated::Http2(conn) => {
                    let _permit = self.acquire_http2_stream_permit().await?;
                    let outbound =
                        native_http2_upstream_request(request, &self.authority, "https")?
                            .with_owned_body(request.take_body());
                    match send_native_http2_upstream_request(
                        conn.client.clone(),
                        self.http2_policy,
                        outbound,
                    )
                    .await
                    {
                        Ok(response) => return native_http2_response_to_http1(response),
                        Err(error) => {
                            if native_http2_error_is_connection_fatal(&error) {
                                let mut slot = self.http2_pool.connection.lock().await;
                                if slot
                                    .as_ref()
                                    .is_some_and(|active| Arc::ptr_eq(active, &conn))
                                {
                                    slot.take();
                                }
                            }
                            if !(may_retry && reused && native_http2_error_retry_safe(&error)) {
                                return Err(native_http2_error(error));
                            }
                        }
                    }
                }
            }
            may_retry = false;
            crate::native_request_telemetry::retry_attempt();
        }
    }
}
