use std::time::{Duration, Instant};

use fluxheim_observability::event::FailureReason;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use super::request::write_websocket_upgrade_request;
use super::upgrade::{
    websocket_downstream_upgrade_response_head, websocket_upgrade_response_head_limits,
};
use super::{NativeHttp1Stream, NativeHttp1Upstream, timeout_error};
use crate::native_http1_proxy_request::{WebSocketOffer, native_proxy_error_is_timeout};
use crate::native_http1_upstream_response::{
    finish_upstream_response, parsed_upstream_response_head, read_final_response_head,
};
use crate::{
    NativeHttp1ConnectionStream, NativeHttp1Error, NativeHttp1Request, NativeHttp1Response,
    NativeHttp1ResponseWritePolicy,
};

enum Handshake {
    Accepted(NativeHttp1Stream, Vec<u8>),
    Rejected(Box<NativeHttp1Response>),
}

impl NativeHttp1Upstream {
    async fn websocket_handshake(
        &self,
        request: &NativeHttp1Request,
        offer: &WebSocketOffer,
    ) -> Result<Handshake, NativeHttp1Error> {
        let mut upstream = self.connect_stream(request).await?;
        timeout(
            self.write_timeout,
            write_websocket_upgrade_request(&mut upstream, &self.authority, request),
        )
        .await
        .map_err(|_| timeout_error("WebSocket request timeout", FailureReason::WriteTimeout))??;
        let limits = websocket_upgrade_response_head_limits(self.max_head_bytes);
        timeout(self.read_timeout, async {
            let started = Instant::now();
            let bytes = read_final_response_head(&mut upstream, limits).await?;
            let head = parsed_upstream_response_head(&bytes, limits)?;
            if head.status == 101 {
                let mut reply = websocket_downstream_upgrade_response_head(&head, offer)?;
                reply.extend_from_slice(&bytes[head.head_len..]);
                return Ok(Handshake::Accepted(upstream, reply));
            }
            let (mut response, _) = finish_upstream_response(
                &mut upstream,
                bytes,
                limits,
                self.max_body_bytes.min(64 * 1024),
                "GET",
                false,
                started,
            )
            .await?;
            response.retain_headers(|name| {
                [
                    "www-authenticate",
                    "retry-after",
                    "location",
                    "content-type",
                    "content-encoding",
                    "content-language",
                    "sec-websocket-version",
                ]
                .iter()
                .any(|allowed| name.eq_ignore_ascii_case(allowed))
            });
            response.push_header("cache-control", "no-store");
            Ok(Handshake::Rejected(Box::new(response)))
        })
        .await
        .map_err(|_| timeout_error("WebSocket response timeout", FailureReason::ReadTimeout))?
    }

    pub(crate) async fn websocket_tunnel(
        &self,
        request: &NativeHttp1Request,
        offer: &WebSocketOffer,
        prebuffered: Vec<u8>,
        mut downstream: NativeHttp1ConnectionStream,
        policy: NativeHttp1ResponseWritePolicy,
        headers: &crate::native_http1_route_response_headers::NativeRouteResponseHeaderPolicy,
    ) -> Result<u16, NativeHttp1Error> {
        let result = crate::native_request_telemetry::transport_attempt(
            self.websocket_handshake(request, offer),
            |reply| {
                Some(match reply {
                    Handshake::Accepted(..) => 101,
                    Handshake::Rejected(response) => response.status(),
                })
            },
            #[cfg(feature = "otel-otlp")]
            self.trace_target.clone(),
        )
        .await;
        let deadline = policy
            .write_timeout()
            .unwrap_or(Duration::from_secs(30))
            .min(policy.total_response_timeout().unwrap_or(Duration::MAX));
        let write_timeout = |_| {
            timeout_error(
                "WebSocket handshake write timeout",
                FailureReason::WriteTimeout,
            )
        };
        let (mut upstream, reply) = match result {
            Ok(Handshake::Accepted(stream, reply)) => (stream, reply),
            Ok(Handshake::Rejected(response)) => {
                let status = response.status();
                timeout(
                    deadline,
                    crate::native_http1::write_response(
                        &mut downstream,
                        headers.rejection(response.with_write_policy(policy)),
                        true,
                    ),
                )
                .await
                .map_err(write_timeout)??;
                crate::native_request_telemetry::protocol::handshake_written(status);
                return Ok(status);
            }
            Err(error) => {
                let (status, reason) = if native_proxy_error_is_timeout(&error) {
                    (504, "Gateway Timeout")
                } else {
                    (502, "Bad Gateway")
                };
                timeout(
                    deadline,
                    crate::native_http1_route_action::write_takeover_rejection(
                        headers,
                        &mut downstream,
                        status,
                        reason,
                        b"WebSocket handshake failed\n",
                    ),
                )
                .await
                .map_err(write_timeout)??;
                return Err(error);
            }
        };
        // Once the first 101 byte is sent, failures only close the two streams.
        timeout(deadline, async {
            downstream.write_all(&reply).await?;
            downstream.flush().await
        })
        .await
        .map_err(write_timeout)??;
        crate::native_request_telemetry::protocol::handshake_written(101);
        if !prebuffered.is_empty() {
            timeout(self.write_timeout, async {
                upstream.write_all(&prebuffered).await?;
                upstream.flush().await
            })
            .await
            .map_err(write_timeout)??;
        }
        timeout(
            self.read_timeout,
            tokio::io::copy_bidirectional(&mut upstream, &mut downstream),
        )
        .await
        .map_err(|_| {
            timeout_error(
                "native WebSocket tunnel timeout",
                FailureReason::ReadTimeout,
            )
        })??;
        Ok(101)
    }
}
