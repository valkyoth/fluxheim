use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::native_forwarded_client::ForwardedClient;
use crate::native_http1_proxy::NativeHttp1Proxy;
#[cfg(feature = "auth-request")]
use crate::native_http1_proxy_auth::{NativeAuthRequestDecision, native_auth_status_reason};
#[cfg(all(feature = "traffic-mirror", not(feature = "privacy-mode")))]
use crate::native_http1_proxy_mirror::{
    native_request_has_valid_mirror_marker, strip_native_traffic_mirror_headers,
};
use crate::native_http1_proxy_peer_fill::strip_native_peer_fill_header;
use crate::native_http1_proxy_request::{
    native_request_is_websocket_upgrade, websocket_internal_header, websocket_offer,
};
use crate::native_http1_route_response_headers::NativeRouteResponseHeaderPolicy;
#[cfg(feature = "wasm")]
use crate::native_http1_route_wasm::NativeWasmHooks;
use crate::{
    NativeHttp1ConnectionStream, NativeHttp1Handler, NativeHttp1Request, NativeHttp1Response,
};

impl NativeHttp1Handler for NativeHttp1Proxy {
    fn handle<'a>(
        &'a self,
        request: NativeHttp1Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp1Response> + Send + 'a>> {
        Box::pin(async move {
            self.handle_inner(
                request,
                None,
                #[cfg(feature = "wasm")]
                None,
            )
            .await
        })
    }

    fn request_body_timeout(&self, _request: &NativeHttp1Request) -> Option<Duration> {
        self.request_body_timeout
    }

    fn handles_connection_takeover(&self, request: &NativeHttp1Request) -> bool {
        self.websocket && native_request_is_websocket_upgrade(request)
    }

    fn handle_connection_takeover<'a>(
        &'a self,
        request: NativeHttp1Request,
        prebuffered: Vec<u8>,
        stream: NativeHttp1ConnectionStream,
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::NativeHttp1Error>> + Send + 'a>> {
        self.handle_scoped_takeover(&self.response_headers, request, prebuffered, stream, None)
    }
}

impl NativeHttp1Proxy {
    pub(crate) fn handle_scoped_takeover<'a>(
        &'a self,
        headers: &'a NativeRouteResponseHeaderPolicy,
        mut request: NativeHttp1Request,
        prebuffered: Vec<u8>,
        mut stream: NativeHttp1ConnectionStream,
        client: Option<ForwardedClient>,
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::NativeHttp1Error>> + Send + 'a>> {
        Box::pin(async move {
            let Some(client) = client
                .or_else(|| self.request_headers.resolve_client(&request))
                .filter(|_| {
                    fluxheim_headers::request_header_policy(
                        fluxheim_headers::IncomingHttpVersion::Http1,
                        None,
                        &request.headers,
                    )
                    .is_ok()
                })
            else {
                return crate::native_http1_route_action::write_takeover_rejection(
                    headers,
                    &mut stream,
                    400,
                    "Bad Request",
                    b"bad request\n",
                )
                .await;
            };
            let Some(offer) = websocket_offer(&request) else {
                return crate::native_http1_route_action::write_takeover_rejection(
                    headers,
                    &mut stream,
                    400,
                    "Bad Request",
                    b"invalid WebSocket handshake\n",
                )
                .await;
            };
            if self.rejects_invalid_authenticated_peer_fill(&request) {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::AuthorizationRejected,
                );
                return crate::native_http1_route_action::write_takeover_rejection(
                    headers,
                    &mut stream,
                    403,
                    "Forbidden",
                    b"invalid peer-fill authentication\n",
                )
                .await;
            }
            request
                .headers
                .retain(|(name, _)| !websocket_internal_header(name));
            self.request_headers.strip_identity_aliases(&mut request);
            #[cfg(feature = "auth-request")]
            if let Some(rejection) = self.authorize_proxy_request(&mut request, &client).await {
                return crate::native_http1_route_action::write_takeover_response(
                    &mut stream,
                    headers.rejection(rejection.with_write_policy(self.response_write_policy)),
                )
                .await;
            }
            if !self.apply_proxy_headers(&mut request, &client)
                || websocket_offer(&request).as_ref() != Some(&offer)
            {
                return crate::native_http1_route_action::write_takeover_rejection(
                    headers,
                    &mut stream,
                    400,
                    "Bad Request",
                    b"bad request\n",
                )
                .await;
            }
            #[cfg(feature = "load-balancer")]
            if self.load_balancer.is_some() {
                return self
                    .handle_load_balanced_connection_takeover(
                        headers,
                        request,
                        &offer,
                        prebuffered,
                        stream,
                    )
                    .await;
            }
            self.handle_static_connection_takeover(headers, request, &offer, prebuffered, stream)
                .await
        })
    }

    fn apply_proxy_headers(
        &self,
        request: &mut NativeHttp1Request,
        client: &ForwardedClient,
    ) -> bool {
        #[cfg(feature = "auth-request")]
        if let Some(auth) = &self.auth_request {
            let owned = auth.output_headers();
            return self
                .request_headers
                .apply_resolved(request, None, owned, client);
        }
        self.request_headers
            .apply_resolved(request, None, &[], client)
    }
    #[cfg(feature = "wasm")]
    pub(crate) async fn handle_with_wasm_hooks(
        &self,
        request: NativeHttp1Request,
        wasm_hooks: &NativeWasmHooks,
    ) -> NativeHttp1Response {
        self.handle_inner(request, None, Some(wasm_hooks)).await
    }

    #[cfg(feature = "auth-request")]
    async fn authorize_proxy_request(
        &self,
        request: &mut NativeHttp1Request,
        client: &ForwardedClient,
    ) -> Option<NativeHttp1Response> {
        let auth_request = self.auth_request.as_ref()?;
        client.bind(request);
        let observe = |outcome| {
            crate::native_http1_proxy_metrics::record_edge_policy(
                &self.metrics_vhost,
                self.metrics_route.as_deref(),
                "auth_request",
                outcome,
            )
        };
        match auth_request.authorize(request).await {
            Ok(NativeAuthRequestDecision::Allow { headers }) => {
                if auth_request
                    .apply_response_headers(request, &headers)
                    .is_err()
                {
                    observe("error");
                    Some(
                        NativeHttp1Response::new(
                            502,
                            "Bad Gateway",
                            b"authorization identity unavailable\n".as_slice(),
                        )
                        .close_connection(),
                    )
                } else {
                    observe("allow");
                    None
                }
            }
            Ok(NativeAuthRequestDecision::Deny { status, body }) => {
                observe("deny");
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::AuthorizationRejected,
                );
                Some(
                    NativeHttp1Response::new(status, native_auth_status_reason(status), body)
                        .close_connection(),
                )
            }
            Err(error) => {
                observe("error");
                if error.kind() == std::io::ErrorKind::InvalidInput {
                    return Some(
                        NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                            .close_connection(),
                    );
                }
                log::debug!(
                    target: "fluxheim::auth_request",
                    "native auth_request failed: {error}"
                );
                let (status, reason) = if error.kind() == std::io::ErrorKind::WouldBlock {
                    (503, "Service Unavailable")
                } else {
                    (502, "Bad Gateway")
                };
                Some(
                    NativeHttp1Response::new(status, reason, b"auth_request failed\n".as_slice())
                        .close_connection(),
                )
            }
        }
    }

    pub(crate) async fn handle_inner(
        &self,
        mut request: NativeHttp1Request,
        client: Option<ForwardedClient>,
        #[cfg(feature = "wasm")] wasm_hooks: Option<&NativeWasmHooks>,
    ) -> NativeHttp1Response {
        let Some(client) = client
            .or_else(|| self.request_headers.resolve_client(&request))
            .filter(|_| {
                fluxheim_headers::request_header_policy(
                    fluxheim_headers::IncomingHttpVersion::Http1,
                    None,
                    &request.headers,
                )
                .is_ok()
            })
        else {
            return self.response_headers.rejection(
                NativeHttp1Response::new(400, "Bad Request", b"bad request\n").close_connection(),
            );
        };
        self.request_headers.strip_identity_aliases(&mut request);
        #[cfg(feature = "auth-request")]
        if let Some(rejection) = self.authorize_proxy_request(&mut request, &client).await {
            return self.response_headers.rejection(rejection);
        }
        #[cfg(all(feature = "traffic-mirror", not(feature = "privacy-mode")))]
        {
            let already_mirrored = native_request_has_valid_mirror_marker(&request);
            strip_native_traffic_mirror_headers(&mut request);
            if !already_mirrored && let Some(mirror) = &self.mirror {
                mirror.spawn_if_selected(&request);
            }
        }
        if self.rejects_invalid_authenticated_peer_fill(&request) {
            return self.response_headers.rejection(
                NativeHttp1Response::new(
                    403,
                    "Forbidden",
                    b"invalid peer-fill authentication\n".as_slice(),
                )
                .close_connection(),
            );
        }
        strip_native_peer_fill_header(&mut request);
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        let compression_request = self
            .compression
            .as_ref()
            .map(|_| request.metadata_snapshot());
        if !self.apply_proxy_headers(&mut request, &client) {
            return self.response_headers.rejection(
                NativeHttp1Response::new(400, "Bad Request", b"bad request\n").close_connection(),
            );
        }
        if let Some(stream) = request.body.grpc.as_mut()
            && !stream.admit(client.ip())
        {
            return self.response_headers.rejection(
                NativeHttp1Response::new(
                    503,
                    "Service Unavailable",
                    b"stream capacity unavailable\n",
                )
                .with_retry_after_secs(1),
            );
        }
        #[cfg(feature = "load-balancer")]
        if self.load_balancer.is_some() {
            return self
                .handle_load_balanced(
                    request,
                    #[cfg(feature = "wasm")]
                    wasm_hooks,
                    #[cfg(any(
                        feature = "compression-brotli",
                        feature = "compression-gzip",
                        feature = "compression-zstd"
                    ))]
                    compression_request.as_ref(),
                )
                .await;
        }
        self.handle_static_upstreams(
            request,
            #[cfg(feature = "wasm")]
            wasm_hooks,
            #[cfg(any(
                feature = "compression-brotli",
                feature = "compression-gzip",
                feature = "compression-zstd"
            ))]
            compression_request.as_ref(),
        )
        .await
    }
}
