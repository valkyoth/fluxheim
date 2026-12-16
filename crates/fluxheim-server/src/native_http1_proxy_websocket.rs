use std::sync::atomic::Ordering;

use crate::native_http1_proxy::NativeHttp1Proxy;
use crate::native_http1_proxy_request::WebSocketOffer;

use crate::native_http1_route_response_headers::NativeRouteResponseHeaderPolicy;
use crate::{NativeHttp1ConnectionStream, NativeHttp1Request};

async fn unavailable(
    headers: &NativeRouteResponseHeaderPolicy,
    mut stream: NativeHttp1ConnectionStream,
) -> Result<(), crate::NativeHttp1Error> {
    crate::native_http1_route_action::write_takeover_rejection(
        headers,
        &mut stream,
        503,
        "Service Unavailable",
        b"no upstream available\n",
    )
    .await
}

impl NativeHttp1Proxy {
    pub(crate) async fn handle_static_connection_takeover(
        &self,
        headers: &NativeRouteResponseHeaderPolicy,
        request: NativeHttp1Request,
        offer: &WebSocketOffer,
        prebuffered: Vec<u8>,
        stream: NativeHttp1ConnectionStream,
    ) -> Result<(), crate::NativeHttp1Error> {
        let start = self.next_upstream.fetch_add(1, Ordering::Relaxed);
        let total = self.upstream_slots.len();
        if total == 0 {
            return unavailable(headers, stream).await;
        }
        let index = self.upstream_slots[start % total];
        self.upstreams[index]
            .websocket_tunnel(
                &request,
                offer,
                prebuffered,
                stream,
                self.response_write_policy,
                headers,
            )
            .await
            .map(|_| ())
    }

    #[cfg(feature = "load-balancer")]
    pub(crate) async fn handle_load_balanced_connection_takeover(
        &self,
        headers: &NativeRouteResponseHeaderPolicy,
        request: NativeHttp1Request,
        offer: &WebSocketOffer,
        prebuffered: Vec<u8>,
        stream: NativeHttp1ConnectionStream,
    ) -> Result<(), crate::NativeHttp1Error> {
        let Some(load_balancer) = &self.load_balancer else {
            return unavailable(headers, stream).await;
        };
        let client_ip = request
            .effective_client_addr
            .or(request.peer_addr)
            .map(|address| address.ip());
        let Some(selected) = load_balancer.select_or_wait(&request, client_ip).await else {
            return unavailable(headers, stream).await;
        };
        let authority = selected.authority();
        let dynamic_upstream = self
            .upstream_for_authority(&authority)
            .is_none()
            .then(|| self.dynamic_upstream_for_authority(&authority))
            .flatten();
        let Some(upstream) = self
            .upstream_for_authority(&authority)
            .or(dynamic_upstream.as_ref())
        else {
            if let Some(reporter) = selected.reporter() {
                reporter.record_failure();
            }
            return unavailable(headers, stream).await;
        };
        crate::native_request_telemetry::access::upstream(selected.alias());
        #[cfg(feature = "otel-otlp")]
        let upstream = {
            let mut selected_transport = upstream.clone();
            selected_transport.trace_target =
                crate::native_request_telemetry::fields::Target::origin(selected.alias(), None);
            selected_transport
        };
        let result = upstream
            .websocket_tunnel(
                &request,
                offer,
                prebuffered,
                stream,
                self.response_write_policy,
                headers,
            )
            .await;
        if let Some(reporter) = selected.reporter() {
            if let Ok(status) = &result {
                reporter.record_status(*status, None);
            } else {
                reporter.record_failure();
            }
        }
        result.map(|_| ())
    }
}
