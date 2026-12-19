use std::net::IpAddr;
use std::time::Duration;

use crate::native_forwarded_client::ForwardedClient;
use fluxheim_protocol::route_method_matches;

#[cfg(any(
    feature = "compression-brotli",
    feature = "compression-gzip",
    feature = "compression-zstd"
))]
use crate::native_http1_route_compression::{Source, apply_native_response_compression};
use crate::native_http1_route_limits::{NativeConcurrencyPermit, NativeRateLimitDecision};
use crate::native_http1_route_matcher::NativeHttp1RouteMatcher;
use crate::native_http1_route_proxy::{NativeHttp1RouteProxy, NativeHttp1RouteProxyRoute};
#[cfg(feature = "otel-tracing")]
use crate::native_http1_route_trace::apply_native_route_traceparent;
use crate::{
    NativeHttp1ConnectionStream, NativeHttp1Error, NativeHttp1Request, NativeHttp1Response,
};

impl NativeHttp1RouteProxy {
    pub(crate) fn local_preflight_method<'a>(
        &self,
        request: &'a NativeHttp1Request,
        path: &str,
    ) -> Option<&'a str> {
        let method = crate::native_http1_cors::cors_preflight_requested_method(request)?;
        let managed = |method| {
            self.select_route(method, path)
                .map_or(&self.fallback_response_headers, |route| {
                    &route.response_headers
                })
                .cors_enabled()
        };
        // When neither scope handles CORS, preserve ordinary OPTIONS dispatch.
        (managed(method) || managed(&request.method)).then_some(method)
    }

    pub(crate) fn access_allows(
        &self,
        request: &NativeHttp1Request,
        ip: Option<IpAddr>,
        routes: &[Option<&NativeHttp1RouteProxyRoute>],
    ) -> bool {
        self.access
            .allows_scoped(&self.metrics_vhost, None, ip, request)
            && unique_routes(routes).all(|route| {
                route
                    .access
                    .allows_scoped(&self.metrics_vhost, Some(&route.name), ip, request)
            })
    }

    pub(crate) fn select_route(
        &self,
        method: &str,
        path: &str,
    ) -> Option<&NativeHttp1RouteProxyRoute> {
        self.select_route_with_fallback(method, path, true)
    }

    pub(crate) fn select_policy_routes(
        &self,
        method: &str,
        path: &str,
    ) -> Result<[Option<&NativeHttp1RouteProxyRoute>; 3], fluxheim_protocol::Http1ParseError> {
        let paths = fluxheim_protocol::HttpPolicyPaths::parse(path)?;
        let (wire, decoded, stripped) = paths.views();
        let policy = |view| self.select_route_with_fallback(method, view, false);
        let routes = [
            self.select_route(method, wire),
            decoded.and_then(policy),
            stripped.and_then(policy),
        ];
        if routes[1..]
            .iter()
            .flatten()
            .any(|alias| routes[0].is_none_or(|selected| !std::ptr::eq(selected, *alias)))
        {
            return Err(fluxheim_protocol::Http1ParseError::InvalidRequestTarget);
        }
        Ok(routes)
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn select_named_matching_route(
        &self,
        method: &str,
        path: &str,
        route_name: &str,
    ) -> Option<&NativeHttp1RouteProxyRoute> {
        self.routes.iter().find(|route| {
            route.name == route_name
                && route_method_matches(&route.methods, method)
                && route.matcher.is_match(path)
        })
    }

    fn select_route_with_fallback(
        &self,
        method: &str,
        path: &str,
        include_fallback: bool,
    ) -> Option<&NativeHttp1RouteProxyRoute> {
        let mut fallback = None;
        let mut best_prefix = None;
        let mut first_regex = None;
        for route in &self.routes {
            if !route_method_matches(&route.methods, method) {
                continue;
            }
            match &route.matcher {
                NativeHttp1RouteMatcher::Exact(exact) if path == exact => return Some(route),
                NativeHttp1RouteMatcher::Prefix(_) if route.matcher.is_match(path) => {
                    if best_prefix
                        .map(|best: &NativeHttp1RouteProxyRoute| {
                            route.prefix_len() > best.prefix_len()
                        })
                        .unwrap_or(true)
                    {
                        best_prefix = Some(route);
                    }
                }
                NativeHttp1RouteMatcher::Regex(_)
                    if first_regex.is_none() && route.matcher.is_match(path) =>
                {
                    first_regex = Some(route);
                }
                NativeHttp1RouteMatcher::Fallback if include_fallback => fallback = Some(route),
                _ => {}
            }
        }
        best_prefix.or(first_regex).or(fallback)
    }

    pub(crate) fn resolve_client(
        &self,
        request: &NativeHttp1Request,
        selected: Option<&NativeHttp1RouteProxyRoute>,
    ) -> Option<ForwardedClient> {
        #[cfg(not(feature = "privacy-mode"))]
        if !self.trusted_sources.is_empty() {
            return ForwardedClient::resolve(request, &self.trusted_sources);
        }
        // Direct builder users can supply a per-action policy without a host router.
        if let Some(route) = selected {
            return route.request_headers.resolve_client(request);
        }
        if let Some(proxy) = &self.fallback {
            return proxy.request_headers.resolve_client(request);
        }
        ForwardedClient::resolve(request, &[])
    }

    #[cfg(feature = "otel-tracing")]
    pub(crate) fn apply_traceparent(&self, request: &mut NativeHttp1Request) {
        let trusted_peer = self.trace_trusted_peer(request);
        apply_native_route_traceparent(request, self.trace_propagation, trusted_peer);
    }

    #[cfg(feature = "otel-tracing")]
    fn trace_trusted_peer(&self, request: &NativeHttp1Request) -> bool {
        #[cfg(not(feature = "privacy-mode"))]
        {
            request
                .peer_addr
                .is_some_and(|addr| self.trusted_source_contains(addr.ip()))
        }
        #[cfg(feature = "privacy-mode")]
        {
            let _ = request;
            false
        }
    }

    #[cfg(not(feature = "otel-tracing"))]
    pub(crate) fn apply_traceparent(&self, _request: &mut NativeHttp1Request) {}

    #[cfg(all(feature = "otel-tracing", not(feature = "privacy-mode")))]
    fn trusted_source_contains(&self, address: IpAddr) -> bool {
        self.trusted_sources
            .iter()
            .any(|source| source.contains(address))
    }

    pub(crate) async fn admit_vhost(
        &self,
        ip: Option<IpAddr>,
        permits: &mut Vec<NativeConcurrencyPermit>,
    ) -> Result<(), AdmissionRejection> {
        if let Some(permit) = self
            .concurrency
            .acquire_scoped(&self.metrics_vhost, None)
            .await
            .map_err(AdmissionRejection::Concurrency)?
        {
            permits.push(permit);
        }
        apply_rate(self.rate_limit.check_scoped(&self.metrics_vhost, None, ip)).await
    }

    pub(crate) async fn admit_routes(
        &self,
        routes: &[Option<&NativeHttp1RouteProxyRoute>],
        ip: Option<IpAddr>,
        permits: &mut Vec<NativeConcurrencyPermit>,
    ) -> Result<(), AdmissionRejection> {
        for route in unique_routes(routes) {
            if let Some(permit) = route
                .concurrency
                .acquire_scoped(&self.metrics_vhost, Some(&route.name))
                .await
                .map_err(AdmissionRejection::Concurrency)?
            {
                permits.push(permit);
            }
        }
        apply_rate(self.check_route_rate_limits(routes, ip)).await
    }

    fn check_route_rate_limits(
        &self,
        routes: &[Option<&NativeHttp1RouteProxyRoute>],
        client_ip: Option<IpAddr>,
    ) -> NativeRateLimitDecision {
        let mut delay = None;
        for route in unique_routes(routes) {
            match route
                .rate_limit
                .check_scoped(&self.metrics_vhost, Some(&route.name), client_ip)
            {
                NativeRateLimitDecision::Allow => {}
                NativeRateLimitDecision::Delay(route_delay) => {
                    delay = Some(
                        delay.map_or(route_delay, |current: Duration| current.max(route_delay)),
                    );
                }
                decision => return decision,
            }
        }
        delay
            .map(NativeRateLimitDecision::Delay)
            .unwrap_or(NativeRateLimitDecision::Allow)
    }
}

pub(crate) enum AdmissionRejection {
    Concurrency(u16),
    Rate(u16),
}

impl AdmissionRejection {
    pub(crate) fn response(self) -> NativeHttp1Response {
        use fluxheim_observability::event::SecurityReason;
        let (status, body, reason) = match self {
            Self::Concurrency(status) => (
                status,
                "too many requests\n",
                SecurityReason::AdmissionRejected,
            ),
            Self::Rate(status) => (status, "rate limited\n", SecurityReason::RateLimit),
        };
        fluxheim_observability::operational::security(reason);
        NativeHttp1Response::new(status, "Too Many Requests", body)
            .with_retry_after_secs(1)
            .close_connection()
    }
}

async fn apply_rate(decision: NativeRateLimitDecision) -> Result<(), AdmissionRejection> {
    match decision {
        NativeRateLimitDecision::Allow => {}
        NativeRateLimitDecision::Delay(delay) => tokio::time::sleep(delay).await,
        NativeRateLimitDecision::Reject(status) => return Err(AdmissionRejection::Rate(status)),
    }
    Ok(())
}

fn unique_routes<'a>(
    routes: &'a [Option<&'a NativeHttp1RouteProxyRoute>],
) -> impl Iterator<Item = &'a NativeHttp1RouteProxyRoute> {
    routes
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(index, route)| {
            route.filter(|candidate| {
                !routes[..index]
                    .iter()
                    .flatten()
                    .any(|prior| std::ptr::eq(*candidate, *prior))
            })
        })
}

impl NativeHttp1RouteProxyRoute {
    pub(crate) fn request_body_timeout(&self) -> Option<Duration> {
        self.action.request_body_timeout()
    }

    fn prefix_len(&self) -> usize {
        self.matcher.prefix_len()
    }

    pub(crate) async fn handle(
        &self,
        request: NativeHttp1Request,
        public_url: (&str, Option<&str>),
    ) -> NativeHttp1Response {
        let cors_origin = self.response_headers.cors_response_origin(&request);
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        let compression_request = self
            .compression
            .as_ref()
            .map(|_| request.metadata_snapshot());
        #[cfg(feature = "wasm")]
        let mut response = self
            .action
            .handle_with_wasm_hooks(request, &self.wasm_hooks, public_url)
            .await;
        #[cfg(not(feature = "wasm"))]
        let mut response = self.action.handle(request, public_url).await;
        if response.local_rejection {
            return self.response_headers.rejection(response);
        }
        self.response_headers
            .apply_with_cors_origin(cors_origin.as_deref(), &mut response);
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        if let Some(compression) = &self.compression
            && let Some(compression_request) = compression_request.as_ref()
        {
            apply_native_response_compression(
                compression_request,
                &mut response,
                compression,
                Source::route(&self.action),
            )
            .await;
        }
        response
    }

    pub(crate) fn handles_connection_takeover(&self, request: &NativeHttp1Request) -> bool {
        self.action.handles_connection_takeover(request)
    }

    pub(crate) async fn handle_connection_takeover(
        &self,
        request: NativeHttp1Request,
        prebuffered: Vec<u8>,
        stream: NativeHttp1ConnectionStream,
    ) -> Result<(), NativeHttp1Error> {
        self.action
            .handle_connection_takeover(&self.response_headers, request, prebuffered, stream)
            .await
    }
}
