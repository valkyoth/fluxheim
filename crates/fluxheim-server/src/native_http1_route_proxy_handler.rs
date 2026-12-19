use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::native_http1_route_action::{write_takeover_rejection, write_takeover_response};
#[cfg(any(
    feature = "compression-brotli",
    feature = "compression-gzip",
    feature = "compression-zstd"
))]
use crate::native_http1_route_compression::{Source, apply_native_response_compression};
use crate::native_http1_route_grpc::native_grpc_rejection_response;
use crate::native_http1_route_proxy::{NativeHttp1RouteProxy, NativeHttp1RouteProxyRoute};
use crate::native_http1_route_redirect::https_redirect_response;
use crate::native_http1_route_rewrite::{
    NativeRouteRewritePolicy, request_path_and_query, rewrite_route_request,
};
#[cfg(feature = "wasm")]
use crate::native_http1_route_wasm::{
    NativeWasmHeaderContext, NativeWasmRouteContext, NativeWasmRouteOutcome, status_reason,
    wasm_access_rejection, wasm_access_rejection_status, wasm_request_header_rejection,
    wasm_response_header_failure, wasm_upgrade_supported,
};
use crate::native_request_telemetry::access as access_log;
use crate::{
    NativeHttp1ConnectionStream, NativeHttp1Error, NativeHttp1Handler, NativeHttp1Proxy,
    NativeHttp1Request, NativeHttp1Response,
};

impl NativeHttp1RouteProxy {
    #[cfg(feature = "php-fpm")]
    fn php_destination<'a>(
        &'a self,
        route: Option<&'a NativeHttp1RouteProxyRoute>,
    ) -> Option<&'a crate::native_http1_route_php::NativePhpFpmRoute> {
        match route {
            Some(route) => match &route.action {
                crate::native_http1_route_action::NativeHttp1RouteAction::PhpFpm(php) => Some(php),
                _ => None,
            },
            None => self.fallback_php.as_ref(),
        }
    }

    async fn admitted_response(&self, mut request: NativeHttp1Request) -> NativeHttp1Response {
        // Keep every acquired scope across early returns. The response owns the
        // permits through HTTP/1 writes, HTTP/2 flow control and streaming RPCs.
        let head = request.method == "HEAD";
        let mut permits = Vec::new();
        let mut response = async {
            let Some((path, query)) = request_path_and_query(&request) else {
                return NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                    .close_connection();
            };
            let preflight_method = self.local_preflight_method(&request, &path);
            let is_preflight = preflight_method.is_some();
            let route_method = preflight_method.unwrap_or(&request.method);
            let Ok(routes @ [selected_route, decoded, stripped]) = self.select_policy_routes(route_method, &path) else {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::PathRejected,
                );
                return NativeHttp1Response::new(400, "Bad Request", b"bad request\n").close_connection();
            };
            access_log::selection(&self.metrics_vhost, selected_route, &path);
            let headers = selected_route.map_or(&self.fallback_response_headers, |route| {
                &route.response_headers
            });
            if selected_route.is_none()
                && self.fallback_web.is_none()
                && self.fallback.is_none()
                && {
                    #[cfg(feature = "php-fpm")]
                    {
                        self.fallback_php.is_none()
                    }
                    #[cfg(not(feature = "php-fpm"))]
                    {
                        true
                    }
                }
            {
                return headers.rejection(
                    NativeHttp1Response::new(404, "Not Found", b"not found\n").close_connection(),
                );
            }
            let Some(client) = self.resolve_client(&request, selected_route) else {
                return headers.rejection(
                    NativeHttp1Response::new(400, "Bad Request", b"bad request\n").close_connection(),
                );
            };
            client.bind(&mut request);
            let client_ip = client.ip();
            access_log::client(client_ip);
            if !self.access_allows(&request, client_ip, &routes) {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::AuthorizationRejected,
                );
                return headers.rejection(
                    NativeHttp1Response::new(403, "Forbidden", b"forbidden\n").close_connection(),
                );
            }
            // Delay-mode rate limiting sleeps are still live downstream work.
            // Count them against concurrency so an attacker cannot park
            // unlimited delayed tasks outside the configured vhost/route cap.
            if let Err(rejection) = self.admit_vhost(client_ip, &mut permits).await {
                return headers.rejection(rejection.response());
            }
            #[cfg(feature = "wasm")]
            let dispatch_route = selected_route;
            #[cfg(feature = "wasm")]
            let selected_route = {
                match self
                    .wasm_route_decision(&request, &path, selected_route)
                    .await
                {
                    NativeWasmRouteResolution::Continue => selected_route,
                    NativeWasmRouteResolution::Select(route) => {
                        access_log::selection(&self.metrics_vhost, Some(route), &path);
                        if !routes
                            .into_iter()
                            .flatten()
                            .any(|checked| std::ptr::eq(checked, route))
                            && !route.access.allows_scoped(
                                &self.metrics_vhost,
                                Some(&route.name),
                                client_ip,
                                &request,
                            )
                        {
                            fluxheim_observability::operational::security(fluxheim_observability::event::SecurityReason::AuthorizationRejected);
                            return route.response_headers.rejection(
                                NativeHttp1Response::new(403, "Forbidden", b"forbidden\n")
                                    .close_connection(),
                            );
                        }
                        Some(route)
                    }
                    NativeWasmRouteResolution::Reject(response) => {
                        return headers.rejection(*response);
                    }
                }
            };
            #[cfg(feature = "wasm")]
            let headers = selected_route.map_or(&self.fallback_response_headers, |route| {
                &route.response_headers
            });
            if let Err(rejection) = self.admit_routes(
                &[decoded, stripped, selected_route], client_ip, &mut permits,
            ).await {
                return headers.rejection(rejection.response());
            }
            #[cfg(feature = "wasm")]
            if let Some(response) = wasm_access_rejection(
                self,
                &[dispatch_route, decoded, stripped, selected_route],
            )
            .await
            {
                return headers.rejection(response);
            }
            #[cfg(feature = "php-fpm")]
            if let Some(upload) = &request.body.php_upload
                && !self.php_destination(selected_route).is_some_and(|php| php.owns_upload(upload))
            {
                return headers.rejection(NativeHttp1Response::new(
                    400, "Bad Request", b"upload route changed\n",
                ).close_connection());
            }
            // A routing hook must never move a live body onto a buffered action.
            if request.body.grpc.is_some()
                && !selected_route.is_some_and(|r| r.grpc.enabled && r.grpc.streaming)
            {
                return headers.rejection(NativeHttp1Response::new(
                    400,
                    "Bad Request",
                    b"streaming route changed\n",
                ));
            }
            if !selected_route
                .is_some_and(NativeHttp1RouteProxyRoute::https_redirect_exempt_or_redirect)
                && let Some(response) =
                    https_redirect_response(&request, &self.https_redirect, headers)
            {
                return response;
            }
            if let Some(response) = headers.cors_preflight_response(&request) {
                return response;
            }
            if is_preflight {
                // A method-specific opt-out must neither inherit an OPTIONS grant
                // nor dispatch OPTIONS to an action selected for a different verb.
                return headers.rejection(crate::native_http1_cors::cors_rejection());
            }
            if let Some(route) = selected_route {
                if route.grpc.enabled {
                    crate::native_request_telemetry::protocol::grpc(&self.metrics_vhost, route.grpc.streaming);
                }
                if let Some(response) = native_grpc_rejection_response(&route.grpc, &request) {
                    return headers.rejection(response);
                }
                if route.grpc.streaming && request.body.grpc.is_none() {
                    return headers.rejection(NativeHttp1Response::new(
                        400,
                        "Bad Request",
                        b"streaming requires HTTP/2\n",
                    ));
                }
                if let Some(stream) = request.body.grpc.as_mut() {
                    let limit = route.max_request_body_bytes.or(self.max_request_body_bytes);
                    if !stream.restrict(limit, route.request_body_timeout()) {
                        return headers.rejection(NativeHttp1Response::new(
                            413,
                            "Payload Too Large",
                            b"payload too large\n",
                        ));
                    }
                }
                #[cfg(feature = "php-fpm")]
                if let crate::native_http1_route_action::NativeHttp1RouteAction::PhpFpm(php) =
                    &route.action
                {
                    php.preserve_cache_bypass(&mut request);
                }
                let captures = route.matcher.captures(&path);
                let rewrite_policy = NativeRouteRewritePolicy::new(
                    &captures,
                    route.strip_prefix.as_deref(),
                    route.rewrite_prefix.as_deref(),
                    route.rewrite_template.as_deref(),
                );
                let mut request =
                    match rewrite_route_request(request, rewrite_policy, &path, query.as_deref()) {
                        Some(request) => request,
                        None => {
                            return headers.rejection(
                                NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                                    .close_connection(),
                            );
                        }
                    };
                if route
                    .max_request_body_bytes
                    .or(self.max_request_body_bytes)
                    .is_some_and(|limit| (request.body.received_len() as u64) > limit)
                {
                    return headers.rejection(
                        NativeHttp1Response::new(413, "Payload Too Large", b"payload too large\n")
                            .close_connection(),
                    );
                }
                self.apply_traceparent(&mut request);
                if !route.apply_scoped_request_headers(&mut request, &captures, &client) {
                    return headers.rejection(
                        NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                            .close_connection(),
                    );
                }
                #[cfg(feature = "wasm")]
                let wasm_response_context = NativeWasmHeaderContext::from_path(&path);
                #[cfg(feature = "wasm")]
                if let Some(response) = wasm_request_header_rejection(
                    &route.wasm_hooks,
                    &mut request,
                    wasm_response_context,
                )
                .await
                {
                    return headers.rejection(response);
                }
                let response_metadata_method = request.method.clone();
                let mut response = route.handle(request, (&path, query.as_deref())).await;
                if response.local_rejection {
                    return response;
                }
                #[cfg(feature = "wasm")]
                if let Some(failure) = wasm_response_header_failure(
                    &route.wasm_hooks,
                    wasm_response_context,
                    &mut response,
                )
                .await
                {
                    return headers.rejection(failure);
                }
                route
                    .response_headers
                    .apply_digests_for_method(&response_metadata_method, &mut response);
                return response;
            }
            #[cfg(feature = "php-fpm")]
            let php_resolution = self
                .fallback_php
                .as_ref()
                .and_then(|php| php.resolve_for_fallback(&path));
            #[cfg(feature = "php-fpm")]
            let try_static = php_resolution.is_none();
            #[cfg(not(feature = "php-fpm"))]
            let try_static = true;
            if try_static && let Some(response) = self.fallback_web_response(&request, &path).await
            {
                return self.apply_wasm_response_headers(request, response).await;
            }
            #[cfg(feature = "php-fpm")]
            if let Some(php) = &self.fallback_php {
                php.preserve_cache_bypass(&mut request);
                let cors_origin = self
                    .fallback_response_headers
                    .cors_response_origin(&request);
                self.apply_traceparent(&mut request);
                self.fallback_php_headers.strip_identity_aliases(&mut request);
                if !self.fallback_php_headers.apply_resolved(&mut request, None, &[], &client) {
                    return headers.rejection(
                        NativeHttp1Response::new(400, "Bad Request", b"bad request\n").close_connection(),
                    );
                }
                #[cfg(feature = "wasm")]
                let wasm_response_context = NativeWasmHeaderContext::from_path(&path);
                #[cfg(feature = "wasm")]
                if let Some(response) = wasm_request_header_rejection(
                    &self.wasm_hooks,
                    &mut request,
                    wasm_response_context,
                )
                .await
                {
                    return headers.rejection(response);
                }
                let response_metadata_method = request.method.clone();
                #[cfg(any(
                    feature = "compression-brotli",
                    feature = "compression-gzip",
                    feature = "compression-zstd"
                ))]
                let compression_request = self
                    .fallback_compression
                    .as_ref()
                    .map(|_| request.metadata_snapshot());
                let mut response = php.handle(request, (&path, query.as_deref()), php_resolution).await;
                self.fallback_response_headers
                    .apply_with_cors_origin(cors_origin.as_deref(), &mut response);
                #[cfg(any(
                    feature = "compression-brotli",
                    feature = "compression-gzip",
                    feature = "compression-zstd"
                ))]
                if let (Some(compression), Some(metadata)) =
                    (&self.fallback_compression, compression_request.as_ref())
                {
                    apply_native_response_compression(metadata, &mut response, compression, Source::Application).await;
                }
                #[cfg(feature = "wasm")]
                if let Some(failure) = wasm_response_header_failure(
                    &self.wasm_hooks,
                    wasm_response_context,
                    &mut response,
                )
                .await
                {
                    return headers.rejection(failure);
                }
                self.fallback_response_headers
                    .apply_digests_for_method(&response_metadata_method, &mut response);
                return response;
            }
            if let Some(proxy) = &self.fallback {
                let response_metadata_method = request.method.clone();
                self.apply_traceparent(&mut request);
                #[cfg(feature = "wasm")]
                let wasm_response_context = NativeWasmHeaderContext::from_path(&path);
                #[cfg(feature = "wasm")]
                if let Some(response) = wasm_request_header_rejection(
                    &self.wasm_hooks,
                    &mut request,
                    wasm_response_context,
                )
                .await
                {
                    return headers.rejection(response);
                }
                let mut response = Box::pin(proxy.handle_inner(
                    request,
                    Some(client),
                    #[cfg(feature = "wasm")]
                    Some(&self.wasm_hooks),
                ))
                .await;
                if response.local_rejection {
                    return response;
                }
                #[cfg(feature = "wasm")]
                if let Some(failure) = wasm_response_header_failure(
                    &self.wasm_hooks,
                    wasm_response_context,
                    &mut response,
                )
                .await
                {
                    return headers.rejection(failure);
                }
                self.fallback_response_headers
                    .apply_digests_for_method(&response_metadata_method, &mut response);
                return response;
            }
            headers.rejection(
                NativeHttp1Response::new(404, "Not Found", b"not found\n").close_connection(),
            )
        }.await;
        // Local errors can return before the selected action handles HEAD.
        if head {
            response.suppress_head_body();
        }
        response.with_admission(permits)
    }
}

impl NativeHttp1Handler for NativeHttp1RouteProxy {
    fn handle<'a>(
        &'a self,
        request: NativeHttp1Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp1Response> + Send + 'a>> {
        Box::pin(self.admitted_response(request))
    }

    #[cfg(feature = "php-fpm")]
    fn php_upload_plan(&self, request: &NativeHttp1Request) -> Option<crate::NativePhpUploadPlan> {
        let (path, _) = request_path_and_query(request)?;
        if self.local_preflight_method(request, &path).is_some() {
            return None;
        }
        let route = self.select_route(&request.method, &path);
        let php = self.php_destination(route)?;
        #[cfg(feature = "wasm")]
        if self.wasm_hooks.has_route_decision()
            || route.is_some_and(|r| r.wasm_hooks.has_route_decision())
        {
            return None;
        }
        let limit = route
            .and_then(|r| r.max_request_body_bytes)
            .or(self.max_request_body_bytes);
        let client = self.resolve_client(request, route)?;
        php.upload_plan(&request.method, limit)
            .map(|plan| plan.for_client(client.ip()))
    }

    fn streams_grpc(&self, request: &NativeHttp1Request) -> bool {
        request_path_and_query(request)
            .and_then(|(path, _)| self.select_route(&request.method, &path))
            .is_some_and(|route| route.grpc.enabled && route.grpc.streaming)
    }

    fn request_body_timeout(&self, request: &NativeHttp1Request) -> Option<Duration> {
        let (path, _) = request_path_and_query(request)?;
        if let Some(route) = self.select_route(&request.method, &path) {
            return route.request_body_timeout();
        }
        #[cfg(feature = "php-fpm")]
        if let Some(php) = &self.fallback_php {
            return Some(Duration::from_secs(php.request_timeout_secs()));
        }
        self.fallback
            .as_ref()
            .and_then(NativeHttp1Proxy::request_body_timeout)
    }

    fn handles_connection_takeover(&self, request: &NativeHttp1Request) -> bool {
        let Some((path, _)) = request_path_and_query(request) else {
            return false;
        };
        if let Some(route) = self.select_route(&request.method, &path) {
            return route.handles_connection_takeover(request);
        }
        self.fallback
            .as_ref()
            .is_some_and(|proxy| proxy.handles_connection_takeover(request))
    }

    fn handle_connection_takeover<'a>(
        &'a self,
        request: NativeHttp1Request,
        prebuffered: Vec<u8>,
        stream: NativeHttp1ConnectionStream,
    ) -> Pin<Box<dyn Future<Output = Result<(), NativeHttp1Error>> + Send + 'a>> {
        Box::pin(async move {
            self.handle_connection_takeover_inner(request, prebuffered, stream)
                .await
        })
    }
}

#[cfg(feature = "wasm")]
enum NativeWasmRouteResolution<'a> {
    Continue,
    Select(&'a NativeHttp1RouteProxyRoute),
    Reject(Box<NativeHttp1Response>),
}

#[cfg(feature = "wasm")]
impl NativeHttp1RouteProxy {
    async fn wasm_route_decision<'a>(
        &'a self,
        request: &NativeHttp1Request,
        path: &str,
        selected_route: Option<&'a NativeHttp1RouteProxyRoute>,
    ) -> NativeWasmRouteResolution<'a> {
        let hooks = selected_route
            .map(|route| &route.wasm_hooks)
            .filter(|hooks| hooks.has_route_decision())
            .unwrap_or(&self.wasm_hooks);
        let context = NativeWasmRouteContext::from_request_path(request, path);
        match hooks.route_decision(context).await {
            NativeWasmRouteOutcome::Continue => NativeWasmRouteResolution::Continue,
            NativeWasmRouteOutcome::Select { route_name } => {
                if let Some(route) =
                    self.select_named_matching_route(&request.method, path, route_name)
                {
                    NativeWasmRouteResolution::Select(route)
                } else {
                    NativeWasmRouteResolution::Reject(Box::new(
                        NativeHttp1Response::new(
                            503,
                            "Service Unavailable",
                            b"wasm route decision unavailable\n",
                        )
                        .close_connection(),
                    ))
                }
            }
            NativeWasmRouteOutcome::Deny { status, reason } => {
                NativeWasmRouteResolution::Reject(Box::new(
                    NativeHttp1Response::new(
                        status,
                        status_reason(status),
                        format!("{reason}\n").into_bytes(),
                    )
                    .close_connection(),
                ))
            }
        }
    }
}

impl NativeHttp1RouteProxy {
    async fn handle_connection_takeover_inner(
        &self,
        mut request: NativeHttp1Request,
        prebuffered: Vec<u8>,
        mut stream: NativeHttp1ConnectionStream,
    ) -> Result<(), NativeHttp1Error> {
        let Some((path, query)) = request_path_and_query(&request) else {
            return write_takeover_rejection(
                &Default::default(),
                &mut stream,
                400,
                "Bad Request",
                b"bad request\n",
            )
            .await;
        };
        let Ok(routes @ [selected_route, decoded, stripped]) =
            self.select_policy_routes(&request.method, &path)
        else {
            fluxheim_observability::operational::security(
                fluxheim_observability::event::SecurityReason::PathRejected,
            );
            return write_takeover_rejection(
                &Default::default(),
                &mut stream,
                400,
                "Bad Request",
                b"bad request\n",
            )
            .await;
        };
        access_log::selection(&self.metrics_vhost, selected_route, &path);
        let headers = selected_route.map_or(&self.fallback_response_headers, |route| {
            &route.response_headers
        });
        if selected_route.is_none() && self.fallback.is_none() && {
            #[cfg(feature = "php-fpm")]
            {
                self.fallback_php.is_none()
            }
            #[cfg(not(feature = "php-fpm"))]
            {
                true
            }
        } {
            return write_takeover_rejection(
                headers,
                &mut stream,
                404,
                "Not Found",
                b"not found\n",
            )
            .await;
        }
        let Some(client) = self.resolve_client(&request, selected_route) else {
            return write_takeover_rejection(
                headers,
                &mut stream,
                400,
                "Bad Request",
                b"bad request\n",
            )
            .await;
        };
        client.bind(&mut request);
        let client_ip = client.ip();
        access_log::client(client_ip);
        if !self.access_allows(&request, client_ip, &routes) {
            return write_takeover_rejection(
                headers,
                &mut stream,
                403,
                "Forbidden",
                b"forbidden\n",
            )
            .await;
        }
        // Takeover writes directly to the socket, so this future owns the
        // admission until the handshake fails or the entire relay ends.
        let mut permits = Vec::new();
        let admission = async {
            self.admit_vhost(client_ip, &mut permits).await?;
            self.admit_routes(
                &[decoded, stripped, selected_route],
                client_ip,
                &mut permits,
            )
            .await
        }
        .await;
        if let Err(rejection) = admission {
            return write_takeover_response(
                &mut stream,
                headers.rejection(
                    rejection
                        .response()
                        .with_header("Content-Type", "text/plain"),
                ),
            )
            .await;
        }
        if !selected_route
            .is_some_and(NativeHttp1RouteProxyRoute::https_redirect_exempt_or_redirect)
            && let Some(response) = https_redirect_response(&request, &self.https_redirect, headers)
        {
            return write_takeover_response(&mut stream, response).await;
        }
        #[cfg(feature = "wasm")]
        if !wasm_upgrade_supported(self, &routes) {
            return write_takeover_rejection(
                headers,
                &mut stream,
                503,
                "Service Unavailable",
                b"wasm upgrade policy unavailable\n",
            )
            .await;
        }
        #[cfg(feature = "wasm")]
        if let Some((status, reason)) = wasm_access_rejection_status(self, &routes).await {
            return write_takeover_rejection(
                headers,
                &mut stream,
                status,
                status_reason(status),
                reason.as_bytes(),
            )
            .await;
        }
        if let Some(route) = selected_route {
            let captures = route.matcher.captures(&path);
            let rewrite_policy = NativeRouteRewritePolicy::new(
                &captures,
                route.strip_prefix.as_deref(),
                route.rewrite_prefix.as_deref(),
                route.rewrite_template.as_deref(),
            );
            let mut request =
                match rewrite_route_request(request, rewrite_policy, &path, query.as_deref()) {
                    Some(request) => request,
                    None => {
                        return write_takeover_rejection(
                            headers,
                            &mut stream,
                            400,
                            "Bad Request",
                            b"bad request\n",
                        )
                        .await;
                    }
                };
            if route
                .max_request_body_bytes
                .or(self.max_request_body_bytes)
                .is_some_and(|limit| (request.body.received_len() as u64) > limit)
            {
                return write_takeover_rejection(
                    headers,
                    &mut stream,
                    413,
                    "Payload Too Large",
                    b"payload too large\n",
                )
                .await;
            }
            if !route.apply_scoped_request_headers(&mut request, &captures, &client) {
                return write_takeover_rejection(
                    headers,
                    &mut stream,
                    400,
                    "Bad Request",
                    b"bad request\n",
                )
                .await;
            }
            return route
                .handle_connection_takeover(request, prebuffered, stream)
                .await;
        }
        if let Some(proxy) = &self.fallback {
            return proxy
                .handle_scoped_takeover(headers, request, prebuffered, stream, Some(client))
                .await;
        }
        #[cfg(feature = "php-fpm")]
        if self.fallback_php.is_some() {
            return write_takeover_rejection(
                headers,
                &mut stream,
                400,
                "Bad Request",
                b"unsupported upgrade target\n",
            )
            .await;
        }
        write_takeover_rejection(headers, &mut stream, 404, "Not Found", b"not found\n").await
    }

    async fn fallback_web_response(
        &self,
        request: &NativeHttp1Request,
        path: &str,
    ) -> Option<NativeHttp1Response> {
        let web = self.fallback_web.as_ref()?;
        let mut response = web.handle_optional_async(request, path).await?;
        self.fallback_response_headers
            .apply_for_request(request, &mut response);
        #[cfg(any(
            feature = "compression-brotli",
            feature = "compression-gzip",
            feature = "compression-zstd"
        ))]
        if let Some(compression) = &self.fallback_compression {
            apply_native_response_compression(
                request,
                &mut response,
                compression,
                Source::StaticFile,
            )
            .await;
        }
        Some(response)
    }

    #[cfg(feature = "wasm")]
    async fn apply_wasm_response_headers(
        &self,
        request: NativeHttp1Request,
        mut response: NativeHttp1Response,
    ) -> NativeHttp1Response {
        let context = NativeWasmHeaderContext::from_request(&request);
        if let Some(failure) =
            wasm_response_header_failure(&self.wasm_hooks, context, &mut response).await
        {
            return self.fallback_response_headers.rejection(failure);
        }
        self.fallback_response_headers
            .apply_digests_for_method(&request.method, &mut response);
        response
    }

    #[cfg(not(feature = "wasm"))]
    async fn apply_wasm_response_headers(
        &self,
        request: NativeHttp1Request,
        mut response: NativeHttp1Response,
    ) -> NativeHttp1Response {
        self.fallback_response_headers
            .apply_digests_for_method(&request.method, &mut response);
        response
    }
}

impl NativeHttp1RouteProxyRoute {
    fn apply_scoped_request_headers(
        &self,
        request: &mut NativeHttp1Request,
        captures: &crate::native_http1_route_matcher::RouteCaptures<'_>,
        client: &crate::native_forwarded_client::ForwardedClient,
    ) -> bool {
        self.request_headers.strip_identity_aliases(request);
        #[cfg(feature = "auth-request")]
        if let Some(auth) = self
            .action
            .proxy()
            .and_then(|proxy| proxy.auth_request.as_ref())
        {
            return self.request_headers.apply_resolved(
                request,
                Some(captures),
                auth.output_headers(),
                client,
            );
        }
        self.request_headers
            .apply_resolved(request, Some(captures), &[], client)
    }
}
