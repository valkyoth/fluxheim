use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::sync::Semaphore;

mod cache;
#[cfg(test)]
#[path = "native_http1_route_php/metrics_tests.rs"]
mod metrics_tests;
mod offload;
#[cfg(test)]
mod offload_tests;
mod paths;

use crate::native_http1_php::{
    NativePhpRequestPlan, NativePhpResponsePlan, NativePhpScriptResolve, PhpDeadline,
    native_php_execute_fpm, native_php_request_body, native_php_request_plan,
};
use crate::native_http1_route_proxy::NativeHttp1RouteProxyConfigError;
use crate::native_http1_route_rewrite::request_path_and_query;
use crate::{
    NativeHttp1ProxyConfigError, NativeHttp1Request, NativeHttp1Response, NativeHttp1StaticWeb,
};
use paths::{native_php_fpm_root, native_php_root};

#[derive(Clone, Debug)]
pub(crate) struct NativePhpFpmRoute {
    config: fluxheim_config::PhpConfig,
    cache: Option<Arc<crate::native_http1_proxy_memory_cache::NativeProxyMemoryCache>>,
    root: PathBuf,
    fpm_root: PathBuf,
    files: NativeHttp1StaticWeb,
    error_pages: Vec<NativePhpErrorPage>,
    vhost_name: String,
    _managed_fpm: Option<Arc<fluxheim_php_fpm::ManagedPhpFpmProcess>>,
    pools: Vec<Arc<fluxheim_php_fpm::PhpFpmPool>>,
    next_endpoint: Arc<AtomicUsize>,
    in_flight: Arc<Semaphore>,
    spool_slots: Arc<Semaphore>,
}

impl PartialEq for NativePhpFpmRoute {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.cache == other.cache
            && self.root == other.root
            && self.fpm_root == other.fpm_root
            && self.files == other.files
            && self.error_pages == other.error_pages
            && self.vhost_name == other.vhost_name
    }
}

impl Eq for NativePhpFpmRoute {}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NativePhpErrorPage {
    status: u16,
    path: String,
    web: NativeHttp1StaticWeb,
}

impl NativePhpFpmRoute {
    pub(crate) fn error_webs(&mut self) -> impl Iterator<Item = &mut NativeHttp1StaticWeb> {
        self.error_pages.iter_mut().map(|page| &mut page.web)
    }

    pub(crate) fn from_config(
        scope: impl std::fmt::Display,
        vhost_name: &str,
        metric_pool: &str,
        config: &fluxheim_config::PhpConfig,
        cache: Option<&fluxheim_config::CacheConfig>,
        route_name: Option<&str>,
        identity: Option<&[u8; 32]>,
    ) -> Result<Option<Self>, NativeHttp1RouteProxyConfigError> {
        if !config.enabled {
            return Ok(None);
        }
        config
            .validate_allowed_methods()
            .and_then(|_| config.validate_offload())
            .map_err(|_| {
                NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
            })?;
        let spool_limit = config.spool_capacity().map_err(|_| {
            NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
        })?;
        let scope = scope.to_string();
        let root = native_php_root(&scope, config).map_err(|_| {
            NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
        })?;
        let fpm_root = native_php_fpm_root(&scope, config, &root).map_err(|_| {
            NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
        })?;
        let files = NativeHttp1StaticWeb::from_config(&fluxheim_config::WebConfig {
            root: Some(root.clone()),
            index_files: vec![config.index.clone()],
            deny_dotfiles: true,
            public_extensions: None,
            directory_listing: fluxheim_config::DirectoryListingConfig::default(),
            cache_control: "private, no-store".to_owned(),
            expires: None,
        })
        .map_err(|_| NativeHttp1RouteProxyConfigError::StaticWeb)?
        .ok_or(NativeHttp1RouteProxyConfigError::StaticWeb)?;
        let error_pages = native_php_error_pages_from_config(config).map_err(|_| {
            NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
        })?;
        let cache = cache::page_cache(cache, config, vhost_name, route_name, identity)
            .map_err(NativeHttp1RouteProxyConfigError::Proxy)?;
        let mut runtime_config = config.clone();
        let managed_fpm =
            fluxheim_php_fpm::managed_php_fpm_from_config(&scope, metric_pool, &mut runtime_config)
                .map_err(|error| {
                    log::error!(
                        target: "fluxheim::php_fpm",
                        "{scope}: managed PHP-FPM startup failed: {error}"
                    );
                    NativeHttp1RouteProxyConfigError::Proxy(NativeHttp1ProxyConfigError::PhpFpm)
                })?;
        let pools = fluxheim_php_fpm::php_fpm_keepalive_pools_from_config(
            &runtime_config,
            vhost_name,
            metric_pool,
            crate::native_php_metrics::pool_metrics(),
        );
        runtime_config.fpm.mode = fluxheim_config::PhpFpmMode::External;
        Ok(Some(Self {
            config: runtime_config,
            cache,
            root,
            fpm_root,
            files,
            error_pages,
            vhost_name: vhost_name.to_owned(),
            _managed_fpm: managed_fpm,
            pools,
            next_endpoint: Arc::new(AtomicUsize::new(0)),
            in_flight: Arc::new(Semaphore::new(config.max_in_flight)),
            spool_slots: Arc::new(Semaphore::new(spool_limit)),
        }))
    }

    pub(crate) fn upload_plan(
        &self,
        method: &str,
        limit: Option<u64>,
    ) -> Option<crate::NativePhpUploadPlan> {
        if !self
            .config
            .allowed_methods
            .iter()
            .any(|allowed| allowed == method)
        {
            return None;
        }
        crate::NativePhpUploadPlan::new(&self.config, &self.spool_slots, limit)
    }

    pub(crate) fn owns_upload(&self, upload: &crate::native_php_upload::Received) -> bool {
        upload.belongs_to(&self.spool_slots)
    }

    pub(crate) const fn request_timeout_secs(&self) -> u64 {
        self.config.request_timeout_secs
    }

    pub(crate) async fn handle(
        &self,
        request: NativeHttp1Request,
        public_url: (&str, Option<&str>),
        resolved: Option<io::Result<NativePhpScriptResolve>>,
    ) -> NativeHttp1Response {
        let metrics =
            crate::native_php_metrics::PhpRequestMetrics::start(&self.vhost_name, &request.method);
        let response = self.handle_inner(request, public_url, resolved).await;
        metrics.finish(response.status());
        response
    }

    async fn handle_inner(
        &self,
        mut request: NativeHttp1Request,
        public_url: (&str, Option<&str>),
        resolved: Option<io::Result<NativePhpScriptResolve>>,
    ) -> NativeHttp1Response {
        if !self.config.allowed_methods.contains(&request.method) {
            let body = if request.method == "HEAD" {
                Vec::new()
            } else {
                b"method not allowed\n".to_vec()
            };
            return NativeHttp1Response::new(405, "Method Not Allowed", body)
                .with_header("allow", self.config.allowed_methods.join(", "))
                .close_connection();
        }
        let resolved = match resolved {
            Some(result) => result,
            None => {
                let Some((path, _)) = request_path_and_query(&request) else {
                    return NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                        .close_connection();
                };
                self.files.resolve_php_script(&self.config, &path, true)
            }
        };
        let script = match resolved {
            Ok(NativePhpScriptResolve::Execute(script)) => script,
            Ok(NativePhpScriptResolve::Decline | NativePhpScriptResolve::NotFound) => {
                return NativeHttp1Response::new(404, "Not Found", b"not found\n")
                    .close_connection();
            }
            Ok(NativePhpScriptResolve::Forbidden) => {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::PathRejected,
                );
                return NativeHttp1Response::new(403, "Forbidden", b"forbidden\n")
                    .close_connection();
            }
            Err(error) => {
                log::warn!(
                    target: "fluxheim::native_http1",
                    "native php-fpm script resolution failed: {error}"
                );
                return NativeHttp1Response::new(500, "Internal Server Error", b"internal error\n")
                    .close_connection();
            }
        };
        // FPM compares suffixes literally. Never let a case variant fall
        // through to a static handler or reach a differently configured pool.
        if self._managed_fpm.is_some()
            && !script.script_name.rsplit_once('.').is_some_and(|(_, ext)| {
                self.config
                    .allowed_extensions
                    .iter()
                    .any(|allowed| allowed == ext)
            })
        {
            return NativeHttp1Response::new(403, "Forbidden", b"forbidden\n").close_connection();
        }
        if script.directory_index {
            if !fluxheim_common::path_safety::safe_forward_path(public_url.0) {
                return NativeHttp1Response::new(400, "Bad Request", Vec::new()).close_connection();
            }
            if let Some(response) = crate::native_http1_static_web::directory_url_response(
                public_url.0,
                public_url.1,
                None,
            ) {
                return response.close_connection();
            }
        }
        let server_port = native_php_server_port(&self.config, &request);
        let mut plan = match native_php_request_plan(
            &request,
            &self.config,
            &self.root,
            &self.fpm_root,
            &script,
            &self.vhost_name,
            &server_port,
        ) {
            Ok(plan) => plan,
            Err(error) => {
                log::debug!(
                    target: "fluxheim::native_http1",
                    "native php-fpm request plan rejected request: {error}"
                );
                return NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                    .close_connection();
            }
        };
        if let Some(cache) = &self.cache {
            return Box::pin(self.cached(cache, &mut request, public_url, &mut plan)).await;
        }
        self.execute(&mut request, &plan).await.0
    }

    async fn execute(
        &self,
        request: &mut NativeHttp1Request,
        plan: &NativePhpRequestPlan,
    ) -> (NativeHttp1Response, bool) {
        let Ok(_permit) = Arc::clone(&self.in_flight).try_acquire_owned() else {
            fluxheim_observability::operational::security(
                fluxheim_observability::event::SecurityReason::AdmissionRejected,
            );
            return (
                NativeHttp1Response::new(503, "Service Unavailable", b"php busy\n")
                    .with_retry_after_secs(1)
                    .close_connection(),
                false,
            );
        };
        let deadline = PhpDeadline::new(std::time::Duration::from_secs(
            self.config.request_timeout_secs,
        ));
        let body = match deadline
            .run(native_php_request_body(
                request,
                &self.config,
                &self.spool_slots,
            ))
            .await
        {
            Ok(body) => body,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return (
                    NativeHttp1Response::new(503, "Service Unavailable", b"php busy\n")
                        .with_retry_after_secs(1)
                        .close_connection(),
                    false,
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::RequestLimit,
                );
                return (
                    NativeHttp1Response::new(413, "Payload Too Large", b"payload too large\n")
                        .close_connection(),
                    false,
                );
            }
            Err(error) => {
                if error.kind() == io::ErrorKind::TimedOut {
                    use fluxheim_observability::{
                        event::{EventData, FailureReason},
                        operational::emit,
                    };
                    emit(EventData::Error {
                        reason: FailureReason::PhpTimeout,
                        attempt: None,
                    });
                }
                log::warn!(
                    target: "fluxheim::native_http1",
                    "native php-fpm request body planning failed: {error}"
                );
                return (
                    NativeHttp1Response::new(502, "Bad Gateway", b"php-fpm failed\n")
                        .close_connection(),
                    false,
                );
            }
        };
        let result = native_php_execute_fpm(
            &self.vhost_name,
            &self.config,
            plan,
            body,
            &self.pools,
            self.next_endpoint.as_ref(),
            deadline,
        )
        .await;
        #[cfg(feature = "otel-otlp")]
        crate::native_request_telemetry::fields::php_result(&result);
        match result {
            Ok(NativePhpResponsePlan {
                response,
                intercept_status: Some(status),
                ..
            }) => (
                self.error_page_response(request, status)
                    .await
                    .unwrap_or(response),
                false,
            ),
            Ok(plan) => {
                let can_store = plan.offload.is_none() && !plan.cache_forbidden;
                (self.finish_response(request, plan).await, can_store)
            }
            Err(error) => {
                log::warn!(target: "fluxheim::native_http1", "native php-fpm request failed: {error}");
                (
                    NativeHttp1Response::new(502, "Bad Gateway", b"php-fpm failed\n")
                        .close_connection(),
                    false,
                )
            }
        }
    }

    pub(crate) fn resolve_for_fallback(
        &self,
        path: &str,
    ) -> Option<io::Result<NativePhpScriptResolve>> {
        let resolved = self.files.resolve_php_script(&self.config, path, true);
        match &resolved {
            Ok(NativePhpScriptResolve::Execute(_) | NativePhpScriptResolve::Forbidden) => {
                Some(resolved)
            }
            Ok(NativePhpScriptResolve::NotFound)
                if self.resolution_error_requires_php_fail_closed(path) =>
            {
                Some(resolved)
            }
            Ok(NativePhpScriptResolve::Decline | NativePhpScriptResolve::NotFound) => None,
            Err(error) if self.resolution_error_requires_php_fail_closed(path) => {
                log::warn!(
                    target: "fluxheim::native_http1",
                    "native php-fpm script pre-resolution failed; routing to php-fpm fail-closed path: {error}"
                );
                Some(resolved)
            }
            Err(error) => {
                log::warn!(
                    target: "fluxheim::native_http1",
                    "native php-fpm front-controller pre-resolution failed; deferring to static fallback before php-fpm: {error}"
                );
                None
            }
        }
    }

    fn resolution_error_requires_php_fail_closed(&self, path: &str) -> bool {
        let Some(parsed_script) = fluxheim_php_fpm::php_script_name_for_request(
            path,
            &self.config.index,
            self.config.path_info,
            &self.config.allowed_extensions,
        ) else {
            return true;
        };
        parsed_script.explicit_php
            || fluxheim_php_fpm::php_script_name_denied(
                &self.config.deny_path_prefixes,
                &parsed_script.script_name,
            )
    }

    async fn error_page_response(
        &self,
        request: &NativeHttp1Request,
        status: u16,
    ) -> Option<NativeHttp1Response> {
        let page = self.error_pages.iter().find(|page| page.status == status)?;
        page.web
            .handle_error_page_async(request, &page.path, status)
            .await
            .map(NativeHttp1Response::close_connection)
    }
}

fn native_php_error_pages_from_config(
    config: &fluxheim_config::PhpConfig,
) -> Result<Vec<NativePhpErrorPage>, NativeHttp1ProxyConfigError> {
    let mut pages = Vec::with_capacity(config.error_pages.len());
    for page in &config.error_pages {
        let web = NativeHttp1StaticWeb::from_config(&page.web)
            .map_err(|_| NativeHttp1ProxyConfigError::ErrorPages)?
            .ok_or(NativeHttp1ProxyConfigError::ErrorPages)?;
        pages.push(NativePhpErrorPage {
            status: page.status,
            path: page.path.clone(),
            web,
        });
    }
    Ok(pages)
}

fn native_php_server_port(
    config: &fluxheim_config::PhpConfig,
    request: &NativeHttp1Request,
) -> String {
    config
        .server_port
        .or_else(|| native_php_request_host(request).and_then(native_php_explicit_authority_port))
        .unwrap_or(if request.downstream_tls { 443 } else { 80 })
        .to_string()
}

fn native_php_request_host(request: &NativeHttp1Request) -> Option<&str> {
    request.headers.iter().find_map(|(name, value)| {
        name.eq_ignore_ascii_case("host")
            .then_some(value.trim())
            .filter(|value| !value.is_empty())
    })
}

fn native_php_explicit_authority_port(authority: &str) -> Option<u16> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (_, after_host) = rest.split_once(']')?;
        return after_host.strip_prefix(':')?.parse().ok();
    }
    let (_, port) = authority.rsplit_once(':')?;
    port.parse().ok()
}

#[cfg(test)]
mod tests;
