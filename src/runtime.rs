use std::error::Error;

use crate::config::Config;

#[cfg(feature = "proxy")]
#[path = "handoff/mod.rs"]
pub(crate) mod handoff;
#[cfg(feature = "proxy")]
#[path = "runtime_process_files.rs"]
mod process_files;

#[cfg(feature = "proxy")]
#[path = "runtime_background.rs"]
mod runtime_background;
#[cfg(all(feature = "proxy", feature = "acme-client"))]
use runtime_background::AcmeRenewalBackgroundService;
#[cfg(all(feature = "proxy", feature = "cache"))]
use runtime_background::CacheStalePurgerBackgroundService;
#[cfg(feature = "proxy")]
use runtime_background::DownstreamCertificateReloader;
#[cfg(all(feature = "proxy", feature = "metrics-otlp"))]
use runtime_background::MetricsOtlpBackgroundService;
#[cfg(all(feature = "proxy", feature = "acme-client", unix))]
use runtime_background::certificate_reload_control_service;
#[cfg(all(
    feature = "proxy",
    feature = "acme-client",
    feature = "tls-rustls-backend",
    not(feature = "tls-openssl")
))]
#[path = "runtime_acme_alpn.rs"]
mod runtime_acme_alpn;
#[cfg(all(feature = "proxy", feature = "cache", feature = "metrics"))]
use runtime_background::{CacheRuntimeMetricsBackgroundService, record_cache_runtime_metrics};

#[cfg(feature = "proxy")]
#[path = "runtime_admin.rs"]
mod runtime_admin;
#[cfg(feature = "proxy")]
#[path = "runtime_cutover.rs"]
mod runtime_cutover;
#[cfg(feature = "proxy")]
#[path = "runtime_drain.rs"]
mod runtime_drain;
#[cfg(all(test, feature = "proxy"))]
use runtime_cutover::native_runtime_manifest_preview;
#[cfg(feature = "proxy")]
use runtime_cutover::{
    log_native_http1_proxy_cutover_summary, log_native_runtime_cutover_summary,
    log_native_runtime_manifest_preview, validate_native_http1_router_factory,
};

#[cfg(feature = "proxy")]
#[path = "runtime_logging.rs"]
mod runtime_logging;
#[cfg(feature = "proxy")]
#[path = "runtime_readiness.rs"]
mod runtime_readiness;
#[cfg(feature = "proxy")]
use runtime_logging::init_logging;
#[cfg(feature = "proxy")]
pub(crate) use runtime_logging::status as logging_status;
#[cfg(feature = "proxy")]
#[path = "runtime_shutdown.rs"]
mod runtime_shutdown;
#[cfg(feature = "proxy")]
#[path = "runtime_socket_activation.rs"]
mod runtime_socket_activation;
#[cfg(feature = "proxy")]
use runtime_shutdown::{
    native_runtime_shutdown_grace, native_runtime_shutdown_timeout,
    wait_native_runtime_shutdown_signal,
};
#[cfg(feature = "proxy")]
pub fn run(config: Config) -> Result<(), Box<dyn Error + Send + Sync>> {
    run_process(config, None)
}

#[cfg(feature = "proxy")]
fn run_process(
    config: Config,
    worker: Option<handoff::Worker>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    config.validate()?;
    crate::cli::validate_compiled_module_config(&config)?;
    if worker.is_some() != config.server.process.handoff_slot.is_some() {
        return Err(
            "native handoff requires supervisor startup with a configuration source".into(),
        );
    }
    let _pid = if worker.is_none() {
        process_files::PidFile::acquire(&config.server.process)?
    } else {
        None
    };
    let _logging = init_logging(&config)?;
    #[cfg(feature = "acme")]
    if fluxheim_acme::reconcile_managed_challenges(&config).is_err() {
        log::error!(
            "ACME orphan cleanup incomplete; inspect challenge storage before the next renewal"
        );
    }
    #[cfg(all(feature = "tls-rustls-backend", not(feature = "tls-openssl")))]
    crate::tls::install_rustls_crypto_provider()?;
    #[cfg(any(
        feature = "tls",
        feature = "tls-rustls-backend",
        feature = "tls-openssl"
    ))]
    crate::tls::validate_fips_runtime_config(&config)?;

    #[cfg(feature = "load-balancer")]
    fluxheim_load_balancer::set_admin_hmac_sha256(|context, key, message| {
        crate::internal_crypto::admin_hmac_sha256_or_abort(
            crate::internal_crypto::admin_mac_provider(),
            context,
            key,
            message,
        )
    })?;
    #[cfg(all(feature = "load-balancer", feature = "metrics"))]
    fluxheim_load_balancer::set_load_balancer_event_recorder(
        crate::metrics::record_load_balancer_event,
    );
    #[cfg(all(
        feature = "tls-rustls-backend",
        feature = "metrics",
        not(feature = "tls-openssl")
    ))]
    fluxheim_tls::set_pending_managed_certificate_recorder(record_pending_managed_certificate);

    let server_plan = fluxheim_server::ServerPlan::from_config(&config)?;
    if matches!(
        server_plan.native_runtime_target_adapter(),
        fluxheim_server::RuntimeAdapterKind::NativeRuntime
    ) {
        return run_native_runtime(config, server_plan, worker);
    }
    let blockers = server_plan
        .native_runtime_cutover_summary()
        .blockers()
        .iter()
        .map(|blocker| blocker.key())
        .collect::<Vec<_>>()
        .join(",");
    Err(format!("native runtime launch blocked; blockers={blockers}").into())
}

#[cfg(feature = "proxy")]
const NATIVE_RUNTIME_MAX_BLOCKING_THREADS: usize = 384;

#[cfg(feature = "proxy")]
fn run_native_runtime(
    config: Config,
    server_plan: fluxheim_server::ServerPlan,
    worker: Option<handoff::Worker>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    log_native_runtime_cutover_summary(&server_plan);
    log_native_runtime_manifest_preview(&server_plan);
    log_native_http1_proxy_cutover_summary(&server_plan);
    validate_native_http1_router_factory(&config, &server_plan)?;

    let threads = server_plan.process().threads().max(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .max_blocking_threads(NATIVE_RUNTIME_MAX_BLOCKING_THREADS)
        .enable_all()
        .build()?;
    runtime.block_on(run_native_runtime_async(config, server_plan, worker))
}

#[cfg(feature = "proxy")]
async fn run_native_runtime_async(
    config: Config,
    server_plan: fluxheim_server::ServerPlan,
    mut worker: Option<handoff::Worker>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let launch_plan = server_plan.native_runtime_launch_plan()?;

    #[cfg(feature = "metrics")]
    {
        crate::metrics::init()?;
        crate::metrics::install_native_cache_metrics_recorder(
            config.metrics.enabled || config.metrics.otlp.enabled,
        );
        crate::metrics::record_config(&config);
    }

    #[cfg_attr(not(feature = "load-balancer"), allow(unused_mut))]
    let mut native_proxy_runtime = if server_plan
        .service(fluxheim_server::ServiceKind::ProxyHttp)
        .is_some()
    {
        Some(
            runtime_socket_activation::bind_native_proxy_runtime(
                &config,
                &server_plan,
                worker.as_mut().map(handoff::Worker::take_listeners),
            )
            .await?,
        )
    } else {
        None
    };
    #[cfg(all(feature = "tls-rustls-backend", not(feature = "tls-openssl")))]
    let native_certificate_reloader = native_proxy_runtime
        .as_ref()
        .and_then(fluxheim_server::NativeHttp1ProxyRuntime::rustls_certificate_resolver)
        .map(DownstreamCertificateReloader::Rustls);
    #[cfg(all(feature = "tls-openssl", not(feature = "tls-rustls-backend")))]
    let native_certificate_reloader = native_proxy_runtime
        .as_ref()
        .and_then(fluxheim_server::NativeHttp1ProxyRuntime::openssl_certificate_store)
        .map(DownstreamCertificateReloader::Openssl);
    #[cfg(not(any(
        all(feature = "tls-rustls-backend", not(feature = "tls-openssl")),
        all(feature = "tls-openssl", not(feature = "tls-rustls-backend"))
    )))]
    let native_certificate_reloader: Option<DownstreamCertificateReloader> = None;
    let native_router_reloader = native_proxy_runtime
        .as_ref()
        .map(fluxheim_server::NativeHttp1ProxyRuntime::router_reloader);
    #[cfg(all(
        feature = "acme-client",
        feature = "tls-rustls-backend",
        not(feature = "tls-openssl")
    ))]
    let _challenge_channel =
        runtime_acme_alpn::bind(&config, native_certificate_reloader.as_ref())?;
    reject_unsupported_native_background_tasks(
        &launch_plan,
        native_certificate_reloader.is_some(),
    )?;
    #[cfg(feature = "load-balancer")]
    let native_load_balancer_admin_pools = native_proxy_runtime
        .as_ref()
        .map(fluxheim_server::NativeHttp1ProxyRuntime::load_balancer_admin_pools)
        .unwrap_or_default();
    #[cfg(feature = "load-balancer")]
    let native_load_balancer_services = native_proxy_runtime
        .as_mut()
        .map(fluxheim_server::NativeHttp1ProxyRuntime::take_load_balancer_services)
        .unwrap_or_default();
    let supervisor = fluxheim_runtime::NativeBackgroundSupervisor::new();
    let mut background_readiness = runtime_readiness::BackgroundReadiness::new();
    let mut background_handles = Vec::new();

    #[cfg(feature = "stream-proxy")]
    if let Some(stream_service_spec) =
        server_plan.service(fluxheim_server::ServiceKind::StreamProxy)
    {
        for service in crate::stream_proxy::stream_background_services_from_config(&config)? {
            log::info!("{} enabled", stream_service_spec.name());
            background_handles.push(background_readiness.spawn(&supervisor, service.into_native()));
        }
    }

    #[cfg(feature = "udp-proxy")]
    if let Some(udp_service_spec) = server_plan.service(fluxheim_server::ServiceKind::UdpProxy) {
        for service in crate::udp_proxy::udp_background_services_from_config(&config)? {
            log::info!("{} enabled", udp_service_spec.name());
            background_handles.push(background_readiness.spawn(&supervisor, service.into_native()));
        }
    }

    #[cfg(feature = "metrics")]
    if let Some(metrics_service_spec) =
        server_plan.service(fluxheim_server::ServiceKind::MetricsHttp)
    {
        if let Some(metrics_service) =
            crate::metrics::metrics_background_service_from_config(&config.metrics)?
        {
            log::info!("{} enabled", metrics_service_spec.name());
            background_handles
                .push(background_readiness.spawn(&supervisor, metrics_service.into_native()));
        }

        #[cfg(feature = "cache")]
        if let Some(task) =
            server_plan.background_task(fluxheim_runtime::BackgroundTaskKind::CacheMetrics)
        {
            record_cache_runtime_metrics();
            background_handles.push(
                background_readiness.spawn(
                    &supervisor,
                    crate::background::background_service_for_spec(
                        task,
                        CacheRuntimeMetricsBackgroundService,
                    )
                    .into_native(),
                ),
            );
        }

        #[cfg(feature = "metrics-otlp")]
        if let Some(task) =
            server_plan.background_task(fluxheim_runtime::BackgroundTaskKind::MetricsExport)
        {
            if let Some(exporter) =
                crate::metrics_otlp::MetricsOtlpExporter::from_config(&config.metrics.otlp)?
            {
                background_handles.push(
                    background_readiness.spawn(
                        &supervisor,
                        crate::background::background_service_for_spec(
                            task,
                            MetricsOtlpBackgroundService { exporter },
                        )
                        .into_native(),
                    ),
                );
            }
            log::info!("OTLP metrics export enabled");
        }
    }

    #[cfg(feature = "cache")]
    if let Some(task) =
        server_plan.background_task(fluxheim_runtime::BackgroundTaskKind::CacheStalePurge)
    {
        log::info!(
            "cache stale disk purger enabled; interval={}s limit={} batches={}",
            config.cache_purger.interval_secs,
            config.cache_purger.limit,
            config.cache_purger.batches
        );
        background_handles.push(
            background_readiness.spawn(
                &supervisor,
                crate::background::background_service_for_spec(
                    task,
                    CacheStalePurgerBackgroundService {
                        config: config.cache_purger.clone(),
                    },
                )
                .into_native(),
            ),
        );
    }

    #[cfg(feature = "load-balancer")]
    if let Some(load_balancer_service_spec) =
        server_plan.service(fluxheim_server::ServiceKind::LoadBalancerHealthChecks)
    {
        for service in native_load_balancer_services {
            log::info!("{} enabled", load_balancer_service_spec.name());
            background_handles
                .push(background_readiness.spawn(&supervisor, service.into_native_service()));
        }
    }

    #[cfg(feature = "acme-client")]
    let activation =
        runtime_background::ActivationMonitor::new(&config, native_certificate_reloader);
    #[cfg(feature = "acme-client")]
    if let Some(monitor) = &activation {
        background_handles.push(background_readiness.spawn(&supervisor, monitor.service()));
    }

    #[cfg(all(feature = "acme-client", unix))]
    if let Some(task) =
        server_plan.background_task(fluxheim_runtime::BackgroundTaskKind::CertificateReload)
        && let Some(service) = certificate_reload_control_service(
            task,
            server_plan.certificate_reload_control(),
            activation,
        )?
    {
        background_handles.push(background_readiness.spawn(&supervisor, service.into_native()));
    }

    #[cfg(feature = "acme-client")]
    if let Some(task) =
        server_plan.background_task(fluxheim_runtime::BackgroundTaskKind::AcmeRenewal)
    {
        background_handles.push(
            background_readiness.spawn(
                &supervisor,
                crate::background::background_service_for_spec(
                    task,
                    AcmeRenewalBackgroundService {
                        config: config.clone(),
                    },
                )
                .into_native(),
            ),
        );
    }

    let mut admin_runtime = runtime_admin::PreparedAdminRuntime::prepare(
        &config,
        &server_plan,
        native_router_reloader,
        #[cfg(feature = "load-balancer")]
        native_load_balancer_admin_pools.clone(),
    )
    .await?;
    if let Some(admin_runtime) = &mut admin_runtime
        && let Some(watchdog) = admin_runtime.take_watchdog()
    {
        log::info!("admin self-healing watchdog enabled");
        background_handles.push(background_readiness.spawn(&supervisor, watchdog.into_native()));
    }

    let readiness = background_readiness.wait(&supervisor).await;
    runtime_shutdown::check_critical_failure(&supervisor)?;
    readiness?;
    let mut critical_handles = Vec::new();
    let mut noncritical_handles = Vec::new();
    for handle in background_handles {
        match fluxheim_runtime::CriticalBackgroundJoinHandle::try_from(handle) {
            Ok(handle) => critical_handles.push(handle),
            Err(handle) => noncritical_handles.push(handle),
        }
    }
    let watchdog = supervisor.spawn_critical_watchdog(critical_handles);
    let control = match worker {
        Some(worker) => {
            let mut shutdown = supervisor.shutdown_view();
            tokio::select! {
                _ = shutdown.wait_for_shutdown() => {
                    runtime_shutdown::check_critical_failure(&supervisor)?;
                    return Err("runtime stopped before worker activation".into());
                }
                prepared = worker.prepared() => Some(prepared?),
            }
        }
        None => None,
    };
    let proxy_runtime = native_proxy_runtime.map(|runtime| runtime.start(&supervisor));
    let admin_tasks = admin_runtime
        .map_or_else(runtime_admin::NativeAdminListenerTasks::new, |runtime| {
            runtime.start(&supervisor)
        });
    let mut runtime_tasks = runtime_drain::NativeRuntimeTasks::new(
        proxy_runtime,
        admin_tasks,
        noncritical_handles,
        watchdog,
    );
    let drain_timeout = native_runtime_shutdown_timeout(launch_plan.process());
    let fail_on_timeout = launch_plan.process().fail_on_drain_timeout();
    runtime_shutdown::check_critical_failure(&supervisor)?;
    if let Err(error) = runtime_readiness::notify_ready() {
        log::error!(
            target: "fluxheim::native_runtime",
            "native runtime readiness notification failed after listener startup: {error}"
        );
        let _ = supervisor.shutdown();
        runtime_tasks.drain(drain_timeout, fail_on_timeout).await?;
        return Err(error.into());
    }
    log::info!("native runtime started");
    if let Some(control) = &control {
        control.ready()?;
    }
    let normal_shutdown = runtime_shutdown::wait_for_stop(&supervisor, async {
        tokio::select! {
            () = wait_native_runtime_shutdown_signal() => true,
            normal = async {
                match control {
                    Some(control) => control.wait().await,
                    None => std::future::pending().await,
                }
            } => normal,
        }
    })
    .await;
    runtime_readiness::notify_stopping();

    if normal_shutdown && let Some(grace) = native_runtime_shutdown_grace(launch_plan.process()) {
        log::info!(
            "native runtime shutdown signal received; grace period={}s",
            grace.as_secs()
        );
        supervisor.shutdown_view().sleep_or_shutdown(grace).await;
    }

    let _ = supervisor.shutdown();
    log::info!(
        "native runtime draining established work; timeout={}s",
        drain_timeout.as_secs()
    );
    let result = runtime_tasks.drain(drain_timeout, fail_on_timeout).await;
    // Include static pools without background services and changes made
    // by requests that completed after the health workers stopped.
    #[cfg(feature = "load-balancer")]
    for pool in native_load_balancer_admin_pools {
        pool.load_balancer.flush_after_shutdown().await;
    }
    #[cfg(any(feature = "metrics-otlp", feature = "otel-otlp"))]
    let _ = tokio::task::spawn_blocking(fluxheim_observability::shutdown_exports).await;
    runtime_shutdown::check_critical_failure(&supervisor)?;
    result
}

#[cfg(feature = "proxy")]
use runtime_readiness::reject_unsupported_native_background_tasks;

#[cfg(all(
    feature = "proxy",
    feature = "metrics",
    any(
        all(feature = "tls-rustls-backend", not(feature = "tls-openssl")),
        feature = "tls-openssl"
    )
))]
fn record_pending_managed_certificate() {
    crate::metrics::record_acme_event("pending");
}

#[cfg(all(test, feature = "proxy", feature = "acme-client"))]
fn acme_background_service_enabled(config: &Config) -> bool {
    runtime_background::acme_background_service_enabled(config)
}

#[cfg(not(feature = "proxy"))]
pub fn run(_config: Config) -> Result<(), Box<dyn Error + Send + Sync>> {
    Err("no runnable Fluxheim module is enabled; enable the `proxy` feature".into())
}

#[cfg(all(test, feature = "proxy"))]
#[path = "runtime_tests.rs"]
mod tests;
