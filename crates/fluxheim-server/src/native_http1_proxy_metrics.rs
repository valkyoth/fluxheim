use std::sync::{Arc, OnceLock};
use std::time::Duration;

static NATIVE_CACHE_METRICS_RECORDER: OnceLock<Arc<dyn NativeCacheMetricsRecorder>> =
    OnceLock::new();
static NATIVE_PROXY_METRICS_RECORDER: OnceLock<Arc<dyn NativeProxyMetricsRecorder>> =
    OnceLock::new();

pub trait NativeCacheMetricsRecorder: Send + Sync + 'static {
    fn record_activity(&self, tier: &str, event: &str);

    fn record_activity_scope(&self, vhost: &str, route: Option<&str>, tier: &str, event: &str);

    fn record_evictions(&self, _vhost: &str, _route: Option<&str>, _tier: &str, _count: u64) {}

    fn record_operation_duration(
        &self,
        vhost: &str,
        route: Option<&str>,
        phase: &str,
        operation: &str,
        duration: Duration,
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProtocolEvent {
    Handshake {
        status: Option<u16>,
    },
    TunnelFinished {
        result: &'static str,
        elapsed: Duration,
    },
    GrpcStarted {
        streaming: bool,
    },
    GrpcFinished {
        streaming: bool,
        result: &'static str,
        code: Option<u8>,
        elapsed: Duration,
    },
}

pub(crate) fn record_protocol(vhost: &str, event: NativeProtocolEvent) {
    if !cfg!(feature = "privacy-mode")
        && let Some(recorder) = NATIVE_PROXY_METRICS_RECORDER.get()
    {
        recorder.record_protocol(vhost, event);
    }
}

pub trait NativeProxyMetricsRecorder: Send + Sync + 'static {
    fn record_protocol(&self, _vhost: &str, _event: NativeProtocolEvent) {}

    fn record_outcome(&self, vhost: &str, method: &str, status: u16);

    fn record_host_routing_rejection(&self, _reason: &str) {}

    fn record_edge_policy(
        &self,
        _vhost: &str,
        _route: Option<&str>,
        _policy: &'static str,
        _outcome: &'static str,
    ) {
    }
}

pub trait NativeWasmMetricsRecorder: Send + Sync + 'static {
    fn record_execution(&self, plugin: &str, phase: &str, outcome: &str, duration: Duration);

    fn record_admission_rejection(&self, plugin: &str, phase: &str, scope: &str);
}

pub fn install_native_cache_metrics_recorder(
    recorder: Arc<dyn NativeCacheMetricsRecorder>,
) -> bool {
    NATIVE_CACHE_METRICS_RECORDER.set(recorder).is_ok()
}

pub fn install_native_proxy_metrics_recorder(
    recorder: Arc<dyn NativeProxyMetricsRecorder>,
) -> bool {
    NATIVE_PROXY_METRICS_RECORDER.set(recorder).is_ok()
}

static NATIVE_WASM_METRICS_RECORDER: OnceLock<Arc<dyn NativeWasmMetricsRecorder>> = OnceLock::new();

pub fn install_native_wasm_metrics_recorder(recorder: Arc<dyn NativeWasmMetricsRecorder>) -> bool {
    NATIVE_WASM_METRICS_RECORDER.set(recorder).is_ok()
}

pub(crate) fn record_native_cache_activity(tier: &'static str, event: &'static str) {
    if let Some(recorder) = NATIVE_CACHE_METRICS_RECORDER.get() {
        recorder.record_activity(tier, event);
    }
}

pub(crate) fn record_native_cache_evictions(
    vhost: &str,
    route: Option<&str>,
    tier: &'static str,
    count: u64,
) {
    if let Some(recorder) = NATIVE_CACHE_METRICS_RECORDER.get() {
        recorder.record_evictions(vhost, route, tier, count);
    }
}

pub(crate) fn record_native_cache_activity_scope(
    vhost: &str,
    route: Option<&str>,
    tier: &'static str,
    event: &'static str,
) {
    if let Some(recorder) = NATIVE_CACHE_METRICS_RECORDER.get() {
        recorder.record_activity_scope(vhost, route, tier, event);
    }
}

pub(crate) fn record_native_cache_operation_duration(
    vhost: &str,
    route: Option<&str>,
    phase: &'static str,
    operation: &'static str,
    duration: Duration,
) {
    if let Some(recorder) = NATIVE_CACHE_METRICS_RECORDER.get() {
        recorder.record_operation_duration(vhost, route, phase, operation, duration);
    }
}

pub(crate) fn record_native_proxy_outcome(vhost: &str, method: &str, status: u16) {
    if let Some(recorder) = NATIVE_PROXY_METRICS_RECORDER.get() {
        recorder.record_outcome(vhost, method, status);
    }
}

pub(crate) fn record_edge_policy(
    vhost: &str,
    route: Option<&str>,
    policy: &'static str,
    outcome: &'static str,
) {
    if !cfg!(feature = "privacy-mode")
        && let Some(recorder) = NATIVE_PROXY_METRICS_RECORDER.get()
    {
        recorder.record_edge_policy(vhost, route, policy, outcome);
    }
}

pub(crate) fn record_native_host_routing_rejection(reason: &'static str) {
    fluxheim_observability::operational::security(
        fluxheim_observability::event::SecurityReason::HostRejected,
    );
    if let Some(recorder) = NATIVE_PROXY_METRICS_RECORDER.get() {
        recorder.record_host_routing_rejection(reason);
    }
}

#[cfg(feature = "wasm")]
pub(crate) fn record_native_wasm_execution(
    plugin: &str,
    phase: &'static str,
    outcome: &'static str,
    duration: Duration,
) {
    use fluxheim_observability::{
        event::{FailureReason, SecurityReason},
        operational::{failure, security},
    };
    // These labels are selected by the execution owner, not supplied by the module.
    match outcome {
        "deny" => security(SecurityReason::WasmDenied),
        "trap" => failure(FailureReason::WasmTrap),
        "timeout" => failure(FailureReason::WasmTimeout),
        "error" => failure(FailureReason::WasmExecution),
        _ => {}
    }
    if let Some(recorder) = NATIVE_WASM_METRICS_RECORDER.get() {
        recorder.record_execution(plugin, phase, outcome, duration);
    }
}

#[cfg(feature = "wasm")]
pub(crate) fn record_native_wasm_admission_rejection(
    plugin: &str,
    phase: &'static str,
    scope: &'static str,
) {
    fluxheim_observability::operational::security(
        fluxheim_observability::event::SecurityReason::AdmissionRejected,
    );
    if let Some(recorder) = NATIVE_WASM_METRICS_RECORDER.get() {
        recorder.record_admission_rejection(plugin, phase, scope);
    }
}
