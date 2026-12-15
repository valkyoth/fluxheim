use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

static RECORDER: OnceLock<Arc<dyn NativePhpMetricsRecorder>> = OnceLock::new();

pub trait NativePhpMetricsRecorder: Send + Sync + 'static {
    fn record_request(
        &self,
        vhost: &str,
        method: &str,
        status: Option<u16>,
        outcome: &'static str,
        duration: Duration,
    );

    fn record_retry(&self, _vhost: &str, _reason: &'static str) {}
    fn record_pool_event(&self, _vhost: &str, _pool: &str, _event: &str) {}
    fn record_pool_idle(&self, _vhost: &str, _pool: &str, _idle: usize) {}
    fn record_stderr(&self, _vhost: &str, _state: &'static str) {}
}

pub fn install_native_php_metrics_recorder(recorder: Arc<dyn NativePhpMetricsRecorder>) -> bool {
    RECORDER.set(recorder).is_ok()
}

fn diagnostics() -> Option<&'static dyn NativePhpMetricsRecorder> {
    if cfg!(feature = "privacy-mode") {
        return None;
    }
    RECORDER.get().map(Arc::as_ref)
}

pub(crate) fn pool_metrics() -> fluxheim_php_fpm::PhpFpmPoolMetrics {
    fluxheim_php_fpm::PhpFpmPoolMetrics::new(
        |vhost, pool, event| {
            if let Some(recorder) = diagnostics() {
                recorder.record_pool_event(vhost, pool, event);
            }
        },
        |vhost, pool, idle| {
            if let Some(recorder) = diagnostics() {
                recorder.record_pool_idle(vhost, pool, idle);
            }
        },
    )
}

pub(crate) fn retry(vhost: &str, reason: &'static str) {
    if let Some(recorder) = diagnostics() {
        recorder.record_retry(vhost, reason);
    }
}

pub(crate) fn stderr(vhost: &str, php: &fluxheim_config::PhpConfig, data: &[u8]) {
    if data.is_empty() || !php.stderr_log || cfg!(feature = "privacy-mode") {
        return;
    }
    let limit = php.stderr_max_bytes.as_u64().min(1024 * 1024) as usize;
    let bytes = data.len().min(limit);
    let state = if bytes < data.len() {
        "truncated"
    } else {
        "observed"
    };
    if let Some(recorder) = diagnostics() {
        recorder.record_stderr(vhost, state);
    }
    use fluxheim_config::PhpStderrLogLevel;
    let level = match php.stderr_log_level {
        PhpStderrLogLevel::Debug => log::Level::Debug,
        PhpStderrLogLevel::Info => log::Level::Info,
        PhpStderrLogLevel::Warn => log::Level::Warn,
        PhpStderrLogLevel::Error => log::Level::Error,
    };
    // Backend text can contain any part of the application request. Only
    // fixed classes and a capped size are safe to give the bounded logger.
    let class = stderr_class(&data[..bytes]);
    log::log!(target: "fluxheim::php_fpm::stderr", level,
        "PHP FastCGI STDERR: class={class} bytes={bytes} state={state}");
}

fn stderr_class(mut data: &[u8]) -> &'static str {
    if let Some(text) = data.strip_prefix(b"PHP message: ") {
        data = text;
    }
    for (prefix, class) in [
        (b"PHP Warning:".as_slice(), "warning"),
        (b"PHP Notice:", "notice"),
        (b"PHP Deprecated:", "deprecated"),
        (b"PHP Fatal error:", "fatal"),
        (b"PHP Parse error:", "parse"),
    ] {
        if data.starts_with(prefix) {
            return class;
        }
    }
    "other"
}

pub(crate) struct PhpRequestMetrics<'a> {
    recorder: Option<&'a dyn NativePhpMetricsRecorder>,
    vhost: &'a str,
    method: &'static str,
    started: Instant,
    status: Option<u16>,
}

impl<'a> PhpRequestMetrics<'a> {
    pub(crate) fn start(vhost: &'a str, method: &str) -> Self {
        Self {
            recorder: RECORDER.get().map(Arc::as_ref),
            vhost,
            method: fluxheim_observability::metrics_method_bucket(method),
            started: Instant::now(),
            status: None,
        }
    }

    pub(crate) fn finish(mut self, status: u16) {
        self.status = Some(status);
    }
}

impl Drop for PhpRequestMetrics<'_> {
    fn drop(&mut self) {
        if let Some(recorder) = self.recorder {
            recorder.record_request(
                self.vhost,
                self.method,
                self.status,
                if self.status.is_some() {
                    "response"
                } else {
                    "cancelled"
                },
                self.started.elapsed(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::stderr_class;

    #[test]
    fn php_stderr_taxonomy_is_closed_for_binary_and_partial_input() {
        for (text, expected) in [
            ("PHP message: PHP Warning: data", "warning"),
            ("PHP Fatal error: data", "fatal"),
            ("PHP Parse error: data", "parse"),
            ("PHP Notice: data", "notice"),
            ("PHP Deprecated: data", "deprecated"),
            ("PHP Notice", "other"),
            ("unrecognized", "other"),
        ] {
            assert_eq!(stderr_class(text.as_bytes()), expected);
        }
        assert_eq!(stderr_class(&[255, 0, 13, 10, 27]), "other");
    }
}
