//! Request-local OTLP observations. Never recover these from HTTP headers or access logs.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fluxheim_observability::{TraceContext, TraceSpan};

use super::{CURRENT, RequestContext};
use crate::NativeHttp1Response;

pub(super) fn request_span(
    context: &RequestContext,
    trace: TraceContext,
    status: Option<u16>,
    bytes: u64,
    error: bool,
    start: u128,
    attempt: Option<u32>,
) -> fluxheim_observability::TraceSpan {
    let mut span = fluxheim_observability::TraceSpan {
        trace_id: trace.trace_id_hex(),
        span_id: trace.span_id_hex(),
        parent_span_id: trace.parent_span_id_hex(),
        name: if attempt.is_some() {
            "Upstream attempt"
        } else {
            "HTTP request"
        }
        .to_owned(),
        method: format!("{:?}", context.method),
        vhost: String::new(),
        route: None,
        status_code: status,
        error: error || status.is_some_and(|status| status >= 500),
        start_time_unix_nanos: start,
        end_time_unix_nanos: fluxheim_observability::unix_time_nanos().max(start),
        request_body_bytes: context.request_bytes.filter(|_| attempt.is_none()),
        response_body_bytes: (attempt.is_none()
            && !error
            && status.is_some()
            && status != Some(101))
        .then_some(bytes),
        load_balancer_upstream_alias: None,
        load_balancer_retries: None,
        cache_phase: None,
        cache_lookup_duration_ms: None,
        cache_lock_wait_duration_ms: None,
        compression_encoding: None,
        php_runtime: None,
        php_outcome: None,
        geo_country: None,
        geo_asn: None,
        geo_policy: None,
        application_protocol: None,
        grpc_status: None,
        client: attempt.is_some(),
        attempt,
    };
    if attempt.is_none()
        && let Some(call) = context.call.get()
    {
        call.annotate(&mut span);
    }
    #[cfg(feature = "geoip")]
    if attempt.is_none()
        && let Some(geo) = &context.geo
    {
        geo.annotate(&mut span);
    }
    if let Some(fields) = &context.fields
        && let Ok(fields) = fields.lock()
    {
        fields.annotate(&mut span);
    }
    span
}

fn label(value: &str) -> Option<Arc<str>> {
    (!value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')))
    .then(|| Arc::from(value))
}

// Bind the selection to the transport attempt, not to the most recent request-wide
// selection. A peer lookup, a new range or a retry can have a different target.
#[derive(Clone, Default)]
pub(crate) enum Target {
    #[default]
    Other,
    Origin {
        alias: Option<Arc<str>>,
        retry: Option<u8>,
    },
    #[cfg(feature = "php-fpm")]
    FastCgi,
}

impl Target {
    pub(crate) fn origin(alias: Option<&str>, retry: Option<u8>) -> Self {
        Self::Origin {
            alias: alias.and_then(label),
            retry,
        }
    }

    fn annotate(&self, span: &mut TraceSpan) {
        if let Self::Origin { alias, retry } = self {
            span.load_balancer_upstream_alias = alias.as_deref().map(str::to_owned);
            span.load_balancer_retries = *retry;
        }
    }

    pub(super) fn attempt(&self, span: &mut TraceSpan, cancelled: bool) {
        self.annotate(span);
        #[cfg(feature = "php-fpm")]
        if matches!(self, Self::FastCgi) {
            span.php_runtime = Some("php-fpm".into());
            span.php_outcome = Some(
                if cancelled {
                    "cancelled"
                } else if span.error {
                    "transport_error"
                } else {
                    "transport_ok"
                }
                .into(),
            );
        }
        #[cfg(not(feature = "php-fpm"))]
        let _ = cancelled;
    }
}

#[derive(Default)]
pub(super) struct Fields {
    vhost: Option<Arc<str>>,
    route: Option<Arc<str>>,
    target: Target,
    cache: Option<&'static str>,
    lookup: Option<Duration>,
    wait: Option<Duration>,
    encoding: Option<&'static str>,
    php_outcome: Option<&'static str>,
}

impl Fields {
    pub(super) fn sampled(
        trace: Option<TraceContext>,
        exporting: bool,
    ) -> Option<Box<Mutex<Self>>> {
        (exporting && trace.is_some_and(|trace| trace.sampled()) && !cfg!(feature = "privacy-mode"))
            .then(Box::default)
    }

    pub(super) fn response(&mut self, response: &NativeHttp1Response) {
        self.cache = response
            .cache_status()
            .and_then(|status| match status.status.as_str() {
                "HIT" => Some("hit"),
                "MISS" => Some("miss"),
                "BYPASS" => Some("bypass"),
                "REVALIDATED" => Some("revalidated"),
                "EXPIRED" => Some("expired"),
                "STALE" => Some("stale"),
                "STALE-UPDATING" => Some("stale-updating"),
                "PEER-HIT" => Some("peer-hit"),
                _ => None,
            });
        self.encoding = self.encoding.filter(|coding| {
            response.headers().iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("content-encoding") && value == coding
            })
        });
    }

    pub(super) fn annotate(&self, span: &mut TraceSpan) {
        span.vhost = self.vhost.as_deref().unwrap_or_default().into();
        span.route = self.route.as_deref().map(str::to_owned);
        if !span.client {
            self.target.annotate(span);
            span.cache_phase = self.cache.map(str::to_owned);
            span.cache_lookup_duration_ms = self.lookup.map(|v| v.as_secs_f64() * 1000.0);
            span.cache_lock_wait_duration_ms = self.wait.map(|v| v.as_secs_f64() * 1000.0);
            span.compression_encoding = self.encoding.map(str::to_owned);
            if let Some(outcome) = self.php_outcome {
                span.php_runtime = Some("php-fpm".into());
                span.php_outcome = Some(outcome.into());
            }
        }
    }
}

fn update(f: impl FnOnce(&mut Fields)) {
    let _ = CURRENT.try_with(|context| {
        if let Some(fields) = &context.fields
            && let Ok(mut fields) = fields.lock()
        {
            f(&mut fields);
        }
    });
}

pub(super) fn selection(vhost: &str, route: Option<&str>) {
    update(|fields| {
        fields.vhost = label(vhost);
        fields.route = route.and_then(label);
    });
}

pub(super) fn selected(target: &Target) {
    if matches!(target, Target::Origin { .. }) {
        update(|fields| fields.target = target.clone());
    }
}

pub(crate) fn lookup(duration: Duration) {
    update(|fields| {
        fields.lookup = Some(fields.lookup.unwrap_or_default().saturating_add(duration))
    });
}

pub(crate) fn wait(duration: Duration) {
    update(|fields| fields.wait = Some(fields.wait.unwrap_or_default().saturating_add(duration)));
}

#[cfg(any(
    feature = "compression-gzip",
    feature = "compression-zstd",
    feature = "compression-brotli"
))]
pub(crate) fn compressed(encoding: &'static str) {
    update(|fields| fields.encoding = Some(encoding));
}

#[cfg(feature = "php-fpm")]
pub(crate) fn php_result<T>(result: &std::io::Result<T>) {
    update(|fields| {
        fields.php_outcome = Some(match result {
            Ok(_) => "response",
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => "timeout",
            Err(_) => "error",
        })
    });
}
