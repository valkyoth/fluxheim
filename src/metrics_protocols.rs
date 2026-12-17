use super::bounded::{HistogramVec, IntCounterVec, IntGaugeVec};
use fluxheim_server::NativeProtocolEvent;
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{Error, HistogramOpts, Opts};
use std::sync::OnceLock;

static PROTOCOLS: OnceLock<Protocols> = OnceLock::new();

pub(super) fn init() -> Result<(), Error> {
    if PROTOCOLS.get().is_none() {
        let metrics = Protocols::new()?;
        prometheus::register(Box::new(metrics.clone()))?;
        let _ = PROTOCOLS.set(metrics);
    }
    Ok(())
}

pub(super) fn record(vhost: &str, event: NativeProtocolEvent) {
    if let Some(metrics) = PROTOCOLS.get() {
        metrics.record(vhost, event);
    }
}

#[derive(Clone)]
struct Protocols {
    handshakes: IntCounterVec,
    tunnels: IntCounterVec,
    active_tunnels: IntGaugeVec,
    tunnel_duration: HistogramVec,
    calls: IntCounterVec,
    active_calls: IntGaugeVec,
    call_duration: HistogramVec,
}

impl Protocols {
    fn new() -> Result<Self, Error> {
        let outcome = &["vhost", "outcome"];
        let rpc = &["vhost", "mode"];
        Ok(Self {
            handshakes: IntCounterVec::new(
                Opts::new(
                    "fluxheim_websocket_handshakes_total",
                    "WebSocket takeover attempts by handshake outcome.",
                ),
                outcome,
            )?,
            tunnels: IntCounterVec::new(
                Opts::new(
                    "fluxheim_websocket_tunnels_total",
                    "WebSocket tunnels ended by outcome.",
                ),
                outcome,
            )?,
            active_tunnels: IntGaugeVec::new(
                Opts::new(
                    "fluxheim_websocket_tunnels_active",
                    "WebSocket tunnels after a written 101 response.",
                ),
                &["vhost"],
            )?,
            tunnel_duration: HistogramVec::new(
                HistogramOpts::new(
                    "fluxheim_websocket_tunnel_duration_seconds",
                    "Lifetime after the 101 response until the tunnel ended.",
                )
                .buckets(vec![
                    0.1, 1., 5., 15., 30., 60., 120., 300., 900., 1800., 3600., 14400.,
                ]),
                &["vhost"],
            )?,
            calls: IntCounterVec::new(
                Opts::new(
                    "fluxheim_grpc_calls_total",
                    "Completed gRPC route calls by canonical code or terminal outcome.",
                ),
                &["vhost", "mode", "status"],
            )?,
            active_calls: IntGaugeVec::new(
                Opts::new(
                    "fluxheim_grpc_calls_active",
                    "In-flight gRPC route calls including stream delivery.",
                ),
                rpc,
            )?,
            call_duration: HistogramVec::new(
                HistogramOpts::new(
                    "fluxheim_grpc_call_duration_seconds",
                    "Time from gRPC route validation to downstream completion.",
                )
                .buckets(vec![
                    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1., 5., 10., 30., 60., 300.,
                ]),
                rpc,
            )?,
        })
    }

    fn record(&self, vhost: &str, event: NativeProtocolEvent) {
        let mode = |streaming| if streaming { "streaming" } else { "unary" };
        match event {
            NativeProtocolEvent::Handshake { status } => {
                let outcome = match status {
                    Some(101) => {
                        self.active_tunnels.with_label_values(&[vhost]).inc();
                        "accepted"
                    }
                    Some(500..=599) => "failed",
                    Some(_) => "rejected",
                    None => "incomplete",
                };
                self.handshakes.with_label_values(&[vhost, outcome]).inc();
            }
            NativeProtocolEvent::TunnelFinished { result, elapsed } => {
                self.active_tunnels.with_label_values(&[vhost]).dec();
                self.tunnels.with_label_values(&[vhost, result]).inc();
                self.tunnel_duration
                    .with_label_values(&[vhost])
                    .observe(elapsed.as_secs_f64());
            }
            NativeProtocolEvent::GrpcStarted { streaming } => {
                self.active_calls
                    .with_label_values(&[vhost, mode(streaming)])
                    .inc();
            }
            NativeProtocolEvent::GrpcFinished {
                streaming,
                result,
                code,
                elapsed,
            } => {
                let number;
                let label = match (result, code) {
                    ("completed", Some(n @ 0..=16)) => {
                        number = n.to_string();
                        &number
                    }
                    ("failed" | "cancelled" | "missing" | "http_error", _) => result,
                    _ => "invalid",
                };
                let mode = mode(streaming);
                self.active_calls.with_label_values(&[vhost, mode]).dec();
                self.calls.with_label_values(&[vhost, mode, label]).inc();
                self.call_duration
                    .with_label_values(&[vhost, mode])
                    .observe(elapsed.as_secs_f64());
            }
        }
    }

    fn collectors(&self) -> [&dyn Collector; 7] {
        [
            &self.handshakes,
            &self.tunnels,
            &self.active_tunnels,
            &self.tunnel_duration,
            &self.calls,
            &self.active_calls,
            &self.call_duration,
        ]
    }
}

impl Collector for Protocols {
    fn desc(&self) -> Vec<&Desc> {
        self.collectors().iter().flat_map(|c| c.desc()).collect()
    }
    fn collect(&self) -> Vec<MetricFamily> {
        self.collectors().iter().flat_map(|c| c.collect()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn only_a_written_upgrade_opens_a_tunnel_and_every_exit_releases_it() {
        let metrics = Protocols::new().unwrap();
        let active = metrics.active_tunnels.with_label_values(&["app"]);
        for (status, outcome) in [
            (None, "incomplete"),
            (Some(403), "rejected"),
            (Some(502), "failed"),
        ] {
            metrics.record("app", NativeProtocolEvent::Handshake { status });
            assert_eq!(
                metrics
                    .handshakes
                    .with_label_values(&["app", outcome])
                    .get(),
                1
            );
            assert_eq!(active.get(), 0);
        }
        for result in ["completed", "failed", "cancelled"] {
            metrics.record("app", NativeProtocolEvent::Handshake { status: Some(101) });
            assert_eq!(active.get(), 1);
            metrics.record(
                "app",
                NativeProtocolEvent::TunnelFinished {
                    result,
                    elapsed: Duration::from_secs(2),
                },
            );
            assert_eq!(metrics.tunnels.with_label_values(&["app", result]).get(), 1);
            assert_eq!(active.get(), 0);
        }
        assert_eq!(
            metrics
                .tunnel_duration
                .with_label_values(&["app"])
                .get_sample_count(),
            3
        );
    }

    #[test]
    fn grpc_codes_and_terminal_outcomes_are_separate_from_http_success() {
        let metrics = Protocols::new().unwrap();
        for (streaming, mode) in [(false, "unary"), (true, "streaming")] {
            let active = metrics.active_calls.with_label_values(&["app", mode]);
            for (result, code, label) in [
                ("completed", Some(0), "0"),
                ("completed", Some(7), "7"),
                ("cancelled", Some(0), "cancelled"),
                ("failed", None, "failed"),
                ("missing", None, "missing"),
                ("completed", Some(17), "invalid"),
                ("http_error", Some(0), "http_error"),
            ] {
                metrics.record("app", NativeProtocolEvent::GrpcStarted { streaming });
                assert_eq!(active.get(), 1);
                metrics.record(
                    "app",
                    NativeProtocolEvent::GrpcFinished {
                        streaming,
                        result,
                        code,
                        elapsed: Duration::from_millis(10),
                    },
                );
                assert_eq!(
                    metrics.calls.with_label_values(&["app", mode, label]).get(),
                    1
                );
                assert_eq!(active.get(), 0);
            }
            assert_eq!(
                metrics
                    .call_duration
                    .with_label_values(&["app", mode])
                    .get_sample_count(),
                7
            );
        }
    }
}
