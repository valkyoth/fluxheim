//! Attach transport observations to the existing exactly-once completion guard.
use super::{AccessOutcome, CURRENT, Completion};
use crate::native_http1_proxy_metrics::{NativeProtocolEvent as Event, record_protocol};
use fluxheim_observability::event::AccessContext;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

#[derive(Clone, Copy)]
enum Kind {
    WebSocket,
    Grpc { streaming: bool },
}

pub(super) struct Call {
    kind: Kind,
    vhost: String,
    started: Instant,
    handshake: OnceLock<(u16, Instant)>,
    // 0: absent, 1..=17: canonical gRPC status + 1, 18: invalid or repeated.
    code: AtomicU8,
}

fn begin(vhost: &str, kind: Kind) {
    if cfg!(feature = "privacy-mode") {
        return;
    }
    let _ = CURRENT.try_with(|context| {
        if context.access.is_none() && !cfg!(feature = "metrics") && !cfg!(feature = "otel-otlp") {
            return;
        }
        context.call.get_or_init(|| {
            if let Kind::Grpc { streaming } = kind {
                record_protocol(vhost, Event::GrpcStarted { streaming });
            }
            Box::new(Call::new(vhost, kind))
        });
    });
}

pub(crate) fn grpc(vhost: &str, streaming: bool) {
    begin(vhost, Kind::Grpc { streaming });
}

pub(crate) fn websocket(vhost: &str) {
    begin(vhost, Kind::WebSocket);
}

pub(crate) fn handshake_written(status: u16) {
    let _ = CURRENT.try_with(|context| {
        if let Some(call) = context.call.get()
            && matches!(call.kind, Kind::WebSocket)
            && call.handshake.set((status, Instant::now())).is_ok()
        {
            record_protocol(
                &call.vhost,
                Event::Handshake {
                    status: Some(status),
                },
            );
        }
    });
}

impl Completion {
    pub(crate) fn grpc_trailers(&self, headers: &http::HeaderMap) {
        if let Some(call) = self.0.context.call.get() {
            call.trailers(headers);
        }
    }
}

impl Call {
    fn new(vhost: &str, kind: Kind) -> Self {
        Self {
            kind,
            vhost: vhost.to_owned(),
            started: Instant::now(),
            handshake: OnceLock::new(),
            code: AtomicU8::new(0),
        }
    }

    pub(super) fn response(&self, response: &crate::NativeHttp1Response) {
        if matches!(self.kind, Kind::Grpc { .. }) {
            for (name, value) in response.headers() {
                if name.eq_ignore_ascii_case("grpc-status") {
                    self.status(value.as_bytes());
                }
            }
            if let Some(trailers) = &response.trailers {
                self.trailers(trailers);
            }
        }
    }

    fn trailers(&self, headers: &http::HeaderMap) {
        for value in headers.get_all("grpc-status") {
            self.status(value.as_bytes());
        }
    }

    fn status(&self, value: &[u8]) {
        let code = match value {
            [digit @ b'0'..=b'9'] => digit - b'0' + 1,
            [b'1', digit @ b'0'..=b'6'] => digit - b'0' + 11,
            _ => 18,
        };
        if self
            .code
            .compare_exchange(0, code, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            self.code.store(18, Ordering::Relaxed);
        }
    }

    fn code(&self) -> Option<u8> {
        match self.code.load(Ordering::Relaxed) {
            value @ 1..=17 => Some(value - 1),
            _ => None,
        }
    }

    fn name(&self) -> &'static str {
        match self.kind {
            Kind::WebSocket => "websocket",
            Kind::Grpc { streaming: true } => "grpc_streaming",
            Kind::Grpc { streaming: false } => "grpc",
        }
    }

    pub(super) fn finish(
        &self,
        status: Option<u16>,
        outcome: AccessOutcome,
        access: Option<&mut AccessContext>,
    ) -> Option<u16> {
        if let Some(fields) = access {
            fields.set_protocol(self.name(), self.code());
        }
        match self.kind {
            Kind::Grpc { streaming } => {
                let code = self.code();
                let result = match outcome {
                    AccessOutcome::Cancelled => "cancelled",
                    AccessOutcome::Failed => "failed",
                    AccessOutcome::Completed if status != Some(200) => "http_error",
                    AccessOutcome::Completed if self.code.load(Ordering::Relaxed) == 18 => {
                        "invalid"
                    }
                    AccessOutcome::Completed if code.is_none() => "missing",
                    AccessOutcome::Completed => "completed",
                };
                record_protocol(
                    &self.vhost,
                    Event::GrpcFinished {
                        streaming,
                        result,
                        code,
                        elapsed: self.started.elapsed(),
                    },
                );
                status
            }
            Kind::WebSocket => match self.handshake.get() {
                Some((code, since)) => {
                    if *code == 101 {
                        record_protocol(
                            &self.vhost,
                            Event::TunnelFinished {
                                result: outcome.metric_label(),
                                elapsed: since.elapsed(),
                            },
                        );
                    }
                    Some(*code)
                }
                None => {
                    record_protocol(&self.vhost, Event::Handshake { status: None });
                    status
                }
            },
        }
    }

    #[cfg(feature = "otel-otlp")]
    pub(super) fn annotate(&self, span: &mut fluxheim_observability::TraceSpan) {
        span.application_protocol = Some(self.name().to_owned());
        span.grpc_status = self.code();
        if matches!(self.kind, Kind::Grpc { .. })
            && (self.code() != Some(0) || span.status_code != Some(200))
        {
            span.error = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc() -> Call {
        Call::new("site", Kind::Grpc { streaming: true })
    }

    #[test]
    fn only_a_single_canonical_grpc_status_is_reported() {
        for n in 0..=16 {
            let call = rpc();
            call.status(n.to_string().as_bytes());
            assert_eq!(call.code(), Some(n));
        }
        for invalid in [
            "00",
            "01",
            "17",
            "200",
            "-1",
            "",
            " 7",
            "7 ",
            "0,7",
            "not-a-code",
        ] {
            let call = rpc();
            call.status(invalid.as_bytes());
            assert_eq!(call.code(), None);
            assert_eq!(call.code.load(Ordering::Relaxed), 18);
        }
    }

    #[test]
    fn repeated_status_across_initial_headers_and_trailers_is_invalid() {
        let call = rpc();
        let response =
            crate::NativeHttp1Response::new(200, "OK", b"").with_header("GRPC-Status", "0");
        call.response(&response);
        assert_eq!(call.code(), Some(0));
        let mut trailers = http::HeaderMap::new();
        trailers.append("grpc-status", http::HeaderValue::from_static("0"));
        call.trailers(&trailers);
        assert_eq!(call.code(), None);
        trailers.append("grpc-status", http::HeaderValue::from_static("7"));
        let call = rpc();
        call.trailers(&trailers);
        assert_eq!(call.code(), None);
        let mut fields = AccessContext::default();
        fields.set_protocol(call.name(), call.code());
        let fields = serde_json::to_value(fields).unwrap();
        assert_eq!(fields["application_protocol"], "grpc_streaming");
        assert!(fields.get("grpc_status").is_none());
    }
}
