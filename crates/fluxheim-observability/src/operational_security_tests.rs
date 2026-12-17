use super::super::security::REASONS;
use super::*;

#[test]
fn each_reason_has_reserved_room_and_a_coalesced_alarm_even_when_full() {
    struct PausedOutput(Gate, Output);
    impl Write for PausedOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Blocked(self.0.clone()).write(bytes)?;
            self.1.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let gate = Gate::default();
    let output = Output::default();
    let dispatcher = Dispatcher::new(
        EventFormat::Json,
        Arc::new(|_| true),
        [
            Box::new(io::sink()),
            Box::new(PausedOutput(gate.clone(), output.clone())),
            Box::new(io::sink()),
        ],
    )
    .unwrap();
    let start = Instant::now();
    dispatcher.try_emit_at(security(), start);
    gate.wait_started();
    for i in 0..200 {
        dispatcher.try_emit_at(security(), start + Duration::from_secs(i / 100));
    }
    for (index, reason) in REASONS.into_iter().enumerate() {
        assert_eq!(index, reason as usize);
        if index != SecurityReason::HostRejected as usize {
            dispatcher.try_emit_at(EventData::Security { reason }, start);
        }
    }
    let status = dispatcher.status().security;
    gate.release();
    assert_eq!(status.accepted, QUEUE_CAPACITY as u64 + 1);
    assert_eq!(status.rate_limited, 1);
    assert_eq!(status.queue_full, 79);
    wait_until(|| dispatcher.status().security.written == status.accepted);
    dispatcher.shutdown(Duration::from_millis(500));
    let bytes = output.0.lock().unwrap();
    let records: Vec<serde_json::Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let alarms: Vec<_> = records
        .iter()
        .filter(|v| v.get("suppressed").is_some())
        .collect();
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0]["suppressed"], 80);
    assert_eq!(alarms[0]["data"]["reason"], "host_rejected");
    assert_eq!(alarms[0]["correlation"], serde_json::json!({}));
    assert!(
        records
            .iter()
            .any(|v| v["data"]["reason"] == "authentication_rejected")
    );
}

#[test]
fn concurrent_security_producers_do_not_lose_budget_to_lock_contention() {
    let dispatcher = Dispatcher::new(
        EventFormat::Json,
        Arc::new(|_| true),
        std::array::from_fn(|_| Box::new(io::sink()) as Writer),
    )
    .unwrap();
    let now = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| {
                for _ in 0..10 {
                    dispatcher.try_emit_at(security(), now);
                }
            });
        }
    });
    assert_eq!(dispatcher.status().security.accepted, 100);
    assert_eq!(dispatcher.status().security.rate_limited, 0);
    dispatcher.try_emit_at(security(), now);
    dispatcher.try_emit_at(
        EventData::Security {
            reason: SecurityReason::PathRejected,
        },
        now,
    );
    dispatcher.try_emit_at(security(), now + Duration::from_secs(1));
    assert_eq!(dispatcher.status().security.accepted, 102);
    assert_eq!(dispatcher.status().security.rate_limited, 1);
}

#[test]
fn pending_identifiers_are_wiped_and_encoder_debug_is_redacted() {
    use sanitization::SecureSanitize;
    assert!(std::mem::needs_drop::<PendingCorrelation>());
    assert!(std::mem::needs_drop::<AccessContext>());
    assert!(std::mem::needs_drop::<crate::event::EncodedEvent>());
    let mut ids = PendingCorrelation {
        request: [1; 128],
        request_len: 128,
        trace: [2; 32],
        span: [3; 16],
    };
    ids.secure_sanitize();
    assert_eq!(ids.request_len, 0);
    assert_eq!(ids.request, [0; 128]);
    assert_eq!(ids.trace, [0; 32]);
    assert_eq!(ids.span, [0; 16]);
    let event = StructuredEvent::capture(
        1,
        security(),
        None,
        CorrelationInput::default(),
        CapturePolicy::default(),
        true,
    )
    .unwrap();
    let encoded = event.encode(EventFormat::Json).unwrap();
    assert_eq!(format!("{encoded:?}"), "EncodedEvent([REDACTED])");
}
