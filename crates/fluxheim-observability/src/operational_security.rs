use super::*;
use crate::event::SecurityReason;

pub(super) const REASONS: [SecurityReason; 9] = [
    SecurityReason::AuthenticationRejected,
    SecurityReason::AuthorizationRejected,
    SecurityReason::HostRejected,
    SecurityReason::RequestLimit,
    SecurityReason::RateLimit,
    SecurityReason::AdmissionRejected,
    SecurityReason::PathRejected,
    SecurityReason::WasmDenied,
    SecurityReason::InvalidTraceContext,
];

#[derive(Default)]
pub(super) struct ReasonState {
    window: Option<(Instant, u32)>,
    queued: usize,
    suppressed: u64,
}

// Each reason owns one queue slot. All remaining slots are shared.
#[derive(Default)]
pub(super) struct SecurityBudget {
    pub(super) states: Mutex<[ReasonState; REASONS.len()]>,
}

impl SecurityBudget {
    pub(super) fn admit(&self, reason: SecurityReason, now: Instant, c: &Counters) -> bool {
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        let shared_used: usize = states.iter().map(|s| s.queued.saturating_sub(1)).sum();
        let state = &mut states[reason as usize];
        if !within_budget(&mut state.window, now) {
            increment(&c.rate_limited);
        } else if state.queued != 0 && shared_used >= QUEUE_CAPACITY - REASONS.len() {
            increment(&c.queue_full);
        } else {
            state.queued += 1;
            return true;
        }
        state.suppressed = state.suppressed.saturating_add(1);
        false
    }

    pub(super) fn release(&self, reason: SecurityReason) {
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut states[reason as usize];
        state.queued = state.queued.saturating_sub(1);
    }

    // Fixed side counters cannot be displaced by queued records. Drain only
    // on the security worker and never hold the budget lock during sink I/O.
    pub(super) fn report(&self, writer: &mut Writer, format: EventFormat) -> io::Result<()> {
        let counts: [u64; REASONS.len()] = {
            let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
            std::array::from_fn(|i| std::mem::take(&mut states[i].suppressed))
        };
        for (reason, count) in REASONS.into_iter().zip(counts) {
            if count == 0 {
                continue;
            }
            let event = StructuredEvent::capture(
                u64::try_from(crate::unix_time_nanos()).unwrap_or(u64::MAX),
                EventData::Security { reason },
                None,
                CorrelationInput::default(),
                CapturePolicy::default(),
                true,
            )
            .ok_or_else(|| io::Error::other("security summary capture failed"))?;
            let encoded = event
                .with_suppressed(count)
                .encode(format)
                .map_err(io::Error::other)?;
            writer.write_all(encoded.as_bytes())?;
            writer.flush()?;
        }
        Ok(())
    }
}
