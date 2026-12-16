use super::*;
use fluxheim_observability::event::AuditOperation;

pub(super) fn busy() -> AdminResponse {
    error_response(StatusCode::CONFLICT, "snapshot_transition_in_progress")
}

pub(super) fn uncertain(error: &impl std::fmt::Display) -> AdminResponse {
    log::error!("snapshot transition bookkeeping failed: {error}");
    json_response(StatusCode::INTERNAL_SERVER_ERROR,
        br#"{"status":"error","error":"snapshot_state_uncertain","operation_may_have_completed":true}"#)
}

impl AdminApp {
    // Hold through the whole mutation, including its initial expiry check.
    // Never queue a confirm/report behind a switch to a different candidate.
    pub(super) fn begin_snapshot_request(
        &self,
        operation: Option<AuditOperation>,
    ) -> Result<Option<std::sync::RwLockWriteGuard<'_, ()>>, AdminResponse> {
        let changes_snapshot = matches!(
            operation,
            Some(
                AuditOperation::Snapshot
                    | AuditOperation::Reload
                    | AuditOperation::Rollback
                    | AuditOperation::SelfHeal
            )
        );
        if !changes_snapshot && !self.recovery_due()? {
            return Ok(None);
        }
        let guard = self.snapshot_transition.try_write().map_err(|_| busy())?;
        if let Some(response) = self.enforce_deadline_locked()
            && !response.status.is_success()
        {
            return Err(response);
        }
        Ok(changes_snapshot.then_some(guard))
    }

    pub(super) fn enforce_self_healing_deadline(&self) -> Option<AdminResponse> {
        if !self.recovery_due().ok()? {
            return None;
        }
        let _guard = self.snapshot_transition.try_write().ok()?;
        self.enforce_deadline_locked()
    }

    // Idle watches and concurrent readers do not take exclusive ownership.
    // The writer repeats this check before any rollback decision.
    fn recovery_due(&self) -> Result<bool, AdminResponse> {
        if !self.self_healing_enabled {
            return Ok(false);
        }
        let _guard = self.snapshot_transition.try_read().map_err(|_| busy())?;
        let expired = self.validation_expired();
        Ok(self
            .lock_runtime_state()
            .rollback_required(expired, self.max_error_rate_per_mille)
            .is_some())
    }

    pub(super) fn repeat_or_conflict(
        &self,
        snapshot: &ConfigSnapshot,
        config: &Config,
    ) -> Option<AdminResponse> {
        if !self.self_healing_enabled {
            return None;
        }
        let state = self.runtime_state();
        let same = state.runtime_snapshot.as_deref() == Some(snapshot.id.as_str());
        if let Some(pending) = state.pending_validation.as_ref()
            && (!same || pending.target_snapshot != snapshot.id)
        {
            return Some(error_response(
                StatusCode::CONFLICT,
                "snapshot_validation_pending",
            ));
        }
        if !same {
            return None;
        }
        if self.current_config.load().as_ref() != config {
            return Some(error_response(
                StatusCode::CONFLICT,
                "running snapshot content differs",
            ));
        }
        Some(json_response_value(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "snapshot": snapshot.id,
                "impact": "noop",
                "live_apply": false,
                "unchanged": true,
            }),
        ))
    }

    // Save the confirmed rollback target before exposing a new candidate.
    // If construction fails the old router still serves; restore its record.
    pub(super) fn activate_candidate(
        &self,
        id: &str,
        impact: &str,
        config: &Config,
    ) -> Result<(), AdminResponse> {
        let previous = self.runtime_state();
        if previous.pending_validation.is_some() {
            return Err(error_response(
                StatusCode::CONFLICT,
                "snapshot_validation_pending",
            ));
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(self.validation_window_secs))
            .ok_or_else(|| {
                error_response(StatusCode::BAD_REQUEST, "validation window is too long")
            })?;
        let mut next = previous.clone();
        next.record_applied_snapshot(
            id.to_owned(),
            impact.to_owned(),
            SnapshotApplyMode::Reload,
            true,
            self.validation_window_secs,
            unix_secs(),
        );
        self.store
            .save_runtime_state(&next)
            .map_err(|error| internal_error_response(&error))?;
        if let Err(error) = self.reload_proxy_from_config(config) {
            self.store
                .save_runtime_state(&previous)
                .map_err(|e| uncertain(&e))?;
            return Err(internal_error_response(&error));
        }
        *self.lock_runtime_state() = next;
        self.set_validation_deadline(Some(deadline));
        Ok(())
    }

    // Only expose confirmation or successful health evidence after persistence.
    pub(super) fn persist_progress(&self, next: SnapshotRuntimeState) -> Result<(), AdminResponse> {
        self.store
            .save_runtime_state(&next)
            .map_err(|e| uncertain(&e))?;
        let completed = next.pending_validation.is_none();
        *self.lock_runtime_state() = next;
        if completed {
            self.set_validation_deadline(None);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod fixture {
    use std::{cell::RefCell, io};

    type BeforeApply = Box<dyn FnOnce() -> io::Result<()>>;
    thread_local! {
        pub(in crate::admin) static BEFORE_APPLY: RefCell<Option<BeforeApply>> = const { RefCell::new(None) };
    }

    pub(in crate::admin) fn before_apply() -> io::Result<()> {
        BEFORE_APPLY.take().map_or(Ok(()), |hook| hook())
    }
}
