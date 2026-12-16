use crate::{SnapshotError, SnapshotRuntimeState, SnapshotStore};
use fluxheim_config::{Config, reload::classify_reload};

/// The deployment source decides what runs. The selected pointer is never an
/// instruction to apply a configuration during startup.
pub struct ReconciledRuntime {
    pub state: SnapshotRuntimeState,
    pub restored_previous: bool,
}

impl SnapshotStore {
    pub fn reconcile_startup(&self, running: &Config) -> Result<ReconciledRuntime, SnapshotError> {
        self.with_store_lock(|| {
            let mut state = self.load_runtime_state()?.unwrap_or_default();
            let selected = self.current_id()?;
            let original = state.clone();
            let mut restored_previous = false;
            if let Some(pending) = &state.pending_validation {
                let previous = pending
                    .previous_snapshot
                    .as_deref()
                    .ok_or_else(inconsistent)?;
                let target = pending.target_snapshot.as_str();
                let retrying_publication = pending.rollback_attempts > 0
                    && state.runtime_snapshot.as_deref() == Some(previous);
                if !running.admin.self_healing.enabled
                    || (state.runtime_snapshot.as_deref() != Some(target) && !retrying_publication)
                    || state.known_good_snapshot.as_deref() != Some(previous)
                    || target == previous
                {
                    return Err(inconsistent());
                }
                let candidate = self.rollback_candidate(Some(target))?;
                let baseline = self.rollback_candidate(Some(previous))?;
                if !classify_reload(&candidate.config, &baseline.config).is_snapshot_safe() {
                    return Err(inconsistent());
                }
                if let Some(id) = selected
                    .as_deref()
                    .filter(|id| *id != previous && *id != target)
                {
                    self.load_snapshot_config_bytes(id)?;
                }
                if &candidate.config != running
                    || (retrying_publication && &baseline.config == running)
                {
                    if &baseline.config != running {
                        return Err(inconsistent());
                    }
                    // Booting the verified rollback source is itself recovery.
                    // Leave the independently selected CLI pointer untouched.
                    state.complete_rollback(previous.to_owned());
                    restored_previous = true;
                } else if retrying_publication {
                    // This process actually started on the candidate again.
                    // Keep the failed rollback pending for the watchdog.
                    state.runtime_snapshot = Some(target.to_owned());
                }
            } else {
                // Check only the bounded set of recorded references, never
                // search the history for a convenient matching configuration.
                let mut matched = None;
                let mut seen = std::collections::BTreeSet::new();
                for id in [
                    state.runtime_snapshot.as_deref(),
                    state.known_good_snapshot.as_deref(),
                    selected.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if seen.insert(id)
                        && &self.rollback_candidate(Some(id))?.config == running
                        && matched.is_none()
                    {
                        matched = Some(id.to_owned());
                    }
                }
                // A differing last confirmed snapshot remains protected from
                // pruning but is not eligible as this process's reload baseline.
                state.runtime_snapshot.clone_from(&matched);
                if matched.is_some() {
                    state.known_good_snapshot = matched;
                }
            }
            if state != original {
                self.save_runtime_state_locked(&state)?;
            }
            Ok(ReconciledRuntime {
                state,
                restored_previous,
            })
        })
    }

    /// Bind an HTTP capture only after validating the exact bytes that made it
    /// into the store. A capture must never confirm a pending candidate.
    pub fn enroll_running_snapshot(
        &self,
        id: &str,
        running: &Config,
    ) -> Result<SnapshotRuntimeState, SnapshotError> {
        self.with_store_lock(|| {
            if self
                .load_runtime_state()?
                .is_some_and(|s| s.pending_validation.is_some())
                || &self.rollback_candidate(Some(id))?.config != running
            {
                return Err(inconsistent());
            }
            let state = SnapshotRuntimeState {
                runtime_snapshot: Some(id.to_owned()),
                known_good_snapshot: Some(id.to_owned()),
                pending_validation: None,
            };
            self.save_runtime_state_locked(&state)?;
            Ok(state)
        })
    }
}

fn inconsistent() -> SnapshotError {
    SnapshotError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "snapshot recovery identity mismatch; restore the verified candidate or confirmed baseline and its recovery state",
    ))
}
