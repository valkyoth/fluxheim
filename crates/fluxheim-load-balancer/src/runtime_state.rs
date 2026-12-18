use std::io;
use std::path::Path;

use super::state_file::{load_runtime_state_file, write_runtime_state_file};
use super::{
    LoadBalancerRuntimeStateRestore, LoadBalancerRuntimeStateSnapshot, UpstreamLoadBalancer,
};

pub(super) const LOAD_BALANCER_RUNTIME_STATE_VERSION: u16 = 2;

#[derive(Default)]
pub(super) struct Checkpoint {
    dirty: bool,
    running: bool,
}

impl Checkpoint {
    fn schedule(&mut self) -> bool {
        self.dirty = true;
        !std::mem::replace(&mut self.running, true)
    }

    fn finish(&mut self) -> bool {
        self.running = self.dirty;
        self.running
    }
}

impl UpstreamLoadBalancer {
    pub fn runtime_state_persistent(&self) -> bool {
        self.runtime_state_file.is_some()
    }

    pub fn runtime_state_snapshot(&self) -> LoadBalancerRuntimeStateSnapshot {
        let live_keys = self.live_backend_keys();
        LoadBalancerRuntimeStateSnapshot {
            version: LOAD_BALANCER_RUNTIME_STATE_VERSION,
            runtime_overrides: self.backend_policy.runtime_snapshot(),
            persistence: self
                .persistence
                .as_ref()
                .map(|persistence| persistence.snapshot(&live_keys)),
        }
    }

    pub fn restore_runtime_state_snapshot(
        &self,
        snapshot: &LoadBalancerRuntimeStateSnapshot,
    ) -> io::Result<LoadBalancerRuntimeStateRestore> {
        if snapshot.version != LOAD_BALANCER_RUNTIME_STATE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported load balancer runtime state version",
            ));
        }
        let _membership = self
            .membership_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let weights: std::collections::HashMap<_, _> = snapshot
            .runtime_overrides
            .weights
            .iter()
            .map(|row| (row.key, row.weight))
            .collect();
        let total = self.inner.backends().iter().fold(0usize, |sum, backend| {
            let weight = weights
                .get(&super::backend_key(backend))
                .copied()
                .unwrap_or_default();
            sum.saturating_add(backend.weight.max(weight))
        });
        if total > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "restored weights exceed pool limit",
            ));
        }
        let prepared_policy = self
            .backend_policy
            .prepare_runtime_snapshot(&snapshot.runtime_overrides)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let live_keys = self.live_backend_keys();
        let prepared_persistence = if let (Some(persistence), Some(snapshot)) =
            (&self.persistence, &snapshot.persistence)
        {
            Some(
                persistence
                    .prepare_snapshot(snapshot, &live_keys)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
            )
        } else {
            None
        };
        let persistence_entries = prepared_persistence
            .as_ref()
            .map_or(0, |snapshot| snapshot.restored_entries());
        self.backend_policy.commit_runtime_snapshot(prepared_policy);
        if let (Some(persistence), Some(snapshot)) = (&self.persistence, prepared_persistence) {
            persistence.commit_snapshot(snapshot);
        }
        Ok(LoadBalancerRuntimeStateRestore {
            persistence_entries,
        })
    }

    pub(super) fn load_runtime_state_if_configured(&self) {
        let Some(path) = &self.runtime_state_file else {
            return;
        };
        match load_runtime_state_file(path) {
            Ok(Some(snapshot)) => match self.restore_runtime_state_snapshot(&snapshot) {
                Ok(restored) => log::info!(
                    target: "fluxheim::load_balancer",
                    "load balancer runtime state restored path={} persistence_entries={}",
                    path.display(),
                    restored.persistence_entries
                ),
                Err(error) => log::warn!(
                    target: "fluxheim::security",
                    "load balancer runtime state ignored path={} error={}",
                    path.display(),
                    error
                ),
            },
            Ok(None) => {}
            Err(error) => log::warn!(
                target: "fluxheim::security",
                "load balancer runtime state could not be read path={} error={}",
                path.display(),
                error
            ),
        }
    }

    pub(super) fn save_runtime_state_if_configured(&self, reason: &str) {
        self.checkpoint_now(reason, false);
    }

    fn checkpoint_now(&self, reason: &str, only_dirty: bool) {
        let Some(path) = &self.runtime_state_file else {
            return;
        };
        let _guard = self
            .runtime_state_save_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Consume dirty only after acquiring the writer lock. Updates arriving
        // during serialization schedule one follow-up, not a task per key.
        let dirty = std::mem::take(
            &mut self
                .checkpoint
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .dirty,
        );
        if only_dirty && !dirty {
            return;
        }
        let snapshot = self.runtime_state_snapshot();
        write_runtime_state_snapshot(path, &snapshot, reason);
    }

    pub(super) fn save_runtime_state_if_configured_in_background(&self, reason: &'static str) {
        if self.runtime_state_file.is_none() {
            return;
        }
        if !self
            .checkpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .schedule()
        {
            return;
        }
        let balancer = self.clone();
        // A single short-lived writer also supports synchronous library callers.
        let result = std::thread::Builder::new()
            .name("fluxheim-lb-state".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    balancer.checkpoint_now(reason, true);
                    if !balancer
                        .checkpoint
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .finish()
                    {
                        break;
                    }
                }
            });
        if let Err(error) = result {
            self.checkpoint
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .running = false;
            log::warn!("load-balancer checkpoint worker unavailable: {error}");
        }
    }

    pub(super) async fn flush_after_shutdown(&self) {
        if self.runtime_state_file.is_some() {
            let pool = self.clone();
            if let Err(error) =
                tokio::task::spawn_blocking(move || pool.checkpoint_now("shutdown", true)).await
            {
                log::warn!("load-balancer final checkpoint failed: {error}");
            }
        }
    }
}

#[test]
fn checkpoint_coalesces_bursts_and_preserves_changes_during_write() {
    let mut slot = Checkpoint::default();
    assert!(slot.schedule());
    for _ in 0..10000 {
        assert!(!slot.schedule());
    }
    assert!(std::mem::take(&mut slot.dirty));
    assert!(!slot.schedule());
    assert!(slot.finish());
    assert!(std::mem::take(&mut slot.dirty));
    assert!(!slot.finish());
    assert!(slot.schedule());
}

fn write_runtime_state_snapshot(
    path: &Path,
    snapshot: &LoadBalancerRuntimeStateSnapshot,
    reason: &str,
) {
    match write_runtime_state_file(path, snapshot) {
        Ok(()) => log::debug!(
            target: "fluxheim::load_balancer",
            "load balancer runtime state saved path={} reason={}",
            path.display(),
            reason
        ),
        Err(error) => log::warn!(
            target: "fluxheim::security",
            "load balancer runtime state save failed path={} reason={} error={}",
            path.display(),
            reason,
            error
        ),
    }
}
