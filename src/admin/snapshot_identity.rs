use super::*;

pub(super) fn startup(
    config: &Config,
) -> Result<(SnapshotStore, SnapshotRuntimeState, Option<Instant>), Box<dyn Error + Send + Sync>> {
    let snapshot_store = config
        .admin
        .snapshot_store
        .as_ref()
        .ok_or("admin.snapshot_store is required when admin.enabled = true")?;

    let store = match config.admin.snapshot_integrity_key_file.as_deref() {
        Some(key_file) => SnapshotStore::with_integrity_key_file(
            snapshot_store,
            key_file,
            std::sync::Arc::new(crate::internal_crypto::FluxheimSnapshotCryptoProvider(
                crate::internal_crypto::admin_mac_provider_for_compliance_required(
                    config.tls.compliance_mode().required(),
                ),
            )),
        )?,
        None => SnapshotStore::new(snapshot_store),
    };
    let reconciled = store.reconcile_startup(config)?;
    if reconciled.restored_previous {
        log::warn!(
            "startup restored the confirmed snapshot; pending validation resolved, selection unchanged"
        );
    }
    let runtime_state = reconciled.state;
    let validation_deadline = runtime_state
        .pending_validation
        .as_ref()
        .map(|pending| {
            let remaining = pending
                .expires_unix_secs
                .saturating_sub(unix_secs())
                .min(config.admin.self_healing.validation_window_secs);
            Instant::now()
                .checked_add(Duration::from_secs(remaining))
                .ok_or("snapshot validation deadline cannot be represented")
        })
        .transpose()?;

    Ok((store, runtime_state, validation_deadline))
}

impl AdminApp {
    pub(super) fn snapshots_response(&self) -> AdminResponse {
        match self.store.list_entries() {
            Ok(snapshots) => {
                let current = match self.store.current_id() {
                    Ok(current) => current,
                    Err(error) => return internal_error_response(&error),
                };
                let snapshots = snapshots
                    .iter()
                    .map(|entry| snapshot_entry_json(entry, current.as_deref()))
                    .collect::<Vec<_>>();
                json_response_value(
                    StatusCode::OK,
                    &json!({"status": "ok", "snapshots": snapshots}),
                )
            }
            Err(error) => internal_error_response(&error),
        }
    }

    pub(super) fn create_snapshot_response(&self, message: Option<&str>) -> AdminResponse {
        let config = self.current_config.load_full();
        match self.store.snapshot_config(&config, message) {
            Ok(snapshot) => {
                let mut state = self.lock_runtime_state();
                if state.pending_validation.is_none() {
                    if !Arc::ptr_eq(&config, &self.current_config.load_full()) {
                        return error_response(
                            StatusCode::CONFLICT,
                            "running configuration changed during capture",
                        );
                    }
                    *state = match self.store.enroll_running_snapshot(&snapshot.id, &config) {
                        Ok(bound) => bound,
                        Err(error) => return internal_error_response(&error),
                    };
                }
                json_response_value(
                    StatusCode::CREATED,
                    &json!({
                        "status": "ok",
                        "snapshot": snapshot.id,
                        "enrolled": state.runtime_snapshot.as_deref() == Some(snapshot.id.as_str()),
                        "config_path": snapshot.config_path.display().to_string(),
                    }),
                )
            }
            Err(error @ SnapshotError::InvalidSnapshotMessage { .. }) => {
                error_response(StatusCode::BAD_REQUEST, &error.to_string())
            }
            Err(error) => internal_error_response(&error),
        }
    }

    pub(super) fn check_baseline(
        &self,
        mode: SnapshotApplyMode,
        old_config: &Config,
    ) -> Result<(), AdminResponse> {
        if self.self_healing_enabled && mode == SnapshotApplyMode::Reload {
            let state = self.runtime_state();
            if state.pending_validation.is_none() {
                let Some(baseline) = state
                    .runtime_snapshot
                    .as_deref()
                    .filter(|id| state.known_good_snapshot.as_deref() == Some(*id))
                else {
                    return Err(error_response(
                        StatusCode::CONFLICT,
                        "capture the running snapshot before self-healing reload",
                    ));
                };
                match self.store.rollback_candidate(Some(baseline)) {
                    Ok(verified) if &verified.config == old_config => (),
                    Ok(_) => {
                        return Err(error_response(
                            StatusCode::CONFLICT,
                            "snapshot baseline differs from running configuration",
                        ));
                    }
                    Err(error) => return Err(internal_error_response(&error)),
                }
            }
        }

        Ok(())
    }
}
