use super::*;
use crate::{SnapshotApplyMode, SnapshotRuntimeState};

fn config(threads: usize) -> Config {
    let mut config = Config::default();
    config.server.process.threads = threads;
    config.admin.self_healing.enabled = true;
    config
}

#[test]
fn startup_binds_only_an_exact_effective_config_and_keeps_selection_independent() {
    let dir = TestDir::new("reconcile-startup");
    let (store, _) = authenticated_store(&dir);
    let a = config(2);
    let b = config(3);
    let initial = store.reconcile_startup(&a).unwrap();
    assert_eq!(initial.state, SnapshotRuntimeState::default());
    let selected = store.snapshot_config(&a, None).unwrap().id;
    assert!(store.enroll_running_snapshot(&selected, &b).is_err());
    assert_eq!(
        store.reconcile_startup(&b).unwrap().state,
        SnapshotRuntimeState::default()
    );
    assert!(store.load_runtime_state().unwrap().is_none());
    let state = store.reconcile_startup(&a).unwrap().state;
    assert_eq!(state.runtime_snapshot.as_ref(), Some(&selected));
    assert_eq!(state.runtime_snapshot, state.known_good_snapshot);
    assert_eq!(store.load_runtime_state().unwrap().as_ref(), Some(&state));
    let other = store.snapshot_config(&b, None).unwrap().id;
    assert_eq!(store.reconcile_startup(&a).unwrap().state, state);
    assert_eq!(store.current_id().unwrap().as_ref(), Some(&other));
    let divergent = store.reconcile_startup(&config(4)).unwrap().state;
    assert_eq!(divergent.runtime_snapshot, None);
    assert_eq!(divergent.known_good_snapshot.as_ref(), Some(&selected));
    assert_eq!(
        store.reconcile_startup(&b).unwrap().state.runtime_snapshot,
        Some(other)
    );
}

#[test]
fn prune_protects_the_verified_baseline_after_selection_moves_twice() {
    let dir = TestDir::new("reconcile-prune");
    let (store, _) = authenticated_store(&dir);
    let a = config(2);
    let baseline = store.snapshot_config(&a, None).unwrap().id;
    store.enroll_running_snapshot(&baseline, &a).unwrap();
    store.snapshot_config(&config(3), None).unwrap();
    store.snapshot_config(&config(4), None).unwrap();
    store
        .prune(&SnapshotPruneOptions {
            keep: Some(0),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(store.rollback_candidate(Some(&baseline)).unwrap().config, a);
}

#[test]
fn missing_or_altered_references_never_rebind_or_overwrite_recovery() {
    let dir = TestDir::new("reconcile-trust");
    let (store, _) = authenticated_store(&dir);
    let source = config(2);
    let baseline = store.snapshot_config(&source, None).unwrap();
    store
        .enroll_running_snapshot(&baseline.id, &source)
        .unwrap();
    store.snapshot_config(&config(3), None).unwrap();
    let before = std::fs::read(store.runtime_state_path()).unwrap();
    std::fs::write(
        &baseline.config_path,
        toml::to_string_pretty(&config(4)).unwrap(),
    )
    .unwrap();
    assert!(store.reconcile_startup(&config(4)).is_err());
    std::fs::remove_file(baseline.config_path).unwrap();
    assert!(store.reconcile_startup(&config(3)).is_err());
    assert_eq!(std::fs::read(store.runtime_state_path()).unwrap(), before);
}

#[test]
fn recovery_signing_failure_prevents_enrollment() {
    let dir = TestDir::new("reconcile-save");
    let store = store_with_provider(
        &dir,
        Arc::new(FailingCryptoProvider {
            fail_label: b"fluxheim-snapshot-recovery-v1\0",
        }),
    );
    let source = config(2);
    let id = store.snapshot_config(&source, None).unwrap().id;
    assert!(store.enroll_running_snapshot(&id, &source).is_err());
    assert!(store.reconcile_startup(&source).is_err());
    assert!(store.load_runtime_state().unwrap().is_none());
    assert_eq!(store.current_id().unwrap(), Some(id));
}

#[test]
fn pending_restart_requires_consistent_ids_and_a_reloadable_rollback_target() {
    let dir = TestDir::new("reconcile-pending");
    let (store, _) = authenticated_store(&dir);
    let a = config(2);
    let mut b = a.clone();
    b.logging.access.include_context = !a.logging.access.include_context;
    let baseline = store.snapshot_config(&a, None).unwrap().id;
    let mut pending = store.enroll_running_snapshot(&baseline, &a).unwrap();
    let target = store.snapshot_config(&b, None).unwrap().id;
    pending.record_applied_snapshot(
        target.clone(),
        "snapshot".into(),
        SnapshotApplyMode::Reload,
        true,
        30,
        1,
    );
    store.save_runtime_state(&pending).unwrap();
    let restarted = store.reconcile_startup(&b).unwrap();
    assert_eq!(restarted.state, pending);
    assert!(!restarted.restored_previous);
    assert!(store.enroll_running_snapshot(&target, &b).is_err());
    let incompatible = store.snapshot_config(&config(4), None).unwrap().id;
    assert!(store.reconcile_startup(&config(4)).is_err());
    for id in [None, Some(target), Some(incompatible)] {
        let mut bad = pending.clone();
        bad.pending_validation
            .as_mut()
            .unwrap()
            .previous_snapshot
            .clone_from(&id);
        bad.known_good_snapshot = id;
        store.save_runtime_state(&bad).unwrap();
        assert!(store.reconcile_startup(&b).is_err());
        assert_eq!(store.load_runtime_state().unwrap(), Some(bad));
    }
    store.save_runtime_state(&pending).unwrap();
    let restored = store.reconcile_startup(&a).unwrap();
    assert!(restored.restored_previous);
    assert_eq!(restored.state.runtime_snapshot, Some(baseline));
    assert!(restored.state.pending_validation.is_none());
}
