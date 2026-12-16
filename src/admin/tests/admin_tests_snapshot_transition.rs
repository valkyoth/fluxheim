use super::super::snapshot_transition::fixture::BEFORE_APPLY;
use super::*;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

const RELOAD: &str = "/_fluxheim/reload";
const REPORT: &str = "/_fluxheim/self-heal/report";
const CONFIRM: &str = "/_fluxheim/self-heal/confirm";
const FAIL: &str = "/_fluxheim/self-heal/fail";

fn prepared() -> (AdminApp, String, String) {
    let mut config = Config::default();
    config.admin.self_healing.enabled = true;
    let mut app = app_with_config_and_self_healing(config.clone(), true);
    app.min_successful_checks = 2;
    let capture = app.handle("POST", "/_fluxheim/snapshot", None, &auth_headers());
    assert_eq!(capture.status, StatusCode::CREATED);
    let baseline = app.runtime_state().runtime_snapshot.unwrap();
    config.logging.access.include_context = !config.logging.access.include_context;
    let candidate = app.store.snapshot_config(&config, None).unwrap().id;
    (app, baseline, candidate)
}

#[test]
fn concurrent_mutations_and_watchdog_do_not_queue_behind_an_apply() {
    let (app, a, b) = prepared();
    let (signal, entered) = channel();
    let (resume, wait) = channel();
    std::thread::scope(|scope| {
        let other = app.clone();
        let worker = scope.spawn(move || {
            BEFORE_APPLY.set(Some(Box::new(move || {
                signal.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(10)).unwrap();
                Ok(())
            })));
            other.handle("POST", RELOAD, None, &auth_headers()).status
        });
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        let staged = app.store.load_runtime_state().unwrap().unwrap();
        assert_eq!(staged.known_good_snapshot, Some(a.clone()));
        assert_eq!(staged.pending_validation.unwrap().target_snapshot, b);
        assert_eq!(app.runtime_state().runtime_snapshot, Some(a.clone()));
        for path in [
            CONFIRM,
            REPORT,
            FAIL,
            RELOAD,
            "/_fluxheim/snapshot",
            "/_fluxheim/rollback",
        ] {
            let response = app.handle("POST", path, None, &auth_headers());
            assert_eq!(response.status, StatusCode::CONFLICT, "{path}");
            assert!(
                String::from_utf8_lossy(&response.body).contains("snapshot_transition_in_progress")
            );
        }
        assert!(app.enforce_self_healing_deadline().is_none());
        resume.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), StatusCode::OK);
    });
    let state = app.runtime_state();
    assert_eq!(state.runtime_snapshot, Some(b.clone()));
    assert_eq!(state.known_good_snapshot, Some(a));
    assert_eq!(state.pending_validation.unwrap().successful_checks, 0);
    assert_eq!(
        app.handle("POST", CONFIRM, None, &auth_headers()).status,
        StatusCode::OK
    );
    assert_eq!(app.runtime_state().known_good_snapshot, Some(b));
}

#[test]
fn watchdog_completes_expired_recovery_before_other_changes_can_enter() {
    let (app, a, _) = prepared();
    assert_eq!(
        app.handle("POST", RELOAD, None, &auth_headers()).status,
        StatusCode::OK
    );
    *app.validation_deadline.lock().unwrap() = Some(Instant::now());
    let (signal, entered) = channel();
    let (resume, wait) = channel();
    std::thread::scope(|scope| {
        let watchdog = app.clone();
        let worker = scope.spawn(move || {
            BEFORE_APPLY.set(Some(Box::new(move || {
                signal.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(10)).unwrap();
                Ok(())
            })));
            watchdog.enforce_self_healing_deadline().unwrap().status
        });
        entered.recv_timeout(Duration::from_secs(10)).unwrap();
        for path in [CONFIRM, REPORT, FAIL, RELOAD] {
            assert_eq!(
                app.handle("POST", path, None, &auth_headers()).status,
                StatusCode::CONFLICT
            );
        }
        assert!(app.enforce_self_healing_deadline().is_none());
        resume.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), StatusCode::OK);
    });
    let state = app.runtime_state();
    assert_eq!(state.known_good_snapshot, Some(a));
    assert!(state.pending_validation.is_none());
    assert_eq!(app.store.load_runtime_state().unwrap(), Some(state));
}

#[test]
fn construction_failure_restores_previous_record_and_allows_retry() {
    let (app, a, b) = prepared();
    let original = app.current_config.load_full();
    let state = app.runtime_state();
    BEFORE_APPLY.set(Some(Box::new(|| {
        Err(std::io::Error::other("fixture construction failure"))
    })));
    assert_eq!(
        app.handle("POST", RELOAD, None, &auth_headers()).status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(Arc::ptr_eq(&original, &app.current_config.load_full()));
    assert_eq!(app.runtime_state(), state);
    assert_eq!(app.store.load_runtime_state().unwrap(), Some(state));
    assert_eq!(app.store.current_id().unwrap(), Some(b.clone()));
    assert_eq!(
        app.handle("POST", RELOAD, None, &auth_headers()).status,
        StatusCode::OK
    );
    let pending = app.pending_validation().unwrap();
    assert_eq!(pending.previous_snapshot, Some(a));
    assert_eq!(pending.target_snapshot, b);
}

fn block_recovery_file(app: &AdminApp, run: impl FnOnce()) {
    let path = app.store.root().join("self-healing.toml");
    let saved = app.store.root().join("saved");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    run();
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(saved, path).unwrap();
}

#[test]
fn failed_state_writes_do_not_activate_or_confirm_and_rollback_completion_is_retryable() {
    let (app, a, b) = prepared();
    let previous = app.current_config.load_full();
    block_recovery_file(&app, || {
        assert_eq!(
            app.handle("POST", RELOAD, None, &auth_headers()).status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(Arc::ptr_eq(&previous, &app.current_config.load_full()));
        assert!(app.pending_validation().is_none());
    });
    assert_eq!(
        app.handle("POST", RELOAD, None, &auth_headers()).status,
        StatusCode::OK
    );
    let state = app.runtime_state();
    block_recovery_file(&app, || {
        for (path, query) in [(REPORT, Some("health=ok")), (CONFIRM, None)] {
            let response = app.handle("POST", path, query, &auth_headers());
            assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(app.runtime_state(), state);
        }
        let failure = app.handle("POST", FAIL, None, &auth_headers());
        assert_eq!(failure.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(String::from_utf8_lossy(&failure.body).contains("operation_may_have_completed"));
        let failed = app.runtime_state();
        assert_eq!(failed.runtime_snapshot.as_ref(), Some(&a));
        let pending = failed.pending_validation.unwrap();
        assert_eq!(pending.target_snapshot, b);
        assert_eq!(pending.rollback_attempts, 1);
    });
    let restored = app.current_config.load_full();
    assert_eq!(*restored, *previous);
    assert_eq!(
        app.enforce_self_healing_deadline().unwrap().status,
        StatusCode::OK
    );
    assert!(Arc::ptr_eq(&restored, &app.current_config.load_full()));
    let state = app.runtime_state();
    assert_eq!(state.known_good_snapshot, Some(a));
    assert!(state.pending_validation.is_none());
    assert_eq!(app.store.load_runtime_state().unwrap(), Some(state));
}

#[test]
fn same_candidate_keeps_original_deadline_and_failure_evidence_across_retry_and_expiry() {
    let (mut app, a, _) = prepared();
    app.max_error_rate_per_mille = 1000;
    assert_eq!(
        app.handle("POST", RELOAD, None, &auth_headers()).status,
        StatusCode::OK
    );
    assert_eq!(
        app.handle("POST", REPORT, Some("health=error"), &auth_headers())
            .status,
        StatusCode::OK
    );
    let before = app.runtime_state();
    let deadline = *app.validation_deadline.lock().unwrap();
    let running = app.current_config.load_full();
    assert_eq!(
        app.handle("POST", RELOAD, None, &auth_headers()).status,
        StatusCode::OK
    );
    assert!(Arc::ptr_eq(&running, &app.current_config.load_full()));
    assert_eq!(before, app.runtime_state());
    assert_eq!(*app.validation_deadline.lock().unwrap(), deadline);
    *app.validation_deadline.lock().unwrap() = Some(Instant::now());
    assert_eq!(
        app.handle("POST", CONFIRM, None, &auth_headers()).status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(app.runtime_state().runtime_snapshot, Some(a));
    assert!(app.pending_validation().is_none());
}
