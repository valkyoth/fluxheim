use super::*;
use fluxheim_config::{ByteSize, WasmAdmissionBudgetOverride, WasmSandboxLimitsOverride};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::task::Poll;

fn fixture(source: &str) -> (tempfile::TempDir, Config) {
    let directory = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
    let root = directory.path().canonicalize().unwrap();
    let bytes = wat::parse_str(source).unwrap();
    let path = root.join("policy.wasm");
    std::fs::write(&path, &bytes).unwrap();
    let mut config = Config::default();
    config.wasm.enabled = true;
    config.wasm.plugin_roots = vec![root];
    config.wasm.default_limits.fuel = 1000;
    config.wasm.default_limits.max_memory_bytes = ByteSize::from_bytes(1024 * 1024);
    config.wasm.default_limits.compile_timeout_ms = 5000;
    config.wasm.default_admission.max_concurrent_executions = 1;
    config.wasm.plugins = vec![fluxheim_config::WasmPluginConfig {
        name: "policy".into(),
        path,
        sha256: Some(
            Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        ),
        abi: fluxheim_config::WasmPluginAbi::FluxheimPolicyV1,
        host_call_namespace: fluxheim_config::WasmHostCallNamespace::FluxheimPolicyV1,
        wasi: Default::default(),
        phases: vec![WasmPluginPhase::AccessDecision],
        fail_mode: WasmPluginFailMode::FailClosed,
        limits: Some(WasmSandboxLimitsOverride {
            timeout_ms: Some(500),
            ..Default::default()
        }),
        admission: Some(WasmAdmissionBudgetOverride {
            queue_limit: Some(1),
            ..Default::default()
        }),
    }];
    config.wasm.attachments = vec![WasmAttachmentConfig {
        plugin: "policy".into(),
        vhost: "app".into(),
        route: None,
        phases: vec![WasmPluginPhase::AccessDecision],
        priority: 100,
        admission: Some(WasmAdmissionBudgetOverride {
            queue_limit: Some(1),
            ..Default::default()
        }),
    }];
    (directory, config)
}

#[test]
fn registry_rechecks_pins_and_file_trust_without_config_validation() {
    let (_directory, mut config) =
        fixture(r#"(module (func (export "fluxheim_request_headers") (result i32) i32.const 0))"#);
    config.wasm.plugins[0].phases = vec![WasmPluginPhase::RequestHeaders];
    config.wasm.attachments[0].phases = vec![WasmPluginPhase::RequestHeaders];
    let pin = config.wasm.plugins[0].sha256.take();
    assert!(NativeWasmHookRegistry::from_config(&config).is_err());
    config.wasm.plugins[0].sha256 = pin;
    assert!(
        NativeWasmHookRegistry::from_config(&config)
            .unwrap()
            .is_some()
    );

    let path = &config.wasm.plugins[0].path;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(NativeWasmHookRegistry::from_config(&config).is_err());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(path, wat::parse_str("(module)").unwrap()).unwrap();
    assert!(NativeWasmHookRegistry::from_config(&config).is_err());
}

#[test]
fn hook_identity_includes_compiled_plugin() {
    let (_directory, config) =
        fixture(r#"(module (func (export "fluxheim_access_decision") (result i32) i32.const 1))"#);
    let build = || {
        NativeWasmHookRegistry::from_config(&config)
            .unwrap()
            .unwrap()
            .hooks_for("app", None)
    };
    let hooks = build();
    assert_eq!(hooks, hooks.clone());
    assert_ne!(hooks, build());
}

async fn decision(config: &Config) -> NativeWasmAccessOutcome {
    let registry = NativeWasmHookRegistry::from_config(config)
        .unwrap()
        .unwrap();
    registry.hooks_for("app", None).access_decision(&[]).await
}

#[tokio::test]
async fn partial_timeout_override_retains_real_module_fuel_limit() {
    let (_directory, mut config) = fixture(
        r#"(module
        (func (export "fluxheim_access_decision") (result i32) (local $n i32)
            i32.const 1000 local.set $n
            (loop $again
                local.get $n i32.const 1 i32.sub local.tee $n br_if $again)
            i32.const 1))"#,
    );
    assert!(matches!(
        decision(&config).await,
        NativeWasmAccessOutcome::Deny { status: 503, .. }
    ));
    config.wasm.plugins[0].limits.as_mut().unwrap().fuel = Some(100_000);
    assert!(matches!(
        decision(&config).await,
        NativeWasmAccessOutcome::Allow
    ));
}

#[tokio::test]
async fn partial_timeout_override_retains_real_module_memory_limit() {
    let (_directory, mut config) = fixture(
        r#"(module (memory 32)
        (func (export "fluxheim_access_decision") (result i32) i32.const 1))"#,
    );
    assert!(matches!(
        decision(&config).await,
        NativeWasmAccessOutcome::Deny { status: 503, .. }
    ));
    config.wasm.plugins[0]
        .limits
        .as_mut()
        .unwrap()
        .max_memory_bytes = Some(ByteSize::from_bytes(2 * 1024 * 1024));
    assert!(matches!(
        decision(&config).await,
        NativeWasmAccessOutcome::Allow
    ));
}

#[tokio::test]
async fn queue_only_overrides_retain_active_caps_and_release_cancelled_admission() {
    let (_directory, config) = fixture(
        r#"(module
        (func (export "fluxheim_access_decision") (result i32) i32.const 1))"#,
    );
    for plugin_scope in [false, true] {
        let registry = NativeWasmHookRegistry::from_config(&config)
            .unwrap()
            .unwrap();
        let hooks = registry.hooks_for("app", None);
        let hook = &hooks.access_decision[0];
        let admission = if plugin_scope {
            &hook.plugin.admission
        } else {
            &hook.attachment_admission
        };
        let held = admission.try_acquire().unwrap();
        let mut pending = Box::pin(hook.run_access_decision());
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(admission.active_executions(), 1);
        assert_eq!(admission.queued_executions(), 1);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), admission.acquire())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(hook.global_admission.active_executions(), 0);
        drop(pending);
        assert_eq!(admission.queued_executions(), 0);
        drop(held);
        assert_eq!(hook.plugin.admission.active_executions(), 0);
        assert_eq!(hook.attachment_admission.active_executions(), 0);
        assert!(matches!(
            hook.run_access_decision().await,
            WasmAccessDecision::Allow
        ));
        assert_eq!(hook.plugin.admission.active_executions(), 0);
        assert_eq!(hook.attachment_admission.active_executions(), 0);
    }
}

async fn invoke_with(
    hook: &NativeWasmHook,
    function: WasmI32HostFunction,
) -> Result<i32, NativeWasmHookError> {
    hook.run_i32_with_hosts(
        ACCESS_DECISION_PHASE,
        ACCESS_DECISION_FUNCTION,
        vec![function],
        wasm_default_outcome_label,
    )
    .await
}

#[tokio::test]
async fn inherited_slots_follow_running_guest_not_cancelled_caller() {
    // A test-only blocking host call holds the real guest while the async
    // caller goes away. No sleeps or instruction-count timing assumptions.
    let (_directory, base) = fixture(
        r#"(module
        (import "test" "wait" (func $wait (param i32 i32) (result i32)))
        (func (export "fluxheim_access_decision") (result i32)
            i32.const 0 i32.const 0 call $wait))"#,
    );
    for plugin_scope in [false, true] {
        let mut config = base.clone();
        config.wasm.plugins[0].limits.as_mut().unwrap().timeout_ms = Some(5_000);
        // Enlarge only the other scope. Both must inherit directly from global.
        let other = if plugin_scope {
            &mut config.wasm.attachments[0].admission
        } else {
            &mut config.wasm.plugins[0].admission
        };
        other.as_mut().unwrap().max_concurrent_executions = Some(2);
        let registry = NativeWasmHookRegistry::from_config(&config)
            .unwrap()
            .unwrap();
        let hooks = registry.hooks_for("app", None);
        let hook = &hooks.access_decision[0];
        let limited = if plugin_scope {
            &hook.plugin.admission
        } else {
            &hook.attachment_admission
        };
        let (entered, mut started) = tokio::sync::mpsc::channel(1);
        let (release, listener) = std::sync::mpsc::channel();
        let listener = std::sync::Mutex::new(listener);
        let held = WasmI32HostFunction::new("test", "wait", move |_, _| {
            entered.try_send(()).map_err(|_| "entry".to_owned())?;
            listener
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| "release".to_owned())?;
            Ok(1)
        });
        let active = hook.clone();
        let caller = tokio::spawn(async move { invoke_with(&active, held).await });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), started.recv())
                .await
                .unwrap(),
            Some(())
        );
        caller.abort();
        assert!(caller.await.is_err());
        let next = WasmI32HostFunction::new("test", "wait", |_, _| Ok(1));
        let mut waiting = Box::pin(invoke_with(hook, next));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(limited.active_executions(), 1);
        assert_eq!(limited.queued_executions(), 1);
        assert_eq!(hook.global_admission.active_executions(), 1);
        assert!(limited.try_acquire().is_err());
        release.send(()).unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), waiting).await,
            Ok(Ok(1))
        ));
        for scope in [
            &hook.plugin.admission,
            &hook.attachment_admission,
            &hook.global_admission,
        ] {
            assert_eq!(scope.active_executions(), 0);
            assert_eq!(scope.queued_executions(), 0);
        }
    }
}
