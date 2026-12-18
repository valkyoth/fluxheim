#![allow(unused_imports)]

use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use super::Backend;
use super::FluxHealthCheck;
use super::HealthDerivedWeights;
#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl-backend"))]
use super::transport::{FluxTcpHealthCheck, configured_tcp_health_check_tls_inner};
use super::{
    HealthHttpRequest, HealthHttpResponse, POSTGRES_HEALTH_CHECK_SSL_REQUEST,
    REDIS_HEALTH_CHECK_REQUEST, configured_exec_health_check, configured_health_check,
    configured_http_health_check, configured_mysql_health_check, configured_postgres_health_check,
    configured_redis_health_check, grpc_frame, grpc_health_request_body, record_health_weight,
    validate_grpc_health_response_body, validate_grpc_health_response_header,
    validate_http_health_response, validate_http_health_response_body,
    validate_http_health_response_body_json, validate_mysql_health_handshake,
    validate_postgres_health_response, validate_redis_health_response,
};
use bytes::Bytes;
use fluxheim_config::{
    LoadBalanceConfig, LoadBalanceHealthCheckConfig, LoadBalanceHealthCheckExpectedHeader,
    LoadBalanceHealthCheckExpectedJson, LoadBalanceHealthCheckExpectedStatusRange,
    LoadBalanceHealthCheckProtocol, LoadBalanceHealthCheckRequestHeader, ProxyConfig,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[tokio::test]
async fn configures_exec_health_check() {
    let path = std::env::current_exe().unwrap().display().to_string();
    let mut health_check = configured_exec_health_check(&ProxyConfig {
        load_balance: LoadBalanceConfig {
            health_check: LoadBalanceHealthCheckConfig {
                protocol: LoadBalanceHealthCheckProtocol::Exec,
                consecutive_success: 2,
                consecutive_failure: 4,
                exec_command: Some(path.clone()),
                exec_args: vec!["--probe".to_owned()],
                exec_allowed_commands: vec![path.clone()],
                exec_timeout_secs: Some(3),
                ..LoadBalanceHealthCheckConfig::default()
            },
            ..LoadBalanceConfig::default()
        },
        ..ProxyConfig::default()
    })
    .unwrap();

    assert_eq!(health_check.consecutive_success, 2);
    assert_eq!(health_check.consecutive_failure, 4);
    assert_eq!(health_check.command, path);
    assert_eq!(health_check.args.as_ref(), ["--probe".to_owned()]);
    assert_eq!(health_check.timeout, Duration::from_secs(3));
    let backend = Backend::new("127.0.0.1:8080").unwrap();
    assert_eq!(
        health_check.backend_summary(&backend),
        "127.0.0.1:8080 via exec"
    );
    health_check.timeout = Duration::MAX;
    assert!(matches!(
        health_check.check(&backend).await,
        Err(super::FluxError::InvalidInput(
            "exec probe timeout out of range"
        ))
    ));
}

#[test]
fn rejects_exec_health_check_without_runtime_allowlist_match() {
    assert!(
        configured_exec_health_check(&ProxyConfig {
            load_balance: LoadBalanceConfig {
                health_check: LoadBalanceHealthCheckConfig {
                    protocol: LoadBalanceHealthCheckProtocol::Exec,
                    exec_command: Some("/usr/local/libexec/fluxheim-health".to_owned()),
                    exec_allowed_commands: vec!["/usr/local/libexec/other-health".to_owned()],
                    ..LoadBalanceHealthCheckConfig::default()
                },
                ..LoadBalanceConfig::default()
            },
            ..ProxyConfig::default()
        })
        .is_err()
    );
}

#[tokio::test]
async fn exec_health_check_runs_command_and_reports_status() {
    let command = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let backend = Backend::new("127.0.0.1:8080").unwrap();
    let success = configured_exec_health_check(&ProxyConfig {
        load_balance: LoadBalanceConfig {
            health_check: LoadBalanceHealthCheckConfig {
                protocol: LoadBalanceHealthCheckProtocol::Exec,
                exec_command: Some(command.clone()),
                exec_args: vec!["--help".to_owned()],
                exec_allowed_commands: vec![command.clone()],
                exec_timeout_secs: Some(2),
                ..LoadBalanceHealthCheckConfig::default()
            },
            ..LoadBalanceConfig::default()
        },
        ..ProxyConfig::default()
    })
    .unwrap();
    success.check(&backend).await.unwrap();

    let failure = configured_exec_health_check(&ProxyConfig {
        load_balance: LoadBalanceConfig {
            health_check: LoadBalanceHealthCheckConfig {
                protocol: LoadBalanceHealthCheckProtocol::Exec,
                exec_command: Some(command.clone()),
                exec_args: vec!["--fluxheim-invalid-test-harness-flag".to_owned()],
                exec_allowed_commands: vec![command],
                exec_timeout_secs: Some(2),
                ..LoadBalanceHealthCheckConfig::default()
            },
            ..LoadBalanceConfig::default()
        },
        ..ProxyConfig::default()
    })
    .unwrap();
    assert!(failure.check(&backend).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_exec_probe_stops_child_and_descendant() {
    let dir = tempfile::tempdir().unwrap();
    let started = dir.path().join("started");
    let leaked = dir.path().join("leaked");
    let check = super::exec::FluxExecHealthCheck {
        command: std::fs::canonicalize("/bin/sh")
            .unwrap()
            .display()
            .to_string(),
        args: vec![
            "-c".into(),
            "(sleep 1; echo child >> \"$2\") & echo ready > \"$1\"; wait; echo parent >> \"$2\""
                .into(),
            "probe".into(),
            started.display().to_string(),
            leaked.display().to_string(),
        ]
        .into(),
        timeout: std::time::Duration::from_secs(10),
        consecutive_failure: 1,
        consecutive_success: 1,
    };
    let backend = Backend::new("127.0.0.1:8080").unwrap();
    tokio::select! {
        _=check.check(&backend)=>panic!("probe exited before cancellation"),
        result=tokio::time::timeout(std::time::Duration::from_secs(2),async{
            while !started.exists() {tokio::time::sleep(std::time::Duration::from_millis(10)).await;}
        })=>result.unwrap(),
    }
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(!leaked.exists());
}

// Use the test binary as a portable probe and descendant, including on Windows.
#[test]
fn exec_tree_fixture() {
    let Some(dir) = std::env::args_os()
        .last()
        .filter(|_| std::env::var_os("FLUXHEIM_HEALTH_BACKEND_ADDR").is_some())
    else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    if dir.join("leader").exists() {
        std::fs::write(dir.join("started"), []).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        std::fs::write(dir.join("leaked"), []).unwrap();
        return;
    }
    std::fs::write(dir.join("leader"), []).unwrap();
    #[allow(clippy::zombie_processes)] // Intentionally outlives the probe leader.
    let _child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(std::env::args_os().skip(1))
        .spawn()
        .unwrap();
    for _ in 0..300 {
        if dir.join("started").exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("descendant did not start");
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn completed_probe_reaps_descendants() {
    let dir = tempfile::tempdir().unwrap();
    let check = super::exec::FluxExecHealthCheck {
        command: std::env::current_exe().unwrap().display().to_string(),
        args: vec![
            "exec_tree_fixture".into(),
            "--skip".into(),
            dir.path().display().to_string(),
        ]
        .into(),
        timeout: Duration::from_secs(8),
        consecutive_failure: 1,
        consecutive_success: 1,
    };
    check
        .check(&Backend::new("127.0.0.1:8080").unwrap())
        .await
        .unwrap();
    assert!(dir.path().join("started").exists());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!dir.path().join("leaked").exists());
}

#[tokio::test]
async fn exec_rejects_relative_and_missing_allowlisted_commands() {
    for command in ["./probe", "probe", "/missing/fluxheim-exec-probe"] {
        let mut proxy = ProxyConfig::default();
        let check = &mut proxy.load_balance.health_check;
        check.exec_command = Some(command.into());
        check.exec_allowed_commands = vec![command.into()];
        assert!(configured_exec_health_check(&proxy).is_err());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn exec_revalidates_trusted_script_before_each_launch() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = fluxheim_common::test_support::test_root();
    let dir = tempfile::tempdir_in(root).unwrap();
    let path = dir.path().join("probe");
    std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
    let mode =
        |bits| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bits)).unwrap();
    let mut proxy = ProxyConfig::default();
    let check = &mut proxy.load_balance.health_check;
    check.exec_command = Some(path.display().to_string());
    check.exec_allowed_commands = vec![path.display().to_string()];
    for bits in [0o600, 0o775, 0o4755] {
        mode(bits);
        assert!(configured_exec_health_check(&proxy).is_err());
    }
    mode(0o700);
    let probe = configured_exec_health_check(&proxy).unwrap();
    let backend = Backend::new("127.0.0.1:8080").unwrap();
    probe.check(&backend).await.unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(probe.check(&backend).await.is_err());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let moved = dir.path().join("moved");
    std::fs::rename(&path, &moved).unwrap();
    symlink(moved, &path).unwrap();
    assert!(configured_exec_health_check(&proxy).is_err());
    assert!(probe.check(&backend).await.is_err());
}
