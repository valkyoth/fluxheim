use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use fluxheim_common::{FluxError, FluxResult};
use fluxheim_config::ProxyConfig;

use crate::backend::{FluxHealthCheck, RuntimeBackend as Backend};

const MAX_INSPECTIONS: usize = 16;
static INSPECTIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_INSPECTIONS);

#[cfg(test)]
#[tokio::test]
async fn busy_inspection_waits_for_capacity_before_launch() {
    let (_dir, command) = crate::tests_support::exec_probe();
    let check = FluxExecHealthCheck {
        command,
        args: vec!["--help".into()].into(),
        timeout: Duration::from_secs(5),
        consecutive_failure: 1,
        consecutive_success: 1,
    };
    let backend = Backend::new("127.0.0.1:8080").unwrap();
    let held = INSPECTIONS
        .acquire_many(MAX_INSPECTIONS as u32)
        .await
        .unwrap();
    let mut pending = Box::pin(check.check(&backend));
    assert!(futures::poll!(&mut pending).is_pending());
    drop(held);
    pending.await.unwrap();
}

pub(super) struct FluxExecHealthCheck {
    pub(super) consecutive_success: usize,
    pub(super) consecutive_failure: usize,
    pub(super) command: String,
    pub(super) args: Arc<[String]>,
    pub(super) timeout: Duration,
}

#[async_trait]
impl FluxHealthCheck for FluxExecHealthCheck {
    fn parallel_limit(&self) -> Option<usize> {
        Some(MAX_INSPECTIONS)
    }

    async fn check(&self, target: &Backend) -> FluxResult<()> {
        // Keep blocking ACL walks off the reactor. A timed-out inspection
        // retains its slot until it returns, and can never spawn a process.
        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .ok_or(FluxError::InvalidInput("exec probe timeout out of range"))?;
        let permit = tokio::time::timeout_at(deadline, INSPECTIONS.acquire())
            .await
            .map_err(|_| {
                FluxError::timeout("inspect exec health check", "inspection queue deadline")
            })?
            .map_err(|_| FluxError::InvalidInput("exec probe inspection closed"))?;
        let path = self.command.clone();
        let (program, _pinned) = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                trusted_program(path)
            }),
        )
        .await
        .map_err(|_| FluxError::timeout("inspect exec health check", "inspection deadline"))?
        .map_err(|error| {
            FluxError::io("exec health check inspection task", io::Error::other(error))
        })?
        .map_err(|error| FluxError::io("untrusted exec health check command", error))?;
        if tokio::time::Instant::now() >= deadline {
            return Err(FluxError::timeout(
                "inspect exec health check",
                "inspection deadline",
            ));
        }
        let mut command = tokio::process::Command::new(program);
        let backend_addr = target.addr.to_string();
        let backend_inet = target.addr;
        command
            .args(self.args.iter().map(String::as_str))
            .env_clear()
            .env("FLUXHEIM_HEALTH_BACKEND_ADDR", backend_addr)
            .env(
                "FLUXHEIM_HEALTH_BACKEND_HOST",
                backend_inet.ip().to_string(),
            )
            .env(
                "FLUXHEIM_HEALTH_BACKEND_PORT",
                backend_inet.port().to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(not(windows))]
        let mut child = command
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| FluxError::io("spawn exec health check command", error))?;
        #[cfg(windows)]
        let mut child = {
            use process_wrap::tokio::{CommandWrap, JobObject, KillOnDrop};
            CommandWrap::from(command)
                .wrap(KillOnDrop)
                .wrap(JobObject)
                .spawn()
                .map_err(|error| FluxError::io("spawn exec health check job", error))?
        };
        #[cfg(windows)]
        // Wait for the leader only. Dropping the outer job closes it on every exit.
        let result = tokio::time::timeout_at(deadline, child.inner_mut().wait()).await;
        #[cfg(unix)]
        let result = tokio::time::timeout_at(deadline, wait_group(&mut child)).await;
        #[cfg(not(any(windows, unix)))]
        let result = tokio::time::timeout_at(deadline, child.wait()).await;
        match result {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(Ok(status)) => Err(FluxError::io(
                "exec health check failed",
                io::Error::other(match status.code() {
                    Some(code) => format!("command exited with status {code}"),
                    None => "command terminated by signal".to_owned(),
                }),
            )),
            Ok(Err(error)) => Err(FluxError::io("wait for exec health check command", error)),
            Err(_) => {
                #[cfg(not(windows))]
                let _ = child.kill().await;
                Err(FluxError::timeout(
                    "exec health check timed out",
                    format!("timeout after {}s", self.timeout.as_secs()),
                ))
            }
        }
    }

    fn health_threshold(&self, success: bool) -> usize {
        if success {
            self.consecutive_success
        } else {
            self.consecutive_failure
        }
    }

    fn backend_summary(&self, target: &Backend) -> String {
        format!("{} via exec", target.addr)
    }
}

#[cfg(unix)]
struct ProbeGroup(Option<rustix::process::Pid>);

#[cfg(unix)]
async fn wait_group(child: &mut tokio::process::Child) -> io::Result<std::process::ExitStatus> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let pid = child
        .id()
        .and_then(|id| Pid::from_raw(id as i32))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut group = ProbeGroup(Some(pid));
    // Keep the leader waitable until the group is signalled. Reaping first
    // would allow an unrelated process to reuse its process-group ID.
    loop {
        match waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(Some(_)) => break,
            Ok(None) => tokio::time::sleep(Duration::from_millis(25)).await,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                if error == rustix::io::Errno::CHILD {
                    group.0 = None;
                }
                return Err(error.into());
            }
        }
    }
    drop(group);
    child.wait().await
}

#[cfg(unix)]
impl Drop for ProbeGroup {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

fn trusted_program(path: String) -> io::Result<(std::path::PathBuf, std::fs::File)> {
    let file = fluxheim_config::LoadBalanceHealthCheckConfig::open_probe_executable(&path)?;
    // Linux ELF images can be launched directly from the pinned descriptor.
    // Interpreters must reopen scripts after CLOEXEC, so scripts use the
    // validated service-controlled path as on other platforms.
    #[cfg(target_os = "linux")]
    {
        use std::os::{fd::AsRawFd, unix::fs::FileExt};
        let mut magic = [0; 4];
        if file.read_at(&mut magic, 0)? == magic.len() && &magic == b"\x7fELF" {
            return Ok((format!("/proc/self/fd/{}", file.as_raw_fd()).into(), file));
        }
    }
    Ok((path.into(), file))
}

pub(super) fn configured_exec_health_check(
    config: &ProxyConfig,
) -> FluxResult<Box<FluxExecHealthCheck>> {
    let Some(command) = config.load_balance.health_check.exec_command.clone() else {
        return Err(FluxError::InvalidInput(
            "exec health check command is required",
        ));
    };
    if config
        .load_balance
        .health_check
        .exec_allowed_commands
        .is_empty()
        || !config
            .load_balance
            .health_check
            .exec_allowed_commands
            .contains(&command)
    {
        return Err(FluxError::InvalidInput(
            "exec health check command is not in exec_allowed_commands",
        ));
    }
    fluxheim_config::LoadBalanceHealthCheckConfig::open_probe_executable(&command)
        .map_err(|error| FluxError::io("untrusted exec health check command", error))?;
    Ok(Box::new(FluxExecHealthCheck {
        consecutive_success: config.load_balance.health_check.consecutive_success,
        consecutive_failure: config.load_balance.health_check.consecutive_failure,
        command,
        args: config.load_balance.health_check.exec_args.clone().into(),
        timeout: Duration::from_secs(
            config
                .load_balance
                .health_check
                .exec_timeout_secs
                .unwrap_or(1),
        ),
    }))
}
