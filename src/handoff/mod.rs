//! An opt-in foreground supervisor for two fixed, operator-installed worker slots.
use crate::config::{Config, HandoffSlot, fs_trust};
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::time::timeout;

mod bootstrap;
mod control;
#[cfg(unix)]
mod unix;
pub(crate) use bootstrap::Worker;

type Error = Box<dyn std::error::Error + Send + Sync>;
const STARTUP: Duration = Duration::from_secs(30);

fn worker_path(slot: HandoffSlot) -> Result<PathBuf, Error> {
    let path = std::env::current_exe()?.with_file_name(match slot {
        HandoffSlot::A => {
            if cfg!(windows) {
                "fluxheim-worker-a.exe"
            } else {
                "fluxheim-worker-a"
            }
        }
        HandoffSlot::B => {
            if cfg!(windows) {
                "fluxheim-worker-b.exe"
            } else {
                "fluxheim-worker-b"
            }
        }
    });
    Ok(path)
}

fn check_executable(path: &Path) -> Result<std::fs::File, Error> {
    let file = fs_trust::open_regular_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = file.metadata()?.mode();
        if mode & 0o111 == 0 || mode & 0o6000 != 0 {
            return Err("handoff worker must be executable without set-id permissions".into());
        }
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn worker_command(executable: &std::fs::File) -> Command {
    use std::os::fd::AsRawFd;
    Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()))
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn worker_command_pins_the_checked_inode() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir_in(".").unwrap();
    let slot = dir.path().join("worker");
    std::fs::copy("/bin/true", &slot).unwrap();
    let checked = check_executable(&slot).unwrap();
    let mut command = worker_command(&checked);
    std::fs::rename(&slot, dir.path().join("previous")).unwrap();
    std::fs::copy("/bin/false", &slot).unwrap();
    assert_ne!(
        checked.metadata().unwrap().ino(),
        slot.metadata().unwrap().ino()
    );
    assert!(command.as_std_mut().status().unwrap().success());
}

pub(crate) fn validate_install(config: &Config) -> Result<(), Error> {
    if let Some(slot) = config.server.process.handoff_slot {
        control::address(&config.server.process.upgrade_sock)?;
        check_executable(&worker_path(slot)?)?;
    }
    Ok(())
}

pub(crate) fn worker(config: Config) -> Result<(), Error> {
    let slot = config
        .server
        .process
        .handoff_slot
        .ok_or("handoff not enabled")?;
    if std::env::current_exe()? != worker_path(slot)? {
        return Err("unexpected handoff worker slot".into());
    }
    let input = Worker::receive(&config)?;
    super::run_process(config, Some(input))
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

pub(crate) fn upgrade(config: Config) -> Result<(), Error> {
    runtime()?.block_on(control::request(&config.server.process))
}

pub(crate) fn run(config: Config, path: Option<&Path>) -> Result<(), Error> {
    // Keep only the loader's trusted absolute source, never the original CLI
    // spelling. Each replacement still goes through Config::load for revalidation.
    let source = fluxheim_config::config_loader::canonical_config_source(
        path.ok_or("native handoff requires an explicit config source")?,
    )?;
    crate::cli::validate_compiled_module_config(&config)?;
    validate_install(&config)?;
    let _pid = super::process_files::PidFile::acquire(&config.server.process)?;
    let _logging = super::init_logging(&config)?;
    let listeners = listeners(&config)?;
    let endpoint = control::Endpoint::bind(&config.server.process.upgrade_sock)?;
    runtime()?.block_on(supervise(config, source, listeners, endpoint))
}

fn listeners(config: &Config) -> Result<Vec<TcpListener>, Error> {
    let plan = fluxheim_server::ServerPlan::from_config(config)?;
    plan.native_runtime_launch_plan()?;
    let mut inherited = super::runtime_socket_activation::take_systemd_tcp_listeners()?;
    if inherited
        .as_ref()
        .is_some_and(|sockets| sockets.len() != plan.listeners().len())
    {
        return Err("handoff listener count mismatch".into());
    }
    let mut result = Vec::new();
    for spec in plan.listeners() {
        let socket = if let Some(sockets) = &mut inherited {
            let index = sockets
                .iter()
                .position(|s| s.local_addr().ok() == Some(spec.addr()))
                .ok_or("handoff listener address mismatch")?;
            sockets.swap_remove(index)
        } else {
            TcpListener::bind(spec.addr())?
        };
        socket.set_nonblocking(true)?;
        result.push(socket);
    }
    Ok(result)
}

struct Generation {
    child: Child,
    pipe: bootstrap::Sender,
    slot: HandoffSlot,
    grace: Duration,
    drain: Duration,
}

impl Generation {
    async fn start(config: &Config, source: &Path, sockets: &[TcpListener]) -> Result<Self, Error> {
        let process = &config.server.process;
        let slot = process.handoff_slot.ok_or("missing worker slot")?;
        let path = worker_path(slot)?;
        let executable = check_executable(&path)?;
        #[cfg(target_os = "linux")]
        let mut command = worker_command(&executable);
        #[cfg(not(target_os = "linux"))]
        let mut command = {
            // Without procfs, require the checked slot to resolve to the exact
            // installed sibling. Keep the checked file open through spawn.
            let directory = path
                .parent()
                .ok_or("missing worker directory")?
                .canonicalize()?;
            let resolved = path.canonicalize()?;
            if resolved.parent() != Some(directory.as_path())
                || resolved.file_name() != path.file_name()
            {
                return Err("unexpected resolved handoff worker slot".into());
            }
            Command::new(resolved)
        };
        command.arg("--config").arg(source).arg("handoff-worker");
        let (mut child, mut pipe) = bootstrap::spawn(command)?;
        drop(executable);
        let ready = timeout(
            STARTUP,
            bootstrap::activate(&mut child, &mut pipe, config, sockets),
        )
        .await;
        if !matches!(ready, Ok(Ok(()))) {
            let _ = child.kill().await;
            ready??;
        }
        let plan = fluxheim_server::ServerPlan::from_config(config)?;
        Ok(Self {
            child,
            pipe,
            slot,
            grace: super::native_runtime_shutdown_grace(plan.process()).unwrap_or_default(),
            drain: super::native_runtime_shutdown_timeout(plan.process()),
        })
    }

    async fn stop(mut self, normal_shutdown: bool) -> Result<(), Error> {
        let grace = if normal_shutdown {
            self.grace
        } else {
            Duration::ZERO
        };
        let duration = grace
            .saturating_add(self.drain)
            .saturating_add(Duration::from_secs(10));
        let action = if normal_shutdown { b"S" } else { b"D" };
        let _ = timeout(Duration::from_secs(1), self.pipe.write_all(action)).await;
        drop(self.pipe);
        match timeout(duration, self.child.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(_) => Err("handoff worker failed while draining".into()),
            Err(_) => {
                self.child.kill().await?;
                Err("handoff worker exceeded its teardown budget".into())
            }
        }
    }
}

fn compatible(original: &Config, next: &Config, slot: HandoffSlot) -> bool {
    let old = &original.server;
    let new = &next.server;
    old.listen == new.listen
        && old.tls_listen == new.tls_listen
        && old.proxy_protocol == new.proxy_protocol
        && old.trusted_proxies == new.trusted_proxies
        && old.process.pid_file == new.process.pid_file
        && old.process.write_pid_file == new.process.write_pid_file
        && old.process.upgrade_sock == new.process.upgrade_sock
        && new.process.handoff_slot == Some(slot)
}

async fn replace(
    original: &Config,
    source: &Path,
    sockets: &[TcpListener],
    active: HandoffSlot,
    busy: bool,
    request: &socket2::Socket,
) -> Result<Generation, Error> {
    let slot = control::command(request).await?;
    if busy || slot == active {
        return Err("slot is already active or still draining".into());
    }
    let next = Config::load(Some(source))?;
    if !compatible(original, &next, slot) {
        return Err("handoff requires stable listeners and a matching target slot".into());
    }
    crate::cli::validate_compiled_module_config(&next)?;
    Generation::start(&next, source, sockets).await
}

async fn supervise(
    config: Config,
    source: PathBuf,
    sockets: Vec<TcpListener>,
    endpoint: control::Endpoint,
) -> Result<(), Error> {
    let stop = super::wait_native_runtime_shutdown_signal();
    tokio::pin!(stop);
    let mut current = tokio::select! {
        biased;
        () = &mut stop => return Ok(()),
        result = Generation::start(&config, &source, &sockets) => result?,
    };
    super::runtime_readiness::notify_ready()?;
    let mut retiring = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = &mut stop => break,
            status = current.child.wait() => {
                status?;
                return Err("active handoff worker exited unexpectedly".into());
            }
            result = retiring.join_next(), if !retiring.is_empty() => {
                if !matches!(result, Some(Ok(Ok(())))) {
                    // This worker no longer owns new traffic. Its failure must
                    // not terminate the replacement that already reported ready.
                    log::error!("retiring handoff worker failed to drain");
                }
            }
            request = endpoint.accept() => {
                let candidate = tokio::select! {
                    biased;
                    () = &mut stop => break,
                    result = replace(&config, &source, &sockets, current.slot, !retiring.is_empty(), &request) => result,
                };
                match candidate {
                    Ok(next) => {
                        let old = std::mem::replace(&mut current, next);
                        retiring.spawn(old.stop(false));
                        log::info!("handoff worker activated; previous worker draining");
                        control::reply(&request, true);
                    }
                    Err(_) => control::reply(&request, false),
                }
            }
        }
    }
    super::runtime_readiness::notify_stopping();
    drop(endpoint);
    drop(sockets);
    let stopped = current.stop(true).await;
    if let Some(result) = retiring.join_next().await {
        result??;
    }
    stopped
}
