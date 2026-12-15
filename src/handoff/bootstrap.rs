//! Inherited, one-child bootstrap channel. stdout is reserved for the two
//! fixed readiness markers; logs always go to stderr in handoff mode.
#[cfg(unix)]
use super::unix;
use super::{Child, Config, Error};
#[cfg(windows)]
use fluxheim_windows_security::listener;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::oneshot;

const MAGIC: &[u8; 8] = b"FHWORK1\n";
const PREPARED: &[u8; 8] = b"PREPARE\n";
const READY: &[u8; 8] = b"SERVING\n";
#[cfg(unix)]
pub(super) type Sender = unix::Sender;
#[cfg(windows)]
pub(super) type Sender = tokio::process::ChildStdin;
#[cfg(unix)]
type Input = unix::Input;
#[cfg(windows)]
type Input = io::Stdin;

// Reject a changing multi-file source or incompatible worker defaults. This
// is a consistency check, not executable authentication or a control token.
fn identity(config: &Config) -> Result<[u8; 32], Error> {
    use crate::internal_crypto::{FluxheimSnapshotCryptoProvider, admin_mac_provider};
    use fluxheim_snapshot::SnapshotCryptoProvider;
    let data = zeroize::Zeroizing::new(serde_json::to_vec(config)?);
    Ok(FluxheimSnapshotCryptoProvider(admin_mac_provider()).sha256(&[MAGIC, &data])?)
}

pub(super) fn spawn(mut command: Command) -> io::Result<(Child, Sender)> {
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    for name in [
        "LISTEN_FDS",
        "LISTEN_PID",
        "LISTEN_FDNAMES",
        "LISTEN_FDS_FIRST_FD",
        "NOTIFY_SOCKET",
        "FLUXHEIM_CONFIG",
    ] {
        command.env_remove(name);
    }
    #[cfg(unix)]
    {
        let pipe = unix::channel(&mut command)?;
        Ok((command.spawn()?, pipe))
    }
    #[cfg(windows)]
    {
        command.stdin(Stdio::piped());
        let mut child = command.spawn()?;
        let pipe = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok((child, pipe))
    }
}

pub(super) async fn activate(
    child: &mut Child,
    pipe: &mut Sender,
    config: &Config,
    listeners: &[TcpListener],
) -> Result<(), Error> {
    let mut reply = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
    pipe.write_all(MAGIC).await?;
    pipe.write_all(&identity(config)?).await?;
    for socket in listeners {
        #[cfg(unix)]
        unix::pass(pipe, socket).await?;
        #[cfg(windows)]
        {
            let pid = child
                .id()
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            pipe.write_all(&listener::duplicate_for_child(socket, pid)?)
                .await?;
        }
    }
    let mut frame = [0; 8];
    reply.read_exact(&mut frame).await?;
    if &frame != PREPARED {
        return Err("invalid worker preparation reply".into());
    }
    pipe.write_all(b"A").await?;
    reply.read_exact(&mut frame).await?;
    if &frame != READY || child.try_wait()?.is_some() {
        return Err("worker failed to confirm activation".into());
    }
    Ok(())
}

pub(crate) struct Worker {
    listeners: Vec<TcpListener>,
    input: Input,
}

impl Worker {
    pub(super) fn receive(config: &Config) -> Result<Self, Error> {
        #[cfg(unix)]
        let mut input = unix::input()?;
        #[cfg(windows)]
        let mut input = io::stdin();
        let mut magic = [0; 8];
        let mut signature = [0; 32];
        input.read_exact(&mut magic)?;
        input.read_exact(&mut signature)?;
        if &magic != MAGIC || signature != identity(config)? {
            return Err("worker bootstrap or configuration mismatch".into());
        }
        let mut listeners = Vec::new();
        for address in config.server.listen.iter().chain(&config.server.tls_listen) {
            #[cfg(unix)]
            let listener = unix::receive(&mut input)?;
            #[cfg(windows)]
            let listener = {
                let mut bytes = [0; listener::INFO_BYTES];
                input.read_exact(&mut bytes)?;
                listener::import_listener(bytes)?
            };
            if listener.local_addr()? != address.parse::<std::net::SocketAddr>()? {
                return Err("unexpected worker listener address".into());
            }
            listeners.push(listener);
        }
        Ok(Self { listeners, input })
    }

    pub(crate) fn take_listeners(&mut self) -> Vec<TcpListener> {
        std::mem::take(&mut self.listeners)
    }

    pub(crate) async fn prepared(mut self) -> Result<Shutdown, Error> {
        let (activate, activated) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        // One blocking pipe reader for the lifetime of this worker. In
        // particular, EOF on supervisor death must also request shutdown.
        std::thread::Builder::new()
            .name("fluxheim-supervisor".into())
            .spawn(move || {
                let mut action = [0];
                if self.input.read_exact(&mut action).is_ok()
                    && action == *b"A"
                    && activate.send(()).is_ok()
                {
                    let normal = self.input.read_exact(&mut action).is_ok() && action == *b"S";
                    let _ = stop.send(normal);
                }
            })?;
        write_status(PREPARED)?;
        activated.await?;
        Ok(Shutdown(stopped))
    }
}

fn write_status(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

pub(crate) struct Shutdown(oneshot::Receiver<bool>);
impl Shutdown {
    pub(crate) fn ready(&self) -> io::Result<()> {
        write_status(READY)
    }

    pub(crate) async fn wait(self) -> bool {
        self.0.await.unwrap_or(false)
    }
}
