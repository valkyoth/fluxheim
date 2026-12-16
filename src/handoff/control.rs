//! A single, fixed-size local request selects the configured slot. The
//! supervisor reopens its own configuration; clients cannot supply paths.
use super::{Error, HandoffSlot};
use crate::config::{ServerProcessConfig, fs_trust};
use socket2::{Domain, SockAddr, Socket, Type};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::{sleep, timeout};

const POLL: Duration = Duration::from_millis(25);
const COMMAND: Duration = Duration::from_secs(2);

fn is_socket(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        Ok(path.symlink_metadata()?.file_type().is_socket())
    }
    #[cfg(windows)]
    fluxheim_windows_security::is_local_socket(path)
}

pub(super) fn address(path: &Path) -> io::Result<SockAddr> {
    fs_trust::check_process_directory(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    SockAddr::unix(path)
}

fn socket() -> io::Result<Socket> {
    Socket::new(Domain::UNIX, Type::STREAM, None)
}

pub(super) struct Endpoint {
    // Drop the socket before removing its pathname, including on Windows.
    listener: Socket,
    _bound: Bound,
}

struct Bound {
    path: PathBuf,
    _lease: File,
}

impl Endpoint {
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        let address = address(path)?;
        let lease = super::super::process_files::acquire_lock(path)?;
        let listener = socket()?;
        match is_socket(path) {
            Ok(true) => {
                // Refuse to displace another live service. Only a stale local
                // socket under our exclusive lease may be reclaimed.
                let probe = socket()?;
                if !matches!(probe.connect_timeout(&address, COMMAND),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused)
                {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                fs::remove_file(path)?;
            }
            Ok(false) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        listener.bind(&address)?;
        let endpoint = Self {
            listener,
            _bound: Bound {
                path: path.into(),
                _lease: lease,
            },
        };
        endpoint.listener.listen(4)?;
        endpoint.listener.set_nonblocking(true)?;
        Ok(endpoint)
    }

    pub(super) async fn accept(&self) -> Socket {
        accept_until_ready(|| {
            let (stream, _) = self.listener.accept()?;
            stream.set_nonblocking(true)?;
            Ok(stream)
        })
        .await
    }
}

// Keep retry waits inside the supervisor's cancellable select branch.
async fn accept_until_ready<T>(mut accept: impl FnMut() -> io::Result<T>) -> T {
    loop {
        match accept() {
            Ok(request) => return request,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => sleep(POLL).await,
            Err(error) => {
                log::warn!("upgrade control accept failed: {}", error.kind());
                sleep(Duration::from_millis(250)).await;
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn control_accept_failure_backs_off_and_recovers() {
    let mut calls = 0;
    let start = tokio::time::Instant::now();
    let result = timeout(
        Duration::from_secs(3),
        accept_until_ready(|| {
            calls += 1;
            if calls == 1 {
                Err(io::ErrorKind::OutOfMemory.into())
            } else {
                Ok(calls)
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(result, 2);
    assert!(start.elapsed() >= Duration::from_millis(250));
}

impl Drop for Bound {
    fn drop(&mut self) {
        if address(&self.path).is_ok() && is_socket(&self.path).unwrap_or(false) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn read_frame(mut socket: &Socket) -> io::Result<[u8; 8]> {
    let mut buffer = [0; 8];
    let mut pending = &mut buffer[..];
    while !pending.is_empty() {
        match socket.read(pending) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => pending = &mut pending[n..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => sleep(POLL).await,
            Err(error) => return Err(error),
        }
    }
    Ok(buffer)
}

pub(super) async fn command(socket: &Socket) -> Result<HandoffSlot, Error> {
    match &timeout(COMMAND, read_frame(socket)).await?? {
        b"FHUPG-A\n" => Ok(HandoffSlot::A),
        b"FHUPG-B\n" => Ok(HandoffSlot::B),
        _ => Err("unsupported upgrade request".into()),
    }
}

pub(super) fn reply(mut socket: &Socket, success: bool) {
    // A disconnected control client must not block supervision or undo an
    // activated worker. The caller treats a partial frame as unknown outcome.
    let _ = socket.write_all(if success { b"UPDATED\n" } else { b"REFUSED\n" });
}

pub(super) async fn request(process: &ServerProcessConfig) -> Result<(), Error> {
    let message = match process.handoff_slot {
        Some(HandoffSlot::A) => b"FHUPG-A\n",
        Some(HandoffSlot::B) => b"FHUPG-B\n",
        None => return Err("server.process.handoff_slot is required for upgrade".into()),
    };
    let address = address(&process.upgrade_sock)?;
    if !is_socket(&process.upgrade_sock)? {
        return Err("not a local upgrade socket".into());
    }
    let mut channel = socket()?;
    channel.connect_timeout(&address, COMMAND)?;
    channel.set_nonblocking(true)?;
    channel.write_all(message)?;
    match timeout(super::STARTUP + COMMAND, read_frame(&channel)).await {
        Ok(Ok(response)) if response == *b"UPDATED\n" => {
            println!("upgrade: new worker is serving; previous worker draining");
            Ok(())
        }
        Ok(Ok(response)) if response == *b"REFUSED\n" => {
            Err("upgrade declined: check the inactive slot, worker and service settings".into())
        }
        _ => Err("upgrade outcome unknown; check the live service before retrying".into()),
    }
}
