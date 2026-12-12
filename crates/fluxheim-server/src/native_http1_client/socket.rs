use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpSocket, TcpStream};

use super::NativeTcpKeepalivePolicy;
use crate::NativeHttp1Error;

pub(super) async fn connect_upstream(
    authority: &str,
    budget: Duration,
    recv_buffer_size: Option<u32>,
    dscp: Option<u8>,
    tcp_keepalive: Option<NativeTcpKeepalivePolicy>,
    tcp_user_timeout: Option<Duration>,
) -> Result<TcpStream, NativeHttp1Error> {
    let started = tokio::time::Instant::now();
    let addresses = tokio::net::lookup_host(authority).await.inspect_err(|_| {
        fluxheim_observability::operational::failure(
            fluxheim_observability::event::FailureReason::Dns,
        );
    })?;
    crate::upstream_addresses::connect_candidates(
        addresses,
        |_| true,
        started,
        budget,
        |address| {
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            if let Some(size) = recv_buffer_size {
                socket.set_recv_buffer_size(size)?;
            }
            if let Some(dscp) = dscp {
                set_socket_dscp(&socket, address, dscp)?;
            }
            if let Some(keepalive) = tcp_keepalive {
                set_socket_tcp_keepalive(&socket, keepalive)?;
            }
            if let Some(timeout) = tcp_user_timeout {
                set_socket_tcp_user_timeout(&socket, timeout)?;
            }
            Ok(socket.connect(address))
        },
    )
    .await
    .inspect_err(|error| {
        use fluxheim_observability::{event::FailureReason, operational::failure};
        failure(match error.kind() {
            std::io::ErrorKind::ConnectionRefused => FailureReason::ConnectionRefused,
            std::io::ErrorKind::TimedOut => FailureReason::ConnectionTimeout,
            std::io::ErrorKind::AddrNotAvailable => FailureReason::Dns,
            _ => FailureReason::UpstreamProtocol,
        });
    })
    .map_err(NativeHttp1Error::Io)
}

fn set_socket_tcp_keepalive(
    socket: &TcpSocket,
    keepalive: NativeTcpKeepalivePolicy,
) -> std::io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(keepalive.idle())
        .with_interval(keepalive.interval())
        .with_retries(keepalive.count());
    SockRef::from(socket).set_tcp_keepalive(&keepalive)
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "cygwin",
))]
fn set_socket_tcp_user_timeout(socket: &TcpSocket, timeout: Duration) -> std::io::Result<()> {
    SockRef::from(socket).set_tcp_user_timeout(Some(timeout))
}

#[cfg(not(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "cygwin",
)))]
fn set_socket_tcp_user_timeout(_socket: &TcpSocket, _timeout: Duration) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "native HTTP/1 upstream TCP user timeout is not supported on this target",
    ))
}

fn set_socket_dscp(
    socket: &TcpSocket,
    address: std::net::SocketAddr,
    dscp: u8,
) -> std::io::Result<()> {
    let traffic_class = u32::from(dscp) << 2;
    if address.is_ipv4() {
        return set_socket_dscp_v4(socket, traffic_class);
    }
    set_socket_dscp_v6(socket, traffic_class)
}

#[cfg(not(any(
    target_os = "fuchsia",
    target_os = "redox",
    target_os = "solaris",
    target_os = "illumos",
    target_os = "haiku",
    target_os = "wasi",
)))]
fn set_socket_dscp_v4(socket: &TcpSocket, traffic_class: u32) -> std::io::Result<()> {
    socket.set_tos_v4(traffic_class)
}

#[cfg(any(
    target_os = "fuchsia",
    target_os = "redox",
    target_os = "solaris",
    target_os = "illumos",
    target_os = "haiku",
    target_os = "wasi",
))]
fn set_socket_dscp_v4(_socket: &TcpSocket, _traffic_class: u32) -> std::io::Result<()> {
    unsupported_dscp_error()
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "cygwin",
))]
fn set_socket_dscp_v6(socket: &TcpSocket, traffic_class: u32) -> std::io::Result<()> {
    socket.set_tclass_v6(traffic_class)
}

#[cfg(not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "cygwin",
)))]
fn set_socket_dscp_v6(_socket: &TcpSocket, _traffic_class: u32) -> std::io::Result<()> {
    unsupported_dscp_error()
}

#[cfg(any(
    target_os = "fuchsia",
    target_os = "redox",
    target_os = "solaris",
    target_os = "illumos",
    target_os = "haiku",
    target_os = "wasi",
    not(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "cygwin",
    )),
))]
fn unsupported_dscp_error() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "native HTTP/1 upstream DSCP is not supported on this target",
    ))
}
