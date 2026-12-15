use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketType,
};
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::Stdio;

pub(super) type Sender = tokio::net::UnixStream;
pub(super) type Input = UnixStream;

pub(super) fn channel(cmd: &mut tokio::process::Command) -> io::Result<Sender> {
    let (parent, child) = UnixStream::pair()?;
    cmd.stdin(Stdio::from(OwnedFd::from(child)));
    parent.set_nonblocking(true)?;
    Sender::from_std(parent)
}

pub(super) fn input() -> io::Result<Input> {
    let input = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    input.peer_addr()?;
    Ok(input)
}

pub(super) async fn pass(stream: &Sender, listener: &TcpListener) -> io::Result<()> {
    stream
        .async_io(tokio::io::Interest::WRITABLE, || {
            let fds = [listener.as_fd()];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut buffer = SendAncillaryBuffer::new(&mut space);
            if !buffer.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let written = net::sendmsg(
                stream,
                &[IoSlice::new(b"L")],
                &mut buffer,
                SendFlags::empty(),
            )?;
            if written != 1 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(())
        })
        .await
}

pub(super) fn receive(input: &mut Input) -> io::Result<TcpListener> {
    let mut tag = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut buffer = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    let msg = net::recvmsg(
        &*input,
        &mut [IoSliceMut::new(&mut tag)],
        &mut buffer,
        flags,
    )?;
    if msg.bytes != 1
        || tag != *b"L"
        || msg
            .flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut messages = buffer.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let fd = fds.next().ok_or(io::ErrorKind::InvalidData)?;
    if fds.next().is_some()
        || messages.next().is_some()
        || net::sockopt::socket_type(&fd)? != SocketType::STREAM
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    let socket = TcpListener::from(fd);
    socket.local_addr()?;
    #[cfg(target_os = "linux")]
    if !net::sockopt::socket_acceptconn(&socket)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn transfers_listeners_not_plain_stream_data() {
        let (a, mut b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        let a = Sender::from_std(a).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        pass(&a, &listener).await.unwrap();
        drop(listener);
        let received = receive(&mut b).unwrap();
        assert_eq!(received.local_addr().unwrap(), addr);
        assert!(
            rustix::io::fcntl_getfd(&received)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        a.try_write(b"L").unwrap();
        assert!(receive(&mut b).is_err());
    }
}
