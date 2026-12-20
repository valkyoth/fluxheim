//! Winsock listener duplication for a child started by the local supervisor.
//! The private, inherited bootstrap pipe is the only transport for these bytes.
use std::io;
use std::net::TcpListener;
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, INVALID_SOCKET, IPPROTO_TCP, SO_ACCEPTCONN, SOCK_STREAM, SOL_SOCKET,
    WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADuplicateSocketW, WSAGetLastError,
    WSAPROTOCOL_INFOW, WSASocketW, getsockopt,
};

// WinSock2.h: 20 flag bytes, GUID, catalog ID, chain, 11 32-bit
// integers and 256 UTF-16 code units. No pointers or padding on x64/arm64.
pub const INFO_BYTES: usize = 20 + 16 + 4 + 32 + 44 + 512;
const _: () = assert!(size_of::<WSAPROTOCOL_INFOW>() == INFO_BYTES);

fn last_error() -> io::Error {
    // SAFETY: reads the calling thread's last Winsock error, no arguments.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

pub fn duplicate_for_child(
    listener: &TcpListener,
    child: &tokio::process::Child,
) -> io::Result<[u8; INFO_BYTES]> {
    let pid = child.id().ok_or(io::ErrorKind::BrokenPipe)?;
    duplicate(listener, pid)
}

fn duplicate(listener: &TcpListener, pid: u32) -> io::Result<[u8; INFO_BYTES]> {
    let mut info = WSAPROTOCOL_INFOW::default();
    // SAFETY: listener is borrowed for this call, and info is an aligned,
    // initialized output record of the type expected by Winsock.
    if unsafe { WSADuplicateSocketW(listener.as_raw_socket() as _, pid, &mut info) } != 0 {
        return Err(last_error());
    }
    // SAFETY: repr(C), initialized integer fields only, no padding (see above).
    Ok(unsafe { std::mem::transmute::<WSAPROTOCOL_INFOW, [u8; INFO_BYTES]>(info) })
}

pub fn import_listener(bytes: [u8; INFO_BYTES]) -> io::Result<TcpListener> {
    // SAFETY: all fields are fixed-width integers for which all bit patterns
    // are valid. No pointer is reconstructed from the transfer buffer.
    let info = unsafe { std::mem::transmute::<[u8; INFO_BYTES], WSAPROTOCOL_INFOW>(bytes) };
    if (info.iAddressFamily != i32::from(AF_INET) && info.iAddressFamily != i32::from(AF_INET6))
        || info.iSocketType != SOCK_STREAM
        || info.iProtocol != IPPROTO_TCP
        || !info.szProtocol.contains(&0)
        || !(1..=7).contains(&info.ProtocolChain.ChainLen)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Initialize the standard library's process-wide Winsock owner before
    // invoking WSASocketW in a worker that has never created a socket.
    let _init = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    // SAFETY: the live record is a local copy. Winsock checks the target
    // process and returns either INVALID_SOCKET or a newly owned descriptor.
    let raw = unsafe {
        WSASocketW(
            info.iAddressFamily,
            info.iSocketType,
            info.iProtocol,
            &info,
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: successful WSASocketW transfers exactly one owned socket here.
    // Drop closes it on every subsequent validation failure.
    let listener = unsafe { TcpListener::from_raw_socket(raw as _) };
    let mut listening = 0i32;
    let mut size = size_of::<i32>() as i32;
    // SAFETY: the socket remains live; the two aligned output integers
    // describe exactly the available storage for SO_ACCEPTCONN.
    if unsafe {
        getsockopt(
            raw,
            SOL_SOCKET,
            SO_ACCEPTCONN,
            std::ptr::from_mut(&mut listening).cast(),
            &mut size,
        )
    } != 0
    {
        return Err(last_error());
    }
    if size != size_of::<i32>() as i32 || listening == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicated_listener_survives_original_close() {
        let original = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = original.local_addr().unwrap();
        let bytes = duplicate(&original, std::process::id()).unwrap();
        let imported = import_listener(bytes).unwrap();
        assert_eq!(imported.local_addr().unwrap(), addr);
        drop(original);
        let client = std::net::TcpStream::connect(addr).unwrap();
        assert_eq!(imported.accept().unwrap().1, client.local_addr().unwrap());
        assert!(import_listener([0; INFO_BYTES]).is_err());
    }
}
