use super::*;
use std::cell::Cell;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
};

const BUDGET: Duration = Duration::from_secs(10);

#[tokio::test]
async fn refused_ipv6_then_live_ipv4_delivers_one_request() {
    let refused = TcpSocket::new_v6().unwrap();
    refused.bind("[::1]:0".parse().unwrap()).unwrap();
    let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = refused.local_addr().unwrap();
    let b = live.local_addr().unwrap();
    let mut attempts = Vec::new();
    let mut client = connect_candidates(
        [a, a, b].into_iter(),
        |_| true,
        Instant::now(),
        BUDGET,
        |addr| {
            attempts.push(addr);
            Ok(TcpStream::connect(addr))
        },
    )
    .await
    .unwrap();
    assert_eq!(attempts, [a, b]);
    client.write_all(b"one request").await.unwrap();
    client.shutdown().await.unwrap();
    let (mut peer, _) = live.accept().await.unwrap();
    let mut body = Vec::new();
    peer.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"one request");
    assert!(
        timeout(Duration::from_millis(30), live.accept())
            .await
            .is_err()
    );
}

fn addr(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

#[tokio::test]
async fn all_failed_attempts_and_answer_inspection_are_bounded() {
    let mut attempts = Vec::new();
    let err = connect_candidates(
        (1..100).map(addr),
        |_| true,
        Instant::now(),
        BUDGET,
        |a| {
            attempts.push(a.port());
            Ok(std::future::ready(Err::<(), _>(
                io::ErrorKind::ConnectionRefused.into(),
            )))
        },
    )
    .await
    .unwrap_err();
    assert_eq!(attempts, (1..=8).collect::<Vec<_>>());
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    let scanned = Cell::new(0);
    let err = connect_candidates(
        (1..100).map(addr),
        |_| {
            scanned.set(scanned.get() + 1);
            false
        },
        Instant::now(),
        BUDGET,
        |_| -> io::Result<std::future::Ready<io::Result<()>>> {
            panic!("no disallowed address may be dialed");
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(scanned.get(), 32);
}

#[tokio::test]
async fn slow_resolution_consumes_budget_and_stalled_dial_is_dropped_before_next() {
    let started = Instant::now();
    let budget = Duration::from_millis(250);
    tokio::time::sleep(budget).await;
    let attempts = Cell::new(0);
    let err = connect_candidates(
        [addr(1)].into_iter(),
        |_| true,
        started,
        budget,
        |_| {
            attempts.set(1);
            Ok(std::future::ready(Ok(())))
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(attempts.get(), 0);

    struct Active<'a>(&'a Cell<bool>);
    impl Drop for Active<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let active = Cell::new(false);
    let chosen = connect_candidates(
        [addr(1), addr(2)].into_iter(),
        |_| true,
        Instant::now(),
        budget,
        |address| {
            assert!(!active.replace(true));
            let guard = Active(&active);
            Ok(async move {
                let _guard = guard;
                if address.port() == 1 {
                    std::future::pending::<()>().await;
                }
                Ok(address)
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(chosen, addr(2));
    assert!(!active.get());
}
