//! Isolate the process-wide logger and metrics hook from unrelated listener tests.
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fluxheim_observability::operational::metrics::{Measurement, install};
use fluxheim_server::{
    DownstreamHttp1Policy, NativeHttp1Request, NativeHttp1Response, ProxyProtocolPolicy,
    serve_native_http1_listener, serve_native_http1_listener_with_proxy_protocol,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static REJECTED: AtomicUsize = AtomicUsize::new(0);
static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Warnings;

impl log::Log for Warnings {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        meta.target() == "fluxheim::native_http1" && meta.level() == log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            WARNINGS.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

async fn refused(address: SocketAddr, prefix: &[u8]) {
    let mut socket = TcpStream::connect(address).await.unwrap();
    if !prefix.is_empty() {
        socket.write_all(prefix).await.unwrap();
    }
    match socket.read(&mut [0]).await {
        Ok(n) => assert_eq!(n, 0),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
}

#[tokio::test]
async fn listeners_warn_independently_and_count_every_refusal() {
    log::set_logger(&Warnings).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    assert!(install(|measurement| {
        if matches!(measurement, Measurement::ConnectionRejected) {
            REJECTED.fetch_add(1, Ordering::SeqCst);
        }
    }));
    tokio::time::timeout(Duration::from_secs(10), async {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct.local_addr().unwrap();
        let policy = DownstreamHttp1Policy::default().with_max_connections_per_client(1);
        let handler =
            Arc::new(|_: NativeHttp1Request| async { NativeHttp1Response::new(200, "OK", b"ok") });
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(serve_native_http1_listener_with_proxy_protocol(
            proxy,
            policy,
            ProxyProtocolPolicy::V1 {
                trusted_sources: vec![
                    fluxheim_protocol::ProxyProtocolTrustedSource::parse("127.0.0.1").unwrap(),
                ],
            },
            handler.clone(),
            std::future::pending(),
        ));
        tasks.spawn(serve_native_http1_listener(
            direct,
            policy,
            handler,
            std::future::pending(),
        ));
        let prefix = b"PROXY TCP4 192.0.2.1 192.0.2.9 1234 80\r\n";
        let mut held = TcpStream::connect(proxy_addr).await.unwrap();
        held.write_all(prefix).await.unwrap();
        held.write_all(b"GET / HTTP/1.1\r\nHost: local.test\r\n\r\n")
            .await
            .unwrap();
        let mut status = [0; 12];
        held.read_exact(&mut status).await.unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");
        let _direct = TcpStream::connect(direct_addr).await.unwrap();
        let start = Instant::now();
        refused(proxy_addr, prefix).await;
        {
            let warnings = WARNINGS.lock().unwrap();
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("scope=client; limit=1;"));
            assert!(!warnings[0].contains("192.0.2.1"));
        }
        for _ in 0..4 {
            refused(direct_addr, b"").await;
            refused(proxy_addr, prefix).await;
        }
        assert_eq!(REJECTED.load(Ordering::SeqCst), 9);
        {
            let warnings = WARNINGS.lock().unwrap();
            let max_per_listener = start.elapsed().as_secs() + 1;
            assert!(warnings.len() >= 2, "one listener suppressed the other");
            assert!(warnings.len() as u64 <= 2 * max_per_listener);
        }
        tasks.shutdown().await;
    })
    .await
    .expect("bounded connection accounting test");
}
