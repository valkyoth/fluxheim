#![cfg(feature = "auth-request")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fluxheim_server::{
    DownstreamHttp1Policy, NativeHttp1Handler, NativeHttp1Proxy, NativeHttp1Request,
    NativeProxyMetricsRecorder, install_native_proxy_metrics_recorder,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct Decisions {
    denies: AtomicUsize,
    errors: AtomicUsize,
}

impl NativeProxyMetricsRecorder for Decisions {
    fn record_outcome(&self, _: &str, _: &str, _: u16) {}

    fn record_edge_policy(
        &self,
        host: &str,
        route: Option<&str>,
        policy: &'static str,
        outcome: &'static str,
    ) {
        assert_eq!(
            (host, route, policy),
            ("configured", Some("private"), "auth_request")
        );
        match outcome {
            "error" => &self.errors,
            "deny" => &self.denies,
            _ => panic!("unexpected completed decision"),
        }
        .fetch_add(1, Ordering::SeqCst);
    }
}

fn request() -> NativeHttp1Request {
    NativeHttp1Request {
        method: "GET".into(),
        target: "/untrusted?not-a-label".into(),
        version: fluxheim_protocol::Http1Version::Http11,
        headers: vec![("Host".into(), "untrusted.test".into())],
        trailers: vec![],
        body: Default::default(),
        peer_addr: None,
        local_addr: None,
        effective_client_addr: None,
        downstream_tls: false,
        tls_identity: None,
        geo_context: None,
    }
}

async fn reply_denied(socket: &mut TcpStream) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 4096);
        head.push(socket.read_u8().await.unwrap());
    }
    socket
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
}

#[tokio::test]
async fn cancelled_authorization_has_no_decision_even_when_blocking_worker_finishes() {
    let recorder = Arc::new(Decisions::default());
    assert!(install_native_proxy_metrics_recorder(recorder.clone()));
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = auth.local_addr().unwrap();
    let proxy = NativeHttp1Proxy::from_proxy_config(
        &fluxheim_config::ProxyConfig {
            upstream: Some(address.to_string()),
            auth_request: fluxheim_config::AuthRequestConfig {
                enabled: true,
                url: Some(format!("http://{address}/auth")),
                max_in_flight: 1,
                read_timeout_secs: 5,
                ..Default::default()
            },
            ..Default::default()
        },
        DownstreamHttp1Policy::default(),
    )
    .unwrap()
    .unwrap()
    .with_metrics_scope("configured", Some("private"));
    let mut pending = proxy.handle(request());
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            result = auth.accept() => result.unwrap(),
            _ = &mut pending => panic!("completed before sidecar replied"),
        }
    })
    .await
    .unwrap();
    drop(pending);
    // The blocking worker still owns the service slot, but no longer owns a decision.
    assert_eq!(proxy.handle(request()).await.status(), 503);
    let expected = usize::from(!cfg!(feature = "privacy-mode"));
    assert_eq!(recorder.errors.load(Ordering::SeqCst), expected);
    tokio::time::timeout(Duration::from_secs(2), reply_denied(&mut socket))
        .await
        .unwrap();
    drop(socket);
    // A recovered request proves the cancelled worker has actually finished.
    tokio::time::timeout(Duration::from_secs(3), async {
        let accept = async {
            let (mut socket, _) = auth.accept().await.unwrap();
            reply_denied(&mut socket).await;
        };
        let recover = async {
            loop {
                match proxy.handle(request()).await.status() {
                    403 => break,
                    503 => tokio::time::sleep(Duration::from_millis(5)).await,
                    status => panic!("unexpected recovery status {status}"),
                }
            }
        };
        tokio::join!(accept, recover);
    })
    .await
    .unwrap();
    assert_eq!(recorder.denies.load(Ordering::SeqCst), expected);
}
