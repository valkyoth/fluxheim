use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Copy)]
enum Stall {
    Tls,
    Headers,
    Body,
    AcrossPhases,
}

async fn check(stall: Stall, expected: ureq::Timeout) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls = matches!(stall, Stall::Tls);
    let (connect, read) = match stall {
        Stall::Tls | Stall::AcrossPhases => (1, 4),
        Stall::Headers | Stall::Body => (4, 1),
    };
    let auth = NativeAuthRequest::from_config(&fluxheim_config::AuthRequestConfig {
        enabled: true,
        url: Some(format!(
            "{}://{}/auth",
            if tls { "https" } else { "http" },
            listener.local_addr().unwrap()
        )),
        connect_timeout_secs: connect,
        read_timeout_secs: read,
        max_in_flight: 1,
        ..Default::default()
    })
    .unwrap();
    tokio::time::timeout(Duration::from_secs(12), async {
        let request = request();
        let (error, ()) = tokio::join!(auth.authorize(&request), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            if tls {
                assert_eq!(socket.read_u8().await.unwrap(), 22); // TLS handshake record
            } else {
                let _ = crate::native_http1_test_utils::read_request_head(&mut socket).await;
                if matches!(stall, Stall::AcrossPhases) {
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                }
                let prefix = if matches!(stall, Stall::Headers) {
                    "HTTP/1.1 200 OK\r\nX-Test: "
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n"
                };
                socket.write_all(prefix.as_bytes()).await.unwrap();
                // Make progress well within a socket idle timeout, but never
                // finish this phase. Stop as soon as the client disconnects.
                loop {
                    tokio::select! {
                        result = socket.read_u8() => { assert!(result.is_err()); break; },
                        () = tokio::time::sleep(Duration::from_millis(100)) => {
                            if socket.write_all(b"a").await.is_err() { break; }
                        }
                    }
                }
                return;
            }
            // Drain the ClientHello, then wait for the handshake deadline.
            let mut buf = [0; 1024];
            while matches!(socket.read(&mut buf).await, Ok(n) if n != 0) {}
        });
        assert_eq!(
            error.unwrap_err().to_string(),
            ureq::Error::Timeout(expected).to_string()
        );
        assert_eq!(auth.inflight.available_permits(), 1);
    })
    .await
    .expect("loopback auth fixture deadline");
}

#[tokio::test]
async fn auth_timeout_stalled_tls_uses_connect_budget() {
    check(Stall::Tls, ureq::Timeout::Connect).await;
}

#[tokio::test]
async fn auth_timeout_partial_headers_do_not_restart_read_budget() {
    check(Stall::Headers, ureq::Timeout::RecvResponse).await;
}

#[tokio::test]
async fn auth_timeout_partial_body_does_not_restart_read_budget() {
    check(Stall::Body, ureq::Timeout::RecvBody).await;
}

#[tokio::test]
async fn auth_timeout_total_caps_successive_read_phases() {
    check(Stall::AcrossPhases, ureq::Timeout::Global).await;
}
