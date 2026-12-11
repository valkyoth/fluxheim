use std::time::Duration;

use super::NativeHttp1Upstream;
use crate::{DownstreamHttp2Policy, NativeHttp1Error, native_http1_client_tests::request};
use tokio::{net::TcpListener, time::timeout};

fn assert_setup_timeout(error: NativeHttp1Error) {
    let NativeHttp1Error::Io(error) = error else {
        panic!("expected a transport error")
    };
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("total connection timeout"));
}

#[tokio::test]
async fn setup_deadline_cancels_stalled_preface() {
    let (stream, _not_reading) = tokio::io::duplex(1);
    let upstream = NativeHttp1Upstream::new("unused")
        .with_total_connection_timeout(Some(Duration::from_millis(100)));
    let setup =
        upstream.with_http2_setup_budget(upstream.finish_http2_setup(Box::new(stream), false));
    assert_setup_timeout(
        timeout(Duration::from_secs(3), setup)
            .await
            .unwrap()
            .unwrap_err(),
    );
}

#[tokio::test]
async fn h2c_negotiation_uses_setup_budget_without_sending_the_application_request() {
    use tokio::io::AsyncReadExt;
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = NativeHttp1Upstream::new(listener.local_addr().unwrap().to_string())
            .with_http1_and_http2_policy(DownstreamHttp2Policy::default())
            .with_h2c_upgrade(true)
            .with_total_connection_timeout(Some(Duration::from_millis(400)));
        let origin = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut probe = Vec::new();
            (&mut socket)
                .take(4096)
                .read_to_end(&mut probe)
                .await
                .unwrap();
            assert!(probe.starts_with(b"OPTIONS * HTTP/1.1\r\n"));
            assert!(probe.ends_with(b"\r\n\r\n"));
            assert!(!probe.windows(5).any(|s| s == b"POST "));
        };
        let mut req = request();
        req.method = "POST".to_string();
        req.body = crate::NativeHttp1RequestBody::from_vec(b"body".to_vec());
        let (response, _) = tokio::join!(upstream.send(&mut req), origin);
        assert_setup_timeout(response.unwrap_err());
        assert_eq!(req.body.as_ref(), b"body");
    })
    .await
    .expect("stalled h2c probe must finish");
}
