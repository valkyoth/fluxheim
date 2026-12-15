use super::php_fpm_tests::{read_fastcgi_record, write_fastcgi_record};
use super::protocol_request::exchange_with_body;
use super::*;
use crate::NativeHttp1HostRouter;
use fluxheim_config::ByteSize;
use tokio::io::AsyncReadExt;
use tokio::time::{Duration, timeout};

async fn one_request(stream: &mut tokio::net::TcpStream) -> u16 {
    for _ in 0..64 {
        let (kind, id, data) = read_fastcgi_record(stream).await;
        if kind == 5 && data.is_empty() {
            return id;
        }
    }
    panic!("no STDIN terminator");
}

async fn slow_then_success(listener: TcpListener) {
    let (mut stalled, _) = listener.accept().await.unwrap();
    one_request(&mut stalled).await;
    let mut byte = [0];
    assert!(matches!(stalled.read(&mut byte).await, Ok(0) | Err(_)));
    let (mut next, _) = listener.accept().await.unwrap();
    let id = one_request(&mut next).await;
    write_fastcgi_record(&mut next, 6, id, b"Content-Type: text/plain\r\n\r\nready")
        .await
        .unwrap();
    write_fastcgi_record(&mut next, 6, id, b"").await.unwrap();
    write_fastcgi_record(&mut next, 3, id, &[0; 8])
        .await
        .unwrap();
}

#[tokio::test]
async fn php_timeout_releases_admission_spool_and_keepalive_transport() {
    for h2 in [false, true] {
        let root = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let site = root.path().join("site");
        let spool = root.path().join("spool");
        std::fs::create_dir(&site).unwrap();
        std::fs::write(site.join("index.php"), b"fixture").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = php_methods::config(&site, listener.local_addr().unwrap(), false);
        let php = &mut cfg.vhosts[0].php;
        php.fpm.keepalive = true;
        php.max_in_flight = 1;
        php.request_timeout_secs = 1;
        php.request_body_spool_threshold_bytes = Some(ByteSize::from_bytes(1));
        php.request_body_spool_dir = Some(spool.clone());
        let router =
            Arc::new(NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap());
        let task = tokio::spawn(slow_then_success(listener));
        for expected in [502, 200] {
            let (code, _, _) = exchange_with_body(
                router.clone(),
                "/index.php",
                h2,
                "POST",
                &[],
                "route.test",
                "spool input",
            )
            .await;
            assert_eq!(code, expected);
            assert_eq!(std::fs::read_dir(&spool).unwrap().count(), 0);
        }
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
}
