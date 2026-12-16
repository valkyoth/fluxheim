use super::protocol_request::exchange_with_body;
use super::*;
use crate::NativeHttp1HostRouter;
use fluxheim_config::ByteSize;

fn length(bytes: &mut &[u8]) -> usize {
    let (n, remaining) = bytes.split_at(if bytes[0] < 128 { 1 } else { 4 });
    *bytes = remaining;
    if n.len() == 1 {
        usize::from(n[0])
    } else {
        (u32::from_be_bytes(n.try_into().unwrap()) & 0x7fff_ffff) as usize
    }
}

pub(super) fn value<'a>(mut data: &'a [u8], name: &[u8]) -> Option<&'a str> {
    let mut result = None;
    while !data.is_empty() {
        let n = length(&mut data);
        let v = length(&mut data);
        if &data[..n] == name {
            assert!(result.is_none());
            result = Some(std::str::from_utf8(&data[n..n + v]).unwrap());
        }
        data = &data[n + v..];
    }
    result
}

#[tokio::test]
async fn php_forwarding_and_expiry_match_in_both_scopes() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("index.php"), b"fixture").unwrap();
    for explicit in [false, true] {
        for h2 in [false, true] {
            let (upstream, capture) = php_fpm_tests::capture_fastcgi(
                b"Content-Type: text/plain\r\nSet-Cookie: fixture=1\r\nX-Accel-Expires: 120\r\n\r\nok",
            ).await;
            let mut cfg = php_methods::config(dir.path(), upstream, explicit);
            cfg.headers
                .request
                .set
                .insert("x-policy".into(), "applied".into());
            let router = NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap();
            let (status, headers, _) = exchange_with_body(
                Arc::new(router),
                "/index.php",
                h2,
                "GET",
                &[
                    ("x-forwarded-host", "other.test"),
                    ("x-forwarded-for", "192.0.2.1"),
                    ("x-forwarded-proto", "https"),
                    ("x-real-ip", "192.0.2.1"),
                ],
                "route.test",
                "",
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(headers["cache-control"], "private, no-store");
            let (params, _) = capture.await.unwrap();
            assert_eq!(value(&params, b"HTTP_X_POLICY"), Some("applied"));
            for (field, expected) in [
                ("HTTP_X_FORWARDED_HOST", "route.test"),
                ("HTTP_X_FORWARDED_PROTO", "http"),
                ("HTTP_X_FORWARDED_FOR", "127.0.0.1"),
                ("HTTP_X_REAL_IP", "127.0.0.1"),
            ] {
                assert_eq!(
                    value(&params, field.as_bytes()),
                    (!cfg!(feature = "privacy-mode")).then_some(expected),
                    "{field}"
                );
            }
        }
    }
}

#[tokio::test]
async fn php_body_length_matches_stdin_for_each_protocol_and_scope() {
    let dir = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
    let site = dir.path().join("public");
    std::fs::create_dir(&site).unwrap();
    std::fs::write(site.join("index.php"), b"fixture").unwrap();
    for explicit in [false, true] {
        for h2 in [false, true] {
            for pass in [false, true] {
                for headers in [false, true] {
                    for body in ["", "short", "above-threshold"] {
                        let (upstream, capture) =
                            php_fpm_tests::capture_fastcgi(b"Content-Type: text/plain\r\n\r\nok")
                                .await;
                        let mut cfg = php_methods::config(&site, upstream, explicit);
                        let host = &mut cfg.vhosts[0];
                        let php = if explicit {
                            host.routes[0].php.as_mut().unwrap()
                        } else {
                            &mut host.php
                        };
                        php.pass_request_body = pass;
                        php.pass_request_headers = headers;
                        php.max_request_body_bytes = Some(ByteSize::from_bytes(64));
                        php.request_body_spool_threshold_bytes = Some(ByteSize::from_bytes(5));
                        let spool = dir.path().join(if pass { "storage" } else { "unused" });
                        php.request_body_spool_dir = Some(spool.clone());
                        let router =
                            NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0)
                                .unwrap();
                        let (status, _, response) = exchange_with_body(
                            Arc::new(router),
                            "/index.php",
                            h2,
                            "POST",
                            &[("x-test", "present")],
                            "route.test",
                            body,
                        )
                        .await;
                        assert_eq!(
                            (status, response.as_str()),
                            (200, "ok"),
                            "h2={h2} explicit={explicit} pass={pass} headers={headers} body={body}"
                        );
                        let (params, stdin) = capture.await.unwrap();
                        let expected = if pass { body } else { "" };
                        assert_eq!(stdin, expected.as_bytes());
                        assert_eq!(
                            value(&params, b"CONTENT_LENGTH")
                                .unwrap()
                                .parse::<usize>()
                                .unwrap(),
                            stdin.len()
                        );
                        assert_eq!(value(&params, b"REQUEST_METHOD"), Some("POST"));
                        assert_eq!(value(&params, b"HTTP_CONTENT_LENGTH"), None);
                        assert_eq!(value(&params, b"HTTP_X_TEST"), headers.then_some("present"));
                        if !pass {
                            assert!(!spool.exists());
                        }
                        if spool.exists() {
                            assert_eq!(std::fs::read_dir(spool).unwrap().count(), 0);
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn php_upload_http2_spools_before_end_stream_pins_route_and_drops_reset_upload() {
    use crate::{NativeHttp1ReloadableRouter, NativeHttp2RouteAdapter, NativeRequestBodyBudget};

    tokio::time::timeout(Duration::from_secs(20), async {
        for outcome in ["finish", "reset", "stall"] {
            let temp =
                tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
            std::fs::write(temp.path().join("index.php"), b"fixture").unwrap();
            let (upstream, mut capture) =
                php_fpm_tests::capture_fastcgi(b"Content-Type: text/plain\r\n\r\nok").await;
            let mut cfg = php_methods::config(temp.path(), upstream, false);
            let dir = temp.path().join("upload");
            let php = &mut cfg.vhosts[0].php;
            php.request_body_spool_threshold_bytes = Some(ByteSize::from_bytes(8));
            php.request_body_spool_dir = Some(dir.clone());
            let budget = NativeRequestBodyBudget::new(262144);
            let router = NativeHttp1HostRouter::from_config(&cfg, Default::default(), 0).unwrap();
            let (router, reload) = NativeHttp1ReloadableRouter::new(
                router,
                Default::default(),
                0,
                false,
                budget.clone(),
            );
            let handler = NativeHttp2RouteAdapter::new(Arc::new(router), None, Default::default());
            let (client, server) = tokio::io::duplex(65536);
            let server = tokio::spawn(crate::serve_native_http2_connection(
                server,
                Default::default(),
                Arc::new(handler),
            ));
            let (client, connection) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(connection);
            let mut client = client.ready().await.unwrap();
            let request = http::Request::put("https://route.test/index.php")
                .body(())
                .unwrap();
            let (response, mut upload) = client.send_request(request, false).unwrap();
            upload
                .send_data(bytes::Bytes::from(vec![7; 131072]), false)
                .unwrap();
            while !dir.exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(matches!(
                capture.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
            cfg.vhosts[0].php.pass_request_body = false;
            reload.reload_from_config(&cfg).unwrap();
            if outcome == "stall" {
                assert_eq!(response.await.unwrap().status(), 408);
                assert!(capture.try_recv().is_err());
            } else if outcome == "reset" {
                upload.send_reset(h2::Reason::CANCEL);
                assert!(response.await.is_err());
                assert!(matches!(
                    capture.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ));
            } else {
                upload
                    .send_data(bytes::Bytes::from_static(b"tail"), true)
                    .unwrap();
                assert_eq!(response.await.unwrap().status(), 200);
                let (params, stdin) = capture.await.unwrap();
                assert_eq!(value(&params, b"CONTENT_LENGTH"), Some("131076"));
                assert_eq!(stdin, [vec![7; 131072], b"tail".to_vec()].concat());
            }
            assert!(budget.reserve(262144).await.is_ok());
            while std::fs::read_dir(&dir).unwrap().next().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            driver.abort();
            server.abort();
            let _ = driver.await;
            let _ = server.await;
        }
    })
    .await
    .unwrap();
}
