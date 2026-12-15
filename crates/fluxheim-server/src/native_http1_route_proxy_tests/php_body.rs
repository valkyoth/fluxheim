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

fn value<'a>(mut data: &'a [u8], name: &[u8]) -> Option<&'a str> {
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
