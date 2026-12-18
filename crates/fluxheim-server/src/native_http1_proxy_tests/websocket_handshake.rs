use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::{native_proxy_test_request, proxy_listener_for, upstream};
use crate::native_http1_proxy_request::websocket_offer;
use crate::{
    NativeHttp1Handler, NativeHttp1Proxy, NativeHttp1Request, NativeHttp1ResponseWritePolicy,
    NativeHttp1Upstream,
};

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const SWITCH: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";
const WAIT: Duration = Duration::from_secs(3);

fn request() -> NativeHttp1Request {
    let mut request = native_proxy_test_request();
    for (name, value) in [
        ("Connection", "Upgrade"),
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Key", KEY),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Protocol", "chat, binary"),
    ] {
        request.headers.push((name.into(), value.into()));
    }
    request
}

#[test]
fn websocket_request_needs_one_canonical_nonce_and_unique_protocol_tokens() {
    assert!(websocket_offer(&request()).is_some());
    for (name, value) in [
        ("sec-websocket-key", KEY),
        ("sec-websocket-version", "13"),
        ("upgrade", "websocket"),
        ("connection", "Sec-WebSocket-Key"),
        ("sec-websocket-protocol", "chat"),
        ("sec-websocket-protocol", "bad token"),
        ("sec-websocket-protocol", "extra,"),
        ("transfer-encoding", "chunked"),
        ("trailer", "test"),
    ] {
        let mut req = request();
        req.headers.push((name.into(), value.into()));
        assert!(websocket_offer(&req).is_none(), "{name}: {value}");
    }
    for key in [
        "",
        "invalid",
        "AAAAAAAAAAAAAAAAAAAAAAAA",
        "dGhlIHNhbXBsZSBub25jZR==",
    ] {
        let mut req = request();
        req.headers.iter_mut().find(|(_, v)| v == KEY).unwrap().1 = key.into();
        assert!(websocket_offer(&req).is_none());
    }
}

#[tokio::test]
async fn websocket_invalid_offers_return_400_without_connecting() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = NativeHttp1Proxy::new(NativeHttp1Upstream::new(
        origin.local_addr().unwrap().to_string(),
    ))
    .with_websocket_enabled(true);
    let addr = proxy_listener_for(proxy).await;
    for fields in [
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nConnection: X-Forwarded-For\r\n",
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: a\r\nAuthorization: b\r\n",
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: bad\r\n",
        "Sec-WebSocket-Version: 12\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n",
    ] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(format!("GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{fields}\r\n").as_bytes()).await.unwrap();
        let mut reply = String::new();
        timeout(WAIT, client.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(reply.starts_with("HTTP/1.1 400 "));
    }
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn websocket_rejects_unauthenticated_peer_fill_before_origin_contact() {
    use crate::native_http1_proxy_peer_fill_auth::NativePeerFillAuth;
    use std::sync::Arc;

    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cache = fluxheim_config::CacheConfig {
        enabled: true,
        ..Default::default()
    };
    cache.memory.enabled = true;
    let mut proxy = NativeHttp1Proxy::new(NativeHttp1Upstream::new(
        origin.local_addr().unwrap().to_string(),
    ))
    .with_websocket_enabled(true)
    .with_proxy_cache_config(&cache)
    .unwrap();
    proxy.cache.as_mut().unwrap().peer_fill_auth = Some(Arc::new(NativePeerFillAuth {
        secret: Arc::new(sanitization::SecretVec::from_vec(vec![7; 32])),
    }));
    let mut client = TcpStream::connect(proxy_listener_for(proxy).await)
        .await
        .unwrap();
    client.write_all(format!("GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\nX-Fluxheim-Peer-Fill: 1\r\n\r\n").as_bytes()).await.unwrap();
    let mut reply = String::new();
    timeout(WAIT, client.read_to_string(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 403 "));
    assert!(
        timeout(Duration::from_millis(50), origin.accept())
            .await
            .is_err()
    );
}

async fn exchange(reply: &str) -> String {
    let reply = reply.to_owned();
    let origin = upstream(move |request, mut stream| {
        let reply = reply.clone();
        async move {
            let text = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(text.contains("sec-websocket-protocol: chat, binary"));
            assert!(!text.contains("sec-websocket-extensions"));
            assert!(text.ends_with("\r\n\r\n"));
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    })
    .await;
    let proxy = NativeHttp1Proxy::new(NativeHttp1Upstream::new(origin.to_string()))
        .with_websocket_enabled(true);
    let mut client = TcpStream::connect(proxy_listener_for(proxy).await)
        .await
        .unwrap();
    client.write_all(format!("GET /ws HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat, binary\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n").as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut wire = String::new();
    timeout(WAIT, client.read_to_string(&mut wire))
        .await
        .unwrap()
        .unwrap();
    wire
}

#[tokio::test]
async fn websocket_rejection_relays_http_status_safe_fields_and_body_only() {
    let reply = exchange("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nTransfer-Encoding: chunked\r\nConnection: X-Ignore\r\nSet-Cookie: private\r\nX-Ignore: hidden\r\n\r\n4\r\ndeny\r\n0\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    assert!(reply.contains("WWW-Authenticate: Bearer\r\n"));
    assert!(reply.contains("Content-Length: 4\r\n"));
    assert!(reply.ends_with("\r\n\r\ndeny"));
    assert!(!reply.contains("private") && !reply.contains("hidden") && !reply.contains("chunked"));
    let reply = exchange(
        "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\nforbidden",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 403 ") && reply.ends_with("\r\n\r\nforbidden"));
    let reply = exchange(
        "HTTP/1.1 302 Found\r\nLocation: /login\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 302 "));
    assert!(reply.contains("Location: /login\r\n") && reply.contains("Retry-After: 30\r\n"));
    for status in [204, 304] {
        let reply = exchange(&format!("HTTP/1.1 {status} Empty\r\n\r\n")).await;
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
        assert!(!reply.to_ascii_lowercase().contains("content-length:"));
        assert!(reply.ends_with("\r\n\r\n"));
    }
}

#[tokio::test]
async fn websocket_negotiation_preserves_overread_and_rejects_bad_gateway_replies() {
    let reply = exchange(&format!("HTTP/1.1 103 Early Hints\r\n\r\n{SWITCH}Sec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Protocol: chat\r\nSet-Cookie: private\r\n\r\nfirst")).await;
    assert!(reply.starts_with("HTTP/1.1 101 "));
    assert!(reply.contains("sec-websocket-protocol: chat\r\n"));
    assert!(!reply.contains("private"));
    assert!(reply.ends_with("\r\n\r\nfirst"));
    for invalid in [
        format!("{SWITCH}Sec-WebSocket-Accept: incorrect\r\n\r\n"),
        format!(
            "{SWITCH}Sec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        ),
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 65537\r\n\r\n".into(),
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\n\r\nshort".into(),
    ] {
        let reply = exchange(&invalid).await;
        assert!(reply.starts_with("HTTP/1.1 502 "), "{reply}");
    }
}

#[tokio::test]
async fn websocket_stalled_handshake_and_downstream_reader_have_deadlines() {
    let addr = upstream(|_, _stream| async move {
        std::future::pending::<()>().await;
        drop(_stream);
    })
    .await;
    let proxy = NativeHttp1Proxy::new(
        NativeHttp1Upstream::new(addr.to_string()).with_read_timeout(Duration::from_millis(100)),
    );
    let (stream, mut reader) = tokio::io::duplex(1024);
    let result = timeout(
        WAIT,
        proxy.handle_connection_takeover(request(), vec![], Box::new(stream)),
    )
    .await
    .unwrap();
    assert!(crate::native_http1_proxy_request::native_proxy_error_is_timeout(&result.unwrap_err()));
    let mut reply = String::new();
    reader.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 504 "));

    for reply in [
        format!("{SWITCH}Sec-WebSocket-Accept: {ACCEPT}\r\n\r\n"),
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".into(),
    ] {
        let addr = upstream(move |_, mut stream| {
            let reply = reply.clone();
            async move {
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        })
        .await;
        let mut proxy = NativeHttp1Proxy::new(NativeHttp1Upstream::new(addr.to_string()));
        proxy.response_write_policy =
            NativeHttp1ResponseWritePolicy::new(Some(Duration::from_millis(50)), None, None);
        let (stream, _reader) = tokio::io::duplex(1);
        let result = timeout(
            WAIT,
            proxy.handle_connection_takeover(request(), vec![], Box::new(stream)),
        )
        .await
        .unwrap();
        assert!(
            crate::native_http1_proxy_request::native_proxy_error_is_timeout(&result.unwrap_err())
        );
    }
}

#[tokio::test]
async fn websocket_setup_cancellation_closes_origin_without_sending_prebuffer() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = NativeHttp1Proxy::new(NativeHttp1Upstream::new(
        listener.local_addr().unwrap().to_string(),
    ));
    let (stream, _reader) = tokio::io::duplex(1024);
    let task = tokio::spawn(async move {
        proxy
            .handle_connection_takeover(request(), b"early".to_vec(), Box::new(stream))
            .await
    });
    let (mut origin, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    let mut bytes = Vec::new();
    timeout(WAIT, async {
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(origin.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        timeout(WAIT, origin.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
}
