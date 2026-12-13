use super::upgrade::websocket_downstream_upgrade_response_head;
use crate::native_http1_proxy_request::WebSocketOffer;
use crate::native_http1_upstream_response::parsed_upstream_response_head;

#[test]
fn websocket_accept_and_selection_are_bound_to_the_offer() {
    let offer = WebSocketOffer {
        key: "dGhlIHNhbXBsZSBub25jZQ==".into(),
        protocols: vec!["chat".into(), "binary".into()],
    };
    let accept = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    let check = |fields: &str| {
        let wire = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{fields}\r\n"
        );
        let head = parsed_upstream_response_head(wire.as_bytes(), Default::default()).unwrap();
        websocket_downstream_upgrade_response_head(&head, &offer)
    };
    assert!(check(accept).is_ok());
    assert!(check("").is_err());
    assert!(check("Sec-WebSocket-Accept: invalid\r\n").is_err());
    assert!(check("Sec-WebSocket-Accept: HSmrc0sMlYUkAGmm5OPpG2HaGWk=\r\n").is_err());
    for extra in [
        accept,
        "upgrade: websocket\r\n",
        "Connection: close\r\n",
        "Connection: upgrade\r\n",
        "Content-Length: 0\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Sec-WebSocket-Protocol: CHAT\r\n",
        "Sec-WebSocket-Protocol: other\r\n",
        "Sec-WebSocket-Protocol: chat, binary\r\n",
        "Sec-WebSocket-Protocol: chat\r\nsec-websocket-protocol: binary\r\n",
        "Sec-WebSocket-Extensions: permessage-deflate\r\n",
    ] {
        assert!(check(&format!("{accept}{extra}")).is_err(), "{extra:?}");
    }
}
