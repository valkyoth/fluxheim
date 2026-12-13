use fluxheim_protocol::{Http1HeadLimits, Http1Header, Http1ResponseHead};

use crate::NativeHttp1Error;
use crate::native_http1_proxy_request::{WebSocketOffer, websocket_connection_valid};
use crate::native_http1_upstream_response::parsed_upstream_response_head;

const MAX_H2C_UPGRADE_RESPONSE_HEAD_BYTES: usize = 8192;

pub(super) fn h2c_upgrade_response_head_limits() -> Http1HeadLimits {
    Http1HeadLimits {
        max_head_bytes: MAX_H2C_UPGRADE_RESPONSE_HEAD_BYTES,
        ..Http1HeadLimits::default()
    }
}

pub(super) fn validate_h2c_upgrade_response(
    head: &[u8],
    limits: Http1HeadLimits,
) -> Result<(), NativeHttp1Error> {
    validate_switching_protocols_response(
        head,
        limits,
        "h2c",
        "native h2c upgrade was not accepted",
        "native h2c upgrade response did not confirm h2c",
    )
}

pub(super) fn websocket_upgrade_response_head_limits(max_head_bytes: usize) -> Http1HeadLimits {
    Http1HeadLimits {
        max_head_bytes,
        ..Http1HeadLimits::default()
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn validate_switching_protocols_response(
    head: &[u8],
    limits: Http1HeadLimits,
    upgrade_token: &str,
    rejected_message: &'static str,
    missing_upgrade_message: &'static str,
) -> Result<(), NativeHttp1Error> {
    let head = parsed_upstream_response_head(head, limits)?;
    if head.status != 101 {
        return Err(NativeHttp1Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rejected_message,
        )));
    }
    if !http1_headers_contain_token(&head.headers, "upgrade", upgrade_token) {
        return Err(NativeHttp1Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            missing_upgrade_message,
        )));
    }
    Ok(())
}

fn http1_headers_contain_token(headers: &[Http1Header<'_>], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case(name))
        .any(|header| {
            header
                .value()
                .split(',')
                .any(|candidate| candidate.trim().eq_ignore_ascii_case(token))
        })
}

pub(super) fn websocket_downstream_upgrade_response_head(
    head: &Http1ResponseHead<'_>,
    offer: &WebSocketOffer,
) -> Result<Vec<u8>, NativeHttp1Error> {
    let values = |name| {
        head.headers
            .iter()
            .filter(move |h| h.name().eq_ignore_ascii_case(name))
            .map(|h| h.value())
    };
    let invalid = fluxheim_protocol::Http1ParseError::InvalidResponseLine;
    if head.status != 101
        || head.version != fluxheim_protocol::Http1Version::Http11
        || !websocket_connection_valid(values("connection"))
        || !values("upgrade")
            .map(str::to_ascii_lowercase)
            .eq(["websocket"])
        || [
            "content-length",
            "transfer-encoding",
            "trailer",
            "sec-websocket-extensions",
            "sec-websocket-version",
            "sec-websocket-key",
        ]
        .iter()
        .any(|name| values(name).next().is_some())
    {
        return Err(invalid.into());
    }
    // RFC 6455 specifies SHA-1 over the encoded nonce and this literal GUID.
    let mut digest = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    digest.update(offer.key.as_bytes());
    digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64_ng::STANDARD.encode_string_infallible(digest.finish().as_ref());
    if !values("sec-websocket-accept").eq([accept.as_str()]) {
        return Err(invalid.into());
    }
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {accept}\r\n"
    );
    let mut selections = values("sec-websocket-protocol");
    if let Some(selected) = selections.next() {
        if selections.next().is_some() || !offer.protocols.iter().any(|p| p == selected) {
            return Err(invalid.into());
        }
        response.push_str("sec-websocket-protocol: ");
        response.push_str(selected);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    Ok(response.into_bytes())
}
