use std::time::Duration;

use crate::{NativeHttp1Request, NativeHttp1ResponseWritePolicy};

pub(crate) fn native_response_write_policy_from_config(
    proxy: &fluxheim_config::ProxyConfig,
) -> NativeHttp1ResponseWritePolicy {
    NativeHttp1ResponseWritePolicy::new(
        proxy.downstream_write_timeout_secs.map(Duration::from_secs),
        proxy
            .downstream_total_response_timeout_secs
            .map(Duration::from_secs),
        proxy.downstream_min_send_rate_bytes_per_sec,
    )
}

pub(crate) fn native_request_is_websocket_upgrade(request: &NativeHttp1Request) -> bool {
    native_request_header_values(request, "upgrade")
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("websocket"))
}

// A WebSocket upgrade is never a cache peer exchange or a mirror request.
pub(crate) fn websocket_internal_header(name: &str) -> bool {
    const PEER_PREFIX: &str = "x-fluxheim-peer-fill-";
    name.eq_ignore_ascii_case("x-fluxheim-peer-fill")
        || name
            .get(..PEER_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PEER_PREFIX))
        || name.eq_ignore_ascii_case("x-fluxheim-mirror")
        || name.eq_ignore_ascii_case("x-fluxheim-mirror-signature")
}

#[derive(PartialEq, Eq)]
pub(crate) struct WebSocketOffer {
    pub(crate) key: String,
    pub(crate) protocols: Vec<String>,
}

pub(crate) fn websocket_connection_valid<'a>(values: impl Iterator<Item = &'a str>) -> bool {
    let mut upgrade = false;
    for token in values.flat_map(|value| value.split(',')).map(str::trim) {
        if token.eq_ignore_ascii_case("upgrade") && !upgrade {
            upgrade = true;
        } else if !token.eq_ignore_ascii_case("keep-alive") {
            return false;
        }
    }
    upgrade
}

pub(crate) fn websocket_offer(request: &NativeHttp1Request) -> Option<WebSocketOffer> {
    let values = |name| native_request_header_values(request, name);
    if request.method != "GET"
        || request.version != fluxheim_protocol::Http1Version::Http11
        || !request.body.is_empty()
        || !request.trailers.is_empty()
        || values("transfer-encoding").next().is_some()
        || values("trailer").next().is_some()
        || values("content-length").any(|length| length != "0")
        || values("sec-websocket-accept").next().is_some()
        || !websocket_connection_valid(values("connection"))
        || !values("upgrade")
            .map(str::to_ascii_lowercase)
            .eq(["websocket"])
        || !values("sec-websocket-version").eq(["13"])
    {
        return None;
    }
    let mut keys = values("sec-websocket-key");
    let key = keys.next()?;
    if key.len() != 24 || keys.next().is_some() {
        return None;
    }
    let decoded = base64_ng::STANDARD.decode_vec(key.as_bytes()).ok()?;
    if decoded.len() != 16 || base64_ng::STANDARD.encode_string_infallible(&decoded) != key {
        return None;
    }

    let mut protocols = Vec::new();
    for token in values("sec-websocket-protocol")
        .flat_map(|value| value.split(','))
        .map(str::trim)
    {
        if protocols.len() >= 32
            || !fluxheim_protocol::http_token_valid(token)
            || protocols.iter().any(|existing| existing == token)
        {
            return None;
        }
        protocols.push(token.to_owned());
    }
    Some(WebSocketOffer {
        key: key.to_owned(),
        protocols,
    })
}

pub(crate) fn native_request_header_values<'a>(
    request: &'a NativeHttp1Request,
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    request
        .headers
        .iter()
        .filter(move |(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub(crate) fn native_request_header<'a>(
    request: &'a NativeHttp1Request,
    name: &str,
) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find_map(|(header_name, value)| header_name.eq_ignore_ascii_case(name).then_some(value))
        .map(String::as_str)
}

pub(crate) fn native_proxy_error_is_timeout(error: &crate::NativeHttp1Error) -> bool {
    matches!(
        error,
        crate::NativeHttp1Error::Io(error) if error.kind() == std::io::ErrorKind::TimedOut
    )
}
