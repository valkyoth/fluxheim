use std::net::SocketAddr;

use fluxheim_protocol::{Http1HeadLimits, Http1Header, Http1ParseError, parse_http1_request_head};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::{
    NativeHttp1Error, NativeHttp1Request, NativeHttp1RequestBody, NativeHttp1RequestContext,
    NativeHttp1Response, READ_CHUNK_BYTES, write_response,
};

pub(super) async fn write_request_head_error<S>(
    stream: &mut S,
    error: &Http1ParseError,
) -> Result<(), NativeHttp1Error>
where
    S: AsyncWrite + Unpin,
{
    let response = match error {
        Http1ParseError::HeaderCountExceeded
        | Http1ParseError::HeaderLineTooLong
        | Http1ParseError::HeadTooLarge => NativeHttp1Response::new(
            431,
            "Request Header Fields Too Large",
            b"request header fields too large\n",
        ),
        Http1ParseError::StartLineTooLong => {
            NativeHttp1Response::new(414, "URI Too Long", b"uri too long\n")
        }
        _ => NativeHttp1Response::new(400, "Bad Request", b"bad request\n"),
    }
    .close_connection();
    write_response(stream, response, true).await
}

pub(super) async fn read_until_head<'a, S>(
    stream: &mut S,
    buffer: &'a mut Vec<u8>,
    limits: Http1HeadLimits,
) -> Result<Option<fluxheim_protocol::ValidatedHttp1RequestHead<'a>>, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let mut scanner = fluxheim_protocol::Http1HeadScanner::default();
    let mut offset = 0;
    while scanner
        .scan(&buffer[offset..], limits.max_head_bytes)?
        .is_none()
    {
        offset = buffer.len();
        if buffer.len() >= limits.max_head_bytes {
            return Err(Http1ParseError::HeadTooLarge.into());
        }
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        let appended = fluxheim_protocol::extend_sensitive_buffer(buffer, &chunk[..read]);
        sanitization::wipe::bytes(&mut chunk[..read]);
        appended.map_err(|_| Http1ParseError::HeadTooLarge)?;
    }
    Ok(parse_http1_request_head(buffer, limits)?)
}

pub(super) fn owned_request_from_head(
    head: &fluxheim_protocol::ValidatedHttp1RequestHead<'_>,
    peer_addr: Option<SocketAddr>,
    request_context: &NativeHttp1RequestContext,
    allow_underscore_headers: bool,
) -> NativeHttp1Request {
    NativeHttp1Request {
        method: head.method().to_owned(),
        peer_addr,
        local_addr: request_context.local_addr,
        effective_client_addr: request_context.effective_client_addr,
        downstream_tls: request_context.downstream_tls,
        tls_identity: request_context.tls_identity.clone(),
        geo_context: request_context.geo_context.clone(),
        target: head.target().to_owned(),
        version: head.version(),
        headers: owned_headers(
            head.headers(),
            head.effective_authority(),
            allow_underscore_headers,
        ),
        body: NativeHttp1RequestBody::empty(),
        trailers: Vec::new(),
    }
}

fn owned_headers(
    headers: &[Http1Header<'_>],
    effective_authority: Option<&str>,
    allow_underscore_headers: bool,
) -> Vec<(String, String)> {
    let mut owned = headers
        .iter()
        .filter(|header| {
            fluxheim_headers::client_field_allowed(header.name(), allow_underscore_headers)
        })
        .filter(|header| !header.name().eq_ignore_ascii_case("host"))
        .map(|header| (header.name().to_owned(), header.value().to_owned()))
        .collect::<Vec<_>>();
    if let Some(authority) = effective_authority {
        owned.push(("host".to_owned(), authority.to_owned()));
    }
    owned
}
