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

pub(super) async fn read_until_head<S>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    limits: Http1HeadLimits,
) -> Result<Option<usize>, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    loop {
        match parse_http1_request_head(buffer, limits) {
            Ok(Some(head)) => return Ok(Some(head.head_len())),
            Ok(None) => {}
            Err(error) => return Err(error.into()),
        }
        if buffer.len() >= limits.max_head_bytes {
            return Err(Http1ParseError::HeadTooLarge.into());
        }
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
        sanitization::wipe::bytes(&mut chunk[..read]);
    }
}

pub(super) fn owned_request_from_head(
    head: &fluxheim_protocol::ValidatedHttp1RequestHead<'_>,
    peer_addr: Option<SocketAddr>,
    request_context: &NativeHttp1RequestContext,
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
        headers: owned_headers(head.headers(), head.effective_authority()),
        body: NativeHttp1RequestBody::empty(),
        trailers: Vec::new(),
    }
}

fn owned_headers(
    headers: &[Http1Header<'_>],
    effective_authority: Option<&str>,
) -> Vec<(String, String)> {
    let mut owned = headers
        .iter()
        .filter(|header| !header.name().eq_ignore_ascii_case("host"))
        .map(|header| (header.name().to_owned(), header.value().to_owned()))
        .collect::<Vec<_>>();
    if let Some(authority) = effective_authority {
        owned.push(("host".to_owned(), authority.to_owned()));
    }
    owned
}
