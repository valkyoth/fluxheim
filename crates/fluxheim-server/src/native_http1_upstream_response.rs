use std::time::{Duration, Instant};

use fluxheim_protocol::{
    Http1ChunkLimits, Http1ChunkedDecoder, Http1ConnectionDirective, Http1HeadLimits,
    Http1ParseError, Http1ResponseHead, http1_connection_directive, http1_connection_options,
    parse_http1_response_head,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use crate::native_http1::ResponseBuffer;
use crate::{NativeHttp1Error, NativeHttp1Response};

const UPSTREAM_READ_CHUNK_BYTES: usize = 8192;
const MAX_INFORMATIONAL_RESPONSES: usize = 8;

struct Scratch([u8; UPSTREAM_READ_CHUNK_BYTES]);

impl Drop for Scratch {
    fn drop(&mut self) {
        sanitization::wipe::bytes(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseBodyFraming {
    NoBody,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

pub(crate) async fn read_upstream_response<S>(
    stream: &mut S,
    read_timeout: Duration,
    max_head_bytes: usize,
    max_body_bytes: usize,
    request_method: &str,
) -> Result<NativeHttp1Response, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    timeout(
        read_timeout,
        read_upstream_response_inner(
            stream,
            max_head_bytes,
            max_body_bytes,
            request_method,
            false,
        ),
    )
    .await
    .map_err(|_| timeout_error("native HTTP/1 upstream read timeout"))?
    .inspect_err(|error| {
        if error.is_local_response_rejection() {
            return;
        }
        fluxheim_observability::operational::failure(
            fluxheim_observability::event::FailureReason::UpstreamProtocol,
        )
    })
    .map(|(response, _)| response)
}

pub(crate) async fn read_upstream_response_for_pool<S>(
    stream: &mut S,
    read_timeout: Duration,
    max_head_bytes: usize,
    max_body_bytes: usize,
    request_method: &str,
) -> Result<(NativeHttp1Response, bool), NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    timeout(
        read_timeout,
        read_upstream_response_inner(stream, max_head_bytes, max_body_bytes, request_method, true),
    )
    .await
    .map_err(|_| timeout_error("native HTTP/1 upstream read timeout"))?
    .inspect_err(|error| {
        if error.is_local_response_rejection() {
            return;
        }
        fluxheim_observability::operational::failure(
            fluxheim_observability::event::FailureReason::UpstreamProtocol,
        )
    })
}

async fn read_upstream_response_inner<S>(
    stream: &mut S,
    max_head_bytes: usize,
    max_body_bytes: usize,
    request_method: &str,
    want_reusable: bool,
) -> Result<(NativeHttp1Response, bool), NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let started = Instant::now();
    let limits = Http1HeadLimits {
        max_head_bytes,
        ..Http1HeadLimits::default()
    };
    let buffer = read_final_response_head(stream, limits).await?;
    finish_upstream_response(
        stream,
        buffer,
        limits,
        max_body_bytes,
        request_method,
        want_reusable,
        started,
    )
    .await
}

pub(crate) async fn read_final_response_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    limits: Http1HeadLimits,
) -> Result<ResponseBuffer, NativeHttp1Error> {
    let mut buffer = ResponseBuffer(Vec::with_capacity(UPSTREAM_READ_CHUNK_BYTES));
    let mut informational_responses = 0usize;
    loop {
        fill_upstream_response_head(stream, &mut buffer.0, limits).await?;
        let (status, head_len) = {
            let head = parse_http1_response_head(&buffer, limits)?
                .ok_or(Http1ParseError::InvalidResponseLine)?;
            (head.status, head.head_len)
        };
        if status == 101 || status >= 200 {
            return Ok(buffer);
        }
        informational_responses = informational_responses.saturating_add(1);
        if informational_responses > MAX_INFORMATIONAL_RESPONSES {
            return Err(Http1ParseError::InvalidResponseLine.into());
        }
        buffer.0.drain(..head_len);
    }
}

pub(crate) async fn finish_upstream_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buffer: ResponseBuffer,
    limits: Http1HeadLimits,
    max_body_bytes: usize,
    request_method: &str,
    want_reusable: bool,
    started: Instant,
) -> Result<(NativeHttp1Response, bool), NativeHttp1Error> {
    let head = parsed_upstream_response_head(&buffer, limits)?;
    if head.status == 101 {
        return Err(Http1ParseError::InvalidResponseLine.into());
    }
    let header_latency = started.elapsed();
    let head_len = head.head_len;
    let status = head.status;
    let reason = head.reason.to_owned();
    let body_framing = response_body_framing(&head, request_method)?;
    let content_length = head.content_length;
    let connection_options = http1_connection_options(&head.headers)?;
    let origin_closes =
        http1_connection_directive(head.version, &head.headers)? == Http1ConnectionDirective::Close;
    let headers = head
        .headers
        .iter()
        .filter(|header| !connection_options.identifies_hop_by_hop_header(header.name()))
        .map(|header| (header.name().to_owned(), header.value().to_owned()))
        .collect::<Vec<_>>();
    let mut budget = crate::response_retention::UpstreamBudget::new();
    let body = read_response_body(
        &mut budget,
        stream,
        &mut buffer.0,
        head_len,
        body_framing,
        max_body_bytes,
    )
    .await?;
    let reusable = want_reusable
        && !origin_closes
        && response_body_reusable(&buffer, head_len, body_framing, body.len(), status);
    let mut response = NativeHttp1Response::new(status, reason, body);
    if let Some(retention) = budget.finish() {
        response = response.with_retention(retention);
    }
    response.set_upstream_header_latency(header_latency);
    if let Some(content_length) = content_length {
        response = response.with_content_length(content_length);
    }
    for (name, value) in headers {
        response = response.with_header(name, value);
    }
    Ok((response, reusable))
}

pub(crate) async fn read_upstream_response_head<S>(
    stream: &mut S,
    limits: Http1HeadLimits,
) -> Result<ResponseBuffer, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = ResponseBuffer(Vec::with_capacity(UPSTREAM_READ_CHUNK_BYTES));
    fill_upstream_response_head(stream, &mut buffer.0, limits).await?;
    Ok(buffer)
}

async fn fill_upstream_response_head<S>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    limits: Http1HeadLimits,
) -> Result<(), NativeHttp1Error>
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
        let mut chunk = Scratch([0; UPSTREAM_READ_CHUNK_BYTES]);
        let read = stream.read(&mut chunk.0).await?;
        if read == 0 {
            if buffer.is_empty() {
                return Err(NativeHttp1Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "upstream closed before response",
                )));
            }
            return Err(Http1ParseError::InvalidResponseLine.into());
        }
        fluxheim_protocol::extend_sensitive_buffer(buffer, &chunk.0[..read])
            .map_err(|_| Http1ParseError::HeadTooLarge)?;
    }
    Ok(())
}

pub(crate) fn parsed_upstream_response_head<'a>(
    buffer: &'a [u8],
    limits: Http1HeadLimits,
) -> Result<Http1ResponseHead<'a>, NativeHttp1Error> {
    parse_http1_response_head(buffer, limits)?.ok_or(NativeHttp1Error::Parse(
        Http1ParseError::InvalidResponseLine,
    ))
}

fn response_body_framing(
    head: &Http1ResponseHead<'_>,
    request_method: &str,
) -> Result<ResponseBodyFraming, Http1ParseError> {
    if request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&head.status)
        || matches!(head.status, 204 | 304)
    {
        return Ok(ResponseBodyFraming::NoBody);
    }
    if head.chunked {
        Ok(ResponseBodyFraming::Chunked)
    } else if let Some(length) = head.content_length {
        Ok(ResponseBodyFraming::ContentLength(
            usize::try_from(length).map_err(|_| Http1ParseError::BodyTooLarge)?,
        ))
    } else {
        Ok(ResponseBodyFraming::CloseDelimited)
    }
}

async fn read_response_body<S>(
    budget: &mut crate::response_retention::UpstreamBudget,
    stream: &mut S,
    buffer: &mut Vec<u8>,
    head_len: usize,
    framing: ResponseBodyFraming,
    max_body_bytes: usize,
) -> Result<Vec<u8>, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    match framing {
        ResponseBodyFraming::NoBody => Ok(Vec::new()),
        ResponseBodyFraming::CloseDelimited => {
            read_close_delimited_body(budget, stream, buffer, head_len, max_body_bytes).await
        }
        ResponseBodyFraming::ContentLength(length) => {
            if length > max_body_bytes {
                return Err(Http1ParseError::BodyTooLarge.into());
            }
            budget.charge(length).await?;
            read_content_length_body(stream, buffer, head_len, length).await
        }
        ResponseBodyFraming::Chunked => {
            read_chunked_body(budget, stream, buffer, head_len, max_body_bytes).await
        }
    }
}

async fn read_close_delimited_body<S>(
    budget: &mut crate::response_retention::UpstreamBudget,
    stream: &mut S,
    buffer: &[u8],
    head_len: usize,
    max_body_bytes: usize,
) -> Result<Vec<u8>, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let prefix = &buffer[head_len..];
    if prefix.len() > max_body_bytes {
        return Err(Http1ParseError::BodyTooLarge.into());
    }
    budget.charge(prefix.len()).await?;
    let mut body = ResponseBuffer(prefix.to_vec());
    let mut chunk = Scratch([0; UPSTREAM_READ_CHUNK_BYTES]);
    loop {
        let read = stream.read(&mut chunk.0).await?;
        if read == 0 {
            return Ok(std::mem::take(&mut body.0));
        }
        if read > max_body_bytes.saturating_sub(body.len()) {
            return Err(Http1ParseError::BodyTooLarge.into());
        }
        budget.charge(body.len().saturating_add(read)).await?;
        fluxheim_protocol::extend_sensitive_buffer(&mut body.0, &chunk.0[..read])
            .map_err(|_| Http1ParseError::BodyTooLarge)?;
    }
}

async fn read_content_length_body<S>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    head_len: usize,
    length: usize,
) -> Result<Vec<u8>, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let required = head_len
        .checked_add(length)
        .ok_or(Http1ParseError::BodyTooLarge)?;
    let mut chunk = Scratch([0; UPSTREAM_READ_CHUNK_BYTES]);
    while buffer.len() < required {
        let read = stream.read(&mut chunk.0).await?;
        if read == 0 {
            return Err(Http1ParseError::InvalidContentLength.into());
        }
        fluxheim_protocol::extend_sensitive_buffer(buffer, &chunk.0[..read])
            .map_err(|_| Http1ParseError::BodyTooLarge)?;
    }
    Ok(buffer[head_len..required].to_vec())
}

async fn read_chunked_body<S>(
    budget: &mut crate::response_retention::UpstreamBudget,
    stream: &mut S,
    buffer: &[u8],
    head_len: usize,
    max_body_bytes: usize,
) -> Result<Vec<u8>, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let limits = Http1ChunkLimits::default().with_max_body_bytes(max_body_bytes);
    let mut decoder = Http1ChunkedDecoder::new(limits);
    let mut body = ResponseBuffer::default();
    // Framing bytes aren't payload. The decoder enforces the decoded
    // limit, so never reserve more than it can append.
    budget
        .charge(buffer.len().saturating_sub(head_len).min(max_body_bytes))
        .await?;
    if decoder.push(&buffer[head_len..], &mut body.0)?.is_some() {
        return Ok(std::mem::take(&mut body.0));
    }
    let mut chunk = Scratch([0; UPSTREAM_READ_CHUNK_BYTES]);
    loop {
        let read = stream.read(&mut chunk.0).await?;
        if read == 0 {
            return Err(Http1ParseError::InvalidChunk.into());
        }
        budget
            .charge(body.len().saturating_add(read).min(max_body_bytes))
            .await?;
        if decoder.push(&chunk.0[..read], &mut body.0)?.is_some() {
            return Ok(std::mem::take(&mut body.0));
        }
    }
}

fn response_body_reusable(
    buffer: &[u8],
    head_len: usize,
    framing: ResponseBodyFraming,
    body_len: usize,
    status: u16,
) -> bool {
    if (100..200).contains(&status) {
        return false;
    }
    match framing {
        ResponseBodyFraming::NoBody => buffer.len() == head_len,
        ResponseBodyFraming::ContentLength(length) => {
            length == body_len && buffer.len() == head_len.saturating_add(length)
        }
        ResponseBodyFraming::Chunked | ResponseBodyFraming::CloseDelimited => false,
    }
}

fn timeout_error(message: &'static str) -> NativeHttp1Error {
    fluxheim_observability::operational::failure(
        fluxheim_observability::event::FailureReason::ReadTimeout,
    );
    NativeHttp1Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
}
