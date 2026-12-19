use std::time::{Duration, Instant};

use fluxheim_protocol::{Http1ParseError, http_token_valid};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use super::{NativeHttp1Response, NativeHttp1ResponseWritePolicy};
use crate::NativeHttp1Error;

const WRITE_CHUNK_BYTES: usize = 8192;

pub(crate) async fn write_response<S>(
    stream: &mut S,
    mut response: NativeHttp1Response,
    close: bool,
) -> Result<(), NativeHttp1Error>
where
    S: AsyncWrite + Unpin,
{
    let policy = response.write_policy;
    let completion = response.completion.clone();
    let status = response.status;
    if status < 200 || matches!(status, 204 | 205 | 304) {
        response.body = Default::default();
        if status != 304 {
            response.content_length = None;
        }
    }
    let bytes = response.body.len() as u64;
    let write = write_response_inner(stream, response, close, policy);
    let result = if let Some(total_response_timeout) = policy.total_response_timeout {
        timeout(total_response_timeout, write)
            .await
            .unwrap_or_else(|_| Err(timeout_error("response total timeout")))
    } else {
        write.await
    };
    if let Some(completion) = completion {
        completion.finish(
            Some(status),
            if result.is_ok() { bytes } else { 0 },
            result.is_ok(),
        );
    }
    result
}

async fn write_response_inner<S>(
    stream: &mut S,
    response: NativeHttp1Response,
    close: bool,
    policy: NativeHttp1ResponseWritePolicy,
) -> Result<(), NativeHttp1Error>
where
    S: AsyncWrite + Unpin,
{
    let reason = sanitize_reason_phrase(&response.reason).collect::<String>();
    write_all_with_policy(
        stream,
        format!("HTTP/1.1 {} {reason}\r\n", response.status).as_bytes(),
        policy,
    )
    .await?;
    write_all_with_policy(
        stream,
        format!(
            "Date: {}\r\n",
            httpdate::fmt_http_date(std::time::SystemTime::now())
        )
        .as_bytes(),
        policy,
    )
    .await?;
    if response.status >= 200
        && response.status != 204
        && (response.status != 304 || response.content_length.is_some())
    {
        write_all_with_policy(
            stream,
            format!(
                "Content-Length: {}\r\n",
                response
                    .content_length
                    .unwrap_or(response.body.len() as u64)
            )
            .as_bytes(),
            policy,
        )
        .await?;
    }
    write_all_with_policy(
        stream,
        if close {
            b"Connection: close\r\n"
        } else {
            b"Connection: keep-alive\r\n"
        },
        policy,
    )
    .await?;
    for (name, value) in response.headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("date")
            || [
                "transfer-encoding",
                "te",
                "trailer",
                "upgrade",
                "keep-alive",
                "proxy-connection",
            ]
            .iter()
            .any(|field| name.eq_ignore_ascii_case(field))
        {
            continue;
        }
        if !valid_response_header(&name, &value) {
            return Err(Http1ParseError::InvalidHeaderValue.into());
        }
        write_all_with_policy(stream, format!("{name}: {value}\r\n").as_bytes(), policy).await?;
    }
    write_all_with_policy(stream, b"\r\n", policy).await?;
    write_body_with_policy(stream, &response.body, policy).await?;
    flush_with_policy(stream, policy).await?;
    Ok(())
}

async fn write_all_with_policy<S>(
    stream: &mut S,
    bytes: &[u8],
    policy: NativeHttp1ResponseWritePolicy,
) -> Result<(), NativeHttp1Error>
where
    S: AsyncWrite + Unpin,
{
    if let Some(write_timeout) = policy.write_timeout {
        timeout(write_timeout, stream.write_all(bytes))
            .await
            .map_err(|_| timeout_error("response write timeout"))??;
    } else {
        stream.write_all(bytes).await?;
    }
    Ok(())
}

async fn flush_with_policy<S>(
    stream: &mut S,
    policy: NativeHttp1ResponseWritePolicy,
) -> Result<(), NativeHttp1Error>
where
    S: AsyncWrite + Unpin,
{
    if let Some(write_timeout) = policy.write_timeout {
        timeout(write_timeout, stream.flush())
            .await
            .map_err(|_| timeout_error("response write timeout"))??;
    } else {
        stream.flush().await?;
    }
    Ok(())
}

async fn write_body_with_policy<S>(
    stream: &mut S,
    body: &[u8],
    policy: NativeHttp1ResponseWritePolicy,
) -> Result<(), NativeHttp1Error>
where
    S: AsyncWrite + Unpin,
{
    let Some(min_send_rate) = policy.min_send_rate_bytes_per_sec else {
        return write_all_with_policy(stream, body, policy).await;
    };
    if body.is_empty() {
        return Ok(());
    }

    let started_at = Instant::now();
    let mut written = 0usize;
    for chunk in body.chunks(WRITE_CHUNK_BYTES) {
        write_all_with_policy(stream, chunk, policy).await?;
        written = written.saturating_add(chunk.len());
        let elapsed = started_at.elapsed();
        if elapsed >= Duration::from_secs(1)
            && (written as f64 / elapsed.as_secs_f64()) < min_send_rate as f64
        {
            return Err(timeout_error("response min send rate not met"));
        }
    }
    Ok(())
}

fn timeout_error(message: &'static str) -> NativeHttp1Error {
    NativeHttp1Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, message))
}

fn valid_response_header(name: &str, value: &str) -> bool {
    http_token_valid(name)
        && !value
            .bytes()
            .any(|byte| matches!(byte, 0x00..=0x08 | 0x0a..=0x1f | 0x7f..=0xff))
}

fn sanitize_reason_phrase(reason: &str) -> impl Iterator<Item = char> + '_ {
    reason
        .bytes()
        .filter(|byte| matches!(byte, 0x09 | 0x20..=0x7e))
        .map(char::from)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use tokio::io::AsyncWrite;

    use super::*;

    struct StalledWriter;

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn default_response_policy_is_bounded() {
        let policy = NativeHttp1ResponseWritePolicy::default();
        assert_eq!(policy.write_timeout(), Some(Duration::from_secs(30)));
        assert_eq!(
            policy.total_response_timeout(),
            Some(Duration::from_secs(300))
        );
        assert_eq!(policy.min_send_rate_bytes_per_sec(), Some(8 * 1024));
    }

    #[tokio::test]
    async fn http1_does_not_promote_h2_trailers_and_removal_covers_duplicates() {
        let mut response = NativeHttp1Response::new(200, "OK", b"data");
        let mut fields = http::HeaderMap::new();
        fields.append("x-remove", "one".parse().unwrap());
        fields.append("x-remove", "two".parse().unwrap());
        fields.insert("grpc-status", "7".parse().unwrap());
        response.trailers = Some(Box::new(fields));
        response.remove_header("X-Remove");
        let fields = response.trailers.as_ref().unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields["grpc-status"], "7");
        let mut output = Vec::new();
        write_response(&mut output, response, false).await.unwrap();
        let wire = String::from_utf8(output).unwrap();
        assert!(!wire.to_ascii_lowercase().contains("grpc-status"));
        assert!(wire.ends_with("\r\n\r\ndata"));
    }

    #[tokio::test]
    async fn stalled_response_writer_is_terminated_by_policy() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let retention =
            crate::response_retention::acquire_static_response_retention_from(slots.clone(), 1)
                .await
                .unwrap();
        let mut writer = StalledWriter;
        let response = NativeHttp1Response::new(200, "OK", vec![0_u8; 1024])
            .with_write_policy(NativeHttp1ResponseWritePolicy::new(
                Some(Duration::from_millis(5)),
                Some(Duration::from_millis(20)),
                Some(1),
            ))
            .with_retention(retention);

        let error = write_response(&mut writer, response, true)
            .await
            .unwrap_err();
        assert!(
            matches!(error, NativeHttp1Error::Io(error) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert!(
            crate::response_retention::acquire_static_response_retention_from(slots, 1)
                .await
                .is_ok()
        );
    }
}
