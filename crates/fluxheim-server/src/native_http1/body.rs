use std::time::Duration;

use fluxheim_protocol::{Http1BodyFraming, Http1ChunkLimits, Http1ChunkedDecoder, Http1ParseError};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use crate::request_body_budget::NativeRequestBodyReservation;
use crate::{NativeHttp1Error, NativeHttp1RequestBody};

const READ_CHUNK_BYTES: usize = 8192;

struct Scratch([u8; READ_CHUNK_BYTES]);

impl Drop for Scratch {
    fn drop(&mut self) {
        sanitization::wipe::bytes(&mut self.0);
    }
}

#[cfg(feature = "php-fpm")]
mod upload;

pub(super) struct BodyPlan {
    pub(super) limit: usize,
    pub(super) timeout: Duration,
    #[cfg(feature = "php-fpm")]
    pub(super) upload: Option<crate::NativePhpUploadPlan>,
}

pub(super) async fn read_body<S>(
    plan: BodyPlan,
    stream: &mut S,
    buffer: &mut Vec<u8>,
    head_len: usize,
    framing: Http1BodyFraming,
    reservation: &mut NativeRequestBodyReservation,
) -> Result<NativeHttp1RequestBody, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    timeout(plan.timeout, async {
        #[cfg(feature = "php-fpm")]
        if let Some(upload) = plan.upload {
            return Box::pin(upload::receive(
                stream,
                buffer,
                head_len,
                framing,
                plan.limit,
                reservation,
                upload,
            ))
            .await;
        }
        read_body_inner(stream, buffer, head_len, framing, plan.limit, reservation).await
    })
    .await
    .map_err(|_| {
        NativeHttp1Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request body timeout",
        ))
    })?
}

async fn read_body_inner<S>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    head_len: usize,
    framing: Http1BodyFraming,
    max_body_bytes: usize,
    reservation: &mut NativeRequestBodyReservation,
) -> Result<NativeHttp1RequestBody, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    match framing {
        Http1BodyFraming::NoBody => {
            sanitization::wipe::bytes(&mut buffer[..head_len]);
            buffer.drain(..head_len);
            Ok(NativeHttp1RequestBody::empty())
        }
        Http1BodyFraming::ContentLength(length) => {
            let length = usize::try_from(length).map_err(|_| Http1ParseError::BodyTooLarge)?;
            if length > max_body_bytes {
                return Err(Http1ParseError::BodyTooLarge.into());
            }
            let available = buffer.len().saturating_sub(head_len).min(length);
            let body_end = head_len
                .checked_add(available)
                .ok_or(Http1ParseError::BodyTooLarge)?;
            let mut initial = std::mem::take(buffer);
            let remainder = initial.split_off(body_end);
            sanitization::wipe::bytes(&mut initial[..head_len]);
            initial.drain(..head_len);
            *buffer = remainder;
            let mut body = NativeHttp1RequestBody::from_vec(initial);
            let overlap_bytes = length
                .checked_add(body.capacity())
                .ok_or(Http1ParseError::BodyTooLarge)?;
            let overlap = reservation.reserve_overlap(overlap_bytes).await?;
            body.replace_capacity(length)?;
            drop(overlap);
            while body.len() < length {
                let remaining = length - body.len();
                let mut chunk = [0u8; READ_CHUNK_BYTES];
                let read = stream
                    .read(&mut chunk[..remaining.min(READ_CHUNK_BYTES)])
                    .await?;
                if read == 0 {
                    return Err(Http1ParseError::InvalidContentLength.into());
                }
                let append_result = body.extend_from_slice(&chunk[..read]);
                sanitization::wipe::bytes(&mut chunk[..read]);
                append_result?;
            }
            Ok(body)
        }
        Http1BodyFraming::Chunked => {
            read_chunked_body(stream, buffer, head_len, max_body_bytes, reservation).await
        }
    }
}

async fn read_chunked_body<S>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    head_len: usize,
    max_body_bytes: usize,
    reservation: &mut NativeRequestBodyReservation,
) -> Result<NativeHttp1RequestBody, NativeHttp1Error>
where
    S: AsyncRead + Unpin,
{
    let limits = Http1ChunkLimits::default().with_max_body_bytes(max_body_bytes);
    let mut decoder = Http1ChunkedDecoder::new(limits);
    let mut body = NativeHttp1RequestBody::empty();
    let initial = NativeHttp1RequestBody::from_vec(std::mem::take(buffer));
    let prefix = &initial[head_len..];
    reserve_chunked_body_growth(&mut body, reservation, prefix.len(), max_body_bytes).await?;
    if let Some(decoded) = decoder.push_to(prefix, &mut body)? {
        buffer.extend_from_slice(&prefix[decoded.consumed_len..]);
        return Ok(body);
    }
    let mut fed_len = prefix.len();
    drop(initial);
    let mut chunk = Scratch([0; READ_CHUNK_BYTES]);
    loop {
        let read = stream.read(&mut chunk.0).await?;
        if read == 0 {
            return Err(Http1ParseError::InvalidChunk.into());
        }
        let prospective_encoded = fed_len
            .checked_add(read)
            .ok_or(Http1ParseError::EncodedBodyTooLarge)?;
        reserve_chunked_body_growth(&mut body, reservation, read, max_body_bytes).await?;
        if let Some(decoded) = decoder.push_to(&chunk.0[..read], &mut body)? {
            let remainder = decoded
                .consumed_len
                .checked_sub(fed_len)
                .and_then(|offset| chunk.0.get(offset..read))
                .ok_or(Http1ParseError::InvalidChunk)?;
            buffer.extend_from_slice(remainder);
            return Ok(body);
        }
        fed_len = prospective_encoded;
    }
}

async fn reserve_chunked_body_growth(
    body: &mut NativeHttp1RequestBody,
    reservation: &mut NativeRequestBodyReservation,
    possible_growth: usize,
    max_body_bytes: usize,
) -> Result<(), NativeHttp1Error> {
    let required = body
        .len()
        .checked_add(possible_growth)
        .ok_or(Http1ParseError::BodyTooLarge)?
        .min(max_body_bytes);
    if required <= body.capacity() {
        return Ok(());
    }
    let geometric = body.capacity().max(READ_CHUNK_BYTES).saturating_mul(2);
    let admitted_capacity = required.max(geometric).min(max_body_bytes);
    reservation.grow_to(admitted_capacity).await?;
    let overlap_bytes = admitted_capacity
        .checked_add(body.capacity())
        .ok_or(Http1ParseError::BodyTooLarge)?;
    let overlap = reservation.reserve_overlap(overlap_bytes).await?;
    body.reserve_capacity(admitted_capacity)?;
    drop(overlap);
    Ok(())
}

// A TCP close with unread request bytes can reset even an already flushed
// 413 on Windows. Half-close first, then discard a bounded amount of input.
// Never wait for the full advertised body or admit another request here.
pub(super) async fn finish_rejection<S>(stream: &mut S)
where
    S: AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let _ = timeout(Duration::from_millis(100), async {
        stream.shutdown().await?;
        let mut scratch = [0; 1024];
        for _ in 0..16 {
            let count = stream.read(&mut scratch).await;
            sanitization::wipe::bytes(&mut scratch);
            if count? == 0 {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NativeRequestBodyBudget;

    #[tokio::test]
    async fn early_upload_rejection_half_closes_and_drains_only_bounded_input() {
        let (mut client, mut server) = tokio::io::duplex(32768);
        tokio::io::AsyncWriteExt::write_all(&mut client, &[1; 32768])
            .await
            .unwrap();
        finish_rejection(&mut server).await;
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(server.read(&mut [0; 32768]).await.unwrap(), 16384);

        let (_idle, mut server) = tokio::io::duplex(16);
        timeout(Duration::from_secs(2), finish_rejection(&mut server))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn content_length_moves_body_and_releases_connection_buffer_capacity() {
        let head = b"POST / HTTP/1.1\r\nHost: local.test\r\nContent-Length: 5\r\n\r\n";
        let pipeline = b"GET /next HTTP/1.1\r\nHost: local.test\r\n\r\n";
        let mut buffer = Vec::with_capacity(1024 * 1024);
        buffer.extend_from_slice(head);
        buffer.extend_from_slice(b"hello");
        buffer.extend_from_slice(pipeline);
        let original_capacity = buffer.capacity();
        let mut reservation = NativeRequestBodyBudget::new(2 * 1024 * 1024)
            .reserve(5)
            .await
            .unwrap();

        let body = read_body_inner(
            &mut tokio::io::empty(),
            &mut buffer,
            head.len(),
            Http1BodyFraming::ContentLength(5),
            1024,
            &mut reservation,
        )
        .await
        .unwrap();

        assert_eq!(body.as_ref(), b"hello");
        assert_eq!(buffer, pipeline);
        assert!(buffer.capacity() < original_capacity);
        assert!(body.capacity() >= body.len());
    }

    #[tokio::test]
    async fn fragmented_chunk_is_charged_before_completion_and_releases_capacity() {
        let budget = NativeRequestBodyBudget::new(64 * 1024);
        let mut reservation = budget.reservation();
        let mut prefix = b"100000\r\n".to_vec();
        let data = vec![b'a'; 128 * 1024];
        let mut network = data.as_slice();
        let error = read_chunked_body(&mut network, &mut prefix, 0, 1024 * 1024, &mut reservation)
            .await
            .unwrap_err();
        assert!(
            matches!(error, NativeHttp1Error::Io(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert!(!network.is_empty());
        drop(reservation);
        assert!(budget.reserve(64 * 1024).await.is_ok());
    }

    #[tokio::test]
    async fn chunked_partial_delivery_still_requires_the_terminator() {
        let mut prefix = b"5\r\nhello".to_vec();
        let mut reservation = NativeRequestBodyBudget::default().reservation();
        let result = read_chunked_body(
            &mut b"xx0\r\n\r\n".as_slice(),
            &mut prefix,
            0,
            5,
            &mut reservation,
        )
        .await;
        assert!(matches!(
            result,
            Err(NativeHttp1Error::Parse(Http1ParseError::InvalidChunk))
        ));
    }

    #[tokio::test]
    async fn chunked_split_read_preserves_pipelined_remainder_before_wipe() {
        let head = b"POST /one HTTP/1.1\r\nHost: local.test\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut buffer = head.to_vec();
        buffer.extend_from_slice(b"5\r\nhe");
        let pipeline = b"GET /two HTTP/1.1\r\nHost: local.test\r\n\r\n";
        let mut network = b"llo\r\n0\r\n\r\n".to_vec();
        network.extend_from_slice(pipeline);
        let mut reservation = NativeRequestBodyBudget::new(1024 * 1024).reservation();

        let body = read_body_inner(
            &mut network.as_slice(),
            &mut buffer,
            head.len(),
            Http1BodyFraming::Chunked,
            1024,
            &mut reservation,
        )
        .await
        .unwrap();

        assert_eq!(body.as_ref(), b"hello");
        assert_eq!(buffer, pipeline);
    }
}
