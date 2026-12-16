use std::io;

use fluxheim_protocol::{
    Http1BodyFraming, Http1ChunkLimits, Http1ChunkSink, Http1ChunkedDecoder, Http1ParseError,
};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::READ_CHUNK_BYTES;
use crate::request_body_budget::NativeRequestBodyReservation;
use crate::request_body_collect::{BodyCollector, CollectError};
use crate::{NativeHttp1Error, NativeHttp1RequestBody, NativePhpUploadPlan};

pub(super) async fn receive<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    head_len: usize,
    framing: Http1BodyFraming,
    limit: usize,
    reservation: &mut NativeRequestBodyReservation,
    plan: NativePhpUploadPlan,
) -> Result<NativeHttp1RequestBody, NativeHttp1Error> {
    let declared = match framing {
        Http1BodyFraming::ContentLength(len) => {
            Some(usize::try_from(len).map_err(|_| Http1ParseError::BodyTooLarge)?)
        }
        Http1BodyFraming::NoBody => Some(0),
        Http1BodyFraming::Chunked => None,
    };
    let mut collector = BodyCollector::new(limit, declared, Some(plan));
    let initial = NativeHttp1RequestBody::from_vec(std::mem::take(buffer));
    let prefix = &initial[head_len..];
    let mut chunk = Scratch([0; READ_CHUNK_BYTES]);
    if let Some(len) = declared {
        let n = len.min(prefix.len());
        buffer.extend_from_slice(&prefix[n..]);
        collector
            .append(&prefix[..n], reservation)
            .await
            .map_err(failure)?;
        drop(initial);
        let mut remaining = len - n;
        while remaining != 0 {
            let n = collector
                .read(stream.read(&mut chunk.0[..remaining.min(READ_CHUNK_BYTES)]))
                .await??;
            if n == 0 {
                return Err(Http1ParseError::InvalidContentLength.into());
            }
            collector
                .append(&chunk.0[..n], reservation)
                .await
                .map_err(failure)?;
            remaining -= n;
        }
    } else {
        let mut decoder =
            Http1ChunkedDecoder::new(Http1ChunkLimits::default().with_max_body_bytes(limit));
        let mut fragments = Fragments::new();
        let mut fed = 0usize;
        // The last head read and all subsequent reads are at most one
        // scratch buffer. Only decoded data reaches the private file.
        let mut input = prefix;
        loop {
            let result = decoder.push_to(input, &mut fragments)?;
            collector
                .append(&fragments.pending, reservation)
                .await
                .map_err(failure)?;
            fragments.clear();
            if let Some(decoded) = result {
                let remainder = decoded
                    .consumed_len
                    .checked_sub(fed)
                    .and_then(|offset| input.get(offset..))
                    .ok_or(Http1ParseError::InvalidChunk)?;
                buffer.extend_from_slice(remainder);
                break;
            }
            fed = fed
                .checked_add(input.len())
                .ok_or(Http1ParseError::EncodedBodyTooLarge)?;
            let n = collector.read(stream.read(&mut chunk.0)).await??;
            if n == 0 {
                return Err(Http1ParseError::InvalidChunk.into());
            }
            input = &chunk.0[..n];
        }
    }
    collector.finish().map_err(failure)
}

fn failure(error: CollectError) -> NativeHttp1Error {
    match error {
        CollectError::Length => Http1ParseError::InvalidContentLength.into(),
        CollectError::TooLarge => Http1ParseError::BodyTooLarge.into(),
        CollectError::Unavailable => io::Error::from(io::ErrorKind::WouldBlock).into(),
    }
}

struct Scratch([u8; READ_CHUNK_BYTES]);

impl Drop for Scratch {
    fn drop(&mut self) {
        sanitization::wipe::bytes(&mut self.0);
    }
}

struct Fragments {
    total: usize,
    pending: Vec<u8>,
}

impl Fragments {
    fn new() -> Self {
        Self {
            total: 0,
            pending: Vec::with_capacity(READ_CHUNK_BYTES),
        }
    }

    fn clear(&mut self) {
        sanitization::wipe::bytes(&mut self.pending);
        self.pending.clear();
    }
}

impl Drop for Fragments {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Http1ChunkSink for Fragments {
    fn accepts_partial_chunks(&self) -> bool {
        true
    }

    fn len(&self) -> usize {
        self.total
    }

    fn append(&mut self, data: &[u8]) -> Result<(), Http1ParseError> {
        if data.len() > READ_CHUNK_BYTES.saturating_sub(self.pending.len()) {
            return Err(Http1ParseError::BodyTooLarge);
        }
        self.total = self
            .total
            .checked_add(data.len())
            .ok_or(Http1ParseError::BodyTooLarge)?;
        self.pending.extend_from_slice(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxheim_config::{ByteSize, PhpConfig};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Semaphore;

    fn plan(dir: &std::path::Path) -> NativePhpUploadPlan {
        NativePhpUploadPlan::new(
            &PhpConfig {
                request_body_spool_threshold_bytes: Some(ByteSize::from_bytes(4)),
                request_body_spool_dir: Some(dir.to_path_buf()),
                ..Default::default()
            },
            &Arc::new(Semaphore::new(1)),
            None,
        )
        .unwrap()
    }

    #[test]
    fn php_upload_fragment_mode_streams_one_large_chunk_without_accepting_bad_endings() {
        let mut decoder = Http1ChunkedDecoder::new(Http1ChunkLimits::default());
        let mut output = Fragments::new();
        decoder.push_to(b"100000\r\n", &mut output).unwrap();
        for _ in 0..128 {
            assert!(
                decoder
                    .push_to(&[1; READ_CHUNK_BYTES], &mut output)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(output.pending.len(), READ_CHUNK_BYTES);
            assert!(decoder.buffered_len() < READ_CHUNK_BYTES);
            output.clear();
        }
        assert_eq!(output.len(), 1024 * 1024);
        assert!(decoder.push_to(b"\r", &mut output).unwrap().is_none());
        assert_eq!(
            decoder.push_to(b"x", &mut output),
            Err(Http1ParseError::InvalidChunk)
        );

        let mut decoder =
            Http1ChunkedDecoder::new(Http1ChunkLimits::default().with_max_body_bytes(2));
        let mut output = Fragments::new();
        assert_eq!(
            decoder.push_to(b"3\r\na", &mut output),
            Err(Http1ParseError::BodyTooLarge)
        );
        assert!(output.is_empty());
    }

    #[tokio::test]
    async fn php_upload_fixed_and_chunked_preserve_next_head_and_reject_incomplete_framing() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let dir = temp.path().join("files");
        for (framing, mut prefix, tail) in [
            (
                Http1BodyFraming::ContentLength(7),
                b"headab".to_vec(),
                "cdefg",
            ),
            (
                Http1BodyFraming::Chunked,
                b"head2\r\nab\r\n5\r\nc".to_vec(),
                "defg\r\n0\r\n\r\n",
            ),
        ] {
            let mut reservation = crate::NativeRequestBodyBudget::new(64).reservation();
            let mut bytes = format!("{tail}GET /next").into_bytes();
            if !matches!(framing, Http1BodyFraming::Chunked) {
                prefix.extend_from_slice(&bytes);
                bytes.clear();
            }
            let mut body = receive(
                &mut bytes.as_slice(),
                &mut prefix,
                4,
                framing,
                64,
                &mut reservation,
                plan(&dir),
            )
            .await
            .unwrap();
            assert_eq!(body.capacity(), 0);
            assert_eq!(body.received_len(), 7);
            assert_eq!(prefix, b"GET /next");
            let replay = body.php_upload.take().unwrap().into_replay(true).unwrap();
            let mut reader = replay.reader().await.unwrap();
            let mut bytes = Vec::new();
            fastcgi_client::io::AsyncReadExt::read_to_end(&mut reader, &mut bytes)
                .await
                .unwrap();
            assert_eq!(bytes, b"abcdefg");
        }
        for tail in [
            "6\r\nabcdef",
            "6\r\nabcdef\r\n0\r\nx\n",
            "6\r\nabcdef\r\n1\r\nx",
        ] {
            let mut reservation = crate::NativeRequestBodyBudget::new(64).reservation();
            let mut network = tail.as_bytes();
            let result = receive(
                &mut network,
                &mut Vec::new(),
                0,
                Http1BodyFraming::Chunked,
                64,
                &mut reservation,
                plan(&dir),
            )
            .await;
            assert!(matches!(result, Err(NativeHttp1Error::Parse(_))));
        }
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn php_upload_progress_deadline_stops_a_stalled_chunk() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let dir = temp.path().join("slow");
        let (mut client, mut server) = tokio::io::duplex(128);
        client.write_all(b"14\r\npartial").await.unwrap();
        let mut reservation = crate::NativeRequestBodyBudget::new(64).reservation();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            receive(
                &mut server,
                &mut Vec::new(),
                0,
                Http1BodyFraming::Chunked,
                64,
                &mut reservation,
                plan(&dir),
            ),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(NativeHttp1Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn php_upload_slow_client_times_out_before_dispatch_and_releases_capacity() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        for framing in [
            Http1BodyFraming::ContentLength(20),
            Http1BodyFraming::Chunked,
        ] {
            let dir = temp.path().join("slow");
            let (mut client, mut server) = tokio::io::duplex(128);
            client.write_all(b"14\r\npartial").await.unwrap();
            let budget = crate::NativeRequestBodyBudget::new(64);
            let mut reservation = budget.reservation();
            let policy = super::super::BodyPlan {
                timeout: std::time::Duration::from_millis(500),
                limit: 64,
                upload: Some(plan(&dir)),
            };
            let result = super::super::read_body(
                policy,
                &mut server,
                &mut Vec::new(),
                0,
                framing,
                &mut reservation,
            )
            .await;
            assert!(
                matches!(result, Err(NativeHttp1Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut)
            );
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            std::fs::remove_dir(dir).unwrap();
            drop(reservation);
            assert!(budget.reserve(64).await.is_ok());
        }
    }
}
