use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;

use sanitization::SecretVec;
use tokio::sync::Semaphore;

use super::{PhpRequestBody, PhpRequestBodyInner, PhpRequestBodySpool};

const WRITE_CHUNK: usize = 64 * 1024;
// The server supplies a configurable process permit as well as a pool permit.
// Retain a separate ceiling even for callers outside the native server.
static UPLOADS: Semaphore =
    Semaphore::const_new(fluxheim_config::ServerProcessConfig::MAX_PHP_UPLOADS);
static STANDALONE: Semaphore = Semaphore::const_new(64);

/// A private, single-writer upload. No reader is exposed until the HTTP
/// framing and the full byte count have both been validated.
pub struct PhpUploadSpool {
    spool: PhpRequestBodySpool,
    written: usize,
}

impl PhpUploadSpool {
    pub async fn open(path: &Path) -> io::Result<Self> {
        let slot = STANDALONE
            .try_acquire()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        Self::open_with_admission(path, slot).await
    }

    /// Keep caller admission charged through blocking I/O and every replay reader.
    pub async fn open_with_admission(
        path: &Path,
        guard: impl Send + Sync + 'static,
    ) -> io::Result<Self> {
        let slot = UPLOADS
            .try_acquire()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let slot: Box<dyn Send + Sync> = Box::new((slot, guard));
        #[cfg(any(unix, windows))]
        {
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                let file = super::open_spool(&path)?;
                Ok(Self {
                    spool: PhpRequestBodySpool {
                        file,
                        _slot: Some(slot),
                    },
                    written: 0,
                })
            })
            .await
            .map_err(io::Error::other)?
        }
        #[cfg(not(any(unix, windows)))]
        {
            let file = super::create_php_request_body_spool_file(path)
                .await?
                .into_std()
                .await;
            Ok(Self {
                spool: PhpRequestBodySpool {
                    file,
                    _slot: Some(slot),
                },
                written: 0,
            })
        }
    }

    pub async fn append(mut self, bytes: &[u8]) -> io::Result<Self> {
        for chunk in bytes.chunks(WRITE_CHUNK) {
            let data = SecretVec::from_slice(chunk);
            // The blocking operation owns the file and permit. Cancelling its
            // waiter cannot release capacity before the last write completes.
            self = tokio::task::spawn_blocking(move || {
                data.with_secret(|bytes| self.spool.file.write_all(bytes))?;
                self.written = self
                    .written
                    .checked_add(data.len())
                    .ok_or(io::ErrorKind::InvalidData)?;
                Ok::<_, io::Error>(self)
            })
            .await
            .map_err(io::Error::other)??;
        }
        Ok(self)
    }

    pub fn finish(self, expected: usize) -> io::Result<PhpRequestBody> {
        if self.written != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(PhpRequestBody {
            inner: Arc::new(PhpRequestBodyInner::Spool(Arc::new(self.spool))),
            len: expected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastcgi_client::io::AsyncReadExt;

    #[test]
    fn php_upload_writer_drops_partial_files_and_hands_off_exact_independent_replays() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let dir = temp.path().join("spool");
        let empty = || assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let spool = PhpUploadSpool::open(&dir)
                    .await
                    .unwrap()
                    .append(b"partial")
                    .await
                    .unwrap();
                drop(spool);
                empty();
                let short = PhpUploadSpool::open(&dir)
                    .await
                    .unwrap()
                    .append(b"short")
                    .await
                    .unwrap();
                assert!(short.finish(6).is_err());
                empty();
                let data = vec![3; WRITE_CHUNK * 2 + 19];
                let body = PhpUploadSpool::open(&dir)
                    .await
                    .unwrap()
                    .append(&data)
                    .await
                    .unwrap()
                    .finish(data.len())
                    .unwrap();
                let mut first = body.reader().await.unwrap();
                let mut second = body.reader().await.unwrap();
                let mut scratch = [0; 31];
                first.read_exact(&mut scratch).await.unwrap();
                drop(first);
                drop(body);
                let mut replay = Vec::new();
                second.read_to_end(&mut replay).await.unwrap();
                assert_eq!(replay, data);
                drop(second);
                empty();
            });
    }

    #[test]
    fn php_upload_cancellation_while_write_queued_closes_file_after_worker_returns() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let dir = temp.path().join("spool");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let pool = Arc::new(Semaphore::new(1));
            let permit = pool.clone().try_acquire_owned().unwrap();
            let writer = PhpUploadSpool::open_with_admission(&dir, permit)
                .await
                .unwrap();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                rx.recv_timeout(std::time::Duration::from_secs(5))
            });
            let mut write = Box::pin(writer.append(b"cancelled"));
            std::future::poll_fn(|cx| {
                assert!(write.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(write);
            assert_eq!(pool.available_permits(), 0);
            tx.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            // A sentinel on the sole blocking worker must run after the write.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(pool.available_permits(), 1);
        });
        drop(runtime);
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    }

    #[test]
    fn php_upload_write_failure_does_not_produce_replay() {
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::File::open(fixture.path()).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let writer = PhpUploadSpool {
                    spool: PhpRequestBodySpool { file, _slot: None },
                    written: 0,
                };
                assert!(writer.append(b"no write permission").await.is_err());
                #[cfg(target_os = "linux")]
                {
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .open("/dev/full")
                        .unwrap();
                    let writer = PhpUploadSpool {
                        spool: PhpRequestBodySpool { file, _slot: None },
                        written: 0,
                    };
                    assert_eq!(
                        writer.append(b"space").await.err().unwrap().kind(),
                        io::ErrorKind::StorageFull
                    );
                }
            });
    }
}
