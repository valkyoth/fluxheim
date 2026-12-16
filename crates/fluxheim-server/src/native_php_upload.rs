use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use fluxheim_config::PhpConfig;
use fluxheim_php_fpm::{PhpRequestBody, PhpUploadSpool};
use tokio::sync::Semaphore;
use tokio::time::{Duration, Instant};

use crate::client_capacity::Capacity;
use crate::{NativeHttp1Request, NativeHttp1RequestBody};

static CLIENTS: std::sync::LazyLock<Capacity> = std::sync::LazyLock::new(|| Capacity::new(64, 4));

async fn open_spool(
    dir: &std::path::Path,
    pool: &Arc<Semaphore>,
    client: Option<IpAddr>,
) -> io::Result<PhpUploadSpool> {
    let pool = pool
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::ErrorKind::WouldBlock)?;
    let client = CLIENTS.acquire(client).ok_or(io::ErrorKind::WouldBlock)?;
    PhpUploadSpool::open_with_admission(dir, (pool, client)).await
}

pub(crate) async fn native_php_request_body(
    request: &mut NativeHttp1Request,
    php: &PhpConfig,
    pool: &Arc<Semaphore>,
) -> io::Result<PhpRequestBody> {
    let len = request.body.received_len();
    if let Some(limit) = php.max_request_body_bytes
        && len as u64 > limit.as_u64()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PHP request body exceeds configured limit",
        ));
    }
    if let Some(upload) = request.body.php_upload.take() {
        return upload.into_replay(php.pass_request_body);
    }
    // Move the bytes, not the admission guard. The original request keeps
    // accounting for the replay source until FastCGI finishes.
    let bytes = request.body.take_buffered_bytes();
    if !php.pass_request_body {
        drop(crate::NativeHttp1RequestBody::from_vec(bytes));
        return Ok(PhpRequestBody::memory(Vec::new()));
    }
    if php
        .request_body_spool_threshold_bytes
        .is_none_or(|threshold| len as u64 <= threshold.as_u64())
    {
        return Ok(PhpRequestBody::memory(bytes));
    }
    // A hook can select PHP after a buffered request was received.
    let pending = crate::NativeHttp1RequestBody::from_vec(bytes);
    let dir = php
        .request_body_spool_dir
        .as_deref()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let client = request
        .effective_client_addr
        .or(request.peer_addr)
        .map(|a| a.ip());
    open_spool(dir, pool, client)
        .await?
        .append(&pending)
        .await?
        .finish(len)
}

/// Only native PHP handlers can opt an upload into a private spool.
pub struct NativePhpUploadPlan {
    owner: Arc<Semaphore>,
    client: Option<IpAddr>,
    pub(crate) progress: Option<Instant>,
    pub(crate) limit: usize,
    threshold: Option<usize>,
    dir: Option<PathBuf>,
    spool: Option<PhpUploadSpool>,
}

impl NativePhpUploadPlan {
    pub(crate) fn new(
        config: &PhpConfig,
        owner: &Arc<Semaphore>,
        route_limit: Option<u64>,
    ) -> Option<Self> {
        let threshold = if config.pass_request_body {
            Some(usize::try_from(config.request_body_spool_threshold_bytes?.as_u64()).ok()?)
        } else {
            None
        };
        let limit = route_limit
            .into_iter()
            .chain(config.max_request_body_bytes.map(|n| n.as_u64()))
            .min()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(usize::MAX);
        Some(Self {
            owner: owner.clone(),
            client: None,
            progress: None,
            limit,
            threshold,
            dir: config.request_body_spool_dir.clone(),
            spool: None,
        })
    }

    pub(crate) fn memory_limit(&self) -> usize {
        self.threshold.unwrap_or(0)
    }

    pub(crate) fn for_client(mut self, client: Option<IpAddr>) -> Self {
        self.client = client;
        self
    }

    // One second of additional time per KiB of decoded payload. Never bank
    // more than five seconds; a large initial write cannot buy a long stall.
    fn credit(&mut self, now: Instant, bytes: usize) {
        let cap = now + Duration::from_secs(5);
        let nanos = (bytes.min(5120) as u64) * 1_000_000_000 / 1024;
        self.progress = Some(
            self.progress
                .map_or(cap, |d| (d + Duration::from_nanos(nanos)).min(cap)),
        );
    }

    pub(crate) async fn write(
        &mut self,
        prefix: &mut NativeHttp1RequestBody,
        chunk: &[u8],
    ) -> io::Result<()> {
        if self.threshold.is_none() || chunk.is_empty() {
            return Ok(());
        }
        let spool = match self.spool.take() {
            Some(existing) => existing,
            None => {
                let dir = self.dir.as_deref().ok_or(io::ErrorKind::InvalidInput)?;
                let file = open_spool(dir, &self.owner, self.client).await?;
                let initial = std::mem::take(prefix);
                file.append(&initial).await?
            }
        };
        self.spool = Some(spool.append(chunk).await?);
        self.credit(Instant::now(), chunk.len());
        Ok(())
    }

    pub(crate) fn finish(self, len: usize, body: &mut NativeHttp1RequestBody) -> io::Result<()> {
        let replay = match self.spool {
            Some(spool) => spool.finish(len)?,
            None if self.threshold.is_none() => PhpRequestBody::memory(Vec::new()),
            None if len == body.len() => return Ok(()),
            None => return Err(io::ErrorKind::InvalidData.into()),
        };
        body.php_upload = Some(Box::new(Received {
            owner: self.owner,
            len,
            replay,
        }));
        Ok(())
    }
}

pub(crate) struct Received {
    owner: Arc<Semaphore>,
    pub(crate) len: usize,
    replay: PhpRequestBody,
}

impl Received {
    pub(crate) fn belongs_to(&self, owner: &Arc<Semaphore>) -> bool {
        Arc::ptr_eq(&self.owner, owner)
    }

    pub(crate) fn into_replay(self, forward: bool) -> io::Result<PhpRequestBody> {
        let expected = if forward { self.len } else { 0 };
        if self.replay.len() != expected {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(self.replay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn php_upload_charges_client_across_pools_and_pool_across_clients() {
        let root = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
        let dir = root.path().join("uploads");
        let a = Some("2001:db8:1::1".parse().unwrap());
        let b = Some("2001:db8:2::1".parse().unwrap());
        let first = Arc::new(Semaphore::new(1));
        let second = Arc::new(Semaphore::new(5));
        let file = open_spool(&dir, &first, a).await.unwrap();
        let body = file.finish(0).unwrap();
        let reader = body.reader().await.unwrap();
        drop(body);
        assert_eq!(
            open_spool(&dir, &first, b).await.err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(open_spool(&dir, &second, a).await.unwrap());
        }
        let same = Some("2001:db8:1::2".parse().unwrap());
        assert_eq!(
            open_spool(&dir, &second, same).await.err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        held.push(open_spool(&dir, &second, b).await.unwrap());
        drop(reader);
        held.push(open_spool(&dir, &second, same).await.unwrap());
        drop(held);
        assert_eq!(first.available_permits(), 1);
        assert_eq!(second.available_permits(), 5);
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    }

    #[test]
    fn php_upload_credit_is_proportional_and_capped() {
        let mut plan = NativePhpUploadPlan::new(
            &PhpConfig {
                request_body_spool_threshold_bytes: Some(fluxheim_config::ByteSize::from_bytes(1)),
                ..Default::default()
            },
            &Arc::new(Semaphore::new(1)),
            None,
        )
        .unwrap();
        let now = Instant::now();
        plan.credit(now, usize::MAX);
        assert_eq!(plan.progress, Some(now + Duration::from_secs(5)));
        plan.credit(now + Duration::from_secs(3), 512);
        assert_eq!(plan.progress, Some(now + Duration::from_millis(5500)));
        plan.credit(now + Duration::from_secs(4), usize::MAX);
        assert_eq!(plan.progress, Some(now + Duration::from_secs(9)));
    }
}
