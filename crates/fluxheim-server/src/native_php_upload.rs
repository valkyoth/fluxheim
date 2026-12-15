use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use fluxheim_config::PhpConfig;
use fluxheim_php_fpm::{PhpRequestBody, PhpUploadSpool};
use tokio::sync::Semaphore;

use crate::{NativeHttp1Request, NativeHttp1RequestBody};

pub(crate) async fn native_php_request_body(
    request: &mut NativeHttp1Request,
    php: &PhpConfig,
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
    fluxheim_php_fpm::PhpUploadSpool::open(dir)
        .await?
        .append(&pending)
        .await?
        .finish(len)
}

/// Only native PHP handlers can opt an upload into a private spool.
pub struct NativePhpUploadPlan {
    owner: Arc<Semaphore>,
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
            limit,
            threshold,
            dir: config.request_body_spool_dir.clone(),
            spool: None,
        })
    }

    pub(crate) fn memory_limit(&self) -> usize {
        self.threshold.unwrap_or(0)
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
                let file = PhpUploadSpool::open(dir).await?;
                let initial = std::mem::take(prefix);
                file.append(&initial).await?
            }
        };
        self.spool = Some(spool.append(chunk).await?);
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
