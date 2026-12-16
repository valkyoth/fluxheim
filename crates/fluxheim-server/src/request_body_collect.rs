use crate::NativeHttp1RequestBody;
use crate::request_body_budget::NativeRequestBodyReservation;

const PREALLOC: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum CollectError {
    TooLarge,
    Unavailable,
    Length,
}

/// Accumulate decoded HTTP bytes. A file reduces resident memory but never
/// discounts bytes from the shared request budget.
pub(crate) struct BodyCollector {
    buffered: NativeHttp1RequestBody,
    total: usize,
    max: usize,
    declared: Option<usize>,
    #[cfg(feature = "php-fpm")]
    upload: Option<crate::NativePhpUploadPlan>,
}

impl BodyCollector {
    pub(crate) async fn read<T>(&mut self, input: impl Future<Output = T>) -> std::io::Result<T> {
        #[cfg(feature = "php-fpm")]
        if let Some(deadline) = self.upload.as_ref().and_then(|upload| upload.progress) {
            if tokio::time::Instant::now() >= deadline {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            return tokio::time::timeout_at(deadline, input)
                .await
                .map_err(|_| std::io::ErrorKind::TimedOut.into());
        }
        Ok(input.await)
    }

    pub(crate) fn new(
        max: usize,
        declared: Option<usize>,
        #[cfg(feature = "php-fpm")] upload: Option<crate::NativePhpUploadPlan>,
    ) -> Self {
        #[cfg(feature = "php-fpm")]
        let max = upload.as_ref().map_or(max, |plan| max.min(plan.limit));
        Self {
            buffered: NativeHttp1RequestBody::empty(),
            total: 0,
            max,
            declared,
            #[cfg(feature = "php-fpm")]
            upload,
        }
    }

    pub(crate) async fn append(
        &mut self,
        chunk: &[u8],
        reservation: &mut NativeRequestBodyReservation,
    ) -> Result<(), CollectError> {
        self.total = self
            .total
            .checked_add(chunk.len())
            .filter(|n| *n <= self.max)
            .ok_or(CollectError::TooLarge)?;
        if self.declared.is_some_and(|len| self.total > len) {
            return Err(CollectError::Length);
        }
        let limit = self.declared.unwrap_or(self.max).min(self.max);
        #[cfg(feature = "php-fpm")]
        let limit = if let Some(upload) = &mut self.upload {
            if self.declared.unwrap_or(self.total) > upload.memory_limit() {
                reservation
                    .grow_to(self.total)
                    .await
                    .map_err(|_| CollectError::Unavailable)?;
                return upload
                    .write(&mut self.buffered, chunk)
                    .await
                    .map_err(|_| CollectError::Unavailable);
            }
            limit.min(upload.memory_limit())
        } else {
            limit
        };
        if self.total > self.buffered.capacity() {
            let capacity = self
                .buffered
                .capacity()
                .saturating_mul(2)
                .max(PREALLOC)
                .max(self.total)
                .min(limit);
            reservation
                .grow_to(capacity)
                .await
                .map_err(|_| CollectError::Unavailable)?;
            let overlap = capacity
                .checked_add(self.buffered.capacity())
                .ok_or(CollectError::TooLarge)?;
            let _guard = reservation
                .reserve_overlap(overlap)
                .await
                .map_err(|_| CollectError::Unavailable)?;
            self.buffered
                .reserve_capacity(capacity)
                .map_err(|_| CollectError::Unavailable)?;
        }
        self.buffered
            .extend_from_slice(chunk)
            .map_err(|_| CollectError::Unavailable)
    }

    pub(crate) fn finish(self) -> Result<NativeHttp1RequestBody, CollectError> {
        if self.declared.is_some_and(|len| self.total != len) {
            return Err(CollectError::Length);
        }
        #[cfg(feature = "php-fpm")]
        if let Some(upload) = self.upload {
            let mut body = self.buffered;
            upload
                .finish(self.total, &mut body)
                .map_err(|_| CollectError::Unavailable)?;
            return Ok(body);
        }
        Ok(self.buffered)
    }
}

#[cfg(all(test, feature = "php-fpm"))]
mod tests {
    use super::*;
    use crate::{NativePhpUploadPlan, NativeRequestBodyBudget};
    use fluxheim_config::{ByteSize, PhpConfig};
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    #[tokio::test]
    async fn php_upload_threshold_and_capacity_cover_decoded_bytes_not_only_ram() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let config = PhpConfig {
            pass_request_body: true,
            request_body_spool_threshold_bytes: Some(ByteSize::from_bytes(8192)),
            request_body_spool_dir: Some(temp.path().join("spool")),
            ..Default::default()
        };
        let owner = Arc::new(Semaphore::new(1));
        for declared in [None, Some(131072)] {
            let budget = NativeRequestBodyBudget::new(131072);
            let mut reservation = budget.reserve(declared.unwrap_or(0)).await.unwrap();
            // Do not share the process-wide anonymous allowance with other
            // concurrent upload fixtures. This test exhausts the byte budget.
            let plan = NativePhpUploadPlan::new(&config, &owner, None)
                .unwrap()
                .for_client(Some("192.0.2.181".parse().unwrap()));
            let mut collector = BodyCollector::new(131073, declared, Some(plan));
            collector
                .append(&[1; 8192], &mut reservation)
                .await
                .unwrap();
            assert_eq!(
                collector.buffered.capacity(),
                if declared.is_some() { 0 } else { 8192 }
            );
            for _ in 1..16 {
                collector
                    .append(&[2; 8192], &mut reservation)
                    .await
                    .unwrap();
                assert_eq!(collector.buffered.capacity(), 0);
            }
            if declared.is_none() {
                assert!(matches!(
                    collector.append(&[3], &mut reservation).await,
                    Err(CollectError::Unavailable)
                ));
                continue;
            }
            let mut body = collector.finish().unwrap();
            body.attach_admission(reservation);
            assert_eq!(body.received_len(), 131072);
            assert_eq!(body.capacity(), 0);
            assert!(budget.reserve(1).await.is_err());
            let replay = body.php_upload.take().unwrap();
            assert!(replay.belongs_to(&owner));
            assert!(!replay.belongs_to(&Arc::new(Semaphore::new(1))));
            assert_eq!(replay.into_replay(true).unwrap().len(), 131072);
            drop(body);
            assert!(budget.reserve(131072).await.is_ok());
        }
    }

    #[tokio::test]
    async fn php_upload_unavailable_disk_never_silently_buffers_above_threshold() {
        let temp = tempfile::TempDir::new_in(fluxheim_common::test_support::test_root()).unwrap();
        let file = temp.path().join("regular");
        std::fs::write(&file, b"preserve").unwrap();
        let config = PhpConfig {
            request_body_spool_threshold_bytes: Some(ByteSize::from_bytes(2)),
            request_body_spool_dir: Some(file.clone()),
            ..Default::default()
        };
        let owner = Arc::new(Semaphore::new(1));
        for (size, expected) in [(2, None), (3, Some("unavailable")), (4, Some("limit"))] {
            let plan = NativePhpUploadPlan::new(&config, &owner, Some(3))
                .unwrap()
                .for_client(Some("192.0.2.182".parse().unwrap()));
            let mut collector = BodyCollector::new(100, None, Some(plan));
            let mut reservation = NativeRequestBodyBudget::new(1024).reservation();
            let result = collector.append(&b"data"[..size], &mut reservation).await;
            match expected {
                None => {
                    result.unwrap();
                    assert_eq!(&*collector.finish().unwrap(), b"da");
                }
                Some("limit") => assert!(matches!(result, Err(CollectError::TooLarge))),
                _ => assert!(matches!(result, Err(CollectError::Unavailable))),
            }
            assert_eq!(std::fs::read(&file).unwrap(), b"preserve");
        }
    }
}
