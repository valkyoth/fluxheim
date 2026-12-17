use std::sync::{Arc, OnceLock};

use fluxheim_config::CompressionConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::NativeHttp1Response;
use crate::blocking_work::{
    NativeBlockingWorkClass, NativeRequestBlockingWorkPermit, try_acquire_request_blocking_work,
};

use super::{compression_max_output_bytes, route_compression_encoder};

const MIB: usize = 1024 * 1024;
const UNIT: usize = 64 * 1024;
const BUDGET: usize = 512 * MIB;
static BYTES: OnceLock<Arc<Semaphore>> = OnceLock::new();

struct Job {
    _worker: NativeRequestBlockingWorkPermit,
    charge: OwnedSemaphorePermit,
}

impl Job {
    fn admit(
        budget: &Arc<Semaphore>,
        input_capacity: usize,
        encoding: &str,
        config: &CompressionConfig,
    ) -> Option<Self> {
        // Scheduling weights, not measurements of allocator or codec RSS.
        // Leave headroom for output growth while the input is still live.
        let workspace = match encoding {
            "br" if config.brotli_quality >= 10 => 192 * MIB,
            "zstd" if config.zstd_level >= 17 => 192 * MIB,
            "br" | "zstd" => 64 * MIB,
            "gzip" => 4 * MIB,
            _ => return None,
        };
        let output = compression_max_output_bytes(config).checked_mul(2)?;
        let bytes = input_capacity.checked_add(workspace)?.checked_add(output)?;
        let units = u32::try_from(bytes.div_ceil(UNIT)).ok()?;
        let worker =
            try_acquire_request_blocking_work(NativeBlockingWorkClass::Compression).ok()?;
        let charge = budget.clone().try_acquire_many_owned(units).ok()?;
        Some(Self {
            _worker: worker,
            charge,
        })
    }

    async fn run(
        self,
        response: &mut NativeHttp1Response,
        encode: impl FnOnce(&[u8]) -> Option<(&'static str, Vec<u8>)> + Send + 'static,
    ) {
        // Move rather than copy the retained input. Dropping JoinSet aborts
        // queued work; a running codec owns both permits until it returns.
        let failed = NativeHttp1Response::new(503, "Service Unavailable", b"")
            .with_header("cache-control", "private, no-store")
            .with_retry_after_secs(1);
        let mut original = std::mem::replace(response, failed);
        let mut work = tokio::task::JoinSet::new();
        work.spawn_blocking(move || {
            let mut job = self;
            if let Some((coding, bytes)) = encode(original.body()) {
                let units = bytes.capacity().div_ceil(UNIT).max(1);
                let Some(output) = job.charge.split(units) else {
                    return original;
                };
                for name in [
                    "content-encoding",
                    "content-length",
                    "etag",
                    "content-digest",
                    "repr-digest",
                ] {
                    original.remove_header(name);
                }
                original.push_header("content-encoding", coding);
                original.replace_body(bytes);
                // Transfer just the encoded buffer's charge through the final
                // downstream write. The original static buffer is now gone.
                original = original.with_retention(output.into());
            }
            original
        });
        if let Some(Ok(completed)) = work.join_next().await {
            *response = completed;
        }
    }
}

pub(super) async fn compress(
    response: &mut NativeHttp1Response,
    encoding: &'static str,
    config: &CompressionConfig,
    approval: fluxheim_compression::CompressionApproval,
) {
    let budget = BYTES.get_or_init(|| Arc::new(Semaphore::new(BUDGET / UNIT)));
    let Some(job) = Job::admit(budget, response.body_capacity(), encoding, config) else {
        return;
    };
    let config = config.clone();
    job.run(response, move |body| {
        let mut encoder = route_compression_encoder(encoding, &config, approval)?;
        match encoder.encode_chunk(Some(body), true) {
            Ok(encoded) => Some((encoder.encoding, encoded.into())),
            Err(error) => {
                log::debug!(target: "fluxheim::native", "native route response compression skipped: {error}");
                None
            }
        }
    }).await;
    #[cfg(feature = "otel-otlp")]
    if response
        .headers()
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("content-encoding") && value == encoding)
    {
        crate::native_request_telemetry::fields::compressed(encoding);
    }
}

#[cfg(all(test, feature = "compression-gzip"))]
#[path = "native_compression_work_tests.rs"]
mod tests;
