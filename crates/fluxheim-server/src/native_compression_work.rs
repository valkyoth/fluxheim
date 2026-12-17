use std::sync::{Arc, OnceLock};

use fluxheim_compression::{CompressionContext, FinalizedResponse, ResponseCompression};
use fluxheim_config::CompressionConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::NativeHttp1Response;
use crate::blocking_work::{
    NativeBlockingWorkClass, NativeRequestBlockingWorkPermit, try_acquire_request_blocking_work,
};

use super::{compression_max_output_bytes, route_codec};

impl FinalizedResponse for NativeHttp1Response {
    fn compression_parts(&self) -> (&[(String, String)], &[u8]) {
        (self.headers(), self.body())
    }
}

const MIB: usize = 1024 * 1024;
const UNIT: usize = 64 * 1024;
const BUDGET: usize = 512 * MIB;
static BYTES: OnceLock<Arc<Semaphore>> = OnceLock::new();

type JobResult = (NativeHttp1Response, Option<(&'static str, Vec<u8>)>);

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
        context: CompressionContext<'_>,
        encode: impl FnOnce(ResponseCompression<NativeHttp1Response>) -> JobResult + Send + 'static,
    ) {
        // Move rather than copy the retained input. Dropping JoinSet aborts
        // queued work; a running codec owns both permits until it returns.
        let failed = NativeHttp1Response::new(503, "Service Unavailable", b"")
            .with_header("cache-control", "private, no-store")
            .with_retry_after_secs(1);
        let pending =
            match ResponseCompression::prepare(context, std::mem::replace(response, failed)) {
                Ok(pending) => pending,
                Err(original) => {
                    *response = original;
                    return;
                }
            };
        let mut work = tokio::task::JoinSet::new();
        work.spawn_blocking(move || {
            let mut job = self;
            let (mut original, encoded) = encode(pending);
            if let Some((coding, bytes)) = encoded {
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
    context: CompressionContext<'_>,
) {
    let (Some(codec), Ok(max_input)) = (
        route_codec(encoding, config),
        usize::try_from(config.max_input_bytes.as_u64()),
    ) else {
        return;
    };
    let max_output = compression_max_output_bytes(config);
    let budget = BYTES.get_or_init(|| Arc::new(Semaphore::new(BUDGET / UNIT)));
    let Some(job) = Job::admit(budget, response.body_capacity(), encoding, config) else {
        return;
    };
    job.run(response, context, move |pending| {
        let (original, result) = pending.encode(codec, max_input, max_output);
        match result {
            Ok((coding, encoded)) => (original, Some((coding, encoded.into()))),
            Err(error) => {
                log::debug!(target: "fluxheim::native", "native route response compression skipped: {error}");
                (original, None)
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
