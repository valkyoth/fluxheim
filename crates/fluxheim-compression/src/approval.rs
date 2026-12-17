use crate::cache_control_directive_blocks_compression;

/// Callers must also flag application-specific secrets and reflection that
/// cannot be inferred from standard HTTP fields. No body sniffing is done.
pub struct CompressionContext<'a> {
    pub request_headers: &'a [(String, String)],
    pub authenticated_request: bool,
    pub contains_secret: bool,
    pub reflects_untrusted_input: bool,
    pub static_file: bool,
}

/// Return the headers and body of the same finalized representation.
pub trait FinalizedResponse {
    fn compression_parts(&self) -> (&[(String, String)], &[u8]);
}

/// The worker owns the entire checked response. There is no separate permission
/// to transfer and no way to supply another body at encoding time.
///
/// ```compile_fail
/// use fluxheim_compression::ResponseCompressionEncoder;
/// ```
///
/// ```compile_fail
/// use fluxheim_compression::approve_compression;
/// ```
pub struct ResponseCompression<R> {
    response: R,
    static_file: bool,
}

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
pub enum CompressionCodec {
    #[cfg(feature = "gzip")]
    Gzip(u32),
    #[cfg(feature = "brotli")]
    Brotli(u32),
    #[cfg(feature = "zstd")]
    Zstd(i32),
}

fn sensitive(name: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-csrf-token",
        "x-xsrf-token",
        "x-auth-token",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

pub fn response_blocks_compression(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        sensitive(name)
            || name.eq_ignore_ascii_case("set-cookie")
            || name.eq_ignore_ascii_case("authentication-info")
            || name.eq_ignore_ascii_case("proxy-authentication-info")
            || (name.eq_ignore_ascii_case("vary") && value.split(',').any(|v| sensitive(v.trim())))
            || (name.eq_ignore_ascii_case("cache-control")
                && value
                    .split(',')
                    .any(cache_control_directive_blocks_compression))
    })
}

fn request_blocks_compression(context: &CompressionContext<'_>) -> bool {
    context.authenticated_request
        || context.contains_secret
        || context.reflects_untrusted_input
        || context.request_headers.iter().any(|(name, value)| {
            sensitive(name)
                || (name.eq_ignore_ascii_case("cache-control")
                    && value
                        .split(',')
                        .any(cache_control_directive_blocks_compression))
        })
}

fn eligible(headers: &[(String, String)], static_file: bool) -> bool {
    if response_blocks_compression(headers) {
        return false;
    }
    // A quoted extension argument containing ",public," is not an opt-in.
    // Conservatively require a bare public directive on an unquoted line.
    static_file
        || headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("cache-control")
                && !value.contains('"')
                && value
                    .split(',')
                    .any(|directive| directive.trim().eq_ignore_ascii_case("public"))
        })
}

impl<R: FinalizedResponse> ResponseCompression<R> {
    /// Return the original response on refusal, before scheduling any codec work.
    /// No request headers are copied into the worker.
    pub fn prepare(context: CompressionContext<'_>, response: R) -> Result<Self, R> {
        let pending = Self {
            response,
            static_file: context.static_file,
        };
        if request_blocks_compression(&context)
            || !eligible(pending.response.compression_parts().0, pending.static_file)
        {
            return Err(pending.response);
        }
        Ok(pending)
    }

    pub fn into_response(self) -> R {
        self.response
    }

    /// Consume the job, returning the original response even on codec failure.
    #[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
    pub fn encode(
        self,
        codec: CompressionCodec,
        max_input: usize,
        max_output: usize,
    ) -> (R, fluxheim_common::FluxResult<(&'static str, bytes::Bytes)>) {
        let result = self.encode_checked(codec, max_input, max_output);
        (self.response, result)
    }

    #[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
    fn encode_checked(
        &self,
        codec: CompressionCodec,
        max_input: usize,
        max_output: usize,
    ) -> fluxheim_common::FluxResult<(&'static str, bytes::Bytes)> {
        use super::ResponseCompressionEncoder as Encoder;

        // Check the exact view read by the codec, even for implementations
        // with interior mutability. Don't accept a second input buffer.
        let (headers, body) = self.response.compression_parts();
        if !eligible(headers, self.static_file) {
            return Err(fluxheim_common::FluxError::InvalidInput(
                "compression policy changed",
            ));
        }
        let mut encoder = match codec {
            #[cfg(feature = "gzip")]
            CompressionCodec::Gzip(level) => Encoder::gzip(level, max_input, max_output),
            #[cfg(feature = "brotli")]
            CompressionCodec::Brotli(quality) => Encoder::brotli(quality, max_input, max_output),
            #[cfg(feature = "zstd")]
            CompressionCodec::Zstd(level) => Encoder::zstd(level, max_input, max_output)?,
        };
        Ok((encoder.encoding, encoder.encode_chunk(Some(body), true)?))
    }
}
