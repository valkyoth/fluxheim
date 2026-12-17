use fluxheim_compression::{
    CompressionApproval, CompressionContext, ResponseCompressionEncoder, approve_compression,
    content_encoding_value_is_active, content_type_is_compressible,
    input_length_within_compression_bounds, response_blocks_compression,
};

use crate::{NativeHttp1Request, NativeHttp1Response};

// Functional tests must not compete with the deliberate saturation tests.
#[cfg(all(test, feature = "compression-gzip"))]
pub(crate) static FIXTURES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

#[path = "native_compression_work.rs"]
mod work;

#[cfg(all(test, feature = "compression-gzip"))]
#[path = "native_compression_contract_tests.rs"]
mod contract_tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    StaticFile,
    Application,
    AuthorizedApplication,
}

impl Source {
    pub(crate) fn proxy(_proxy: &crate::NativeHttp1Proxy) -> Self {
        #[cfg(feature = "auth-request")]
        if _proxy.auth_request.is_some() {
            return Self::AuthorizedApplication;
        }
        Self::Application
    }

    pub(crate) fn route(action: &crate::native_http1_route_action::NativeHttp1RouteAction) -> Self {
        if action.is_static_web() {
            Self::StaticFile
        } else {
            action.proxy().map_or(Self::Application, Self::proxy)
        }
    }
}

pub(crate) async fn apply_native_response_compression(
    request: &NativeHttp1Request,
    response: &mut NativeHttp1Response,
    config: &fluxheim_config::CompressionConfig,
    source: Source,
) {
    let Some(policy) = request.encoding_preferences() else {
        return;
    };
    if representation_can_vary(request, response, config) {
        response.vary_on_encoding();
        if let Some(encoding) = selected_route_compression(request, response, config, &policy)
            && let Some(approval) = compression_approval(request, response, source)
        {
            work::compress(response, encoding, config, approval).await;
        }
    }
    response.enforce_content_coding(&policy);
}

// A shared cache must know how to select the representation even on the
// very first identity response, a validator refresh, or an encoder failure.
fn representation_can_vary(
    request: &NativeHttp1Request,
    response: &NativeHttp1Response,
    config: &fluxheim_config::CompressionConfig,
) -> bool {
    if !config.enabled
        || !(cfg!(feature = "compression-gzip") && config.gzip
            || cfg!(feature = "compression-brotli") && config.brotli
            || cfg!(feature = "compression-zstd") && config.zstd)
        || !matches!(request.method.as_str(), "GET" | "HEAD")
        || !matches!(response.status(), 200 | 206 | 304)
        || response.trailers.is_some()
        || response_blocks_compression(response.headers())
    {
        return false;
    }
    // A HEAD/304 or a partial response may omit information about the
    // complete representation. Do not infer ineligibility from an empty body.
    if request.method == "HEAD" || response.status() != 200 {
        return !response_has_header(response, "content-type")
            || response_content_type_is_compressible(response);
    }
    !response_has_content_encoding(response)
        && !response_has_header(response, "content-range")
        && response_content_type_is_compressible(response)
        && response_content_length_in_compression_bounds(response, config)
        && input_length_within_compression_bounds(
            response.body().len() as u64,
            config.min_bytes.as_u64(),
            config.max_input_bytes.as_u64(),
        )
}

fn compression_approval(
    request: &NativeHttp1Request,
    response: &NativeHttp1Response,
    source: Source,
) -> Option<CompressionApproval> {
    let static_file = source == Source::StaticFile;
    // A TLS session alone is not client authentication. Only certificate
    // metadata indicates that the peer presented an identity.
    let client_cert = request.tls_identity.as_ref().is_some_and(|identity| {
        identity.cert_sha256.is_some()
            || identity.serial_number.is_some()
            || identity.organization.is_some()
    });
    let has_payload = request.body.has_payload()
        || request.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                || (name.eq_ignore_ascii_case("content-length") && value.trim() != "0")
        });
    approve_compression(CompressionContext {
        request_headers: &request.headers,
        response_headers: response.headers(),
        authenticated_request: client_cert || source == Source::AuthorizedApplication,
        contains_secret: !request.trailers.is_empty(),
        reflects_untrusted_input: !static_file && (request.target.contains('?') || has_payload),
        static_file,
    })
}

fn selected_route_compression(
    request: &NativeHttp1Request,
    response: &NativeHttp1Response,
    config: &fluxheim_config::CompressionConfig,
    policy: &fluxheim_protocol::AcceptEncoding,
) -> Option<&'static str> {
    if request.method != "GET" || response.status() != 200 {
        return None;
    }

    // max_by_key takes the last equal match: prefer br, then zstd, then gzip.
    [
        ("gzip", cfg!(feature = "compression-gzip") && config.gzip),
        ("zstd", cfg!(feature = "compression-zstd") && config.zstd),
        ("br", cfg!(feature = "compression-brotli") && config.brotli),
    ]
    .into_iter()
    .filter(|(_, enabled)| *enabled)
    .filter_map(|(name, _)| Some((name, policy.quality(name)?)))
    .max_by_key(|(_, q)| *q)
    .filter(|(_, q)| *q >= policy.identity_quality().unwrap_or_default())
    .map(|(name, _)| name)
}

fn route_compression_encoder(
    encoding: &str,
    config: &fluxheim_config::CompressionConfig,
    approval: CompressionApproval,
) -> Option<ResponseCompressionEncoder> {
    let max_input = usize::try_from(config.max_input_bytes.as_u64()).ok()?;
    match encoding {
        #[cfg(feature = "compression-brotli")]
        "br" => Some(ResponseCompressionEncoder::brotli(
            approval,
            config.brotli_quality,
            max_input,
            compression_max_output_bytes(config),
        )),
        #[cfg(feature = "compression-zstd")]
        "zstd" => ResponseCompressionEncoder::zstd(
            approval,
            config.zstd_level,
            max_input,
            compression_max_output_bytes(config),
        )
        .ok(),
        #[cfg(feature = "compression-gzip")]
        "gzip" => Some(ResponseCompressionEncoder::gzip(
            approval,
            config.gzip_level,
            max_input,
            compression_max_output_bytes(config),
        )),
        _ => None,
    }
}

fn compression_max_output_bytes(config: &fluxheim_config::CompressionConfig) -> usize {
    usize::try_from(config.max_output_bytes.as_u64()).unwrap_or(usize::MAX)
}

fn response_has_content_encoding(response: &NativeHttp1Response) -> bool {
    response
        .headers()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .any(|(_, value)| content_encoding_value_is_active(value))
}

fn response_has_header(response: &NativeHttp1Response, name: &str) -> bool {
    response
        .headers()
        .iter()
        .any(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
}

fn response_content_type_is_compressible(response: &NativeHttp1Response) -> bool {
    response
        .headers()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .is_some_and(|(_, value)| content_type_is_compressible(value))
}

fn response_content_length_in_compression_bounds(
    response: &NativeHttp1Response,
    config: &fluxheim_config::CompressionConfig,
) -> bool {
    let length = response
        .content_length()
        .unwrap_or_else(|| response.body().len() as u64);
    input_length_within_compression_bounds(
        length,
        config.min_bytes.as_u64(),
        config.max_input_bytes.as_u64(),
    )
}
