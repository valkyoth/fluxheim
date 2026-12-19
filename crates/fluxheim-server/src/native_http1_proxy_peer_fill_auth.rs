use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use sanitization::SecretVec;
use sanitization::ct::ConstantTimeEq;

use crate::native_http1_proxy_peer_context as peer_context;
use crate::{NativeHttp1Request, NativeHttp1Response};
use fluxheim_config::CacheConfig;

pub(crate) const NATIVE_PEER_FILL_NONCE_HEADER: &str = "x-fluxheim-peer-fill-nonce";
pub(crate) const NATIVE_PEER_FILL_REQUEST_SIGNATURE_HEADER: &str =
    "x-fluxheim-peer-fill-request-signature";
pub(crate) const NATIVE_PEER_FILL_RESPONSE_SIGNATURE_HEADER: &str =
    "x-fluxheim-peer-fill-response-signature";
const NATIVE_PEER_FILL_AUTH_MIN_BYTES: usize = 32;
const NATIVE_PEER_FILL_AUTH_MAX_BYTES: usize = 4096;

#[derive(Clone)]
pub(crate) struct NativePeerFillAuth {
    pub(crate) secret: Arc<SecretVec>,
}

impl std::fmt::Debug for NativePeerFillAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativePeerFillAuth")
            .field("secret", &"<redacted>")
            .finish()
    }
}

pub(crate) fn native_peer_fill_auth_from_config(
    cache: &CacheConfig,
) -> std::io::Result<Option<Arc<NativePeerFillAuth>>> {
    let Some(path) = cache.peer_fill.shared_secret_file.as_deref() else {
        return Ok(None);
    };
    let secret = read_native_peer_fill_shared_secret_file(path)?;
    Ok(Some(Arc::new(NativePeerFillAuth { secret })))
}

fn read_native_peer_fill_shared_secret_file(path: &Path) -> std::io::Result<Arc<SecretVec>> {
    let mut file = fluxheim_config::fs_trust::open_confidential_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "peer-fill shared secret file must be a regular file",
        ));
    }
    if metadata.len() > NATIVE_PEER_FILL_AUTH_MAX_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "peer-fill shared secret file exceeds 4096 bytes",
        ));
    }
    let mut secret = sanitization::wipe::WipeOnDrop::new(Vec::with_capacity(
        NATIVE_PEER_FILL_AUTH_MAX_BYTES + 1,
    ));
    secret.with_secret_mut(|buf| {
        file.by_ref()
            .take((NATIVE_PEER_FILL_AUTH_MAX_BYTES + 1) as u64)
            .read_to_end(buf)?;
        if buf.len() > NATIVE_PEER_FILL_AUTH_MAX_BYTES {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        if buf.len() < NATIVE_PEER_FILL_AUTH_MIN_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "peer-fill shared secret must be at least 32 bytes",
            ));
        }
        Ok(Arc::new(SecretVec::from_vec(std::mem::take(buf))))
    })
}

fn epoch_seconds() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

// Consume once at ingress, never when checking the signature to sign a reply.
// Keep the replay window across configuration reloads without retaining keys.
pub(crate) fn admit_peer_request(auth: &NativePeerFillAuth, request: &NativeHttp1Request) -> bool {
    static SEEN: std::sync::Mutex<std::collections::BTreeSet<(u64, String)>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let Some(nonce) = native_request_single_header_value(request, NATIVE_PEER_FILL_NONCE_HEADER)
    else {
        return false;
    };
    let Some((timestamp, random)) = nonce.split_once('.') else {
        return false;
    };
    let (Ok(timestamp), Some(now)) = (timestamp.parse::<u64>(), epoch_seconds()) else {
        return false;
    };
    if random.len() != 22
        || timestamp.abs_diff(now) > 30
        || !native_peer_fill_request_signature_matches(auth, request)
    {
        return false;
    }
    let Ok(mut seen) = SEEN.lock() else {
        return false;
    };
    for _ in 0..64 {
        if !seen
            .first()
            .is_some_and(|(stamp, _)| now.saturating_sub(*stamp) > 30)
        {
            break;
        }
        seen.pop_first();
    }
    seen.len() < 65536 && seen.insert((timestamp, random.to_owned()))
}

pub(crate) fn native_peer_fill_nonce() -> String {
    let mut nonce = [0_u8; 16];
    if let Err(error) = getrandom::fill(&mut nonce) {
        log::error!(
            target: "fluxheim::security",
            "native peer-fill nonce generation failed: {error}; aborting"
        );
        fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::PeerFillEntropyFailed);
    }
    format!(
        "{}.{}",
        epoch_seconds().unwrap_or_default(),
        base64_ng::URL_SAFE_NO_PAD.encode_string_infallible(&nonce)
    )
}

pub(crate) fn native_peer_fill_request_signature(
    auth: &NativePeerFillAuth,
    target: &str,
    headers: &[(String, String)],
    nonce: &str,
) -> String {
    let Some(variant) = peer_context::canonical_context(headers) else {
        return String::new();
    };
    let mut context = native_peer_fill_hmac_context(auth, b"fluxheim-peer-fill-request-v2");
    native_peer_fill_hmac_field(&mut context, b"GET");
    native_peer_fill_hmac_field(&mut context, target.as_bytes());
    native_peer_fill_hmac_field(&mut context, &variant);
    native_peer_fill_hmac_field(&mut context, nonce.as_bytes());
    native_peer_fill_hmac_hex(context.sign().as_ref())
}

pub(crate) fn native_peer_fill_request_signature_matches(
    auth: &NativePeerFillAuth,
    request: &NativeHttp1Request,
) -> bool {
    let Some(nonce) = native_request_single_header_value(request, NATIVE_PEER_FILL_NONCE_HEADER)
    else {
        return false;
    };
    let Some(candidate) =
        native_request_single_header_value(request, NATIVE_PEER_FILL_REQUEST_SIGNATURE_HEADER)
    else {
        return false;
    };
    let Some(variant) = peer_context::canonical_context(&request.headers) else {
        return false;
    };
    let mut context = native_peer_fill_hmac_context(auth, b"fluxheim-peer-fill-request-v2");
    native_peer_fill_hmac_field(&mut context, request.method.as_bytes());
    native_peer_fill_hmac_field(&mut context, request.target.as_bytes());
    native_peer_fill_hmac_field(&mut context, &variant);
    native_peer_fill_hmac_field(&mut context, nonce.as_bytes());
    native_peer_fill_signature_matches(
        candidate,
        &native_peer_fill_hmac_hex(context.sign().as_ref()),
    )
}

pub(crate) fn native_peer_fill_sign_response(
    auth: &NativePeerFillAuth,
    request: &NativeHttp1Request,
    response: &mut NativeHttp1Response,
) {
    if !native_peer_fill_request_signature_matches(auth, request) {
        return;
    }
    let Some(nonce) = native_request_single_header_value(request, NATIVE_PEER_FILL_NONCE_HEADER)
    else {
        return;
    };
    response.remove_header(NATIVE_PEER_FILL_NONCE_HEADER);
    response.remove_header(NATIVE_PEER_FILL_RESPONSE_SIGNATURE_HEADER);
    let signature = native_peer_fill_response_signature(auth, request, response, nonce);
    response.push_header(NATIVE_PEER_FILL_NONCE_HEADER, nonce.to_owned());
    response.push_header(NATIVE_PEER_FILL_RESPONSE_SIGNATURE_HEADER, signature);
}

pub(crate) fn native_peer_fill_response_signature_matches(
    auth: &NativePeerFillAuth,
    request: &NativeHttp1Request,
    response: &NativeHttp1Response,
) -> bool {
    if peer_context::canonical_context(&request.headers).is_none() {
        return false;
    }
    let Some(request_nonce) =
        native_request_single_header_value(request, NATIVE_PEER_FILL_NONCE_HEADER)
    else {
        return false;
    };
    let Some(response_nonce) =
        native_response_single_header_value(response, NATIVE_PEER_FILL_NONCE_HEADER)
    else {
        return false;
    };
    if request_nonce != response_nonce {
        return false;
    }
    let Some(candidate) =
        native_response_single_header_value(response, NATIVE_PEER_FILL_RESPONSE_SIGNATURE_HEADER)
    else {
        return false;
    };
    native_peer_fill_signature_matches(
        candidate,
        &native_peer_fill_response_signature(auth, request, response, request_nonce),
    )
}

fn native_peer_fill_response_signature(
    auth: &NativePeerFillAuth,
    request: &NativeHttp1Request,
    response: &NativeHttp1Response,
    nonce: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let mut body_hash = Sha256::new();
    body_hash.update(response.body());
    let body_digest = body_hash.finalize();

    let mut context = native_peer_fill_hmac_context(auth, b"fluxheim-peer-fill-response-v2");
    native_peer_fill_hmac_field(&mut context, request.method.as_bytes());
    native_peer_fill_hmac_field(&mut context, request.target.as_bytes());
    let variant = peer_context::canonical_context(&request.headers).unwrap_or_default();
    native_peer_fill_hmac_field(&mut context, &variant);
    native_peer_fill_hmac_field(&mut context, nonce.as_bytes());
    native_peer_fill_hmac_field(&mut context, response.status().to_string().as_bytes());
    for (name, value) in native_peer_fill_canonical_response_headers(response) {
        native_peer_fill_hmac_field(&mut context, name.as_bytes());
        native_peer_fill_hmac_field(&mut context, value.as_bytes());
    }
    native_peer_fill_hmac_field(&mut context, &body_digest);
    native_peer_fill_hmac_hex(context.sign().as_ref())
}

fn native_peer_fill_canonical_response_headers(
    response: &NativeHttp1Response,
) -> Vec<(String, String)> {
    let mut headers = response
        .headers()
        .iter()
        .filter(|(name, _)| {
            !name.eq_ignore_ascii_case(NATIVE_PEER_FILL_NONCE_HEADER)
                && !name.eq_ignore_ascii_case(NATIVE_PEER_FILL_RESPONSE_SIGNATURE_HEADER)
                // The writer generates these fields. Body hashing binds its
                // length; the envelope carries the authenticated cache date.
                && !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("connection")
                && !name.eq_ignore_ascii_case("date")
        })
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect::<Vec<_>>();
    headers.sort();
    headers
}

fn native_peer_fill_hmac_context(
    auth: &NativePeerFillAuth,
    label: &'static [u8],
) -> ring::hmac::Context {
    auth.secret.with_secret(|secret| {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
        let mut context = ring::hmac::Context::with_key(&key);
        native_peer_fill_hmac_field(&mut context, label);
        context
    })
}

fn native_peer_fill_hmac_field(context: &mut ring::hmac::Context, bytes: &[u8]) {
    context.update(&(bytes.len() as u64).to_be_bytes());
    context.update(bytes);
}

fn native_peer_fill_hmac_hex(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut value, "{byte:02x}");
    }
    value
}

fn native_peer_fill_signature_matches(candidate: &str, expected: &str) -> bool {
    candidate
        .trim()
        .as_bytes()
        .ct_eq(expected.as_bytes())
        .declassify("native peer-fill HMAC match result is public")
}

fn native_request_single_header_value<'a>(
    request: &'a NativeHttp1Request,
    name: &str,
) -> Option<&'a str> {
    let mut values = request
        .headers
        .iter()
        .filter_map(|(header_name, value)| header_name.eq_ignore_ascii_case(name).then_some(value));
    let first = values.next()?;
    values.next().is_none().then_some(first.trim())
}

pub(crate) fn native_response_single_header_value<'a>(
    response: &'a NativeHttp1Response,
    name: &str,
) -> Option<&'a str> {
    let mut values = response
        .headers()
        .iter()
        .filter_map(|(header_name, value)| header_name.eq_ignore_ascii_case(name).then_some(value));
    let first = values.next()?;
    values.next().is_none().then_some(first.trim())
}

pub(crate) fn native_peer_fill_response_without_cache_status(
    mut response: NativeHttp1Response,
    cache: &CacheConfig,
) -> NativeHttp1Response {
    let date =
        native_response_single_header_value(&response, peer_context::DATE).map(str::to_owned);
    response.remove_header("date");
    if let Some(date) = date {
        response.push_header("date", date);
    }
    response.remove_header(peer_context::DATE);
    response.remove_header(NATIVE_PEER_FILL_NONCE_HEADER);
    response.remove_header(NATIVE_PEER_FILL_RESPONSE_SIGNATURE_HEADER);
    response.remove_header(peer_context::VERSION);
    response.remove_header(peer_context::VARIANTS);
    response.remove_header(peer_context::CONTEXT);
    if let Some(header) = cache.status_header.as_deref() {
        response.remove_header(header);
    }
    if let Some(header) = cache.status_reason_header.as_deref() {
        response.remove_header(header);
    }
    response
}
