use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use sanitization::{SecretVec, SecureSanitize};

use fluxheim_config::{LoadBalanceManagedCookieSameSite, LoadBalancePersistenceConfig};

use super::persistence::LoadBalancerRequestView;
use super::persistence_request::cookie_key;

// Only the nonce is public. Authenticate the cookie name as associated data.
const NONCE_BYTES: usize = 12;
const PAYLOAD_BYTES: usize = 8 + 8;
const TOKEN_BYTES: usize = NONCE_BYTES + PAYLOAD_BYTES + 16;
const KEY_ROTATION: Duration = Duration::from_secs(86_400);

impl std::fmt::Debug for ManagedAffinityCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagedAffinityCookie([redacted])")
    }
}

impl Drop for ManagedAffinityCookie {
    fn drop(&mut self) {
        self.header_value.secure_sanitize();
    }
}

#[derive(Clone)]
pub struct ManagedAffinityCookie {
    pub header_value: String,
}

pub(super) struct ManagedCookieConfig {
    started: Instant,
    ttl: Duration,
    keys: Mutex<CookieKeys>,
    pub(super) name: String,
    domain: Option<String>,
    path: String,
    secure: bool,
    http_only: bool,
    same_site: LoadBalanceManagedCookieSameSite,
    max_age_secs: u64,
}

impl ManagedCookieConfig {
    pub(super) fn from_config(config: &LoadBalancePersistenceConfig) -> Self {
        Self {
            started: Instant::now(),
            ttl: Duration::from_secs(
                config.ttl_secs.min(
                    config
                        .managed_cookie_max_age_secs
                        .unwrap_or(config.ttl_secs),
                ),
            ),
            keys: Mutex::new(CookieKeys::new(Instant::now())),
            name: config.cookie.clone().unwrap_or_default(),
            domain: config.managed_cookie_domain.clone(),
            path: config
                .managed_cookie_path
                .clone()
                .unwrap_or_else(|| "/".to_owned()),
            secure: config.managed_cookie_secure,
            http_only: config.managed_cookie_http_only,
            same_site: config.managed_cookie_same_site,
            max_age_secs: config
                .managed_cookie_max_age_secs
                .unwrap_or(config.ttl_secs),
        }
    }

    pub(super) fn clear(&self) {
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = CookieKeys::new(Instant::now());
    }

    pub(super) fn issue(&self, backend: u64) -> Option<ManagedAffinityCookie> {
        let now = Instant::now();
        let deadline = u64::try_from(
            now.duration_since(self.started)
                .checked_add(self.ttl)?
                .as_millis(),
        )
        .ok()?;
        let (key, nonce) = self
            .keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_seal(now)?;
        let mut data = SecretVec::from_fn(TOKEN_BYTES, |_| 0);
        data.with_secret_mut(|buf| {
            let (prefix, rest) = buf.split_at_mut(NONCE_BYTES);
            prefix.copy_from_slice(&nonce);
            let (payload, tag) = rest.split_at_mut(PAYLOAD_BYTES);
            payload[..8].copy_from_slice(&backend.to_le_bytes());
            payload[8..].copy_from_slice(&deadline.to_le_bytes());
            let auth = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(self.name.as_bytes()),
                    payload,
                )
                .ok()?;
            tag.copy_from_slice(auth.as_ref());
            let mut token = base64_ng::URL_SAFE_NO_PAD.encode_string(buf).ok()?;
            let header_value = self.header_value(&token);
            token.secure_sanitize();
            Some(ManagedAffinityCookie { header_value })
        })
    }

    pub(super) fn backend(&self, request: &impl LoadBalancerRequestView) -> Option<u64> {
        self.backend_at(request, Instant::now())
    }

    fn backend_at(&self, request: &impl LoadBalancerRequestView, now: Instant) -> Option<u64> {
        let encoded = SecretVec::from_vec(cookie_key(request, &self.name)?);
        if encoded.with_secret(|buf| buf.len()) != (TOKEN_BYTES * 8).div_ceil(6) {
            return None;
        }
        let token = SecretVec::from_vec(
            encoded
                .with_secret(|data| base64_ng::URL_SAFE_NO_PAD.decode_vec(data))
                .ok()?,
        );
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify_keys(now);
        token.with_secret(|bytes| {
            if bytes.len() != TOKEN_BYTES {
                return None;
            }
            let (nonce, encrypted) = bytes.split_at(NONCE_BYTES);
            let nonce: [u8; NONCE_BYTES] = nonce.try_into().ok()?;
            keys.into_iter().flatten().find_map(|key| {
                // A failed open can modify the buffer. Retry only the original ciphertext.
                SecretVec::from_slice(encrypted).with_secret_mut(|buf| {
                    let plain = key
                        .open_in_place(
                            Nonce::assume_unique_for_key(nonce),
                            Aad::from(self.name.as_bytes()),
                            buf,
                        )
                        .ok()?;
                    let deadline = u64::from_le_bytes(plain[8..].try_into().ok()?);
                    if now.duration_since(self.started).as_millis() >= u128::from(deadline) {
                        return None;
                    }
                    Some(u64::from_le_bytes(plain[..8].try_into().ok()?))
                })
            })
        })
    }

    fn header_value(&self, value: &str) -> String {
        let mut header = format!("{}={}; Path={}", self.name, value, self.path);
        if let Some(domain) = &self.domain {
            header.push_str("; Domain=");
            header.push_str(domain);
        }
        header.push_str("; Max-Age=");
        header.push_str(&self.max_age_secs.to_string());
        if self.http_only {
            header.push_str("; HttpOnly");
        }
        if self.secure {
            header.push_str("; Secure");
        }
        header.push_str("; SameSite=");
        header.push_str(self.same_site.as_str());
        header
    }
}

struct CookieKeys {
    current: Arc<LessSafeKey>,
    previous: Option<Arc<LessSafeKey>>,
    created_at: Instant,
    next_nonce: u128,
}

impl CookieKeys {
    fn new(now: Instant) -> Self {
        let mut material = SecretVec::from_fn(32 + NONCE_BYTES, |_| 0);
        if material.with_secret_mut(getrandom::fill).is_err() {
            fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::CookieKeyEntropyFailed);
        }
        material.with_secret(|bytes| {
            let (raw, seed) = bytes.split_at(32);
            let key = UnboundKey::new(&AES_256_GCM, raw).unwrap_or_else(|_| {
                fluxheim_common::fatal::abort(
                    fluxheim_common::fatal::Reason::CookieKeyEntropyFailed,
                )
            });
            let mut initial = [0; 16];
            initial[..NONCE_BYTES].copy_from_slice(seed);
            Self {
                current: Arc::new(LessSafeKey::new(key)),
                previous: None,
                created_at: now,
                next_nonce: u128::from_le_bytes(initial),
            }
        })
    }

    fn rotate_if_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.created_at) >= KEY_ROTATION {
            let old = std::mem::replace(self, Self::new(now));
            self.previous = Some(old.current);
        }
    }

    fn next_seal(&mut self, now: Instant) -> Option<(Arc<LessSafeKey>, [u8; NONCE_BYTES])> {
        self.rotate_if_due(now);
        // Allocate under the pool lock. Start at a random offset, never wrap
        // a 96-bit nonce or derive it from either the backend or the clock.
        if self.next_nonce >= 1u128 << (8 * NONCE_BYTES) {
            let old = std::mem::replace(self, Self::new(now));
            self.previous = Some(old.current);
        }
        let nonce = self.next_nonce.to_le_bytes()[..NONCE_BYTES]
            .try_into()
            .ok()?;
        self.next_nonce = self.next_nonce.checked_add(1)?;
        Some((self.current.clone(), nonce))
    }

    fn verify_keys(&mut self, now: Instant) -> [Option<Arc<LessSafeKey>>; 2] {
        self.rotate_if_due(now);
        [Some(self.current.clone()), self.previous.clone()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct TestRequest {
        headers: Vec<(String, Vec<u8>)>,
    }

    impl TestRequest {
        fn with_header(mut self, name: &str, value: impl Into<Vec<u8>>) -> Self {
            self.headers.push((name.to_ascii_lowercase(), value.into()));
            self
        }
    }

    impl LoadBalancerRequestView for TestRequest {
        fn uri_key(&self) -> Vec<u8> {
            Vec::new()
        }

        fn header_values<'a>(&'a self, name: &str) -> Box<dyn Iterator<Item = &'a [u8]> + 'a> {
            let name = name.to_ascii_lowercase();
            Box::new(
                self.headers
                    .iter()
                    .filter(move |(header, _)| header == &name)
                    .map(|(_, value)| value.as_slice()),
            )
        }

        fn cookie_headers<'a>(&'a self) -> Box<dyn Iterator<Item = &'a str> + 'a> {
            Box::new(
                self.header_values("cookie")
                    .filter_map(|value| std::str::from_utf8(value).ok()),
            )
        }
    }

    fn config() -> ManagedCookieConfig {
        ManagedCookieConfig::from_config(&LoadBalancePersistenceConfig {
            cookie: Some("sid".into()),
            ttl_secs: 86_400,
            ..Default::default()
        })
    }

    fn token(config: &ManagedCookieConfig, backend: u64) -> Vec<u8> {
        let cookie = config.issue(backend).unwrap();
        let value = cookie
            .header_value
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("sid=")
            .unwrap();
        base64_ng::URL_SAFE_NO_PAD
            .decode_vec(value.as_bytes())
            .unwrap()
    }

    fn request(name: &str, bytes: &[u8]) -> TestRequest {
        let value = base64_ng::URL_SAFE_NO_PAD.encode_string(bytes).unwrap();
        TestRequest::default().with_header("cookie", format!("{name}={value}"))
    }

    #[test]
    fn encrypted_cookie_hides_backend_and_expiry_and_binds_cookie_name() {
        let mut pool = config();
        let backend = 0x1122334455667788;
        let first = token(&pool, backend);
        let second = token(&pool, backend);
        assert_eq!(first.len(), TOKEN_BYTES);
        assert_ne!(first[..NONCE_BYTES], second[..NONCE_BYTES]);
        assert_ne!(first[12..20], backend.to_le_bytes());
        assert_ne!(first[12..20], second[12..20]);
        assert_ne!(first[20..28], second[20..28]);
        assert_eq!(pool.backend(&request("sid", &first)), Some(backend));
        pool.name = "other".into();
        assert_eq!(pool.backend(&request("other", &first)), None);
    }

    #[test]
    fn encrypted_cookie_rejects_modified_and_legacy_tokens() {
        let pool = config();
        let bytes = token(&pool, 42);
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            assert_eq!(pool.backend(&request("sid", &changed)), None);
        }
        for length in [0, TOKEN_BYTES - 1, TOKEN_BYTES + 1, 64] {
            assert_eq!(pool.backend(&request("sid", &vec![0; length])), None);
        }
    }

    #[test]
    fn rotation_allows_one_previous_key_and_never_wraps_nonces() {
        let pool = config();
        let first = request("sid", &token(&pool, 42));
        let now = Instant::now();
        {
            let mut keys = pool.keys.lock().unwrap();
            keys.rotate_if_due(now + KEY_ROTATION);
            assert!(keys.previous.is_some());
        }
        assert_eq!(pool.backend_at(&first, now), Some(42));
        let second = request("sid", &token(&pool, 43));
        pool.keys.lock().unwrap().next_nonce = 1u128 << 96;
        let third = request("sid", &token(&pool, 44));
        assert_eq!(pool.backend(&first), None);
        assert_eq!(pool.backend(&second), Some(43));
        assert_eq!(pool.backend(&third), Some(44));
    }

    #[test]
    fn managed_cookie_is_pool_bound_expires_and_can_be_cleared() {
        let make = || {
            ManagedCookieConfig::from_config(&LoadBalancePersistenceConfig {
                cookie: Some("sid".into()),
                ttl_secs: 60,
                managed_cookie_max_age_secs: Some(30),
                ..Default::default()
            })
        };
        let config = make();
        let cookie = config.issue(123).unwrap();
        let request = TestRequest::default()
            .with_header("cookie", cookie.header_value.split(';').next().unwrap());
        assert_eq!(config.backend(&request), Some(123));
        assert_eq!(make().backend(&request), None);
        assert_eq!(
            config.backend_at(&request, Instant::now() + Duration::from_secs(31)),
            None
        );
        config.clear();
        assert_eq!(config.backend(&request), None);
    }
}
