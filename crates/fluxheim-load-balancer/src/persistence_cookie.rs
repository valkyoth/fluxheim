use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::MacKey;
use sanitization::SecretVec;
use sanitization::{SecureSanitize, ct::ConstantTimeEq};
use std::sync::Arc;

use fluxheim_config::{LoadBalanceManagedCookieSameSite, LoadBalancePersistenceConfig};

use super::persistence::LoadBalancerRequestView;
use super::persistence_request::cookie_key;

// Nonce, backend identity and monotonic deadline (milliseconds since pool creation).
const MANAGED_COOKIE_KEY_BYTES: usize = 16 + 8 + 8;
const MANAGED_COOKIE_TAG_BYTES: usize = 32;
const MANAGED_COOKIE_TOKEN_BYTES: usize = MANAGED_COOKIE_KEY_BYTES + MANAGED_COOKIE_TAG_BYTES;
const MANAGED_COOKIE_HMAC_ROTATION: Duration = Duration::from_secs(86_400);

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
    keys: Mutex<ManagedCookieHmacKeyRing>,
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
            keys: Mutex::new(ManagedCookieHmacKeyRing::new(Instant::now())),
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
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) =
            ManagedCookieHmacKeyRing::new(Instant::now());
    }

    pub(super) fn issue(&self, backend: u64) -> Option<ManagedAffinityCookie> {
        let now = Instant::now();
        let deadline = u64::try_from(
            now.duration_since(self.started)
                .checked_add(self.ttl)?
                .as_millis(),
        )
        .ok()?;
        let key = self
            .keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current_key(now);
        let mut data = SecretVec::from_fn(MANAGED_COOKIE_KEY_BYTES, |_| 0);
        data.with_secret_mut(|buf| {
            getrandom::fill(&mut buf[..16]).ok()?;
            buf[16..24].copy_from_slice(&backend.to_le_bytes());
            buf[24..].copy_from_slice(&deadline.to_le_bytes());
            let mut token = managed_cookie_token(&key, self.name.as_bytes(), buf)?;
            let header_value = self.header_value(&token);
            token.secure_sanitize();
            Some(ManagedAffinityCookie { header_value })
        })
    }

    pub(super) fn backend(&self, request: &impl LoadBalancerRequestView) -> Option<u64> {
        self.backend_at(request, Instant::now())
    }

    fn backend_at(&self, request: &impl LoadBalancerRequestView, now: Instant) -> Option<u64> {
        let keys = self
            .keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify_keys(now);
        let data = managed_cookie_key(request, &self.name, &keys)?;
        data.with_secret(|buf| {
            let deadline = u64::from_le_bytes(buf[24..].try_into().ok()?);
            if now.duration_since(self.started).as_millis() >= u128::from(deadline) {
                return None;
            }
            Some(u64::from_le_bytes(buf[16..24].try_into().ok()?))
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

fn managed_cookie_key(
    request: &impl LoadBalancerRequestView,
    name: &str,
    keys: &[Arc<MacKey>],
) -> Option<SecretVec> {
    let encoded = SecretVec::from_vec(cookie_key(request, name)?);
    let token = SecretVec::from_vec(
        encoded
            .with_secret(|data| base64_ng::URL_SAFE_NO_PAD.decode_vec(data))
            .ok()?,
    );
    token.with_secret(|token| {
        if token.len() != MANAGED_COOKIE_TOKEN_BYTES {
            return None;
        }
        let (key, tag) = token.split_at(MANAGED_COOKIE_KEY_BYTES);
        let mut matched = 0_u8;
        for hmac_key in keys {
            let mut expected = managed_cookie_tag_with_key(hmac_key, name.as_bytes(), key);
            matched |= expected
                .as_slice()
                .ct_eq(tag)
                .declassify_u8("load-balancer persistence-cookie tag result is public");
            expected.secure_sanitize();
        }
        if matched != 1 {
            return None;
        }
        Some(SecretVec::from_slice(key))
    })
}

fn managed_cookie_token(signing_key: &MacKey, cookie_name: &[u8], key: &[u8]) -> Option<String> {
    if key.len() != MANAGED_COOKIE_KEY_BYTES {
        return None;
    }
    let mut tag = managed_cookie_tag_with_key(signing_key, cookie_name, key);
    let mut token = Vec::with_capacity(MANAGED_COOKIE_TOKEN_BYTES);
    token.extend_from_slice(key);
    token.extend_from_slice(&tag);
    tag.secure_sanitize();
    SecretVec::from_vec(token)
        .with_secret(|bytes| base64_ng::URL_SAFE_NO_PAD.encode_string(bytes).ok())
}

fn managed_cookie_tag_with_key(
    hmac_key: &MacKey,
    cookie_name: &[u8],
    key: &[u8],
) -> [u8; MANAGED_COOKIE_TAG_BYTES] {
    let cookie_name_len = u16::try_from(cookie_name.len()).unwrap_or_else(|_| {
        log::error!("fatal: managed load-balancer cookie name exceeds HMAC context limit");
        fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::CookieNameOverflow);
    });
    let mut message = Vec::with_capacity(2 + cookie_name.len() + key.len());
    message.extend_from_slice(&cookie_name_len.to_le_bytes());
    message.extend_from_slice(cookie_name);
    message.extend_from_slice(key);
    SecretVec::from_vec(message).with_secret(|msg| hmac_key.sign("lb managed-cookie", msg))
}

struct ManagedCookieHmacKey {
    key: Arc<MacKey>,
    created_at: Instant,
}

struct ManagedCookieHmacKeyRing {
    current: ManagedCookieHmacKey,
    previous: Option<ManagedCookieHmacKey>,
}

impl ManagedCookieHmacKeyRing {
    fn new(now: Instant) -> Self {
        Self {
            current: ManagedCookieHmacKey {
                key: random_managed_cookie_hmac_key(),
                created_at: now,
            },
            previous: None,
        }
    }

    #[cfg(test)]
    fn with_current_key(key: [u8; 32], created_at: Instant) -> Self {
        Self {
            current: ManagedCookieHmacKey {
                key: Arc::new(MacKey::new(SecretVec::from_slice(&key))),
                created_at,
            },
            previous: None,
        }
    }

    fn current_key(&mut self, now: Instant) -> Arc<MacKey> {
        self.rotate_if_due(now);
        self.current.key.clone()
    }

    fn verify_keys(&mut self, now: Instant) -> Vec<Arc<MacKey>> {
        self.rotate_if_due(now);
        let mut keys = Vec::with_capacity(2);
        keys.push(self.current.key.clone());
        if let Some(previous) = &self.previous {
            keys.push(previous.key.clone());
        }
        keys
    }

    fn rotate_if_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.current.created_at) < MANAGED_COOKIE_HMAC_ROTATION {
            return;
        }
        let new_current = ManagedCookieHmacKey {
            key: random_managed_cookie_hmac_key(),
            created_at: now,
        };
        let old_current = std::mem::replace(&mut self.current, new_current);
        self.previous = Some(old_current);
    }
}

fn random_managed_cookie_hmac_key() -> Arc<MacKey> {
    let mut key = SecretVec::from_fn(32, |_| 0);
    if let Err(error) = key.with_secret_mut(getrandom::fill) {
        log::error!("fatal: managed load-balancer cookie HMAC key generation failed: {error}");
        fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::CookieHmacEntropyFailed);
    }
    Arc::new(MacKey::new(key))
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

    #[test]
    fn managed_cookie_hmac_rotation_retains_previous_key() {
        let now = Instant::now();
        let first_key = [7_u8; 32];
        let mut key_ring = ManagedCookieHmacKeyRing::with_current_key(first_key, now);

        let first = key_ring.current_key(now);
        assert!(Arc::ptr_eq(&first, &key_ring.current_key(now)));

        let rotated_at = now + MANAGED_COOKIE_HMAC_ROTATION + Duration::from_secs(1);
        let current = key_ring.current_key(rotated_at);
        assert!(!Arc::ptr_eq(&current, &first));
        let verify_keys = key_ring.verify_keys(rotated_at);

        assert_eq!(verify_keys.len(), 2);
        assert!(verify_keys.iter().any(|key| Arc::ptr_eq(key, &current)));
        assert!(verify_keys.iter().any(|key| Arc::ptr_eq(key, &first)));
    }

    #[test]
    fn managed_cookie_hmac_binds_cookie_name() {
        let key = [9_u8; MANAGED_COOKIE_KEY_BYTES];
        let keys = [random_managed_cookie_hmac_key()];
        let token = managed_cookie_token(&keys[0], b"fluxheim_lb", &key).unwrap();
        let request = TestRequest::default().with_header("cookie", format!("fluxheim_lb={token}"));

        assert!(
            managed_cookie_key(&request, "fluxheim_lb", &keys)
                .unwrap()
                .with_secret(|bytes| bytes == key)
        );
        assert!(managed_cookie_key(&request, "other_lb", &keys).is_none());

        let replay = TestRequest::default().with_header("cookie", format!("other_lb={token}"));
        assert!(managed_cookie_key(&replay, "other_lb", &keys).is_none());
    }

    #[test]
    fn managed_cookie_hmac_rejects_tampered_tag() {
        let key = [3_u8; MANAGED_COOKIE_KEY_BYTES];
        let keys = [random_managed_cookie_hmac_key()];
        let token = managed_cookie_token(&keys[0], b"fluxheim_lb", &key).unwrap();
        let mut tampered = token.into_bytes();
        let last = tampered
            .last_mut()
            .expect("managed-cookie token is non-empty");
        *last = if *last == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        let request =
            TestRequest::default().with_header("cookie", format!("fluxheim_lb={tampered}"));

        assert!(managed_cookie_key(&request, "fluxheim_lb", &keys).is_none());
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
