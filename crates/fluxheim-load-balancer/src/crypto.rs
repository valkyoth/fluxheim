use std::sync::OnceLock;

type AdminHmacSha256 = fn(&'static str, &[u8], &[u8]) -> [u8; 32];

static ADMIN_HMAC_SHA256: OnceLock<AdminHmacSha256> = OnceLock::new();

pub fn set_admin_hmac_sha256(function: AdminHmacSha256) -> Result<(), &'static str> {
    register(&ADMIN_HMAC_SHA256, function)
}

fn register(
    slot: &OnceLock<AdminHmacSha256>,
    function: AdminHmacSha256,
) -> Result<(), &'static str> {
    slot.set(function).map_err(|_| {
        log::error!(target: "fluxheim::security", "duplicate load-balancer HMAC provider");
        "load-balancer HMAC provider already installed"
    })
}

pub(super) struct MacKey {
    raw: sanitization::SecretVec,
    fallback: OnceLock<ring::hmac::Key>,
}

impl MacKey {
    pub(super) fn new(raw: sanitization::SecretVec) -> Self {
        Self {
            raw,
            fallback: OnceLock::new(),
        }
    }

    pub(super) fn sign(&self, context: &'static str, message: &[u8]) -> [u8; 32] {
        self.raw.with_secret(|raw| {
            if let Some(provider) = ADMIN_HMAC_SHA256.get() {
                return provider(context, raw, message);
            }
            let key = self
                .fallback
                .get_or_init(|| ring::hmac::Key::new(ring::hmac::HMAC_SHA256, raw));
            let mut digest = [0; 32];
            digest.copy_from_slice(ring::hmac::sign(key, message).as_ref());
            digest
        })
    }
}

#[test]
fn rejects_duplicate_provider_without_replacing_it() {
    let slot = OnceLock::new();
    register(&slot, |_, _, _| [1; 32]).unwrap();
    assert!(register(&slot, |_, _, _| [2; 32]).is_err());
    assert_eq!(slot.get().unwrap()("", &[], &[]), [1; 32]);
}
