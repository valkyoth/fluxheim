//! Keep serialized certificate keys out of rcgen's long-lived KeyPair copies.
use rcgen::PublicKeyData;
use ring::rand::SystemRandom;
use ring::signature::{self, KeyPair as _};
use sanitization::SecretVec;

const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const END: &str = "-----END PRIVATE KEY-----";

struct Public<'a>(&'a [u8], &'static rcgen::SignatureAlgorithm);

impl PublicKeyData for Public<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.1
    }
}

fn with_pkcs8<T>(pem: &str, use_key: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
    let body = pem.trim().strip_prefix(BEGIN)?.strip_suffix(END)?;
    let mut encoded = SecretVec::with_capacity(body.len());
    for line in body.lines() {
        encoded.extend_from_slice(line.trim().as_bytes());
    }
    let mut der = SecretVec::from_fn(encoded.len(), |_| 0);
    let n = encoded
        .with_secret(|b| der.with_secret_mut(|d| base64_ng::STANDARD.decode_slice(b, d)))
        .ok()?;
    der.with_secret(|bytes| use_key(bytes.get(..n)?))
}

pub(super) fn public_key(pem: &str) -> Option<Vec<u8>> {
    with_pkcs8(pem, |pkcs8| {
        let rng = SystemRandom::new();
        for (algorithm, identifier) in [
            (
                &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &rcgen::PKCS_ECDSA_P256_SHA256,
            ),
            (
                &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
                &rcgen::PKCS_ECDSA_P384_SHA384,
            ),
        ] {
            if let Ok(key) = signature::EcdsaKeyPair::from_pkcs8(algorithm, pkcs8, &rng) {
                return Some(
                    Public(key.public_key().as_ref(), identifier).subject_public_key_info(),
                );
            }
        }
        if let Ok(key) = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8) {
            return Some(
                Public(key.public_key().as_ref(), &rcgen::PKCS_ED25519).subject_public_key_info(),
            );
        }
        let key = signature::RsaKeyPair::from_pkcs8(pkcs8).ok()?;
        Some(Public(key.public_key().as_ref(), &rcgen::PKCS_RSA_SHA256).subject_public_key_info())
    })
}

#[cfg(feature = "acme-client")]
pub(super) struct Signer(signature::EcdsaKeyPair);

#[cfg(feature = "acme-client")]
impl PublicKeyData for Signer {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

#[cfg(feature = "acme-client")]
impl rcgen::SigningKey for Signer {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign(&SystemRandom::new(), msg)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

#[cfg(feature = "acme-client")]
pub(super) fn generate() -> Result<(Signer, SecretVec), rcgen::Error> {
    use p256::elliptic_curve::{Generate as _, pkcs8::EncodePrivateKey as _};

    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    // As for account creation, keep PKCS#8 in a drop-cleared document.
    let document = p256::SecretKey::try_generate()
        .map_err(|_| rcgen::Error::RemoteKeyError)?
        .to_pkcs8_der()
        .map_err(|_| rcgen::Error::RemoteKeyError)?;
    let der = document.as_bytes();
    let key = signature::EcdsaKeyPair::from_pkcs8(alg, der, &rng)
        .map_err(|_| rcgen::Error::RemoteKeyError)?;
    let len = base64_ng::STANDARD
        .encoded_len(der.len())
        .map_err(|_| rcgen::Error::RemoteKeyError)?;
    let mut encoded = SecretVec::from_fn(len, |_| 0);
    encoded
        .with_secret_mut(|buf| base64_ng::STANDARD.encode_slice(der, buf))
        .map_err(|_| rcgen::Error::RemoteKeyError)?;
    let mut pem = SecretVec::with_capacity(len.saturating_add(128));
    pem.extend_from_slice(BEGIN.as_bytes());
    pem.extend_from_slice(b"\n");
    encoded.with_secret(|bytes| {
        for line in bytes.chunks(64) {
            pem.extend_from_slice(line);
            pem.extend_from_slice(b"\n");
        }
    });
    pem.extend_from_slice(END.as_bytes());
    pem.extend_from_slice(b"\n");
    Ok((Signer(key), pem))
}

#[cfg(feature = "acme-client")]
pub(super) fn request(domains: &[String]) -> Result<(Vec<u8>, SecretVec), rcgen::Error> {
    let (key, pem) = generate()?;
    Ok((sign_request(domains, &key)?, pem))
}

#[cfg(feature = "acme-client")]
fn sign_request(domains: &[String], key: &Signer) -> Result<Vec<u8>, rcgen::Error> {
    let mut params = rcgen::CertificateParams::new(domains.to_vec())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    Ok(params.serialize_request(key)?.der().to_vec())
}

// Rebuild the CSR from the original key, including reservations written
// before resumable finalization. Never generate a second key for this order.
#[cfg(feature = "acme-client")]
pub(super) fn request_with_key(
    domains: &[String],
    pem: &SecretVec,
) -> Result<Vec<u8>, rcgen::Error> {
    let signer = pem
        .with_secret(|bytes| {
            with_pkcs8(std::str::from_utf8(bytes).ok()?, |der| {
                signature::EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                    der,
                    &SystemRandom::new(),
                )
                .ok()
                .map(Signer)
            })
        })
        .ok_or(rcgen::Error::RemoteKeyError)?;
    sign_request(domains, &signer)
}

#[cfg(all(test, feature = "acme-client"))]
#[test]
fn generated_csr_matches_the_secret_key_and_verifies() {
    use x509_parser::prelude::{FromDer, X509CertificationRequest};
    let (der, key) = request(&["example.test".into()]).unwrap();
    let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
    csr.verify_signature().unwrap();
    key.with_secret(|b| {
        assert_eq!(
            public_key(std::str::from_utf8(b).unwrap()).unwrap(),
            csr.certification_request_info.subject_pki.raw
        )
    });
}
