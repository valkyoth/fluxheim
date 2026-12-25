use std::io;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{
    AcmeCertificatePaths, AcmeRenewalTarget, CertificateObservation, MAX_CERTIFICATE_CHAIN_BYTES,
    managed_certificate_segment,
};

const MANAGED_CERTIFICATE_DIR: &str = "certificates";
pub(super) const MANAGED_FULLCHAIN_FILE: &str = "fullchain.pem";
pub(super) const MANAGED_PRIVATE_KEY_FILE: &str = "privkey.pem";

pub fn managed_certificate_paths(storage: &Path, vhost_name: &str) -> AcmeCertificatePaths {
    let directory = storage
        .join(MANAGED_CERTIFICATE_DIR)
        .join(managed_certificate_segment(vhost_name));

    AcmeCertificatePaths {
        cert_path: directory.join(MANAGED_FULLCHAIN_FILE),
        key_path: directory.join(MANAGED_PRIVATE_KEY_FILE),
    }
}

pub fn observe_target_certificate(
    target: &AcmeRenewalTarget,
) -> io::Result<Option<CertificateObservation>> {
    observe_with_roots(target, &mut Default::default())
}

// Scope the cache to one inventory pass so replaced bundles are noticed on
// the next tick. Issuance and installation always load their own anchors.
type RootCache = std::collections::HashMap<
    Option<std::path::PathBuf>,
    Result<Vec<rustls_pki_types::TrustAnchor<'static>>, super::AcmeCertificateInstallError>,
>;

pub(super) fn observe_with_roots(
    target: &AcmeRenewalTarget,
    roots: &mut RootCache,
) -> io::Result<Option<CertificateObservation>> {
    let paths = &target.certificate;
    let _lock = match super::lock_managed_certificate_pair(&paths.cert_path, &paths.key_path) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(chain) = read_bounded_certificate_file(&paths.cert_path)? else {
        return Ok(None);
    };
    let mut file = match fluxheim_config::fs_trust::open_confidential_file(&paths.key_path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let length = usize::try_from(file.metadata()?.len())
        .ok()
        .filter(|&n| n <= super::MAX_PRIVATE_KEY_BYTES)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut key = sanitization::SecretVec::from_fn(length + 1, |_| 0);
    key.with_secret_mut(|bytes| -> io::Result<()> {
        file.read_exact(&mut bytes[..length])?;
        if file.read(&mut bytes[length..])? != 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        super::validate_issued_material(&chain, &bytes[..length], &target.domains)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    })?;
    drop(key);
    let trust_mismatch = !chain_trusted(target, &chain, roots)?;
    if trust_mismatch {
        log::error!(target: "fluxheim::security",
            "installed certificate for {:?} does not verify against served roots; check signing roots and repair certificate",
            target.vhost_name);
    }
    let (not_before, not_after) = validity_times(&chain)?;
    Ok(Some(CertificateObservation {
        vhost_name: target.vhost_name.clone(),
        not_before,
        not_after,
        trust_mismatch,
    }))
}

fn chain_trusted(
    target: &AcmeRenewalTarget,
    chain: &[u8],
    roots: &mut RootCache,
) -> io::Result<bool> {
    let anchors = roots
        .entry(target.served_ca_bundle_file.clone())
        .or_insert_with_key(|bundle| super::acme_trust::load_anchors(bundle.as_deref()))
        .as_ref()
        .map_err(|_| io::Error::other("cannot load served certificate roots"))?;
    Ok(super::acme_trust::verify_chain(chain, &target.domains, anchors).is_ok())
}

/// Read-only inventory, not evidence that a corresponding private key exists.
pub struct ManagedChainHealth {
    pub not_before: i64,
    pub not_after: i64,
    pub trust_mismatch: bool,
}

/// One result per target, in order. Never opens private keys or starts renewal.
pub fn inspect_managed_chains(
    targets: &[AcmeRenewalTarget],
) -> impl Iterator<Item = io::Result<Option<ManagedChainHealth>>> {
    let mut roots = RootCache::default();
    targets.iter().map(move |target| {
        let Some(chain) = read_bounded_certificate_file(&target.certificate.cert_path)? else {
            return Ok(None);
        };
        let (not_before, not_after) = leaf_dates(&chain)?;
        Ok(Some(ManagedChainHealth {
            not_before,
            not_after,
            trust_mismatch: !chain_trusted(target, &chain, &mut roots)?,
        }))
    })
}

pub fn load_certificate_not_after(path: &Path) -> io::Result<Option<SystemTime>> {
    Ok(load_validity(path)?.map(|(_, end)| end))
}

fn load_validity(path: &Path) -> io::Result<Option<(SystemTime, SystemTime)>> {
    let Some(contents) = read_bounded_certificate_file(path)? else {
        return Ok(None);
    };

    validity_times(&contents).map(Some)
}

fn validity_times(contents: &[u8]) -> io::Result<(SystemTime, SystemTime)> {
    let validity = leaf_validity(contents)?;
    let start = validity.not_before.timestamp();
    let end = validity.not_after.timestamp();
    if start < 0 || end <= start {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid certificate validity interval",
        ));
    }

    let timestamp = |seconds| {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or(io::ErrorKind::InvalidData)
    };
    Ok((timestamp(start as u64)?, timestamp(end as u64)?))
}

/// Inspect only the installed leaf's validity interval; never read the key or schedule renewal.
pub fn inspect_managed_leaf_validity(target: &AcmeRenewalTarget) -> io::Result<Option<(i64, i64)>> {
    read_bounded_certificate_file(&target.certificate.cert_path)?
        .map(|chain| leaf_dates(&chain))
        .transpose()
}

fn leaf_dates(chain: &[u8]) -> io::Result<(i64, i64)> {
    let validity = leaf_validity(chain)?;
    let start = validity.not_before.timestamp();
    let end = validity.not_after.timestamp();
    if end < start {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok((start, end))
}

fn leaf_validity(contents: &[u8]) -> io::Result<x509_parser::certificate::Validity> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(contents).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate file does not contain a valid PEM certificate",
        )
    })?;
    let certificate = pem.parse_x509().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate file does not contain a valid X.509 certificate",
        )
    })?;
    Ok(certificate.validity().clone())
}

pub(super) fn read_bounded_certificate_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match fluxheim_config::fs_trust::open_regular_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    read_bounded_open_file(file).map(Some)
}

fn read_bounded_open_file(file: std::fs::File) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "certificate path is not a real file",
        ));
    }
    if metadata.len() > MAX_CERTIFICATE_CHAIN_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate file is too large",
        ));
    }
    let mut contents = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_CERTIFICATE_CHAIN_BYTES as u64).saturating_add(1))
        .read_to_end(&mut contents)?;
    if contents.len() > MAX_CERTIFICATE_CHAIN_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate file is too large",
        ));
    }
    Ok(contents)
}
