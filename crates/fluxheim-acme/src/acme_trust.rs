//! Verify the identity we are about to serve, not the ACME API endpoint.
use super::AcmeCertificateInstallError as Error;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use std::{io::Read, path::Path};

const MAX_BUNDLE: u64 = 1024 * 1024;
const INVALID: Error = Error::ServedTrust("invalid or empty served-certificate trust bundle");
const UNTRUSTED: Error =
    Error::ServedTrust("issued certificate does not verify against served-certificate roots");

fn roots(path: Option<&Path>) -> Result<Vec<CertificateDer<'static>>, Error> {
    let Some(path) = path else {
        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            log::warn!(target: "fluxheim::acme", "system certificate roots loaded with {} errors", native.errors.len());
        }
        return Ok(native.certs);
    };
    let mut pem = Vec::new();
    fluxheim_config::fs_trust::open_regular_file(path)
        .and_then(|file| file.take(MAX_BUNDLE + 1).read_to_end(&mut pem))
        .map_err(|_| Error::ServedTrust("cannot read served_ca_bundle_file"))?;
    if pem.len() as u64 > MAX_BUNDLE {
        return Err(INVALID);
    }
    CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| INVALID)
}

pub(super) fn load_anchors(
    bundle: Option<&Path>,
) -> Result<Vec<rustls_pki_types::TrustAnchor<'static>>, Error> {
    let roots = roots(bundle)?;
    let mut anchors = Vec::new();
    for root in &roots {
        match webpki::anchor_from_trusted_cert(root) {
            Ok(anchor) => anchors.push(anchor.to_owned()),
            Err(_) if bundle.is_some() => return Err(INVALID),
            Err(_) => continue,
        }
    }
    if anchors.is_empty() {
        return Err(INVALID);
    }
    Ok(anchors)
}

/// Blocking local check. Only installation can verify the actual issued chain.
pub fn preflight_served_trust(bundle: Option<&Path>) -> Result<(), Error> {
    load_anchors(bundle).map(drop)
}

pub(super) fn verify(chain: &[u8], domains: &[String], bundle: Option<&Path>) -> Result<(), Error> {
    let anchors = load_anchors(bundle)?;
    verify_chain(chain, domains, &anchors)
}

pub(super) fn verify_chain(
    chain: &[u8],
    domains: &[String],
    anchors: &[rustls_pki_types::TrustAnchor<'_>],
) -> Result<(), Error> {
    let chain = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| UNTRUSTED)?;
    let (leaf, intermediates) = chain.split_first().ok_or(UNTRUSTED)?;
    let leaf = webpki::EndEntityCert::try_from(leaf).map_err(|_| UNTRUSTED)?;
    leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        intermediates,
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|_| UNTRUSTED)?;
    for name in domains {
        let name = ServerName::try_from(name.as_str()).map_err(|_| UNTRUSTED)?;
        leaf.verify_is_valid_for_subject_name(&name)
            .map_err(|_| UNTRUSTED)?;
    }
    Ok(())
}
