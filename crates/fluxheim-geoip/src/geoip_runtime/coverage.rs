use super::{GeoIpDatabase, GeoIpPolicyUsage, GeoIpProvider};
use sha2::{Digest, Sha256};
use std::io;

const MAX_PROBE_RECORDS: usize = 4096;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn verify_digest(contents: &[u8], expected: &str) -> io::Result<()> {
    use std::fmt::Write;
    let mut actual = String::with_capacity(64);
    for byte in Sha256::digest(contents) {
        write!(&mut actual, "{byte:02x}").map_err(io::Error::other)?;
    }
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(invalid("GeoIP database SHA-256 mismatch"));
    }
    Ok(())
}

pub(super) fn capabilities(
    provider: GeoIpProvider,
    database_type: &str,
    build_epoch: u64,
    minimum: u64,
) -> io::Result<GeoIpPolicyUsage> {
    if build_epoch < minimum {
        return Err(invalid("GeoIP database predates min_build_epoch"));
    }
    let (country, asn) = match (provider, database_type) {
        (GeoIpProvider::CirclGeoOpen, "GeoOpen-Country-ASN") => (true, true),
        (GeoIpProvider::CirclGeoOpen, "GeoOpen-Country") => (true, false),
        (
            GeoIpProvider::Maxmind,
            "GeoLite2-Country" | "GeoIP2-Country" | "GeoLite2-City" | "GeoIP2-City",
        ) => (true, false),
        (GeoIpProvider::Maxmind, "GeoLite2-ASN" | "GeoIP2-ASN" | "GeoIP2-ISP") => (false, true),
        _ => {
            return Err(invalid(
                "unsupported GeoIP database type for configured provider",
            ));
        }
    };
    Ok(GeoIpPolicyUsage { country, asn })
}

// Only look at reachable databases. Metadata alone does not demonstrate that
// the configured decoder can extract a usable value from this release.
pub(super) fn validate(
    databases: &[GeoIpDatabase],
    fallback: bool,
    mut needed: GeoIpPolicyUsage,
) -> io::Result<()> {
    let count = if fallback { databases.len() } else { 1 };
    for db in databases.iter().take(count) {
        let missing = || invalid("invalid GeoIP record during policy validation");
        let needs_probe = |usage: GeoIpPolicyUsage| {
            (usage.country && db.capabilities.country) || (usage.asn && db.capabilities.asn)
        };
        if !needs_probe(needed) {
            continue;
        }
        let records = db
            .reader
            .networks(Default::default())
            .map_err(|_| missing())?;
        for result in records.take(MAX_PROBE_RECORDS) {
            let (country, asn) = db.decode(&result.map_err(|_| missing())?)?;
            needed.country &= country.is_none();
            needed.asn &= asn.is_none();
            if !needs_probe(needed) {
                break;
            }
        }
    }
    if needed.country {
        return Err(invalid("GeoIP country policy requires usable country data"));
    }
    if needed.asn {
        return Err(invalid("GeoIP ASN policy requires usable ASN data"));
    }
    Ok(())
}
