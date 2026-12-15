/// Request preferences for both encoding selection and final response checks.
/// The three built-in codecs and identity require no heap storage.
#[derive(Default)]
pub struct AcceptEncoding {
    present: bool,
    identity: Option<u16>,
    wildcard: Option<u16>,
    gzip: Option<u16>,
    br: Option<u16>,
    zstd: Option<u16>,
    other: Vec<(String, u16)>,
    other_overflow: bool,
}

impl AcceptEncoding {
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut policy = Self::default();
        for header in values {
            policy.present = true;
            for item in header.split(',') {
                let Some((coding, quality)) = parse_accept_encoding_item(item) else {
                    // Ignore a malformed preference list as a whole; do not
                    // transform or interpret an isolated zero as an exclusion.
                    return Self {
                        present: true,
                        ..Self::default()
                    };
                };
                let slot = if coding.eq_ignore_ascii_case("gzip") {
                    &mut policy.gzip
                } else if coding.eq_ignore_ascii_case("br") {
                    &mut policy.br
                } else if coding.eq_ignore_ascii_case("zstd") {
                    &mut policy.zstd
                } else if coding.eq_ignore_ascii_case("identity") {
                    &mut policy.identity
                } else if coding == "*" {
                    &mut policy.wildcard
                } else {
                    policy.extension(coding, quality);
                    continue;
                };
                *slot = Some(slot.map_or(quality, |q| q.min(quality)));
            }
        }
        policy
    }

    fn extension(&mut self, coding: &str, quality: u16) {
        if let Some((_, q)) = self
            .other
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(coding))
        {
            *q = (*q).min(quality);
        } else if self.other.len() < 32 && coding.len() <= 128 {
            self.other.push((coding.to_owned(), quality));
        } else {
            // Do not infer wildcard permission for an untracked exclusion.
            self.other_overflow = true;
        }
    }

    /// None means identity is allowed as a fallback, not explicitly preferred.
    pub fn identity_quality(&self) -> Option<u16> {
        self.identity.or_else(|| self.wildcard.filter(|q| *q == 0))
    }

    pub fn quality(&self, coding: &str) -> Option<u16> {
        let explicit = if coding.eq_ignore_ascii_case("gzip") {
            self.gzip
        } else if coding.eq_ignore_ascii_case("br") {
            self.br
        } else if coding.eq_ignore_ascii_case("zstd") {
            self.zstd
        } else if coding.eq_ignore_ascii_case("identity") {
            self.identity
        } else {
            self.other
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(coding))
                .map(|(_, q)| *q)
                .or_else(|| self.other_overflow.then_some(0))
        };
        explicit.or(self.wildcard).filter(|q| *q > 0)
    }

    /// A missing header accepts an existing origin coding, but does not ask
    /// Fluxheim to apply one. An empty field asks for unencoded content.
    pub fn permits(&self, coding: &str) -> bool {
        if coding.eq_ignore_ascii_case("identity") {
            self.identity_quality() != Some(0)
        } else {
            crate::http_token_valid(coding)
                && coding != "*"
                && (!self.present || self.quality(coding).is_some())
        }
    }
}

fn parse_accept_encoding_item(item: &str) -> Option<(&str, u16)> {
    let mut parts = item.split(';');
    let coding = parts.next()?.trim();
    if coding.is_empty() || !crate::http_token_valid(coding) {
        return None;
    }

    let mut quality = 1000u16;
    let mut saw_quality = false;
    for parameter in parts {
        let (name, value) = parameter.trim().split_once('=')?;
        if saw_quality || !name.trim().eq_ignore_ascii_case("q") {
            return None;
        }
        quality = parse_accept_encoding_qvalue(value.trim())?;
        saw_quality = true;
    }
    Some((coding, quality))
}

pub fn parse_accept_encoding_qvalue(value: &str) -> Option<u16> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    match whole {
        "0" => {
            if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let mut per_mille = 0u16;
            let mut scale = 100u16;
            for byte in fraction.bytes() {
                per_mille = per_mille.saturating_add(u16::from(byte - b'0') * scale);
                scale /= 10;
            }
            Some(per_mille)
        }
        "1" => {
            if fraction.len() > 3 || !fraction.bytes().all(|byte| byte == b'0') {
                return None;
            }
            Some(1000)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_fallback_except_when_explicit_or_excluded() {
        for (fields, identity, gzip) in [
            (vec![], None, None),
            (vec![""], None, None),
            (vec!["*;q=0.1"], None, Some(100)),
            (vec!["*;q=0"], Some(0), None),
            (vec!["gzip", "*;q=0"], Some(0), Some(1000)),
            (vec!["identity;q=0.7", "*;q=0"], Some(700), None),
            (
                vec!["IDENTITY;q=1, Gzip;q=1", "identity;q=0, gzip;q=0"],
                Some(0),
                None,
            ),
            (vec!["gzip;q=1.1", "identity;q=0"], None, None),
            (vec!["identity;q=0,,gzip"], None, None),
        ] {
            let actual = AcceptEncoding::parse(fields);
            assert_eq!(actual.identity_quality(), identity);
            assert_eq!(actual.quality("gzip"), gzip);
            assert_eq!(actual.permits("identity"), identity != Some(0));
        }
    }

    #[test]
    fn preencoded_origin_requires_compatible_codings_with_bounded_extensions() {
        let missing = AcceptEncoding::parse([]);
        assert!(missing.permits("gzip"));
        assert!(!missing.permits("*"));
        assert!(!AcceptEncoding::parse([""]).permits("gzip"));
        let policy = AcceptEncoding::parse(["deflate;q=1, other;q=0, *", "DEFLATE;q=0"]);
        assert!(!policy.permits("deflate"));
        assert!(!policy.permits("OTHER"));
        assert!(policy.permits("gzip"));
        let extensions = (0..100)
            .map(|i| format!("coding{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let policy = AcceptEncoding::parse(["*,identity;q=0", &extensions, "absent;q=0"]);
        assert_eq!(policy.other.len(), 32);
        assert!(policy.permits("coding1"));
        assert!(policy.permits("gzip"));
        assert!(!policy.permits("absent"));
        assert!(!policy.permits("identity"));
    }
}
