use fluxheim_protocol::{Http1RequestTarget, http1_request_target};

const MAX_FORWARD_TARGET_BYTES: usize = 16 * 1024;

/// Check the complete origin-form target without normalizing its query.
/// Only the path is subject to recursive segment decoding.
pub fn safe_forward_path_and_query(target: &str) -> bool {
    if target.len() > MAX_FORWARD_TARGET_BYTES || !target.starts_with('/') {
        return false;
    }
    // GET selects the parser's ordinary request-target grammar. Never
    // accept absolute, authority or asterisk forms for path forwarding.
    let Ok(Http1RequestTarget::Origin { path, .. }) = http1_request_target("GET", target) else {
        return false;
    };
    !path.contains("//") && path.split('/').all(safe_forward_path_segment)
}

/// Check a path component, not a path with an attached query.
pub fn safe_forward_path(path: &str) -> bool {
    path.len() <= MAX_FORWARD_TARGET_BYTES
        && !path.contains('?')
        && safe_forward_path_and_query(path)
}

fn safe_forward_path_segment(segment: &str) -> bool {
    if matches!(segment, "." | "..") {
        return false;
    }

    let mut current = segment.to_owned();
    for _ in 0..3 {
        let Some(decoded) = percent_decode_path_segment(&current) else {
            return false;
        };
        if unsafe_decoded_forward_path_segment(&decoded) {
            return false;
        }
        let Ok(decoded_text) = std::str::from_utf8(&decoded) else {
            return false;
        };
        if decoded_text.chars().any(char::is_control) {
            return false;
        }
        if !decoded_text.contains('%') {
            return true;
        }
        current.clear();
        current.push_str(decoded_text);
    }

    !current.contains('%')
}

fn unsafe_decoded_forward_path_segment(segment: &[u8]) -> bool {
    matches!(segment, b"." | b"..")
        || segment
            .iter()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\'))
}

fn percent_decode_path_segment(segment: &str) -> Option<Vec<u8>> {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes.get(index + 1)?;
            let low = *bytes.get(index + 2)?;
            decoded.push((hex_value(high)? << 4) | hex_value(low)?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Some(decoded)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{safe_forward_path, safe_forward_path_and_query};

    #[test]
    fn forwarding_checks_the_entire_request_target() {
        for target in [
            "/safe?x=\r\nX-Injected: true",
            "/safe?x=\\..\\admin",
            "/safe#fragment",
            "/safe?x=1#fragment",
            "/safe?x=first?second\\",
            "/safe?x=\0",
            "/safe?x=\u{85}",
            "/safe?x=raw space",
            "/safe?x=%",
            "/safe?x=%0g",
            "https://example.test/safe?x=1",
            "//example.test/safe?x=1",
            "/%252e%252e/admin?x=1",
        ] {
            assert!(!safe_forward_path_and_query(target), "{target:?}");
        }
        assert!(!safe_forward_path("/safe#fragment"));
        assert!(!safe_forward_path("/safe?x=1"));
    }

    #[test]
    fn forwarding_preserves_valid_query_data_without_path_decoding() {
        for target in [
            "/safe?",
            "/safe?next=https://example.test/a/b?c=d&tag=a&tag=b",
            "/safe?x=%23%20%3F%2F%25&lang=%C3%A9",
            "/safe?path=../images//logo",
            "/file%23name?x=%252e",
        ] {
            assert!(safe_forward_path_and_query(target), "{target:?}");
        }
    }

    #[test]
    fn forwarding_bounds_the_path_and_query_together() {
        let target = format!("/?{}", "a".repeat(16 * 1024 - 2));
        assert!(safe_forward_path_and_query(&target));
        assert!(!safe_forward_path_and_query(&format!("{target}b")));
        let path = format!("/{}", "a".repeat(16 * 1024 - 1));
        assert!(safe_forward_path(&path));
        assert!(!safe_forward_path(&format!("{path}b")));
    }

    #[test]
    fn rejects_multi_encoded_parent_segments() {
        assert!(!safe_forward_path("/%2e%2e/secret"));
        assert!(!safe_forward_path("/%252e%252e/secret"));
        assert!(!safe_forward_path("/%25252e%25252e/secret"));
    }

    #[test]
    fn rejects_current_directory_segments() {
        assert!(!safe_forward_path("/public/./admin"));
        assert!(!safe_forward_path("/public/%2e/admin"));
        assert!(safe_forward_path("/.well-known/acme-challenge/token"));
    }

    #[test]
    fn rejects_empty_interior_segments() {
        assert!(!safe_forward_path("//admin"));
        assert!(!safe_forward_path("/public//admin"));
        assert!(safe_forward_path("/"));
    }

    #[test]
    fn rejects_remaining_percent_after_decode_budget() {
        assert!(!safe_forward_path("/%2525252e%2525252e/secret"));
    }

    #[test]
    fn accepts_safe_percent_encoded_path_and_query() {
        assert!(safe_forward_path_and_query("/assets/%66ile.css?v=%252e"));
        assert!(safe_forward_path("/caf%C3%A9/menu"));
    }

    #[test]
    fn rejects_invalid_utf8_and_encoded_unicode_controls() {
        assert!(!safe_forward_path("/%c0%afadmin"));
        assert!(!safe_forward_path("/%ff"));
        assert!(!safe_forward_path("/%c2%85admin"));
        assert!(!safe_forward_path("/%25c2%2585admin"));
    }
}
