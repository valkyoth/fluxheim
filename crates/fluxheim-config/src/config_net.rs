use std::net::{IpAddr, SocketAddr};

pub fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty()
        || host.contains('*')
        || host.contains('/')
        || host.contains('\\')
        || host.contains('?')
        || host.contains('#')
        || host.contains('@')
        || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }

    if let Some(stripped) = host.strip_prefix('[') {
        let (addr, rest) = stripped.split_once(']')?;
        if !rest.is_empty() && !valid_port_suffix(rest) {
            return None;
        }
        return Some(addr.to_ascii_lowercase());
    }

    let host = if let Some((candidate, port)) = host.rsplit_once(':') {
        if !candidate.contains(':') && !candidate.is_empty() && port.parse::<u16>().is_ok() {
            candidate.trim_end_matches('.')
        } else {
            host
        }
    } else {
        host
    };

    if host.is_empty() || host.starts_with('.') {
        return None;
    }
    if host.parse::<IpAddr>().is_err() && !valid_dns_hostname(host) {
        return None;
    }

    Some(host.to_ascii_lowercase())
}

pub fn normalize_host_pattern(host: &str) -> Option<String> {
    let host = host.trim();
    if let Some(suffix) = host.strip_prefix("*.") {
        let suffix = normalize_host(suffix)?;
        if suffix.contains(':') {
            return None;
        }
        Some(format!("*.{suffix}"))
    } else {
        normalize_host(host)
    }
}

pub fn upstream_host(authority: &str) -> Option<String> {
    if let Ok(socket) = authority.parse::<SocketAddr>() {
        return Some(socket.ip().to_string());
    }

    split_host_port(authority).map(|(host, _port)| host.to_owned())
}

pub fn valid_authority(authority: &str) -> bool {
    if authority.parse::<SocketAddr>().is_ok() {
        return true;
    }
    split_host_port(authority)
        .is_some_and(|(host, _)| host.parse::<IpAddr>().is_ok() || normalize_host(host).is_some())
}

pub fn valid_ip_matcher(value: &str) -> bool {
    fluxheim_protocol::parse_ip_matcher(value).is_ok()
}

pub fn valid_trusted_proxy(value: &str) -> bool {
    fluxheim_protocol::parse_proxy_protocol_trusted_source(value).is_ok()
}

pub fn trusted_proxy_ipv6_prefix_broader_than_32(value: &str) -> Option<u8> {
    let value = value.trim();
    let (address, prefix) = value.split_once('/')?;
    let address = address.parse::<IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    matches!(address, IpAddr::V6(_))
        .then_some(prefix)
        .filter(|prefix| *prefix < 32)
}

pub fn valid_upstream_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 64
        && alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

pub fn http_authority_is_loopback(authority: &str) -> bool {
    let Some(host) = http_authority_host(authority) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

pub fn http_authority_is_numeric_loopback(authority: &str) -> bool {
    http_authority_host(authority).is_some_and(|host| host == "127.0.0.1" || host == "::1")
}

pub fn valid_http_authority(authority: &str) -> bool {
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return false;
        };
        if end <= 1 {
            return false;
        }
        let tail = &authority[end + 1..];
        return tail.is_empty() || valid_http_authority_port_tail(tail);
    }

    let Some((host, port)) = authority.rsplit_once(':') else {
        return valid_http_host(authority);
    };
    valid_http_host(host) && valid_u16_port(port)
}

fn valid_port_suffix(rest: &str) -> bool {
    rest.strip_prefix(':')
        .is_some_and(|port| !port.is_empty() && port.parse::<u16>().is_ok())
}

fn http_authority_host(authority: &str) -> Option<&str> {
    if authority.contains('@') {
        return None;
    }
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let tail = &authority[end + 1..];
        if !tail.is_empty() && !valid_http_authority_port_tail(tail) {
            return None;
        }
        return Some(&authority[1..end]);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') || !valid_u16_port(port) {
                return None;
            }
            Some(host)
        }
        None => Some(authority),
    }
}

fn valid_http_authority_port_tail(tail: &str) -> bool {
    tail.strip_prefix(':').is_some_and(valid_u16_port)
}

fn valid_u16_port(port: &str) -> bool {
    port.parse::<u16>().is_ok_and(|port| port != 0)
}

fn valid_http_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || valid_dns_hostname(host)
}

fn split_host_port(authority: &str) -> Option<(&str, u16)> {
    let (host, port) = authority.rsplit_once(':')?;
    if host.trim().is_empty() || port.trim().is_empty() {
        return None;
    }

    let port = port.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }

    let host = host.trim_matches(['[', ']']);
    if host.trim().is_empty() || host.contains('/') {
        return None;
    }

    Some((host, port))
}

fn valid_dns_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || host.as_bytes().contains(&b'%') {
        return false;
    }

    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        last_label = label;
    }

    !last_label.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::{trusted_proxy_ipv6_prefix_broader_than_32, valid_ip_matcher, valid_trusted_proxy};
    use proptest::prelude::*;

    #[test]
    fn mapped_proxy_scope_uses_ipv4_limits_after_conversion() {
        for invalid in [
            "::ffff:0.0.0.0/95",
            "::ffff:192.0.2.1/120",
            "192.0.2.1/24",
            " 127.0.0.1/32 ",
            "192.0.2.0/+24",
            "::ffff:127.0.0.1/129",
        ] {
            assert!(!valid_ip_matcher(invalid), "{invalid}");
            assert!(!valid_trusted_proxy(invalid), "{invalid}");
        }
        for acl_only in [
            "::ffff:0.0.0.0/96",
            "::ffff:0.0.0.0",
            "::ffff:128.0.0.0/97",
            "::ffff:10.0.0.0/103",
            "::/0",
            "0.0.0.0/0",
        ] {
            assert!(valid_ip_matcher(acl_only), "{acl_only}");
            assert!(!valid_trusted_proxy(acl_only), "{acl_only}");
        }
        for trusted in [
            "::ffff:10.0.0.0/104",
            "::ffff:192.0.2.0/120",
            "::ffff:192.0.2.1/128",
            "2001:db8::/32",
        ] {
            assert!(valid_trusted_proxy(trusted), "{trusted}");
        }
    }

    proptest! {
        #[test]
        fn mapped_access_matches_the_same_ipv4_bits(raw: u32, prefix in 0u8..=32, probe: u32) {
            use std::net::Ipv4Addr;
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv4Addr::from(raw & mask);
            let plain = format!("{network}/{prefix}");
            let mapped = format!("::ffff:{network}/{}", prefix + 96);
            prop_assert!(valid_ip_matcher(&mapped));
            prop_assert_eq!(valid_trusted_proxy(&plain), valid_trusted_proxy(&mapped));
            let rule = fluxheim_protocol::parse_ip_matcher(&mapped).unwrap();
            prop_assert_eq!(rule, fluxheim_protocol::parse_ip_matcher(&plain).unwrap());
            for value in [probe, raw, raw ^ 1, raw ^ (1 << 31)] {
                let expected = value & mask == raw & mask;
                let ip = Ipv4Addr::from(value);
                prop_assert_eq!(rule.contains(ip.into()), expected);
                prop_assert_eq!(rule.contains(ip.to_ipv6_mapped().into()), expected);
            }
            prop_assert!(!rule.contains("2001:db8::1".parse().unwrap()));
        }
    }

    #[test]
    fn accepted_broad_ipv6_trusted_proxy_ranges_are_classified_for_warning() {
        assert_eq!(
            trusted_proxy_ipv6_prefix_broader_than_32("2a06:98c0::/29"),
            Some(29)
        );
        assert!(valid_trusted_proxy("2a06:98c0::/29"));
        assert_eq!(
            trusted_proxy_ipv6_prefix_broader_than_32("2001:db8::/32"),
            None
        );
        assert_eq!(
            trusted_proxy_ipv6_prefix_broader_than_32("10.0.0.0/8"),
            None
        );
        assert_eq!(
            trusted_proxy_ipv6_prefix_broader_than_32("2001:db8::/28"),
            Some(28)
        );
        assert!(!valid_trusted_proxy("2001:db8::/28"));
    }
}
