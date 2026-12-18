use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedChainError {
    Malformed,
    TooLong,
}

/// Verify the socket peer and inspect only the trusted suffix, client first.
/// An empty result means no HTTP identity was supplied by a trusted peer.
pub fn trusted_forwarded_chain<'a>(
    direct: IpAddr,
    fields: impl DoubleEndedIterator<Item = &'a str>,
    trusted: &dyn Fn(IpAddr) -> bool,
) -> Result<Vec<IpAddr>, ForwardedChainError> {
    if !trusted(direct.to_canonical()) {
        return Ok(Vec::new());
    }
    let mut remaining = 4096_usize;
    let mut chain = Vec::new();
    for token in fields.rev().flat_map(|field| field.rsplit(',')) {
        if chain.len() == 32 {
            return Err(ForwardedChainError::TooLong);
        }
        let cost = token.len().saturating_add(usize::from(!chain.is_empty()));
        remaining = remaining
            .checked_sub(cost)
            .ok_or(ForwardedChainError::TooLong)?;
        let address = parse_x_forwarded_for_ip(token)
            .ok_or(ForwardedChainError::Malformed)?
            .to_canonical();
        chain.push(address);
        if !trusted(address) {
            chain.reverse();
            return Ok(chain);
        }
    }
    // If every hop is trusted, retain only the nearest reported peer.
    chain.truncate(1);
    Ok(chain)
}

pub fn parse_x_forwarded_for_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim_matches([' ', '\t']);
    if value.is_empty() {
        return None;
    }

    let value = match (value.starts_with('"'), value.ends_with('"')) {
        (true, true) => {
            let inner = value.strip_prefix('"')?.strip_suffix('"')?;
            if inner.is_empty() || inner.contains('"') {
                return None;
            }
            inner
        }
        (false, false) => value,
        (true, false) | (false, true) => return None,
    };

    if let Some(value) = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        let address = value.parse().ok()?;
        return matches!(address, IpAddr::V6(_)).then_some(address);
    }
    value.parse().ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardedProto {
    Http,
    Https,
}

impl ForwardedProto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

pub fn build_forwarded_header(
    client_ip: IpAddr,
    host: Option<&str>,
    proto: ForwardedProto,
) -> Option<String> {
    if host.is_some_and(|host| !valid_forwarded_host(host)) {
        return None;
    }

    let mut value = format!("for={}", forwarded_ip(client_ip));
    if let Some(host) = host {
        value.push_str(";host=");
        value.push_str(&quote_forwarded_value(host));
    }
    value.push_str(";proto=");
    value.push_str(proto.as_str());
    Some(value)
}

fn valid_forwarded_host(host: &str) -> bool {
    !host.is_empty()
        && host.is_ascii()
        && host.trim() == host
        && !host.bytes().any(|byte| {
            byte.is_ascii_control() || byte == b' ' || matches!(byte, b'"' | b'\\' | b';' | b',')
        })
        && fluxheim_config::normalize_host(host).is_some()
        && (host.starts_with('[') || host.bytes().filter(|byte| *byte == b':').count() <= 1)
}

fn forwarded_ip(client_ip: IpAddr) -> String {
    match client_ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("\"[{ip}]\""),
    }
}

fn quote_forwarded_value(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        if matches!(character, '\\' | '"') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{
        ForwardedChainError, ForwardedProto, build_forwarded_header, parse_x_forwarded_for_ip,
        trusted_forwarded_chain,
    };

    #[test]
    fn parses_forwarded_for_ip_shapes() {
        assert_eq!(
            parse_x_forwarded_for_ip(" 198.51.100.10 "),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
        );
        assert_eq!(
            parse_x_forwarded_for_ip("\"[2001:db8::1]\""),
            Some(IpAddr::V6("2001:db8::1".parse().expect("valid IPv6")))
        );
        assert_eq!(parse_x_forwarded_for_ip("not-an-ip"), None);
        assert_eq!(parse_x_forwarded_for_ip("\"\"198.51.100.7\"\""), None);
        assert_eq!(parse_x_forwarded_for_ip("\"198.51.100.7"), None);
        assert_eq!(parse_x_forwarded_for_ip("198.51.100.7\""), None);
        assert_eq!(parse_x_forwarded_for_ip("\"198.51.\"100.7\""), None);
        assert_eq!(parse_x_forwarded_for_ip("\"\""), None);
        assert_eq!(parse_x_forwarded_for_ip("[198.51.100.7]"), None);
        assert_eq!(
            parse_x_forwarded_for_ip("[::ffff:198.51.100.7]"),
            Some(IpAddr::V6(
                "::ffff:198.51.100.7".parse().expect("valid mapped IPv6")
            ))
        );
    }

    #[test]
    fn only_a_verified_peer_can_supply_a_chain() {
        let proxy = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let trusted = |ip| ip == proxy;
        let direct = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            trusted_forwarded_chain(direct, ["invalid"].into_iter(), &trusted),
            Ok(vec![])
        );
        assert_eq!(
            trusted_forwarded_chain(proxy, std::iter::empty(), &trusted),
            Ok(vec![])
        );
        assert_eq!(
            trusted_forwarded_chain(
                "::ffff:127.0.0.1".parse().unwrap(),
                ["ignored", "[::ffff:192.0.2.1], 127.0.0.1"].into_iter(),
                &trusted
            ),
            Ok(vec![direct, proxy])
        );
    }

    #[test]
    fn only_examined_hops_count_towards_limits_and_errors_never_mean_absent() {
        let proxy = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let client: IpAddr = "198.51.100.9".parse().unwrap();
        let chain = |fields: &[&str]| {
            trusted_forwarded_chain(proxy, fields.iter().copied(), &|ip| ip == proxy)
        };
        let prefix = "ignored,".repeat(1024);
        assert_eq!(
            chain(&[&prefix, "198.51.100.9, 127.0.0.1"]),
            Ok(vec![client, proxy])
        );
        assert_eq!(chain(&[&format!("{prefix}198.51.100.9")]), Ok(vec![client]));
        for invalid in [
            "",
            " ",
            ",",
            "missing",
            "10.0.0.1:42",
            "[10.0.0.1]",
            "\n198.51.100.9",
        ] {
            assert_eq!(
                chain(&["192.0.2.1", invalid, "127.0.0.1"]),
                Err(ForwardedChainError::Malformed)
            );
        }
        assert_eq!(chain(&["127.0.0.1"; 32]), Ok(vec![proxy]));
        assert_eq!(chain(&["127.0.0.1"; 33]), Err(ForwardedChainError::TooLong));
        let exact = format!("{:>4096}", "198.51.100.9");
        assert_eq!(chain(&[&exact]), Ok(vec![client]));
        assert_eq!(
            chain(&[&format!(" {exact}")]),
            Err(ForwardedChainError::TooLong)
        );
        assert_eq!(
            chain(&[&exact, "127.0.0.1"]),
            Err(ForwardedChainError::TooLong)
        );
    }

    #[test]
    fn builds_forwarded_header_values() {
        assert_eq!(
            build_forwarded_header(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                Some("example.test"),
                ForwardedProto::Https,
            ),
            Some("for=198.51.100.9;host=\"example.test\";proto=https".to_owned())
        );
        assert_eq!(
            build_forwarded_header(IpAddr::V6(Ipv6Addr::LOCALHOST), None, ForwardedProto::Http,),
            Some("for=\"[::1]\";proto=http".to_owned())
        );
        assert_eq!(
            build_forwarded_header(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Some("[2001:db8::1]:8443"),
                ForwardedProto::Https,
            ),
            Some("for=127.0.0.1;host=\"[2001:db8::1]:8443\";proto=https".to_owned())
        );
    }

    #[test]
    fn rejects_unsafe_forwarded_host_values() {
        for host in [
            "",
            " example.test",
            "example.test ",
            "example.test\\evil",
            "example.test;proto=http",
            "example.test,for=192.0.2.1",
            "example.test\r\nfor=192.0.2.1",
            "2001:db8::1",
        ] {
            assert_eq!(
                build_forwarded_header(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    Some(host),
                    ForwardedProto::Https,
                ),
                None,
                "unsafe forwarded host was accepted: {host:?}"
            );
        }
    }
}
