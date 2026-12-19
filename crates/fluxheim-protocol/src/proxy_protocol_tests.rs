use std::net::{IpAddr, SocketAddr};

use super::{
    DownstreamProxyProtocolParseError, IpMatcher, PROXY_PROTOCOL_V2_HEADER_LEN,
    PROXY_PROTOCOL_V2_SIGNATURE, ProxyProtocolTrustedSource, ProxyProtocolTrustedSourceParseError,
    parse_downstream_proxy_protocol_v1, parse_downstream_proxy_protocol_v2,
    parse_proxy_protocol_trusted_source, proxy_protocol_v1_header, proxy_protocol_v2_header,
};

#[test]
fn wide_acls_cannot_be_used_as_trust_grants() {
    for value in [
        "0.0.0.0",
        "0.0.0.0/0",
        "::/0",
        "128.0.0.0/1",
        "2000::/16",
        "::ffff:0.0.0.0/96",
    ] {
        assert!(super::parse_ip_matcher(value).is_ok());
        assert_eq!(
            ProxyProtocolTrustedSource::parse(value),
            Err(ProxyProtocolTrustedSourceParseError::UnsafeScope)
        );
    }
}

#[test]
fn v1_requires_single_ascii_spaces_and_canonical_decimal_ports() {
    for separator in ["\t", "\n", "\r", "\u{a0}", "  "] {
        for fields in ["TCP4 192.0.2.1 192.0.2.2 1 2", "UNKNOWN"] {
            let line = format!("PROXY{separator}{fields}\r\n");
            assert!(parse_downstream_proxy_protocol_v1(line.as_bytes()).is_err());
        }
    }
    for ports in ["+1 2", "1 +2", "1 0002", "01 2", "1 65536"] {
        let line = format!("PROXY TCP4 192.0.2.1 192.0.2.2 {ports}\r\n");
        assert_eq!(
            parse_downstream_proxy_protocol_v1(line.as_bytes()),
            Err(DownstreamProxyProtocolParseError::InvalidPort)
        );
    }
    assert!(
        parse_downstream_proxy_protocol_v1(b"PROXY TCP4 192.0.2.1 192.0.2.2 0 65535\r\n").is_ok()
    );
}

#[test]
fn parses_proxy_protocol_trusted_ip_and_cidr_sources() {
    assert_eq!(
        parse_proxy_protocol_trusted_source("192.0.2.10"),
        Ok(ProxyProtocolTrustedSource(IpMatcher::Ip(IpAddr::from([
            192, 0, 2, 10
        ]))))
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("2001:db8::1"),
        Ok(ProxyProtocolTrustedSource(IpMatcher::Ip(
            "2001:db8::1".parse().expect("valid IPv6")
        )))
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("198.51.100.0/24"),
        Ok(ProxyProtocolTrustedSource(IpMatcher::Cidr {
            network: IpAddr::from([198, 51, 100, 0]),
            prefix: 24,
        }))
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("2001:db8::/32"),
        Ok(ProxyProtocolTrustedSource(IpMatcher::Cidr {
            network: "2001:db8::".parse().expect("valid IPv6 network"),
            prefix: 32,
        }))
    );
}

#[test]
fn mapped_matcher_networks_are_confined_to_one_address_family() {
    let v4 = super::parse_ip_matcher("::ffff:0.0.0.0/96").unwrap();
    let v6 = super::parse_ip_matcher("::/0").unwrap();
    for (ip, ipv4) in [
        ("192.0.2.10", true),
        ("::ffff:192.0.2.10", true),
        ("::1", false),
        ("::192.0.2.10", false),
        ("2001:db8::10", false),
    ] {
        let client = ip.parse().unwrap();
        assert_eq!(v4.contains(client), ipv4);
        assert_eq!(v6.contains(client), !ipv4);
    }
    let rule = parse_proxy_protocol_trusted_source("::ffff:c000:200/120").unwrap();
    assert_eq!(
        rule,
        parse_proxy_protocol_trusted_source("192.0.2.0/24").unwrap()
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("::ffff:192.0.2.10").unwrap(),
        parse_proxy_protocol_trusted_source("192.0.2.10").unwrap()
    );
    for prefix in [0, 95, 119, 129, 255] {
        let invalid = IpMatcher::Cidr {
            network: "::ffff:192.0.3.0".parse().unwrap(),
            prefix,
        };
        assert!(!invalid.contains("192.0.3.1".parse().unwrap()));
    }
}

#[test]
fn rejects_invalid_proxy_protocol_trusted_sources() {
    assert_eq!(
        parse_proxy_protocol_trusted_source("example.com"),
        Err(ProxyProtocolTrustedSourceParseError::InvalidAddress)
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("192.0.2.0/not-a-prefix"),
        Err(ProxyProtocolTrustedSourceParseError::InvalidPrefix)
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("192.0.2.0/33"),
        Err(ProxyProtocolTrustedSourceParseError::InvalidPrefix)
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("2001:db8::/129"),
        Err(ProxyProtocolTrustedSourceParseError::InvalidPrefix)
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("192.0.2.1/24"),
        Err(ProxyProtocolTrustedSourceParseError::InvalidNetwork)
    );
    assert_eq!(
        parse_proxy_protocol_trusted_source("2001:db8::1/32"),
        Err(ProxyProtocolTrustedSourceParseError::InvalidNetwork)
    );
}

#[test]
fn proxy_protocol_v1_header_encodes_matching_ip_families() {
    let source: SocketAddr = "192.0.2.10:12345".parse().expect("valid source");
    let destination: SocketAddr = "198.51.100.20:443".parse().expect("valid destination");
    assert_eq!(
        proxy_protocol_v1_header(Some(source), Some(destination)),
        b"PROXY TCP4 192.0.2.10 198.51.100.20 12345 443\r\n"
    );

    let source: SocketAddr = "[2001:db8::1]:12345".parse().expect("valid source");
    let destination: SocketAddr = "[2001:db8::2]:443".parse().expect("valid destination");
    assert_eq!(
        proxy_protocol_v1_header(Some(source), Some(destination)),
        b"PROXY TCP6 2001:db8::1 2001:db8::2 12345 443\r\n"
    );
}

#[test]
fn proxy_protocol_v1_header_falls_back_to_unknown_for_ambiguous_inputs() {
    let source: SocketAddr = "192.0.2.10:12345".parse().expect("valid source");
    let destination: SocketAddr = "[2001:db8::2]:443".parse().expect("valid destination");
    assert_eq!(
        proxy_protocol_v1_header(Some(source), Some(destination)),
        b"PROXY UNKNOWN\r\n"
    );
    assert_eq!(
        proxy_protocol_v1_header(None, Some(destination)),
        b"PROXY UNKNOWN\r\n"
    );
}

#[test]
fn proxy_protocol_v2_header_encodes_matching_ip_families() {
    let source: SocketAddr = "192.0.2.10:12345".parse().expect("valid source");
    let destination: SocketAddr = "198.51.100.20:443".parse().expect("valid destination");
    let header = proxy_protocol_v2_header(Some(source), Some(destination));
    assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
    assert_eq!(&header[12..16], &[0x21, 0x11, 0x00, 0x0c]);
    assert_eq!(&header[16..20], &[192, 0, 2, 10]);
    assert_eq!(&header[20..24], &[198, 51, 100, 20]);
    assert_eq!(&header[24..26], &12345u16.to_be_bytes());
    assert_eq!(&header[26..28], &443u16.to_be_bytes());

    let source: SocketAddr = "[2001:db8::1]:12345".parse().expect("valid source");
    let destination: SocketAddr = "[2001:db8::2]:443".parse().expect("valid destination");
    let header = proxy_protocol_v2_header(Some(source), Some(destination));
    assert_eq!(&header[12..16], &[0x21, 0x21, 0x00, 0x24]);
    assert_eq!(&header[48..50], &12345u16.to_be_bytes());
    assert_eq!(&header[50..52], &443u16.to_be_bytes());
}

#[test]
fn proxy_protocol_v2_header_falls_back_to_unspec_for_ambiguous_inputs() {
    let source: SocketAddr = "192.0.2.10:12345".parse().expect("valid source");
    let destination: SocketAddr = "[2001:db8::2]:443".parse().expect("valid destination");
    assert_eq!(
        &proxy_protocol_v2_header(Some(source), Some(destination))[12..16],
        &[0x21, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        &proxy_protocol_v2_header(None, Some(destination))[12..16],
        &[0x21, 0x00, 0x00, 0x00]
    );
}

#[test]
fn proxy_protocol_v1_parser_extracts_source() {
    assert_eq!(
        parse_downstream_proxy_protocol_v1(b"PROXY TCP4 203.0.113.10 192.0.2.20 42300 443\r\n")
            .expect("valid v1 source"),
        Some("203.0.113.10:42300".parse().expect("valid socket"))
    );
    assert_eq!(
        parse_downstream_proxy_protocol_v1(b"PROXY UNKNOWN\r\n").expect("valid unknown v1"),
        None
    );
    assert_eq!(
        parse_downstream_proxy_protocol_v1(b"PROXY UNKNOWN 192.0.2.20 203.0.113.10 443 42300\r\n")
            .expect("valid unknown v1 with ignored fields"),
        None
    );
    assert_eq!(
        parse_downstream_proxy_protocol_v1(b"PROXY TCP4 2001:db8::10 192.0.2.20 42300 443\r\n"),
        Err(DownstreamProxyProtocolParseError::V1FamilyAddressMismatch)
    );
}

#[test]
fn proxy_protocol_v1_parser_enforces_maximum_line_length() {
    let mut line = b"PROXY UNKNOWN ".to_vec();
    line.resize(super::PROXY_PROTOCOL_V1_MAX_LINE + 1, b'x');
    assert_eq!(
        parse_downstream_proxy_protocol_v1(&line),
        Err(DownstreamProxyProtocolParseError::V1LineTooLong)
    );
}

#[test]
fn proxy_protocol_v2_parser_extracts_source() {
    let mut header = [0u8; PROXY_PROTOCOL_V2_HEADER_LEN];
    header[..PROXY_PROTOCOL_V2_SIGNATURE.len()].copy_from_slice(PROXY_PROTOCOL_V2_SIGNATURE);
    header[12] = 0x21;
    header[13] = 0x11;
    header[14..16].copy_from_slice(&12u16.to_be_bytes());
    let mut payload = Vec::new();
    payload.extend_from_slice(&[203, 0, 113, 10]);
    payload.extend_from_slice(&[192, 0, 2, 20]);
    payload.extend_from_slice(&42300u16.to_be_bytes());
    payload.extend_from_slice(&443u16.to_be_bytes());

    assert_eq!(
        parse_downstream_proxy_protocol_v2(&header, &payload).expect("valid v2 source"),
        Some("203.0.113.10:42300".parse().expect("valid socket"))
    );

    header[12] = 0x20;
    header[13] = 0x00;
    header[14..16].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        parse_downstream_proxy_protocol_v2(&header, &[]).expect("valid local command"),
        None
    );
}

#[test]
fn proxy_protocol_v2_parser_rejects_invalid_signature() {
    let header = [0u8; PROXY_PROTOCOL_V2_HEADER_LEN];

    assert_eq!(
        parse_downstream_proxy_protocol_v2(&header, &[]),
        Err(DownstreamProxyProtocolParseError::V2InvalidSignature)
    );
}

#[test]
fn proxy_protocol_v2_parser_requires_exact_bounded_payload_length() {
    let mut header = [0u8; PROXY_PROTOCOL_V2_HEADER_LEN];
    header[..PROXY_PROTOCOL_V2_SIGNATURE.len()].copy_from_slice(PROXY_PROTOCOL_V2_SIGNATURE);
    header[12] = 0x21;
    header[13] = 0x11;
    header[14..16].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        parse_downstream_proxy_protocol_v2(&header, &[0; 12]),
        Err(DownstreamProxyProtocolParseError::V2InvalidLength)
    );

    header[14..16].copy_from_slice(&12u16.to_be_bytes());
    assert_eq!(
        parse_downstream_proxy_protocol_v2(&header, &[0; 11]),
        Err(DownstreamProxyProtocolParseError::V2InvalidLength)
    );

    header[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        parse_downstream_proxy_protocol_v2(&header, &[]),
        Err(DownstreamProxyProtocolParseError::V2InvalidLength)
    );
}
