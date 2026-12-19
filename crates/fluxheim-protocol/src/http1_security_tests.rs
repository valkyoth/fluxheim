use super::{
    Http1ChunkLimits, Http1ChunkedDecode, Http1ChunkedDecoder, Http1HeadLimits, Http1Header,
    Http1ParseError, decode_http1_chunked_body, http1_connection_options, http1_request_target,
    http1_required_host, parse_http1_request_head,
};

fn header<'a>(name: &'a str, value: &'a str) -> Http1Header<'a> {
    Http1Header::new(name, value).expect("valid test header")
}

#[test]
fn fragmented_head_consumes_only_the_head_and_resets() {
    let mut head = b"GET / HTTP/1.1\r\nHost: test\r\nX: ".to_vec();
    head.resize(65536 - 4, b'a');
    head.extend_from_slice(b"\r\n\r\n");
    let mut buffer = crate::Http1HeadBuffer::new(Http1HeadLimits {
        max_head_bytes: head.len(),
        max_header_line_bytes: head.len(),
        ..Default::default()
    });
    for byte in &head[..head.len() - 1] {
        assert_eq!(
            buffer.append(std::slice::from_ref(byte)).unwrap(),
            (1, None)
        );
    }
    let tail = b"\nbody plus read-ahead";
    let (consumed, parsed) = buffer.append(tail).unwrap();
    assert_eq!(parsed.unwrap().head_len(), head.len());
    assert_eq!(&tail[consumed..], b"body plus read-ahead");
    assert_eq!(buffer.buffered_len(), head.len());
    buffer.clear();
    assert_eq!(buffer.buffered_len(), 0);
    let (n, parsed) = buffer.append(b"GET /next HTTP/1.0\r\n\r\nextra").unwrap();
    assert_eq!(parsed.unwrap().target(), "/next");
    assert_eq!(n, b"GET /next HTTP/1.0\r\n\r\n".len());
}

#[test]
fn debug_hides_targets_headers_and_buffered_content() {
    let mut buffer = crate::Http1HeadBuffer::new(Default::default());
    let (_, parsed) = buffer
        .append(b"GET /private?q=CANARY HTTP/1.1\r\nHost: test\r\nAuthorization: CANARY\r\n\r\n")
        .unwrap();
    let parsed = parsed.unwrap();
    let response = crate::parse_http1_response_head(
        b"HTTP/1.1 200 CANARY\r\nSet-Cookie: CANARY\r\n\r\n",
        Default::default(),
    )
    .unwrap()
    .unwrap();
    let mut decoder = Http1ChunkedDecoder::new(Default::default());
    decoder.push(b"40\r\nCANARY", &mut Vec::new()).unwrap();
    let log = format!(
        "{parsed:?} {:?} {:?} {response:?} {decoder:?}",
        parsed.request_target(),
        parsed.headers()
    );
    let log = format!("{log} {buffer:?}");
    assert!(!log.contains("CANARY"));
    assert!(!log.contains("/private"));
    assert!(!log.contains("67, 65, 78, 65, 82, 89"));
}

#[test]
fn chunk_size_is_checked_before_payload_even_for_atomic_sinks() {
    for prefix in [b"5\r\n".as_slice(), b"3\r\nabc\r\n2\r\n"] {
        let limits = Http1ChunkLimits::default().with_max_body_bytes(4);
        assert_eq!(
            decode_http1_chunked_body(prefix, &mut [0; 4], limits),
            Err(Http1ParseError::BodyTooLarge)
        );
        let mut decoder = Http1ChunkedDecoder::new(limits);
        let mut output = Vec::new();
        let (start, end) = prefix.split_at(prefix.len() - 1);
        assert_eq!(decoder.push(start, &mut output), Ok(None));
        assert_eq!(
            decoder.push(end, &mut output),
            Err(Http1ParseError::BodyTooLarge)
        );
    }
}

#[test]
fn sensitive_growth_preserves_previous_data_in_a_fresh_allocation() {
    let mut bytes = vec![1; 32];
    let original = bytes.as_ptr();
    let extra = vec![2; bytes.capacity()];
    crate::Http1ChunkSink::append(&mut bytes, &extra).unwrap();
    assert_ne!(bytes.as_ptr(), original);
    assert_eq!(&bytes[..32], &[1; 32]);
    assert_eq!(&bytes[32..], extra);
}

#[test]
fn protected_connection_nominations_fail_in_both_directions() {
    for name in [
        "Host",
        "Content-Length",
        "Authorization",
        "Cookie",
        "Set-Cookie",
        "Forwarded",
        "X-Forwarded-For",
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "Cache-Control",
        "Vary",
    ] {
        let fields = format!("Connection: close, {name}\r\n\r\n");
        let request = format!("GET / HTTP/1.1\r\nHost: example.test\r\n{fields}");
        let response = format!("HTTP/1.1 200 OK\r\n{fields}");
        assert_eq!(
            parse_http1_request_head(request.as_bytes(), Default::default()),
            Err(Http1ParseError::InvalidConnection)
        );
        assert_eq!(
            crate::parse_http1_response_head(response.as_bytes(), Default::default()),
            Err(Http1ParseError::InvalidConnection)
        );
    }
}

#[test]
fn connect_rejects_body_framing_but_accepts_empty_messages() {
    for field in [
        "Content-Length: 1",
        "Transfer-Encoding: chunked",
        "Content-Length: 0",
    ] {
        let request = format!("CONNECT test:443 HTTP/1.1\r\nHost: test:443\r\n{field}\r\n\r\n");
        let result = parse_http1_request_head(request.as_bytes(), Default::default());
        if field == "Content-Length: 0" {
            assert!(result.unwrap().is_some());
        } else {
            assert_eq!(result, Err(Http1ParseError::ConflictingBodyFraming));
        }
    }
}

#[test]
fn origin_and_absolute_paths_share_policy_validation_without_decoding_queries() {
    for path in [
        "//admin",
        "/a//b",
        "/a/../b",
        "/a/%2e./b",
        "/a/.%3bparam/b",
        "/..;x/b",
        "/a%2fb",
        "/a%5Cb",
        "/a%00b",
        "/%252e%252e/b",
        "/%25%36%31",
        "/%ff",
        "/%c2%85",
    ] {
        for prefix in ["", "http://example.test"] {
            assert_eq!(
                http1_request_target("GET", &format!("{prefix}{path}")),
                Err(Http1ParseError::InvalidRequestTarget),
                "{prefix}{path}"
            );
        }
    }
    let path = crate::http_path_for_policy("/%61dmin/users").unwrap();
    assert_eq!(path, "/admin/users");
    assert!(http1_request_target("GET", "/caf%C3%A9/v1.0?next=//a/../b%2f%00").is_ok());
}

#[test]
fn protected_prefix_checks_each_path_interpretation() {
    let path = "/%61dmin%3Bx/users;y";
    for prefix in ["/%61dmin%3Bx", "/admin;x", "/admin", "/admin/users"] {
        assert_eq!(crate::route_prefix_matches_path(prefix, path), Ok(true));
    }
    assert_eq!(crate::http_path_for_policy(path).unwrap(), "/admin/users");
    assert_eq!(crate::http_path_for_policy("/admin;x/").unwrap(), "/admin/");
    assert_eq!(
        crate::route_prefix_matches_path("/admin", "/administrator;x"),
        Ok(false)
    );
    for bad in ["/admin/;x/users", "/%3bx", "/..;x", "/%2f"] {
        assert_eq!(
            crate::route_prefix_matches_path("/admin", bad),
            Err(Http1ParseError::InvalidRequestTarget)
        );
    }
}

#[test]
fn canonical_authority_rejects_conflicting_or_malformed_host() {
    assert_eq!(
        parse_http1_request_head(
            b"GET http://public.example/secret HTTP/1.1\r\nHost: internal.example\r\n\r\n",
            Http1HeadLimits::default(),
        ),
        Err(Http1ParseError::ConflictingAuthority)
    );

    for host in [
        "user@example.test",
        "example.test:invalid",
        "example.test:99999",
        "example.test,internal.test",
        "[2001:db8::1",
        "[not-ipv6]:443",
    ] {
        assert_eq!(
            http1_required_host(&[header("Host", host)]),
            Err(Http1ParseError::InvalidHost),
            "host {host:?} must be rejected"
        );
    }
}

#[test]
fn accepts_rfc3986_path_and_query_characters_or_percent_encoding() {
    assert!(
        http1_request_target(
            "GET",
            "/a-z_A-Z~!$&'()*+,;=:@/%7Bvalue%7D?q=/path?next&x=%E2%82%AC"
        )
        .is_ok()
    );
}

#[test]
fn absolute_form_authority_is_canonical_when_host_matches() {
    let parsed = parse_http1_request_head(
        b"GET https://PUBLIC.example:443/path HTTP/1.1\r\nHost: public.example:443\r\n\r\n",
        Http1HeadLimits::default(),
    )
    .unwrap()
    .expect("complete head");
    assert_eq!(parsed.effective_authority(), Some("PUBLIC.example:443"));
}

#[test]
fn http10_transfer_encoding_is_rejected_before_persistence_decision() {
    assert_eq!(
        parse_http1_request_head(
            b"POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
            Http1HeadLimits::default(),
        ),
        Err(Http1ParseError::UnsupportedTransferEncoding)
    );
}

#[test]
fn public_header_constructor_enforces_network_parser_invariants() {
    assert_eq!(
        Http1Header::new("bad name", "value"),
        Err(Http1ParseError::InvalidHeaderName)
    );
    assert_eq!(
        Http1Header::new("x-test", "bad\r\nvalue"),
        Err(Http1ParseError::InvalidHeaderValue)
    );
    let valid = Http1Header::new("x-test", " value ").expect("valid header");
    assert_eq!(valid.name(), "x-test");
    assert_eq!(valid.value(), "value");
}

#[test]
fn connection_options_identify_standard_and_nominated_hop_headers() {
    let headers = [header("Connection", "x-internal, keep-alive")];
    let options = http1_connection_options(&headers).expect("valid options");
    assert!(options.contains("X-Internal"));
    assert!(options.identifies_hop_by_hop_header("x-internal"));
    assert!(options.identifies_hop_by_hop_header("Proxy-Connection"));
    assert!(options.identifies_hop_by_hop_header("Transfer-Encoding"));
    assert!(!options.identifies_hop_by_hop_header("content-type"));
}

#[test]
fn connection_option_budget_counts_all_members_across_fields() {
    let value = (0..128)
        .map(|index| format!("x-hop-{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let headers = [header("Connection", &value)];
    let options = http1_connection_options(&headers).expect("valid options");

    assert!(options.contains("x-hop-0"));
    assert!(options.contains("X-HOP-127"));
    for extra in ["", "x-hop-0", "x-hop-128"] {
        assert_eq!(
            http1_connection_options(&[headers[0], header("connection", extra)]),
            Err(Http1ParseError::InvalidConnection)
        );
    }
}

#[test]
fn incremental_chunked_decoder_preserves_state_across_single_byte_fragments() {
    let encoded = b"4;name=value\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\nnext";
    let mut decoder = Http1ChunkedDecoder::new(Http1ChunkLimits::default());
    let mut output = Vec::new();
    let mut complete = None;
    for byte in encoded {
        complete = decoder
            .push(std::slice::from_ref(byte), &mut output)
            .unwrap();
        if complete.is_some() {
            break;
        }
    }
    assert_eq!(output, b"Wikipedia");
    assert_eq!(
        complete,
        Some(Http1ChunkedDecode {
            decoded_len: 9,
            consumed_len: 35,
        })
    );
}

#[test]
fn fragmented_chunk_metadata_is_scanned_incrementally() {
    let mut encoded = Vec::from("1;".as_bytes());
    encoded.extend(std::iter::repeat_n(b'a', 8_000));
    encoded.extend_from_slice(b"\r\na\r\n0\r\n\r\n");
    let mut decoder = Http1ChunkedDecoder::new(Http1ChunkLimits::default());
    let mut output = Vec::new();
    let mut complete = None;

    for byte in &encoded {
        complete = decoder
            .push(std::slice::from_ref(byte), &mut output)
            .expect("valid fragmented body");
    }

    assert_eq!(output, b"a");
    assert_eq!(complete.expect("complete body").consumed_len, encoded.len());
}

#[test]
fn maximum_chunk_line_is_independent_of_input_fragmentation() {
    let encoded = b"00000001\r\na\r\n0\r\n\r\n";
    let limits = Http1ChunkLimits {
        max_chunk_line_bytes: 8,
        ..Http1ChunkLimits::default()
    };

    let decode_fragments = |fragments: &[&[u8]]| {
        let mut decoder = Http1ChunkedDecoder::new(limits);
        let mut output = Vec::new();
        let mut complete = None;
        for fragment in fragments {
            complete = decoder
                .push(fragment, &mut output)
                .expect("maximum-length chunk line remains valid");
            if complete.is_some() {
                break;
            }
        }
        (complete.expect("complete chunked body"), output)
    };

    let expected = decode_fragments(&[encoded]);
    assert_eq!(expected.0.consumed_len, encoded.len());
    assert_eq!(expected.1, b"a");

    for split in 0..=encoded.len() {
        assert_eq!(
            decode_fragments(&[&encoded[..split], &encoded[split..]]),
            expected,
            "split at byte {split} changed the decode result"
        );
    }

    let bytewise = encoded.iter().map(std::slice::from_ref).collect::<Vec<_>>();
    assert_eq!(decode_fragments(&bytewise), expected);
}

#[test]
fn incremental_decoder_does_not_retain_the_full_encoded_body() {
    let mut encoded = Vec::new();
    for _ in 0..20_000 {
        encoded.extend_from_slice(b"1\r\na\r\n");
    }
    encoded.extend_from_slice(b"0\r\n\r\n");
    let limits = Http1ChunkLimits {
        max_chunk_count: 20_001,
        ..Http1ChunkLimits::default()
    };
    let mut decoder = Http1ChunkedDecoder::new(limits);
    let mut output = Vec::new();

    let decoded = decoder
        .push(&encoded, &mut output)
        .expect("valid encoded body")
        .expect("complete body");

    assert_eq!(decoded.decoded_len, 20_000);
    assert_eq!(output.len(), 20_000);
    assert!(decoder.buffered_len() <= 8 * 1024);
}

#[test]
fn chunked_decoder_bounds_and_validates_encoded_metadata() {
    let mut output = [0u8; 32];
    let cases = [
        (
            b"000000001;name=value\r\na\r\n0\r\n\r\n".as_slice(),
            Http1ChunkLimits {
                max_chunk_line_bytes: 8,
                ..Http1ChunkLimits::default()
            },
            Http1ParseError::ChunkMetadataTooLarge,
        ),
        (
            b"1;bad extension\r\na\r\n0\r\n\r\n".as_slice(),
            Http1ChunkLimits::default(),
            Http1ParseError::InvalidChunk,
        ),
        (
            b"1;a=1\r\na\r\n1;b=2\r\nb\r\n0\r\n\r\n".as_slice(),
            Http1ChunkLimits {
                max_chunk_extension_bytes: 6,
                ..Http1ChunkLimits::default()
            },
            Http1ParseError::ChunkMetadataTooLarge,
        ),
        (
            b"1\r\na\r\n1\r\nb\r\n0\r\n\r\n".as_slice(),
            Http1ChunkLimits {
                max_chunk_count: 2,
                ..Http1ChunkLimits::default()
            },
            Http1ParseError::ChunkMetadataTooLarge,
        ),
        (
            b"1\r\na\r\n0\r\n\r\n".as_slice(),
            Http1ChunkLimits {
                max_encoded_bytes: 8,
                ..Http1ChunkLimits::default()
            },
            Http1ParseError::EncodedBodyTooLarge,
        ),
    ];
    for (encoded, limits, expected) in cases {
        assert_eq!(
            decode_http1_chunked_body(encoded, &mut output, limits),
            Err(expected)
        );
    }
}

#[test]
fn chunked_decoder_rejects_invalid_chunk_shapes() {
    let mut output = [0u8; 16];
    assert_eq!(
        decode_http1_chunked_body(b"g\r\nbad\r\n", &mut output, Http1ChunkLimits::default()),
        Err(Http1ParseError::InvalidChunkSize)
    );
    assert_eq!(
        decode_http1_chunked_body(b"4\r\nWikiXX", &mut output, Http1ChunkLimits::default()),
        Err(Http1ParseError::InvalidChunk)
    );
    assert_eq!(
        decode_http1_chunked_body(
            b"5\r\nhello\r\n0\r\n\r\n",
            &mut output,
            Http1ChunkLimits {
                max_chunk_size: 4,
                ..Http1ChunkLimits::default()
            }
        ),
        Err(Http1ParseError::ChunkTooLarge)
    );
    assert_eq!(
        decode_http1_chunked_body(
            b"ffffffffffffffff\r\n",
            &mut output,
            Http1ChunkLimits::default()
        ),
        Err(Http1ParseError::ChunkTooLarge)
    );
}
