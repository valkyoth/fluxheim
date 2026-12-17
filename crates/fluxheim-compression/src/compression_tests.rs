use super::{
    accept_encoding_allows, accept_encoding_quality, cache_control_directive_blocks_compression,
    content_encoding_value_is_active, content_type_is_compressible,
    input_length_within_compression_bounds, parse_accept_encoding_qvalue,
};

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
use std::io;
#[cfg(any(feature = "brotli", feature = "gzip"))]
use std::io::Read as _;

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
use bytes::Bytes;

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
use super::ResponseCompressionEncoder;
#[cfg(feature = "gzip")]
use super::ResponseCompressionEncoderInner;

fn context<'a>(
    request_headers: &'a [(String, String)],
    response_headers: &'a [(String, String)],
) -> super::CompressionContext<'a> {
    super::CompressionContext {
        request_headers,
        response_headers,
        static_file: false,
        authenticated_request: false,
        contains_secret: false,
        reflects_untrusted_input: false,
    }
}

#[test]
fn approval_requires_public_dynamic_content_without_sensitive_context() {
    use super::{CompressionContext, approve_compression as approve};
    let public = [("Cache-Control".into(), "max-age=60, PUBLIC".into())];
    let base = || context(&[], &public);
    assert!(approve(base()).is_some());
    assert!(approve(context(&[], &[])).is_none());
    assert!(
        approve(CompressionContext {
            static_file: true,
            ..context(&[], &[])
        })
        .is_some()
    );
    assert!(
        approve(CompressionContext {
            contains_secret: true,
            ..base()
        })
        .is_none()
    );
    assert!(
        approve(CompressionContext {
            reflects_untrusted_input: true,
            ..base()
        })
        .is_none()
    );
    assert!(
        approve(CompressionContext {
            authenticated_request: true,
            ..base()
        })
        .is_none()
    );
    for value in ["public=no", "max-age=1", r#"ext="x,public,y""#] {
        assert!(approve(context(&[], &[("cache-control".into(), value.into())])).is_none());
    }
    for (name, value) in [
        ("CaChE-CoNtRoL", "max-age=0, No-Transform"),
        ("Cache-Control", "public, PRIVATE=\"foo,bar\""),
        ("cache-control", "max-age=60, no-store"),
        ("authorization", ""),
        ("PROXY-AUTHORIZATION", ""),
        ("Cookie", ""),
        ("x-csrf-token", "fixture"),
        ("X-Api-Key", "fixture"),
    ] {
        let fields = [(name.into(), value.into())];
        assert!(approve(context(&fields, &public)).is_none(), "{name}");
        let mut response = public.to_vec();
        response.extend(fields);
        assert!(approve(context(&[], &response)).is_none(), "{name}");
    }
    for (name, value) in [
        ("Set-Cookie", ""),
        ("Vary", "Origin, Cookie"),
        ("Authentication-Info", "fixture"),
    ] {
        let mut response = public.to_vec();
        response.push((name.into(), value.into()));
        assert!(approve(context(&[], &response)).is_none());
    }
}

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
fn approved() -> super::CompressionApproval {
    super::approve_compression(context(&[], &[("cache-control".into(), "public".into())])).unwrap()
}

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
#[test]
fn every_codec_bounds_single_and_cumulative_input_and_closes_after_failure() {
    fn check(make: impl Fn(usize) -> ResponseCompressionEncoder) {
        let mut oversized = make(32);
        assert!(oversized.encode_chunk(Some(&[0; 65536]), true).is_err());
        assert_eq!(oversized.total_output_bytes, 0);
        assert!(oversized.inner.is_none());
        assert!(oversized.encode_chunk(None, true).is_err());

        let mut stream = make(32);
        stream.encode_chunk(Some(&[0; 16]), false).unwrap();
        stream.encode_chunk(Some(&[0; 16]), false).unwrap();
        let before = stream.total_output_bytes;
        assert!(stream.encode_chunk(Some(&[0]), false).is_err());
        assert_eq!(stream.total_output_bytes, before);
        assert!(stream.encode_chunk(Some(&[]), true).is_err());

        let mut exact = make(32);
        exact.encode_chunk(Some(&[1; 16]), false).unwrap();
        exact.encode_chunk(Some(&[2; 16]), true).unwrap();
        assert!(exact.encode_chunk(None, true).is_err());
        let mut empty = make(0);
        empty.encode_chunk(None, true).unwrap();
        assert!(make(0).encode_chunk(Some(b"x"), true).is_err());
    }
    #[cfg(feature = "brotli")]
    check(|limit| ResponseCompressionEncoder::brotli(approved(), 5, limit, 4096));
    #[cfg(feature = "gzip")]
    check(|limit| ResponseCompressionEncoder::gzip(approved(), 4, limit, 4096));
    #[cfg(feature = "zstd")]
    check(|limit| ResponseCompressionEncoder::zstd(approved(), 3, limit, 4096).unwrap());
}

#[test]
fn parses_accept_encoding_qvalues() {
    assert_eq!(parse_accept_encoding_qvalue("0"), Some(0));
    assert_eq!(parse_accept_encoding_qvalue("0.125"), Some(125));
    assert_eq!(parse_accept_encoding_qvalue("1"), Some(1000));
    assert_eq!(parse_accept_encoding_qvalue("1.000"), Some(1000));
    assert_eq!(parse_accept_encoding_qvalue("1.001"), None);
    assert_eq!(parse_accept_encoding_qvalue("0.0000"), None);
    assert_eq!(parse_accept_encoding_qvalue("NaN"), None);
}

#[test]
fn parses_complete_accept_encoding_policy() {
    assert_eq!(accept_encoding_quality(["GZIP;q=0.5"], "gzip"), Some(500));
    assert_eq!(accept_encoding_quality(["*;q=0.5"], "br"), Some(500));
    assert!(!accept_encoding_allows("br;q=0", "br"));
    assert!(!accept_encoding_allows("gzip;q=banana", "gzip"));
    assert!(!accept_encoding_allows("br", "gzip"));
}

#[test]
fn accept_encoding_fails_closed_and_honors_specific_precedence() {
    assert!(!accept_encoding_allows("gzip;q", "gzip"));
    assert!(!accept_encoding_allows("gzip;q=0, *;q=1", "gzip"));
    assert!(!accept_encoding_allows("gzip;level=9", "gzip"));
    assert!(!accept_encoding_allows("gzip;q=1;q=0", "gzip"));
    assert!(!accept_encoding_allows("gzip,,br", "gzip"));
    assert_eq!(
        accept_encoding_quality(["br;q=0.5", "GZip;Q=0.75, *;q=0.1"], "gzip"),
        Some(750)
    );
}

#[test]
fn classifies_compression_response_policy_tokens() {
    assert!(cache_control_directive_blocks_compression("no-transform"));
    assert!(cache_control_directive_blocks_compression("PRIVATE"));
    assert!(cache_control_directive_blocks_compression(
        r#"private="Set-Cookie""#
    ));
    assert!(cache_control_directive_blocks_compression(
        " PRIVATE = \"X-User\" "
    ));
    assert!(!cache_control_directive_blocks_compression("max-age=60"));

    assert!(content_type_is_compressible("text/plain; charset=utf-8"));
    assert!(content_type_is_compressible("application/json"));
    assert!(content_type_is_compressible("image/svg+xml"));
    assert!(!content_type_is_compressible("image/png"));

    assert!(!content_encoding_value_is_active("identity"));
    assert!(!content_encoding_value_is_active(" IDENTITY "));
    assert!(content_encoding_value_is_active("gzip"));

    assert!(input_length_within_compression_bounds(1024, 512, 2048));
    assert!(!input_length_within_compression_bounds(128, 512, 2048));
    assert!(!input_length_within_compression_bounds(4096, 512, 2048));
}

#[cfg(feature = "gzip")]
#[test]
fn gzip_encoder_releases_retained_output_between_chunks() {
    let mut encoder = ResponseCompressionEncoder::gzip(approved(), 0, 4096, 4096);
    let first = encoder
        .encode_chunk(Some(&Bytes::from(vec![b'a'; 1024])), false)
        .expect("first gzip chunk should encode");
    assert!(!first.is_empty());
    assert!(encoder.total_output_bytes >= first.len());
    let Some(ResponseCompressionEncoderInner::Gzip(gzip)) = &encoder.inner else {
        panic!("expected gzip encoder");
    };
    assert_eq!(gzip.get_ref().buffer_len(), 0);

    let second = encoder
        .encode_chunk(Some(&Bytes::from(vec![b'b'; 1024])), false)
        .expect("second gzip chunk should encode");
    assert!(!second.is_empty());
    assert!(encoder.total_output_bytes >= first.len() + second.len());
    let Some(ResponseCompressionEncoderInner::Gzip(gzip)) = &encoder.inner else {
        panic!("expected gzip encoder");
    };
    assert_eq!(gzip.get_ref().buffer_len(), 0);
}

#[cfg(feature = "gzip")]
#[test]
fn gzip_encoder_finalizes_decodable_multi_chunk_stream() {
    let compressed = encode_multi_chunk_stream(ResponseCompressionEncoder::gzip(
        approved(),
        4,
        4096,
        64 * 1024,
    ));
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(compressed.as_slice())
        .read_to_end(&mut decoded)
        .unwrap();

    assert_eq!(decoded, multi_chunk_plaintext());
}

#[cfg(feature = "brotli")]
#[test]
fn brotli_encoder_finalizes_decodable_multi_chunk_stream() {
    let compressed = encode_multi_chunk_stream(ResponseCompressionEncoder::brotli(
        approved(),
        5,
        4096,
        64 * 1024,
    ));
    let mut decoded = Vec::new();
    brotli::Decompressor::new(compressed.as_slice(), 4096)
        .read_to_end(&mut decoded)
        .unwrap();

    assert_eq!(decoded, multi_chunk_plaintext());
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_encoder_finalizes_decodable_multi_chunk_stream() {
    let compressed = encode_multi_chunk_stream(
        ResponseCompressionEncoder::zstd(approved(), 3, 4096, 64 * 1024).unwrap(),
    );
    let decoded = zstd::stream::decode_all(compressed.as_slice()).unwrap();

    assert_eq!(decoded, multi_chunk_plaintext());
}

#[cfg(feature = "gzip")]
#[test]
fn gzip_limit_failure_discards_encoder() {
    let mut encoder = ResponseCompressionEncoder::gzip(approved(), 0, 4096, 1);
    assert_limit_failure_discards_encoder(&mut encoder);
    assert!(encoder.inner.is_none());
}

#[cfg(feature = "brotli")]
#[test]
fn brotli_limit_failure_discards_encoder() {
    let mut encoder = ResponseCompressionEncoder::brotli(approved(), 5, 4096, 1);
    assert_limit_failure_discards_encoder(&mut encoder);
    assert!(encoder.inner.is_none());
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_limit_failure_discards_encoder() {
    let mut encoder = ResponseCompressionEncoder::zstd(approved(), 3, 4096, 1).unwrap();
    assert_limit_failure_discards_encoder(&mut encoder);
    assert!(encoder.inner.is_none());
}

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
fn assert_limit_failure_discards_encoder(encoder: &mut ResponseCompressionEncoder) {
    let input = Bytes::from(vec![b'x'; 4096]);
    let error = encoder
        .encode_chunk(Some(&input), true)
        .expect_err("encoded output must be rejected before exceeding the limit");
    assert_eq!(error.io_kind(), Some(io::ErrorKind::InvalidData));
    assert!(encoder.encode_chunk(Some(&input), true).is_err());
}

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
fn encode_multi_chunk_stream(mut encoder: ResponseCompressionEncoder) -> Vec<u8> {
    let mut compressed = Vec::new();
    compressed.extend_from_slice(
        &encoder
            .encode_chunk(Some(b"first response segment; "), false)
            .unwrap(),
    );
    compressed.extend_from_slice(
        &encoder
            .encode_chunk(Some(b"second response segment; "), false)
            .unwrap(),
    );
    compressed.extend_from_slice(&encoder.encode_chunk(None, true).unwrap());
    compressed
}

#[cfg(any(feature = "brotli", feature = "gzip", feature = "zstd"))]
fn multi_chunk_plaintext() -> &'static [u8] {
    b"first response segment; second response segment; "
}
