use super::apply_native_response_compression;
use crate::NativeHttp1Response;
use crate::native_http1_client_tests::request;
use fluxheim_config::{ByteSize, CompressionConfig};

fn policy() -> CompressionConfig {
    CompressionConfig {
        enabled: true,
        min_bytes: ByteSize::from_bytes(1),
        ..Default::default()
    }
}

fn response() -> NativeHttp1Response {
    NativeHttp1Response::new(200, "OK", b"public text public text public text".repeat(16))
        .with_header("content-type", "text/plain")
        .with_header("cache-control", "public, max-age=60")
}

fn header<'a>(response: &'a NativeHttp1Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[test]
fn identity_and_compressed_variants_both_vary() {
    let mut req = request();
    req.headers
        .push(("accept-encoding".into(), "identity".into()));
    let mut plain = response();
    apply_native_response_compression(&req, &mut plain, &policy());
    assert_eq!(header(&plain, "vary"), Some("accept-encoding"));
    req.headers.retain(|(name, _)| name != "accept-encoding");
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    let mut encoded = response();
    apply_native_response_compression(&req, &mut encoded, &policy());
    assert_eq!(header(&encoded, "vary"), Some("accept-encoding"));
    assert_eq!(header(&encoded, "content-encoding"), Some("gzip"));
}

// documented contract: invert when identity is included in the negotiation decision.
#[test]
fn explicitly_forbidden_identity_is_still_served() {
    for value in ["gzip;q=0, identity;q=0, *;q=0", "*;q=0"] {
        let mut req = request();
        req.headers.push(("accept-encoding".into(), value.into()));
        let mut actual = response();
        let expected = actual.clone().with_header("vary", "accept-encoding");
        apply_native_response_compression(&req, &mut actual, &policy());
        assert_eq!(actual, expected);
    }
}

#[test]
fn output_limit_failure_preserves_the_entire_identity_response() {
    let mut req = request();
    req.headers
        .push(("accept-encoding".into(), "gzip, identity;q=0".into()));
    let mut actual = response().with_header("etag", "\"plain\"");
    let expected = actual.clone().with_header("vary", "accept-encoding");
    let mut config = policy();
    config.max_output_bytes = ByteSize::from_bytes(1);
    config.validate().unwrap();
    apply_native_response_compression(&req, &mut actual, &config);
    assert_eq!(actual, expected);
}

#[test]
fn buffered_response_without_original_content_length_can_be_compressed() {
    let mut req = request();
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    let mut actual = response();
    assert_eq!(actual.content_length(), None);
    apply_native_response_compression(&req, &mut actual, &policy());
    assert_eq!(header(&actual, "content-encoding"), Some("gzip"));
}

#[test]
fn compression_vary_preserves_existing_fields_and_conservative_metadata() {
    for value in ["*", "Origin, ACCEPT-Encoding", "accept-encoding"] {
        let mut actual = response()
            .with_header("vary", "Accept-Language")
            .with_header("vary", value);
        let expected = actual.clone();
        apply_native_response_compression(&request(), &mut actual, &policy());
        assert_eq!(actual, expected);
    }
    for (method, status) in [("HEAD", 200), ("GET", 304), ("HEAD", 304)] {
        let mut req = request();
        req.method = method.to_owned();
        let mut actual =
            NativeHttp1Response::new(status, "status", b"").with_header("etag", "W/\"a\"");
        apply_native_response_compression(&req, &mut actual, &policy());
        assert_eq!(header(&actual, "vary"), Some("accept-encoding"));
        assert_eq!(header(&actual, "etag"), Some("W/\"a\""));
        assert_eq!(header(&actual, "content-encoding"), None);
    }
}

#[test]
fn compression_vary_respects_ineligible_responses_and_request_no_transform() {
    for mut actual in [
        response().with_header("set-cookie", "a=1"),
        response().with_header("cache-control", "no-store"),
        response().with_header("cache-control", "private"),
        response().with_header("cache-control", "no-transform"),
        NativeHttp1Response::new(200, "OK", b"pic").with_header("content-type", "image/png"),
    ] {
        apply_native_response_compression(&request(), &mut actual, &policy());
        assert_eq!(header(&actual, "vary"), None);
    }
    let mut req = request();
    req.headers.extend([
        ("accept-encoding".into(), "gzip".into()),
        ("cache-control".into(), "max-age=0, No-Transform".into()),
    ]);
    let mut actual = response();
    apply_native_response_compression(&req, &mut actual, &policy());
    assert_eq!(header(&actual, "vary"), Some("accept-encoding"));
    assert_eq!(header(&actual, "content-encoding"), None);
}

#[tokio::test]
async fn route_compression_keeps_http2_head_and_validation_variation() {
    use crate::native_http1_route_static_web_tests::{native_static_web, static_fixture_slot};
    use crate::{
        NativeHttp1RouteProxy, NativeHttp1RouteProxyRoute, NativeHttp2Handler, NativeHttp2Request,
        NativeHttp2RouteAdapter,
    };
    let _fixture = static_fixture_slot().await;
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("style.css"), b"style").unwrap();
    let route =
        NativeHttp1RouteProxyRoute::prefix_static_web("/", vec![], native_static_web(root.path()))
            .with_compression_config(policy());
    let router = NativeHttp1RouteProxy::new(vec![route], None);
    let adapter =
        NativeHttp2RouteAdapter::new(std::sync::Arc::new(router), None, Default::default());
    for (method, status) in [("HEAD", 200), ("GET", 304)] {
        let mut headers = http::HeaderMap::new();
        headers.insert("accept-encoding", "gzip".parse().unwrap());
        if status == 304 {
            headers.insert("if-none-match", "*".parse().unwrap());
        }
        let response = adapter
            .handle(NativeHttp2Request {
                method: method.parse().unwrap(),
                uri: "https://route.test/style.css".parse().unwrap(),
                headers,
                body: Default::default(),
                trailers: None,
            })
            .await;
        assert_eq!(response.status, status);
        assert!(response.body.is_empty());
        assert_eq!(response.headers["vary"], "accept-encoding");
        assert!(response.headers.contains_key("etag"));
    }
}
