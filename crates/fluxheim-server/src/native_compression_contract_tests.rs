use super::Source;
use crate::{NativeHttp1Request, NativeHttp1Response};
use fluxheim_config::{ByteSize, CompressionConfig};

fn request() -> NativeHttp1Request {
    let mut request = crate::native_http1_client_tests::request();
    request.target = "/asset".to_owned();
    request
}

async fn apply_native_response_compression(
    request: &NativeHttp1Request,
    response: &mut NativeHttp1Response,
    config: &CompressionConfig,
) {
    super::apply_native_response_compression(request, response, config, Source::Application).await;
}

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

#[tokio::test]
async fn compression_rejects_sensitive_context_even_on_public_responses() {
    let _codec = super::FIXTURES.acquire().await.unwrap();
    for (name, value) in [
        ("Proxy-Authorization", ""),
        ("X-Api-Key", "fixture"),
        ("X-Csrf-Token", "fixture"),
        ("Cookie", ""),
        ("Authorization", ""),
        ("Cache-Control", "max-age=60, no-transform"),
    ] {
        let mut req = request();
        req.headers.push(("accept-encoding".into(), "gzip".into()));
        req.headers.push((name.into(), value.into()));
        let mut actual = response();
        apply_native_response_compression(&req, &mut actual, &policy()).await;
        assert_eq!(header(&actual, "content-encoding"), None, "{name}");
        req.headers
            .push(("accept-encoding".into(), "identity;q=0".into()));
        let mut excluded = response();
        apply_native_response_compression(&req, &mut excluded, &policy()).await;
        assert_unacceptable(&excluded);
    }
}

#[tokio::test]
async fn compression_checks_authentication_and_body_metadata_after_dispatch() {
    let _codec = super::FIXTURES.acquire().await.unwrap();
    let mut req = request();
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    req.tls_identity = Some(Default::default());
    let mut ordinary_tls = response();
    apply_native_response_compression(&req, &mut ordinary_tls, &policy()).await;
    assert_eq!(header(&ordinary_tls, "content-encoding"), Some("gzip"));

    let mut authorized = response();
    super::apply_native_response_compression(
        &req,
        &mut authorized,
        &policy(),
        Source::AuthorizedApplication,
    )
    .await;
    assert_eq!(header(&authorized, "content-encoding"), None);

    let mut mtls = req.metadata_snapshot();
    mtls.tls_identity.as_mut().unwrap().cert_sha256 = Some("fixture".into());
    let mut trailers = req.metadata_snapshot();
    trailers
        .trailers
        .push(("x-context".into(), "fixture".into()));
    req.body = crate::NativeHttp1RequestBody::from_vec(vec![1]);
    for metadata in [mtls, trailers, req.metadata_snapshot()] {
        let mut actual = response();
        apply_native_response_compression(&metadata, &mut actual, &policy()).await;
        assert_eq!(header(&actual, "content-encoding"), None);
        assert_eq!(header(&actual, "vary"), Some("accept-encoding"));
    }
}

#[tokio::test]
async fn identity_and_compressed_variants_both_vary() {
    let _codec = crate::native_http1_route_compression::FIXTURES
        .acquire()
        .await
        .unwrap();
    let mut req = request();
    req.headers
        .push(("accept-encoding".into(), "identity".into()));
    let mut plain = response();
    apply_native_response_compression(&req, &mut plain, &policy()).await;
    assert_eq!(header(&plain, "vary"), Some("accept-encoding"));
    req.headers.retain(|(name, _)| name != "accept-encoding");
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    let mut encoded = response();
    apply_native_response_compression(&req, &mut encoded, &policy()).await;
    assert_eq!(header(&encoded, "vary"), Some("accept-encoding"));
    assert_eq!(header(&encoded, "content-encoding"), Some("gzip"));
}

#[tokio::test]
async fn explicitly_forbidden_identity_returns_empty_406() {
    for value in ["gzip;q=0, identity;q=0, *;q=0", "*;q=0"] {
        let mut req = request();
        req.headers.push(("accept-encoding".into(), value.into()));
        let mut actual = response();
        apply_native_response_compression(&req, &mut actual, &policy()).await;
        assert_unacceptable(&actual);
    }
}

#[tokio::test]
async fn output_limit_failure_respects_identity_permission() {
    let _codec = crate::native_http1_route_compression::FIXTURES
        .acquire()
        .await
        .unwrap();
    let mut req = request();
    req.headers
        .push(("accept-encoding".into(), "gzip, identity;q=0".into()));
    let mut actual = response().with_header("etag", "\"plain\"");
    let expected = actual.clone().with_header("vary", "accept-encoding");
    let mut config = policy();
    config.max_output_bytes = ByteSize::from_bytes(1);
    config.validate().unwrap();
    apply_native_response_compression(&req, &mut actual, &config).await;
    assert_unacceptable(&actual);
    req.headers.pop();
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    actual = response().with_header("etag", "\"plain\"");
    apply_native_response_compression(&req, &mut actual, &config).await;
    assert_eq!(actual, expected);
}

fn assert_unacceptable(actual: &NativeHttp1Response) {
    assert_eq!(actual.status(), 406);
    assert_eq!(actual.content_length(), Some(0));
    assert!(actual.body().is_empty());
    assert_eq!(header(actual, "cache-control"), Some("private, no-store"));
    assert_eq!(header(actual, "vary"), Some("accept-encoding"));
    for field in [
        "content-encoding",
        "etag",
        "content-type",
        "content-range",
        "set-cookie",
    ] {
        assert_eq!(header(actual, field), None);
    }
}

#[tokio::test]
async fn buffered_response_without_original_content_length_can_be_compressed() {
    let _codec = crate::native_http1_route_compression::FIXTURES
        .acquire()
        .await
        .unwrap();
    let mut req = request();
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    let mut actual = response();
    assert_eq!(actual.content_length(), None);
    apply_native_response_compression(&req, &mut actual, &policy()).await;
    assert_eq!(header(&actual, "content-encoding"), Some("gzip"));
}

#[tokio::test]
async fn compression_vary_preserves_existing_fields_and_conservative_metadata() {
    for value in ["*", "Origin, ACCEPT-Encoding", "accept-encoding"] {
        let mut actual = response()
            .with_header("vary", "Accept-Language")
            .with_header("vary", value);
        let expected = actual.clone();
        apply_native_response_compression(&request(), &mut actual, &policy()).await;
        assert_eq!(actual, expected);
    }
    for (method, status) in [("HEAD", 200), ("GET", 304), ("HEAD", 304)] {
        let mut req = request();
        req.method = method.to_owned();
        let mut actual =
            NativeHttp1Response::new(status, "status", b"").with_header("etag", "W/\"a\"");
        apply_native_response_compression(&req, &mut actual, &policy()).await;
        assert_eq!(header(&actual, "vary"), Some("accept-encoding"));
        assert_eq!(header(&actual, "etag"), Some("W/\"a\""));
        assert_eq!(header(&actual, "content-encoding"), None);
    }
}

#[tokio::test]
async fn compression_vary_respects_ineligible_responses_and_request_no_transform() {
    for mut actual in [
        response().with_header("set-cookie", "a=1"),
        response().with_header("cache-control", "no-store"),
        response().with_header("cache-control", "private"),
        response().with_header("cache-control", "no-transform"),
        NativeHttp1Response::new(200, "OK", b"pic").with_header("content-type", "image/png"),
    ] {
        apply_native_response_compression(&request(), &mut actual, &policy()).await;
        assert_eq!(header(&actual, "vary"), None);
    }
    let mut req = request();
    req.headers.extend([
        ("accept-encoding".into(), "gzip".into()),
        ("cache-control".into(), "max-age=0, No-Transform".into()),
    ]);
    let mut actual = response();
    apply_native_response_compression(&req, &mut actual, &policy()).await;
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

#[tokio::test]
async fn identity_quality_precedes_a_lower_ranked_codec_and_cannot_override_exclusions() {
    let _codec = crate::native_http1_route_compression::FIXTURES
        .acquire()
        .await
        .unwrap();
    for (encoding, expected) in [
        ("gzip;q=0.3, identity;q=1", None),
        ("gzip;q=0.5, identity;q=0.5", Some("gzip")),
        ("gzip, *;q=0", Some("gzip")),
        ("*;q=0, identity;q=1", None),
    ] {
        let mut req = request();
        req.headers
            .push(("accept-encoding".into(), encoding.into()));
        let mut actual = response();
        apply_native_response_compression(&req, &mut actual, &policy()).await;
        assert_eq!(actual.status(), 200);
        assert_eq!(header(&actual, "content-encoding"), expected);
    }
    let mut req = request();
    req.headers
        .push(("accept-encoding".into(), "gzip, identity;q=0".into()));
    let mut excluded = response().with_header("set-cookie", "fixture=1");
    apply_native_response_compression(&req, &mut excluded, &policy()).await;
    assert_unacceptable(&excluded);
    let mut range = NativeHttp1Response::new(206, "Partial Content", b"part")
        .with_header("content-range", "bytes 0-3/10");
    apply_native_response_compression(&req, &mut range, &policy()).await;
    assert_unacceptable(&range);
}

#[tokio::test]
async fn existing_content_coding_chain_requires_every_member() {
    for (value, status) in [("br,gzip", 200), ("gzip", 406), ("*;q=1,br;q=0", 406)] {
        let mut req = request();
        req.headers.push(("accept-encoding".into(), value.into()));
        let mut coded = response().with_header("content-encoding", "gzip, br");
        let body = coded.body().to_vec();
        apply_native_response_compression(&req, &mut coded, &policy()).await;
        assert_eq!(coded.status(), status);
        if status == 200 {
            assert_eq!(coded.body(), body);
            assert_eq!(header(&coded, "content-encoding"), Some("gzip, br"));
        } else {
            assert_unacceptable(&coded);
        }
    }
}

#[tokio::test]
async fn compression_saturation_preserves_only_permitted_identity_and_recovers() {
    use crate::blocking_work::{NativeBlockingWorkClass, try_acquire_request_blocking_work};
    let _exclusive = super::FIXTURES.acquire_many(4).await.unwrap();
    let mut held = (0..4)
        .map(|_| try_acquire_request_blocking_work(NativeBlockingWorkClass::Compression).unwrap())
        .collect::<Vec<_>>();
    assert!(try_acquire_request_blocking_work(NativeBlockingWorkClass::Compression).is_err());
    let mut req = request();
    req.headers.push(("accept-encoding".into(), "gzip".into()));
    let mut fallback = response();
    apply_native_response_compression(&req, &mut fallback, &policy()).await;
    assert_eq!(fallback, response().with_header("vary", "accept-encoding"));
    req.headers
        .push(("accept-encoding".into(), "identity;q=0".into()));
    let mut rejected = response();
    apply_native_response_compression(&req, &mut rejected, &policy()).await;
    assert_unacceptable(&rejected);
    held.pop();
    let mut recovered = response();
    apply_native_response_compression(&req, &mut recovered, &policy()).await;
    assert_eq!(header(&recovered, "content-encoding"), Some("gzip"));
    assert!(recovered.retention().is_some());
}
