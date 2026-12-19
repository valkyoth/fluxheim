use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use http::{HeaderName, HeaderValue, StatusCode};

use crate::{
    NativeHttp1Handler, NativeHttp1Request, NativeHttp1RequestContext, NativeHttp1Response,
    NativeHttp2Handler, NativeHttp2Request, NativeHttp2Response,
};

pub struct NativeHttp2RouteAdapter<H> {
    handler: Arc<H>,
    peer_addr: Option<SocketAddr>,
    context: NativeHttp1RequestContext,
    allow_underscore_headers: bool,
}

impl<H> NativeHttp2RouteAdapter<H> {
    pub const fn new(
        handler: Arc<H>,
        peer_addr: Option<SocketAddr>,
        context: NativeHttp1RequestContext,
    ) -> Self {
        Self {
            handler,
            peer_addr,
            context,
            allow_underscore_headers: false,
        }
    }

    pub const fn with_underscore_headers(mut self, allow: bool) -> Self {
        self.allow_underscore_headers = allow;
        self
    }
}

impl<H: NativeHttp1Handler> NativeHttp2RouteAdapter<H> {
    fn pinned_head(
        &self,
        request: &http::Request<h2::RecvStream>,
    ) -> Option<(Arc<dyn NativeHttp1Handler>, NativeHttp1Request)> {
        let handler = self
            .handler
            .pin_request_handler()
            .unwrap_or_else(|| self.handler.clone());
        let head = native_http2_request_to_http1(
            NativeHttp2Request {
                method: request.method().clone(),
                uri: request.uri().clone(),
                headers: request.headers().clone(),
                body: crate::NativeHttp1RequestBody::empty(),
                trailers: None,
            },
            self.peer_addr,
            &self.context,
            self.allow_underscore_headers,
        )?;
        Some((handler, head))
    }
}

#[cfg(feature = "php-fpm")]
pub struct NativeHttp2PhpRoute {
    handler: Arc<dyn NativeHttp1Handler>,
    head: NativeHttp1Request,
    allow_underscore_headers: bool,
}

#[cfg(feature = "php-fpm")]
impl NativeHttp2PhpRoute {
    pub(crate) fn body_timeout(&self) -> Option<std::time::Duration> {
        self.handler.request_body_timeout(&self.head)
    }

    pub(crate) async fn handle(
        mut self,
        body: crate::NativeHttp1RequestBody,
        trailers: Option<http::HeaderMap>,
    ) -> NativeHttp2Response {
        let Some(trailers) =
            native_http2_headers_to_native(trailers.as_ref(), self.allow_underscore_headers)
        else {
            return native_http1_response_to_http2(NativeHttp1Response::new(
                400,
                "Bad Request",
                b"invalid HTTP/2 trailer\n",
            ));
        };
        self.head.body = body;
        self.head.trailers = trailers;
        dispatch(self.handler.as_ref(), self.head).await
    }
}

async fn dispatch(
    request_handler: &dyn NativeHttp1Handler,
    mut request: NativeHttp1Request,
) -> NativeHttp2Response {
    request_handler.prepare_request_context(&mut request);
    if request_handler.handles_connection_takeover(&request) {
        return native_http1_response_to_http2(NativeHttp1Response::new(
            501,
            "Not Implemented",
            b"HTTP/2 connection takeover is not supported\n",
        ));
    }
    native_http1_response_to_http2(request_handler.handle(request).await)
}

impl<H> NativeHttp2Handler for NativeHttp2RouteAdapter<H>
where
    H: NativeHttp1Handler,
{
    #[cfg(feature = "php-fpm")]
    fn php_upload_route(
        &self,
        request: &http::Request<h2::RecvStream>,
    ) -> Option<(crate::NativePhpUploadPlan, NativeHttp2PhpRoute)> {
        if request.body().is_end_stream() {
            return None;
        }
        let (handler, head) = self.pinned_head(request)?;
        let plan = handler.php_upload_plan(&head)?;
        Some((
            plan,
            NativeHttp2PhpRoute {
                handler,
                head,
                allow_underscore_headers: self.allow_underscore_headers,
            },
        ))
    }

    fn streaming_route(
        &self,
        request: &http::Request<h2::RecvStream>,
    ) -> Option<(Arc<dyn NativeHttp1Handler>, NativeHttp1Request)> {
        if request.method() != http::Method::POST
            || !request
                .headers()
                .get(http::header::CONTENT_TYPE)?
                .to_str()
                .ok()
                .is_some_and(crate::native_http1_route_grpc::native_grpc_content_type)
        {
            return None;
        }
        let (handler, head) = self.pinned_head(request)?;
        handler.streams_grpc(&head).then_some((handler, head))
    }

    fn request_body_budget(&self) -> crate::NativeRequestBodyBudget {
        self.handler.request_body_budget()
    }

    fn handle<'a>(
        &'a self,
        request: NativeHttp2Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp2Response> + Send + 'a>> {
        Box::pin(async move {
            let pinned_handler = self.handler.pin_request_handler();
            let request_handler = pinned_handler
                .as_deref()
                .unwrap_or_else(|| self.handler.as_ref());
            let Some(request) = native_http2_request_to_http1(
                request,
                self.peer_addr,
                &self.context,
                self.allow_underscore_headers,
            ) else {
                return native_http1_response_to_http2(NativeHttp1Response::new(
                    400,
                    "Bad Request",
                    b"invalid HTTP/2 request header value\n",
                ));
            };
            dispatch(request_handler, request).await
        })
    }
}

fn native_http2_request_to_http1(
    request: NativeHttp2Request,
    peer_addr: Option<SocketAddr>,
    context: &NativeHttp1RequestContext,
    allow_underscore_headers: bool,
) -> Option<NativeHttp1Request> {
    let NativeHttp2Request {
        method,
        uri,
        headers,
        body,
        trailers,
    } = request;
    let authority = uri.authority()?.as_str();
    // This adapter can also be called directly, outside the H2 connection driver.
    crate::native_http2_stack::validate_request_fields(Some(&uri), &headers).ok()?;
    let mut owned_headers = Vec::with_capacity(headers.len().saturating_add(1));
    for (name, value) in &headers {
        if name == http::header::HOST
            || !fluxheim_headers::client_field_allowed(name.as_str(), allow_underscore_headers)
        {
            continue;
        }
        let value = value.to_str().ok()?.to_owned();
        owned_headers.push((name.as_str().to_owned(), value));
    }
    owned_headers.push(("host".to_owned(), authority.to_owned()));
    let target = uri
        .path_and_query()
        .map(|path| path.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    Some(NativeHttp1Request {
        method: method.as_str().to_owned(),
        peer_addr,
        local_addr: context.local_addr,
        effective_client_addr: context.effective_client_addr,
        downstream_tls: context.downstream_tls,
        tls_identity: context.tls_identity.clone(),
        geo_context: context.geo_context.clone(),
        target,
        version: fluxheim_protocol::Http1Version::Http11,
        headers: owned_headers,
        body,
        trailers: native_http2_headers_to_native(trailers.as_ref(), allow_underscore_headers)?,
    })
}

fn native_http2_headers_to_native(
    headers: Option<&http::HeaderMap>,
    allow_underscore_headers: bool,
) -> Option<Vec<(String, String)>> {
    let Some(headers) = headers else {
        return Some(Vec::new());
    };
    let mut owned = Vec::with_capacity(headers.len());
    crate::native_http2_stack::validate_request_fields(None, headers).ok()?;
    for (name, value) in headers {
        if !fluxheim_headers::client_field_allowed(name.as_str(), allow_underscore_headers) {
            continue;
        }
        owned.push((name.as_str().to_owned(), value.to_str().ok()?.to_owned()));
    }
    Some(owned)
}

pub(crate) fn native_http1_response_to_http2(
    mut response: NativeHttp1Response,
) -> NativeHttp2Response {
    let status = match StatusCode::from_u16(response.status()) {
        Ok(status) => status,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let retention = response.retention();
    let mut converted =
        NativeHttp2Response::new(status, response.take_body_bytes()).with_retention(retention);
    converted.completion = response.completion.clone();
    for (name, value) in response.headers() {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        if crate::native_http2_stack::prohibited_http2_response_header(&name) {
            continue;
        }
        let Ok(value) = HeaderValue::from_str(value) else {
            continue;
        };
        converted = converted.append_header(name, value);
    }
    if let Some(len) = response.content_length()
        && status != StatusCode::NO_CONTENT
    {
        converted
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from(len));
    }
    converted.grpc = response.grpc;
    converted.trailers = response.trailers.map(|fields| *fields);
    converted
}

#[cfg(test)]
#[path = "native_grpc_contract_tests.rs"]
mod grpc_contract_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_conversion_retains_guarded_storage_and_redacts_debug_output() {
        let response = NativeHttp1Response::new(200, "OK", b"private-canary")
            .with_header("set-cookie", "private-canary");
        let ptr = response.body().as_ptr();
        let converted = native_http1_response_to_http2(response);
        assert_eq!(converted.body.as_ptr(), ptr);
        assert!(!format!("{converted:?}").contains("private-canary"));
        let request = NativeHttp2Request {
            method: http::Method::GET,
            uri: "/private-canary".parse().unwrap(),
            headers: converted.headers,
            body: crate::NativeHttp1RequestBody::empty(),
            trailers: None,
        };
        assert!(!format!("{request:?}").contains("private-canary"));
    }

    #[test]
    fn underscore_policy_applies_to_h2_headers_and_trailers() {
        for allow in [false, true] {
            let mut fields = http::HeaderMap::new();
            fields.insert("x-test", HeaderValue::from_static("dash"));
            fields.insert("x_test", HeaderValue::from_static("underscore"));
            for name in [
                "x.forwarded.for",
                "x~auth~user",
                "x_forwarded-for",
                "x_auth_request_user",
            ] {
                fields.insert(name, HeaderValue::from_static("discard"));
            }
            let request = NativeHttp2Request {
                method: http::Method::POST,
                uri: "https://native.test/".parse().unwrap(),
                headers: fields.clone(),
                body: crate::NativeHttp1RequestBody::empty(),
                trailers: Some(fields),
            };
            let converted = native_http2_request_to_http1(
                request,
                None,
                &NativeHttp1RequestContext::default(),
                allow,
            )
            .unwrap();
            for fields in [&converted.headers, &converted.trailers] {
                assert!(fields.iter().any(|(n, v)| n == "x-test" && v == "dash"));
                assert_eq!(fields.iter().any(|(n, _)| n == "x_test"), allow);
                assert!(fields.iter().all(|(_, v)| v != "discard"));
            }
        }
    }

    #[test]
    fn h2_adapter_maps_request_authority_and_duplicate_response_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-test", http::HeaderValue::from_static("1"));
        let request = NativeHttp2Request {
            method: http::Method::POST,
            uri: "https://native.test/upload?x=1".parse().unwrap(),
            headers,
            body: crate::NativeHttp1RequestBody::from_vec(b"body".to_vec()),
            trailers: Some({
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                trailers
            }),
        };

        let converted = native_http2_request_to_http1(
            request,
            "127.0.0.1:12345".parse().ok(),
            &NativeHttp1RequestContext {
                downstream_tls: true,
                ..NativeHttp1RequestContext::default()
            },
            false,
        )
        .unwrap();

        assert_eq!(converted.method, "POST");
        assert_eq!(converted.target, "/upload?x=1");
        assert_eq!(converted.body.as_ref(), b"body");
        assert_eq!(
            converted.trailers,
            vec![("grpc-status".to_owned(), "0".to_owned())]
        );
        assert!(converted.downstream_tls);
        assert!(
            converted
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("host") && value == "native.test")
        );

        let response = NativeHttp1Response::new(200, "OK", b"ok")
            .with_header("set-cookie", "a=1")
            .with_header("set-cookie", "b=2")
            .with_header("connection", "close");
        let converted = native_http1_response_to_http2(response);
        let cookies = converted
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();

        assert_eq!(cookies, vec!["a=1", "b=2"]);
        assert!(!converted.headers().contains_key("connection"));
    }

    #[test]
    fn h2_adapter_generates_one_host_from_matching_authority() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("PUBLIC.test:443"),
        );
        let request = NativeHttp2Request {
            method: http::Method::GET,
            uri: "https://public.test/resource".parse().unwrap(),
            headers,
            body: crate::NativeHttp1RequestBody::empty(),
            trailers: None,
        };

        let converted = native_http2_request_to_http1(
            request,
            None,
            &NativeHttp1RequestContext::default(),
            false,
        )
        .unwrap();
        let hosts = converted
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
            .collect::<Vec<_>>();

        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].1, "public.test");
    }

    #[test]
    fn h2_adapter_rejects_conflicting_duplicate_and_late_host() {
        for (hosts, late) in [
            (vec!["other.test"], false),
            (vec!["public.test:8443"], false),
            (vec!["public.test", "public.test"], false),
            (vec!["public.test"], true),
        ] {
            let mut fields = http::HeaderMap::new();
            for name in hosts {
                fields.append(http::header::HOST, http::HeaderValue::from_static(name));
            }
            let request = NativeHttp2Request {
                method: http::Method::GET,
                uri: "https://public.test/".parse().unwrap(),
                headers: if late {
                    http::HeaderMap::new()
                } else {
                    fields.clone()
                },
                body: crate::NativeHttp1RequestBody::empty(),
                trailers: late.then_some(fields),
            };
            assert!(
                native_http2_request_to_http1(
                    request,
                    None,
                    &NativeHttp1RequestContext::default(),
                    false
                )
                .is_none()
            );
        }
    }

    #[test]
    fn h2_adapter_checks_protocol_before_mapping_to_http1() {
        for (name, value, accepted) in [
            ("te", "trailers", true),
            ("te", "\tTrailers ", false),
            ("x-test", " leading", false),
            ("x-test", "trailing\t", false),
            ("x-test", "internal space", true),
            ("te", "gzip", false),
            ("connection", "close", false),
            ("transfer-encoding", "chunked", false),
            ("http2-settings", "AA", false),
        ] {
            let mut fields = http::HeaderMap::new();
            fields.append(name, http::HeaderValue::from_static(value));
            for in_trailers in [false, true] {
                let request = NativeHttp2Request {
                    method: http::Method::GET,
                    uri: "https://native.test/".parse().unwrap(),
                    headers: if in_trailers {
                        http::HeaderMap::new()
                    } else {
                        fields.clone()
                    },
                    body: crate::NativeHttp1RequestBody::empty(),
                    trailers: in_trailers.then(|| fields.clone()),
                };
                assert_eq!(
                    native_http2_request_to_http1(
                        request,
                        None,
                        &NativeHttp1RequestContext::default(),
                        false
                    )
                    .is_some(),
                    accepted,
                    "{name} in trailers: {in_trailers}"
                );
            }
        }
    }

    #[test]
    fn h2_adapter_rejects_request_without_authority() {
        let request = NativeHttp2Request {
            method: http::Method::GET,
            uri: "/resource".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: crate::NativeHttp1RequestBody::empty(),
            trailers: None,
        };

        assert!(
            native_http2_request_to_http1(
                request,
                None,
                &NativeHttp1RequestContext::default(),
                false
            )
            .is_none()
        );
    }
}
