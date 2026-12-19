use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;

use crate::native_http2_error::NativeHttp2StackError;
use crate::native_http2_response::send_native_http2_response;
pub(crate) use crate::native_http2_response::{
    prohibited_http2_response_header, send_data_bounded, validate_response_headers,
};
use crate::request_body_collect::{BodyCollector, CollectError};
use crate::response_retention::NativeResponseRetention;
use crate::{DownstreamHttp2Policy, NativeHttp1RequestBody};

const PROBE_IDLE_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Eq, PartialEq)]
pub struct NativeHttp2Request {
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub body: NativeHttp1RequestBody,
    pub trailers: Option<HeaderMap>,
}

impl std::fmt::Debug for NativeHttp2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeHttp2Request")
            .field("headers_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NativeHttp2Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeHttp2Response")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct NativeHttp2Response {
    pub(crate) grpc: Option<crate::native_grpc_stream::Reply>,
    pub(crate) completion: Option<crate::native_request_telemetry::Completion>,
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    pub(crate) trailers: Option<HeaderMap>,
    pub(crate) retention: Option<NativeResponseRetention>,
}

impl NativeHttp2Response {
    pub fn new(status: StatusCode, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            grpc: None,
            completion: None,
            headers: HeaderMap::new(),
            body: body.into(),
            trailers: None,
            retention: None,
        }
    }

    pub fn no_content() -> Self {
        Self::new(StatusCode::NO_CONTENT, Bytes::new())
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub(crate) fn append_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }

    pub fn with_trailer(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.trailers
            .get_or_insert_with(HeaderMap::new)
            .insert(name, value);
        self
    }

    pub(crate) fn with_retention(mut self, retention: Option<NativeResponseRetention>) -> Self {
        self.retention = retention;
        self
    }

    #[cfg(test)]
    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }
}

pub trait NativeHttp2Handler: Send + Sync + 'static {
    #[cfg(feature = "php-fpm")]
    #[doc(hidden)]
    fn php_upload_route(
        &self,
        _request: &http::Request<h2::RecvStream>,
    ) -> Option<(crate::NativePhpUploadPlan, crate::NativeHttp2PhpRoute)> {
        None
    }

    #[doc(hidden)]
    fn streaming_route(
        &self,
        _request: &http::Request<h2::RecvStream>,
    ) -> Option<(
        Arc<dyn crate::NativeHttp1Handler>,
        crate::NativeHttp1Request,
    )> {
        None
    }

    fn request_body_budget(&self) -> crate::NativeRequestBodyBudget {
        crate::NativeRequestBodyBudget::default()
    }

    fn handle<'a>(
        &'a self,
        request: NativeHttp2Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp2Response> + Send + 'a>>;
}

impl<F, Fut> NativeHttp2Handler for F
where
    F: Fn(NativeHttp2Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = NativeHttp2Response> + Send + 'static,
{
    fn handle<'a>(
        &'a self,
        request: NativeHttp2Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp2Response> + Send + 'a>> {
        Box::pin(self(request))
    }
}

pub async fn native_http2_stack_probe<T>(
    io: T,
    policy: DownstreamHttp2Policy,
) -> Result<(), NativeHttp2StackError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    native_http2_stack_probe_with_response(io, policy, NativeHttp2Response::no_content()).await
}

pub async fn native_http2_stack_probe_with_response<T>(
    io: T,
    policy: DownstreamHttp2Policy,
    response: NativeHttp2Response,
) -> Result<(), NativeHttp2StackError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let handler = Arc::new(move |_| {
        let response = response.clone();
        async move { response }
    });
    serve_native_http2_connection_until_idle(io, policy, handler, PROBE_IDLE_TIMEOUT).await
}

pub async fn serve_native_http2_connection<T, H>(
    io: T,
    policy: DownstreamHttp2Policy,
    handler: Arc<H>,
) -> Result<(), NativeHttp2StackError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    H: NativeHttp2Handler,
{
    serve_native_http2_connection_inner(io, policy, handler, policy.idle_timeout()).await
}

pub(crate) async fn serve_native_http2_connection_until_idle<T, H>(
    io: T,
    policy: DownstreamHttp2Policy,
    handler: Arc<H>,
    idle_timeout: Duration,
) -> Result<(), NativeHttp2StackError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    H: NativeHttp2Handler,
{
    serve_native_http2_connection_inner(io, policy, handler, idle_timeout).await
}

async fn serve_native_http2_connection_inner<T, H>(
    io: T,
    policy: DownstreamHttp2Policy,
    handler: Arc<H>,
    idle_timeout: Duration,
) -> Result<(), NativeHttp2StackError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    H: NativeHttp2Handler,
{
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(policy.max_header_list_size());
    builder.max_concurrent_streams(policy.max_concurrent_streams());
    builder.initial_window_size(policy.initial_window_size());
    builder.max_frame_size(policy.max_frame_size());
    builder.max_send_buffer_size(policy.max_send_buffer_size());
    builder.max_pending_accept_reset_streams(policy.max_pending_accept_reset_streams());

    let Ok(result) = tokio::time::timeout(policy.handshake_timeout(), builder.handshake(io)).await
    else {
        return Ok(());
    };
    let mut connection: h2::server::Connection<T, Bytes> =
        result.map_err(NativeHttp2StackError::Handshake)?;

    let mut streams = JoinSet::new();
    let age = tokio::time::sleep(policy.max_connection_age());
    tokio::pin!(age);
    #[derive(PartialEq)]
    enum Drain {
        Open,
        Idle,
        Active,
    }
    let mut drain = Drain::Open;
    let stream_lifetime = policy
        .request_body_timeout()
        .saturating_add(policy.handler_timeout())
        .saturating_add(policy.response_write_lifetime());
    loop {
        tokio::select! {
            () = &mut age => {
                if drain != Drain::Open {
                    // Drop the JoinSet too: a non-reading peer must not extend drain.
                    return Ok(());
                }
                connection.graceful_shutdown();
                drain = Drain::Active;
                // Age limits admission, not the remaining lifetime of a stream.
                age.set(tokio::time::sleep(stream_lifetime));
            }
            () = tokio::time::sleep(idle_timeout), if drain == Drain::Open && streams.is_empty() => {
                // Completed handlers can still have DATA queued in h2.
                connection.graceful_shutdown();
                drain = Drain::Idle;
                age.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(30));
            }
            completed = streams.join_next(), if !streams.is_empty() => {
                if let Some(completed) = completed {
                    handle_completed_native_http2_stream(completed)?;
                }
            }
            stream = connection.accept() => {
                let Some(stream) = stream else {
                    break;
                };
                // A client may close after the first GOAWAY, before h2
                // writes its final acknowledgement. Only tolerate this on drain.
                if drain != Drain::Open && let Err(error) = &stream
                    && error.get_io().is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
                {
                    break;
                }
                spawn_native_http2_stream(stream, policy, handler.clone(), &mut streams)?;
                // A request sent before the peer saw GOAWAY may still arrive.
                // Give it the normal stream budget without extending drain again.
                if drain == Drain::Idle {
                    drain = Drain::Active;
                    age.set(tokio::time::sleep(stream_lifetime));
                }
            }
        }
    }

    // Release the transport before waiting for handlers that can no longer
    // deliver responses. TLS generation draining depends on this prompt drop.
    drop(connection);
    while !streams.is_empty() {
        tokio::select! {
            () = &mut age, if drain != Drain::Open => break,
            Some(completed) = streams.join_next() => handle_completed_native_http2_stream(completed)?,
        }
    }
    Ok(())
}

fn spawn_native_http2_stream<H>(
    stream: Result<
        (
            http::Request<h2::RecvStream>,
            h2::server::SendResponse<Bytes>,
        ),
        h2::Error,
    >,
    policy: DownstreamHttp2Policy,
    handler: Arc<H>,
    streams: &mut JoinSet<Result<(), NativeHttp2StackError>>,
) -> Result<(), NativeHttp2StackError>
where
    H: NativeHttp2Handler,
{
    let (request, mut respond) = stream.map_err(NativeHttp2StackError::Stream)?;
    streams.spawn(async move {
        handle_native_http2_stream(request, &mut respond, policy, handler).await
    });
    Ok(())
}

fn handle_completed_native_http2_stream(
    completed: Result<Result<(), NativeHttp2StackError>, tokio::task::JoinError>,
) -> Result<(), NativeHttp2StackError> {
    match completed.map_err(NativeHttp2StackError::StreamTaskJoin)? {
        Ok(()) => Ok(()),
        Err(error) => {
            log::debug!(
                target: "fluxheim::native_http2",
                "native HTTP/2 stream failed: {error}"
            );
            Ok(())
        }
    }
}

async fn handle_native_http2_stream<H>(
    request: http::Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<Bytes>,
    policy: DownstreamHttp2Policy,
    handler: Arc<H>,
) -> Result<(), NativeHttp2StackError>
where
    H: NativeHttp2Handler,
{
    let response = if let Err(error) = validate_request(&request, policy) {
        native_http2_stream_error_response(&error)
    } else if let Some((route, head)) = handler.streaming_route(&request) {
        let declared = request_content_length(request.headers(), policy.max_body_bytes())?;
        let exchange = crate::native_grpc_stream::dispatch(
            route,
            head,
            request.into_body(),
            policy,
            declared,
            handler.request_body_budget(),
        );
        tokio::select! {
            result = exchange => result,
            _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return Ok(()),
        }
    } else {
        let mut request = request;
        // A reset can arrive while a handler is queued, delayed, or awaiting
        // origin headers. Drop that work before waiting for a response write.
        tokio::select! {
            result = prepare_native_http2_response(&mut request, policy, handler) => result?,
            _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return Ok(()),
        }
    };
    tokio::time::timeout(
        policy.response_write_lifetime(),
        send_native_http2_response(respond, response),
    )
    .await
    .map_err(|_| NativeHttp2StackError::ResponseWriteTimeout)?
}

async fn prepare_native_http2_response<H: NativeHttp2Handler>(
    request: &mut http::Request<h2::RecvStream>,
    policy: DownstreamHttp2Policy,
    handler: Arc<H>,
) -> Result<NativeHttp2Response, NativeHttp2StackError> {
    let method = request.method().clone();
    let uri = request.uri().clone();
    let headers = request.headers().clone();
    let declared_length = request_content_length(request.headers(), policy.max_body_bytes())?;
    #[cfg(feature = "php-fpm")]
    let (upload, php_route) = handler.php_upload_route(request).unzip();
    let limit = policy.max_body_bytes();
    let body_timeout = policy.request_body_timeout();
    #[cfg(feature = "php-fpm")]
    let limit = upload.as_ref().map_or(limit, |plan| limit.min(plan.limit));
    #[cfg(feature = "php-fpm")]
    let body_timeout = php_route
        .as_ref()
        .and_then(|route| route.body_timeout())
        .map_or(body_timeout, |t| t.min(body_timeout));
    let reservation_bytes = declared_length.unwrap_or(0);
    if reservation_bytes > limit {
        return Ok(native_http2_stream_error_response(
            &NativeHttp2StackError::BodyTooLarge { limit },
        ));
    }
    let mut request_body_reservation = match handler
        .request_body_budget()
        .reserve(reservation_bytes)
        .await
    {
        Ok(reservation) => reservation,
        Err(_) => {
            return Ok(native_http2_stream_error_response(
                &NativeHttp2StackError::BodyCapacityUnavailable,
            ));
        }
    };
    let (mut body, trailers) = match tokio::time::timeout(
        body_timeout,
        drain_request_body(
            request.body_mut(),
            limit,
            BodyCollector::new(
                limit,
                declared_length,
                #[cfg(feature = "php-fpm")]
                upload,
            ),
            &mut request_body_reservation,
        ),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(
            error @ (NativeHttp2StackError::BodyTooLarge { .. }
            | NativeHttp2StackError::BodyReadTimeout
            | NativeHttp2StackError::BodyCapacityUnavailable
            | NativeHttp2StackError::InvalidRequestHeader
            | NativeHttp2StackError::InvalidContentLength),
        )) => {
            return Ok(native_http2_stream_error_response(&error));
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            return Ok(native_http2_stream_error_response(
                &NativeHttp2StackError::BodyReadTimeout,
            ));
        }
    };
    body.attach_admission(request_body_reservation);
    let operation = async {
        #[cfg(feature = "php-fpm")]
        if let Some(route) = php_route {
            return route.handle(body, trailers).await;
        }
        handler
            .handle(NativeHttp2Request {
                method,
                uri,
                headers,
                body,
                trailers,
            })
            .await
    };
    Ok(tokio::time::timeout(policy.handler_timeout(), operation)
        .await
        .unwrap_or_else(|_| {
            native_http2_stream_error_response(&NativeHttp2StackError::HandlerTimeout)
        }))
}

pub(crate) fn native_http2_stream_error_response(
    error: &NativeHttp2StackError,
) -> NativeHttp2Response {
    match error {
        NativeHttp2StackError::TooManyHeaders { .. } => NativeHttp2Response::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Bytes::from_static(b"too many headers\n"),
        ),
        NativeHttp2StackError::UriTooLarge { .. } => NativeHttp2Response::new(
            StatusCode::URI_TOO_LONG,
            Bytes::from_static(b"uri too large\n"),
        ),
        NativeHttp2StackError::BodyReadTimeout => NativeHttp2Response::new(
            StatusCode::REQUEST_TIMEOUT,
            Bytes::from_static(b"request body timeout\n"),
        ),
        NativeHttp2StackError::InvalidRequestHeader => NativeHttp2Response::new(
            StatusCode::BAD_REQUEST,
            Bytes::from_static(b"invalid HTTP/2 request header\n"),
        ),
        NativeHttp2StackError::InvalidContentLength => NativeHttp2Response::new(
            StatusCode::BAD_REQUEST,
            Bytes::from_static(b"invalid content-length\n"),
        ),
        NativeHttp2StackError::BodyCapacityUnavailable => NativeHttp2Response::new(
            StatusCode::SERVICE_UNAVAILABLE,
            Bytes::from_static(b"request body capacity unavailable\n"),
        )
        .with_header(header::RETRY_AFTER, HeaderValue::from_static("1")),
        NativeHttp2StackError::BodyTooLarge { .. } => NativeHttp2Response::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            Bytes::from_static(b"request body too large\n"),
        ),
        NativeHttp2StackError::HandlerTimeout => NativeHttp2Response::new(
            StatusCode::GATEWAY_TIMEOUT,
            Bytes::from_static(b"handler timeout\n"),
        ),
        _ => NativeHttp2Response::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            Bytes::from_static(b"stream error\n"),
        ),
    }
}

fn validate_request(
    request: &http::Request<h2::RecvStream>,
    policy: DownstreamHttp2Policy,
) -> Result<(), NativeHttp2StackError> {
    let header_count = request.headers().len();
    if header_count > policy.max_header_count() {
        return Err(NativeHttp2StackError::TooManyHeaders {
            count: header_count,
            limit: policy.max_header_count(),
        });
    }
    let uri_len = request
        .uri()
        .path_and_query()
        .map_or(0, |path_and_query| path_and_query.as_str().len());
    if uri_len > policy.max_uri_bytes() {
        return Err(NativeHttp2StackError::UriTooLarge {
            len: uri_len,
            limit: policy.max_uri_bytes(),
        });
    }
    validate_request_fields(Some(request.uri()), request.headers())?;
    request_content_length(request.headers(), policy.max_body_bytes())?;
    Ok(())
}

pub(crate) fn validate_request_fields(
    uri: Option<&http::Uri>,
    headers: &HeaderMap,
) -> Result<(), NativeHttp2StackError> {
    let mut host = None;
    for (name, value) in headers {
        let value = value
            .to_str()
            .map_err(|_| NativeHttp2StackError::InvalidRequestHeader)?;
        fluxheim_headers::IncomingHttpVersion::Http2
            .validate_field(name.as_str(), value)
            .map_err(|_| NativeHttp2StackError::InvalidRequestHeader)?;
        // A trailer cannot supply routing information, even if it matches.
        if name == header::HOST && (uri.is_none() || host.replace(value).is_some()) {
            return Err(NativeHttp2StackError::InvalidRequestHeader);
        }
    }
    if let Some(uri) = uri {
        if uri.path() != "*" && !uri.path().is_empty() {
            fluxheim_protocol::http_path_for_policy(uri.path())
                .map_err(|_| NativeHttp2StackError::InvalidRequestHeader)?;
        }
        if let Some(authority) = uri.authority() {
            fluxheim_headers::RequestControlData {
                scheme: uri.scheme_str(),
                authority: authority.as_str(),
            }
            .validate_host(host)
            .map_err(|_| NativeHttp2StackError::InvalidRequestHeader)?;
        } else if host.is_some() {
            return Err(NativeHttp2StackError::InvalidRequestHeader);
        }
    }
    Ok(())
}

fn request_content_length(
    headers: &HeaderMap,
    max_body_bytes: usize,
) -> Result<Option<usize>, NativeHttp2StackError> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(NativeHttp2StackError::InvalidContentLength);
    }
    let value = value
        .to_str()
        .ok()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(NativeHttp2StackError::InvalidContentLength)?;
    let length = value
        .parse::<u64>()
        .ok()
        .and_then(|length| usize::try_from(length).ok())
        .ok_or(NativeHttp2StackError::InvalidContentLength)?;
    if length > max_body_bytes {
        return Err(NativeHttp2StackError::BodyTooLarge {
            limit: max_body_bytes,
        });
    }
    Ok(Some(length))
}

async fn drain_request_body(
    body: &mut h2::RecvStream,
    max_body_bytes: usize,
    mut collector: BodyCollector,
    reservation: &mut crate::request_body_budget::NativeRequestBodyReservation,
) -> Result<(NativeHttp1RequestBody, Option<HeaderMap>), NativeHttp2StackError> {
    let error = |e| match e {
        CollectError::TooLarge => NativeHttp2StackError::BodyTooLarge {
            limit: max_body_bytes,
        },
        CollectError::Unavailable => NativeHttp2StackError::BodyCapacityUnavailable,
        CollectError::Length => NativeHttp2StackError::InvalidContentLength,
    };
    while let Some(chunk) = collector
        .read(body.data())
        .await
        .map_err(|_| NativeHttp2StackError::BodyReadTimeout)?
    {
        let chunk = chunk.map_err(NativeHttp2StackError::BodyData)?;
        let chunk_len = chunk.len();
        collector.append(&chunk, reservation).await.map_err(error)?;
        drop(chunk);
        body.flow_control()
            .release_capacity(chunk_len)
            .map_err(NativeHttp2StackError::BodyData)?;
    }
    let trailers = collector
        .read(body.trailers())
        .await
        .map_err(|_| NativeHttp2StackError::BodyReadTimeout)?
        .map_err(NativeHttp2StackError::BodyTrailers)?;
    if let Some(fields) = &trailers {
        validate_request_fields(None, fields)?;
    }
    Ok((collector.finish().map_err(error)?, trailers))
}
