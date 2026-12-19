use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fluxheim_protocol::{
    Http1BodyFraming, Http1ConnectionDirective, Http1HeadLimits, Http1ParseError,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl-backend"))]
use crate::DownstreamHttp2Policy;
use crate::{DownstreamHttp1Policy, ProxyProtocolPolicy};

const READ_CHUNK_BYTES: usize = 8192;

pub(crate) fn warning_due(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let Ok(mut last) = last.try_lock() else {
        return false;
    };
    if last.is_some_and(|previous| now.saturating_duration_since(previous) < Duration::from_secs(1))
    {
        return false;
    }
    *last = Some(now);
    true
}

mod body;
mod connection_tasks;
mod head;
use head::{owned_request_from_head, read_until_head, write_request_head_error};
mod listener;
#[cfg(all(not(feature = "tls-rustls-backend"), feature = "tls-openssl-backend"))]
mod openssl_listener;
mod proxy_protocol;
mod request;
mod response;
#[cfg(feature = "tls-rustls-backend")]
mod rustls_listener;
use body::read_body;
#[cfg(unix)]
pub use listener::serve_native_http1_unix_listener;
pub use listener::{serve_native_http1_listener, serve_native_http1_listener_with_proxy_protocol};
#[cfg(all(not(feature = "tls-rustls-backend"), feature = "tls-openssl-backend"))]
pub use openssl_listener::{
    serve_native_http1_and_http2_openssl_listener, serve_native_http1_openssl_listener,
};
use proxy_protocol::read_proxy_protocol_source;
pub use request::{
    NativeHttp1GeoContext, NativeHttp1Request, NativeHttp1RequestBody, NativeHttp1RequestContext,
    NativeHttp1TlsClientIdentity,
};
pub use response::{NativeHttp1Response, NativeHttp1ResponseWritePolicy};
pub(crate) use response::{ResponseBuffer, write_response};
#[cfg(feature = "tls-rustls-backend")]
pub use rustls_listener::{
    serve_native_http1_and_http2_rustls_listener, serve_native_http1_rustls_listener,
};

#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl-backend"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NativeTlsHttp2Dispatch {
    pub(crate) policy: DownstreamHttp2Policy,
    pub(crate) http1_allowed: bool,
    pub(crate) http2_allowed: bool,
}

#[derive(Debug)]
pub enum NativeHttp1Error {
    Io(std::io::Error),
    Parse(Http1ParseError),
}

impl std::fmt::Display for NativeHttp1Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "HTTP/1 IO error: {error}"),
            Self::Parse(error) => write!(formatter, "HTTP/1 parse error: {error:?}"),
        }
    }
}

impl std::error::Error for NativeHttp1Error {}

impl From<std::io::Error> for NativeHttp1Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Http1ParseError> for NativeHttp1Error {
    fn from(error: Http1ParseError) -> Self {
        Self::Parse(error)
    }
}

pub trait NativeHttp1ConnectionIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> NativeHttp1ConnectionIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type NativeHttp1ConnectionStream = Box<dyn NativeHttp1ConnectionIo>;

pub trait NativeHttp1Handler: Send + Sync + 'static {
    #[cfg(feature = "php-fpm")]
    #[doc(hidden)]
    fn php_upload_plan(&self, _request: &NativeHttp1Request) -> Option<crate::NativePhpUploadPlan> {
        None
    }

    fn streams_grpc(&self, _request: &NativeHttp1Request) -> bool {
        false
    }

    fn pin_request_handler(&self) -> Option<Arc<dyn NativeHttp1Handler>> {
        None
    }

    fn request_body_budget(&self) -> crate::NativeRequestBodyBudget {
        crate::NativeRequestBodyBudget::default()
    }

    fn handle<'a>(
        &'a self,
        request: NativeHttp1Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp1Response> + Send + 'a>>;

    fn handles_connection_takeover(&self, _request: &NativeHttp1Request) -> bool {
        false
    }

    fn handle_connection_takeover<'a>(
        &'a self,
        _request: NativeHttp1Request,
        prebuffered: Vec<u8>,
        mut stream: NativeHttp1ConnectionStream,
    ) -> Pin<Box<dyn Future<Output = Result<(), NativeHttp1Error>> + Send + 'a>> {
        Box::pin(async move {
            drop(prebuffered);
            write_response(
                &mut stream,
                NativeHttp1Response::new(
                    501,
                    "Not Implemented",
                    b"connection takeover unsupported\n",
                )
                .close_connection(),
                true,
            )
            .await
        })
    }

    fn prepare_request_context(&self, _request: &mut NativeHttp1Request) {}

    fn request_body_timeout(&self, _request: &NativeHttp1Request) -> Option<Duration> {
        None
    }
}

impl<F, Fut> NativeHttp1Handler for F
where
    F: Fn(NativeHttp1Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = NativeHttp1Response> + Send + 'static,
{
    fn handle<'a>(
        &'a self,
        request: NativeHttp1Request,
    ) -> Pin<Box<dyn Future<Output = NativeHttp1Response> + Send + 'a>> {
        Box::pin(self(request))
    }
}

pub async fn serve_native_http1_connection<S, H>(
    stream: S,
    peer_addr: Option<SocketAddr>,
    policy: DownstreamHttp1Policy,
    handler: Arc<H>,
) -> Result<(), NativeHttp1Error>
where
    S: NativeHttp1ConnectionIo + 'static,
    H: NativeHttp1Handler,
{
    serve_native_http1_connection_with_context(
        stream,
        peer_addr,
        NativeHttp1RequestContext::default(),
        policy,
        handler,
    )
    .await
}

pub(super) async fn serve_native_http1_connection_with_context<S, H>(
    mut stream: S,
    peer_addr: Option<SocketAddr>,
    request_context: NativeHttp1RequestContext,
    policy: DownstreamHttp1Policy,
    handler: Arc<H>,
) -> Result<(), NativeHttp1Error>
where
    S: NativeHttp1ConnectionIo + 'static,
    H: NativeHttp1Handler,
{
    let limits = Http1HeadLimits::from(policy);
    struct ConnectionBuffer(Vec<u8>);
    impl Drop for ConnectionBuffer {
        fn drop(&mut self) {
            sanitization::wipe::vec(&mut self.0);
        }
    }
    let mut connection = ConnectionBuffer(Vec::with_capacity(READ_CHUNK_BYTES));
    let buffer = &mut connection.0;

    loop {
        let head_result = timeout(
            policy.request_head_timeout(),
            read_until_head(&mut stream, buffer, limits),
        )
        .await
        .map_err(|_| {
            NativeHttp1Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request head timeout",
            ))
        })?;
        let Some(head) = (match head_result {
            Ok(head) => head,
            Err(NativeHttp1Error::Parse(error)) => {
                write_request_head_error(&mut stream, &error).await?;
                return Ok(());
            }
            Err(error) => return Err(error),
        }) else {
            return Ok(());
        };
        let head_len = head.head_len();
        let close_after_response = head.connection_directive() == Http1ConnectionDirective::Close;
        let body_framing = head.body_framing();
        let request = owned_request_from_head(
            &head,
            peer_addr,
            &request_context,
            policy.allow_underscore_headers(),
        );
        drop(head);
        let pinned_handler = handler.pin_request_handler();
        let request_handler = pinned_handler
            .as_deref()
            .unwrap_or_else(|| handler.as_ref());
        let request_body_budget = request_handler.request_body_budget();
        let request_body_timeout = request_handler
            .request_body_timeout(&request)
            .unwrap_or(policy.request_body_timeout());
        #[cfg(feature = "php-fpm")]
        let upload = (!matches!(
            body_framing,
            Http1BodyFraming::NoBody | Http1BodyFraming::ContentLength(0)
        ))
        .then(|| request_handler.php_upload_plan(&request))
        .flatten();
        let limit = policy.max_body_bytes();
        #[cfg(feature = "php-fpm")]
        let limit = upload.as_ref().map_or(limit, |plan| limit.min(plan.limit));
        let reservation_bytes = match body_framing {
            Http1BodyFraming::NoBody => 0,
            Http1BodyFraming::ContentLength(length) => {
                let Some(length) = usize::try_from(length).ok().filter(|n| *n <= limit) else {
                    fluxheim_observability::operational::security(
                        fluxheim_observability::event::SecurityReason::RequestLimit,
                    );
                    write_response(
                        &mut stream,
                        NativeHttp1Response::new(413, "Payload Too Large", b"payload too large\n")
                            .close_connection(),
                        true,
                    )
                    .await?;
                    body::finish_rejection(&mut stream).await;
                    return Ok(());
                };
                length
            }
            Http1BodyFraming::Chunked => 0,
        };
        let mut request_body_reservation =
            match request_body_budget.reserve(reservation_bytes).await {
                Ok(reservation) => reservation,
                Err(_) => {
                    fluxheim_observability::operational::security(
                        fluxheim_observability::event::SecurityReason::AdmissionRejected,
                    );
                    write_response(
                        &mut stream,
                        NativeHttp1Response::new(
                            503,
                            "Service Unavailable",
                            b"request body capacity unavailable\n",
                        )
                        .with_retry_after_secs(1)
                        .close_connection(),
                        true,
                    )
                    .await?;
                    body::finish_rejection(&mut stream).await;
                    return Ok(());
                }
            };
        let mut body = match read_body(
            body::BodyPlan {
                limit,
                timeout: request_body_timeout,
                #[cfg(feature = "php-fpm")]
                upload,
            },
            &mut stream,
            buffer,
            head_len,
            body_framing,
            &mut request_body_reservation,
        )
        .await
        {
            Ok(body) => body,
            Err(NativeHttp1Error::Parse(Http1ParseError::BodyTooLarge)) => {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::RequestLimit,
                );
                write_response(
                    &mut stream,
                    NativeHttp1Response::new(413, "Payload Too Large", b"payload too large\n")
                        .close_connection(),
                    true,
                )
                .await?;
                body::finish_rejection(&mut stream).await;
                return Ok(());
            }
            Err(NativeHttp1Error::Parse(error)) => {
                write_response(
                    &mut stream,
                    NativeHttp1Response::new(400, "Bad Request", b"bad request\n")
                        .close_connection(),
                    true,
                )
                .await?;
                return Err(error.into());
            }
            Err(NativeHttp1Error::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
                write_response(
                    &mut stream,
                    NativeHttp1Response::new(408, "Request Timeout", b"request timeout\n")
                        .close_connection(),
                    true,
                )
                .await?;
                return Ok(());
            }
            Err(NativeHttp1Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                fluxheim_observability::operational::security(
                    fluxheim_observability::event::SecurityReason::AdmissionRejected,
                );
                write_response(
                    &mut stream,
                    NativeHttp1Response::new(
                        503,
                        "Service Unavailable",
                        b"request body capacity unavailable\n",
                    )
                    .with_retry_after_secs(1)
                    .close_connection(),
                    true,
                )
                .await?;
                body::finish_rejection(&mut stream).await;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        body.attach_admission(request_body_reservation);
        let mut request = request;
        request.body = body;
        request_handler.prepare_request_context(&mut request);
        if request_handler.handles_connection_takeover(&request) {
            let prebuffered = std::mem::take(buffer);
            let stream = Box::new(stream);
            return request_handler
                .handle_connection_takeover(request, prebuffered, stream)
                .await;
        }

        let response =
            tokio::time::timeout(policy.handler_timeout(), request_handler.handle(request))
                .await
                .unwrap_or_else(|_| {
                    NativeHttp1Response::new(504, "Gateway Timeout", b"handler timeout\n")
                        .close_connection()
                });
        let should_close = close_after_response || response.close_requested();
        write_response(&mut stream, response, should_close).await?;
        if should_close {
            return Ok(());
        }
    }
}

pub(super) async fn proxy_source_with_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    proxy_protocol: &ProxyProtocolPolicy,
    peer_addr: SocketAddr,
    policy: DownstreamHttp1Policy,
) -> Result<Option<SocketAddr>, NativeHttp1Error> {
    timeout(
        policy.request_head_timeout(),
        read_proxy_protocol_source(stream, proxy_protocol, peer_addr),
    )
    .await
    .map_err(|_| {
        NativeHttp1Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "PROXY protocol header timeout",
        ))
    })?
}

async fn serve_native_http1_proxy_protocol_connection<S, H>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    proxy_protocol: ProxyProtocolPolicy,
    mut permit: listener::ConnectionPermit,
    policy: DownstreamHttp1Policy,
    handler: Arc<H>,
) -> Result<(), NativeHttp1Error>
where
    S: NativeHttp1ConnectionIo + 'static,
    H: NativeHttp1Handler,
{
    let source = proxy_source_with_timeout(&mut stream, &proxy_protocol, peer_addr, policy).await?;
    if proxy_protocol.enabled() && !permit.verify(source) {
        return Ok(());
    }
    let request_context = NativeHttp1RequestContext {
        local_addr,
        effective_client_addr: source,
        ..NativeHttp1RequestContext::default()
    };
    serve_native_http1_connection_with_context(
        stream,
        Some(peer_addr),
        request_context,
        policy,
        handler,
    )
    .await
}

#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl-backend"))]
pub(super) fn sha256_hex(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(input);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

#[cfg(any(feature = "tls-rustls-backend", feature = "tls-openssl-backend"))]
fn valid_organization(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && value.bytes().all(|byte| matches!(byte, b' '..=b'~'))
}
