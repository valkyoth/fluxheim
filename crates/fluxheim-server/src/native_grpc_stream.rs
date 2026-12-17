//! A live gRPC exchange is owned by one downstream H2 stream task. Both halves
//! are polled there, so cancellation drops the upload, response and permits together.
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::client_capacity::{Slot, process};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, timeout, timeout_at};

use crate::native_http2_client::{
    outbound_request_head, validate_outbound_request, validate_response_header_count,
};
use crate::native_http2_stack::{
    native_http2_stream_error_response, send_data_bounded, validate_response_headers,
};
use crate::{
    DownstreamHttp2Policy as Policy, NativeHttp1Handler, NativeHttp1Request, NativeHttp2Response,
    NativeHttp2StackError as Error, NativeHttp2UpstreamRequest, NativeHttp2UpstreamResponse,
    NativeRequestBodyBudget,
};

pub(crate) struct Incoming {
    recv: h2::RecvStream,
    declared: Option<usize>,
    limit: usize,
    upload_timeout: Duration,
    deadline: Instant,
    slot: Option<Slot>,
    budget: crate::request_body_budget::NativeRequestBodyReservation,
}

impl Incoming {
    pub(crate) fn admit(&mut self, client: Option<std::net::IpAddr>) -> bool {
        self.slot = process().grpc.acquire(client);
        self.slot.is_some()
    }

    pub(crate) fn restrict(&mut self, limit: Option<u64>, timeout: Option<Duration>) -> bool {
        if let Some(limit) = limit.and_then(|n| usize::try_from(n).ok()) {
            self.limit = self.limit.min(limit);
        }
        if let Some(timeout) = timeout {
            self.upload_timeout = self.upload_timeout.min(timeout);
        }
        self.declared.is_none_or(|n| n <= self.limit)
    }
}

fn grpc_timeout(value: &str) -> Option<Duration> {
    let (unit, digits) = value.as_bytes().split_last()?;
    if !(1..=8).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: u64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    Some(match unit {
        b'H' => Duration::from_secs(n.checked_mul(3600)?),
        b'M' => Duration::from_secs(n.checked_mul(60)?),
        b'S' => Duration::from_secs(n),
        b'm' => Duration::from_millis(n),
        b'u' => Duration::from_micros(n),
        b'n' => Duration::from_nanos(n),
        _ => return None,
    })
}

pub(crate) async fn dispatch(
    route: Arc<dyn NativeHttp1Handler>,
    mut head: NativeHttp1Request,
    recv: h2::RecvStream,
    policy: Policy,
    declared: Option<usize>,
    budget: NativeRequestBodyBudget,
) -> NativeHttp2Response {
    let mut lifetime = policy.handler_timeout();
    {
        let mut values = head
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("grpc-timeout"));
        if let Some((_, value)) = values.next() {
            let Some(requested) = grpc_timeout(value).filter(|_| values.next().is_none()) else {
                return NativeHttp2Response::new(StatusCode::BAD_REQUEST, Bytes::new());
            };
            lifetime = lifetime.min(requested);
        }
    }
    let Some(deadline) = Instant::now().checked_add(lifetime) else {
        return native_http2_stream_error_response(&Error::HandlerTimeout);
    };
    let serve = async move {
        let Ok(budget) = budget.reserve(policy.max_frame_size() as usize).await else {
            return native_http2_stream_error_response(&Error::BodyCapacityUnavailable);
        };
        head.body.grpc = Some(Box::new(Incoming {
            recv,
            declared,
            limit: policy.max_body_bytes(),
            upload_timeout: policy.request_body_timeout(),
            deadline,
            slot: None,
            budget,
        }));
        route.prepare_request_context(&mut head);
        crate::native_http2_route_adapter::native_http1_response_to_http2(route.handle(head).await)
    };
    if deadline > Instant::now()
        && let Ok(response) = timeout_at(deadline, serve).await
    {
        return response;
    }
    NativeHttp2Response::new(StatusCode::OK, Bytes::new())
        .with_header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        )
        .with_header(
            http::HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("4"),
        )
}

type Upload = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;

struct Exchange {
    upload: Option<Upload>,
    recv: h2::RecvStream,
    policy: Policy,
    deadline: Instant,
    remove: Vec<http::HeaderName>,
    _call: Slot,
    _budget: crate::request_body_budget::NativeRequestBodyReservation,
    _stream: OwnedSemaphorePermit,
    permits: Vec<Box<dyn Send>>,
}

// The response metadata is cloneable. Its live transport can only be claimed
// once, and the mutex is released before any network operation.
#[derive(Clone)]
pub(crate) struct Reply(Arc<Mutex<Option<Exchange>>>);

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrpcReply")
    }
}

impl PartialEq for Reply {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Reply {}

impl Reply {
    pub(crate) fn hold(&self, permit: impl Send + 'static) {
        if let Ok(mut state) = self.0.lock()
            && let Some(live) = state.as_mut()
        {
            live.permits.push(Box::new(permit));
        }
    }

    pub(crate) fn remove_trailer(&self, name: &str) {
        if let Ok(name) = http::HeaderName::from_bytes(name.as_bytes())
            && let Ok(mut state) = self.0.lock()
            && let Some(live) = state.as_mut()
        {
            live.remove.push(name);
        }
    }

    pub(crate) async fn relay(
        self,
        send: h2::SendStream<Bytes>,
        completion: Option<&crate::native_request_telemetry::Completion>,
    ) -> Result<u64, Error> {
        let mut live = self
            .0
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
            .ok_or(Error::ResponseCapacityClosed)?;
        let download = download(live.recv, send, live.policy, live.remove, completion);
        timeout_at(live.deadline, drive(&mut live.upload, download))
            .await
            .map_err(|_| Error::HandlerTimeout)?
    }
}

async fn drive<T>(
    upload: &mut Option<Upload>,
    response: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::pin!(response);
    if let Some(sending) = upload {
        tokio::select! {
            result = &mut response => return result,
            result = sending => result?,
        }
        *upload = None;
    }
    response.await
}

pub(crate) async fn open(
    client: h2::client::SendRequest<Bytes>,
    policy: Policy,
    request: NativeHttp2UpstreamRequest,
    incoming: Box<Incoming>,
    permit: OwnedSemaphorePermit,
) -> Result<(NativeHttp2UpstreamResponse, Option<Reply>), Error> {
    let Incoming {
        recv,
        declared,
        limit,
        upload_timeout,
        deadline,
        slot,
        budget,
    } = *incoming;
    let slot = slot.ok_or(Error::BodyCapacityUnavailable)?;
    let limit = limit.min(policy.max_body_bytes());
    if declared.is_some_and(|len| len > limit) {
        return Err(Error::BodyTooLarge { limit });
    }
    validate_outbound_request(&request, policy)?;
    let head = outbound_request_head(&request)?;
    let mut client = timeout(policy.handler_timeout(), client.ready())
        .await
        .map_err(|_| Error::RequestReadyTimeout)?
        .map_err(Error::RequestReady)?;
    let started = Instant::now();
    let (response, send) = client
        .send_request(head, false)
        .map_err(Error::SendRequest)?;
    let mut upload: Option<Upload> = Some(Box::pin(async move {
        timeout(
            upload_timeout.min(policy.response_write_lifetime()),
            upload_body(recv, send, limit, declared),
        )
        .await
        .map_err(|_| Error::BodyReadTimeout)?
    }));
    let response = timeout(
        policy.handler_timeout(),
        drive(&mut upload, async { response.await.map_err(Error::Stream) }),
    )
    .await
    .map_err(|_| Error::HandlerTimeout)??;
    let (parts, recv) = response.into_parts();
    validate_response_header_count(&parts.headers, policy)?;
    validate_response_headers(&parts.headers)?;
    let head =
        NativeHttp2UpstreamResponse::streamed_head(parts.status, parts.headers, started.elapsed());
    if recv.is_end_stream() {
        return Ok((head, None));
    }
    let deadline = Instant::now()
        .checked_add(policy.response_body_timeout())
        .map_or(deadline, |d| d.min(deadline));
    let live = Exchange {
        upload,
        recv,
        policy,
        deadline,
        remove: Vec::new(),
        permits: Vec::new(),
        _call: slot,
        _budget: budget,
        _stream: permit,
    };
    Ok((head, Some(Reply(Arc::new(Mutex::new(Some(live)))))))
}

async fn pump(
    recv: &mut h2::RecvStream,
    send: &mut h2::SendStream<Bytes>,
    limit: usize,
) -> Result<usize, Error> {
    let mut total = 0usize;
    loop {
        let next = tokio::select! {
            chunk = recv.data() => chunk,
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Err(Error::ResponseCapacityClosed),
        };
        let Some(chunk) = next else { return Ok(total) };
        let data = chunk.map_err(Error::BodyData)?;
        let n = data.len();
        total = total
            .checked_add(n)
            .filter(|size| *size <= limit)
            .ok_or(Error::BodyTooLarge { limit })?;
        // Never grant the sender more window while the next hop is blocked.
        send_data_bounded(send, data, false).await?;
        recv.flow_control()
            .release_capacity(n)
            .map_err(Error::BodyData)?;
    }
}

async fn upload_body(
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
    limit: usize,
    declared: Option<usize>,
) -> Result<(), Error> {
    let total = pump(&mut recv, &mut send, limit).await?;
    if declared.is_some_and(|len| len != total) {
        return Err(Error::InvalidContentLength);
    }
    // Native gRPC requests end with DATA. Do not append late client metadata
    // after authorization and the route's request-header policy have run.
    if recv
        .trailers()
        .await
        .map_err(Error::BodyTrailers)?
        .is_some()
    {
        return Err(Error::ProhibitedResponseHeader {
            name: "request trailers".into(),
        });
    }
    send.send_data(Bytes::new(), true)
        .map_err(Error::SendRequest)
}

async fn download(
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<Bytes>,
    policy: Policy,
    remove: Vec<http::HeaderName>,
    completion: Option<&crate::native_request_telemetry::Completion>,
) -> Result<u64, Error> {
    let total = pump(&mut recv, &mut send, policy.max_body_bytes()).await?;
    if let Some(mut trailers) = recv.trailers().await.map_err(Error::BodyTrailers)? {
        validate_response_header_count(&trailers, policy)?;
        validate_response_headers(&trailers)?;
        filter_trailers(&mut trailers);
        for name in remove {
            trailers.remove(name);
        }
        if let Some(completion) = completion {
            completion.grpc_trailers(&trailers);
        }
        send.send_trailers(trailers).map_err(Error::SendResponse)?;
    } else {
        send.send_data(Bytes::new(), true)
            .map_err(Error::SendResponse)?;
    }
    Ok(total as u64)
}

pub(crate) fn filter_trailers(trailers: &mut HeaderMap) {
    for name in [
        "content-length",
        "content-type",
        "content-encoding",
        "content-range",
        "host",
        "date",
        "te",
        "trailer",
        "proxy-authenticate",
        "proxy-authorization",
    ] {
        trailers.remove(name);
    }
}

#[cfg(test)]
#[path = "native_grpc_stream_tests.rs"]
mod tests;
