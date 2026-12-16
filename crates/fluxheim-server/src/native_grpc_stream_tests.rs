use super::*;
use crate::{
    DownstreamHttp2Policy, NativeHttp1Proxy, NativeHttp1RequestContext, NativeHttp1RouteProxy,
    NativeHttp1RouteProxyRoute, NativeHttp1Upstream, NativeHttp2RouteAdapter,
    serve_native_http2_connection,
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinSet};

type Origin = (
    http::Request<h2::RecvStream>,
    h2::server::SendResponse<Bytes>,
);

struct Routed {
    client: h2::client::SendRequest<Bytes>,
    origin: mpsc::Receiver<Origin>,
    _tasks: JoinSet<()>,
}

impl Routed {
    async fn new(window: u32) -> Self {
        Self::with_peer(window, None).await
    }

    async fn with_peer(window: u32, peer: Option<std::net::SocketAddr>) -> Self {
        Self::configured(window, peer, |_| {}).await
    }

    async fn configured(
        window: u32,
        peer: Option<std::net::SocketAddr>,
        configure: impl FnOnce(&mut NativeHttp1Proxy),
    ) -> Self {
        let mut tasks = JoinSet::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = NativeHttp1Upstream::new(listener.local_addr().unwrap().to_string())
            .with_http2_policy(Policy::default().with_max_concurrent_streams(1));
        let (tx, origin) = mpsc::channel(4);
        tasks.spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(io).await.unwrap();
            while let Some(Ok(call)) = conn.accept().await {
                if tx.send(call).await.is_err() {
                    break;
                }
            }
        });
        let mut proxy = NativeHttp1Proxy::new(upstream);
        configure(&mut proxy);
        let route = NativeHttp1RouteProxyRoute::prefix("/rpc/", Vec::new(), proxy)
            .with_max_request_body_bytes(128 * 1024)
            .with_grpc_policy(fluxheim_config::GrpcRouteConfig {
                enabled: true,
                streaming: true,
                ..Default::default()
            });
        let router = NativeHttp1RouteProxy::new(vec![route], None);
        let adapter = NativeHttp2RouteAdapter::new(
            Arc::new(router),
            peer,
            NativeHttp1RequestContext::default(),
        );
        let (gateway, client) = tokio::io::duplex(16 * 1024);
        tasks.spawn(async move {
            let _ = serve_native_http2_connection(
                gateway,
                DownstreamHttp2Policy::default(),
                Arc::new(adapter),
            )
            .await;
        });
        let (client, conn) = h2::client::Builder::new()
            .initial_window_size(window)
            .handshake(client)
            .await
            .unwrap();
        tasks.spawn(async move {
            let _ = conn.await;
        });
        Self {
            client,
            origin,
            _tasks: tasks,
        }
    }

    async fn begin(
        &mut self,
        deadline: &str,
    ) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
        let head = http::Request::builder()
            .method("POST")
            .uri("http://gateway.test/rpc/Chat")
            .header("content-type", "application/grpc")
            .header("grpc-timeout", deadline)
            .body(())
            .unwrap();
        self.client
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(head, false)
            .unwrap()
    }
}

fn head() -> http::Response<()> {
    http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap()
}

#[tokio::test]
#[cfg(feature = "auth-request")]
async fn grpc_authorization_precedes_stream_admission() {
    use tokio::io::AsyncWriteExt;
    let peer = "192.0.2.112:4567".parse::<std::net::SocketAddr>().unwrap();
    let _slots: Vec<_> = (0..16)
        .map(|_| process().grpc.acquire(Some(peer.ip())).unwrap())
        .collect();
    let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = auth.local_addr().unwrap();
    let mut routed = Routed::configured(16384, Some(peer), |proxy| {
        proxy.auth_request = crate::native_http1_proxy_auth::NativeAuthRequest::from_config(
            &fluxheim_config::AuthRequestConfig {
                enabled: true,
                url: Some(format!("http://{address}/auth")),
                ..Default::default()
            },
        );
        assert!(proxy.auth_request.is_some());
    })
    .await;
    let (reply, _upload) = routed.begin("5S").await;
    let (mut stream, _) = timeout(Duration::from_secs(3), auth.accept())
        .await
        .unwrap()
        .unwrap();
    let _ = crate::native_http1_test_utils::read_request_head(&mut stream).await;
    stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(reply.await.unwrap().status(), 403);
    assert!(routed.origin.try_recv().is_err());
}

#[tokio::test]
async fn client_capacity_rejects_before_origin_and_recovers() {
    let peer = "192.0.2.111:4567".parse::<std::net::SocketAddr>().unwrap();
    let mut routed = Routed::with_peer(16384, Some(peer)).await;
    let slots: Vec<_> = (0..16)
        .map(|_| process().grpc.acquire(Some(peer.ip())).unwrap())
        .collect();
    let (reply, _) = routed.begin("3S").await;
    assert_eq!(reply.await.unwrap().status(), 503);
    assert!(routed.origin.try_recv().is_err());
    drop(slots);
    let (reply, _upload) = routed.begin("3S").await;
    let (_, mut answer) = timeout(Duration::from_secs(3), routed.origin.recv())
        .await
        .unwrap()
        .unwrap();
    answer.send_response(head(), true).unwrap();
    assert_eq!(reply.await.unwrap().status(), 200);
}

#[tokio::test]
async fn duplex_interleaves_data_before_end_stream_and_preserves_final_status() {
    timeout(Duration::from_secs(8), async {
        let mut routed = Routed::new(16384).await;
        let (reply, mut upload) = routed.begin("6S").await;
        let (mut input, mut answer) = routed.origin.recv().await.unwrap();
        let mut send = answer.send_response(head(), false).unwrap();
        let mut output = reply.await.unwrap().into_body();
        for n in 0..4 {
            let message = Bytes::from(vec![0, 0, 0, 0, 1, n]);
            upload.send_data(message.clone(), false).unwrap();
            let chunk = input.body_mut().data().await.unwrap().unwrap();
            assert_eq!(chunk, message);
            send.send_data(chunk, false).unwrap();
            assert_eq!(output.data().await.unwrap().unwrap(), message);
            assert!(!output.is_end_stream());
        }
        upload.send_data(Bytes::new(), true).unwrap();
        while let Some(chunk) = input.body_mut().data().await {
            assert!(chunk.unwrap().is_empty());
        }
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("7"));
        trailers.insert("content-type", HeaderValue::from_static("text/html"));
        send.send_trailers(trailers).unwrap();
        assert!(output.data().await.is_none());
        let fields = output.trailers().await.unwrap().unwrap();
        assert_eq!(fields["grpc-status"], "7");
        assert!(!fields.contains_key("content-type"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn zero_window_limits_origin_and_cancellation_releases_the_single_slot() {
    timeout(Duration::from_secs(8), async {
        let mut routed = Routed::new(0).await;
        let (reply, mut upload) = routed.begin("6S").await;
        let (_input, mut answer) = routed.origin.recv().await.unwrap();
        let mut send = answer.send_response(head(), false).unwrap();
        let _response = reply.await.unwrap();
        let (second, _second_upload) = routed.begin("6S").await;
        assert!(
            timeout(Duration::from_millis(100), routed.origin.recv())
                .await
                .is_err()
        );
        // More than the upstream stream window cannot make progress until
        // the downstream window opens. Never accumulate a full RPC here.
        let mut blocked = Box::pin(send_data_bounded(
            &mut send,
            Bytes::from(vec![1; 256 * 1024]),
            false,
        ));
        assert!(
            timeout(Duration::from_millis(100), &mut blocked)
                .await
                .is_err()
        );
        upload.send_reset(h2::Reason::CANCEL);
        assert!(blocked.await.is_err());
        let (_input, mut answer) = routed.origin.recv().await.unwrap();
        let mut response = head();
        response
            .headers_mut()
            .insert("grpc-status", HeaderValue::from_static("0"));
        answer.send_response(response, true).unwrap();
        assert_eq!(second.await.unwrap().headers()["grpc-status"], "0");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn deadline_drops_pending_exchange_and_rejects_bad_timeouts_locally() {
    timeout(Duration::from_secs(8), async {
        let mut routed = Routed::new(16384).await;
        let (reply, _upload) = routed.begin("100000000S").await;
        assert_eq!(reply.await.unwrap().status(), 400);
        let (reply, _upload) = routed.begin("0n").await;
        assert_eq!(reply.await.unwrap().headers()["grpc-status"], "4");
        let (reply, _upload) = routed.begin("500m").await;
        let (_input, mut answer) = routed.origin.recv().await.unwrap();
        assert_eq!(reply.await.unwrap().headers()["grpc-status"], "4");
        assert!(poll_fn(|cx| answer.poll_reset(cx)).await.is_ok());
        let (reply, _upload) = routed.begin("4S").await;
        let (_input, mut answer) = routed.origin.recv().await.unwrap();
        answer.send_reset(h2::Reason::REFUSED_STREAM);
        assert_eq!(reply.await.unwrap().status(), 502);
        assert!(
            timeout(Duration::from_millis(100), routed.origin.recv())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn route_stream_byte_limit_applies_across_frames() {
    timeout(Duration::from_secs(8), async {
        let mut routed = Routed::new(16384).await;
        let (reply, mut upload) = routed.begin("5S").await;
        let (mut input, _answer) = routed.origin.recv().await.unwrap();
        let send = async {
            let _ =
                send_data_bounded(&mut upload, Bytes::from(vec![0; 128 * 1024 + 1]), true).await;
        };
        let drain = async {
            let mut n = 0;
            while let Some(Ok(chunk)) = input.body_mut().data().await {
                n += chunk.len();
                let _ = input
                    .body_mut()
                    .flow_control()
                    .release_capacity(chunk.len());
            }
            assert!(n <= 128 * 1024);
        };
        let (_, _, response) = tokio::join!(send, drain, reply);
        assert!(matches!(response.unwrap().status().as_u16(), 413 | 502));
    })
    .await
    .unwrap();
}
