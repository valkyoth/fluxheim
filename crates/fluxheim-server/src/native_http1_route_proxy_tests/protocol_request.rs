use super::*;
use crate::{
    DownstreamHttp2Policy, NativeHttp1RequestContext, NativeHttp2RouteAdapter,
    serve_native_http2_connection,
};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

pub(super) async fn request<H: crate::NativeHttp1Handler + 'static>(
    router: Arc<H>,
    path: &str,
    h2: bool,
) -> (u16, String) {
    let (status, _, body) = exchange(router, path, h2, "GET", &[]).await;
    (status, body)
}

pub(super) async fn exchange<H: crate::NativeHttp1Handler + 'static>(
    router: Arc<H>,
    path: &str,
    h2: bool,
    method: &str,
    headers: &[(&str, &str)],
) -> (u16, http::HeaderMap, String) {
    exchange_with_body(router, path, h2, method, headers, "route.test", "").await
}

pub(super) async fn exchange_with_body<H: crate::NativeHttp1Handler + 'static>(
    router: Arc<H>,
    path: &str,
    h2: bool,
    method: &str,
    headers: &[(&str, &str)],
    host: &str,
    body: &'static str,
) -> (u16, http::HeaderMap, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut tasks = JoinSet::new();
        let result = if h2 {
            tasks.spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                let adapter = NativeHttp2RouteAdapter::new(
                    router,
                    Some(peer),
                    NativeHttp1RequestContext::default(),
                );
                let _ = serve_native_http2_connection(
                    stream,
                    DownstreamHttp2Policy::default(),
                    Arc::new(adapter),
                )
                .await;
            });
            let (client, connection) =
                h2::client::handshake(TcpStream::connect(address).await.unwrap())
                    .await
                    .unwrap();
            tasks.spawn(async move {
                let _ = connection.await;
            });
            let mut client = client.ready().await.unwrap();
            let mut request = http::Request::builder()
                .method(method)
                .uri(format!("http://{host}{path}"));
            for &(name, value) in headers {
                request = request.header(name, value);
            }
            let (response, mut send) = client
                .send_request(request.body(()).unwrap(), body.is_empty())
                .unwrap();
            if !body.is_empty() {
                send.send_data(bytes::Bytes::from_static(body.as_bytes()), true)
                    .unwrap();
            }
            let response = response.await.unwrap();
            let status = response.status().as_u16();
            let (parts, mut body) = response.into_parts();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                assert!(bytes.len() + chunk.len() <= 1024);
                body.flow_control().release_capacity(chunk.len()).unwrap();
                bytes.extend_from_slice(&chunk);
            }
            (status, parts.headers, String::from_utf8(bytes).unwrap())
        } else {
            tasks.spawn(async move {
                let _ = serve_native_http1_listener(
                    listener,
                    DownstreamHttp1Policy::default(),
                    router,
                    std::future::pending::<()>(),
                )
                .await;
            });
            let mut request =
                format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
            for (name, value) in headers {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            if !body.is_empty() {
                request.push_str(&format!("Content-Length: {}\r\n", body.len()));
            }
            request.push_str("\r\n");
            request.push_str(body);
            let response = downstream_request(address, &request).await;
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            let mut fields = http::HeaderMap::new();
            for line in head.lines().skip(1) {
                let (name, value) = line.split_once(':').unwrap();
                fields.append(
                    name.parse::<http::HeaderName>().unwrap(),
                    value.trim().parse().unwrap(),
                );
            }
            (status, fields, body.to_owned())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    })
    .await
    .expect("bounded HTTP policy exchange")
}
