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
            let (response, _) = client
                .send_request(
                    http::Request::builder()
                        .uri(format!("http://route.test{path}"))
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            let response = response.await.unwrap();
            let status = response.status().as_u16();
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                assert!(bytes.len() + chunk.len() <= 1024);
                body.flow_control().release_capacity(chunk.len()).unwrap();
                bytes.extend_from_slice(&chunk);
            }
            (status, String::from_utf8(bytes).unwrap())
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
            let response = downstream_get(address, path).await;
            let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
            (
                status,
                response.split_once("\r\n\r\n").unwrap().1.to_owned(),
            )
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    })
    .await
    .expect("bounded HTTP policy exchange")
}
