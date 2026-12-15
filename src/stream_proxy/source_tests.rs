use super::*;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

#[tokio::test]
async fn rejected_stream_sources_never_open_an_origin_and_return_admission() {
    timeout(Duration::from_secs(8), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
        v2.extend([198,51,100,1,127,0,0,1,0,80,0,80]);
        for (protocol, missing, malformed, known) in [
            (DownstreamProxyProtocol::V1, b"PROXY UNKNOWN\r\n".as_slice(),
                b"PROXY invalid\r\n".as_slice(), b"PROXY TCP4 198.51.100.1 127.0.0.1 80 80\r\n".as_slice()),
            (DownstreamProxyProtocol::V2, b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0".as_slice(),
                b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\0".as_slice(), v2.as_slice()),
        ] {
            for (allow, deny) in [(true,false),(false,true),(true,true)] {
                let route = StreamRouteConfig {
                    upstream: Some(origin.local_addr().unwrap().to_string()),
                    downstream_proxy_protocol: protocol,
                    trusted_proxies: vec!["127.0.0.1".into()],
                    allow_sources: allow.then(|| "198.51.100.0/24".to_owned()).into_iter().collect(),
                    deny_sources: deny.then(|| "192.0.2.0/24".to_owned()).into_iter().collect(),
                    max_connections: 1,
                    ..Default::default()
                };
                let app = Arc::new(StreamProxyApp::from_config(&route).unwrap());
                let trusted = parse_stream_trusted_sources(&route).unwrap();
                for (bytes, sources) in [(missing,trusted.as_slice()), (malformed,trusted.as_slice()), (known,&[][..])] {
                    let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                    let (downstream, _) = listener.accept().await.unwrap();
                    client.write_all(bytes).await.unwrap();
                    client.shutdown().await.unwrap();
                    tokio::select! {
                        biased;
                        _ = origin.accept() => panic!("a rejected PROXY preamble reached the origin"),
                        () = app.clone().process_downstream(downstream, Instant::now(), protocol, sources) => {}
                    }
                    assert!(app.acquire_slot().is_some());
                }
            }
        }
        assert!(timeout(Duration::from_millis(50), origin.accept()).await.is_err());
    }).await.unwrap();
}
