use fluxheim_runtime::NativeBackgroundSupervisor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{NativeHttp1ProxyRuntime, ServerPlan};

pub(crate) async fn upstream_response(body: &'static str) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    addr
}

pub(crate) async fn upstream_assert_client_identity(
    expected: &'static str,
) -> std::net::SocketAddr {
    #[cfg(feature = "privacy-mode")]
    let _ = expected;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap();
        #[cfg(not(feature = "privacy-mode"))]
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("x-real-ip: {expected}"))),
            "missing x-real-ip header in request:\n{request}"
        );
        #[cfg(feature = "privacy-mode")]
        assert!(
            !request
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("x-real-ip:")),
            "privacy mode forwarded x-real-ip in request:\n{request}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nproxy-ok")
            .await
            .unwrap();
    });
    addr
}

async fn downstream_get(proxy: std::net::SocketAddr) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: native.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

async fn downstream_proxy_v1_get(proxy: std::net::SocketAddr, source: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request = format!(
        "PROXY TCP4 {source} 127.0.0.1 43210 8080\r\n\
         GET / HTTP/1.1\r\nHost: native.test\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

async fn downstream_proxy_v2_get(
    proxy: std::net::SocketAddr,
    source: std::net::SocketAddr,
    destination: std::net::SocketAddr,
) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let mut request = fluxheim_protocol::proxy_protocol_v2_header(Some(source), Some(destination));
    request.extend_from_slice(b"GET / HTTP/1.1\r\nHost: native.test\r\nConnection: close\r\n\r\n");
    stream.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn header_only_proxy_accepts_two_sockets_without_a_preamble_and_rejects_a_third() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut config = fluxheim_config::Config::default();
        config.server.listen = vec!["127.0.0.1:0".into()];
        config.server.trusted_proxies = vec!["127.0.0.1".into()];
        config.server.limits.max_connections_per_client = 1;
        config.server.limits.max_connections_per_trusted_proxy = Some(2);
        config.proxy.upstream = Some(upstream_assert_client_identity("203.0.113.10").await.to_string());
        let plan = ServerPlan::from_config(&config).unwrap();
        let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan).await.unwrap();
        let address = runtime.local_addrs()[0];
        let supervisor = NativeBackgroundSupervisor::new();
        let handle = runtime.start(&supervisor);
        let first = TcpStream::connect(address).await.unwrap();
        let mut second = TcpStream::connect(address).await.unwrap();
        let mut third = TcpStream::connect(address).await.unwrap();
        match third.read(&mut [0]).await {
            Ok(n) => assert_eq!(n, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        second.write_all(b"GET / HTTP/1.1\r\nHost: native.test\r\nX-Forwarded-For: 203.0.113.10\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = String::new();
        second.read_to_string(&mut response).await.unwrap();
        assert!(response.ends_with("proxy-ok"));
        drop(first);
        assert!(supervisor.shutdown());
        for result in handle.join().await {
            result.unwrap();
        }
    }).await.expect("bounded header-only proxy exchange");
}

#[tokio::test]
async fn native_http1_proxy_runtime_binds_launch_plan_and_serves_proxy_listener() {
    let upstream = upstream_response("runtime-ok").await;
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:0".to_owned()];
    config.proxy.upstream = Some(upstream.to_string());

    let plan = ServerPlan::from_config(&config).expect("valid server plan");
    assert!(plan.native_runtime_cutover_summary().is_ready());
    let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
        .await
        .expect("bind native proxy runtime");
    assert_eq!(
        runtime.planned_addrs(),
        [std::net::SocketAddr::from(([127, 0, 0, 1], 0))]
    );
    let local_addr = runtime.local_addrs()[0];

    let supervisor = NativeBackgroundSupervisor::new();
    let handle = runtime.start(&supervisor);
    assert_eq!(handle.local_addrs(), [local_addr]);

    let response = downstream_get(local_addr).await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("runtime-ok"));

    assert!(supervisor.shutdown());
    for result in handle.join().await {
        result.expect("native listener stopped cleanly");
    }
}

#[tokio::test]
async fn native_http1_proxy_runtime_adopts_exact_inherited_listener() {
    let upstream = upstream_response("inherited-ok").await;
    let inherited = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let inherited_addr = inherited.local_addr().unwrap();
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec![inherited_addr.to_string()];
    config.proxy.upstream = Some(upstream.to_string());

    let plan = ServerPlan::from_config(&config).expect("valid inherited listener plan");
    let runtime = NativeHttp1ProxyRuntime::bind_from_config_with_inherited_listeners(
        &config,
        &plan,
        vec![inherited],
    )
    .await
    .expect("adopt inherited listener");
    assert_eq!(runtime.local_addrs(), [inherited_addr]);

    let supervisor = NativeBackgroundSupervisor::new();
    let handle = runtime.start(&supervisor);
    let response = downstream_get(inherited_addr).await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("inherited-ok"));

    assert!(supervisor.shutdown());
    for result in handle.join().await {
        result.expect("inherited listener stopped cleanly");
    }
}

#[tokio::test]
async fn native_http1_proxy_runtime_rejects_inherited_listener_count_mismatch() {
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:18080".to_owned()];
    let plan = ServerPlan::from_config(&config).expect("valid listener plan");

    let error = NativeHttp1ProxyRuntime::bind_from_config_with_inherited_listeners(
        &config,
        &plan,
        Vec::new(),
    )
    .await
    .err()
    .expect("missing inherited listener must fail closed");

    assert!(error.to_string().contains("supplied 0 TCP listener(s)"));
}

#[tokio::test]
async fn native_http1_proxy_runtime_rejects_wrong_or_duplicate_inherited_addresses() {
    let expected = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let expected_addr = expected.local_addr().unwrap();
    drop(expected);
    let wrong = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec![expected_addr.to_string()];
    let plan = ServerPlan::from_config(&config).expect("valid listener plan");

    let error = NativeHttp1ProxyRuntime::bind_from_config_with_inherited_listeners(
        &config,
        &plan,
        vec![wrong],
    )
    .await
    .err()
    .expect("wrong inherited address must fail closed");
    assert!(
        error
            .to_string()
            .contains("did not supply required proxy listener")
    );

    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let duplicate_addr = first.local_addr().unwrap();
    let duplicate = first.try_clone().unwrap();
    config.server.listen = vec![duplicate_addr.to_string(), "127.0.0.1:18081".to_owned()];
    let plan = ServerPlan::from_config(&config).expect("valid two-listener plan");
    let error = NativeHttp1ProxyRuntime::bind_from_config_with_inherited_listeners(
        &config,
        &plan,
        vec![first, duplicate],
    )
    .await
    .err()
    .expect("duplicate inherited addresses must fail closed");
    assert!(error.to_string().contains("duplicate listener address"));
}

#[cfg(target_os = "linux")]
#[test]
fn inherited_listener_check_rejects_connected_stream() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();

    assert!(!crate::native_runtime_http1_proxy::inherited_socket_is_listening(&client).unwrap());
    assert!(crate::native_runtime_http1_proxy::inherited_socket_is_listening(&listener).unwrap());
}

#[tokio::test]
async fn cancelling_runtime_join_aborts_public_listener() {
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:0".to_owned()];
    config.proxy.upstreams = vec!["127.0.0.1:9".to_owned()];
    let plan = ServerPlan::from_config(&config).unwrap();
    let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
        .await
        .unwrap();
    let supervisor = NativeBackgroundSupervisor::new();
    let handle = runtime.start(&supervisor);
    let address = handle.local_addrs()[0];
    let join = tokio::spawn(handle.join());

    tokio::task::yield_now().await;
    join.abort();
    let _ = join.await;

    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn native_http1_proxy_runtime_matches_inherited_listeners_by_address_not_fd_order() {
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec![first_addr.to_string(), second_addr.to_string()];
    let plan = ServerPlan::from_config(&config).expect("valid two-listener plan");

    let runtime = NativeHttp1ProxyRuntime::bind_from_config_with_inherited_listeners(
        &config,
        &plan,
        vec![second, first],
    )
    .await
    .expect("adopt reversed inherited listeners");

    assert_eq!(runtime.local_addrs(), [first_addr, second_addr]);
}

#[cfg(feature = "load-balancer")]
#[tokio::test]
async fn native_http1_proxy_runtime_collects_native_load_balancer_service() {
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:0".to_owned()];
    config.proxy.upstreams = vec!["127.0.0.1:3001".to_owned(), "127.0.0.1:3002".to_owned()];

    let plan = ServerPlan::from_config(&config).expect("valid server plan");
    assert!(plan.native_runtime_cutover_summary().is_ready());
    let mut runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
        .await
        .expect("bind native proxy runtime");

    let services = runtime.take_load_balancer_services();
    assert_eq!(services.len(), 1);
    assert!(services[0].name().contains("root"));
    assert!(runtime.take_load_balancer_services().is_empty());
}

#[cfg(feature = "load-balancer")]
#[tokio::test]
async fn native_http1_proxy_runtime_serves_nginx_consistent_hash_pool() {
    let first = upstream_response("ketama-one").await;
    let second = upstream_response("ketama-two").await;
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:0".to_owned()];
    config.proxy.upstreams = vec![first.to_string(), second.to_string()];
    config.proxy.load_balance.selection =
        fluxheim_config::LoadBalanceSelection::NginxConsistentUriHash;
    config.proxy.load_balance.max_iterations = 8;

    let plan = ServerPlan::from_config(&config).expect("valid server plan");
    assert!(plan.native_runtime_cutover_summary().is_ready());
    let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
        .await
        .expect("bind native proxy runtime");
    let local_addr = runtime.local_addrs()[0];

    let supervisor = NativeBackgroundSupervisor::new();
    let handle = runtime.start(&supervisor);

    let response = downstream_get(local_addr).await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("ketama-one") || response.ends_with("ketama-two"));

    assert!(supervisor.shutdown());
    for result in handle.join().await {
        result.expect("native listener stopped cleanly");
    }
}

#[tokio::test]
async fn native_http1_proxy_runtime_accepts_trusted_proxy_protocol_v1_listener() {
    let upstream = upstream_assert_client_identity("203.0.113.10").await;
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:0".to_owned()];
    config.server.proxy_protocol = fluxheim_config::DownstreamProxyProtocol::V1;
    config.server.trusted_proxies = vec!["127.0.0.1".to_owned()];
    config.proxy.upstream = Some(upstream.to_string());

    let plan = ServerPlan::from_config(&config).expect("valid server plan");
    assert!(plan.native_runtime_cutover_summary().is_ready());
    let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
        .await
        .expect("bind native proxy runtime");
    let local_addr = runtime.local_addrs()[0];

    let supervisor = NativeBackgroundSupervisor::new();
    let handle = runtime.start(&supervisor);

    let response = downstream_proxy_v1_get(local_addr, "203.0.113.10").await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("proxy-ok"));

    assert!(supervisor.shutdown());
    for result in handle.join().await {
        result.expect("native PROXY listener stopped cleanly");
    }
}

#[tokio::test]
async fn native_http1_proxy_runtime_accepts_trusted_proxy_protocol_v2_listener() {
    let upstream = upstream_assert_client_identity("203.0.113.20").await;
    let mut config = fluxheim_config::Config::default();
    config.server.listen = vec!["127.0.0.1:0".to_owned()];
    config.server.proxy_protocol = fluxheim_config::DownstreamProxyProtocol::V2;
    config.server.trusted_proxies = vec!["127.0.0.1".to_owned()];
    config.proxy.upstream = Some(upstream.to_string());

    let plan = ServerPlan::from_config(&config).expect("valid server plan");
    assert!(plan.native_runtime_cutover_summary().is_ready());
    let runtime = NativeHttp1ProxyRuntime::bind_from_config(&config, &plan)
        .await
        .expect("bind native proxy runtime");
    let local_addr = runtime.local_addrs()[0];

    let supervisor = NativeBackgroundSupervisor::new();
    let handle = runtime.start(&supervisor);

    let response = downstream_proxy_v2_get(
        local_addr,
        std::net::SocketAddr::from(([203, 0, 113, 20], 43210)),
        std::net::SocketAddr::from(([127, 0, 0, 1], 8080)),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("proxy-ok"));

    assert!(supervisor.shutdown());
    for result in handle.join().await {
        result.expect("native PROXY listener stopped cleanly");
    }
}
