use super::*;
use crate::config::UdpRouteMode;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::timeout;

async fn receive(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buffer = vec![0x5a; 65_535];
    let (n, peer) = timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, expected.len());
    assert_eq!(&buffer[..n], expected);
    peer
}

async fn check(mode: UdpRouteMode, bind: &str, cap: usize, oversizes: &[usize]) {
    let origin = UdpSocket::bind(bind).await.unwrap();
    let client = UdpSocket::bind(bind).await.unwrap();
    let gateway = Arc::new(UdpSocket::bind(bind).await.unwrap());
    let addr = gateway.local_addr().unwrap();

    let mut config: Config = toml::from_str(include_str!("../../examples/udp/local.toml")).unwrap();
    let route = &mut config.udp.routes[0];
    route.mode = mode;
    route.name = format!("size-{mode:?}-{addr}");
    route.upstream = Some(origin.local_addr().unwrap().to_string());
    route.max_datagram_bytes = cap;
    let app = Arc::new(UdpProxyApp::from_config(route).unwrap());
    let (shutdown, receiver) = tokio::sync::watch::channel(false);
    let listener = tokio::spawn(UdpProxyTask::run_listener(
        app.clone(),
        gateway,
        addr.to_string(),
        FluxShutdown::new(receiver),
    ));

    let mut drops = 0;
    for &len in oversizes {
        assert_eq!(client.send_to(&vec![0x66; len], addr).await.unwrap(), len);
        drops += 1;
        wait_for_drop(&app, drops).await;
        // A truncated request would have created a session and reached the origin.
        assert_eq!(app.active_sessions.load(Ordering::Acquire), 0);
        let mut buf = [0; 16];
        assert!(
            timeout(Duration::from_millis(40), origin.recv(&mut buf))
                .await
                .is_err()
        );
        if mode == UdpRouteMode::DnsLoadBalance {
            client.send_to(b"q", addr).await.unwrap();
            let peer = receive(&origin, b"q").await;
            assert_eq!(origin.send_to(&vec![0x77; len], peer).await.unwrap(), len);
            drops += 1;
            wait_for_drop(&app, drops).await;
            assert!(
                timeout(Duration::from_millis(40), client.recv(&mut buf))
                    .await
                    .is_err()
            );
        }
    }

    for len in [cap - 1, cap, 1, 0] {
        let request = vec![0xa7; len];
        assert_eq!(client.send_to(&request, addr).await.unwrap(), len);
        let peer = receive(&origin, &request).await;
        if mode == UdpRouteMode::DnsLoadBalance {
            let response = vec![0xb8; len];
            origin.send_to(&response, peer).await.unwrap();
            assert_eq!(receive(&client, &response).await, addr);
        }
    }
    assert_eq!(app.drops_total.load(Ordering::Acquire), drops);
    shutdown.send(true).unwrap();
    timeout(Duration::from_secs(2), listener)
        .await
        .unwrap()
        .unwrap();
}

async fn wait_for_drop(app: &UdpProxyApp, drops: u64) {
    timeout(Duration::from_secs(2), async {
        while app.drops_total.load(Ordering::Acquire) < drops {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("oversized datagram was not counted as a drop");
}

#[tokio::test]
async fn udp_whole_datagrams_on_native_ipv4_and_ipv6() {
    for mode in [UdpRouteMode::SyslogForward, UdpRouteMode::DnsLoadBalance] {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            check(mode, bind, 17, &[18, 4096]).await;
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_maximum_cap_still_detects_oversized_ipv6_input() {
    for mode in [UdpRouteMode::SyslogForward, UdpRouteMode::DnsLoadBalance] {
        // IPv4 itself stops at 65507. IPv6 loopback accepts larger packets.
        check(mode, "[::1]:0", 65_507, &[65_508, 65_520]).await;
        check(mode, "127.0.0.1:0", 65_507, &[]).await;
    }
}
