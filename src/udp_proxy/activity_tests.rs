use super::*;
use crate::config::UdpRouteMode;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Barrier;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::timeout;

fn settings(name: &str, cap: usize, per_source: usize) -> UdpRouteConfig {
    let mut config: Config = toml::from_str(include_str!("../../examples/udp/local.toml")).unwrap();
    let mut route = config.udp.routes.remove(0);
    route.name = name.to_owned();
    route.max_sessions = cap;
    route.max_sessions_per_source = per_source;
    route
}

fn assert_idle(app: &UdpProxyApp) {
    assert_eq!(app.active_sessions.load(Ordering::Acquire), 0);
    assert!(app.lock_source_sessions().is_empty());
    #[cfg(feature = "metrics")]
    assert_eq!(app.activity.as_ref().unwrap().get(), 0);
}

#[test]
fn udp_stress_counts_only_admitted_exchanges_across_caps_and_modes() {
    for mode in [UdpRouteMode::DnsLoadBalance, UdpRouteMode::SyslogForward] {
        for (cap, per_source) in [(0, 0), (0, 1), (3, 0), (3, 1)] {
            let mut route = settings(
                &format!("stress-{mode:?}-{cap}-{per_source}"),
                cap,
                per_source,
            );
            route.mode = mode;
            let app = UdpProxyApp::from_config(&route).unwrap();
            let start = Barrier::new(8);
            std::thread::scope(|scope| {
                for index in 0..8 {
                    let app = &app;
                    let start = &start;
                    scope.spawn(move || {
                        let source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, index % 4 + 1));
                        start.wait();
                        for _ in 0..1000 {
                            match app.acquire_session_slot(source) {
                                Ok(_guard) => {
                                    let count = app.active_sessions.load(Ordering::Acquire);
                                    assert!(count > 0 && (cap == 0 || count <= cap));
                                    std::thread::yield_now();
                                }
                                Err(UdpAcquireError::RouteLimit) => assert_ne!(cap, 0),
                                Err(UdpAcquireError::SourceLimit) => assert_ne!(per_source, 0),
                            }
                        }
                    });
                }
            });
            assert_idle(&app);
        }
    }
}

#[test]
fn udp_source_rejection_and_route_exhaustion_never_publish_phantom_slots() {
    let app = UdpProxyApp::from_config(&settings("bounded-activity", 2, 1)).unwrap();
    let a = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let b = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let first = app.acquire_session_slot(a).unwrap();
    assert!(matches!(
        app.acquire_session_slot(a),
        Err(UdpAcquireError::SourceLimit)
    ));
    #[cfg(feature = "metrics")]
    assert_eq!(app.activity.as_ref().unwrap().get(), 1);
    let second = app.acquire_session_slot(b).unwrap();
    assert!(matches!(
        app.acquire_session_slot(b),
        Err(UdpAcquireError::RouteLimit)
    ));
    #[cfg(feature = "metrics")]
    assert_eq!(app.activity.as_ref().unwrap().get(), 2);
    drop((second, first));
    assert_idle(&app);
}

#[test]
fn udp_unlimited_counter_still_checks_overflow() {
    let app = UdpProxyApp::from_config(&settings("overflow-activity", 0, 0)).unwrap();
    app.active_sessions.store(usize::MAX, Ordering::Release);
    assert!(matches!(
        app.acquire_session_slot(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Err(UdpAcquireError::RouteLimit)
    ));
    assert_eq!(app.active_sessions.load(Ordering::Acquire), usize::MAX);
    #[cfg(feature = "metrics")]
    assert_eq!(app.activity.as_ref().unwrap().get(), 0);
}

#[tokio::test]
async fn udp_shutdown_drains_pending_work_and_clears_the_gauge() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gateway = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = gateway.local_addr().unwrap();
    let mut route = settings("shutdown-activity", 0, 3);
    route.upstream = Some(origin.local_addr().unwrap().to_string());
    route.response_timeout_secs = 30;
    let app = Arc::new(UdpProxyApp::from_config(&route).unwrap());
    let (sender, receiver) = tokio::sync::watch::channel(false);
    let listener = tokio::spawn(UdpProxyTask::run_listener(
        app.clone(),
        gateway,
        addr.to_string(),
        FluxShutdown::new(receiver),
    ));
    for _ in 0..3 {
        client.send_to(b"pending", addr).await.unwrap();
        timeout(Duration::from_secs(2), origin.recv(&mut [0u8; 8]))
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(app.active_sessions.load(Ordering::Acquire), 3);
    #[cfg(feature = "metrics")]
    assert_eq!(app.activity.as_ref().unwrap().get(), 3);
    sender.send(true).unwrap();
    timeout(Duration::from_secs(2), listener)
        .await
        .unwrap()
        .unwrap();
    assert_idle(&app);
}
