use super::{RuntimeUdpUpstream, UdpProxyApp, UdpRouteMode, upstream_bind_addr};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::Instant;

struct Budget {
    end: Instant,
    phase: Duration,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    Setup,
    Send,
    Receive,
    Reply,
}

impl Budget {
    fn new(received: Instant, app: &UdpProxyApp) -> Self {
        Self {
            end: received
                .checked_add(app.datagram_timeout)
                .unwrap_or(received),
            phase: app.response_timeout,
        }
    }

    async fn run<T>(
        &self,
        phase: Phase,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let now = Instant::now();
        let end = match phase {
            Phase::Setup | Phase::Receive => {
                now.checked_add(self.phase).unwrap_or(now).min(self.end)
            }
            Phase::Send | Phase::Reply => self.end,
        };
        // A ready send must not run after expiry, even on a delayed first poll.
        let mut work = std::pin::pin!(work);
        tokio::time::timeout_at(
            end,
            std::future::poll_fn(|cx| {
                if Instant::now() >= end {
                    return std::task::Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                work.as_mut().poll(cx)
            }),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}

impl UdpProxyApp {
    pub(super) async fn exchange(
        &self,
        downstream: &UdpSocket,
        listener_local: SocketAddr,
        source: SocketAddr,
        payload: &[u8],
        upstream: &RuntimeUdpUpstream,
        received: Instant,
    ) -> io::Result<()> {
        let budget = Budget::new(received, self);
        let socket = budget
            .run(Phase::Setup, async {
                let socket =
                    UdpSocket::bind(upstream_bind_addr(&upstream.authority, listener_local))
                        .await?;
                socket.connect(upstream.authority.as_str()).await?;
                Ok(socket)
            })
            .await?;
        budget.run(Phase::Send, socket.send(payload)).await?;
        self.record_datagram("upstream", "sent");
        if self.mode == UdpRouteMode::SyslogForward {
            return Ok(());
        }

        let mut response = self.receive_buffer();
        let size = budget.run(Phase::Receive, socket.recv(&mut response)).await;
        #[cfg(windows)]
        let size = match size {
            Err(error) if super::oversized_receive(&error) => Ok(response.len()),
            other => other,
        };
        let len = size?;
        if len > self.max_datagram_bytes {
            self.record_drop("oversized_upstream");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP upstream response exceeded route datagram cap",
            ));
        }
        if !self.allow_response_to_source(source.ip()) {
            self.record_drop("response_rate_limited");
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "UDP response rate limit exceeded",
            ));
        }
        budget
            .run(Phase::Reply, downstream.send_to(&response[..len], source))
            .await?;
        self.responses_total.fetch_add(1, Ordering::Relaxed);
        self.record_datagram("downstream", "sent");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::sync::Arc;

    fn app(mode: UdpRouteMode, addr: SocketAddr) -> UdpProxyApp {
        let config: crate::config::Config =
            toml::from_str(include_str!("../../examples/udp/local.toml")).unwrap();
        let mut route = config.udp.routes.into_iter().next().unwrap();
        route.mode = mode;
        route.upstream = Some(addr.to_string());
        route.max_sessions = 1;
        route.max_sessions_per_source = 1;
        UdpProxyApp::from_config(&route).unwrap()
    }

    #[tokio::test]
    async fn bounded_setup_send_receive_and_client_reply_never_restart_the_clock() {
        for phase in [Phase::Setup, Phase::Send, Phase::Receive, Phase::Reply] {
            let start = Instant::now();
            let budget = Budget {
                end: start + Duration::from_millis(40),
                phase: Duration::from_secs(10),
            };
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                budget.run(phase, pending::<io::Result<()>>()),
            )
            .await
            .unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(Instant::now() >= budget.end);
            let mut polled = false;
            let result = budget
                .run(phase, async {
                    polled = true;
                    Ok(())
                })
                .await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(!polled, "{phase:?}");
        }
    }

    #[tokio::test]
    async fn setup_and_receive_keep_the_shorter_phase_timeout() {
        let budget = Budget {
            end: Instant::now() + Duration::from_secs(30),
            phase: Duration::from_millis(40),
        };
        for phase in [Phase::Setup, Phase::Receive] {
            let start = Instant::now();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                budget.run(phase, pending::<io::Result<()>>()),
            )
            .await
            .unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed() >= budget.phase);
        }
        // Sending is bounded by the overall deadline, not the receive budget.
        for phase in [Phase::Send, Phase::Reply] {
            budget
                .run(phase, async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(())
                })
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn task_delay_counts_even_for_one_way_and_slots_return() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        for mode in [UdpRouteMode::SyslogForward, UdpRouteMode::DnsLoadBalance] {
            let mut app = app(mode, origin.local_addr().unwrap());
            app.datagram_timeout = Duration::from_millis(5);
            let slot = app.acquire_session_slot(addr.ip()).unwrap();
            let received = Instant::now();
            tokio::time::sleep(Duration::from_millis(10)).await;
            async {
                let _slot = slot;
                app.process_datagram(socket.clone(), addr, addr, vec![], received)
                    .await;
            }
            .await;
            assert_eq!(app.active_sessions.load(Ordering::Acquire), 0);
            assert!(app.lock_source_sessions().is_empty());
            assert!(app.acquire_session_slot(addr.ip()).is_ok());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(60), origin.recv(&mut [0; 8]))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_datagram_releases_both_slots_without_a_reply() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let app = Arc::new(app(
            UdpRouteMode::DnsLoadBalance,
            origin.local_addr().unwrap(),
        ));
        let slot = app.acquire_session_slot(addr.ip()).unwrap();
        let worker = app.clone();
        let task = tokio::spawn(async move {
            let _slot = slot;
            worker
                .process_datagram(socket, addr, addr, Vec::new(), Instant::now())
                .await;
        });
        let n = tokio::time::timeout(Duration::from_secs(2), origin.recv(&mut [0; 8]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        assert!(app.acquire_session_slot(addr.ip()).is_err());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(app.active_sessions.load(Ordering::Acquire), 0);
        assert!(app.lock_source_sessions().is_empty());
        assert!(app.acquire_session_slot(addr.ip()).is_ok());
    }
}
