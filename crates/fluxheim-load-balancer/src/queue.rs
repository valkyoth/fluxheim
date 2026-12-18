use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::{
    LoadBalancerQueueOutcome, LoadBalancerRequestView, LoadBalancerSelectionResult,
    SelectedUpstream, UpstreamLoadBalancer,
};

#[derive(Debug)]
struct LoadBalancerQueueSlot {
    waiting: Arc<AtomicUsize>,
}

impl Drop for LoadBalancerQueueSlot {
    fn drop(&mut self) {
        self.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

impl UpstreamLoadBalancer {
    pub async fn select_or_wait<R>(
        &self,
        request: &R,
        client_ip: Option<std::net::IpAddr>,
    ) -> Option<SelectedUpstream>
    where
        R: LoadBalancerRequestView,
    {
        self.select_or_wait_result(request, client_ip)
            .await
            .selected
    }

    pub async fn select_or_wait_result<R>(
        &self,
        request: &R,
        client_ip: Option<std::net::IpAddr>,
    ) -> LoadBalancerSelectionResult
    where
        R: LoadBalancerRequestView,
    {
        if let Some(selected) = self.select(request, client_ip) {
            return LoadBalancerSelectionResult {
                selected: Some(selected),
                queue_outcome: None,
                queue_wait: None,
            };
        }
        if !self.queue_policy.enabled() {
            return LoadBalancerSelectionResult {
                selected: None,
                queue_outcome: None,
                queue_wait: None,
            };
        }
        let Some(_slot) = self.acquire_queue_slot() else {
            return LoadBalancerSelectionResult {
                selected: None,
                queue_outcome: Some(LoadBalancerQueueOutcome::Full),
                queue_wait: None,
            };
        };
        let queued_at = Instant::now();
        let Some(deadline) =
            queued_at.checked_add(Duration::from_millis(self.queue_policy.timeout_ms))
        else {
            return LoadBalancerSelectionResult {
                selected: None,
                queue_outcome: Some(LoadBalancerQueueOutcome::Timeout),
                queue_wait: Some(Duration::ZERO),
            };
        };
        loop {
            // Register before checking capacity to avoid losing releases.
            let mut available = Box::pin(self.counters.available.notified());
            available.as_mut().enable();
            let counters = self.counters.watching();
            if let Some(selected) = self.select_using(request, client_ip, &counters) {
                return LoadBalancerSelectionResult {
                    selected: Some(selected),
                    queue_outcome: Some(LoadBalancerQueueOutcome::Waited),
                    queue_wait: Some(queued_at.elapsed()),
                };
            }
            // Small restricted sets use targeted wakes. Broad sets switch to
            // the already registered pool wait during candidate inspection.
            let waits = counters.into_waits();
            let capacity = async {
                if waits.is_empty() || waits.len() == self.inner.backend_count() {
                    drop(waits);
                    available.await;
                } else {
                    drop(available);
                    futures::future::select_all(waits).await;
                }
            };
            // Only one waiter per pool polls for changes without a permit
            // release (e.g. active-health recovery). Cancellation hands off.
            let retry = async {
                let _leader = self.counters.retry_leader.lock().await;
                tokio::time::sleep(Duration::from_millis(
                    self.queue_policy.retry_interval_ms.max(1),
                ))
                .await;
            };
            let wake = async {
                tokio::select! { _ = capacity => (), _ = retry => () }
            };
            if tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), wake)
                .await
                .is_err()
                || Instant::now() >= deadline
            {
                return LoadBalancerSelectionResult {
                    selected: None,
                    queue_outcome: Some(LoadBalancerQueueOutcome::Timeout),
                    queue_wait: Some(queued_at.elapsed()),
                };
            }
        }
    }

    fn acquire_queue_slot(&self) -> Option<LoadBalancerQueueSlot> {
        let max_waiting = self.queue_policy.max_waiting;
        let mut current = self.queue_waiting.load(Ordering::Acquire);
        loop {
            if current >= max_waiting {
                return None;
            }
            match self.queue_waiting.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(LoadBalancerQueueSlot {
                        waiting: self.queue_waiting.clone(),
                    });
                }
                Err(next) => current = next,
            }
        }
    }
}
