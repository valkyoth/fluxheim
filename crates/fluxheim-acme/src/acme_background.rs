use super::*;
use acme_instant::Completion;
use std::collections::HashMap;
use std::time::Instant;

const EMERGENCY_RETRY_MAX: Duration = Duration::from_secs(3600);
const MIN_ACCELERATED_RETRY: Duration = Duration::from_secs(300);

/// Retry state belongs to one worker and its immutable configuration. Vhost
/// names are unique in that configuration; a replacement worker starts cold.
pub struct BackgroundRenewals<'a> {
    config: &'a Config,
    failures: HashMap<String, Failure>,
    deferred: HashMap<String, Instant>,
    next_check: Duration,
    warned_interval: bool,
}

struct Failure {
    count: u32,
    finished: Instant,
    delay: Duration,
    trust_rejected: bool,
}

impl Failure {
    fn wait(&self, item: &AcmeRenewalItem, now: SystemTime) -> Duration {
        // Expiry cannot repair trust. Avoid consuming issuance quota on each tick.
        if self.trust_rejected {
            self.delay
        } else {
            retry_wait(item, now, self.delay)
        }
    }
}

impl<'a> BackgroundRenewals<'a> {
    pub fn new(config: &'a Config) -> Self {
        Self {
            config,
            failures: HashMap::new(),
            deferred: HashMap::new(),
            next_check: Duration::from_secs(config.tls.acme.renewal.check_interval_secs),
            warned_interval: false,
        }
    }

    pub async fn tick(&mut self, now: SystemTime) -> Result<AcmeRenewalRun, AcmeRenewalError> {
        self.tick_with_clock(now, Instant::now).await
    }

    /// Delay measured from completion of the last pass, not its start.
    pub fn next_check_delay(&self) -> Duration {
        self.next_check.max(Duration::from_secs(1))
    }

    fn schedule(
        &mut self,
        now: SystemTime,
        observations: &[CertificateObservation],
        queue: &[AcmeRenewalItem],
    ) {
        let policy = &self.config.tls.acme.renewal;
        if !self.warned_interval
            && observations.iter().any(|o| {
                o.not_after
                    .duration_since(o.not_before)
                    .is_ok_and(|lifetime| {
                        Duration::from_secs(policy.check_interval_secs) >= lifetime
                    })
            })
        {
            log::warn!(target: "fluxheim::acme", "ACME check interval spans a certificate lifetime; scheduling earlier checks");
            self.warned_interval = true;
        }
        let frozen = policy.hold_mode == fluxheim_config::AcmeHoldMode::Absolute
            && acme_queue::renewal_held(self.config, now);
        for item in queue {
            // ARI may have deferred routine work, but never the emergency window.
            for deadline in [
                item.due_at,
                if frozen {
                    item.due_at
                } else {
                    item.emergency_at
                },
            ] {
                if let Ok(delay) = deadline.duration_since(now)
                    && !delay.is_zero()
                {
                    self.next_check = self.next_check.min(delay);
                }
            }
        }
    }

    pub(super) async fn tick_with_clock(
        &mut self,
        now: SystemTime,
        clock: impl Fn() -> Instant,
    ) -> Result<AcmeRenewalRun, AcmeRenewalError> {
        let config = self.config;
        let started = Instant::now();
        self.next_check = Duration::from_secs(config.tls.acme.renewal.check_interval_secs);
        let observed = acme_storage_async::observe(config).await?;
        let mut queue = plan_renewal_queue(config, &observed, now);
        self.schedule(now, &observed, &queue);
        let start = clock();
        queue.retain(|item| {
            self.failures
                .get(&item.target.vhost_name)
                .is_none_or(|failure| {
                    // Reevaluate expiry each tick: a routine failure can become urgent.
                    let delay = failure.wait(item, now);
                    start.saturating_duration_since(failure.finished) >= delay
                })
        });
        self.prioritize_deferred(&mut queue);
        let run = acme_ari::execute_due_queue_reporting(config, &queue, now, |name, completion| {
            self.record(name, completion, clock());
        })
        .await?;
        if !run.renewed.is_empty() {
            // A newly installed certificate may have a much shorter lifetime.
            match acme_storage_async::observe(config).await {
                Ok(fresh) => self.schedule(now, &fresh, &plan_renewal_queue(config, &fresh, now)),
                Err(_) => self.next_check = Duration::from_secs(1),
            }
        }
        let end = clock();
        self.next_check = self.next_check.saturating_sub(started.elapsed());
        for item in plan_renewal_queue(config, &observed, now) {
            if let Some(failure) = self.failures.get(&item.target.vhost_name) {
                let retry = failure
                    .wait(&item, now)
                    .saturating_sub(end.saturating_duration_since(failure.finished));
                if !retry.is_zero() || !self.deferred.contains_key(&item.target.vhost_name) {
                    self.next_check = self.next_check.min(retry);
                }
            }
        }
        Ok(run)
    }

    fn prioritize_deferred(&self, queue: &mut [AcmeRenewalItem]) {
        // Keep first deferral time across passes so a long tail gets a turn
        // even when earlier targets have already finished their cooldown.
        if !self.deferred.is_empty() {
            queue.sort_by_key(|item| {
                let since = self.deferred.get(&item.target.vhost_name);
                (since.is_none(), since.copied())
            });
        }
    }

    fn record(&mut self, name: &str, completion: Completion, finished: Instant) {
        if completion == Completion::Deferred {
            self.deferred.entry(name.to_owned()).or_insert(finished);
            return;
        }
        self.deferred.remove(name);
        if completion == Completion::Success {
            self.failures.remove(name);
            return;
        }
        let prior = self.failures.get(name).map_or(0, |failure| failure.count);
        let policy = &self.config.tls.acme.renewal;
        self.failures.insert(
            name.to_owned(),
            Failure {
                count: prior.saturating_add(1),
                finished,
                trust_rejected: completion == Completion::TrustRejected,
                delay: if completion == Completion::TrustRejected {
                    Duration::from_secs(policy.retry_max_secs)
                } else {
                    acme_queue::retry_delay(prior, policy.retry_initial_secs, policy.retry_max_secs)
                },
            },
        );
    }
}

fn retry_wait(item: &AcmeRenewalItem, now: SystemTime, delay: Duration) -> Duration {
    if item.emergency_at > now {
        return delay;
    }
    let remaining = item
        .not_after
        .and_then(|end| end.duration_since(now).ok())
        .filter(|time| !time.is_zero());
    remaining
        .map_or(delay, |time| {
            delay.min((time / 3).max(MIN_ACCELERATED_RETRY))
        })
        .min(EMERGENCY_RETRY_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_at_short_lifetime_deadlines_without_renewing_fresh_leaves() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        for (hours, interval) in [(2, 1), (24, 12), (144, 72), (2, 24)] {
            let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
            config.tls.acme.renewal.check_interval_secs = interval * 3600;
            let lifetime = Duration::from_secs(hours * 3600);
            let obs = [CertificateObservation {
                vhost_name: "example".into(),
                not_before: now,
                not_after: now + lifetime,
            }];
            let mut worker = BackgroundRenewals::new(&config);
            let mut time = now;
            for _ in 0..3 {
                let queue = plan_renewal_queue(&config, &obs, time);
                if queue[0].due_now {
                    break;
                }
                worker.schedule(time, &obs, &queue);
                time += worker.next_check_delay();
            }
            assert_eq!(time, now + lifetime - lifetime / 3);
            assert!(plan_renewal_queue(&config, &obs, time)[0].due_now);
            assert_eq!(worker.warned_interval, interval >= hours);
        }
    }

    #[test]
    fn absolute_hold_wins_and_emergency_retry_precedes_short_leaf_expiry() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
        let renewal = &mut config.tls.acme.renewal;
        renewal.check_interval_secs = 86400;
        renewal.hold_mode = fluxheim_config::AcmeHoldMode::Absolute;
        renewal.renew_after = Some("2099-01-01T00:00:00Z".parse().unwrap());
        let obs = [CertificateObservation {
            vhost_name: "example".into(),
            not_before: now,
            not_after: now + Duration::from_secs(7200),
        }];
        let mut worker = BackgroundRenewals::new(&config);
        let queue = plan_renewal_queue(&config, &obs, now);
        worker.schedule(now, &obs, &queue);
        assert_eq!(worker.next_check_delay(), Duration::from_secs(86400));
        let emergency = queue[0].emergency_at;
        assert!(!plan_renewal_queue(&config, &obs, emergency)[0].due_now);
        assert_eq!(
            retry_wait(&queue[0], emergency, Duration::from_secs(3600)),
            Duration::from_secs(800)
        );
        for seconds_left in [900, 60, 1] {
            let near_expiry = obs[0].not_after - Duration::from_secs(seconds_left);
            for (configured, expected) in [(3600, 300), (30, 30)] {
                assert_eq!(
                    retry_wait(&queue[0], near_expiry, Duration::from_secs(configured)),
                    Duration::from_secs(expected)
                );
            }
        }
    }

    #[test]
    fn repeated_connection_outages_rotate_through_the_entire_issuer_queue() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let config = acme_config_with_vhosts(
            (0..8)
                .map(|i| managed_vhost(&format!("site-{i}")))
                .collect(),
        );
        let mut worker = BackgroundRenewals::new(&config);
        let start = Instant::now();
        let mut attempts = Vec::new();
        for pass in 0..4 {
            let now = start + Duration::from_secs(pass * 7200);
            let mut queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
            worker.prioritize_deferred(&mut queue);
            for (index, item) in queue.iter().enumerate() {
                let name = &item.target.vhost_name;
                let completion = if index < 2 {
                    attempts.push(name.clone());
                    Completion::Failure
                } else {
                    Completion::Deferred
                };
                worker.record(name, completion, now);
            }
        }
        attempts.sort();
        attempts.dedup();
        assert_eq!(attempts.len(), 8);
        assert!(worker.failures.values().all(|failure| failure.count == 1));
    }

    #[test]
    fn success_discards_only_its_own_streak_and_extreme_delays_do_not_wrap() {
        let config = Config::default();
        let mut worker = BackgroundRenewals::new(&config);
        let now = Instant::now();
        for name in ["first", "second", "first"] {
            worker.record(name, Completion::Failure, now);
        }
        worker.record("first", Completion::Success, now);
        assert!(!worker.failures.contains_key("first"));
        assert_eq!(worker.failures["second"].count, 1);
        worker.record("first", Completion::Failure, now);
        assert_eq!(
            worker.failures["first"].delay.as_secs(),
            config.tls.acme.renewal.retry_initial_secs
        );
        assert!(next_retry_at(UNIX_EPOCH, u32::MAX, u64::MAX, u64::MAX).is_none());
    }
}
