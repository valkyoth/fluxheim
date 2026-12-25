use super::*;
use acme_instant::Completion;
use std::collections::HashMap;
use std::time::Instant;

const EMERGENCY_RETRY_MAX: Duration = Duration::from_secs(3600);
const MIN_ACCELERATED_RETRY: Duration = Duration::from_secs(300);

/// Failure streaks and issuer pauses belong to one worker. The separate
/// per-site order reservation survives replacement of the worker.
pub struct BackgroundRenewals<'a> {
    config: &'a Config,
    failures: HashMap<String, Failure>,
    issuer_pauses: HashMap<String, Instant>,
    deferred: HashMap<String, Instant>,
    next_check: Duration,
    warned_interval: bool,
}

struct Failure {
    count: u32,
    finished: Instant,
    delay: Duration,
    not_after: Option<SystemTime>,
}

impl<'a> BackgroundRenewals<'a> {
    pub fn new(config: &'a Config) -> Self {
        Self {
            config,
            failures: HashMap::new(),
            issuer_pauses: HashMap::new(),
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
        let mut retry_observation = !observed.unreadable.is_empty();
        let mut queue = observed.plan(config, now);
        self.schedule(now, &observed.observed, &queue);
        let start = clock();
        let pause = Duration::from_secs(config.tls.acme.renewal.retry_max_secs);
        self.issuer_pauses
            .retain(|_, finished| start.saturating_duration_since(*finished) < pause);
        queue.retain(|item| {
            let name = &item.target.vhost_name;
            // A companion may have installed a replacement between ticks.
            if item.not_after.is_some()
                && self
                    .failures
                    .get(name)
                    .is_some_and(|f| f.not_after != item.not_after)
            {
                self.failures.remove(name);
                self.deferred.remove(name);
            }
            !self.issuer_pauses.contains_key(&item.target.issuer)
                && self.failures.get(name).is_none_or(|failure| {
                    start.saturating_duration_since(failure.finished)
                        >= retry_wait(item, now, failure.delay)
                })
        });
        self.prioritize_deferred(&mut queue);
        let mut run = acme_ari::execute_due_queue_reporting_with_budget(
            config,
            &queue,
            now,
            |item, completion| {
                self.record(item, completion, clock());
            },
            Some(Duration::from_secs(300)),
        )
        .await?;
        if !run.renewed.is_empty() {
            // A newly installed certificate may have a much shorter lifetime.
            match acme_storage_async::observe(config).await {
                Ok(fresh) => {
                    retry_observation |= !fresh.unreadable.is_empty();
                    self.schedule(now, &fresh.observed, &fresh.plan(config, now));
                }
                Err(_) => self.next_check = Duration::from_secs(1),
            }
        }
        let end = clock();
        self.next_check = self.next_check.saturating_sub(started.elapsed());
        for finished in self.issuer_pauses.values() {
            self.next_check = self
                .next_check
                .min(pause.saturating_sub(end.saturating_duration_since(*finished)));
        }
        for item in observed.plan(config, now) {
            if !self.issuer_pauses.contains_key(&item.target.issuer)
                && let Some(failure) = self.failures.get(&item.target.vhost_name)
            {
                let wait = retry_wait(&item, now, failure.delay);
                // Already eligible but skipped by ARI or a hold: the elapsed
                // retry is not another deadline. Keep the normal cadence.
                if start.saturating_duration_since(failure.finished) < wait {
                    self.next_check = self
                        .next_check
                        .min(wait.saturating_sub(end.saturating_duration_since(failure.finished)));
                }
            }
        }
        if retry_observation {
            self.next_check = self.next_check.min(
                Duration::from_secs(config.tls.acme.renewal.retry_initial_secs)
                    .min(EMERGENCY_RETRY_MAX),
            );
        }
        run.failed.extend(observed.unreadable);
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

    fn record(&mut self, item: &AcmeRenewalItem, completion: Completion, finished: Instant) {
        let name = &item.target.vhost_name;
        if matches!(
            completion,
            Completion::Deferred | Completion::BudgetDeferred
        ) {
            if completion == Completion::BudgetDeferred {
                // This is a continuation, not a retry. Each tick resets next_check.
                self.next_check = Duration::from_secs(1);
            }
            self.deferred.entry(name.to_owned()).or_insert(finished);
            return;
        }
        self.deferred.remove(name);
        if completion == Completion::IssuedChainRejected {
            self.issuer_pauses
                .insert(item.target.issuer.clone(), finished);
        }
        if !matches!(
            completion,
            Completion::Failure | Completion::RetrievalPending
        ) {
            self.failures.remove(name);
            return;
        }
        let prior = self.failures.get(name).map_or(0, |failure| failure.count);
        let policy = &self.config.tls.acme.renewal;
        // The durable reservation guards new orders independently of retrieval.
        let delay =
            acme_queue::retry_delay(prior, policy.retry_initial_secs, policy.retry_max_secs);
        self.failures.insert(
            name.to_owned(),
            Failure {
                count: prior.saturating_add(1),
                finished,
                not_after: item.not_after,
                delay: if completion == Completion::RetrievalPending {
                    // Leave room for retrieval even with a short, fixed backoff.
                    delay.min(Duration::from_secs(
                        (policy.retry_max_secs / 2).clamp(1, 300),
                    ))
                } else {
                    delay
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
    fn pending_retrieval_backs_off_but_never_waits_a_full_day() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
        config.tls.acme.renewal.retry_initial_secs = 30;
        config.tls.acme.renewal.retry_max_secs = 86400;
        let queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
        let mut worker = BackgroundRenewals::new(&config);
        for expected in [30, 60, 120, 240, 300, 300] {
            worker.record(&queue[0], Completion::RetrievalPending, Instant::now());
            let failure = worker.failures.get(&queue[0].target.vhost_name).unwrap();
            assert_eq!(failure.delay.as_secs(), expected);
        }
        config.tls.acme.renewal.retry_initial_secs = 60;
        config.tls.acme.renewal.retry_max_secs = 60;
        let mut worker = BackgroundRenewals::new(&config);
        worker.record(&queue[0], Completion::RetrievalPending, Instant::now());
        assert_eq!(worker.failures["example"].delay.as_secs(), 30);
        worker.record(&queue[0], Completion::Failure, Instant::now());
        assert_eq!(worker.failures["example"].delay.as_secs(), 60);
    }

    #[test]
    fn only_budget_deferrals_accelerate_the_next_pass() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let config = acme_config_with_vhosts(vec![managed_vhost("example")]);
        let queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
        let mut worker = BackgroundRenewals::new(&config);
        let now = Instant::now();
        worker.record(&queue[0], Completion::Deferred, now);
        assert!(worker.next_check_delay() > Duration::from_secs(1));
        worker.record(
            &queue[0],
            Completion::BudgetDeferred,
            now + Duration::from_secs(2),
        );
        assert_eq!(worker.next_check_delay(), Duration::from_secs(1));
        assert_eq!(worker.deferred["example"], now);
        assert!(worker.failures.is_empty());
    }

    #[test]
    fn wake_at_short_lifetime_deadlines_without_renewing_fresh_leaves() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        for (hours, interval) in [(2, 1), (24, 12), (144, 72), (2, 24)] {
            let mut config = acme_config_with_vhosts(vec![managed_vhost("example")]);
            config.tls.acme.renewal.check_interval_secs = interval * 3600;
            let lifetime = Duration::from_secs(hours * 3600);
            let obs = [CertificateObservation {
                trust_mismatch: false,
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
            trust_mismatch: false,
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
                    retry_wait(&queue[0], near_expiry, Duration::from_secs(configured),),
                    Duration::from_secs(expected)
                );
            }
        }
    }

    #[test]
    fn issued_chain_pause_covers_siblings_until_the_exact_deadline() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let mut other = managed_vhost("other");
        other.tls.acme.issuer = Some("separate-issuer".into());
        let mut config =
            acme_config_with_vhosts(vec![managed_vhost("first"), managed_vhost("second"), other]);
        config.tls.acme.storage = Some(fluxheim_common::test_support::unique_temp_path(
            "issuer-pause",
        ));
        config.tls.acme.renewal.retry_initial_secs = 30;
        config.tls.acme.renewal.retry_max_secs = 7200;
        // All attempts fail locally, without connecting to a CA.
        config.tls.acme.issuers.clear();
        let queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
        let start = Instant::now();
        let mut worker = BackgroundRenewals::new(&config);
        worker.record(&queue[0], Completion::IssuedChainRejected, start);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (seconds, expected) in [(0, 1), (3600, 1), (7199, 1), (7200, 2)] {
            let elapsed = Duration::from_secs(seconds);
            let run = rt
                .block_on(worker.tick_with_clock(UNIX_EPOCH + elapsed, || start + elapsed))
                .unwrap();
            assert_eq!(run.attempted, expected);
            let names: Vec<_> = run.failed.iter().map(|f| f.vhost_name.as_str()).collect();
            if seconds < 7200 {
                assert_eq!(names, ["other"]);
            } else {
                assert_eq!(names, ["first", "second"]);
            }
            if seconds == 7199 {
                assert_eq!(worker.next_check_delay(), Duration::from_secs(1));
            }
        }
        assert!(worker.issuer_pauses.is_empty());
    }

    #[test]
    fn elapsed_retry_does_not_reschedule_a_held_target_every_second() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let mut config = acme_config_with_vhosts(vec![managed_vhost("held")]);
        config.tls.acme.storage = Some(fluxheim_common::test_support::unique_temp_path(
            "held-retry",
        ));
        let policy = &mut config.tls.acme.renewal;
        policy.check_interval_secs = 3600;
        policy.retry_initial_secs = 30;
        policy.hold_mode = fluxheim_config::AcmeHoldMode::Absolute;
        policy.renew_after = Some("2099-01-01T00:00:00Z".parse().unwrap());
        let queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
        let mut worker = BackgroundRenewals::new(&config);
        let start = Instant::now();
        worker.record(&queue[0], Completion::Failure, start);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for seconds in [30, 60, 86400] {
            let elapsed = Duration::from_secs(seconds);
            let run = rt
                .block_on(worker.tick_with_clock(UNIX_EPOCH + elapsed, || start + elapsed))
                .unwrap();
            assert_eq!(run.attempted, 0);
            assert!(worker.next_check_delay() >= Duration::from_secs(3590));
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
                worker.record(item, completion, now);
            }
        }
        attempts.sort();
        attempts.dedup();
        assert_eq!(attempts.len(), 8);
        assert!(worker.failures.values().all(|failure| failure.count == 1));
    }

    #[test]
    fn success_discards_only_its_own_streak_and_extreme_delays_do_not_wrap() {
        use crate::tests::{acme_config_with_vhosts, managed_vhost};
        let config = acme_config_with_vhosts(vec![managed_vhost("first"), managed_vhost("second")]);
        let queue = plan_renewal_queue(&config, &[], UNIX_EPOCH);
        let mut worker = BackgroundRenewals::new(&config);
        let now = Instant::now();
        for item in [&queue[0], &queue[1], &queue[0]] {
            worker.record(item, Completion::Failure, now);
        }
        worker.record(&queue[0], Completion::Success, now);
        assert!(!worker.failures.contains_key("first"));
        assert_eq!(worker.failures["second"].count, 1);
        worker.record(&queue[0], Completion::Failure, now);
        assert_eq!(
            worker.failures["first"].delay.as_secs(),
            config.tls.acme.renewal.retry_initial_secs
        );
        assert!(next_retry_at(UNIX_EPOCH, u32::MAX, u64::MAX, u64::MAX).is_none());
    }
}
