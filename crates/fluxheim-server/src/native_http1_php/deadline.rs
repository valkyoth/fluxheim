use std::io;
use std::time::Duration;

use fluxheim_php_fpm::{PhpFpmTimeoutKind, php_fpm_timeout_error};
use tokio::time::{Instant, timeout_at};

/// Starts at PHP admission, after HTTP collection and any cache wait.
#[derive(Clone, Copy)]
pub(crate) struct PhpDeadline(Instant);

impl PhpDeadline {
    pub(crate) fn new(timeout: Duration) -> Self {
        let start = Instant::now();
        Self(start.checked_add(timeout).unwrap_or(start))
    }

    pub(super) fn for_retries(self, seconds: Option<u64>) -> Self {
        let Some(seconds) = seconds else {
            return self;
        };
        let window = Self::new(Duration::from_secs(seconds));
        Self(self.0.min(window.0))
    }

    pub(super) fn open(self) -> bool {
        Instant::now() < self.0
    }

    pub(crate) async fn run<T>(
        self,
        operation: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let expired = || php_fpm_timeout_error(PhpFpmTimeoutKind::Request);
        // timeout_at may poll an immediately ready operation even at expiry.
        if !self.open() {
            return Err(expired());
        }
        let result = timeout_at(self.0, operation).await.map_err(|_| expired())?;
        if !self.open() {
            return Err(expired());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxheim_php_fpm::{php_fpm_error_outcome, php_fpm_retryable_error};

    #[tokio::test]
    async fn php_expired_deadlines_do_not_poll_or_extend_on_retry() {
        for deadline in [
            PhpDeadline::new(Duration::ZERO),
            PhpDeadline::new(Duration::MAX),
            PhpDeadline::new(Duration::from_secs(30)).for_retries(Some(0)),
        ] {
            let mut started = false;
            let error = deadline
                .run(async {
                    started = true;
                    Ok(())
                })
                .await
                .unwrap_err();
            assert!(!started);
            assert_eq!(php_fpm_error_outcome(&error), "request_timeout");
            assert!(!php_fpm_retryable_error(&error));
        }
        let deadline = PhpDeadline::new(Duration::from_secs(5));
        assert_eq!(deadline.0, deadline.for_retries(None).0);
        assert_eq!(deadline.0, deadline.for_retries(Some(60)).0);
        assert!(deadline.for_retries(Some(1)).0 < deadline.0);
    }

    #[tokio::test]
    async fn php_delayed_setup_cannot_reset_exchange_budget() {
        let deadline = PhpDeadline::new(Duration::from_millis(100));
        let result = deadline
            .run(async {
                tokio::time::sleep(Duration::from_millis(70)).await;
                tokio::time::sleep(Duration::from_millis(70)).await;
                Ok(())
            })
            .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
