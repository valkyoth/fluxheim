//! TCP address selection shared by the HTTP and stream proxy dialers.
use std::{future::Future, io, net::SocketAddr, time::Duration};
use tokio::time::{Instant, timeout};

const MAX_ANSWERS: usize = 32;
const MAX_ATTEMPTS: usize = 8;

/// Filter before dialing, preserve resolver order, and bound both scanning and dialing.
/// `started` is captured before DNS, so resolution consumes part of the same budget.
/// Socket setup errors are terminal; only a TCP connect failure advances to another IP.
pub async fn connect_candidates<T, F: Future<Output = io::Result<T>>>(
    answers: impl Iterator<Item = SocketAddr>,
    allowed: impl Fn(SocketAddr) -> bool,
    started: Instant,
    budget: Duration,
    mut prepare: impl FnMut(SocketAddr) -> io::Result<F>,
) -> io::Result<T> {
    let mut candidates = Vec::with_capacity(MAX_ATTEMPTS);
    let mut rejected = false;
    for addr in answers.take(MAX_ANSWERS) {
        if !allowed(addr) {
            rejected = true;
        } else if !candidates.contains(&addr) {
            candidates.push(addr);
            if candidates.len() == MAX_ATTEMPTS {
                break;
            }
        }
    }
    let count = candidates.len();
    if count == 0 {
        return Err(if rejected {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no permitted upstream DNS address within answer limit",
            )
        } else {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "upstream authority did not resolve",
            )
        });
    }
    let mut last = io::ErrorKind::TimedOut.into();
    for (i, addr) in candidates.into_iter().enumerate() {
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // A silent first IP must not consume the time needed to try the others.
        let slice = remaining / (count - i) as u32;
        match timeout(slice, prepare(addr)?).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last = err,
            Err(_) => last = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(last)
}

#[cfg(test)]
#[path = "upstream_addresses_tests.rs"]
mod tests;
