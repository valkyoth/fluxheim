use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::time::Instant;

use tokio::sync::Semaphore;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

static AUTH_DNS_SLOTS: Semaphore = Semaphore::const_new(16);
const MAX_SERVICE_DNS_LOOKUPS: usize = 4;

#[derive(Clone, Debug)]
pub(super) struct AuthResolver {
    global: &'static Semaphore,
    service: Arc<Semaphore>,
}

impl AuthResolver {
    pub(super) fn new(max_in_flight: usize) -> Self {
        Self {
            global: &AUTH_DNS_SLOTS,
            service: Arc::new(Semaphore::new(max_in_flight.min(MAX_SERVICE_DNS_LOOKUPS))),
        }
    }
}

impl Resolver for AuthResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        self.resolve_with(uri, config, timeout, |target| target.to_socket_addrs())
    }
}

impl AuthResolver {
    fn resolve_with(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
        lookup: impl FnOnce(String) -> io::Result<std::vec::IntoIter<SocketAddr>> + Send + 'static,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let start = Instant::now();
        let target = DefaultResolver::host_and_port(
            uri.scheme().ok_or(ureq::Error::HostNotFound)?,
            uri.authority().ok_or(ureq::Error::HostNotFound)?,
        )
        .ok_or(ureq::Error::HostNotFound)?;
        let family = config.ip_family();
        if let Ok(ip) = target.parse::<SocketAddr>() {
            return self.addresses(family, std::iter::once(ip));
        }
        let budget = *timeout.after;
        if budget.is_zero() || timeout.after.is_not_happening() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let exhausted = |_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "authorization DNS capacity exhausted",
            )
        };
        let service = self
            .service
            .clone()
            .try_acquire_owned()
            .map_err(exhausted)?;
        let global = self.global.try_acquire().map_err(exhausted)?;
        let (reply, receiver) = mpsc::sync_channel(1);
        let resolver = self.clone();
        std::thread::Builder::new()
            .name("Fluxheim auth DNS".into())
            .spawn(move || {
                // A timed-out caller cannot cancel getaddrinfo. Charge the worker,
                // not the caller, until the blocking lookup has actually returned.
                let _permits = (service, global);
                if start.elapsed() < budget {
                    let result = lookup(target)
                        .map_err(ureq::Error::from)
                        .and_then(|resolved| resolver.addresses(family, resolved));
                    let _ = reply.try_send(result);
                }
            })?;
        let result = receiver
            .recv_timeout(budget.saturating_sub(start.elapsed()))
            .map_err(|_| ureq::Error::Timeout(timeout.reason))?;
        if start.elapsed() >= budget {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        result
    }
    fn addresses(
        &self,
        family: ureq::config::IpFamily,
        resolved: impl Iterator<Item = SocketAddr>,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut result = self.empty();
        for address in family.keep_wanted(resolved) {
            if result.try_push(address).is_err() {
                break;
            }
        }
        if result.is_empty() {
            Err(ureq::Error::HostNotFound)
        } else {
            Ok(result)
        }
    }
}

#[cfg(test)]
#[path = "native_auth_resolver_tests.rs"]
mod tests;
