use super::crypto::MacKey;
use super::persistence_table::{Entry, Key, Table};
use sanitization::{SecretVec, SecureSanitize};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use fluxheim_config::{LoadBalancePersistenceConfig, LoadBalancePersistenceMode};

pub(super) use super::persistence_cookie::ManagedAffinityCookie;
use super::persistence_cookie::{
    MANAGED_COOKIE_KEY_BYTES, ManagedCookieConfig, managed_cookie_key, managed_cookie_token,
};
pub(super) use super::persistence_request::{LoadBalanceKeySource, cookie_key, request_header_key};

#[cfg(test)]
pub(super) const MAX_PERSISTENCE_KEY_BYTES: usize =
    super::persistence_request::MAX_PERSISTENCE_KEY_BYTES;

pub trait LoadBalancerRequestView {
    fn uri_key(&self) -> Vec<u8>;

    fn header_values<'a>(&'a self, name: &str) -> Box<dyn Iterator<Item = &'a [u8]> + 'a>;

    fn cookie_headers<'a>(&'a self) -> Box<dyn Iterator<Item = &'a str> + 'a>;
}

pub(super) struct LoadBalancerPersistenceState {
    mode: LoadBalancePersistenceMode,
    header: Option<String>,
    cookie: Option<String>,
    ttl: Duration,
    table_max_entries: usize,
    managed_cookie: Option<ManagedCookieConfig>,
    secret: MacKey,
    table: Mutex<Table>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub(crate) struct LoadBalancerPersistenceSnapshot {
    pub(crate) entries: Vec<LoadBalancerPersistenceEntrySnapshot>,
}

#[derive(Debug)]
pub(super) struct PreparedLoadBalancerPersistenceSnapshot {
    entries: Table,
}

impl PreparedLoadBalancerPersistenceSnapshot {
    pub(super) fn restored_entries(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub(crate) struct LoadBalancerPersistenceEntrySnapshot {
    pub(crate) key: Key,
    pub(crate) backend_key: u64,
    pub(crate) ttl_remaining_secs: u64,
}

impl LoadBalancerPersistenceState {
    #[cfg(test)]
    fn from_config(config: &LoadBalancePersistenceConfig) -> Self {
        Self::with_storage(config, None).unwrap()
    }

    pub(super) fn with_storage(
        config: &LoadBalancePersistenceConfig,
        path: Option<&std::path::Path>,
    ) -> std::io::Result<Self> {
        static PROCESS_KEY: OnceLock<MacKey> = OnceLock::new();
        let storage;
        let master = if let Some(path) = path {
            storage = MacKey::new(super::state_file::affinity_secret(path)?);
            &storage
        } else {
            PROCESS_KEY.get_or_init(|| {
                let mut raw = SecretVec::from_fn(32, |_| 0);
                if raw.with_secret_mut(getrandom::fill).is_err() {
                    fluxheim_common::fatal::abort(
                        fluxheim_common::fatal::Reason::CookieHmacEntropyFailed,
                    );
                }
                MacKey::new(raw)
            })
        };
        let domain = format!(
            "fluxheim-lb-affinity-v2:{:?}:{:?}:{:?}",
            config.mode, config.header, config.cookie
        );
        let mut derived = master.sign("lb affinity domain", domain.as_bytes());
        let secret = MacKey::new(SecretVec::from_slice(&derived));
        derived.secure_sanitize();
        Ok(Self {
            secret,
            mode: config.mode,
            header: config.header.clone(),
            cookie: config.cookie.clone(),
            ttl: Duration::from_secs(config.ttl_secs),
            table_max_entries: config.table_max_entries,
            managed_cookie: (config.mode == LoadBalancePersistenceMode::ManagedCookie)
                .then(|| ManagedCookieConfig::from_config(config)),
            table: Mutex::default(),
        })
    }

    pub(super) fn key(
        &self,
        request: &impl LoadBalancerRequestView,
        client_ip: Option<IpAddr>,
    ) -> Option<Key> {
        let raw = match self.mode {
            LoadBalancePersistenceMode::SourceIp => client_ip.map(|ip| match ip.to_canonical() {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets()[..8].to_vec(),
            }),
            LoadBalancePersistenceMode::Header => self
                .header
                .as_deref()
                .and_then(|header| request_header_key(request, header)),
            LoadBalancePersistenceMode::Cookie => self
                .cookie
                .as_deref()
                .and_then(|cookie| cookie_key(request, cookie)),
            LoadBalancePersistenceMode::ManagedCookie => self
                .managed_cookie
                .as_ref()
                .and_then(|config| managed_cookie_key(request, config.name.as_str())),
        }?;
        Some(SecretVec::from_vec(raw).with_secret(|bytes| self.digest(bytes)))
    }

    fn digest(&self, bytes: &[u8]) -> Key {
        self.secret.sign("lb affinity identity", bytes)
    }

    pub(super) fn is_managed_cookie(&self) -> bool {
        self.mode == LoadBalancePersistenceMode::ManagedCookie
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn lookup(&self, key: &Key) -> Option<u64> {
        self.lock().lookup(key, Instant::now())
    }

    pub(super) fn record(&self, key: &Key, backend_key: u64) {
        if let Some(expires_at) = Instant::now().checked_add(self.ttl) {
            self.lock().insert(
                *key,
                Entry {
                    backend_key,
                    expires_at,
                },
                self.table_max_entries,
            );
        }
    }

    pub(super) fn clear(&self) -> usize {
        let old = std::mem::take(&mut *self.lock());
        old.len()
    }

    pub(super) fn runtime_counts(&self) -> (usize, std::collections::HashMap<u64, usize>) {
        self.runtime_counts_for_live_backends(None)
    }

    pub(super) fn runtime_counts_for_live_backends(
        &self,
        live: Option<&std::collections::HashSet<u64>>,
    ) -> (usize, std::collections::HashMap<u64, usize>) {
        self.lock().counts(live)
    }

    pub(super) fn prune_stale_for_live_backends(&self, live: &std::collections::HashSet<u64>) {
        self.lock().prune(live);
    }

    pub(crate) fn snapshot(
        &self,
        live_backend_keys: &std::collections::HashSet<u64>,
    ) -> LoadBalancerPersistenceSnapshot {
        let now = Instant::now();
        let table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut entries = table
            .recent(now)
            .filter(|(_, entry)| {
                entry.expires_at > now && live_backend_keys.contains(&entry.backend_key)
            })
            .map(|(key, entry)| LoadBalancerPersistenceEntrySnapshot {
                key: *key,
                backend_key: entry.backend_key,
                ttl_remaining_secs: entry
                    .expires_at
                    .saturating_duration_since(now)
                    .as_secs()
                    .max(1)
                    .min(self.ttl.as_secs()),
            })
            .collect::<Vec<_>>();
        drop(table);
        entries.sort_by(|left, right| {
            left.backend_key
                .cmp(&right.backend_key)
                .then_with(|| left.key.cmp(&right.key))
        });
        LoadBalancerPersistenceSnapshot { entries }
    }

    #[cfg(test)]
    pub(crate) fn restore_snapshot(
        &self,
        snapshot: &LoadBalancerPersistenceSnapshot,
        live_backend_keys: &std::collections::HashSet<u64>,
    ) -> Result<usize, &'static str> {
        let prepared = self.prepare_snapshot(snapshot, live_backend_keys)?;
        let restored = prepared.restored_entries();
        self.commit_snapshot(prepared);
        Ok(restored)
    }

    pub(super) fn prepare_snapshot(
        &self,
        snapshot: &LoadBalancerPersistenceSnapshot,
        live_backend_keys: &std::collections::HashSet<u64>,
    ) -> Result<PreparedLoadBalancerPersistenceSnapshot, &'static str> {
        if snapshot.entries.len() > self.table_max_entries {
            return Err("load balancer persistence snapshot exceeds table limit");
        }
        let mut next = Table::default();
        let now = Instant::now();
        for entry in &snapshot.entries {
            if entry.ttl_remaining_secs == 0 || entry.ttl_remaining_secs > self.ttl.as_secs() {
                return Err("load balancer persistence snapshot has invalid ttl");
            }
            if !live_backend_keys.contains(&entry.backend_key) {
                continue;
            }
            if !next.insert(
                entry.key,
                Entry {
                    backend_key: entry.backend_key,
                    expires_at: now
                        .checked_add(Duration::from_secs(entry.ttl_remaining_secs))
                        .ok_or("invalid affinity expiry")?,
                },
                self.table_max_entries,
            ) {
                return Err("load balancer persistence snapshot has duplicate keys");
            }
        }
        Ok(PreparedLoadBalancerPersistenceSnapshot { entries: next })
    }

    pub(super) fn commit_snapshot(&self, prepared: PreparedLoadBalancerPersistenceSnapshot) {
        *self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = prepared.entries;
    }

    pub(super) fn new_managed_cookie(&self) -> Option<(Key, ManagedAffinityCookie)> {
        let config = self.managed_cookie.as_ref()?;
        let mut key = SecretVec::from_fn(MANAGED_COOKIE_KEY_BYTES, |_| 0);
        if let Err(error) = key.with_secret_mut(getrandom::fill) {
            log::error!("fatal: managed load-balancer cookie key generation failed: {error}");
            fluxheim_common::fatal::abort(fluxheim_common::fatal::Reason::CookieKeyEntropyFailed);
        }
        key.with_secret(|bytes| {
            let mut token = managed_cookie_token(config.name.as_bytes(), bytes)?;
            let header_value = config.header_value(&token);
            token.secure_sanitize();
            Some((self.digest(bytes), ManagedAffinityCookie { header_value }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_source_ips_and_separates_affinity_domains() {
        let state = LoadBalancerPersistenceState::from_config(&Default::default());
        let request = crate::tests_support::request();
        let key = |s: &str| state.key(&request, Some(s.parse().unwrap())).unwrap();
        assert_eq!(key("192.0.2.1"), key("::ffff:192.0.2.1"));
        assert_eq!(key("2001:db8::1"), key("2001:db8::2"));
        assert_ne!(key("2001:db8::1"), key("2001:db8:1::1"));
        let cookie = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            mode: LoadBalancePersistenceMode::Cookie,
            cookie: Some("session".into()),
            ..Default::default()
        });
        assert_ne!(state.digest(b"session"), cookie.digest(b"session"));
    }

    #[test]
    fn runtime_counts_filter_removed_backend_keys_without_pruning() {
        let state = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            enabled: true,
            ttl_secs: 60,
            table_max_entries: 16,
            ..LoadBalancePersistenceConfig::default()
        });
        state.record(&state.digest(b"client-a"), 10);
        state.record(&state.digest(b"client-b"), 20);

        let live_keys = [20].into_iter().collect::<std::collections::HashSet<_>>();
        let (entry_count, backend_counts) =
            state.runtime_counts_for_live_backends(Some(&live_keys));

        assert_eq!(entry_count, 1);
        assert_eq!(backend_counts.get(&10), None);
        assert_eq!(backend_counts.get(&20).copied(), Some(1));
        assert_eq!(state.lookup(&state.digest(b"client-a")), Some(10));
        assert_eq!(state.lookup(&state.digest(b"client-b")), Some(20));
    }

    #[test]
    fn prune_stale_for_live_backends_removes_removed_backend_keys() {
        let state = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            enabled: true,
            ttl_secs: 60,
            table_max_entries: 16,
            ..LoadBalancePersistenceConfig::default()
        });
        state.record(&state.digest(b"client-a"), 10);
        state.record(&state.digest(b"client-b"), 20);

        let live_keys = [20].into_iter().collect::<std::collections::HashSet<_>>();
        state.prune_stale_for_live_backends(&live_keys);

        assert_eq!(state.lookup(&state.digest(b"client-a")), None);
        assert_eq!(state.lookup(&state.digest(b"client-b")), Some(20));
    }

    #[test]
    fn persistence_snapshot_restores_live_entries_with_remaining_ttl() {
        let state = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            enabled: true,
            ttl_secs: 60,
            table_max_entries: 16,
            ..LoadBalancePersistenceConfig::default()
        });
        state.record(&state.digest(b"client-a"), 10);
        state.record(&state.digest(b"client-b"), 20);

        let live_keys = [10].into_iter().collect::<std::collections::HashSet<_>>();
        let snapshot = state.snapshot(&live_keys);
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].key, state.digest(b"client-a"));

        let restored = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            enabled: true,
            ttl_secs: 60,
            table_max_entries: 16,
            ..LoadBalancePersistenceConfig::default()
        });
        assert_eq!(restored.restore_snapshot(&snapshot, &live_keys).unwrap(), 1);
        assert_eq!(restored.lookup(&restored.digest(b"client-a")), Some(10));
        assert_eq!(restored.lookup(&restored.digest(b"client-b")), None);
    }

    #[test]
    fn persistence_snapshot_rejects_invalid_entries_before_replacing() {
        let state = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            enabled: true,
            ttl_secs: 60,
            table_max_entries: 16,
            ..LoadBalancePersistenceConfig::default()
        });
        state.record(&state.digest(b"client-a"), 10);

        let live_keys = [10].into_iter().collect::<std::collections::HashSet<_>>();
        let invalid = LoadBalancerPersistenceSnapshot {
            entries: vec![LoadBalancerPersistenceEntrySnapshot {
                key: state.digest(b"client-b"),
                backend_key: 10,
                ttl_remaining_secs: 0,
            }],
        };

        assert!(state.restore_snapshot(&invalid, &live_keys).is_err());
        assert_eq!(state.lookup(&state.digest(b"client-a")), Some(10));
        assert_eq!(state.lookup(&state.digest(b"client-b")), None);
    }
}
