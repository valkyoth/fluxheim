use super::crypto::MacKey;
use super::persistence_table::{Entry, Key, Table, Write};
use sanitization::{SecretVec, SecureSanitize};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use fluxheim_config::{LoadBalancePersistenceConfig, LoadBalancePersistenceMode};

pub(super) use super::persistence_cookie::ManagedAffinityCookie;
use super::persistence_cookie::ManagedCookieConfig;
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
    #[serde(with = "key_b64")]
    pub(crate) key: Key,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) confirmed: bool,
    #[serde(default)]
    pub(crate) network: u64,
    #[serde(default, rename = "agg", skip_serializing_if = "is_unknown_tag")]
    pub(crate) aggregate: u64,
    pub(crate) backend_key: u64,
    pub(crate) ttl_remaining_secs: u64,
}

fn is_unknown_tag(tag: &u64) -> bool {
    *tag == 0
}

mod key_b64 {
    use super::Key;
    use sanitization::SecureSanitize;
    use serde::{Deserialize, Deserializer, Serializer, de};

    const WIDTH: usize = 43;
    pub(super) fn serialize<S: Serializer>(key: &Key, serializer: S) -> Result<S::Ok, S::Error> {
        let mut encoded = [0u8; WIDTH];
        let result = base64_ng::URL_SAFE_NO_PAD
            .encode_slice(key, &mut encoded)
            .map_err(serde::ser::Error::custom)
            .and_then(|_| std::str::from_utf8(&encoded).map_err(serde::ser::Error::custom))
            .and_then(|value| serializer.serialize_str(value));
        encoded.secure_sanitize();
        result
    }

    struct Digest;
    impl<'de> de::Visitor<'de> for Digest {
        type Value = Key;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a 32-byte affinity digest")
        }
        fn visit_str<E: de::Error>(self, value: &str) -> Result<Key, E> {
            let mut key = [0; 32];
            if value.len() == WIDTH
                && base64_ng::URL_SAFE_NO_PAD
                    .decode_slice(value.as_bytes(), &mut key)
                    .ok()
                    == Some(key.len())
            {
                return Ok(key);
            }
            key.secure_sanitize();
            Err(E::custom("invalid affinity digest"))
        }
        // Earlier version 2 checkpoints used JSON byte arrays.
        fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Key, A::Error> {
            Key::deserialize(de::value::SeqAccessDeserializer::new(seq))
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Key, D::Error> {
        deserializer.deserialize_any(Digest)
    }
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
                IpAddr::V6(ip) => ip.octets().to_vec(),
            }),
            LoadBalancePersistenceMode::Header => self
                .header
                .as_deref()
                .and_then(|header| request_header_key(request, header)),
            LoadBalancePersistenceMode::Cookie => self
                .cookie
                .as_deref()
                .and_then(|cookie| cookie_key(request, cookie)),
            LoadBalancePersistenceMode::ManagedCookie => None,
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

    // Never use the subnet for routing and never retain its raw bytes.
    fn network_tags(&self, ip: Option<IpAddr>) -> (u64, u64) {
        match ip.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V4(ip)) => (
                self.prefix_tag(&ip.octets()[..3]),
                self.prefix_tag(&ip.octets()[..2]),
            ),
            Some(IpAddr::V6(ip)) => (
                self.prefix_tag(&ip.octets()[..8]),
                self.prefix_tag(&ip.octets()[..6]),
            ),
            None => (0, 0),
        }
    }

    fn prefix_tag(&self, prefix: &[u8]) -> u64 {
        let mut digest = self.secret.sign("lb network quota", prefix);
        let mut tag = [0; 8];
        tag.copy_from_slice(&digest[..8]);
        digest.secure_sanitize();
        u64::from_le_bytes(tag)
    }

    pub(super) fn record(&self, key: &Key, backend_key: u64, client_ip: Option<IpAddr>) -> bool {
        let (network, aggregate) = self.network_tags(client_ip);
        let Some(expires_at) = Instant::now().checked_add(self.ttl) else {
            return false;
        };
        self.lock().insert(
            *key,
            Entry {
                network,
                aggregate,
                backend_key,
                expires_at,
            },
            self.table_max_entries,
        ) != Write::Skipped
    }

    pub(super) fn clear(&self) -> usize {
        if let Some(config) = &self.managed_cookie {
            config.clear();
        }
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
        let rows: Vec<_> = self.lock().recent(now).collect();
        let mut entries = rows
            .into_iter()
            .filter(|(_, entry, _)| live_backend_keys.contains(&entry.backend_key))
            .map(
                |(key, entry, confirmed)| LoadBalancerPersistenceEntrySnapshot {
                    key,
                    confirmed,
                    network: entry.network,
                    aggregate: entry.aggregate,
                    backend_key: entry.backend_key,
                    ttl_remaining_secs: entry
                        .expires_at
                        .saturating_duration_since(now)
                        .as_secs()
                        .max(1)
                        .min(self.ttl.as_secs()),
                },
            )
            .collect::<Vec<_>>();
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
        if self.is_managed_cookie() {
            return Ok(PreparedLoadBalancerPersistenceSnapshot {
                entries: Table::default(),
            });
        }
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
            if next.insert(
                entry.key,
                Entry {
                    network: entry.network,
                    aggregate: entry.aggregate,
                    backend_key: entry.backend_key,
                    expires_at: now
                        .checked_add(Duration::from_secs(entry.ttl_remaining_secs))
                        .ok_or("invalid affinity expiry")?,
                },
                self.table_max_entries,
            ) != Write::Inserted
            {
                return Err("load balancer persistence snapshot has duplicate keys");
            }
        }
        for row in snapshot.entries.iter().filter(|row| row.confirmed) {
            next.lookup(&row.key, now);
        }
        Ok(PreparedLoadBalancerPersistenceSnapshot { entries: next })
    }

    pub(super) fn commit_snapshot(&self, prepared: PreparedLoadBalancerPersistenceSnapshot) {
        *self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = prepared.entries;
    }

    pub(super) fn managed_backend(&self, request: &impl LoadBalancerRequestView) -> Option<u64> {
        self.managed_cookie.as_ref()?.backend(request)
    }

    pub(super) fn new_managed_cookie(&self, backend: u64) -> Option<ManagedAffinityCookie> {
        self.managed_cookie.as_ref()?.issue(backend)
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
        assert_ne!(key("2001:db8::1"), key("2001:db8::2"));
        let quota = |ip: &str| state.network_tags(Some(ip.parse().unwrap()));
        assert_eq!(state.network_tags(None), (0, 0));
        assert_eq!(quota("2001:db8::1").1, quota("2001:db8:0:1::1").1);
        assert_ne!(quota("2001:db8::1").1, quota("2001:db8:1::1").1);
        assert_eq!(quota("192.0.2.1").1, quota("192.0.3.1").1);
        assert_ne!(quota("192.0.2.1").1, quota("192.1.2.1").1);
        assert_eq!(quota("2001:db8::1"), quota("2001:db8::2"));
        assert_ne!(quota("2001:db8::1"), quota("2001:db8:0:1::1"));
        assert_eq!(quota("192.0.2.1"), quota("::ffff:192.0.2.2"));
        assert_ne!(quota("192.0.2.1"), quota("192.0.3.1"));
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
        state.record(&state.digest(b"client-a"), 10, None);
        state.record(&state.digest(b"client-b"), 20, None);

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
        state.record(&state.digest(b"client-a"), 10, None);
        state.record(&state.digest(b"client-b"), 20, None);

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
        let address = Some("2001:db8:0:1::1".parse().unwrap());
        state.record(&state.digest(b"client-a"), 10, address);
        state.record(&state.digest(b"client-b"), 20, None);

        let live_keys = [10].into_iter().collect::<std::collections::HashSet<_>>();
        assert_eq!(state.lookup(&state.digest(b"client-a")), Some(10));
        let snapshot = state.snapshot(&live_keys);
        assert_eq!(
            (snapshot.entries[0].network, snapshot.entries[0].aggregate),
            state.network_tags(address)
        );
        assert!(snapshot.entries[0].confirmed);
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].key, state.digest(b"client-a"));

        let restored = LoadBalancerPersistenceState::from_config(&LoadBalancePersistenceConfig {
            enabled: true,
            ttl_secs: 60,
            table_max_entries: 16,
            ..LoadBalancePersistenceConfig::default()
        });
        assert_eq!(restored.restore_snapshot(&snapshot, &live_keys).unwrap(), 1);
        assert_eq!(
            restored.snapshot(&live_keys).entries[0].aggregate,
            snapshot.entries[0].aggregate
        );
        for client in 0..32 {
            restored.record(&restored.digest(&[client]), 10, None);
        }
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
        state.record(&state.digest(b"client-a"), 10, None);

        let live_keys = [10].into_iter().collect::<std::collections::HashSet<_>>();
        let invalid = LoadBalancerPersistenceSnapshot {
            entries: vec![LoadBalancerPersistenceEntrySnapshot {
                key: state.digest(b"client-b"),
                backend_key: 10,
                confirmed: false,
                network: 0,
                aggregate: 0,
                ttl_remaining_secs: 0,
            }],
        };

        assert!(state.restore_snapshot(&invalid, &live_keys).is_err());
        assert_eq!(state.lookup(&state.digest(b"client-a")), Some(10));
        assert_eq!(state.lookup(&state.digest(b"client-b")), None);
    }
}

#[test]
fn compact_checkpoint_reads_legacy_rows_and_rejects_bad_digests() {
    let legacy = serde_json::json!({"key":vec![255u8;32],"backend_key":1,"ttl_remaining_secs":4});
    let row: LoadBalancerPersistenceEntrySnapshot = serde_json::from_value(legacy).unwrap();
    assert_eq!((row.network, row.aggregate), (0, 0));
    let json = serde_json::to_string(&row).unwrap();
    assert!(json.len() < 115);
    assert_eq!(
        serde_json::from_str::<LoadBalancerPersistenceEntrySnapshot>(&json).unwrap(),
        row
    );
    let value = serde_json::to_value(&row).unwrap();
    assert_eq!(
        serde_json::from_value::<LoadBalancerPersistenceEntrySnapshot>(value).unwrap(),
        row
    );
    let malformed = json.replace(&"_".repeat(42), &"!".repeat(42));
    assert!(serde_json::from_str::<LoadBalancerPersistenceEntrySnapshot>(&malformed).is_err());
}
