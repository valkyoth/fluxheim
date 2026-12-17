//! One registry entry follows the active GeoIP generation. Preflight cannot publish it.
use super::bounded::{HistogramVec, IntCounterVec};
use arc_swap::ArcSwapOption;
use fluxheim_server::{
    GeoIpAsn, GeoIpDatabaseInfo, GeoIpMetrics, GeoIpMetricsFactory, GeoIpRequest,
};
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{Error, HistogramOpts, IntCounter, IntGaugeVec, Opts};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) fn init() -> Result<(), Error> {
    // The parent metrics::init mutex serializes registration.
    static INSTALLED: OnceLock<()> = OnceLock::new();
    if INSTALLED.get().is_none() {
        let collector = Geography::new()?;
        prometheus::register(Box::new(collector.clone()))?;
        fluxheim_server::install_native_geoip_metrics(Arc::new(collector));
        let _ = INSTALLED.set(());
    }
    Ok(())
}

#[derive(Clone)]
struct Geography {
    descriptions: Arc<Vec<Desc>>,
    active: Arc<ArcSwapOption<Active>>,
}

impl Geography {
    fn new() -> Result<Self, Error> {
        let template = Active::new(&[], &[], None)?;
        Ok(Self {
            descriptions: Arc::new(
                template
                    .collectors()
                    .into_iter()
                    .flat_map(Collector::desc)
                    .cloned()
                    .collect(),
            ),
            active: Arc::default(),
        })
    }
}

impl GeoIpMetricsFactory for Geography {
    fn activate(
        &self,
        databases: &[GeoIpDatabaseInfo],
        asns: &[u32],
    ) -> Option<Arc<dyn GeoIpMetrics>> {
        if databases.is_empty()
            || databases.len() > fluxheim_config::config_geoip::MAX_GEOIP_DATABASES
            || asns.len() > 32
        {
            self.active.store(None);
            return None;
        }
        let current = self.active.load_full();
        let next = match Active::new(databases, asns, current.as_deref()) {
            Ok(active) => Arc::new(active),
            Err(_) => {
                self.active.store(None);
                log::warn!("GeoIP metrics unavailable: collector admission failed");
                return None;
            }
        };
        let recorder = next.requests.clone();
        self.active.store(Some(next));
        Some(recorder)
    }
}

impl Collector for Geography {
    fn desc(&self) -> Vec<&Desc> {
        self.descriptions.iter().collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let Some(active) = self.active.load_full() else {
            return Vec::new();
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        active.update_age(now);
        active
            .collectors()
            .into_iter()
            .flat_map(Collector::collect)
            .filter(|f| {
                !active.requests.asns.is_empty() || f.name() != "fluxheim_geoip_asn_requests_total"
            })
            .collect()
    }
}

struct Active {
    requests: Arc<Requests>,
    databases: Vec<GeoIpDatabaseInfo>,
    age: IntGaugeVec,
    bytes: IntGaugeVec,
}

impl Active {
    fn new(
        databases: &[GeoIpDatabaseInfo],
        asns: &[u32],
        old: Option<&Self>,
    ) -> Result<Self, Error> {
        // Only fixed slot numbers (1..=8) and enum provider names, never file paths.
        let labels = &["database", "provider"];
        let age = IntGaugeVec::new(
            Opts::new(
                "fluxheim_geoip_database_age_seconds",
                "Seconds since the loaded MMDB build, not since the last reload.",
            ),
            labels,
        )?;
        let bytes = IntGaugeVec::new(
            Opts::new(
                "fluxheim_geoip_database_bytes",
                "Verified bytes held by each active MMDB.",
            ),
            labels,
        )?;
        for (i, db) in databases.iter().enumerate() {
            bytes
                .with_label_values(&[&(i + 1).to_string(), db.provider.as_str()])
                .set(i64::try_from(db.bytes).unwrap_or(i64::MAX));
        }
        let requests = match old {
            Some(active) if active.requests.asns == asns => active.requests.clone(),
            _ => Arc::new(Requests::new(asns)?),
        };
        Ok(Self {
            requests,
            databases: databases.to_vec(),
            bytes,
            age,
        })
    }

    fn update_age(&self, now: u64) {
        for (i, db) in self.databases.iter().enumerate() {
            self.age
                .with_label_values(&[&(i + 1).to_string(), db.provider.as_str()])
                .set(i64::try_from(now.saturating_sub(db.build_epoch)).unwrap_or(i64::MAX));
        }
    }

    fn collectors(&self) -> [&dyn Collector; 10] {
        let r = &self.requests;
        [
            &self.age,
            &self.bytes,
            &r.lookups,
            &r.duration,
            &r.requests,
            &r.bytes,
            &r.errors,
            &r.decisions,
            &r.asn,
            &r.reload_failures,
        ]
    }
}

struct Requests {
    lookups: IntCounterVec,
    duration: HistogramVec,
    requests: IntCounterVec,
    bytes: IntCounterVec,
    errors: IntCounterVec,
    decisions: IntCounterVec,
    asn: IntCounterVec,
    asns: Vec<u32>,
    reload_failures: IntCounter,
}

impl std::fmt::Debug for Requests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GeoIpMetrics")
    }
}

impl Requests {
    fn new(asns: &[u32]) -> Result<Self, Error> {
        let counter =
            |name, help, labels: &[&str]| IntCounterVec::new(Opts::new(name, help), labels);
        let country = &["vhost", "country"];
        Ok(Self {
            lookups: counter(
                "fluxheim_geoip_lookups_total",
                "Client address lookups by available context.",
                &["result"],
            )?,
            duration: HistogramVec::new(
                HistogramOpts::new(
                    "fluxheim_geoip_lookup_duration_seconds",
                    "Duration of the local lookup including configured fallbacks.",
                )
                .buckets(vec![
                    0.000001, 0.000005, 0.00001, 0.000025, 0.00005, 0.0001, 0.0005, 0.001, 0.005,
                    0.01,
                ]),
                &["result"],
            )?,
            requests: counter(
                "fluxheim_geoip_requests_total",
                "Routed requests by resolved country, not unique visitors.",
                country,
            )?,
            bytes: counter(
                "fluxheim_geoip_response_body_bytes_total",
                "Response body bytes reported at request completion, excluding tunnels.",
                country,
            )?,
            errors: counter(
                "fluxheim_geoip_errors_total",
                "HTTP errors and incomplete requests by resolved country.",
                &["vhost", "country", "status_class"],
            )?,
            decisions: counter(
                "fluxheim_geoip_policy_decisions_total",
                "Requests evaluated by geographic access rules; denial takes precedence.",
                &["vhost", "country", "outcome"],
            )?,
            asn: counter(
                "fluxheim_geoip_asn_requests_total",
                "Requests by selected AS number, other or unknown.",
                &["vhost", "asn"],
            )?,
            asns: asns.to_vec(),
            reload_failures: IntCounter::new(
                "fluxheim_geoip_reload_failures_total",
                "Live router replacements rejected during MMDB loading.",
            )?,
        })
    }
}

impl GeoIpMetrics for Requests {
    fn lookup(&self, result: &'static str, elapsed: Duration) {
        self.lookups.with_label_values(&[result]).inc();
        self.duration
            .with_label_values(&[result])
            .observe(elapsed.as_secs_f64());
    }

    fn request(&self, event: GeoIpRequest<'_>) {
        let country = event
            .country
            .filter(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase()))
            .unwrap_or("unknown");
        let labels = &[event.vhost, country];
        self.requests.with_label_values(labels).inc();
        if event.completed {
            self.bytes.with_label_values(labels).inc_by(event.bytes);
        }
        let error = match event.status {
            Some(400..=499) => Some("4xx"),
            Some(500..=599) => Some("5xx"),
            _ if !event.completed => Some("incomplete"),
            _ => None,
        };
        if let Some(class) = error {
            self.errors
                .with_label_values(&[event.vhost, country, class])
                .inc();
        }
        if let Some(decision @ ("allow" | "deny")) = event.decision {
            self.decisions
                .with_label_values(&[event.vhost, country, decision])
                .inc();
        }
        if !self.asns.is_empty() {
            let code;
            let name = match event.asn {
                GeoIpAsn::Listed(n) if self.asns.contains(&n) => {
                    code = n.to_string();
                    &code
                }
                GeoIpAsn::Unknown => "unknown",
                _ => "other",
            };
            self.asn.with_label_values(&[event.vhost, name]).inc();
        }
    }

    fn reload_failed(&self) {
        self.reload_failures.inc();
    }
}

#[cfg(test)]
#[path = "metrics_geoip_tests.rs"]
mod tests;
