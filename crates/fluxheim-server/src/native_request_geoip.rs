//! Coarse observations from the lookup already used for access control.
use fluxheim_config::config_geoip::GeoIpObservabilityConfig;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use super::CURRENT;

// ISO 3166-1 alpha-2, sorted (iso-codes 3166-1.json). MMDB may return
// regional codes such as EU. Never reinterpret those as a visitor country.
fn reporting_country(value: &str) -> Option<&str> {
    const COUNTRIES: [&str; 249] = [
        "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX",
        "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ",
        "BR", "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK",
        "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
        "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR",
        "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS",
        "GT", "GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN",
        "IO", "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
        "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV",
        "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ",
        "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI",
        "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
        "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC",
        "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV",
        "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR",
        "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
        "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
    ];
    COUNTRIES.binary_search(&value).ok().map(|_| value)
}

#[cfg(feature = "metrics")]
pub mod delivery {
    pub use fluxheim_geoip::GeoIpDatabaseInfo;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    pub trait GeoIpMetrics: std::fmt::Debug + Send + Sync + 'static {
        fn lookup(&self, result: &'static str, elapsed: Duration);
        fn request(&self, event: GeoIpRequest<'_>);
        fn reload_failed(&self);
    }

    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum GeoIpAsn {
        Unknown,
        Other,
        Listed(u32),
    }

    pub struct GeoIpRequest<'a> {
        pub vhost: &'a str,
        pub country: Option<&'a str>,
        pub asn: GeoIpAsn,
        pub decision: Option<&'static str>,
        pub status: Option<u16>,
        pub bytes: u64,
        pub completed: bool,
    }

    pub trait GeoIpMetricsFactory: Send + Sync + 'static {
        /// Empty databases deactivate the collector. Old requests retain their own recorder.
        fn activate(
            &self,
            databases: &[GeoIpDatabaseInfo],
            asns: &[u32],
        ) -> Option<Arc<dyn GeoIpMetrics>>;
    }

    pub(super) static FACTORY: OnceLock<Arc<dyn GeoIpMetricsFactory>> = OnceLock::new();

    pub fn install_native_geoip_metrics(factory: Arc<dyn GeoIpMetricsFactory>) -> bool {
        !cfg!(feature = "privacy-mode") && FACTORY.set(factory).is_ok()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Options {
    policy: Arc<GeoIpObservabilityConfig>,
    #[cfg(feature = "metrics")]
    recorder: Option<Arc<dyn delivery::GeoIpMetrics>>,
}

impl Options {
    pub(super) fn new(config: &fluxheim_config::Config) -> std::io::Result<Self> {
        config
            .geoip
            .observability
            .validate(config)
            .map_err(std::io::Error::other)?;
        Ok(Self {
            policy: Arc::new(config.geoip.observability.clone()),
            #[cfg(feature = "metrics")]
            recorder: None,
        })
    }

    #[cfg(feature = "metrics")]
    pub(crate) fn activate(&mut self, runtime: Option<&fluxheim_geoip::GeoIpRuntime>) {
        if let Some(factory) = delivery::FACTORY.get() {
            let databases = runtime
                .filter(|_| self.policy.metrics && !cfg!(feature = "privacy-mode"))
                .map(|geo| geo.database_info().collect::<Vec<_>>())
                .unwrap_or_default();
            self.recorder = factory.activate(&databases, &self.policy.asn_allowlist);
        }
    }

    #[cfg(feature = "metrics")]
    pub(crate) fn reload_failed(&self) {
        if let Some(recorder) = &self.recorder {
            recorder.reload_failed();
        }
    }

    pub(crate) fn lookup(
        &self,
        geo: &fluxheim_geoip::GeoIpRuntime,
        ip: std::net::IpAddr,
    ) -> Option<crate::NativeHttp1GeoContext> {
        #[cfg(feature = "metrics")]
        let started = self.recorder.as_ref().map(|_| std::time::Instant::now());
        // The runtime's requirements are the union across all routes. A
        // valid partial record can still serve a country-only or ASN-only
        // rule. matches_geo requires every field used by the matched rules,
        // including deny lists. Never retain data from a failed database.
        let result = match geo.lookup(ip) {
            Ok(context) | Err(fluxheim_geoip::GeoIpLookupError::MissingRequired(context)) => {
                Ok(context)
            }
            Err(fluxheim_geoip::GeoIpLookupError::Database(error)) => Err(error),
        };
        #[cfg(feature = "metrics")]
        if let (Some(recorder), Some(started)) = (&self.recorder, started) {
            let outcome = match &result {
                Ok(Some(r)) if r.country_iso().is_some() && r.asn().is_some() => "country_asn",
                Ok(Some(r)) if r.country_iso().is_some() => "country",
                Ok(Some(_)) => "asn",
                Ok(None) => "unknown",
                Err(_) => "error",
            };
            recorder.lookup(outcome, started.elapsed());
        }
        let Ok(Some(context)) = result else {
            return None;
        };
        Some(crate::NativeHttp1GeoContext {
            country_iso: context.country_iso().map(str::to_owned),
            asn: context.asn(),
        })
    }

    pub(super) fn capture(
        &self,
        vhost: Option<&str>,
        context: Option<&crate::NativeHttp1GeoContext>,
    ) -> Option<Geo> {
        let vhost = vhost?;
        if cfg!(feature = "privacy-mode")
            || !(self.policy.metrics || self.policy.access_log || self.policy.traces)
        {
            return None;
        }
        let country = context
            .and_then(|v| v.country_iso.as_deref())
            .and_then(reporting_country)
            .map(str::to_owned);
        let asn = context
            .and_then(|v| v.asn)
            .filter(|n| self.policy.asn_allowlist.contains(n));
        #[cfg(not(feature = "metrics"))]
        let _ = vhost;
        Some(Geo {
            #[cfg(feature = "metrics")]
            metrics: self.recorder.as_ref().map(|r| RequestMetrics {
                recorder: r.clone(),
                vhost: vhost.to_owned(),
                asn: match asn {
                    Some(n) => delivery::GeoIpAsn::Listed(n),
                    None if context.is_some_and(|c| c.asn.is_some()) => delivery::GeoIpAsn::Other,
                    None => delivery::GeoIpAsn::Unknown,
                },
            }),
            access_log: self.policy.access_log,
            #[cfg(feature = "otel-otlp")]
            traces: self.policy.traces,
            country,
            asn,
            decision: AtomicU8::new(0),
        })
    }
}

#[cfg(feature = "metrics")]
struct RequestMetrics {
    recorder: Arc<dyn delivery::GeoIpMetrics>,
    vhost: String,
    asn: delivery::GeoIpAsn,
}

pub(super) struct Geo {
    #[cfg(feature = "metrics")]
    metrics: Option<RequestMetrics>,
    access_log: bool,
    #[cfg(feature = "otel-otlp")]
    traces: bool,
    country: Option<String>,
    asn: Option<u32>,
    decision: AtomicU8,
}

// A request may visit multiple policies. A denial wins; an unrelated 403 is not a GeoIP denial.
pub(crate) fn decision(allowed: bool) {
    let _ = CURRENT.try_with(|context| {
        if let Some(geo) = &context.geo {
            geo.decision
                .fetch_max(if allowed { 1 } else { 2 }, Ordering::Relaxed);
        }
    });
}

impl Geo {
    fn policy(&self) -> Option<&'static str> {
        match self.decision.load(Ordering::Relaxed) {
            1 => Some("allow"),
            2 => Some("deny"),
            _ => None,
        }
    }

    pub(super) fn finish(
        &self,
        access: Option<&mut fluxheim_observability::event::AccessContext>,
        _status: Option<u16>,
        _bytes: u64,
        _completed: bool,
    ) {
        if self.access_log
            && let Some(fields) = access
        {
            fields.set_geoip(self.country.as_deref(), self.asn, self.policy());
        }
        #[cfg(feature = "metrics")]
        if let Some(metrics) = &self.metrics {
            metrics.recorder.request(delivery::GeoIpRequest {
                vhost: &metrics.vhost,
                country: self.country.as_deref(),
                asn: metrics.asn,
                decision: self.policy(),
                status: _status,
                bytes: _bytes,
                completed: _completed,
            });
        }
    }

    #[cfg(feature = "otel-otlp")]
    pub(super) fn annotate(&self, span: &mut fluxheim_observability::TraceSpan) {
        if self.traces {
            span.geo_country.clone_from(&self.country);
            span.geo_asn = self.asn;
            span.geo_policy = self.policy().map(str::to_owned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_projection_excludes_regions_and_unassigned_codes() {
        for country in ["AD", "SE", "US", "ZW"] {
            assert_eq!(reporting_country(country), Some(country));
        }
        for non_country in ["", "EU", "AP", "ZZ", "se", "A1", "unknown", "SE:81"] {
            assert_eq!(reporting_country(non_country), None);
        }
    }

    #[cfg(not(feature = "privacy-mode"))]
    #[test]
    fn only_selected_asns_and_resolved_hosts_can_enrich_access() {
        let mut config = fluxheim_config::Config::default();
        let mut raw = crate::NativeHttp1GeoContext {
            country_iso: Some("EU".into()),
            asn: Some(64501),
        };
        config.geoip.enabled = true;
        config.logging.access.enabled = true;
        config.logging.access.include_context = true;
        assert!(
            Options::new(&config)
                .unwrap()
                .capture(Some("site"), Some(&raw))
                .is_none()
        );
        config.geoip.observability.access_log = true;
        config.geoip.observability.asn_allowlist = vec![64500];
        let options = Options::new(&config).unwrap();
        assert!(options.capture(None, Some(&raw)).is_none());
        let geo = options.capture(Some("site"), Some(&raw)).unwrap();
        assert_eq!((geo.country, geo.asn), (None, None));
        assert_eq!(raw.country_iso.as_deref(), Some("EU"));
        raw.country_iso = Some("SE".into());
        raw.asn = Some(64500);
        let geo = options.capture(Some("site"), Some(&raw)).unwrap();
        assert_eq!(geo.country.as_deref(), Some("SE"));
        assert_eq!(geo.asn, Some(64500));
        assert!(
            options
                .capture(Some("site"), None)
                .unwrap()
                .country
                .is_none()
        );
    }

    #[cfg(all(feature = "metrics", not(feature = "privacy-mode")))]
    #[tokio::test]
    async fn policy_is_request_local_and_counts_once_even_after_multiple_checks() {
        use super::super::{RequestTelemetry, tests::request};
        use delivery::{GeoIpMetrics, GeoIpRequest};
        use std::sync::Mutex;

        #[derive(Default, Debug)]
        struct Sink(Mutex<Vec<Option<&'static str>>>);
        impl GeoIpMetrics for Sink {
            fn lookup(&self, _: &'static str, _: std::time::Duration) {}
            fn reload_failed(&self) {}
            fn request(&self, event: GeoIpRequest<'_>) {
                assert_eq!(event.vhost, "site");
                assert_eq!(event.status, Some(403));
                self.0.lock().unwrap().push(event.decision);
            }
        }

        let mut config = fluxheim_config::Config::default();
        config.geoip.enabled = true;
        config.geoip.observability.metrics = true;
        config.metrics.enabled = true;
        let sink = Arc::new(Sink::default());
        let mut telemetry = RequestTelemetry::new(&config, vec![]).unwrap();
        telemetry.geoip.recorder = Some(sink.clone());
        for checks in [&[true, false, true][..], &[true, true], &[]] {
            let completion = telemetry.begin_routed(&mut request(&[]), Some("site"));
            completion
                .scope(async {
                    for &allowed in checks {
                        decision(allowed);
                    }
                })
                .await;
            decision(false);
            completion.finish(Some(403), 10, true);
            completion.finish(Some(500), 0, false);
        }
        assert_eq!(
            *sink.0.lock().unwrap(),
            vec![Some("deny"), Some("allow"), None]
        );
    }
}
