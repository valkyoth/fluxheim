use std::time::{SystemTime, UNIX_EPOCH};

use prometheus::proto::{MetricFamily, MetricType};
use sanitization::SecretVec;
use serde::{Serialize, Serializer, ser::SerializeSeq};

const CUMULATIVE: &str = "AGGREGATION_TEMPORALITY_CUMULATIVE";

/// Compatibility helper for callers that require JSON text. The delivery path
/// retains the clearing buffer instead of materializing a second copy.
pub fn build_metrics_payload(families: Vec<MetricFamily>, service_name: &str) -> Option<String> {
    encode(&families, service_name)?
        .with_secret(|bytes| std::str::from_utf8(bytes).ok().map(str::to_owned))
}

#[cfg(feature = "otlp-http")]
impl crate::ExportWorker {
    pub fn try_export_metrics(&self, families: Vec<MetricFamily>, service_name: &str) {
        if let Some(payload) = encode(&families, service_name) {
            self.try_export_bytes(payload);
        } else {
            self.record_drop();
        }
    }
}

fn encode(families: &[MetricFamily], service: &str) -> Option<SecretVec> {
    if !bounded_input(families, service) {
        return None;
    }
    let time = unix_time_nanos().to_string();
    let version = env!("CARGO_PKG_VERSION");
    let metrics = families
        .iter()
        .filter_map(|family| {
            let data_points = Points {
                family,
                time: &time,
            };
            let kind = match family.get_field_type() {
                MetricType::COUNTER => Kind::Sum {
                    aggregation_temporality: CUMULATIVE,
                    is_monotonic: true,
                    data_points,
                },
                MetricType::GAUGE => Kind::Gauge { data_points },
                MetricType::HISTOGRAM => Kind::Histogram {
                    aggregation_temporality: CUMULATIVE,
                    data_points,
                },
                _ => return None,
            };
            Some(Series {
                name: family.name(),
                description: family.help(),
                unit: metric_unit(family.name()),
                kind,
            })
        })
        .collect();
    let resource = Resource {
        attributes: [
            attribute("service.name", service),
            attribute("service.version", version),
        ],
    };
    let scope = Scope {
        name: "fluxheim",
        version,
    };
    let payload = Payload {
        resource_metrics: [ResourceMetrics {
            resource,
            scope_metrics: [ScopeMetrics { scope, metrics }],
        }],
    };
    crate::otlp_encode::encode(&payload).ok()
}

// Bound traversal independently from the encoded byte limit. We borrow labels
// and serialize one data point at a time, never an intermediate snapshot tree.
fn bounded_input(families: &[MetricFamily], service: &str) -> bool {
    if service.is_empty() || service.len() > 128 || families.len() > 1024 {
        return false;
    }
    let mut remaining = 20_000usize;
    for family in families {
        if family.name().len() > 256 || family.help().len() > 1024 {
            return false;
        }
        let Some(left) = remaining.checked_sub(family.get_metric().len()) else {
            return false;
        };
        remaining = left;
        for metric in family.get_metric() {
            if metric.get_label().len() > 16 || metric.get_histogram().get_bucket().len() > 128 {
                return false;
            }
            if metric
                .get_label()
                .iter()
                .any(|label| label.name().len() > 128 || label.value().len() > 256)
            {
                return false;
            }
        }
    }
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Payload<'a> {
    resource_metrics: [ResourceMetrics<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceMetrics<'a> {
    resource: Resource<'a>,
    scope_metrics: [ScopeMetrics<'a>; 1],
}

#[derive(Serialize)]
struct Resource<'a> {
    attributes: [Attribute<'a>; 2],
}

#[derive(Serialize)]
struct ScopeMetrics<'a> {
    scope: Scope,
    metrics: Vec<Series<'a>>,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Series<'a> {
    name: &'a str,
    description: &'a str,
    unit: &'static str,
    #[serde(flatten)]
    kind: Kind<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Kind<'a> {
    Gauge {
        data_points: Points<'a>,
    },
    Sum {
        aggregation_temporality: &'static str,
        is_monotonic: bool,
        data_points: Points<'a>,
    },
    Histogram {
        aggregation_temporality: &'static str,
        data_points: Points<'a>,
    },
}

struct Points<'a> {
    family: &'a MetricFamily,
    time: &'a str,
}

impl Serialize for Points<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let points = self.family.get_metric();
        let mut seq = serializer.serialize_seq(Some(points.len()))?;
        for metric in points {
            let attributes = metric
                .get_label()
                .iter()
                .map(|pair| attribute(pair.name(), pair.value()))
                .collect::<Vec<_>>();
            let time_unix_nano = self.time;
            if self.family.get_field_type() == MetricType::HISTOGRAM {
                let histogram = metric.get_histogram();
                let mut previous = 0u64;
                let mut bucket_counts = Vec::with_capacity(histogram.get_bucket().len() + 1);
                let mut explicit_bounds = Vec::with_capacity(histogram.get_bucket().len());
                for bucket in histogram.get_bucket() {
                    let cumulative = bucket.cumulative_count();
                    bucket_counts.push(cumulative.saturating_sub(previous));
                    previous = cumulative;
                    explicit_bounds.push(bucket.upper_bound());
                }
                bucket_counts.push(histogram.sample_count().saturating_sub(previous));
                seq.serialize_element(&HistogramPoint {
                    attributes,
                    time_unix_nano,
                    count: histogram.sample_count(),
                    sum: histogram.sample_sum(),
                    bucket_counts,
                    explicit_bounds,
                })?;
            } else {
                let as_double = if self.family.get_field_type() == MetricType::COUNTER {
                    metric.get_counter().get_or_default().value()
                } else {
                    metric.get_gauge().get_or_default().value()
                };
                seq.serialize_element(&NumberPoint {
                    attributes,
                    time_unix_nano,
                    as_double,
                })?;
            }
        }
        seq.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NumberPoint<'a> {
    attributes: Vec<Attribute<'a>>,
    time_unix_nano: &'a str,
    as_double: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistogramPoint<'a> {
    attributes: Vec<Attribute<'a>>,
    time_unix_nano: &'a str,
    count: u64,
    sum: f64,
    bucket_counts: Vec<u64>,
    explicit_bounds: Vec<f64>,
}

#[derive(Serialize)]
struct Attribute<'a> {
    key: &'a str,
    value: Text<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Text<'a> {
    string_value: &'a str,
}

fn attribute<'a>(key: &'a str, value: &'a str) -> Attribute<'a> {
    Attribute {
        key,
        value: Text {
            string_value: value,
        },
    }
}

fn metric_unit(name: &str) -> &'static str {
    let name = name.strip_suffix("_total").unwrap_or(name);
    if name.ends_with("_bytes") {
        "By"
    } else if name.ends_with("_seconds") {
        "s"
    } else {
        "1"
    }
}

fn unix_time_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use prometheus::{CounterVec, Encoder, Gauge, HistogramOpts, HistogramVec, Opts};

    use super::build_metrics_payload;

    #[test]
    fn limits_apply_to_escaped_bytes_and_total_point_count() {
        let registry = prometheus::Registry::new();
        let counter = CounterVec::new(Opts::new("source_total", "test"), &["name"]).unwrap();
        counter.with_label_values(&[&"\n".repeat(256)]).inc();
        registry.register(Box::new(counter)).unwrap();
        let mut families = registry.gather();
        let point = families[0].get_metric()[0].clone();
        families[0].set_metric(vec![point.clone(); 8_000]);
        assert!(super::bounded_input(&families, "test"));
        assert!(super::encode(&families, "test").is_none());
        families[0].set_metric(vec![point; 20_001]);
        assert!(!super::bounded_input(&families, "test"));
    }

    #[test]
    fn oversized_metric_labels_and_snapshots_are_rejected_before_encoding() {
        let registry = prometheus::Registry::new();
        let counter = CounterVec::new(Opts::new("test_total", "test"), &["name"]).unwrap();
        counter.with_label_values(&[&"x".repeat(257)]).inc();
        registry.register(Box::new(counter)).unwrap();
        assert!(build_metrics_payload(registry.gather(), "test").is_none());
        let family = prometheus::proto::MetricFamily::default();
        assert!(build_metrics_payload(vec![family; 1025], "test").is_none());
        assert!(build_metrics_payload(Vec::new(), &"x".repeat(129)).is_none());
    }

    #[test]
    fn metric_units_follow_prometheus_names() {
        assert_eq!(
            super::metric_unit("fluxheim_http_response_body_bytes_total"),
            "By"
        );
        assert_eq!(super::metric_unit("fluxheim_cache_disk_size_bytes"), "By");
        assert_eq!(
            super::metric_unit("fluxheim_http_request_duration_seconds"),
            "s"
        );
        assert_eq!(super::metric_unit("fluxheim_upstream_attempts_active"), "1");
    }

    #[test]
    fn payload_contains_counter_gauge_and_histogram_metrics() {
        let registry = prometheus::Registry::new();
        let counter = CounterVec::new(
            Opts::new("fluxheim_test_counter_total", "test counter"),
            &["vhost"],
        )
        .expect("counter should build");
        counter.with_label_values(&["example"]).inc();
        registry
            .register(Box::new(counter))
            .expect("counter should register");

        let gauge = Gauge::new("fluxheim_test_gauge", "test gauge").expect("gauge should build");
        gauge.set(7.0);
        registry
            .register(Box::new(gauge))
            .expect("gauge should register");

        let histogram = HistogramVec::new(
            HistogramOpts::new("fluxheim_test_duration_seconds", "test duration")
                .buckets(vec![0.01, 0.1, 1.0]),
            &["operation"],
        )
        .expect("histogram should build");
        histogram.with_label_values(&["lookup"]).observe(0.05);
        registry
            .register(Box::new(histogram))
            .expect("histogram should register");

        let payload = build_metrics_payload(registry.gather(), "fluxheim-test").unwrap();

        let decoded: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let metrics = decoded["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        assert_eq!(metrics.len(), 3);
        let histogram = metrics
            .iter()
            .find(|metric| metric["name"] == "fluxheim_test_duration_seconds")
            .unwrap();
        assert_eq!(histogram["unit"], "s");
        assert_eq!(
            histogram["histogram"]["aggregationTemporality"],
            "AGGREGATION_TEMPORALITY_CUMULATIVE"
        );
        let point = &histogram["histogram"]["dataPoints"][0];
        assert_eq!(point["bucketCounts"], serde_json::json!([0, 1, 0, 0]));
        assert_eq!(point["explicitBounds"], serde_json::json!([0.01, 0.1, 1.0]));
        assert_eq!(point["count"], 1);
        assert_eq!(point["sum"], 0.05);
        assert!(
            point["timeUnixNano"]
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
                > 0
        );
        let counter = metrics
            .iter()
            .find(|metric| metric["name"] == "fluxheim_test_counter_total")
            .unwrap();
        assert_eq!(counter["sum"]["isMonotonic"], true);
        assert_eq!(counter["sum"]["dataPoints"][0]["asDouble"], 1.0);
        let gauge = metrics
            .iter()
            .find(|metric| metric["name"] == "fluxheim_test_gauge")
            .unwrap();
        assert_eq!(gauge["gauge"]["dataPoints"][0]["asDouble"], 7.0);

        assert!(payload.contains(r#""resourceMetrics""#));
        assert!(payload.contains(r#""service.name""#));
        assert!(payload.contains(r#""fluxheim-test""#));
        assert!(payload.contains(r#""name":"fluxheim_test_counter_total""#));
        assert!(payload.contains(r#""sum""#));
        assert!(payload.contains(r#""name":"fluxheim_test_gauge""#));
        assert!(payload.contains(r#""gauge""#));
        assert!(payload.contains(r#""name":"fluxheim_test_duration_seconds""#));
        assert!(payload.contains(r#""histogram""#));
        assert!(payload.contains(r#""bucketCounts""#));
        assert!(payload.contains(r#""explicitBounds""#));
        assert!(!payload.contains("query"));
        assert!(!payload.contains("path"));

        let mut text = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&registry.gather(), &mut text)
            .expect("text encode should work");
        assert_eq!(
            String::from_utf8(text).unwrap(),
            include_str!("../../../tests/fixtures/observability/metrics.prom")
        );
    }
}
