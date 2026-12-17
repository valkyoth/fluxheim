# Collector Integration Fixtures

Start with [local.toml](local.toml) and the
[operator walkthrough](../../docs/guides/observability.md). The optional
[otlp-local.toml](otlp-local.toml) fragment adds a same-host Collector without
implicitly trusting trace parents. [alerts.yml](alerts.yml) is a Prometheus rule
file for job `fluxheim`; [alerts-test.yml](alerts-test.yml) tests healthy, down,
absent and telemetry-loss cases with `promtool test rules alerts-test.yml`.
The separate `alerts-contract-test.yml` covers persistent worker failure,
missing signals, disabled lanes, startup grace, resets and recovery. The
disposable `alert-receiver.py` is a test witness, not a notification service.
[prometheus.yml](prometheus.yml) is a same-host authenticated
scrape/rule-loading example; provision its referenced rule and secret files.

Import `grafana-dashboard.json` into Grafana or `signoz-dashboard.json` into
SigNoz. They contain no credentials. Source queries, pinned backend versions and
the required real-container test are maintained together. Grafana's exporter
diagnostic needs its own direct scrape job and instance. It is not part of
the OTLP-only SigNoz dashboard.

Optional [module dashboards](../../docs/guides/metrics.md#feature-dashboards)
are [grafana-modules.json](grafana-modules.json) and
[signoz-modules.json](signoz-modules.json). For country maps and trends,
follow the [GeoIP setup guide](../../docs/guides/geoip-observability.md).
Import [grafana-geoip.json](grafana-geoip.json), [signoz-geomap.json](signoz-geomap.json)
with native Geo Map, or [signoz-geoip.json](signoz-geoip.json) for the
older chart-only stack. Regenerate with
`python3 scripts/generate_observability_dashboards.py` from the repository root.

See [Collectors And Dashboards](../../docs/guides/collector-integrations.md) for
commands, prerequisites, filters, security boundaries and supported signals.
The Python origin/request files are disposable smoke fixtures, not production
applications. `images.json` pins the tested image digests, not a promise that
those versions will always be current.
