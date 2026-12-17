# GeoIP traffic maps and telemetry

Use this when you want to answer questions such as "Which countries are sending
requests to this site?", "Where is my GeoIP policy denying requests?" or
"Did the gateway load the new database?" You can build both maps with **metrics
alone**. You do not need IP access logs, per-request traces or an external
geolocation service.

**These are requests, not unique visitors.** Fluxheim looks up the effective
client address in the configured local MMDB files. A VPN, shared exit, bot or
forwarding proxy can change what you see. With [CIRCL Geo Open](geoip.md#circl-geo-open),
the country describes the announcing autonomous system, not necessarily even
the country of the device. Never use a dot on the map as a person's location.

## Start with a map

1. Build with the modules you need. GeoIP by itself does not enable any of
   these outputs. For the complete example including OTLP:

   ```sh
   cargo build --locked --no-default-features --features profile-observability,geoip --bin fluxheim
   ```

   For direct Prometheus collection only, `profile-core,geoip,metrics` is
   enough. For an existing build, `fluxheim_build_feature_enabled{feature="geoip"}`
   on its metrics endpoint reports build support, not runtime activation.

2. Start from the [working GeoIP example](geoip.md#first-working-configuration) or your
   own enabled `[geoip]` with a verified country database. Country maps do not
   require an allow or deny rule. To observe traffic without filtering it,
   remove the example's `[vhosts.access]` block. Keep each table only once.
   Merge these settings into your configuration:

   ```toml
   [metrics]
   enabled = true
   listen = "127.0.0.1:9091"

   [geoip.observability]
   metrics = true
   ```

   Keep the listener private. Configure [scrape authentication](metrics.md#scrape-authentication-and-lifecycle)
   before connecting other users or services. For SigNoz or a collector
   pipeline also enable [OTLP metrics](otlp-export.md). OTLP metrics use the
   same registry and still require `[metrics].enabled = true`.

3. Check and start the same binary and configuration. Point the scraper at
   `/metrics` on the metrics listener, not the public site.

   ```sh
   target/debug/fluxheim --config /etc/fluxheim/fluxheim.toml --validate-config
   target/debug/fluxheim --config /etc/fluxheim/fluxheim.toml
   ```

   In a separate shell, for the loopback example without authentication:

   ```sh
   curl -fsS http://127.0.0.1:9091/metrics | grep '^fluxheim_geoip_'
   ```

4. Check the [client address and trusted proxy settings](geoip.md) before
   interpreting a map. Loopback and private addresses often have no country.
   A direct client cannot select a country just by sending a forwarding header.
   Behind a proxy, trust only the actual forwarding peers, and make sure they
   replace or validate the client address. Never trust every source for the
   sake of getting a populated map.

## Choose a dashboard

| Where you view metrics | Import | What you get |
| --- | --- | --- |
| Grafana with Prometheus | [grafana-geoip.json](../../examples/observability/grafana-geoip.json) | Two zoomable world maps plus country trends, errors, bandwidth, policy, ASN and database panels. |
| SigNoz with the native Geo Map panel | [signoz-geomap.json](../../examples/observability/signoz-geomap.json) | Two shaded world maps and the same trend panels. Tested with 0.156.0. |
| SigNoz without Geo Map, including the pinned 0.148.0 stack | [signoz-geoip.json](../../examples/observability/signoz-geoip.json) | Country charts without a map plugin dependency. |

In Grafana, select the Prometheus data source, **one** job, the instances
and the configured virtual host. Do not add a direct scrape and an OTLP copy of
the same traffic together. The map uses Grafana's packaged country outlines
and country lookup file; no separate tile server or key is required.
Larger markers indicate more activity **within that panel**. Hover to inspect
the value; zoom in to separate nearby markers.

In SigNoz, replace the example `service` value with your OTLP service name.
Set `vhost` to a configured virtual host name, or leave `.*` for all hosts.
The native maps use scalar metric queries grouped by country. The charts use
PromQL. See [SigNoz Geo Map requirements](https://signoz.io/docs/dashboards/panel-types/geo-map/)
and [collector setup](collector-integrations.md) for backend details.

Both maps use the selected time range. **Requests** includes denied requests.
**Blocks** counts only a GeoIP decision of `deny`, not every HTTP 403. A
request visiting several GeoIP policies counts once, and a denial takes
precedence over an earlier allow. If no geographic rule was evaluated, there
is no geographic decision. An application login failure or an IP-only ACL
does not by itself populate the blocks map.

The time-series panels use rolling five-minute rates. Map totals estimate
the increase of counters; sampling, restarts and extrapolation affect them.
Generate traffic across multiple scrapes or exports. A new counter with
only one sample may not produce a point. The maps exclude unknown locations
and overflow labels. The unknown-location chart shows traffic with no
reportable country. Some territories may not have a shape in the viewer.
Lookup and database panels cover the selected instances, not one virtual host.

## Optional per-request detail

Use the [output fragment](../../examples/geoip/observability.toml) after
enabling the corresponding services, or select just the outputs you need:

```toml
[geoip.observability]
metrics = true
access_log = true
traces = true
asn_allowlist = [13335, 64500]
```

| Option | Default | Requirements and effect |
| --- | --- | --- |
| `metrics` | `false` | Compiled `metrics` and an enabled metrics service. Adds the families below. |
| `access_log` | `false` | `[logging.access]` has both `enabled = true` and `include_context = true`. Adds fields to structured access events. Use JSON and an appropriate log level. |
| `traces` | `false` | Compiled `otel-otlp`, `[tracing].enabled = true` and `[tracing.otlp].enabled = true`. Enriches sampled server spans only. |
| `asn_allowlist` | `[]` | Up to 32 distinct positive 32-bit AS numbers, with at least one output enabled. This list controls reporting, **not** access. Empty means no ASN export. |

All outputs require enabled GeoIP. `privacy-mode` cannot be combined with
GeoIP. No option here enables client IP logging, records raw location
objects or forwards new headers. The gateway reuses the result of its normal
lookup. Exporting even coarse location with request IDs or narrow time
windows may identify people in low-volume deployments. Limit access and
retention accordingly.

| Example JSON access context | Sampled server span | Meaning |
| --- | --- | --- |
| `"geo_country":"SE"` | `geo.country.iso_code` | Assigned ISO 3166-1 alpha-2 country. |
| `"geo_asn":"13335"` | `fluxheim.geoip.asn` (integer) | An explicitly selected network. |
| `"geo_policy":"deny"` | `fluxheim.geoip.policy` | Final geographic decision: `allow` or `deny`. |

Unavailable fields are omitted, not filled with a client hint. A database
region such as `EU` does not identify a country, so it is absent from access
events and spans and falls into `unknown` in counters. This reporting rule
does not change access decisions. Only requests with a resolved configured
virtual host receive geographic request telemetry.

## Metrics reference

All names below start with `fluxheim_geoip_`. Totals are cumulative, durations
are in seconds and database values are gauges.

| Suffix | Labels | Counts or measures |
| --- | --- | --- |
| `requests_total` | `vhost,country` | Logical requests at completion, including failures and cancellations. Not upstream attempts. |
| `response_body_bytes_total` | `vhost,country` | Body bytes reported for completed HTTP writes, not headers, TLS overhead or tunnel traffic. |
| `errors_total` | `vhost,country,status_class` | `4xx`, `5xx` or `incomplete` when a write did not complete without one of those statuses. |
| `policy_decisions_total` | `vhost,country,outcome` | Final evaluated GeoIP policy decision. |
| `asn_requests_total` | `vhost,asn` | Selected decimal ASNs, `other` for unselected networks, `unknown` for no ASN. Absent for an empty list. No country by ASN cross product. |
| `lookups_total` | `result` | Local lookup results before the reporting filter: `country`, `asn`, `country_asn`, `unknown` (no data) or `error` (lookup or decoding failed, including unsupported IP families). Errors stop fallback and policies requiring GeoIP data deny access. |
| `lookup_duration_seconds` | `result` | Histogram of the lookup including configured fallbacks. |
| `database_age_seconds` | `database,provider` | Age since the active database's build timestamp, not its download or file modification date. |
| `database_bytes` | `database,provider` | Verified file bytes in each active slot, not process RSS. |
| `reload_failures_total` | none | Live router replacement failures loading GeoIP data with reporting active. Not a count of all config validation or startup errors. |

Database slots are numbered from 1 in configuration order. Paths are not
labels. The [shared series budget](metrics.md#series-budget-and-reloads)
applies. If it overflows, treat totals by country as incomplete. A failed
replacement leaves the previous database active. Turning reporting off
removes its families from subsequent scrapes. Changing the ASN selection
starts a new set of request counters. Older exported samples remain in
your monitoring system until its retention policy removes them.

Example PromQL for the highest-volume countries in a single job:

```promql
topk(10, sum by (country) (
  rate(fluxheim_geoip_requests_total{job="fluxheim",vhost="shop",country=~"[A-Z]{2}"}[5m])
))
```

If the map stays empty, first inspect the build flag, then database gauges,
`lookups_total` and `requests_total` directly. Check the selected job or
service, the configured vhost name (not the inbound Host), the time range
and the unknown-location series. A country-only database cannot report ASNs.
A disabled service or an idle feature is not a measured zero.

## Reproduce the local check

[GeoIP fixture instructions](geoip.md#verification-and-coverage) describe the
CIRCL download and pin. The smoke checks real decisions, the access events,
OTLP metrics and traces, and the same requests with reporting disabled.
For the browser checks, first install the [collector test prerequisites](collector-integrations.md).
Use a new private output directory on each run.

```sh
sh scripts/smoke_geoip_circl.sh
python3 scripts/smoke_geoip_dashboards.py --stack both --output /tmp/fluxheim-country-check "$FLUXHEIM_GEOIP_CIRCL_DATABASE"
python3 scripts/smoke_geoip_dashboards.py --stack geomap --output /tmp/fluxheim-map-check "$FLUXHEIM_GEOIP_CIRCL_DATABASE"
```

Set `FLUXHEIM_GEOIP_CIRCL_DATABASE` to the path of the pinned MMDB for the
last two commands. The first stack checks Grafana and the original SigNoz
charts. The second uses a separately pinned SigNoz image with native maps.
The requests go to a disposable loopback gateway, never to the sample
client addresses. The fixtures are not a production proxy configuration.
