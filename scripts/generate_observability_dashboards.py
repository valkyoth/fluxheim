#!/usr/bin/env python3
"""Generate importable dashboards from reviewed, backend-neutral metric queries."""
import argparse
import json
from collector_stack import ASSETS
from observability_panels import GEOIP, MAPS, MODULES, companion_description, geomap, scoped, signoz_geomap

# %s is a label selector. Missing measurements remain missing, never `or vector(0)`.
PANELS = [
    ("Requests / second", 'sum(rate(fluxheim_http_requests_total{%s}[1m]))', "reqps"),
    ("HTTP 5xx / second", 'sum(rate(fluxheim_http_requests_total{%s,status_class="5xx"}[1m]))', "reqps"),
    ("Request p95 seconds", 'histogram_quantile(0.95, sum by (le) (rate(fluxheim_http_request_duration_seconds_bucket{%s}[1m])))', "s"),
    ("Active requests", 'sum(fluxheim_http_requests_active{%s})', "short"),
    ("Active connections", 'sum(fluxheim_listener_connections_active{%s})', "short"),
    ("Upstream attempts / second", 'sum by (outcome) (rate(fluxheim_upstream_attempts_total{%s}[1m]))', "reqps"),
    ("Failures by reason", 'sum by (reason) (fluxheim_operational_failures_total{%s})', "short"),
    ("Cache operations / second", 'sum by (phase) (rate(fluxheim_cache_operation_duration_seconds_count{%s}[1m]))', "ops"),
    ("PHP requests / second", 'sum(rate(fluxheim_php_requests_total{%s}[1m]))', "reqps"),
    ("TLS handshakes", 'sum by (outcome) (fluxheim_downstream_tls_handshakes_total{%s})', "short"),
    ("ACME events (when enabled)", 'sum by (event) (fluxheim_acme_events_total{%s,event!="overflow"})', "short"),
    ("Exporter failures (direct scrape only)", 'sum by (instance, signal) (fluxheim_otlp_failed_total{%s})', "short"),
    ("Connection admission", 'sum by (outcome) (fluxheim_listener_connections_total{%s})', "short"),
    ("Admin operations / reloads (when active)", 'sum by (operation, outcome) (fluxheim_admin_operations_total{%s})', "short"),
    ("Log sink errors", 'sum by (lane) (fluxheim_log_dispatch_events_total{%s,outcome="sink_errors"})', "short"),
    ("Metric cardinality overflow", 'sum(fluxheim_metric_series_overflow_total{%s})', "short"),
    ("Load balancer events (when enabled)", 'sum by (event) (fluxheim_load_balancer_events_total{%s,event!="overflow"})', "short"),
]

# IDs belong to the dashboard schema, not the position after filtering.
DIRECT_ONLY = 12
ON_ACTIVITY = {11, 14, 17}


def description(id_):
    if id_ == DIRECT_ONLY:
        return ("Independent diagnostics: select a direct scrape job and direct instance, not the OTLP collector. "
                "A zero counter does not tell you whether the exporter is enabled.")
    if id_ in ON_ACTIVITY:
        return "Unavailable until this optional producer observes an event. Missing data is not a healthy zero."
    return "Missing data means unavailable, disabled, or no observations; not healthy zero. Global request metrics have no vhost label."


def selector_for(query, base):
    if scoped(query):
        base += ',vhost=~"$vhost"'
    return base


def signoz_query(query):
    # These are known dashboard templates, not a general PromQL rewriter.
    for metric in ("fluxheim_http_request_duration_seconds", "fluxheim_cache_operation_duration_seconds",
                   "fluxheim_php_request_duration_seconds", "fluxheim_geoip_lookup_duration_seconds",
                   "fluxheim_grpc_call_duration_seconds", "fluxheim_websocket_tunnel_duration_seconds"):
        for component in ("bucket", "count", "sum"):
            query = query.replace(metric + "_" + component + "{", '{"' + metric + "." + component + '",')
    return query


def grafana(view="operations"):
    primary = view == "operations"
    recipes = {"operations": PANELS, "geoip": MAPS + GEOIP, "modules": MODULES}[view]
    panels = []
    for i, (title, query, unit) in enumerate(recipes):
        labels = ('job="$direct_job",instance=~"$direct_instance"' if primary and i + 1 == DIRECT_ONLY
                  else selector_for(query, 'job="$job",instance=~"$instance"'))
        panels.append({"id": i + 1, "type": "timeseries", "title": title, "interval": "1s", "maxDataPoints": 1000,
            "description": description(i + 1) if primary else companion_description(query),
            "gridPos": {"x": i % 2 * 12, "y": i // 2 * 8, "w": 12, "h": 8},
            "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
            "targets": [{"refId": "A", "expr": query % labels, "legendFormat": "__auto"}],
            "fieldConfig": {"defaults": {"unit": unit}, "overrides": []}, "options": {"legend": {"displayMode": "list"}}})
        if view == "geoip":
            if i < len(MAPS):
                geomap(panels[-1], blocked=i == 1)
            else:
                panels[-1]["gridPos"]["y"] += 4
    title = "GeoIP" if view == "geoip" else view
    dashboard = {"uid": f"fluxheim-{view}-v1", "title": f"Fluxheim {title}", "schemaVersion": 41,
            "version": 2, "tags": ["fluxheim"], "timezone": "browser", "refresh": "5s",
            "time": {"from": "now-15m", "to": "now"}, "panels": panels,
            "templating": {"list": [
                {"name": "DS_PROMETHEUS", "type": "datasource", "query": "prometheus"},
                {"name": "job", "type": "query", "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                 "query": 'label_values(fluxheim_http_requests_active, job)', "refresh": 1, "multi": False},
                {"name": "instance", "type": "query", "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                 "query": 'label_values(fluxheim_http_requests_active{job="$job"}, instance)', "refresh": 1,
                 "includeAll": True, "allValue": ".*", "multi": True},
                {"name": "vhost", "label": "Configured vhost (cache/PHP/LB only)", "type": "textbox", "query": ".*",
                 "current": {"text": ".*", "value": ".*"}},
                {"name": "direct_job", "label": "Direct scrape job", "type": "query",
                 "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                 "query": "label_values(fluxheim_otlp_failed_total, job)", "refresh": 1, "multi": False},
                {"name": "direct_instance", "label": "Direct instance", "type": "query",
                 "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
                 "query": 'label_values(fluxheim_otlp_failed_total{job="$direct_job"}, instance)', "refresh": 1,
                 "includeAll": True, "allValue": ".*", "multi": True}]}}


    if not primary:
        variables = dashboard["templating"]["list"][:4]
        variables[3]["label"] = "Configured vhost"
        if view == "geoip":
            variables[3] = {**variables[2], "name": "vhost", "label": "Configured vhost",
                "query": 'label_values(fluxheim_geoip_requests_total{job="$job",instance=~"$instance",vhost!="overflow"}, vhost)'}
        dashboard["templating"]["list"] = variables
    dashboard["links"] = [{"type": "dashboards", "asDropdown": True, "title": "Fluxheim",
                           "tags": ["fluxheim"], "includeVars": True, "keepTime": True}]
    return dashboard


def signoz(view="operations"):
    primary = view == "operations"
    recipes = {"operations": PANELS, "geoip": GEOIP, "modules": MODULES, "geomap": MAPS + GEOIP}[view]
    panels, items = {}, []
    for i, (title, query, unit) in enumerate(recipes):
        if primary and i + 1 == DIRECT_ONLY:
            continue
        id_ = f"panel-{i + 1}"
        panels[id_] = {"kind": "Panel", "spec": {"display": {"name": title,
            "description": description(i + 1) if primary else companion_description(query)}, "links": [],
            "plugin": {"kind": "signoz/TimeSeriesPanel", "spec": {"formatting": {"unit": "s" if unit == "s" else "none"}}},
            "queries": [{"kind": "time_series", "spec": {"plugin": {"kind": "signoz/PromQLQuery",
                        "spec": {"name": "A", "query": signoz_query(query) % selector_for(query, '"service.name"=~"$service"')}}}}]}}
        if view == "geomap" and i < len(MAPS):
            panels[id_] = signoz_geomap(blocked=i == 1)
        items.append({"x": len(items) % 2 * 6, "y": len(items) // 2 * 8, "width": 6, "height": 8,
                      "content": {"$ref": "#/spec/panels/" + id_}})
    title = {"geoip": "GeoIP", "geomap": "GeoIP maps"}.get(view, view)
    return {"schemaVersion": "v6", "name": f"fluxheim-{view}-v1", "tags": [], "spec": {
        "display": {"name": f"Fluxheim {title}", "description": "OTLP service totals only. Monitor exporter failures separately through a direct scrape. Application spans require application instrumentation."},
        "duration": "15m", "refreshInterval": "5s", "variables": [{"kind": "TextVariable", "spec": {
            "name": "service", "value": "fluxheim-collector-proof"}}, {"kind": "TextVariable", "spec": {
            "name": "vhost", "value": ".*"}}], "links": [], "panels": panels,
        "layouts": [{"kind": "Grid", "spec": {"items": items}}]}}


def dashboards():
    for view in ("operations", "modules", "geoip"):
        suffix = "dashboard" if view == "operations" else view
        yield f"grafana-{suffix}.json", grafana(view)
        yield f"signoz-{suffix}.json", signoz(view)
    yield "signoz-geomap.json", signoz("geomap")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, content in dashboards():
        path = ASSETS / name
        encoded = json.dumps(content, indent=2) + "\n"
        if args.check:
            if path.read_text() != encoded:
                raise SystemExit(f"dashboard drift: {path.name}")
        else:
            path.write_text(encoded)


if __name__ == "__main__":
    main()
