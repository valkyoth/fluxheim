"""Companion dashboards. A missing optional producer must stay missing."""

# The only two map queries use Grafana's selected time range. SigNoz 0.148
# supports PromQL time series here; its country trends are below the two maps.
COUNTRY = 'country=~"[A-Z]{2}"'
REQUESTS = 'fluxheim_geoip_requests_total'
DECISIONS = 'fluxheim_geoip_policy_decisions_total'
MAPS = [
    ("Requests by country", f'sum by (country) (increase({REQUESTS}{{%s,{COUNTRY}}}[$__range])) > 0', "short"),
    ("GeoIP blocks by country", f'sum by (country) (increase({DECISIONS}{{%s,{COUNTRY},outcome="deny"}}[$__range])) > 0', "short"),
]
GEOIP = [
    ("Top countries by request rate", f'topk(10, sum by (country) (rate({REQUESTS}{{%s,{COUNTRY}}}[5m])))', "reqps"),
    ("GeoIP blocks / second", f'sum by (country) (rate({DECISIONS}{{%s,{COUNTRY},outcome="deny"}}[5m]))', "reqps"),
    ("Response bandwidth by country", f'sum by (country) (rate(fluxheim_geoip_response_body_bytes_total{{%s,{COUNTRY}}}[5m]))', "Bps"),
    ("HTTP errors by country", f'sum by (country, status_class) (rate(fluxheim_geoip_errors_total{{%s,{COUNTRY},status_class=~"4xx|5xx"}}[5m]))', "reqps"),
    ("Country traffic over time", f'sum by (country) (rate({REQUESTS}{{%s,{COUNTRY}}}[5m]))', "reqps"),
    ("Unknown location / second", f'sum(rate({REQUESTS}{{%s,country="unknown"}}[5m]))', "reqps"),
    ("GeoIP decisions / second", f'sum by (outcome) (rate({DECISIONS}{{%s,outcome!="overflow"}}[5m]))', "reqps"),
    ("Selected networks / second", 'sum by (asn) (rate(fluxheim_geoip_asn_requests_total{%s,asn!="overflow"}[5m]))', "reqps"),
    ("Lookups / second", 'sum by (result) (rate(fluxheim_geoip_lookups_total{%s,result!="overflow"}[5m]))', "ops"),
    ("Lookup p95", 'histogram_quantile(0.95,sum by (le) (rate(fluxheim_geoip_lookup_duration_seconds_bucket{%s,result!="overflow"}[5m])))', "s"),
    ("Oldest active database", 'max by (database, provider) (fluxheim_geoip_database_age_seconds{%s})', "s"),
    ("Loaded database size", 'sum by (database, provider) (fluxheim_geoip_database_bytes{%s})', "bytes"),
    ("Failed database reloads", 'sum(fluxheim_geoip_reload_failures_total{%s})', "short"),
    ("Series budget overflow (all features)", 'sum(fluxheim_metric_series_overflow_total{%s})', "short"),
]

MODULES = [
    ("Instances with feature compiled", 'sum by (feature) (fluxheim_build_feature_enabled{%s})', "short"),
    ("Edge policy decisions / second", 'sum by (policy, outcome) (rate(fluxheim_edge_policy_events_total{%s,policy!="overflow"}[5m]))', "ops"),
    ("External authorization", 'sum by (outcome) (rate(fluxheim_edge_policy_events_total{%s,policy="auth_request"}[5m]))', "ops"),
    ("Mirrored traffic", 'sum by (outcome) (rate(fluxheim_edge_policy_events_total{%s,policy="mirror"}[5m]))', "ops"),
    ("WebSocket handshakes / second", 'sum by (outcome) (rate(fluxheim_websocket_handshakes_total{%s,outcome!="overflow"}[5m]))', "ops"),
    ("Active WebSocket tunnels", 'sum by (vhost) (fluxheim_websocket_tunnels_active{%s})', "short"),
    ("WebSocket exits / second", 'sum by (outcome) (rate(fluxheim_websocket_tunnels_total{%s,outcome!="overflow"}[5m]))', "ops"),
    ("WebSocket lifetime p95", 'histogram_quantile(0.95,sum by (le) (rate(fluxheim_websocket_tunnel_duration_seconds_bucket{%s,vhost!="overflow"}[5m])))', "s"),
    ("gRPC calls by final status", 'sum by (mode, status) (rate(fluxheim_grpc_calls_total{%s,status!="overflow"}[5m]))', "reqps"),
    ("Active gRPC calls", 'sum by (mode) (fluxheim_grpc_calls_active{%s})', "short"),
    ("gRPC duration p95", 'histogram_quantile(0.95,sum by (le, mode) (rate(fluxheim_grpc_call_duration_seconds_bucket{%s,mode!="overflow"}[5m])))', "s"),
    ("Response compression / second", 'sum by (encoding) (rate(fluxheim_response_compressions_total{%s,encoding!="overflow"}[5m]))', "ops"),
    ("PHP requests by outcome", 'sum by (outcome) (rate(fluxheim_php_requests_total{%s,outcome!="overflow"}[5m]))', "reqps"),
    ("Cache operations by phase", 'sum by (phase) (rate(fluxheim_cache_operation_duration_seconds_count{%s,phase!="overflow"}[5m]))', "ops"),
    ("Load-balancer events", 'sum by (event) (rate(fluxheim_load_balancer_events_total{%s,event!="overflow"}[5m]))', "ops"),
    ("ACME events", 'sum by (event) (fluxheim_acme_events_total{%s,event!="overflow"})', "short"),
    ("Wasm executions", 'sum by (phase, outcome) (rate(fluxheim_wasm_plugin_executions_total{%s,phase!="overflow"}[5m]))', "ops"),
    ("Wasm admission rejections", 'sum by (scope) (rate(fluxheim_wasm_plugin_admission_rejections_total{%s,scope!="overflow"}[5m]))', "ops"),
    ("TCP connections", 'sum by (outcome) (rate(fluxheim_stream_connections_total{%s,outcome!="overflow"}[5m]))', "ops"),
    ("TCP bandwidth", 'sum by (direction) (rate(fluxheim_stream_bytes_total{%s,direction!="overflow"}[5m]))', "Bps"),
    ("UDP datagrams", 'sum by (direction, outcome) (rate(fluxheim_udp_datagrams_total{%s,outcome!="overflow"}[5m]))', "pps"),
    ("UDP drops", 'sum by (reason) (rate(fluxheim_udp_drops_total{%s,reason!="overflow"}[5m]))', "pps"),
]

def signoz_geomap(blocked):
    """SigNoz Geo Map reads scalar Builder results, not PromQL time series."""
    metric = DECISIONS if blocked else REQUESTS
    filters = ["service.name REGEXP '$service'", "vhost REGEXP '$vhost'", "country REGEXP '^[A-Z]{2}$'"]
    if blocked:
        filters.append("outcome = 'deny'")
    query = {
        "name": "A", "signal": "metrics",
        "aggregations": [{"metricName": metric, "timeAggregation": "increase",
                          "spaceAggregation": "sum", "reduceTo": "sum", "temporality": "cumulative"}],
        "groupBy": [{"name": "country", "fieldContext": "attribute", "fieldDataType": "string"}],
        "filter": {"expression": " AND ".join(filters)},
    }
    return {"kind": "Panel", "spec": {
        "display": {"name": MAPS[int(blocked)][0],
                    "description": ("GeoIP denials only. " if blocked else "Requests, not unique visitors. ") +
                                   "Estimated counter increase during the selected range. Unknown locations are excluded."},
        "links": [],
        "plugin": {"kind": "signoz/GeoMapPanel", "spec": {
            "location": {"mode": "country", "country": "country", "countryFormat": "alpha2"},
            "map": {"layer": "regions", "projection": "equal_earth", "view": "world"},
        }},
        "queries": [{"kind": "scalar", "spec": {"plugin": {"kind": "signoz/BuilderQuery", "spec": query}}}],
    }}


def scoped(query):
    return any(prefix in query for prefix in (
        "fluxheim_cache_", "fluxheim_php_", "fluxheim_load_balancer_events_",
        "fluxheim_edge_policy_", "fluxheim_websocket_", "fluxheim_grpc_", "fluxheim_response_compressions_",
        "fluxheim_geoip_requests_", "fluxheim_geoip_policy_", "fluxheim_geoip_response_",
        "fluxheim_geoip_errors_", "fluxheim_geoip_asn_",
    ))


def companion_description(query):
    scope = "Filtered by configured virtual host." if scoped(query) else "Instance-wide; the virtual host filter does not apply."
    return scope + " Missing data means the producer is unavailable, disabled or has not reported activity."


def geomap(panel, blocked):
    """Use Grafana's own GeoJSON and gazetteer, never a remote tile URL."""
    panel["type"] = "geomap"
    panel["description"] = (
        "GeoIP denials only, not all HTTP 403 responses. " if blocked else
        "Estimated requests, not unique visitors. "
    ) + "Counter increase during the selected range. Locations are approximate; unknowns are shown separately."
    panel["gridPos"]["h"] = 12
    panel["targets"][0].update({"format": "table", "instant": True, "range": False})
    panel["options"] = {
        "basemap": {"type": "geojson", "name": "Countries", "tooltip": False,
                    "config": {"src": "public/maps/countries.geojson", "rules": [],
                               "style": {"color": {"fixed": "#758999"}, "opacity": 0.45}}},
        "view": {"id": "coords", "lat": 25, "lon": 5, "zoom": 0.5, "allLayers": True,
                 "shared": False, "noRepeat": True},
        "controls": {"mouseWheelZoom": False, "showZoom": True, "showAttribution": True,
                     "showMeasure": False, "showScale": False, "showDebug": False},
        "tooltip": {"mode": "details"},
        "layers": [{"type": "markers", "name": "Blocks" if blocked else "Traffic", "tooltip": True,
                    "location": {"mode": "lookup", "lookup": "country", "gazetteer": "public/gazetteer/countries.json"},
                    "config": {"showLegend": True, "style": {
                        "color": {"fixed": "#FF7043" if blocked else "#13BAA2"},
                        "size": {"field": "Value", "min": 5, "max": 24, "fixed": 9, "mode": "sqrt"},
                        "opacity": 0.88, "symbol": {"mode": "fixed", "fixed": "img/icons/marker/circle.svg"},
                    }}}],
    }
