#!/usr/bin/env python3
"""Prove the optional dashboards using the real local router and disposable collectors."""
import argparse
import base64
import concurrent.futures
import json
import math
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode

import collector_signoz
from collector_configs import grafana_configs
from collector_files import checked_directory
from collector_stack import ASSETS, ROOT, Stack, api, http, poll, run_browser, write
from smoke_geoip_examples import EXAMPLES, prepare, replace_once, request
from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_podman_blue_green import free_ports

# These are local MMDB lookup inputs, not network destinations.
LOCATIONS = ("1.1.1.1", "8.8.8.8", "193.0.6.139", "130.237.72.201", "210.138.175.7",
             "196.25.0.1", "200.160.2.3", "203.50.6.1", "193.99.144.80", "202.12.29.142", None)


def feed(port, stop):
    while not stop.is_set():
        for i, address in enumerate(LOCATIONS):
            for _ in range((i * 3) % 7 + 1):
                status, _ = request(port, address, "/")
                assert status in (200, 403)
        stop.wait(1)


def server_config(root, database, endpoint, port, metrics):
    base = prepare((EXAMPLES / "local.toml").read_text(), database, port)
    base = replace_once(base, "trusted_proxies = []", 'trusted_proxies = ["127.0.0.1"]')
    base = replace_once(base, 'allow_countries = ["US"]', 'allow_countries = ["US", "DE", "BR"]')
    base = replace_once(base, 'allow_asns = [13335]', 'allow_asns = []')
    base = replace_once(base, 'level = "warn"', 'level = "error"')
    source = base + f"""
[metrics]
enabled = true
listen = "127.0.0.1:{metrics}"
[metrics.otlp]
enabled = true
interval_secs = 1
endpoint = "http://127.0.0.1:{endpoint}/v1/metrics"
service_name = "fluxheim-collector-proof"
[geoip.observability]
metrics = true
asn_allowlist = [13335]
"""
    path = root / "fluxheim.toml"
    path.write_text(source)
    return path


def verify_grafana(stack, password):
    port = stack.ports[3000]
    poll(lambda: http(port, "/api/health")[0] == 200, "Grafana ready")
    auth = {"Authorization": "Basic " + base64.b64encode(f"fluxheim:{password}".encode()).decode()}
    api(port, "/api/datasources", {"type": "prometheus", "uid": "fluxheim-prometheus",
        "name": "fluxheim-prometheus", "url": "http://127.0.0.1:9090", "access": "proxy", "isDefault": True}, auth)

    def query(expression):
        response = api(stack.ports[9090], "/api/v1/query?" + urlencode({"query": expression}))
        return response["data"]["result"]
    poll(lambda: len(query('fluxheim_geoip_requests_total{country=~"[A-Z]{2}"}')) >= 4, "OTLP countries")
    for view in ("modules", "geoip"):
        dashboard = json.loads((ASSETS / f"grafana-{view}.json").read_text())
        for variable, value in zip(dashboard["templating"]["list"], ("fluxheim-prometheus", "fluxheim-otlp", "$__all")):
            variable["current"] = {"text": "All" if value == "$__all" else value, "value": value}
        result = api(port, "/api/dashboards/db", {"dashboard": dashboard, "overwrite": True}, auth)
        assert result["uid"] == dashboard["uid"]
        for panel in dashboard["panels"]:
            expression = panel["targets"][0]["expr"].replace("$job", "fluxheim-otlp").replace("$instance", ".*")
            expression = expression.replace("$vhost", "geo").replace("$__range", "5m")
            query(expression)
            if panel["type"] == "geomap":
                def populated():
                    samples = query(expression)
                    return len(samples) >= 3 and all(math.isfinite(float(s["value"][1])) and
                        len(s["metric"]["country"]) == 2 for s in samples)
                poll(populated, panel["title"])
                countries = {s["metric"]["country"] for s in query(expression)}
                assert countries.isdisjoint({"EU", "AP", "unknown", "overflow"})
                if 'outcome="deny"' in expression:
                    assert not countries.intersection({"US", "DE", "BR"})
                else:
                    assert countries.issuperset({"US", "DE", "BR"})
                assert not query(expression.replace('vhost=~"geo"', 'vhost=~"absent"'))


def verify_signoz(stack, password, geomap):
    auth = collector_signoz.login(stack, password)
    port = stack.ports[8080]
    for view in ("modules", "geomap" if geomap else "geoip"):
        dashboard = json.loads((ASSETS / f"signoz-{view}.json").read_text())
        result = api(port, "/api/v2/dashboards", dashboard, auth)
        assert result["data"]["name"] == dashboard["name"]
        for panel in dashboard["spec"]["panels"].values():
            plugin = panel["spec"]["queries"][0]["spec"]["plugin"]
            if plugin["kind"] == "signoz/BuilderQuery":
                continue
            template = plugin["spec"]["query"]
            expression = template.replace("$service", "fluxheim-collector-proof").replace("$vhost", "geo")
            def query():
                url = "/prometheus/api/v1/query?" + urlencode({"query": expression})
                return api(port, url, headers=auth)["data"]["result"]
            if "fluxheim_geoip_errors_total" in expression:
                poll(lambda: len(query()) >= 3, "SigNoz country errors")
                def chart():
                    end = int(time.time() * 1000)
                    response = api(port, "/api/v5/query_range", {"schemaVersion": "v1", "start": end - 300000,
                        "end": end, "requestType": "time_series", "variables": {
                            "service": {"type": "text", "value": "fluxheim-collector-proof"},
                            "vhost": {"type": "text", "value": ".*"}},
                        "compositeQuery": {"queries": [{"type": "promql", "spec": plugin["spec"]}]}}, auth)
                    return collector_signoz.has_chart_points(response, 2)
                poll(chart, "SigNoz populated country charts", seconds=180)
            else:
                query()
    return result["data"]["id"]

def verify(stack, database, private, output, password, signoz, geomap):
    public, metrics = free_ports(2)
    with private_fixture(fixture_parent(False)) as directory:
        config = server_config(directory, database, stack.ports[4318], public, metrics)
        command = [str(ROOT / "target/debug/fluxheim"), "--config", str(config)]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL) as gateway, concurrent.futures.ThreadPoolExecutor(1) as pool:
            stop = threading.Event()
            def ready():
                assert gateway.poll() is None, "test gateway exited"
                return request(public, None, "/")[0] == 403
            try:
                poll(ready, "test gateway ready", seconds=15)
                task = pool.submit(feed, public, stop)
                verify_grafana(stack, password)
                dashboard = verify_signoz(stack, password, geomap) if signoz else None
                write(private, "browser.json", {"grafana": stack.ports[3000],
                    "signoz": stack.ports.get(8080), "dashboard": dashboard,
                    "password": password, "output": str(output), "geomap": geomap}, private=True)
                run_browser(["node", str(ROOT / "tools/collector-browser/geoip.cjs")], cwd=private)
            finally:
                stop.set()
                if gateway.poll() is None:
                    gateway.terminate()
                try:
                    gateway.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait(timeout=5)
            task.result(timeout=15)


def main():
    if not __debug__:
        raise SystemExit("dashboard checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", choices=("podman", "docker"), default="podman")
    parser.add_argument("--stack", choices=("grafana", "both", "geomap"), default="both")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    output = checked_directory(args.output)
    output.mkdir(parents=True, exist_ok=False)
    signoz = args.stack != "grafana"
    geomap = args.stack == "geomap"
    database = args.database.resolve(strict=True)
    password = "Aa1!" + secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="fh-geography-", dir="/tmp") as directory:
        root = Path(directory) / "control"
        private = Path(directory) / "private"
        root.mkdir()
        private.mkdir()
        stack = Stack(args.runtime, root)
        if geomap:
            # Test the newer map plugin separately from the supported 0.148 dashboard.
            stack.images["signoz"]["image"] = "docker.io/signoz/signoz@sha256:4bcaf7af38b3c33b315bc88917988f90b2601f8e49ef1ff8e541f5f1ffc73fb9"
        grafana_configs(root, password)
        exporters = {"prometheus": {"endpoint": "127.0.0.1:9464", "translation_strategy": "NoTranslation"}}
        if signoz:
            collector_signoz.configs(root)
            exporters["otlphttp/signoz"] = {"endpoint": "http://127.0.0.1:4321"}
        write(root, "collector.json", {
            "receivers": {"otlp": {"protocols": {"http": {"endpoint": "0.0.0.0:4318"}}}},
            "exporters": exporters,
            "service": {"telemetry": {"metrics": {"level": "none"}}, "pipelines": {
                "metrics": {"receivers": ["otlp"], "exporters": list(exporters)}}}})
        try:
            ports = [4318, 3000, 9090] + ([8080, 8123] if signoz else [])
            stack.backend("collector", ["--config=/etc/collector.json"],
                          stack.mount("collector.json"), owner=True, ports=ports)
            stack.backend("prometheus", ["--config.file=/etc/prometheus.json", "--storage.tsdb.path=/prometheus"],
                          stack.mount("prometheus.json"))
            stack.backend("grafana", options=["--env-file", str(root / "grafana.env"),
                "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true", "-e", "GF_ANALYTICS_CHECK_FOR_UPDATES=false"])
            if signoz:
                collector_signoz.start(stack)
            verify(stack, database, private, output, password, signoz, geomap)
        finally:
            stack.close()
    print("Geography dashboards: query and browser verification passed")


if __name__ == "__main__":
    main()
