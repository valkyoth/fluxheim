#!/usr/bin/env python3
"""Exercise all GeoIP outputs against the pinned CIRCL guide database on loopback."""
import argparse
from collections import deque
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import threading
import tomllib

import smoke_snapshot_examples as snapshots
from smoke_geoip_examples import EXAMPLES, ROOT, prepare, replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture, records, request, wait_for
from smoke_podman_blue_green import free_ports

PARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


class Collector(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers["Content-Length"])
        assert 0 < size <= 4 * 1024 * 1024
        payload = json.loads(self.rfile.read(size))
        if self.path == "/v1/metrics":
            self.server.metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            self.server.snapshots += 1
        else:
            assert self.path == "/v1/traces"
            self.server.spans.extend(payload["resourceSpans"][0]["scopeSpans"][0]["spans"])
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def hit(port, address, expected):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        headers = {"Host": "geo.example.test", "traceparent": PARENT,
                   "X-Geo-Country": "forged", "X-Geo-ASN": "999999"}
        if address:
            headers["X-Forwarded-For"] = address
        connection.request("GET", "/", headers=headers)
        response = connection.getresponse()
        assert response.status == expected, response.status
        assert len(response.read(4097)) <= 4096
    finally:
        connection.close()


def exercise(root, database, collector, enabled):
    public, metrics = free_ports(2)
    base = prepare((EXAMPLES / "local.toml").read_text(), database, public)
    base = replace_once(base, "trusted_proxies = []", 'trusted_proxies = ["127.0.0.1"]')
    base = replace_once(base, 'level = "warn"', 'level = "info"')
    base = replace_once(base, 'format = "text"', 'format = "json"')
    base = replace_once(base, "[logging.access]\nenabled = false", "[logging.access]\nenabled = true\ninclude_context = true")
    base += f"""
[logging.file]
enabled = true
path = "events.log"
[metrics]
enabled = true
listen = "127.0.0.1:{metrics}"
[metrics.otlp]
enabled = true
interval_secs = 1
endpoint = "http://127.0.0.1:{collector.server_port}/v1/metrics"
[tracing]
enabled = true
[tracing.otlp]
enabled = true
endpoint = "http://127.0.0.1:{collector.server_port}/v1/traces"
"""
    if enabled:
        base += (EXAMPLES / "observability.toml").read_text()
    config = root / "fluxheim.toml"
    config.write_text(base)
    collector.metrics = []
    collector.snapshots = 0
    collector.spans = deque(maxlen=8)
    command = [str(ROOT / "target/debug/fluxheim"), "--config", str(config)]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as gateway:
        try:
            def ready():
                assert gateway.poll() is None
                try:
                    return request(metrics, "/metrics")[0] == 200
                except OSError:
                    return False
            wait_for(ready)
            for address, expected in (("1.1.1.1", 200), ("8.8.8.8", 403), (None, 403)):
                hit(public, address, expected)

            def access():
                return [row["access_context"] for row in records(root / "events.log")
                        if row.get("data", {}).get("kind") == "access"]
            wait_for(lambda: len(access()) == 3 and len(collector.spans) == 3)
            # Ignore a possible scrape before the fixture requests.
            observed = collector.snapshots
            wait_for(lambda: collector.snapshots > observed)
            check(database, request(metrics, "/metrics")[1].decode(), access(), collector, enabled)
        finally:
            gateway.terminate()
            try:
                gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway.kill()
                gateway.wait(timeout=5)

def check(database, exposition, logs, collector, enabled):
    names = {m["name"] for m in collector.metrics}
    spans = [{field["key"]: field["value"] for field in s["attributes"]} for s in collector.spans]
    assert 'fluxheim_build_feature_enabled{feature="geoip"} 1' in exposition
    for private in ("1.1.1.1", "8.8.8.8", "forged", database.name):
        assert private not in exposition + json.dumps([logs, spans, collector.metrics])
    if not enabled:
        assert "fluxheim_geoip_" not in exposition
        assert not any(name.startswith("fluxheim_geoip_") for name in names)
        assert not any(k.startswith("geo_") for row in logs for k in row)
        assert not any("geo." in k or "geoip" in k for span in spans for k in span)
        return
    assert {row.get("geo_policy") for row in logs} == {"allow", "deny"}
    assert [row.get("geo_asn") for row in logs if "geo_asn" in row] == ["13335"]
    assert sum(row.get("geo_country") == "US" for row in logs) >= 1
    assert sum("geo_country" not in row for row in logs) == 1
    assert sorted(s["fluxheim.geoip.policy"]["stringValue"] for s in spans) == ["allow", "deny", "deny"]
    assert [str(s["fluxheim.geoip.asn"]["intValue"]) for s in spans if "fluxheim.geoip.asn" in s] == ["13335"]
    assert sum("geo.country.iso_code" in s for s in spans) == 2
    for suffix in ("requests_total", "lookups_total", "lookup_duration_seconds", "policy_decisions_total",
                   "errors_total", "response_body_bytes_total", "asn_requests_total", "database_age_seconds",
                   "database_bytes", "reload_failures_total"):
        assert "fluxheim_geoip_" + suffix in names, suffix
    for expected in (
        'fluxheim_geoip_requests_total{country="unknown",vhost="geo"} 1',
        'fluxheim_geoip_policy_decisions_total{country="US",outcome="allow",vhost="geo"} 1',
        'fluxheim_geoip_policy_decisions_total{country="unknown",outcome="deny",vhost="geo"} 1',
        'fluxheim_geoip_asn_requests_total{asn="13335",vhost="geo"} 1',
        'fluxheim_geoip_asn_requests_total{asn="other",vhost="geo"} 1',
        'fluxheim_geoip_asn_requests_total{asn="unknown",vhost="geo"} 1',
        'fluxheim_geoip_database_bytes{database="1",provider="circl-geo-open"} ' + str(database.stat().st_size),
    ):
        assert expected in exposition, expected
    for suffix, count in (("requests_total", 3), ("lookups_total", 3), ("lookup_duration_seconds_count", 3),
                          ("policy_decisions_total", 3), ("errors_total", 2)):
        prefix = f"fluxheim_geoip_{suffix}" + "{"
        assert sum(float(line.split()[-1]) for line in exposition.splitlines() if line.startswith(prefix)) == count, suffix


def reload_metrics(root, database):
    """Verify activation on real snapshot publication, not configuration preflight."""
    binary = ROOT / "target/debug/fluxheim"
    base, public, admin = snapshots.prepare(root)
    base = replace_once(base, "[admin.self_healing]\nenabled = true", "[admin.self_healing]\nenabled = false")
    metrics, = free_ports(1)
    assert metrics not in (public, admin)
    mmdb, = tomllib.loads((EXAMPLES / "local.toml").read_text())["geoip"]["databases"]
    base = replace_once(base, "trusted_proxies = []", 'trusted_proxies = ["127.0.0.1"]')
    source = base + f"""
[metrics]
enabled = true
listen = "127.0.0.1:{metrics}"
[geoip]
enabled = true
[[geoip.databases]]
provider = "circl-geo-open"
path = {json.dumps(str(database))}
sha256 = "{mmdb['sha256']}"
min_build_epoch = {mmdb['min_build_epoch']}
"""
    report = source + "\n[geoip.observability]\nmetrics = true\nasn_allowlist = [13335]\n"
    (root / "report.toml").write_text(report)
    (root / "wrong-digest.toml").write_text(replace_once(report, mmdb["sha256"], "a" * 64))

    def scrape():
        status, body = request(metrics, "/metrics")
        assert status == 200
        return body.decode()

    with snapshots.server(binary, root, source, public):
        baseline = snapshots.action(admin, "snapshot", expected=201)["snapshot"]
        snapshots.publish(binary, root, "report.toml")
        assert "fluxheim_geoip_" not in scrape()
        snapshots.action(admin, "reload")
        assert snapshots.request(public, "/index.html", headers={"X-Forwarded-For": "1.1.1.1"})[0] == 200
        text = scrape()
        assert 'fluxheim_geoip_asn_requests_total{asn="13335",vhost="admin.example.test"} 1' in text
        assert "fluxheim_geoip_database_age_seconds" in text
        assert "fluxheim_geoip_reload_failures_total 0" in text
        snapshots.publish(binary, root, "wrong-digest.toml")
        snapshots.action(admin, "reload", expected=500)
        assert snapshots.request(public, "/index.html", headers={"X-Forwarded-For": "1.1.1.1"})[0] == 200
        text = scrape()
        assert "fluxheim_geoip_reload_failures_total 1" in text
        assert 'fluxheim_geoip_asn_requests_total{asn="13335",vhost="admin.example.test"} 2' in text
        snapshots.action(admin, f"rollback?live=true&to={baseline}")
        assert "fluxheim_geoip_" not in scrape()
    print("GeoIP: snapshot preflight, live activation, failed replacement and rollback passed")


def main():
    if not __debug__:
        raise SystemExit("GeoIP checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    database = parser.parse_args().database.resolve(strict=True)
    with ThreadingHTTPServer(("127.0.0.1", 0), Collector) as collector:
        thread = threading.Thread(target=collector.serve_forever)
        thread.start()
        try:
            for enabled in (False, True):
                with private_fixture(fixture_parent(False)) as root:
                    exercise(root, database, collector, enabled)
        finally:
            collector.shutdown()
            thread.join(timeout=3)
    print("GeoIP: opt-in, country, ASN grouping, policy, unknowns, logs, traces and both metrics outputs passed")
    with private_fixture(fixture_parent(False)) as root:
        reload_metrics(root, database)


if __name__ == "__main__":
    main()
