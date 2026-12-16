#!/usr/bin/env python3
"""Check real OTLP module observations on the combined tracing, pool and gzip profile."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import gzip
import http.client
import json
from pathlib import Path
import threading
import time

from smoke_tracing_examples import (
    CANARY, EXAMPLE, PARENT, Fixture, fixture, fixture_parent, observed, port,
    prepare_endpoints, private_fixture, replace_once, server, spans, wait_for,
)
from smoke_metrics_examples import request, samples

BODY = b"/* public css */" * 256


class Origin(Fixture):
    def do_GET(self):
        validated = self.headers.get("If-None-Match") == '"revision"'
        with self.server.lock:
            self.server.items.append(validated)
        if self.path == "/wait.css":
            self.server.started.set()
            if not self.server.release.wait(5):
                self.send_error(504)
                return
        self.send_response(304 if validated else 200)
        self.send_header("Content-Type", "text/css")
        self.send_header("Cache-Control", "public, max-age=1")
        self.send_header("ETag", '"revision"')
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        if not validated:
            self.wfile.write(BODY)


class Busy(Fixture):
    def do_GET(self):
        with self.server.lock:
            self.server.items.append(self.path)
        self.send_error(503)


@contextmanager
def gateway(binary, origin, collector, *, backup=None):
    with private_fixture(fixture_parent(False)) as root:
        public, metrics = port(), port()
        while metrics == public:
            metrics = port()
        source = prepare_endpoints(EXAMPLE.read_text(), public=public, metrics=metrics,
                                   origin=origin.server_port, collector=collector.server_port)
        if backup:
            source = replace_once(source, f'upstreams = ["127.0.0.1:{origin.server_port}"]',
                                  f'upstreams = ["127.0.0.1:{origin.server_port}", "127.0.0.1:{backup.server_port}"]')
            source = replace_once(source, 'upstream_aliases = ["origin-a"]',
                                  'upstream_aliases = ["origin-a", "origin-b"]\nupstream_priority_groups = [20, 10]')
            source += """
[vhosts.routes.proxy.load_balance]
selection = "round-robin"
[vhosts.routes.proxy.load_balance.health_check]
enabled = false
[vhosts.routes.proxy.load_balance.retry]
enabled = true
max_retries = 1
methods = ["GET"]
statuses = [503]
budget_per_window = 1
budget_window_secs = 3600
"""
        else:
            source += """
[vhosts.routes.cache]
enabled = true
content_types = ["text/css"]
extensions = ["css"]
max_object_bytes = "128KiB"
status_header = "x-cache"
allow_client_cache_refresh = true
stale_if_error_secs = 60
[vhosts.routes.cache.memory]
enabled = true
max_size_bytes = "4MiB"
[vhosts.routes.cache.lock]
enabled = true
wait_timeout_secs = 4
[vhosts.routes.compression]
enabled = true
gzip = true
brotli = false
zstd = false
min_bytes = "1KiB"
"""
        with server(binary, root, source, metrics):
            yield public, metrics


def fetch(public, path, *, compress=False, refresh=False):
    with closing(http.client.HTTPConnection("127.0.0.1", public, timeout=7)) as client:
        headers = {"Host": "traces.example.test", "traceparent": PARENT,
                   "Accept-Encoding": "gzip" if compress else "identity", "Connection": "close"}
        if refresh:
            headers["Cache-Control"] = "no-cache"
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        data = response.read(8192)
        assert response.status == 200, response.status
        if compress:
            assert response.getheader("Content-Encoding") == "gzip"
            data = gzip.decompress(data)
        assert data == BODY
        return response.getheader("x-cache")


def read(collector, count):
    wait_for(lambda: len(spans(observed(collector))) >= count)
    payloads = observed(collector)
    assert CANARY not in json.dumps(payloads)
    items = spans(payloads)
    assert len(items) == count
    for s in items:
        s["tags"] = {a["key"]: next(iter(a["value"].values())) for a in s["attributes"]}
    return items


def retries(binary):
    with fixture(Busy) as first, fixture(Origin) as second, fixture() as collector:
        with gateway(binary, first, collector, backup=second) as (public, _):
            fetch(public, f"/{CANARY}.css")
            items = read(collector, 3)
        assert len(observed(first)) == len(observed(second)) == 1
        parent, = [s for s in items if s["kind"] == "SPAN_KIND_SERVER"]
        children = [s for s in items if s["kind"] == "SPAN_KIND_CLIENT"]
        assert len(children) == 2 and all(s["parentSpanId"] == parent["spanId"] for s in children)
        assert {s["tags"]["fluxheim.load_balancer.upstream"]:
                (int(s["tags"]["fluxheim.load_balancer.retries"]), int(s["tags"]["http.response.status_code"]))
                for s in children} == {"origin-a": (0, 503), "origin-b": (1, 200)}
        assert parent["tags"]["fluxheim.load_balancer.upstream"] == "origin-b"
        assert int(parent["tags"]["fluxheim.load_balancer.retries"]) == 1
        assert all("fluxheim.cache.phase" not in s["tags"] for s in items)


def caching(binary):
    with fixture(Origin) as origin, fixture() as collector:
        origin.started, origin.release = threading.Event(), threading.Event()
        with gateway(binary, origin, collector) as (public, metrics):
            with ThreadPoolExecutor(max_workers=2) as pool:
                writer = pool.submit(fetch, public, "/wait.css", compress=True)
                try:
                    assert origin.started.wait(3)
                    waiter = pool.submit(fetch, public, "/wait.css", compress=True)
                    wait_for(lambda: sum(samples(request(metrics)[2].decode(), "fluxheim_http_requests_active")) >= 2)
                finally:
                    origin.release.set()
                assert writer.result() == "MISS"
                assert waiter.result() == "HIT"
            phase = fetch(public, "/wait.css", refresh=True)
            assert phase == "REVALIDATED", (phase, observed(origin))
            time.sleep(1.2)
            phase = fetch(public, "/wait.css")
            assert phase == "REVALIDATED", (phase, observed(origin))
            items = read(collector, 7)
        assert observed(origin) == [False, False, True]
        assert sum(s["tags"].get("fluxheim.cache.phase") == "revalidated" for s in items) == 2
        parents = {s["tags"]["fluxheim.cache.phase"]: s["tags"] for s in items if s["kind"] == "SPAN_KIND_SERVER"}
        assert set(parents) == {"miss", "hit", "revalidated"}
        for phase, tags in parents.items():
            assert tags["fluxheim.cache.lookup.duration_ms"] >= 0
            assert ("fluxheim.compression.encoding" in tags) == (phase != "revalidated")
            if phase != "revalidated":
                assert tags["fluxheim.compression.encoding"] == "gzip"
            if phase == "hit":
                assert tags["fluxheim.cache.lock_wait.duration_ms"] > 0
                assert "fluxheim.load_balancer.upstream" not in tags
            else:
                assert "fluxheim.cache.lock_wait.duration_ms" not in tags
                assert tags["fluxheim.load_balancer.upstream"] == "origin-a"
        for span in items:
            if span["kind"] == "SPAN_KIND_CLIENT":
                assert not any(key.startswith(("fluxheim.cache.", "fluxheim.compression.")) for key in span["tags"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    executable = parser.parse_args().binary.resolve(strict=True)
    retries(executable)
    caching(executable)
    print("tracing modules: real pool retry, cache wait, miss, hit, validation and gzip passed")
