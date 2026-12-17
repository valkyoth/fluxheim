#!/usr/bin/env python3
"""Check documented protected cache operations against the trusted local binary."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import secrets
import socket
import time

from smoke_cache_examples import origin_server, prepare, replace_once, request, running
from smoke_log_file_rotation import private_fixture, protect_directory


def configuration(public, origin, admin, backend):
    if backend not in ("memory", "filesystem", "storage-bin", "tiered-filesystem", "tiered-storage-bin"):
        raise ValueError("unsupported operations backend")
    source = prepare(public, origin, operations=True)
    source = replace_once(source, "[vhosts.cache]", '[vhosts.cache]\nstale_if_error_secs = 60\nstale_if_error_on = ["http-status"]\nstale_if_error_statuses = [503]')
    source = replace_once(source, 'level = "warn"', 'level = "info"')
    source = replace_once(source, "[cache]\nenabled = true", "[cache]\nenabled = false")
    if backend == "memory":
        source = replace_once(source, "[vhosts.cache.disk]\nenabled = true",
                              "[vhosts.cache.disk]\nenabled = false")
    else:
        if not backend.startswith("tiered-"):
            source = replace_once(source, "[vhosts.cache.memory]\nenabled = true",
                                  "[vhosts.cache.memory]\nenabled = false")
        if backend.endswith("storage-bin"):
            source = replace_once(source, 'backend = "filesystem"', 'backend = "storage-bin"')
            source += '\n[vhosts.cache.disk.storage_bin]\nbin_size_bytes = "1MiB"\n'
    return source + f'''
[admin]
enabled = true
listen = "127.0.0.1:{admin}"
require_loopback = true
token_file = "control-token"
operational_token_file = "observer-token"
snapshot_store = "snapshots"
'''


def with_route_scopes(source, origin, backend):
    source = replace_once(source, 'hosts = ["cache.test"]',
                          'hosts = ["cache.test", "alias.test", "*.cache.test"]')
    for host in ("assets", "second"):
        if host == "second":
            source += '\n[[vhosts]]\nname = "second"\nhosts = ["second.test"]\n'
        source += f'''
[[vhosts.routes]]
name = "css"
path_prefix = "/route/"
[vhosts.routes.proxy]
upstreams = ["127.0.0.1:{origin}"]
upstream_tls = false
[vhosts.routes.cache]
enabled = true
status_header = "x-cache-status"
content_types = ["text/css"]
extensions = ["css"]
methods = ["GET"]
max_object_bytes = "256KiB"
key_namespace = "route-{host}"
status_ttls = {{ "200" = 120 }}
[vhosts.routes.cache.memory]
enabled = {str(backend == "memory" or backend.startswith("tiered-")).lower()}
max_size_bytes = "8MiB"
'''
        if backend != "memory":
            source += f'''
[vhosts.routes.cache.disk]
enabled = true
backend = "{backend.removeprefix('tiered-')}"
path = "state/{host}"
max_size_bytes = "8MiB"
'''
            if backend.endswith("storage-bin"):
                source += '[vhosts.routes.cache.disk.storage_bin]\nbin_size_bytes = "1MiB"\n'
    return source


def api(port, method, path, token=None, headers=None, expected=200):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    fields = dict(headers or {})
    if token is not None:
        fields["Authorization"] = f"Bearer {token}"
    try:
        connection.request(method, "/_fluxheim/cache/" + path, headers=fields)
        response = connection.getresponse()
        body = response.read(65537)
        assert response.status == expected, (method, path, response.status)
        assert len(body) <= 65536, "oversized cache operation response"
        return json.loads(body) if expected == 200 else None
    finally:
        connection.close()


def route_intervals(public, admin, control, tiers):
    def rows():
        return {host["name"]: host["routes"][0]
                for host in api(admin, "GET", "status", control)["vhosts"]}

    path = "/route/scoped.css"
    assert request(public, path) == "MISS"
    with ThreadPoolExecutor(max_workers=4) as workers:
        assert list(workers.map(lambda _: request(public, path), range(12))) == ["HIT"] * 12
    status = rows()
    for tier in tiers:
        primary = status["assets"][tier]
        assert primary["entries"] == 1 and primary["activity"]["stores"] == 1, primary
        assert primary["activity"]["hits"] == (12 if tier == tiers[0] else 0)
        assert status["second"][tier]["activity"]["requests"] == 0
    assert request(public, path, {"Host": "second.test"}) == "MISS"
    api(admin, "POST", "activity/reset", control)
    for row in rows().values():
        for tier in tiers:
            assert row[tier]["entries"] == 1 and row[tier]["activity"]["requests"] == 0
    result = api(admin, "POST", "purge-prefix?vhost=assets&route=css&path_prefix=/route/", control)
    assert result["purged"] == len(tiers), result
    assert request(public, path, {"Host": "second.test"}) == "HIT"
    status = rows()
    for tier in tiers:
        assert status["assets"][tier]["activity"]["purges"] == 1
        assert status["assets"][tier]["entries"] == 0
        assert status["second"][tier]["activity"]["purges"] == 0
        assert status["second"][tier]["entries"] == 1


def connect_metrics(connection):
    deadline = time.monotonic() + 10
    while True:
        try:
            connection.connect()
            return
        except (ConnectionRefusedError, TimeoutError):
            connection.close()
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def run_case(parent, backend, metrics=False):
    copies = 2 if backend.startswith("tiered-") else 1
    with private_fixture(parent) as directory, \
            origin_server() as (origin, count):
        root = Path(directory)
        for relative in ("state", "state/cache", "state/assets", "state/second"):
            path = root / relative
            path.mkdir(mode=0o700)
            protect_directory(path)
        control, observer = secrets.token_hex(32), secrets.token_hex(32)
        for name, token in (("control-token", control), ("observer-token", observer)):
            path = root / name
            with path.open("x", encoding="ascii") as output:
                output.write(token)
            path.chmod(0o600)
        with socket.socket() as one, socket.socket() as two, socket.socket() as three:
            one.bind(("127.0.0.1", 0))
            two.bind(("127.0.0.1", 0))
            three.bind(("127.0.0.1", 0))
            public, admin = one.getsockname()[1], two.getsockname()[1]
            metrics_port = three.getsockname()[1]
        config = root / "fluxheim.toml"
        source = with_route_scopes(configuration(public, origin, admin, backend), origin, backend)
        if metrics:
            source += f'\n[metrics]\nenabled = true\nlisten = "127.0.0.1:{metrics_port}"\nrequire_loopback = true\n'
        config.write_text(source, encoding="utf-8")
        with running(config, public):
            deadline = time.monotonic() + 10
            while True:
                try:
                    api(admin, "GET", "status", control)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            api(admin, "GET", "status", expected=401)
            api(admin, "GET", "status", observer, expected=403)
            api(admin, "POST", "purge-index?vhost=assets", observer, expected=403)
            stale_preview = "purge-stale?vhost=assets&limit=1&dry_run=true"
            api(admin, "POST", stale_preview, expected=401)
            api(admin, "POST", stale_preview, observer, expected=403)

            def fill(path):
                before = count(path)
                assert request(public, path) == "MISS"
                assert request(public, path) == "HIT"
                assert count(path) == before + 1

            def purge(path, headers=None):
                return api(admin, "POST", path, control, headers)

            tiers = (("memory", "disk") if copies == 2 else
                     ("memory",) if backend == "memory" else ("disk",))

            def interval(entries, hits, misses, stores, purges):
                status = api(admin, "GET", "status", control)
                scope = status["vhosts"][0]
                totals = status["totals"]
                assert scope["name"] == "assets"
                for tier in tiers:
                    row = scope[tier]
                    assert row["entries"] == totals[tier + "_entries"] == entries, (tier, row)
                    size = "weighted_size_bytes" if tier == "memory" else "size_bytes"
                    assert row[size] == totals[tier + "_" + size]
                    assert (row[size] > 0) == bool(entries)
                    assert row["purge_index_entries"] == entries
                    stats = row["activity"]
                    assert stats["hits"] == (hits if tier == tiers[0] else 0), (tier, stats)
                    assert stats["misses"] == misses, (tier, stats)
                    assert stats["stores"] == stores and stats["purges"] == purges, (tier, stats)
                combined = totals["activity"]
                assert combined["hits"] == hits
                assert combined["misses"] == copies * misses
                assert combined["stores"] == copies * stores
                assert combined["purges"] == copies * purges

            fill("/assets/app.css")
            interval(1, 1, 1, 1, 0)
            api(admin, "POST", "activity/reset", expected=401)
            api(admin, "POST", "activity/reset", observer, expected=403)
            interval(1, 1, 1, 1, 0)
            purge("activity/reset")
            interval(1, 0, 0, 0, 0)
            assert request(public, "/assets/app.css") == "HIT"
            assert count("/assets/app.css") == 1
            interval(1, 1, 0, 0, 0)
            exact = purge("purge", {
                "x-fluxheim-cache-vhost": "assets",
                "x-fluxheim-cache-host": "cache.test",
                "x-fluxheim-cache-path": "/assets/app.css",
            })
            assert exact["purged"]
            interval(0, 1, 0, 0, 1)
            if metrics:
                connection = http.client.HTTPConnection("127.0.0.1", metrics_port, timeout=3)
                try:
                    connect_metrics(connection)
                    connection.request("GET", "/metrics")
                    response = connection.getresponse()
                    text = response.read(2 * 1024 * 1024 + 1).decode("utf-8")
                    assert response.status == 200 and len(text) <= 2 * 1024 * 1024
                    lines = set(text.splitlines())
                    for tier in tiers:
                        expected = {"miss": 1, "store": 1, "purge": 1}
                        if tier == tiers[0]:
                            expected["hit"] = 2
                        for event, value in expected.items():
                            assert f'fluxheim_cache_activity_total{{event="{event}",tier="{tier}"}} {value}' in lines, (tier, event)
                            assert f'fluxheim_cache_activity_scope_total{{event="{event}",route="",scope="vhost",tier="{tier}",vhost="assets"}} {value}' in lines, (tier, event)
                finally:
                    connection.close()
            purge("activity/reset")
            assert request(public, "/skip.css", headers={"Cookie": "session=fixture"}) == "BYPASS"
            interval(0, 0, 0, 0, 0)
            assert request(public, "/private.css") != "HIT"
            interval(0, 0, 1, 0, 0)
            totals = api(admin, "GET", "status", control)["totals"]
            assert totals["activity"]["store_refusals"] == copies, totals["activity"]
            fill("/assets/app.css")
            fill("/assets/second.css")
            bulk = purge("purge-bulk?vhost=assets&host=cache.test"
                         "&path=/assets/app.css&path=/assets/second.css")
            assert bulk["requested"] == bulk["purged"] == 2
            for endpoint, parameter in (("purge-prefix", "path_prefix=/assets/"),
                                        ("purge-wildcard", "pattern=/assets/*.css"),
                                        ("purge-tag", "cache_tag=guide")):
                fill("/assets/app.css")
                result = purge(f"{endpoint}?vhost=assets&{parameter}&limit=10")
                assert result["purged"] == copies, result

            for path in ("/a.css", "/b.css", "/c.css"):
                fill(path)
            partial = purge("purge-index?vhost=assets&limit=1&batches=1")
            assert partial["purged"] == copies and partial["batches"] == 1, partial
            assert partial["truncated"] and partial["repeat_required"], partial
            assert request(public, "/b.css") == "HIT"
            assert request(public, "/c.css") == "HIT"
            assert count("/b.css") == count("/c.css") == 1
            preview = purge("purge-stale?vhost=assets&limit=10&dry_run=true")
            assert preview["scanned"] == 2 * copies and preview["purged"] == 0, preview
            rest = purge("purge-index?vhost=assets&limit=1&batches=3")
            assert rest["purged"] == 2 * copies and rest["batches"] == 2, rest
            assert not rest["truncated"] and not rest["repeat_required"], rest
            # The first .css in the middle path must not consume the wildcard's suffix.
            paths = ("/assets/one.css", "/assets/theme.css/file.css", "/assets/three.css")
            for endpoint, parameter in (("purge-prefix", "path_prefix=/assets/"),
                                        ("purge-wildcard", "pattern=/assets/*.css"),
                                        ("purge-tag", "cache_tag=guide")):
                for path in paths:
                    fill(path)
                result = purge(f"{endpoint}?vhost=assets&{parameter}&limit=1&batches=3")
                assert result["purged"] == 3 * copies and result["batches"] == 3, result
                assert not result["truncated"], result
                # The next request must actually reach origin, not merely
                # agree with an administrative removal counter.
                for path in paths:
                    before = count(path)
                    assert request(public, path) == "MISS"
                    assert count(path) == before + 1
                purge("purge-index?vhost=assets&limit=10")
            bin_layout = backend.endswith("storage-bin")

            def finish_soft(target, first, objects):
                memory = disk = 0
                result = first
                for attempt in range(6):
                    memory += result["memory_purged"]
                    disk += result["disk_purged"]
                    if not result["repeat_required"]:
                        assert not result["truncated"], result
                        break
                    assert result["truncated"] and attempt < 5, result
                    time.sleep(5 if bin_layout else 1)
                    result = purge(target)
                assert memory == (objects if backend == "memory" or copies == 2 else 0), memory
                assert disk == (objects if backend != "memory" else 0), disk

            for path, expected in (("/soft-validator.css", "REVALIDATED"), ("/soft-error.css", "STALE")):
                fill(path)
                target = "purge-index?vhost=assets&limit=10&soft=true"
                finish_soft(target, purge(target), 1)
                for _ in range(2):
                    preview = purge(stale_preview)
                    assert preview["would_purge"] == copies and preview["purged"] == 0, preview
                    assert not preview["repeat_required"], preview
                assert request(public, path) == expected
                assert count(path) == 2
                purge("purge-index?vhost=assets&limit=10")
                if bin_layout:
                    time.sleep(5)
            for n in range(35):
                fill(f"/batch-{n}.css")
            soft = "purge-index?vhost=assets&soft=true&limit=10000&batches=64"
            first = purge(soft)
            assert (first["limit"], first["batch_limit"], first["repeat_required"]) == (32, 1, True), first
            assert first["memory_purged"] <= 32 and first["disk_purged"] <= 32, first
            if backend == "storage-bin" and first["disk_purged"]:
                deferred = purge(soft)
                assert deferred["purged"] == 0 and deferred["repeat_required"], deferred
            finish_soft(soft, first, 35)
            fill("/b.css")
            purge("activity/reset")
            route_intervals(public, admin, control, tiers)
        print(f"cache operations {backend}: protected commands and bounded purge continuation ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work_root", type=Path)
    parser.add_argument("--metrics", action="store_true", help="Require the metrics-enabled binary and verify exact-purge counters")
    args = parser.parse_args()
    root = args.work_root.resolve(strict=True)
    for backend in ("memory", "filesystem", "storage-bin", "tiered-filesystem", "tiered-storage-bin"):
        run_case(root, backend, args.metrics)


if __name__ == "__main__":
    main()
