"""Counter-backed application cache checks used by smoke_php_examples.py."""

from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import time

from smoke_cache_operations import api
from smoke_log_file_rotation import protect_directory
from smoke_php_examples import ROOT, gateway, port, request


POLICY = ROOT / "examples/php/page-cache.toml"


def cached(listen, path, expected, method="GET", headers=None, body=None, code=200):
    status, fields, data = request(listen, path, method, body, headers)
    assert status == code and fields.get("x-page-cache") == expected, (
        path, method, expected, status, fields.get("x-page-cache"), fields.get("x-page-cache-reason")
    )
    if expected == "HIT":
        assert int(fields["age"]) >= 0
    return json.loads(data)["counter"] if data else None


def page_cases(listen):
    original = cached(listen, "/", "MISS")
    assert cached(listen, "/", "HIT") == original
    for agent in ("first-browser", "second-browser"):
        assert cached(listen, "/", "HIT", headers={"User-Agent": agent}) == original
    for path, code in (("/implicit", 200), ("/browser-only", 200), ("/sets-cookie", 200),
                       ("/private", 200), ("/bad-status", 404), ("/?preview=true", 200)):
        status, fields, body = request(listen, path, headers={"User-Agent": "fixture"})
        assert status == code and fields["x-page-cache"] == "BYPASS", (path, fields)
        values = json.loads(body)
        assert values["client_present"] and values["agent_present"], path
        assert cached(listen, path, "BYPASS", headers={"User-Agent": "fixture"}, code=code) != values["counter"]
    assert cached(listen, "/shared", "MISS") == cached(listen, "/shared", "HIT")
    for agent in ("first-browser", "second-browser"):
        headers = {"User-Agent": agent}
        assert cached(listen, "/agent", "MISS", headers=headers) == cached(listen, "/agent", "HIT", headers=headers)
    for headers in ({"Cookie": "wordpress_logged_in_fixture=1"}, {"Cookie": "custom=1"},
                    {"Authorization": "Bearer example"}, {"Cache-Control": "no-store"},
                    {"Range": "bytes=0-9"}, {"If-None-Match": '"etag"'}):
        assert cached(listen, "/", "BYPASS", headers=headers) != original
        assert cached(listen, "/", "HIT") == original
    for path in ("/?v=1", "/wp-admin/install/", "/index.php",
                 "/no-store", "/no-cache", "/uncacheable",
                 "/zero", "/zero-age", "/star", "/%6eews"):
        assert cached(listen, path, "BYPASS") != cached(listen, path, "BYPASS")
    for _ in range(2):
        status, fields, data = request(listen, "/download")
        assert (status, data) == (200, b"download")
        assert fields["x-page-cache"] == "BYPASS"
        assert fields["cache-control"] == "private, no-store"
    cached(listen, "/", "BYPASS", "HEAD")
    cached(listen, "/", "BYPASS", "POST", body=b"payload")
    cached(listen, "/", "BYPASS", body=b"payload")
    assert cached(listen, "/", "HIT") == original
    cached(listen, "/not-filled", "MISS", headers={"Cache-Control": "only-if-cached"}, code=504)
    assert cached(listen, "/", "HIT", headers={"Cache-Control": "only-if-cached"}) == original
    first = cached(listen, "/expire", "MISS")
    assert cached(listen, "/expire", "HIT") == first
    time.sleep(1.05)
    assert cached(listen, "/expire", "MISS") != first
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(lambda _: request(listen, "/slow"), range(4)))
    assert sorted(fields["x-page-cache"] for _, fields, _ in responses) == ["HIT"] * 3 + ["MISS"]
    assert len({json.loads(body)["counter"] for _, _, body in responses}) == 1


def variants_and_purge(listen, admin, token, route):
    def serving_tier():
        host = api(admin, "GET", "status", token)["vhosts"][0]
        scope = host["routes"][0] if route else host
        return scope["memory"] or scope["disk"]

    api(admin, "POST", "activity/reset", token)
    assert serving_tier()["activity"]["requests"] == 0
    counters = set()
    for lang in ("sv", "en"):
        headers = {"Accept-Language": lang}
        first = cached(listen, "/languages", "MISS", headers=headers)
        assert cached(listen, "/languages", "HIT", headers=headers) == first
        counters.add(first)
    assert len(counters) == 2
    before = serving_tier()
    assert before["activity"]["hits"] == before["activity"]["stores"] == 2
    assert before["activity"]["misses"] == 2
    params = {
        "x-fluxheim-cache-vhost": "php.example.test",
        "x-fluxheim-cache-host": "php.example.test",
        "x-fluxheim-cache-path": "/languages",
    }
    if route:
        params["x-fluxheim-cache-route"] = "php-route"
    result = api(admin, "POST", "purge", token, params)
    assert result["purged"]
    after = serving_tier()
    assert after["activity"]["purges"] == 1
    assert after["entries"] == before["entries"] - 2
    for lang in ("sv", "en"):
        assert cached(listen, "/languages", "MISS", headers={"Accept-Language": lang}) not in counters


def cache_checks(root, fallback, route, listen):
    token = secrets.token_hex(32)
    with (root / "page-token").open("x", encoding="ascii") as output:
        output.write(token)
    (root / "page-token").chmod(0o600)
    admin = port()
    while admin == listen:
        admin = port()
    control = f'''
[admin]
enabled = true
listen = "127.0.0.1:{admin}"
require_loopback = true
token_file = "page-token"
snapshot_store = "page-snapshots"
'''
    policy = POLICY.read_text()
    for explicit, recipe in ((False, fallback), (True, route)):
        recipe = recipe.replace("enabled = true", '''enabled = true
offload_path_prefixes = ["/downloads/"]
offload_extensions = ["txt"]''', 1)
        options = policy.replace("[vhosts.cache", "[vhosts.routes.cache") if explicit else policy
        with gateway(root, recipe + "\n" + options + control, listen):
            page_cases(listen)
            variants_and_purge(listen, admin, token, explicit)
    for backend in ("filesystem", "storage-bin"):
        directory = root / backend
        directory.mkdir()
        protect_directory(directory)
        disk = policy.split("[vhosts.cache.memory]", 1)[0] + f'''
[vhosts.cache.disk]
enabled = true
path = "{backend}"
backend = "{backend}"
max_size_bytes = "8MiB"
'''
        if backend == "storage-bin":
            disk += '\n[vhosts.cache.disk.storage_bin]\nbin_size_bytes = "1MiB"\n'
        source = fallback + "\n" + disk + control
        with gateway(root, source, listen):
            variants_and_purge(listen, admin, token, False)
            page = cached(listen, "/news/first", "MISS")
            assert cached(listen, "/news/first", "HIT") == page
            if backend == "storage-bin":
                # The harness may stop the process before graceful shutdown.
                time.sleep(1.5)
        with gateway(root, source, listen):
            assert cached(listen, "/news/first", "HIT") == page
            result = api(admin, "POST", "purge-prefix?vhost=php.example.test&path_prefix=/news/&limit=10", token)
            assert result["purged"] == 1, result
            assert cached(listen, "/news/first", "MISS") != page
    print("PHP page cache: vhost/route, variants, lock, expiry, offload, restart, memory and disk purge: ok")
