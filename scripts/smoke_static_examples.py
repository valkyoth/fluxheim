#!/usr/bin/env python3
"""Bounded local-binary static guide proof."""

from contextlib import contextmanager
from pathlib import Path
import os
import re
import socket
import subprocess
import tempfile
import time
from urllib.parse import urljoin

from smoke_geoip_examples import replace_once
from smoke_proxy_transport import request
from smoke_log_file_rotation import fixture_parent, private_fixture, protect_directory

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = b"0123456789"


def prepare(source, port):
    return replace_once(source, 'listen = ["127.0.0.1:8080"]',
                        f'listen = ["127.0.0.1:{port}"]')


def fixture(root):
    site = root / "site"
    site.mkdir(mode=0o700)
    protect_directory(site)
    (site / "asset.txt").write_bytes(PAYLOAD)
    (site / "empty.txt").touch()
    (site / "manual.pdf").write_bytes(b"%PDF-fixture")
    (site / ".secret").write_bytes(b"not public")
    (site / "docs").mkdir()
    (site / "docs/index.html").write_text('<a href="child.txt">child</a>')
    (site / "docs/child.txt").write_bytes(b"child")
    (site / "downloads").mkdir()
    (site / "downloads/file.txt").write_bytes(PAYLOAD)
    (site / "space \u6771").mkdir()
    (site / "space \u6771/a & b#.txt").write_bytes(PAYLOAD)
    (site / "large.bin").touch()
    with (site / "large.bin").open("r+b") as stream:
        stream.truncate(64 * 1024 * 1024 + 1)
    # '?' is not a Windows filename: keep this spelling test Unix-only.
    if os.name == "posix":
        (site / "q?x").mkdir()
        (site / "q?x/file.txt").write_bytes(PAYLOAD)
        (site / "linked.txt").symlink_to(site / "asset.txt")


@contextmanager
def gateway(source):
    with private_fixture(fixture_parent(False)) as root:
        fixture(root)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = root / "fluxheim.toml"
        config.write_text(prepare(source, port))
        command = [str(ROOT / "target/debug/fluxheim"), "--config", str(config)]
        subprocess.run(command + ["--validate-config"], check=True, timeout=20,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        with tempfile.TemporaryFile() as log:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=log)
            try:
                deadline = time.monotonic() + 10
                while True:
                    if process.poll() is not None:
                        raise AssertionError("gateway exited before readiness")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise AssertionError("gateway readiness deadline") from None
                        time.sleep(0.05)
                yield port, root / "site"
            except Exception:
                log.seek(0)
                print(log.read(8192).decode(errors="replace"))
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def static_checks(port):
    status, headers, body = request(port, "/asset.txt")
    assert status == 200 and body == PAYLOAD
    modified = headers["last-modified"]
    assert headers["content-type"] == "text/plain; charset=utf-8"
    assert headers["cache-control"] == "public, max-age=60"
    etag = headers["etag"]
    assert etag.startswith('W/"')
    assert request(port, "/asset.txt", "HEAD")[2] == b""
    assert request(port, "/asset.txt", headers={"If-None-Match": etag})[0] == 304
    assert request(port, "/asset.txt", headers={"If-Modified-Since": headers["last-modified"]})[0] == 304
    assert request(port, "/asset.txt", headers={"If-Match": etag})[0] == 412
    assert request(port, "/asset.txt", headers={"If-Match": "*"})[0] == 200
    for value, expected in (("bytes=2-4", b"234"), ("bytes=-3", b"789"), ("bytes=8-", b"89")):
        status, headers, body = request(port, "/asset.txt", headers={"Range": value})
        assert status == 206 and body == expected and "content-range" in headers
    assert request(port, "/asset.txt", headers={"Range": "bytes=20-"})[0] == 416
    assert request(port, "/asset.txt", headers={"Range": "bytes=0-1,4-5"})[0] == 200
    assert request(port, "/asset.txt", headers={"Range": "bytes=0-1", "If-Range": etag})[0] == 200
    assert request(port, "/large.bin")[0] == 413
    assert request(port, "/large.bin", "HEAD")[0] == 200
    assert request(port, "/large.bin", headers={"Range": "bytes=0-1"})[2] == b"\0\0"
    assert request(port, "/missing")[0] == 404
    assert request(port, "/downloads/")[0] == 404
    assert request(port, "/.secret")[0] in (400, 403, 404)
    assert request(port, "/%2e%2e/secret")[0] in (400, 403, 404)
    assert request(port, "/asset.txt", "POST")[0] == 404
    if os.name == "posix":
        assert request(port, "/linked.txt")[0] == 404

    directory_redirect(port, "/docs", "app.example.test")
    for name, value in (("Cache-Control", "no-cache"), ("Cache-Control", "no-store"), ("Pragma", "no-cache")):
        assert request(port, "/asset.txt", headers={"If-None-Match": etag, name: value})[0] == 304
        assert request(port, "/asset.txt", headers={"If-Modified-Since": modified, name: value})[0] == 304
    for target, length in (("/asset.txt", 10), ("/large.bin", 64 * 1024 * 1024 + 1), ("/empty.txt", 0)):
        status, headers, body = request(port, target, "HEAD", {"Range": "bytes=0-1"})
        assert status == 200 and not body and headers["content-length"] == str(length)
        assert "content-range" not in headers
    assert request(port, "/asset.txt", headers={"Range": "items=0-1"})[2] == PAYLOAD
    assert request(port, "/asset.txt", headers={"Range": "BYTES=0-1", "If-Range": modified})[2] == PAYLOAD[:2]
    for validator in (etag, etag[2:], "Fri, 31 Dec 9999 23:59:59 GMT", "invalid"):
        assert request(port, "/asset.txt", headers={"Range": "bytes=0-1", "If-Range": validator})[2] == PAYLOAD
    status, headers, body = request(port, "/empty.txt", headers={"Range": "bytes=0-1"})
    assert status == 416 and headers["content-range"] == "bytes */0" and not body
    print("static guide: files, limits, path rejection, conditional requests and ranges: ok")


def directory_redirect(port, path, host):
    query = "?next=%2Fa%3Fb&view=1"
    for method in ("GET", "HEAD"):
        status, headers, body = request(port, path + query, method, {"Host": host})
        assert status == 308 and headers["location"] == path + "/" + query, (status, headers)
        assert not body
        assert headers["cache-control"] == "private, no-store"
    target = headers["location"]
    assert request(port, target, headers={"Host": host})[0] == 200
    if path.endswith("/docs"):
        child = urljoin(target, "child.txt")
        assert child == path + "/child.txt"
        assert request(port, child, headers={"Host": host})[2] == b"child"


def listing_checks(port, prefix=""):
    host = "files.example.test"
    directory_redirect(port, prefix + "/docs", host)
    for folder, name in [
        ("downloads", "file%2Etxt"),
        ("space%20%E6%9D%B1", "a%20%26%20b%23%2Etxt"),
        *([("q%3Fx", "file%2Etxt")] if os.name == "posix" else []),
    ]:
        path = prefix + "/" + folder
        directory_redirect(port, path, host)
        status, headers, body = request(port, path + "/", headers={"Host": host})
        assert status == 200 and headers["cache-control"] == "private, no-store"
        assert (f'href="{name}"').encode() in body, body
        if folder == "downloads":
            assert b"file.txt</a></td><td>10</td>" in body
            assert f"Index of {path}/".encode() in body
        child = urljoin(path + "/", name)
        assert child == path + "/" + name
        assert request(port, child, headers={"Host": host})[2] == PAYLOAD
    if prefix:
        assert request(port, "/downloads/file.txt", headers={"Host": host})[0] == 404
    assert request(port, prefix + "/docs", "POST", {"Host": host})[0] in (404, 405)
    print("static listing: public paths, directory redirects and encoded links: ok")


def listing_inventory_checks(port, site):
    inventory = site / "inventory"
    inventory.mkdir()
    (inventory / "visible.txt").touch()
    for i in range(4094):
        (inventory / f".hidden-{i}").touch()
    host = {"Host": "files.example.test"}
    for size in (4095, 4096):
        status, headers, body = request(port, "/inventory/", headers=host)
        assert status == 200 and b"visible.txt" in body and b".hidden" not in body, size
        assert headers["cache-control"] == "private, no-store"
        (inventory / f".hidden-{size}").touch()
    for method in ("GET", "HEAD"):
        status, headers, body = request(port, "/inventory/", method, host)
        assert status == 500 and b"visible.txt" not in body, (method, status)
        assert headers["cache-control"] == "private, no-store"
        if method == "HEAD":
            assert not body
    (inventory / "index.html").write_bytes(b"index wins")
    assert request(port, "/inventory/", headers=host)[2] == b"index wins"
    print("static listing: filtered inventory boundaries and index precedence: ok")


def routed_listing(source):
    source = replace_once(source, "[vhosts.web]", '''[[vhosts.routes]]
name = "assets"
path_prefix = "/assets"
strip_prefix = "/assets"
[vhosts.routes.web]''')
    return replace_once(source, "[vhosts.web.directory_listing]", "[vhosts.routes.web.directory_listing]")


def option_checks(source):
    source = replace_once(source, "deny_dotfiles = true", "deny_dotfiles = false")
    source = replace_once(source, "exact_size = true", "exact_size = false")
    source = replace_once(source, "local_time = false", "local_time = true")
    source = replace_once(source, 'cache_control = "no-store"',
                          'cache_control = "no-store"\nexpires = "Thu, 01 Jan 1970 00:00:00 GMT"')
    # Exercise the actual guide's narrow MIME override, substituting only its root.
    guide = (ROOT / "docs/guides/static-files.md").read_text()
    marker = '[[vhosts.routes]]\nname = "manual"'
    if guide.count(marker) != 1:
        raise ValueError("ambiguous manual route recipe")
    route = marker + guide.split(marker, 1)[1].split("```", 1)[0]
    source += "\n" + replace_once(route, 'root = "/srv/sites/example/public"', 'root = "site"')
    with gateway(source) as (port, _):
        headers = {"Host": "files.example.test"}
        status, response, body = request(port, "/.secret", headers=headers)
        assert status == 200 and body == b"not public"
        assert response["expires"] == "Thu, 01 Jan 1970 00:00:00 GMT"
        status, _, body = request(port, "/downloads/", headers=headers)
        assert status == 200 and b"file.txt</a></td><td>-</td>" in body
        assert re.search(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}</td>", body)
        status, response, body = request(port, "/manual.pdf", headers=headers)
        assert status == 200 and body == b"%PDF-fixture"
        assert response["content-type"] == "application/pdf"
        assert response["x-content-type-options"] == "nosniff"
    print("static options: dotfile opt-in, expiry, hidden sizes, local time and MIME override: ok")


def main():
    with gateway((ROOT / "examples/web/static.toml").read_text()) as (port, _):
        static_checks(port)
    source = (ROOT / "examples/web/listing.toml").read_text()
    with gateway(source) as (port, site):
        listing_checks(port)
        listing_inventory_checks(port, site)
    with gateway(routed_listing(source)) as (port, _):
        listing_checks(port, "/assets")
    rewritten = replace_once(routed_listing(source), 'strip_prefix = "/assets"',
                             'strip_prefix = "/assets"\nrewrite_prefix = "/downloads/"')
    with gateway(rewritten) as (port, _):
        directory_redirect(port, "/assets", "files.example.test")
        status, _, body = request(port, "/assets/", headers={"Host": "files.example.test"})
        assert status == 200 and b"Index of /assets/" in body and b"/downloads/" not in body
        assert request(port, "/assets/file%2Etxt", headers={"Host": "files.example.test"})[2] == PAYLOAD
    root_source = source.split("[[vhosts]]")[0].replace('default_vhost = "downloads"', "")
    root_source += "[proxy]\nupstreams = []\n"
    root_source += source[source.index("[vhosts.web]"):].replace("[vhosts.web", "[web")
    with gateway(root_source) as (port, _):
        listing_checks(port)
    option_checks(source)


if __name__ == "__main__":
    main()
