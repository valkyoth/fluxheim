#!/usr/bin/env python3
"""Exercise compression recipes against a real binary and bounded loopback origin."""

import argparse
from contextlib import contextmanager
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from smoke_geoip_examples import replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture, protect_directory

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/compression/local.toml"
BODY = b"public compression guide response\n" * 64


def prepare(source, port, upstream):
    source = replace_once(source, 'listen = ["127.0.0.1:8080"]',
                          f'listen = ["127.0.0.1:{port}"]')
    return replace_once(source, 'upstreams = ["127.0.0.1:9001"]',
                        f'upstreams = ["127.0.0.1:{upstream}"]')


@contextmanager
def origin():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status = 404 if self.path.endswith("/error") else 200
            self.send_response(status)
            mime = "image/png" if self.path.endswith("/image") else "text/plain"
            self.send_header("Content-Type", mime)
            directive = next((value for value in ("private", "no-store", "no-transform")
                              if self.path.endswith("/" + value)), "public, max-age=60")
            if self.path.endswith("/unmarked"):
                directive = "max-age=60"
            self.send_header("Cache-Control", directive)
            if self.path.endswith("/second-private"):
                self.send_header("Cache-Control", 'private="Set-Cookie"')
            self.send_header("ETag", '"origin-tag"')
            if self.path.endswith("/cookie"):
                self.send_header("Set-Cookie", "fixture=1")
            if self.path.endswith("/vary"):
                self.send_header("Vary", "Origin")
                self.send_header("Vary", "Accept-Language")
            if self.path.endswith("/vary-star"):
                self.send_header("Vary", "*")
            body = BODY
            if self.path.endswith("/preencoded"):
                body = gzip.compress(BODY, mtime=0)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            if not self.path.endswith("/unknown-length"):
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    class Server(HTTPServer):
        def get_request(self):
            stream, peer = super().get_request()
            stream.settimeout(3)
            return stream, peer

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


@contextmanager
def gateway(source, upstream, *, asset=BODY, require_shutdown=False):
    with private_fixture(fixture_parent(False)) as root:
        (root / "site").mkdir(mode=0o700)
        protect_directory(root / "site")
        (root / "site/asset.txt").write_bytes(asset)
        (root / "site/small.txt").write_bytes(b"small")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = root / "fluxheim.toml"
        config.write_text(prepare(source, port, upstream))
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
                yield port
            except Exception:
                log.seek(0)
                print(log.read(8192).decode(errors="replace"))
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=15 if require_shutdown else 5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                    if require_shutdown:
                        raise AssertionError("gateway did not stop in time") from None
                if require_shutdown and os.name == "posix":
                    assert process.returncode == 0, process.returncode


def request(port, path, encoding="gzip", extra=None, method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", "compress.example.test")
        if encoding is not None:
            for field in (encoding if isinstance(encoding, tuple) else (encoding,)):
                connection.putheader("Accept-Encoding", field)
        for name, value in (extra or {}).items():
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        body = response.read(8193)
        assert len(body) <= 8192
        headers = {}
        for name, value in response.getheaders():
            name = name.lower()
            headers[name] = headers[name] + ", " + value if name in headers else value
        return response.status, headers, body
    finally:
        connection.close()


def gzip_response(result):
    status, headers, body = result
    assert status == 200 and headers["content-encoding"] == "gzip"
    assert "accept-encoding" in headers["vary"].lower()
    assert "etag" not in headers
    assert int(headers["content-length"]) == len(body)
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as decoder:
        assert decoder.read(len(BODY) + 1) == BODY


def unacceptable(result):
    status, headers, body = result
    assert status == 406 and not body, (status, len(body))
    assert headers["content-length"] == "0"
    assert headers["cache-control"] == "private, no-store"
    assert "accept-encoding" in headers["vary"].lower()
    assert not set(headers).intersection({"content-encoding", "content-type", "etag",
                                          "content-range", "last-modified", "set-cookie"})


def checks(port):
    for path in ("/asset.txt", "/origin/text", "/origin/unknown-length"):
        gzip_response(request(port, path))
    for encoding in ("gzip", "identity"):
        _, headers, _ = request(port, "/origin/vary", encoding)
        assert sorted(part.strip().lower() for part in headers["vary"].split(",")) == [
            "accept-encoding", "accept-language", "origin"]
        assert request(port, "/origin/vary-star", encoding)[1]["vary"] == "*"
        for path in ("/asset.txt", "/origin/text", "/origin/unknown-length"):
            assert request(port, path, encoding)[1]["vary"].lower() == "accept-encoding"
    assert "content-encoding" not in request(port, "/asset.txt", extra={"Cache-Control": "no-transform"})[1]
    for path in ("/plain/asset.txt", "/small.txt", "/origin/private", "/origin/no-store",
                 "/origin/no-transform", "/origin/cookie", "/origin/image", "/origin/error"):
        assert "content-encoding" not in request(port, path)[1], path
    for path in ("/origin/unmarked", "/origin/second-private", "/origin/text?q=fixture"):
        status, headers, body = request(port, path)
        assert status == 200 and body == BODY and "content-encoding" not in headers, path
        unacceptable(request(port, path, "gzip, identity;q=0"))
    for extra in ({"Cookie": "fixture=1"}, {"Authorization": "Bearer fixture"},
                  {"X-CSRF-Token": "fixture"}, {"Range": "bytes=0-9"}):
        assert "content-encoding" not in request(port, "/asset.txt", extra=extra)[1]
    _, headers, body = request(port, "/asset.txt", method="HEAD")
    assert body == b"" and "content-encoding" not in headers and headers["vary"].lower() == "accept-encoding"
    for encoding in ("gzip;q=0, *;q=1", "gzip;q=invalid", "gzip;other=1", "gzip,,br"):
        assert "content-encoding" not in request(port, "/asset.txt", encoding)[1]

    for encoding in (None, "", "identity", "identity;q=1, gzip;q=0.1",
                     ("gzip", "gzip;q=0"), ("*;q=0", "identity;q=0.5"),
                     "gzip;q=typo, identity;q=0"):
        status, headers, body = request(port, "/asset.txt", encoding)
        assert status == 200 and body == BODY and headers["vary"].lower() == "accept-encoding"
    for encoding in ("gzip;q=0, identity;q=0, *;q=0", "*;q=0", ("*;q=0", "identity;q=1, identity;q=0")):
        unacceptable(request(port, "/asset.txt", encoding))
    gzip_response(request(port, "/asset.txt", "gzip, identity;q=0"))
    for path in ("/small.txt", "/plain/asset.txt", "/origin/image", "/origin/no-transform",
                 "/origin/private", "/origin/cookie", "/origin/no-store"):
        unacceptable(request(port, path, "gzip, identity;q=0"))
    for extra in ({"Range": "bytes=0-9"}, {"Cookie": "example=1"},
                  {"Authorization": "Bearer fixture"}, {"Cache-Control": "no-transform"}):
        unacceptable(request(port, "/asset.txt", "gzip, identity;q=0", extra))
    unacceptable(request(port, "/asset.txt", "gzip, identity;q=0", method="HEAD"))
    for encoding in ("gzip", None, "gzip;q=1, identity;q=0"):
        status, headers, body = request(port, "/origin/preencoded", encoding)
        assert status == 200 and headers["content-encoding"] == "gzip"
        assert body == gzip.compress(BODY, mtime=0) and headers["etag"] == '"origin-tag"'
    for encoding in ("identity", "gzip;q=0", "", "*;q=0"):
        unacceptable(request(port, "/origin/preencoded", encoding))
    etag = request(port, "/asset.txt", "identity")[1]["etag"]
    status, headers, _ = request(port, "/asset.txt", extra={"If-None-Match": etag})
    assert status == 304 and headers["vary"].lower() == "accept-encoding"
    unacceptable(request(port, "/asset.txt", "identity;q=0", {"If-None-Match": etag}))
    print("compression: gzip roundtrip, scopes, buffered origin, Vary and exclusions: ok")


def cache_checks(source, upstream):
    cache_config = """
enabled = true
status_header = "x-cache"
extensions = ["txt"]
content_types = ["text/plain"]
"""
    source = replace_once(source, "[vhosts.web]", "[vhosts.cache]" + cache_config + """
local_static = true
[vhosts.cache.memory]
enabled = true
[vhosts.web]""")
    source = replace_once(source, "[vhosts.routes.proxy]", "[vhosts.routes.cache]" + cache_config + """
[vhosts.routes.cache.memory]
enabled = true
[vhosts.routes.proxy]""")
    with gateway(source, upstream) as port:
        for path, first in (("/asset.txt", "identity"), ("/origin/file.txt", "gzip")):
            for index, value in enumerate((first, "identity", "gzip", "identity", "gzip")):
                result = request(port, path, value)
                status, headers, body = result
                assert headers.get("x-cache") == ("MISS" if index == 0 else "HIT"), (path, headers)
                assert headers["vary"].lower() == "accept-encoding"
                if value == "gzip":
                    gzip_response(result)
                else:
                    assert status == 200 and body == BODY and "content-encoding" not in headers
    print("compression: local and origin cache hits negotiate per request: ok")


def partial_profile(source, upstream, codec):
    if codec != "gzip":
        source = replace_once(source, "gzip = true", "gzip = false")
    if codec == "none":
        source = replace_once(source, "[compression]\nenabled = true", "[compression]\nenabled = false")
    if codec in ("br", "zstd"):
        setting = "brotli" if codec == "br" else "zstd"
        source = replace_once(source, setting + " = false", setting + " = true")
    with gateway(source, upstream) as port:
        assert request(port, "/asset.txt", None)[2] == BODY
        for coding in ("gzip", "br", "zstd"):
            result = request(port, "/asset.txt", coding + ", identity;q=0")
            if coding != codec:
                unacceptable(result)
                continue
            status, headers, body = result
            assert status == 200 and headers["content-encoding"] == coding
            assert int(headers["content-length"]) == len(body) and 0 < len(body) < len(BODY)
            assert headers["vary"].lower() == "accept-encoding"
        unacceptable(request(port, "/plain/asset.txt", "*;q=0"))
        unacceptable(request(port, "/origin/preencoded", "gzip;q=0"))
    print(f"compression: {codec} profile negotiation: ok")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only-codec", choices=("gzip", "zstd", "br", "none"))
    args = parser.parse_args()
    source = EXAMPLE.read_text()
    with origin() as upstream:
        if args.only_codec:
            partial_profile(source, upstream, args.only_codec)
            return
        with gateway(source, upstream) as port:
            checks(port)
        cache_checks(source, upstream)
        all_codecs = replace_once(source, "zstd = false", "zstd = true")
        all_codecs = replace_once(all_codecs, "brotli = false", "brotli = true")
        with gateway(all_codecs, upstream) as port:
            for accept, expected in (("gzip, zstd, br", "br"), ("gzip, zstd", "zstd"),
                                     ("br;q=0.1, zstd;q=0.2, gzip;q=1", "gzip")):
                status, headers, body = request(port, "/asset.txt", accept)
                assert status == 200 and headers["content-encoding"] == expected
                assert 0 < len(body) < len(BODY)
        small_output = replace_once(source, 'min_bytes = "1KiB"', "min_bytes = 1")
        small_output = replace_once(small_output, 'max_output_bytes = "2MiB"', "max_output_bytes = 1")
        with gateway(small_output, upstream) as port:
            unacceptable(request(port, "/asset.txt", "gzip, identity;q=0"))
            status, headers, body = request(port, "/asset.txt", "gzip")
            assert status == 200 and body == BODY and "content-encoding" not in headers
            assert headers["vary"].lower() == "accept-encoding"
        print("compression: three-codec wire selection and bounded-output identity fallback: ok")


if __name__ == "__main__":
    main()
