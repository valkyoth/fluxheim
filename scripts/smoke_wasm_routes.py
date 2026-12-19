#!/usr/bin/env python3
"""Exercise the gateway's Wasm access chain over both TLS ALPN protocols."""

import hashlib
import http.client
import os
import socket
import ssl
from pathlib import Path

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset

from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_php_examples import gateway, port
from smoke_proxy_hooks import fixture
from smoke_wasm_runtime import MODULES, directory, server

TLS = Path(__file__).resolve().parents[1] / "tests/fixtures/tls"


def h2_status(stream, method, path):
    conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.send_headers(1, [
        (":method", method), (":scheme", "https"),
        (":authority", "localhost"), (":path", path),
    ], end_stream=True)
    stream.sendall(conn.data_to_send())
    status = None
    size = 0
    for _ in range(64):
        data = stream.recv(16384)
        assert data, "HTTP/2 closed early"
        for event in conn.receive_data(data):
            if isinstance(event, ResponseReceived):
                status = int(dict(event.headers)[":status"])
            elif isinstance(event, DataReceived):
                size += len(event.data)
                assert size <= 8192
            elif isinstance(event, StreamReset):
                raise AssertionError(event)
            elif isinstance(event, StreamEnded):
                assert event.stream_id == 1 and status is not None
                return status
        pending = conn.data_to_send()
        if pending:
            stream.sendall(pending)
    raise AssertionError("HTTP/2 response exceeded the fixture limit")


def request(context, listen, protocol, method, path):
    context.set_alpn_protocols([protocol])
    with socket.create_connection(("127.0.0.1", listen), timeout=5) as tcp:
        with context.wrap_socket(tcp, server_hostname="localhost") as stream:
            assert stream.selected_alpn_protocol() == protocol
            if protocol == "h2":
                return h2_status(stream, method, path)
            stream.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
                           "Connection: close\r\nContent-Length: 0\r\n\r\n".encode("ascii"))
            with http.client.HTTPResponse(stream) as response:
                response.begin()
                assert len(response.read(8193)) <= 8192
                return response.status


def configuration(listen, origin, module, route):
    source = server(listen).replace('listen = [', 'listen = []\ntls_listen = [')
    return source + f"""
[[wasm.plugins]]
name = "proof"
path = "plugins/proof.wasm"
sha256 = "{hashlib.sha256(module).hexdigest()}"
phases = ["access-decision"]
fail_mode = "fail-closed"
[[wasm.attachments]]
plugin = "proof"
vhost = "app"
route = "{route}"

[tls]
enabled = true
backend = "rustls"
alpn = "http1-and-http2"
[[tls.certificates]]
cert_path = "cert.pem"
key_path = "key.pem"

[[vhosts]]
name = "app"
hosts = ["localhost"]
[[vhosts.routes]]
name = "public"
path_exact = "/route"
methods = ["GET"]
[vhosts.routes.redirect]
to = "https://destination.example.test/"
status = 302

[[vhosts.routes]]
name = "assets"
path_exact = "/asset.txt"
[vhosts.routes.web]
root = "site"

[[vhosts.routes]]
name = "protected"
path_prefix = "/"
[vhosts.routes.proxy]
upstreams = ["127.0.0.1:{origin}"]
"""


def exercise(root):
    directory(root / "conf.d")
    plugin = directory(root / "plugins") / "proof.wasm"
    (directory(root / "site") / "asset.txt").write_bytes(b"served")
    for kind in ("cert", "key"):
        dest = root / f"{kind}.pem"
        dest.write_bytes((TLS / f"localhost-{kind}.pem").read_bytes())
        dest.chmod(0o600)
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    deny = (MODULES / "irules-access-policy.wasm").read_bytes()
    allow = (MODULES / "limit-proof.wasm").read_bytes()
    with fixture("origin") as (origin, events):
        for route, module, cases in (
            ("protected", deny, [
                ("GET", "/route", 302), ("POST", "/route", 403),
                ("GET", "/private", 403), ("GET", "/%72oute", 400),
                ("GET", "/%72%6fute", 400), ("GET", "/asset.txt", 200),
            ]),
            ("public", deny, [("GET", "/route", 403), ("GET", "/%72oute", 400)]),
            ("assets", deny, [("GET", "/asset.txt", 403), ("GET", "/%61sset.txt", 400)]),
            ("protected", allow, [("GET", "/%72oute", 400), ("GET", "/private", 200)]),
        ):
            plugin.write_bytes(module)
            listen = port()
            with gateway(root, configuration(listen, origin, module, route), listen):
                for protocol in ("http/1.1", "h2"):
                    for method, path, expected in cases:
                        actual = request(context, listen, protocol, method, path)
                        assert actual == expected, (protocol, method, path, route, actual)
                        if module == allow and expected == 200:
                            assert events.get(timeout=3)["path"] == path
            assert events.empty(), "unexpected origin request"
    print("Wasm: TLS HTTP/1.1 and HTTP/2 route access, static and origin controls: ok")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        exercise(root)
