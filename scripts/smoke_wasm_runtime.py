#!/usr/bin/env python3
"""Run the built gateway against real, checksum-bound local Wasm fixtures."""

import hashlib
import os
import socket
import subprocess
from pathlib import Path

from smoke_log_file_rotation import fixture_parent, private_fixture, protect_directory
from smoke_php_examples import gateway, port
from smoke_protocol_examples import ACCEPT, FRAME, exact, head, origin_fixture, websocket_request
from smoke_proxy_transport import request

MODULES = Path(__file__).resolve().parents[1] / "target/wasm-policy-examples"
BINARY = Path(__file__).resolve().parents[1] / "target/debug/fluxheim"


def directory(root):
    root.mkdir(mode=0o700)
    protect_directory(root)
    return root


def server(listen):
    return f"""include_conf_d = true
[server]
listen = ["127.0.0.1:{listen}"]
default_vhost = "app"
[server.process]
pid_file = "fluxheim.pid"
upgrade_sock = "upgrade.sock"
certificate_reload_sock = "reload.sock"
threads = 2
[wasm]
enabled = true
plugin_roots = ["plugins"]
[wasm.default_limits]
compile_timeout_ms = 5000
[wasm.default_admission]
max_concurrent_executions = 1
"""


def inheritance(root, listen):
    module = (MODULES / "limit-proof.wasm").read_bytes()
    (directory(root / "plugins") / "proof.wasm").write_bytes(module)
    (directory(root / "site") / "asset.txt").write_bytes(b"served")
    conf = directory(root / "conf.d")
    (conf / "20-empty.toml").write_text("[wasm.default_limits]\n[wasm.default_admission]\n")
    for memory, fuel, overrides, expected in (
        (1, 100000, "timeout_ms = 500", 503),
        (2, 1000, "timeout_ms = 500", 503),
        (1, 1000, "", 503),
        (1, 1000, 'max_memory_bytes = "16MiB"\nfuel = 5000000', 200),
        (2, 100000, "timeout_ms = 500", 200),
    ):
        (conf / "10-budget.toml").write_text(
            f'[wasm.default_limits]\nmax_memory_bytes = "{memory}MiB"\nfuel = {fuel}\n'
        )
        source = server(listen) + f"""
[[wasm.plugins]]
name = "proof"
path = "plugins/proof.wasm"
sha256 = "{hashlib.sha256(module).hexdigest()}"
phases = ["access-decision"]
fail_mode = "fail-closed"
[wasm.plugins.limits]
{overrides}
[wasm.plugins.admission]
queue_limit = 1
[[wasm.attachments]]
plugin = "proof"
vhost = "app"
[wasm.attachments.admission]
queue_limit = 1
[[vhosts]]
name = "app"
hosts = ["app.example.test"]
[vhosts.web]
root = "site"
"""
        with gateway(root, source, listen):
            status, _, body = request(listen, "/asset.txt")
            assert status == expected, (memory, fuel, overrides, status)
            assert (body == b"served") == (expected == 200)
    print("Wasm: included limits, partial tables, explicit resets and delivery: ok")


def websocket_config(listen, origin, module, route, *, selected=True):
    # An encoded target cannot switch between the named route and fallback.
    scope = 'route = "socket"' if route else ""
    phases = 'phases = ["access-decision"]' if selected else ""
    proxy = f"""upstreams = ["127.0.0.1:{origin}"]
upstream_http_version = "http1"
websocket = true
connect_timeout_secs = 2
read_timeout_secs = 3
"""
    return server(listen) + f"""
[[wasm.plugins]]
name = "proof"
path = "plugins/proof.wasm"
sha256 = "{hashlib.sha256(module).hexdigest()}"
phases = ["access-decision", "request-headers"]
fail_mode = "fail-closed"
[[wasm.attachments]]
plugin = "proof"
vhost = "app"
{scope}
{phases}
[[vhosts]]
name = "app"
hosts = ["app.example.test"]
[vhosts.proxy]
{proxy}
[[vhosts.routes]]
name = "socket"
path_prefix = "/socket/"
[vhosts.routes.proxy]
{proxy}
"""


def websocket(root, listen):
    directory(root / "conf.d")
    path = directory(root / "plugins") / "proof.wasm"
    deny = (MODULES / "irules-access-policy.wasm").read_bytes()
    allow = (MODULES / "limit-proof.wasm").read_bytes()
    targets = ("/socket/echo", "/%73ocket/echo")
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        unused.listen(8)
        unused.settimeout(0.25)
        origin = unused.getsockname()[1]
        path.write_bytes(deny)
        for route in (False, True):
            invalid = websocket_config(listen, origin, deny, route, selected=False)
            config = root / "fluxheim.toml"
            config.write_text(invalid)
            result = subprocess.run([str(BINARY), "--config", str(config), "--validate-config"],
                                    timeout=20, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            assert result.returncode != 0 and b"WebSocket-enabled proxy scopes" in result.stderr
            with gateway(root, websocket_config(listen, origin, deny, route), listen):
                for target in targets:
                    with socket.create_connection(("127.0.0.1", listen), timeout=5) as stream:
                        stream.sendall(websocket_request(target) + FRAME)
                        response = head(stream)
                        status = b"403" if target == targets[0] else b"400"
                        assert response.startswith(b"HTTP/1.1 " + status + b" ") and ACCEPT not in response
        # The kernel still queues an unexpected connection if the gateway has
        # already closed its end. Check only after both gateways have exited.
        try:
            client, _ = unused.accept()
        except TimeoutError:
            pass
        else:
            client.close()
            raise AssertionError("an origin connection preceded a denied upgrade")
    path.write_bytes(allow)
    with origin_fixture("websocket") as (origin, events):
        for route in (False, True):
            with gateway(root, websocket_config(listen, origin, allow, route), listen):
                for target in targets:
                    with socket.create_connection(("127.0.0.1", listen), timeout=5) as stream:
                        stream.sendall(websocket_request(target) + FRAME)
                        response = head(stream)
                        if target != targets[0]:
                            assert response.startswith(b"HTTP/1.1 400 ") and ACCEPT not in response
                            continue
                        assert response.startswith(b"HTTP/1.1 101 ") and ACCEPT in response
                        assert exact(stream, 6) == b"\x81\x04pong"
                        assert events.get(timeout=5) == b"echo"
    print("Wasm: WebSocket vhost/route phases, denial before origin and buffered relay: ok")


def plugin_file(root, listen):
    directory(root / "conf.d")
    plugin = directory(root / "plugins") / "proof.wasm"
    module = (MODULES / "irules-access-policy.wasm").read_bytes()
    (directory(root / "site") / "asset.txt").write_bytes(b"served")
    source = server(listen) + f"""
[[wasm.plugins]]
name = "proof"
path = "plugins/proof.wasm"
sha256 = "{hashlib.sha256(module).hexdigest()}"
phases = ["access-decision"]
fail_mode = "fail-closed"
[[wasm.attachments]]
plugin = "proof"
vhost = "app"
[[vhosts]]
name = "app"
hosts = ["app.example.test"]
[vhosts.web]
root = "site"
"""
    config = root / "fluxheim.toml"
    config.write_text(source)

    def rejected(expected):
        # run() kills and waits for the child if startup does not terminate.
        result = subprocess.run(
            [str(BINARY), "--config", str(config)], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=8,
        )
        assert result.returncode > 0
        assert expected in result.stderr, result.stderr[:512]

    plugin.mkdir()
    rejected(b"invalid config: wasm.plugins.path")
    plugin.rmdir()
    if os.name == "posix":
        os.mkfifo(plugin, 0o600)
        rejected(b"invalid config: wasm.plugins.path")
        plugin.unlink()
    if os.name == "nt":
        config.write_text(source.replace("proof.wasm", "proof.wasm:alternate"))
        result = subprocess.run(
            [str(BINARY), "--config", str(config), "--validate-config"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, timeout=8,
        )
        assert result.returncode > 0 and b"drive-based plugin path" in result.stderr
        config.write_text(source)
    plugin.write_bytes((MODULES / "limit-proof.wasm").read_bytes())
    rejected(b"native route wasm hook configuration error")
    plugin.write_bytes(module)
    with gateway(root, source, listen):
        status, _, body = request(listen, "/asset.txt")
        assert status == 403 and body != b"served"
    print("Wasm: invalid plugin startup, digest check and repaired policy: ok")


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        inheritance(root, port())
    with private_fixture(fixture_parent(False)) as root:
        websocket(root, port())
    with private_fixture(fixture_parent(False)) as root:
        plugin_file(root, port())


if __name__ == "__main__":
    main()
