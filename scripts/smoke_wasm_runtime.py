#!/usr/bin/env python3
"""Run the built gateway against real, checksum-bound local Wasm fixtures."""

import hashlib
import os
from pathlib import Path

from smoke_log_file_rotation import fixture_parent, private_fixture, protect_directory
from smoke_php_examples import gateway, port
from smoke_proxy_transport import request

MODULES = Path(__file__).resolve().parents[1] / "target/wasm-policy-examples"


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


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        inheritance(root, port())


if __name__ == "__main__":
    main()
