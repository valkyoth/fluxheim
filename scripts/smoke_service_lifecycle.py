#!/usr/bin/env python3
"""Native lifecycle checks against a trusted, locally built Fluxheim binary."""

import argparse
from contextlib import closing, nullcontext
import http.client
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib

from smoke_configuration_examples import port, validate
from smoke_geoip_examples import replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_logging_examples import wait_for_connection

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/debug/fluxheim"
TESTER = ROOT / "target/debug/fluxheim-config-tester"
UNSUPPORTED = {
    "daemon": "true", "error_log": '"unused.log"', "listener_tasks_per_fd": "3",
    "work_stealing": "false", "max_retries": "0",
}
EXAMPLE = ROOT / "examples/service-lifecycle/fluxheim.toml"


def prepare(source, public):
    config = tomllib.loads(source)
    if config["server"]["listen"] != ["127.0.0.1:8080"]:
        raise ValueError("unexpected lifecycle example listener")
    source = replace_once(source, 'listen = ["127.0.0.1:8080"]',
                          f'listen = ["127.0.0.1:{public}"]')
    source = replace_once(source, "graceful_shutdown_timeout_seconds = 5",
                          "graceful_shutdown_timeout_seconds = 1")
    return source


def process_options(root, *, tester):
    source = root / "fluxheim.toml"
    (root / "site").mkdir()
    directory = root / "conf.d"
    directory.mkdir()
    source.write_text("include_conf_d = true\n" + prepare(EXAMPLE.read_text(), port()))
    extra = directory / "10-options.toml"
    commands = [(BINARY, "--validate-config"), (BINARY, "--check-config")]
    if tester:
        commands += [(TESTER,), (TESTER, "--no-runtime-paths")]

    def check(field=None):
        for command in commands:
            result = subprocess.run([*command, "--config", source],
                                    capture_output=True, timeout=15, check=False)
            if field is None:
                assert result.returncode == 0, "valid native process settings rejected"
            else:
                assert result.returncode != 0, f"{field} was accepted by {command[0].name}"
                assert f"server.process.{field}".encode() in result.stderr
                assert b"unsupported" in result.stderr
                assert b"unused.log" not in result.stderr

    check()
    for field, value in UNSUPPORTED.items():
        extra.write_text(f"[server.process]\n{field} = {value}\n")
        check(field)
    extra.write_text("""[server.process]
daemon = false
listener_tasks_per_fd = 1
work_stealing = true
max_retries = 16
""")
    check()
    for path in ("fluxheim.pid", "upgrade.sock", "unused.log"):
        assert not (root / path).exists()


def child_environment(notify):
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("LISTEN_") and key not in
                   {"NOTIFY_SOCKET", "FLUXHEIM_CONFIG", "RUST_LOG"}}
    if notify is not None:
        environment["NOTIFY_SOCKET"] = "@" + notify
    return environment


def notification(sock, marker):
    deadline = time.monotonic() + 10
    while True:
        remaining = deadline - time.monotonic()
        assert remaining > 0, "lifecycle notification deadline"
        sock.settimeout(remaining)
        packet = sock.recv(4096)
        if marker in packet.splitlines():
            return


def fetch(connection):
    connection.request("GET", "/", headers={"Host": "lifecycle.example.test"})
    response = connection.getresponse()
    body = response.read(4096)
    assert response.status == 200 and body == b"service-lifecycle-ok\n"


def case(root, stop_signal, *, expire=False, strict=False):
    public = port()
    source = root / "fluxheim.toml"
    config = prepare(EXAMPLE.read_text(), public)
    if strict:
        config = replace_once(config, "[server.process]", "[server.process]\nfail_on_drain_timeout = true")
    source.write_text(config)
    (root / "site").mkdir()
    (root / "site/index.html").write_bytes(
        (EXAMPLE.parent / "site/index.html").read_bytes())
    validate(source)
    name = "fluxheim-" + root.parent.name + "-" + root.name if sys.platform == "linux" else None
    notifications = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) if name else nullcontext()
    with notifications as notify, tempfile.TemporaryFile() as output:
        if notify is not None:
            notify.bind("\0" + name)
        process = subprocess.Popen(
            [str(BINARY), "--config", str(source)], env=child_environment(name),
            stdin=subprocess.DEVNULL, stdout=output, stderr=output,
        )
        persistent = http.client.HTTPConnection("127.0.0.1", public, timeout=3)
        try:
            if notify is not None:
                notification(notify, b"READY=1")
            else:
                wait_for_connection(process, persistent)
            fetch(persistent)
            assert persistent.sock is not None, "fixture must keep its connection"
            assert process.poll() is None, "daemon setting unexpectedly detached"
            for path in ("fluxheim.pid", "upgrade.sock"):
                assert not (root / path).exists(), "unexpected supervisor file"
            # READY precedes registration of shutdown signals by a few instructions.
            time.sleep(0.1)
            started = time.monotonic()
            process.send_signal(stop_signal)
            if notify is not None:
                notification(notify, b"STOPPING=1")
            with closing(http.client.HTTPConnection("127.0.0.1", public, timeout=2)) as fresh:
                fetch(fresh)  # Grace is a handoff delay, not an immediate accept stop.
            deadline = started + 5
            while True:
                assert process.poll() is None, "exited with established client before drain"
                try:
                    with socket.create_connection(("127.0.0.1", public), timeout=0.1):
                        pass
                except ConnectionRefusedError:
                    break
                assert time.monotonic() < deadline, "public listener did not close"
                time.sleep(0.025)
            if expire:
                assert process.wait(timeout=5) == (1 if strict else 0), "unexpected drain timeout exit status"
                assert time.monotonic() - started >= 2.8, "drain skipped its configured budget"
                output.seek(0)
                assert b"graceful drain timed out" in output.read(65536)
            else:
                # Reuse the accepted socket, not a new connection after accept stops.
                assert persistent.sock is not None
                fetch(persistent)
                persistent.close()
                assert process.wait(timeout=5) == 0, "clean drain failed"
        finally:
            persistent.close()
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tester", action="store_true", help="also check the native config tester")
    args = parser.parse_args()
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as temporary:
        process_options(temporary, tester=args.tester)
        print("service lifecycle: process defaults, overrides and unsupported settings: ok")
        if os.name == "nt":
            return  # The Windows native smoke owns its isolated CTRL_BREAK console.
        for name, stop_signal, expire, strict in (
            ("term-clean", signal.SIGTERM, False, False),
            ("term-timeout", signal.SIGTERM, True, False),
            ("term-strict-timeout", signal.SIGTERM, True, True),
            ("interrupt", signal.SIGINT, False, True),
            ("quit", signal.SIGQUIT, False, False),
        ):
            root = temporary / name
            root.mkdir(mode=0o700)
            case(root, stop_signal, expire=expire, strict=strict)
    print("service lifecycle: readiness, signals, grace and clean/timeout drain: ok")


if __name__ == "__main__":
    main()
