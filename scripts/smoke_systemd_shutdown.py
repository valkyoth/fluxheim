#!/usr/bin/env python3
"""Exercise the packaged shutdown policy in disposable user-systemd services."""

import configparser
from contextlib import closing
import http.client
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from smoke_configuration_examples import port
from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_service_lifecycle import BINARY, EXAMPLE, ROOT, fetch


def stop_seconds():
    unit = configparser.ConfigParser(interpolation=None)
    unit.read(ROOT / "packaging/systemd/fluxheim.service")
    service = unit["Service"]
    assert service["Type"] == "notify" and service["NotifyAccess"] == "main"
    assert service["KillSignal"] == "SIGTERM" and service.getboolean("SendSIGKILL", fallback=True)
    assert service["TimeoutStopSec"] == "45s"
    return 45


def service_state(unit, description):
    result = subprocess.run(
        ["systemctl", "--user", "show", unit,
         "--property=Description,ActiveState,Transient,KillSignal,TimeoutStopUSec,MainPID"],
        capture_output=True, timeout=5, text=True, check=False,
    )
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if fields.get("Transient") != "yes" or fields.get("Description") != description:
        return None
    return fields


def stop_fixture(unit, description):
    if service_state(unit, description) is None:
        raise AssertionError("not our transient test unit")
    subprocess.run(["systemctl", "--user", "--no-block", "stop", unit],
                   timeout=5, check=True, capture_output=True)


def ready(launcher, unit, description, budget):
    deadline = time.monotonic() + 15
    while launcher.poll() is None and time.monotonic() < deadline:
        status = service_state(unit, description)
        if status and status["ActiveState"] == "active":
            assert int(status["MainPID"]) > 0 and status["KillSignal"] == "15", status
            assert status["TimeoutStopUSec"] == f"{budget}s", status
            return
        time.sleep(0.05)
    raise AssertionError("transient unit did not report readiness")


def run_case(root, scenario, budget):
    public = port()
    content = EXAMPLE.read_text().replace("127.0.0.1:8080", f"127.0.0.1:{public}")
    if scenario == "default-drain":
        content = content.replace("grace_period_seconds = 2\n", "")
        content = content.replace("graceful_shutdown_timeout_seconds = 5\n", "")
        assert "grace_period_seconds" not in content and "graceful_shutdown_timeout" not in content
    else:
        assert "grace_period_seconds = 2\n" in content
        assert "graceful_shutdown_timeout_seconds = 5\n" in content
    config = root / "fluxheim.toml"
    config.write_text(content)
    (root / "site").mkdir()
    (root / "site/index.html").write_bytes((EXAMPLE.parent / "site/index.html").read_bytes())
    identifier = secrets.token_hex(16)
    unit = f"fluxheim-drain-test-{identifier}.service"
    description = f"Temporary Fluxheim drain test {identifier}"
    command = [
        "systemd-run", "--user", "--pipe", "--wait", "--collect", "--unit", unit,
        f"--description={description}", "--service-type=notify", "-p", "NotifyAccess=main",
        "-p", "KillSignal=SIGTERM", "-p", f"TimeoutStopSec={budget}s", "-p", "LimitCORE=0",
        "-p", "TimeoutStartSec=15s", "-p", "RuntimeMaxSec=75s", "-p", "NoNewPrivileges=yes",
        "--", str(BINARY), "--config", str(config),
    ]
    with tempfile.TemporaryFile() as logs, closing(
        http.client.HTTPConnection("127.0.0.1", public, timeout=3)
    ) as connection:
        launcher = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=logs,
                                    stderr=subprocess.STDOUT, env={**os.environ, "LC_ALL": "C"})
        try:
            ready(launcher, unit, description, budget)
            fetch(connection)
            held = connection.sock
            assert held is not None
            started = time.monotonic()
            stop_fixture(unit, description)
            if scenario == "clean":
                # Wait until the public listener closes, then reuse the existing connection.
                while time.monotonic() - started < 5:
                    try:
                        with socket.create_connection(("127.0.0.1", public), timeout=0.25):
                            pass
                    except ConnectionRefusedError:
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("listener still accepting after grace")
                fetch(connection)
                assert connection.sock is held
                connection.close()
            else:
                # A peer must remain active even with a shorter keep-alive timeout.
                while launcher.poll() is None and time.monotonic() - started < budget + 2:
                    try:
                        launcher.wait(timeout=0.7)
                    except subprocess.TimeoutExpired:
                        try:
                            fetch(connection)
                        except (ConnectionError, http.client.RemoteDisconnected):
                            break
                        assert connection.sock is held
            status = launcher.wait(timeout=5)
            elapsed = time.monotonic() - started
            logs.seek(0)
            output = logs.read(65536)
            if scenario == "short-control":
                assert status != 0 and b"result: timeout" in output and b"KILL" in output
                assert 0.8 <= elapsed < 5
            else:
                assert status == 0 and b"result: success" in output
                minimum = {"clean": 2, "default-drain": 30, "grace-drain": 7}[scenario]
                assert minimum - 0.25 <= elapsed < budget
                assert (b"graceful drain timed out" in output) == (scenario != "clean")
            print(f"systemd {scenario}: {elapsed:.2f}s with {budget}s external limit", flush=True)
        except Exception:
            logs.seek(0)
            print(logs.read(4096).decode(errors="replace")[-1400:], file=sys.stderr)
            raise
        finally:
            connection.close()
            if launcher.poll() is None:
                if service_state(unit, description) is not None:
                    stop_fixture(unit, description)
                launcher.wait(timeout=budget + 20)


def main():
    if not __debug__ or sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("use Linux user-systemd as an ordinary user with assertions enabled")
    os.umask(0o077)
    limit = stop_seconds()
    subprocess.run(["systemctl", "--user", "show", "--property=Version"],
                   check=True, timeout=5, stdout=subprocess.DEVNULL)
    for scenario in ("clean", "short-control", "grace-drain", "default-drain"):
        with private_fixture(fixture_parent(False)) as root:
            run_case(root, scenario, 1 if scenario == "short-control" else limit)


if __name__ == "__main__":
    main()
