#!/usr/bin/env python3
"""Exercise only locally built Fluxheim binaries in a private loopback fixture."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time

from smoke_configuration_examples import port
from smoke_log_file_rotation import fixture_parent, private_fixture, wait_for

ROOT = Path(__file__).resolve().parents[1]
SUFFIX = ".exe" if os.name == "nt" else ""
BINARY = ROOT / ("target/debug/fluxheim" + SUFFIX)


def installed(root, name):
    return root / (name + SUFFIX)


def install(root, name):
    destination = installed(root, name)
    shutil.copyfile(BINARY, destination)
    destination.chmod(0o700)
    return destination


def configure(root, public, tls, slot):
    source = f'''[server]
listen = ["127.0.0.1:{public}"]
tls_listen = ["127.0.0.1:{tls}"]
[server.process]
write_pid_file = true
pid_file = "gateway.pid"
upgrade_sock = "upgrade.sock"
certificate_reload_sock = "cert-reload.sock"
graceful_shutdown_timeout_seconds = 20
[cache]
enabled = false
[tls]
enabled = true
[[tls.certificates]]
cert_path = "cert.pem"
key_path = "key.pem"
[[vhosts]]
name = "local"
hosts = ["localhost", "127.0.0.1"]
[vhosts.web]
root = "site-{slot or 'a'}"
'''
    if slot is not None:
        source = source.replace("[server.process]", f'[server.process]\nhandoff_slot = "{slot}"')
    (root / "fluxheim.toml").write_text(source)


def cli(root, *args, success=True):
    result = subprocess.run(
        [installed(root, "fluxheim"), "--config", root / "fluxheim.toml", *args],
        cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=40, check=False,
    )
    if (result.returncode == 0) != success:
        raise AssertionError(f"unexpected {args} result: {result.stderr[-640:]!r}")
    return result.stdout


def fetch(client):
    client.request("GET", "/", headers={"Host": "localhost"})
    response = client.getresponse()
    content = response.read(64)
    assert response.status == 200 and content in (b"a", b"b"), (response.status, content)
    return content


def fresh(port_, ctx=None):
    if ctx:
        client = http.client.HTTPSConnection("127.0.0.1", port_, timeout=3, context=ctx)
    else:
        client = http.client.HTTPConnection("127.0.0.1", port_, timeout=3)
    with closing(client):
        return fetch(client)


def upgrade_under_load(root, public, tls, context):
    observed_a = threading.Event()
    observed_b = threading.Event()

    def probe():
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            pair = (fresh(public), fresh(tls, context))
            if pair == (b"a", b"a"):
                observed_a.set()
            elif pair == (b"b", b"b"):
                observed_b.set()
                return
            time.sleep(0.01)
        raise AssertionError("both listeners did not switch to worker B")

    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(probe)
        if not observed_a.wait(5):
            result.result(timeout=1)
            raise AssertionError("both worker A listeners must serve before the upgrade")
        cli(root, "upgrade")
        result.result(timeout=35)
        assert observed_b.is_set()


def check_ready(child, root, public):
    def started():
        if child.poll() is not None:
            raise AssertionError("gateway exited: " + (root / "output").read_text(errors="replace")[-900:])
        try:
            return fresh(public) == b"a"
        except (ConnectionRefusedError, TimeoutError):
            return False
    wait_for(started)


@contextmanager
def serve(root, public, *, pid_replaced=False):
    binary = installed(root, "fluxheim")
    source = root / "fluxheim.toml"
    command = [binary, "--config", source]
    flags = 0
    if os.name == "nt":
        command = ["pwsh.exe", "-NoProfile", "-NonInteractive", "-File",
                   ROOT / "scripts/windows_console_signal_helper.ps1", binary, source]
        flags = subprocess.CREATE_NO_WINDOW
    with (root / "output").open("wb") as out:
        child = subprocess.Popen(command, cwd=root, stdout=out, stderr=out, stdin=subprocess.PIPE,
                                 creationflags=flags)
        try:
            check_ready(child, root, public)
            pid = int((root / "gateway.pid").read_text())
            if os.name == "nt":
                assert f"STARTED={pid}" in (root / "output").read_text()
            else:
                assert child.pid == pid
            yield pid
        finally:
            if child.poll() is None:
                if os.name == "nt":
                    child.stdin.write(b"stop\n")
                    child.stdin.flush()
                else:
                    child.send_signal(signal.SIGTERM)
            child.stdin.close()
            try:
                child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
                raise
        assert child.returncode == 0, "graceful supervisor shutdown failed"
        assert (root / "gateway.pid").exists() == pid_replaced


def standalone(root, public, tls):
    configure(root, public, tls, None)
    pid = root / "gateway.pid"
    pid.write_text("unowned\n")
    cli(root, success=False)
    assert pid.read_text() == "unowned\n"
    pid.unlink()
    with (root / "output").open("wb") as output:
        child = subprocess.Popen([installed(root, "fluxheim"), "--config", root / "fluxheim.toml"],
                                 stdin=subprocess.DEVNULL, stdout=output, stderr=output, cwd=root)
        try:
            check_ready(child, root, public)
            assert int(pid.read_text()) == child.pid
            cli(root, success=False)
            assert int(pid.read_text()) == child.pid
        finally:
            if child.poll() is None:
                child.kill()  # Only this disposable child: exercise stale owner recovery.
            child.wait(timeout=10)
    assert pid.is_file()
    with serve(root, public):
        assert fresh(public) == b"a"


def handoff(root, public, tls, context):
    configure(root, public, tls, "a")
    install(root, "fluxheim-worker-a")
    cli(root, "--validate-config")
    assert not (root / "gateway.pid").exists()
    with serve(root, public) as pid:
        assert fresh(tls, context) == b"a"
        cli(root, "upgrade", success=False)
        with closing(http.client.HTTPConnection("127.0.0.1", public, timeout=5)) as old:
            assert fetch(old) == b"a"
            accepted = old.sock
            assert accepted is not None
            configure(root, public, tls, "b")
            cli(root, "upgrade", success=False)  # No B binary installed yet.
            install(root, "fluxheim-worker-b")
            configure(root, port(), tls, "b")
            cli(root, "upgrade", success=False)
            configure(root, public, tls, "b")
            key = root / "key.pem"
            valid = key.read_bytes()
            key.write_bytes(b"not-a-key")
            cli(root, "upgrade", success=False)
            assert fresh(public) == b"a" and fresh(tls, context) == b"a"
            key.write_bytes(valid)
            upgrade_under_load(root, public, tls, context)
            wait_for(lambda: fresh(public) == b"b")
            assert fresh(tls, context) == b"b"
            assert fetch(old) == b"a" and old.sock is accepted
            assert int((root / "gateway.pid").read_text()) == pid
            configure(root, public, tls, "a")
            busy = subprocess.run([installed(root, "fluxheim"), "--config", root / "fluxheim.toml",
                                   "upgrade"], capture_output=True, timeout=35, check=False)
            assert busy.returncode and b"upgrade declined" in busy.stderr, busy.stderr[-400:]
        # Wait until the old worker has released its last connection.
        deadline = time.monotonic() + 10
        while True:
            result = subprocess.run([installed(root, "fluxheim"), "--config", root / "fluxheim.toml",
                                     "upgrade"], capture_output=True, timeout=35, check=False)
            if result.returncode == 0:
                break
            assert b"upgrade declined" in result.stderr and time.monotonic() < deadline, result.stderr[-400:]
            time.sleep(0.1)
        wait_for(lambda: fresh(public) == b"a")
        assert fresh(tls, context) == b"a"
    assert not (root / "upgrade.sock").exists()


def supervisor_restart(root, public, tls):
    configure(root, public, tls, "a")
    with (root / "output").open("wb") as output:
        child = subprocess.Popen([installed(root, "fluxheim"), "--config", root / "fluxheim.toml"],
                                 stdin=subprocess.DEVNULL, stdout=output, stderr=output, cwd=root)
        try:
            check_ready(child, root, public)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=10)

    def listener_closed():
        with socket.socket() as probe:
            probe.settimeout(1)
            return probe.connect_ex(("127.0.0.1", public)) != 0

    # EOF on the inherited control channel must stop the orphaned worker.
    wait_for(listener_closed)
    with serve(root, public):
        assert fresh(public) == b"a"
    assert not (root / "upgrade.sock").exists()

    # Replacing a PID file with the same number is still a change of owner.
    configure(root, public, tls, None)
    with serve(root, public, pid_replaced=True) as pid:
        replacement = root / "other.pid"
        replacement.write_bytes(f"{pid}\n".encode("ascii"))
        replacement.replace(root / "gateway.pid")
    assert (root / "gateway.pid").read_bytes() == f"{pid}\n".encode("ascii")
    cli(root, success=False)


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        install(root, "fluxheim")
        for slot in ("a", "b"):
            site = root / f"site-{slot}"
            site.mkdir()
            (site / "index.html").write_text(slot)
        for part in ("cert", "key"):
            target = root / f"{part}.pem"
            shutil.copyfile(ROOT / "tests/fixtures/tls" / f"localhost-{part}.pem", target)
            target.chmod(0o600)
        context = ssl.create_default_context(cafile=str(root / "cert.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        public, tls = port(), port()
        while tls == public:
            tls = port()
        standalone(root, public, tls)
        print("native PID: conflict, interruption, recovery and clean shutdown passed")
        handoff(root, public, tls, context)
        print("native handoff: HTTP/TLS A-B-A, failure retention and draining passed")
        supervisor_restart(root, public, tls)
        print("native handoff: supervisor loss, stale recovery and PID replacement passed")


if __name__ == "__main__":
    main()
