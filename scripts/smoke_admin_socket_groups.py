#!/usr/bin/env python3
"""Exercise the installed Unix operations socket across three container-only identities."""
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

WORK = Path("/work")
SOCKET = WORK / "runtime/ops.sock"
SERVICE = 1101
GROUP = 1102


def client():
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(3)
        try:
            conn.connect(str(SOCKET))
        except PermissionError:
            return 13
        conn.sendall(b"GET /_fluxheim/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with conn.makefile("rb") as reader:
            return 0 if reader.readline(256).startswith(b"HTTP/1.1 200 ") else 1


def foreign_credentials():
    # Even a process able to read a private file must reject an unrelated owner.
    root = WORK / "credentials"
    root.mkdir(mode=0o700)
    (root / "public").mkdir(mode=0o700)
    config = root / "fluxheim.toml"
    config.write_text(Path("/example").read_text())
    names = ("control-token", "observer-token", "snapshot-integrity.key")
    for name in names:
        token = root / name
        token.write_text(os.urandom(24).hex())
        token.chmod(0o600)
    for name in names[:2]:
        token = root / name
        os.chown(token, 1104, 1104)
        value = token.read_bytes()
        result = subprocess.run(["/fluxheim", "--config", str(config)], cwd=root,
                                capture_output=True, timeout=8, umask=0o077)
        assert result.returncode != 0
        assert b"confidential file has untrusted permissions" in result.stderr
        assert value not in result.stderr + result.stdout
        assert token.stat().st_uid == 1104 and token.read_bytes() == value
        os.chown(token, 0, 0)
    print("control and observer files: unrelated ownership rejected")


def exercise():
    if not (__debug__ and os.geteuid() == 0 and WORK.is_mount()
            and (Path("/.dockerenv").exists() or Path("/run/.containerenv").exists())
            and not any(WORK.iterdir())):
        raise RuntimeError("run in the isolated container fixture with an empty /work tmpfs")
    foreign_credentials()
    root = WORK / "private"
    for path in (root, root / "public", SOCKET.parent):
        path.mkdir(mode=0o700)
        os.chown(path, SERVICE, GROUP)
    for name in ("control-token", "observer-token", "snapshot-integrity.key", "public/index.html"):
        item = root / name
        item.write_text(os.urandom(24).hex())
        item.chmod(0o600)
        os.chown(item, SERVICE, GROUP)
    for directory, mode, group_allowed in ((0o755, 0o600, False), (0o755, 0o660, True),
                                           (0o710, 0o660, True), (0o700, 0o660, False)):
        SOCKET.parent.chmod(directory)
        config = root / "fluxheim.toml"
        config.write_text(Path("/example").read_text() + f'''
[admin.ops_socket]
enabled = true
mode = "{mode:04o}"
path = "/work/runtime/ops.sock"
''')
        config.chmod(0o600)
        os.chown(config, SERVICE, GROUP)
        server = subprocess.Popen(["/fluxheim", "--config", str(config)], cwd=root, user=SERVICE,
                                  group=GROUP, extra_groups=[], umask=0o077)
        try:
            deadline = time.monotonic() + 8
            while not SOCKET.exists():
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("operations socket did not start")
                time.sleep(0.05)
            info = SOCKET.lstat()
            assert stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == mode
            assert info.st_uid == SERVICE and info.st_gid == GROUP
            for uid, groups, allowed in ((SERVICE, [], True), (1103, [GROUP], group_allowed), (1104, [], False)):
                check = subprocess.run([sys.executable, "/check", "client"], timeout=5,
                                       user=uid, group=uid, extra_groups=groups)
                assert check.returncode == (0 if allowed else 13), (uid, mode, directory, check.returncode)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
        SOCKET.unlink(missing_ok=True)
    print("operations socket: service, supplementary group, unrelated identity and parent traversal passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["client"]:
        sys.exit(client())
    exercise()
