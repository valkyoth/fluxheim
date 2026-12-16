#!/usr/bin/env python3
"""Rootless Linux Podman example with one published TLS endpoint and a private origin."""

from contextlib import contextmanager
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

from smoke_aspnet_core import (
    BINARY, check_app, check_stopped, configure, fixture_parent, free_ports, private_fixture, publish,
)

# Keep these aligned with containers/Containerfile.wolfi and the sample runtime.
WOLFI = "cgr.dev/chainguard/wolfi-base@sha256:81211e15a86ea1d5357f284482af45730c51de45eaf10ad9ce205d6bfc2df323"
ASPNET = "mcr.microsoft.com/dotnet/aspnet@sha256:70aed2775011f119f2f2cca25a498b252db7bd67e6a683fd2b76ac729c21e784"


def podman(*args, timeout=30):
    return subprocess.check_output(["podman", *args], text=True, timeout=timeout).strip()


@contextmanager
def container(root, name, *args):
    cid = root / (name + ".cid")
    try:
        podman("run", "--detach", "--cidfile", str(cid), "--pull=never",
               "--user", f"{os.geteuid()}:{os.getegid()}", "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--pids-limit=256", *args)
        yield container_id(cid)
    finally:
        if cid.is_file():
            podman("rm", "--force", "--ignore", container_id(cid))


def container_id(path):
    identity = path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", identity):
        raise RuntimeError("expected a full Podman container ID")
    return identity


def ready(gateway, app):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        for cid in (gateway, app):
            if podman("inspect", "--format", "{{.State.Running}}", cid) != "true":
                raise RuntimeError("container stopped: " + podman("logs", "--tail=4", cid)[:512])
        if "Kestrel ready" in podman("logs", "--tail=4", app):
            return
        time.sleep(0.1)
    raise RuntimeError("Kestrel readiness timed out")


def run(root):
    public, = free_ports(1)
    private = 5080
    app = publish(root)
    control = root / "control"
    configure(control, public, private, container=True)
    # Relabel only disposable copies. The app cannot see the TLS key or config.
    binary = root / "fluxheim"
    shutil.copyfile(BINARY, binary)
    binary.chmod(0o500)
    with container(root, "gateway", "--userns=keep-id",
                   "--publish", f"127.0.0.1:{public}:{public}",
                   "--volume", f"{binary}:/fluxheim:ro,Z",
                   "--volume", f"{control}:/fh-control:ro,Z",
                   WOLFI, "/fluxheim", "--config", "/fh-control/fluxheim.toml") as gateway:
        assert podman("port", gateway) == f"{public}/tcp -> 127.0.0.1:{public}"
        for attempt in ("first", "restarted"):
            with container(root, attempt,
                           "--network", "container:" + gateway,
                           "--userns", "container:" + gateway,
                           "--volume", f"{app}:/app:ro,Z", "--workdir", "/app",
                           "--env", f"FLUXHEIM_HTTPS_PORT={public}",
                           "--env", f"FLUXHEIM_APP_PORT={private}",
                           ASPNET, "dotnet", "GatewaySample.dll") as origin:
                ready(gateway, origin)
                check_app(public, container=True)
                podman("stop", "--time=5", origin)
            if attempt == "first":
                check_stopped(public)


def main():
    if not __debug__:
        raise SystemExit("smoke requires assertions")
    if sys.platform != "linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        raise SystemExit("use a non-root Linux x86_64 account")
    if podman("info", "--format", "{{.Host.Security.Rootless}}") != "true":
        raise SystemExit("rootless Podman required")
    for image in (WOLFI, ASPNET):
        podman("pull", "--quiet", image, timeout=300)
    with private_fixture(fixture_parent(False)) as root:
        run(Path(root))
    print("ASP.NET Core with Podman: HTTPS only on host loopback, private Kestrel and recovery: ok")


if __name__ == "__main__":
    main()
