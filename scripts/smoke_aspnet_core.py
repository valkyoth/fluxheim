#!/usr/bin/env python3
"""Exercise the pinned ASP.NET Core sample through a native Fluxheim HTTPS listener."""

import argparse
from contextlib import contextmanager
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from smoke_log_file_rotation import fixture_parent, private_fixture, protect_directory
from smoke_podman_blue_green import free_ports

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/aspnet-core"
BINARY = ROOT / "target/debug" / ("fluxheim.exe" if os.name == "nt" else "fluxheim")
CERT = ROOT / "tests/fixtures/tls/localhost-cert.pem"
PAGE = b"<!doctype html><title>Kestrel</title><h1>ASP.NET Core behind Fluxheim</h1>"
FORWARDED = {
    "X-Forwarded-For": "192.0.2.9, 192.0.2.10",
    "X-Forwarded-Host": "other.invalid",
    "X-Forwarded-Proto": "http",
    "Forwarded": "for=192.0.2.9;host=other.invalid;proto=http",
    "X-Forwarded-Prefix": "/unexpected",
    "X-Real-IP": "192.0.2.9",
}


def versions():
    sdk = json.loads((EXAMPLE / "global.json").read_text())["sdk"]
    project = ET.parse(EXAMPLE / "GatewaySample.csproj")
    runtime = project.findtext("./PropertyGroup/RuntimeFrameworkVersion")
    assert sdk["rollForward"] == "disable" and not sdk["allowPrerelease"]
    assert project.findtext("./PropertyGroup/RollForward") == "Disable"
    assert re.fullmatch(r"10\.0\.\d+", sdk["version"])
    assert re.fullmatch(r"10\.0\.\d+", runtime)
    return sdk["version"], runtime


def publish(root):
    sdk, runtime = versions()
    env = dict(os.environ, DOTNET_CLI_HOME=str(root / "cli"), DOTNET_NOLOGO="1",
               DOTNET_GENERATE_ASPNET_CERTIFICATE="false", DOTNET_CLI_TELEMETRY_OPTOUT="1",
               DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="true",
               NUGET_PACKAGES=str(root / "packages"), XDG_DATA_HOME=str(root / "data"),
               XDG_RUNTIME_DIR=str(root))
    installed = subprocess.check_output(["dotnet", "--version"], env=env, cwd=EXAMPLE,
                                        text=True, timeout=30).strip()
    if installed != sdk:
        raise RuntimeError(f"run with .NET SDK {sdk}")
    # No package references: an empty source makes an unexpected dependency fail.
    empty = root / "empty"
    empty.mkdir()
    output = root / "app"
    subprocess.run([
        "dotnet", "publish", "GatewaySample.csproj", "-c", "Release",
        "--source", str(empty), "--artifacts-path", str(root / "build"),
        "--output", str(output), "--disable-build-servers", "--verbosity", "quiet",
    ], cwd=EXAMPLE, env=env, timeout=180, check=True)
    spec = json.loads((output / "GatewaySample.runtimeconfig.json").read_text())
    options = spec["runtimeOptions"]
    assert options["rollForward"] == "Disable"
    assert {f["name"]: f["version"] for f in options["frameworks"]} == {
        "Microsoft.NETCore.App": runtime, "Microsoft.AspNetCore.App": runtime,
    }
    print(f"SDK {sdk}; pinned .NET and ASP.NET Core {runtime}", flush=True)
    return output


def configure(control, public, private, *, container=False):
    source = (EXAMPLE / "fluxheim.toml").read_text()
    bind = "0.0.0.0" if container else "127.0.0.1"
    for old, new in (("127.0.0.1:8443", f"{bind}:{public}"),
                     ("127.0.0.1:5080", f"127.0.0.1:{private}")):
        if source.count(old) != 1:
            raise ValueError(f"expected exactly one {old} in the example")
        source = source.replace(old, new)
    control.mkdir(mode=0o700)
    protect_directory(control)
    shutil.copyfile(CERT, control / "server.pem")
    key = control / "server-key.pem"
    shutil.copyfile(CERT.with_name("localhost-key.pem"), key)
    key.chmod(0o600)
    config = control / "fluxheim.toml"
    config.write_text(source, encoding="utf-8")
    return config


@contextmanager
def process(root, name, command, **kwargs):
    log = root / (name + ".log")
    with log.open("wb") as stream:
        child = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, **kwargs)
        try:
            yield child, log
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)


@contextmanager
def kestrel(root, app, public, private):
    env = dict(os.environ, FLUXHEIM_APP_PORT=str(private), FLUXHEIM_HTTPS_PORT=str(public))
    with process(root, "kestrel", ["dotnet", "GatewaySample.dll"], cwd=app, env=env) as (child, log):
        deadline = time.monotonic() + 30
        while child.poll() is None and time.monotonic() < deadline:
            with log.open("rb") as stream:
                ready = b"Kestrel ready" in stream.read(4096)
            if ready:
                yield
                return
            time.sleep(0.05)
        raise RuntimeError(f"Kestrel did not start (exit={child.poll()})")


def wait_gateway(public, child):
    deadline = time.monotonic() + 20
    while child.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", public), timeout=1):
                return
        except (ConnectionRefusedError, TimeoutError):
            time.sleep(0.05)
    raise RuntimeError(f"Fluxheim did not start (exit={child.poll()})")


def request(public, path, *, headers=None, message=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cafile=str(CERT))
    tls.set_alpn_protocols(["http/1.1"])
    # On Linux use a distinct loopback client to distinguish it from the proxy.
    client = "127.0.0.2" if sys.platform == "linux" else "127.0.0.1"
    connection = http.client.HTTPSConnection("127.0.0.1", public, timeout=6, context=tls,
                                             source_address=(client, 0))
    try:
        connection.connect()
        assert connection.sock.selected_alpn_protocol() == "http/1.1"
        fields = {"Host": f"localhost:{public}", **(headers or {})}
        if message is None:
            connection.request("GET", path, headers=fields)
        else:
            fields["Content-Type"] = "application/json"
            connection.request("POST", path, json.dumps(message).encode(), fields)
        response = connection.getresponse()
        body = response.read(8193)
        assert len(body) <= 8192
        return response.status, response.headers, body
    finally:
        connection.close()


def check_app(public, *, container=False):
    authority = f"localhost:{public}"
    status, fields, body = request(public, "/")
    assert status == 200 and fields.get_content_type() == "text/html" and body == PAGE, status
    message = {"text": "Fluxheim + Kestrel", "number": 42}
    status, fields, body = request(public, "/echo", message=message)
    assert status == 200 and fields.get_content_type() == "application/json"
    assert json.loads(body) == message
    status, _, body = request(public, "/client")
    assert status == 200
    identity = json.loads(body)
    assert identity["host"] == authority and identity["scheme"] == "https"
    address = ipaddress.ip_address(identity["client"])
    assert str(address) not in ("192.0.2.9", "192.0.2.10")
    if not container:
        assert str(address) == ("127.0.0.2" if sys.platform == "linux" else "127.0.0.1")
    for headers in ({}, FORWARDED):
        status, fields, _ = request(public, "/go", headers=headers)
        assert status == 302 and fields.get_all("Location") == [f"https://{authority}/"], status
        status, _, body = request(public, "/client", headers=headers)
        assert status == 200 and json.loads(body) == identity
    assert request(public, "/go", headers={"Host": "other.invalid"})[0] == 421
    status, fields, _ = request(public, "/go", headers={"Host": "localhost:1"})
    assert status == 400 and "Location" not in fields
    print("Verified HTTPS page, JSON, absolute redirect, client identity and strict host", flush=True)


def check_stopped(public):
    started = time.monotonic()
    status, _, _ = request(public, "/")
    elapsed = time.monotonic() - started
    # A refused connection is a 502. Windows can reach the proxy's two-second
    # connect deadline before the OS finishes the failed dial (504).
    assert status in (502, 504) and elapsed < 6, (status, elapsed)
    print(f"Origin stopped: HTTP {status} in {elapsed:.3f}s", flush=True)


def native(root, *, serve=False):
    app = publish(root)
    public, private = (8443, 5080) if serve else free_ports(2)
    config = configure(root / "control", public, private)
    command = [str(BINARY), "--config", str(config)]
    subprocess.run([*command, "--check-config"], check=True, timeout=20, stdout=subprocess.DEVNULL)
    with process(root, "fluxheim", command) as (gateway, _):
        wait_gateway(public, gateway)
        with kestrel(root, app, public, private):
            check_app(public)
            if serve:
                print("https://localhost:8443/ (repository test certificate, local use only)")
                input("Press Enter to stop Fluxheim and Kestrel. ")
                return
        check_stopped(public)
        with kestrel(root, app, public, private):
            check_app(public)
        assert gateway.poll() is None


def main():
    if not __debug__:
        raise SystemExit("smoke requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true",
                        help="run the loopback example on ports 8443 and 5080 until Enter")
    parser.add_argument("--expect-commit")
    args = parser.parse_args()
    version = subprocess.check_output([str(BINARY), "--version"], text=True, timeout=10).strip()
    if args.expect_commit is not None:
        assert re.fullmatch(r"[a-f0-9]{40}", args.expect_commit)
        assert version.endswith(f" (qualification-g{args.expect_commit})"), version
    print(platform.system(), platform.machine(), version, flush=True)
    with private_fixture(fixture_parent(False)) as root:
        native(root, serve=args.serve)
    if not args.serve:
        print("ASP.NET Core native reverse proxy and recovery: ok")


if __name__ == "__main__":
    main()
