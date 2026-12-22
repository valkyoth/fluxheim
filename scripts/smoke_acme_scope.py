#!/usr/bin/env python3
"""Exercise packaged renewal against Pebble with real HTTP-01 validation."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time

from acme_backoff_smoke import backoff_configuration, qualify_backoff
from acme_activation_smoke import assert_served, companion_matrix, pinned_tls
import acme_alpn_smoke as alpn
from acme_cleanup_smoke import qualify_cleanup
from acme_pebble_frontend import PAUSE_PHASES

PEBBLE = "ghcr.io/letsencrypt/pebble@sha256:5080492187bea12909c053d7a2b90a9e95104ef1c82381828e7823db71ce7e54"
PYTHON = "docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f"
RENEWAL_CONFIGS = tuple(f"renew-{index}.toml" for index in range(4))
PAUSE_CONFIGS = tuple(f"pause-{phase}.toml" for phase in PAUSE_PHASES)


def command(args, *, check=True, data=None, timeout=180, cwd=None):
    executable = {"podman": "podman", "docker": "docker", "openssl": "openssl"}[args[0]]
    result = subprocess.run([executable, *args[1:]], input=data, text=True,
                            capture_output=True, timeout=timeout, cwd=cwd)
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {result.stdout}\n{result.stderr}")
    return result


def configuration(extra="", *, renewal=True, issuer="pebble", held=False, released=False,
                  elective=False, off=False, process='certificate_reload_sock = "/fh-run/reload.sock"'):
    hold = 'renew_after = 2099-01-01T00:00:00Z\nhold_mode = "absolute"\ncheck_interval_secs = 1' if held else ""
    if released:
        hold = "renew_after = 2000-01-01T00:00:00Z\nrenew_before_secs = 2592000"
    if elective:
        hold = "renew_after = 2099-01-01T00:00:00Z\nrenew_before_secs = 2592000"
    tls_listener = 'tls_listen = ["0.0.0.0:5443"]' if held or released else ""
    return f'''[server]
listen = ["0.0.0.0:5002"]
{tls_listener}
default_vhost = "scope"
[server.process]
{process}
[tls]
enabled = true
[tls.acme]
enabled = true
storage = "/fh-acme"
contact_email = "test@example.test"
default_issuer = "{issuer}"
automation = "{'background' if held or released else 'external'}"
[tls.acme.renewal]
enabled = {str(not off).lower()}
reload_after_renewal = {str(released).lower()}
{hold}
[[tls.acme.issuers]]
name = "{issuer}"
directory_url = "https://localhost:14000/dir"
terms_of_service_agreed = true
terms_of_service_url = "https://localhost:14000/terms"
ca_bundle_file = "/fh-control/ca.pem"
served_ca_bundle_file = "/fh-control/served.pem"
[[vhosts]]
name = "scope"
hosts = ["scope.example.test"]
[vhosts.tls]
enabled = true
[vhosts.tls.acme]
enabled = true
''' + ('''[vhosts.php]
enabled = true
root = "/srv/fluxheim"
[vhosts.php.fpm]
mode = "managed"
php_fpm_binary = "/usr/bin/php-fpm"
socket_dir = "/run/fluxheim/php"
[cache]
enabled = true
[cache.memory]
enabled = true
''' if renewal else "") + extra


def served_root(context, port):
    """Fetch only the ephemeral signing root over the fixture's authenticated management API."""
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
    try:
        connection.request("GET", "/roots/0")
        response = connection.getresponse()
        data = response.read(65537)
        if response.status != 200 or len(data) > 65536:
            raise RuntimeError("local signing root unavailable")
        return ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(data.decode("ascii")))
    finally:
        connection.close()


def due_pair(control):
    # A 90-day leaf with 15 days left is routinely due but not an emergency.
    # Use openssl ca for backdating on runners with OpenSSL 3.0.
    now = datetime.now(timezone.utc)
    (control / "index").touch()
    (control / "serial").write_text("03\n")
    (control / "issue.cnf").write_text("""[ca]
default_ca = fixture
[fixture]
database = index
serial = serial
new_certs_dir = .
certificate = ca.pem
private_key = ca.key
default_md = sha256
policy = policy
x509_extensions = leaf
[policy]
commonName = supplied
[leaf]
subjectAltName = DNS:scope.example.test
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
""")
    command(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=scope.example.test",
             "-keyout", "privkey.pem", "-out", "due.csr"], cwd=control)
    command(["openssl", "ca", "-batch", "-notext", "-config", "issue.cnf",
             "-startdate", (now - timedelta(days=75)).strftime("%Y%m%d%H%M%SZ"),
             "-enddate", (now + timedelta(days=15)).strftime("%Y%m%d%H%M%SZ"),
             "-in", "due.csr", "-out", "fullchain.pem"], cwd=control)


def fixtures(root):
    # All host-written control files are completed before any container runs.
    control = root / "control"
    control.mkdir()
    command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-subj", "/CN=Fluxheim test CA", "-keyout", str(control / "ca.key"),
             "-out", str(control / "ca.pem")])
    due_pair(control)
    command(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
             "-keyout", str(control / "server.key"), "-out", str(control / "server.csr")])
    (control / "extensions").write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n")
    command(["openssl", "x509", "-req", "-in", str(control / "server.csr"),
             "-CA", str(control / "ca.pem"), "-CAkey", str(control / "ca.key"),
             "-set_serial", "2", "-days", "2", "-extfile", str(control / "extensions"),
             "-out", str(control / "server.pem")])
    (control / "pebble.json").write_text(json.dumps({"pebble": {
        "listenAddress": "0.0.0.0:14001", "managementListenAddress": "0.0.0.0:15000",
        "certificate": "/fixture/server.pem", "privateKey": "/fixture/server.key",
        "httpPort": 5002, "tlsPort": 5443, "externalAccountBindingRequired": False}}))
    for mode in alpn.MODES:
        for run in (1, 2):
            (control / f"alpn-{mode}-{run}.toml").write_text(alpn.config(configuration, mode, run))
    (control / "renew.toml").write_text(configuration())
    (control / "invalid-roots.toml").write_text(configuration().replace(
        '/fh-control/served.pem', '/fh-control/renew.toml'))
    (control / "wrong-api.toml").write_text(configuration().replace(
        '/fh-control/ca.pem', '/fh-control/served.pem'))
    (control / "legacy.toml").write_text(configuration().replace(
        'served_ca_bundle_file = "/fh-control/served.pem"\n', ''))
    # Pebble can reuse an authorization even with AUTHZREUSE=0. Distinct
    # issuer names isolate accounts while retaining the same certificate store.
    for index, name in enumerate(RENEWAL_CONFIGS):
        (control / name).write_text(configuration(issuer=f"pebble-{index}", elective=index == 0))
    (control / "unsupported-alpn.toml").write_text(configuration(renewal=False).replace(
        "[tls.acme]\n", '[tls.acme]\nchallenge = "tls-alpn-01"\n'))
    (control / "off.toml").write_text(configuration(off=True))
    # The backdated routine leaf was signed by the local fixture CA, not Pebble.
    (control / "elective.toml").write_text(configuration(issuer="elective", elective=True).replace(
        '/fh-control/served.pem', '/fh-control/ca.pem'))
    (control / "server.toml").write_text(configuration(renewal=False, held=True))
    (control / "served.toml").write_text(configuration(renewal=False, issuer="pebble-background", released=True))
    (control / "backoff.toml").write_text(backoff_configuration(configuration))
    for phase, name in zip(PAUSE_PHASES, PAUSE_CONFIGS, strict=True):
        (control / name).write_text(configuration(renewal=False, issuer="pause-" + phase).replace(
            "https://localhost:14000/dir", "https://localhost:14000/pause-" + phase))
    # Isolate feature mismatch from PHP filesystem availability.
    (control / "cache.toml").write_text(configuration(renewal=False) +
        "[cache]\nenabled=true\n[cache.memory]\nenabled=true\n")
    (control / "frontend.py").write_bytes(Path(__file__).with_name("acme_pebble_frontend.py").read_bytes())
    for path in control.iterdir():
        if path.name != "ca.key":
            path.chmod(0o644)  # Synthetic fixtures, readable by the image's non-root UID.
    return control


class Smoke:
    def __init__(self, runtime, root):
        self.runtime = {"podman": "podman", "docker": "docker"}[runtime]
        self.control = fixtures(root)
        self.prefix = "fh-acme-scope-" + secrets.token_hex(6)
        self.names = []
        self.anchor = self.prefix + "-ca"
        self.volume = self.prefix + "-state"
        self.control_volume = self.prefix + "-control"
        self.volumes = []

    def prepare_state(self, image):
        for volume in (self.volume, self.control_volume):
            command([self.runtime, "volume", "create", volume])
            self.volumes.append(volume)
        name = self.prefix + "-permissions"
        self.names.append(name)
        command([self.runtime, "run", "--name", name, "--network=none", "--user=0",
                 "--entrypoint=/bin/chown", "-v", f"{self.volume}:/state",
                 image, "65532:65532", "/state"])
        # Rootful Docker preserves the host UID on bind mounts. Copy (without
        # preserving ownership) into an engine volume, then mount it read-only.
        name = self.prefix + "-fixtures"
        self.names.append(name)
        sources = ("invalid-roots.toml", "wrong-api.toml", "renew.toml", "legacy.toml", "server.toml", "served.toml", "backoff.toml", *PAUSE_CONFIGS, *alpn.CONFIGS, "unsupported-alpn.toml", "cache.toml", "elective.toml", "off.toml", *RENEWAL_CONFIGS, "ca.pem")
        mounts = [argument for source in sources
                  for argument in self.mount(source, "/input/" + source)]
        command([self.runtime, "run", "--name", name, "--network=none", "--user=0",
                 "--security-opt", "no-new-privileges", "--entrypoint=/bin/cp",
                 *mounts, "-v", f"{self.control_volume}:/control", image, "--",
                 *["/input/" + source for source in sources], "/control/"])

    def stage_due_pair(self, image, directory):
        # All gateways are stopped. Set the private mode explicitly: BusyBox
        # cp can replace the existing destination's permissions.
        name = self.prefix + "-due-" + secrets.token_hex(4)
        self.names.append(name)
        command([self.runtime, "run", "--name", name, "--network=none", "--read-only",
                 "--user=65532:65532", "--security-opt", "no-new-privileges",
                 "--entrypoint=/bin/install", *self.mount("fullchain.pem", "/input/fullchain.pem"),
                 *self.mount("privkey.pem", "/input/privkey.pem"), "-v", f"{self.volume}:/fh-acme",
                 image, "-m", "0600", "--", "/input/fullchain.pem", "/input/privkey.pem", directory + "/"])
        return (self.control / "fullchain.pem").read_text()

    def image(self, value):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./_:@-]{0,255}", value):
            raise ValueError("invalid image reference")
        identity = json.loads(command([self.runtime, "image", "inspect", "--", value]).stdout)[0]["Id"]
        if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", identity):
            raise ValueError("container engine did not return an immutable image ID")
        return identity

    def mount(self, name, target):
        return ["-v", f"{self.control / name}:{target}:ro,z"]

    def launch(self, role, image, args, *, entry=None, ca=False, frontend=False, config="renew.toml", wait=True):
        name = self.prefix + "-" + role
        self.names.append(name)
        cmd = [self.runtime, "run", "-d", "--name", name,
               "--security-opt", "no-new-privileges", "--ulimit", "core=0:0",
               "--memory=1g", "--cpus=2", "--log-opt", "max-size=1m"]
        cmd += ["--user", "65532:65532"]
        if ca:
            cmd += ["--add-host", "scope.example.test:127.0.0.1", "--add-host", "healthy.example.test:127.0.0.1", "-p", "127.0.0.1::14000",
                    "-p", "127.0.0.1::15000", "-p", "127.0.0.1::5002", "-p", "127.0.0.1::5443", "-e", "PEBBLE_VA_NOSLEEP=1",
                    "-e", "PEBBLE_AUTHZREUSE=100", "-e", "PEBBLE_WFE_NONCEREJECT=0"]
            for source in ("server.pem", "server.key", "pebble.json"):
                cmd += self.mount(source, "/fixture/" + source)
        else:
            cmd += ["--network", "container:" + self.anchor]
            if frontend:
                for source in ("frontend.py", "ca.pem", "server.pem", "server.key"):
                    cmd += self.mount(source, "/fixture/" + source)
            else:
                # Direct mount: /run in the image is OverlayFS. Each container
                # needs a separate socket directory for the detached-client case.
                owner = "U" if self.runtime == "podman" else "uid=65532,gid=65532"
                cmd += ["--tmpfs", f"/fh-run:rw,nosuid,nodev,noexec,mode=0700,{owner},size=1m",
                        "-v", f"{self.control_volume}:/fh-control:ro",
                        "-v", f"{self.volume}:/fh-acme"]
                args = ["--config", "/fh-control/" + config, *args]
        if entry:
            cmd += ["--entrypoint", entry]
        command([*cmd, image, *args])
        if not wait:
            return name
        code = command([self.runtime, "wait", name]).stdout.strip()
        logs = command([self.runtime, "logs", name])
        return int(code), logs.stdout + logs.stderr

    def close(self):
        failures = []
        for name in reversed(self.names):
            try:
                command([self.runtime, "rm", "-f", "-v", name], timeout=30)
            except (OSError, subprocess.SubprocessError, RuntimeError):
                failures.append(name)
        for volume in reversed(self.volumes):
            try:
                command([self.runtime, "volume", "rm", volume], timeout=30)
            except (OSError, subprocess.SubprocessError, RuntimeError):
                failures.append(volume)
        if failures:
            raise RuntimeError("failed to clean owned resources: " + ", ".join(failures))


def expect_failure(result, fragment):
    code, logs = result
    if code == 0 or fragment not in logs:
        raise AssertionError(f"expected failure {fragment!r}: {code}\n{logs}")


def verify_ca_validations(logs):
    tokens = set(re.findall(
        r"Attempting to validate w/ HTTP: http://scope\.example\.test:5002/"
        r"\.well-known/acme-challenge/([A-Za-z0-9_-]+)", logs))
    if len(tokens) < 4 or logs.count("set VALID by completed challenge") < 4:
        raise AssertionError("CA did not record four distinct successful HTTP-01 validations")


def qualify(smoke, full, php, legacy):
    smoke.prepare_state(full)
    smoke.launch("ca", PEBBLE, ["-config", "/fixture/pebble.json"], ca=True, wait=False)
    frontend = smoke.launch("frontend", PYTHON, ["python3", "-B", "/fixture/frontend.py"], frontend=True, wait=False)
    info = json.loads(command([smoke.runtime, "inspect", smoke.anchor]).stdout)[0]
    port = int(info["NetworkSettings"]["Ports"]["14000/tcp"][0]["HostPort"])
    context = ssl.create_default_context(cafile=str(smoke.control / "ca.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    last_error = None
    for _ in range(100):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=2)
        try:
            connection.request("GET", "/dir", headers={"User-Agent": "Fluxheim-ACME-smoke", "Host": "localhost:14000"})
            response = connection.getresponse()
            directory = json.loads(response.read(65536))
            if response.status == 200:
                break
        except (OSError, http.client.HTTPException) as error:
            last_error = error
            time.sleep(0.1)
        finally:
            connection.close()
    else:
        logs = command([smoke.runtime, "logs", smoke.anchor])
        raise RuntimeError(f"local CA did not become ready ({last_error}): " + logs.stdout + logs.stderr)
    # Keep the new public trust anchor in the isolated control volume, never
    # the host filesystem or the writable state shared with the gateway.
    management = int(info["NetworkSettings"]["Ports"]["15000/tcp"][0]["HostPort"])
    name = smoke.prefix + "-signer"
    smoke.names.append(name)
    command([smoke.runtime, "run", "--name", name, "--network=none", "--read-only",
             "--user=0", "--security-opt", "no-new-privileges", "-i", "--entrypoint=/bin/tee",
             "-v", f"{smoke.control_volume}:/control", full, "/control/served.pem"],
            data=served_root(context, management))
    # Detect unexpected CA terms rather than silently accepting changes.
    if directory["meta"]["termsOfService"] != "https://localhost:14000/terms":
        raise AssertionError(f"unexpected test CA terms: {directory['meta']['termsOfService']}")
    if legacy:
        expect_failure(smoke.launch("legacy-full", full, ["acme-renew"], config="legacy.toml"), "php_fpm_binary")
        expect_failure(smoke.launch("legacy-php", php, ["acme-renew"], config="legacy.toml"), "cache module not compiled")
        gateway = smoke.launch("legacy-gateway", php, [], config="legacy.toml", wait=False)
        http_port = int(info["NetworkSettings"]["Ports"]["5002/tcp"][0]["HostPort"])
        for _ in range(100):
            connection = http.client.HTTPConnection("127.0.0.1", http_port, timeout=2)
            try:
                connection.request("GET", "/index.php", headers={"Host": "scope.example.test"})
                response = connection.getresponse()
                body = response.read(65536)
                if response.status == 200 and body:
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            time.sleep(0.1)
        else:
            logs = command([smoke.runtime, "logs", gateway])
            raise AssertionError("legacy startup did not serve PHP: " + logs.stdout + logs.stderr)
        print("released-image renewal failures reproduced; legacy PHP gateway serves the same config", flush=True)
        return
    gateway = smoke.launch("gateway", full, [], config="server.toml", wait=False)
    stat = command([smoke.runtime, "exec", gateway, "stat", "-c", "%a:%u",
                    "/fh-control/server.toml", "/fh-control/ca.pem"], check=False)
    if stat.returncode:
        logs = command([smoke.runtime, "logs", gateway])
        raise RuntimeError("gateway did not start: " + logs.stdout + logs.stderr)
    ownership = stat.stdout.splitlines()
    if ownership != ["644:0", "644:0"]:
        raise AssertionError("config/CA fixtures must be root-owned and not group/world writable")
    for index, flags in enumerate(([], ["--validate-config"], ["--check-config"])):
        expect_failure(smoke.launch(f"server-cache-{index}", php, flags, config="cache.toml"),
                       "cache module not compiled")
        expect_failure(smoke.launch(f"server-php-{index}", full, flags), "php_fpm_binary")
    serials = set()
    def order_count():
        log = command([smoke.runtime, "logs", frontend])
        return (log.stdout + log.stderr).splitlines().count("order request")

    companion = "/usr/local/bin/fluxheim-acme"
    for action in ("doctor", "renew"):
        expect_failure(smoke.launch("invalid-roots-" + action, full, [action],
                                    entry=companion, config="invalid-roots.toml"),
                       "invalid or empty served-certificate trust bundle")
    code, logs = smoke.launch("native-roots", full, ["doctor"], entry=companion, config="legacy.toml")
    if code or "ca_bundle_file only authenticates the API" not in logs:
        raise AssertionError("missing served trust warning: " + logs)
    expect_failure(smoke.launch("wrong-api", full, ["renew"], entry=companion,
                                config="wrong-api.toml"), "TLS certificate verification failed")
    if order_count():
        raise AssertionError("trust checks must precede order creation")

    for label, entry, args in (
        ("startup", "/usr/local/bin/fluxheim", []),
        ("validate", "/usr/local/bin/fluxheim", ["--validate-config"]),
        ("renew", "/usr/local/bin/fluxheim", ["acme-renew", "--force-renew"]),
        ("companion", "/usr/local/bin/fluxheim-acme", ["renew", "--force-renew"]),
    ):
        expect_failure(smoke.launch("unsupported-" + label, full, args, entry=entry,
                                    config="unsupported-alpn.toml"), 'use "http-01"')
    if order_count():
        raise AssertionError("unsupported challenge opened a CA order")
    code, status = smoke.launch("held-status", full, ["status", "--vhost", "scope"],
                                entry="/usr/local/bin/fluxheim-acme", config="server.toml")
    if (code or "status=held due_now=false" not in status or "not_after=missing" not in status
            or "Absolute until 2099-01-01" not in status):
        raise AssertionError("status did not distinguish the hold from certificate availability")
    for index, (entry, args) in enumerate((
        ("/usr/local/bin/fluxheim", ["acme-renew"]),
        ("/usr/local/bin/fluxheim-acme", ["renew", "--no-reload"]),
        ("/usr/local/bin/fluxheim-acme", ["renew", "--vhost", "scope", "--no-reload"]),
    )):
        code, logs = smoke.launch(f"held-{index}", full, args, entry=entry, config="server.toml")
        if code or "acme attempted: 0" not in logs or order_count() != 0:
            raise AssertionError(f"held renewal {index} was not skipped: {code}\n{logs}")
    log = command([smoke.runtime, "logs", gateway])
    if "1 missing or expiring by release; CA advice not checked" not in log.stdout + log.stderr:
        raise AssertionError("background absolute hold failed to warn about the missing certificate")
    segment = "scope-" + hashlib.sha256(b"scope").hexdigest()[:16]
    code, logs = smoke.launch("off-missing", full, ["status", "--vhost", "scope"],
                              entry="/usr/local/bin/fluxheim-acme", config="off.toml")
    if (not code or "target: scope status=missing renewal=off not_after=missing" not in logs
            or "acme status targets: 1" not in logs or order_count()):
        raise AssertionError(f"off status did not report the missing certificate: {code}\n{logs}")
    code, logs = smoke.launch("off-force", full, ["renew", "--force-renew", "--no-reload"],
                              entry="/usr/local/bin/fluxheim-acme", config="off.toml")
    if code or "acme attempted: 0" not in logs or order_count():
        raise AssertionError("disabled renewal did not remain off")
    certificate_dir = "/fh-acme/certificates/" + segment
    for index, (image, entry, args) in enumerate((
        (full, "/usr/local/bin/fluxheim-acme", ["renew", "--no-reload"]),
        (php, "/usr/local/bin/fluxheim", ["acme-renew", "--force-renew"]),
        (full, "/usr/local/bin/fluxheim-acme", ["renew", "--force-renew", "--no-reload"]),
        (php, "/usr/local/bin/fluxheim-acme", ["renew", "--force-renew", "--no-reload"]),
    )):
        code, logs = smoke.launch(f"renew-{index}", image, args, entry=entry,
                                  config=RENEWAL_CONFIGS[index])
        if code or "renewed: scope" not in logs or "challenges=1" not in logs:
            raise AssertionError(f"renewal {index} failed: {code}\n{logs}")
        certificate = command([smoke.runtime, "exec", gateway, "cat", certificate_dir + "/fullchain.pem"]).stdout
        details = command(["openssl", "x509", "-noout", "-serial", "-ext", "subjectAltName", "-checkend", "86400"],
                          data=certificate).stdout
        if "DNS:scope.example.test" not in details or details in serials:
            raise AssertionError("certificate was not freshly issued for the requested domain")
        serials.add(details)
        if order_count() != index + 1:
            raise AssertionError("unexpected number of orders at the local CA")
        mode = command([smoke.runtime, "exec", gateway, "stat", "-c", "%a:%u",
                        certificate_dir + "/privkey.pem"]).stdout.strip()
        if mode != "600:65532":
            raise AssertionError("installed private key permissions changed")
        print(f"renewal {index}: issued and installed, real HTTP-01 challenge passed", flush=True)
    code, logs = smoke.launch("off-installed", full, ["status", "--vhost", "scope"],
                              entry="/usr/local/bin/fluxheim-acme", config="off.toml")
    if code or "target: scope status=valid renewal=off not_after=" not in logs or order_count() != 4:
        raise AssertionError(f"off status did not recognize the issued certificate: {code}\n{logs}")
    code, logs = smoke.launch("not-due", full, ["acme-renew"])
    if code or "acme attempted: 0" not in logs:
        raise AssertionError("installed certificate was not observed as valid")
    ca_logs = command([smoke.runtime, "logs", smoke.anchor])
    verify_ca_validations(ca_logs.stdout + ca_logs.stderr)
    command([smoke.runtime, "stop", gateway])
    certificate = smoke.stage_due_pair(full, certificate_dir)
    code, logs = smoke.launch("elective-routine", full, ["acme-renew"], config="elective.toml")
    if code or "acme attempted: 0" not in logs or order_count() != 4:
        raise AssertionError("elective hold did not defer an otherwise locally due certificate")
    # Release the hold, then verify the newly issued leaf on the listener.
    activated = smoke.launch("served", full, [], config="served.toml", wait=False)
    for _ in range(120):
        current = command([smoke.runtime, "exec", activated, "cat", certificate_dir + "/fullchain.pem"],
                          check=False)
        if current.returncode:
            logs = command([smoke.runtime, "logs", activated])
            raise RuntimeError("served certificate read failed: " + current.stderr + logs.stdout + logs.stderr)
        if current.stdout != certificate and order_count() == 5:
            certificate = current.stdout
            break
        time.sleep(0.25)
    else:
        logs = command([smoke.runtime, "logs", activated])
        raise AssertionError("released background renewal did not install a new certificate: " + logs.stdout + logs.stderr)
    leaf = certificate.split("-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cadata=leaf)
    tls.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    tls_port = int(info["NetworkSettings"]["Ports"]["5443/tcp"][0]["HostPort"])
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", tls_port), timeout=2) as conn:
                with tls.wrap_socket(conn, server_hostname="scope.example.test") as peer:
                    if peer.getpeercert(binary_form=True) != ssl.PEM_cert_to_DER_cert(leaf):
                        raise AssertionError("served certificate differs from installed leaf")
                    break
        except (ConnectionError, ssl.SSLEOFError, ssl.SSLCertVerificationError):
            time.sleep(0.1)
    else:
        raise AssertionError("issued certificate was not served after restart")
    companion_matrix(smoke, full, activated, tls_port, certificate_dir, certificate, command)
    command([smoke.runtime, "stop", activated])
    certificate = smoke.stage_due_pair(full, certificate_dir)
    tls, _ = pinned_tls(certificate)
    qualify_backoff(smoke, full, frontend, tls_port, tls, certificate_dir, certificate, command)
    command([smoke.runtime, "stop", smoke.prefix + "-retry"])
    for phase in PAUSE_PHASES:
        qualify_cleanup(smoke, full, frontend, int(info["NetworkSettings"]["Ports"]["5002/tcp"][0]["HostPort"]),
                        segment, certificate_dir, phase, command)
    incident = smoke.launch("incident", full, [], config="server.toml", wait=False)
    exe = "/usr/local/bin/fluxheim-acme"
    def incident_cmd(config, *args):
        return command([smoke.runtime, "exec", incident, exe, "--config", "/fh-control/" + config, *args])
    incident_cmd("renew.toml", "renew", "--force-renew", "--no-reload")
    command([smoke.runtime, "stop", incident])
    incident = smoke.launch("incident-active", full, [], config="server.toml", wait=False)
    cert = command([smoke.runtime, "exec", incident, "cat", certificate_dir + "/fullchain.pem"]).stdout
    for attempt in range(50):
        try:
            assert_served(tls_port, cert)
            break
        except (ConnectionError, ssl.SSLEOFError):
            if attempt == 49:
                raise
            time.sleep(0.1)
    before = order_count()
    incident_cmd("off.toml", "doctor")
    code, logs = smoke.launch("off-revoke", full, ["revoke", "--vhost", "scope", "--confirm"],
                              entry=exe, config="off.toml")
    if not code or "remote=confirmed status=quarantined replacement_required=true" not in logs or "activation not confirmed" not in logs:
        raise AssertionError("detached revocation failed to distinguish remote and listener outcomes: " + logs)
    expected = hashlib.sha256(pinned_tls(cert)[1]).hexdigest()
    events = command([smoke.runtime, "logs", frontend]).stdout.splitlines()
    if events.count("confirmed revocation " + expected) != 1:
        raise AssertionError("issuer did not confirm revocation of the installed leaf")
    names = command([smoke.runtime, "exec", incident, "ls", "-a", certificate_dir]).stdout.splitlines()
    if ("fullchain.pem" in names or "privkey.pem" in names or
            sum(name.startswith(".revoked-") for name in names) < 2 or order_count() != before):
        raise AssertionError("revocation did not quarantine the pair without a replacement order")
    transactions = [match[1] for name in names
                    if (match := re.fullmatch(r"\.revoked-([0-9a-f]{32})-privkey\.pem", name))]
    if len(transactions) != 1:
        raise AssertionError("expected one retired key for the confirmed revocation")
    transaction = transactions[0]
    incident_cmd("off.toml", "purge-revoked-key", "--vhost", "scope",
                 "--transaction", transaction, "--confirm")
    remaining = command([smoke.runtime, "exec", incident, "ls", "-a", certificate_dir]).stdout.splitlines()
    if (set(remaining) != set(names) - {f".revoked-{transaction}-privkey.pem"} or
            f".revoked-{transaction}-fullchain.pem" not in remaining or order_count() != before):
        raise AssertionError("retired key purge changed unrelated state or requested a new order")
    assert_served(tls_port, cert)
    command([smoke.runtime, "stop", incident])
    alpn.qualify(smoke, full, tls_port, segment, command)
    print("ACME operation scope and server feature parity smoke: ok", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", choices=("podman", "docker"), default="podman")
    parser.add_argument("--full-image", required=True)
    parser.add_argument("--php-image", required=True)
    parser.add_argument("--reproduce-legacy", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="fh-acme-scope-", dir="/tmp") as temporary:
        root = Path(temporary)
        smoke = Smoke(args.runtime, root)
        try:
            qualify(smoke, smoke.image(args.full_image), smoke.image(args.php_image), args.reproduce_legacy)
        finally:
            smoke.close()


if __name__ == "__main__":
    main()
