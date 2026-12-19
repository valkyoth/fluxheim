#!/usr/bin/env python3
"""Verify scoped policy decisions through real loopback services and Prometheus."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
from http.server import ThreadingHTTPServer
from pathlib import Path
import re
import threading

from smoke_metrics_examples import (
    CANARY, EXAMPLE, Origin, fixture_parent, port, private_fixture, request, server,
)


@contextmanager
def endpoint(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as service:
        worker = threading.Thread(target=service.serve_forever, daemon=True)
        worker.start()
        try:
            yield service.server_port
        finally:
            service.shutdown()
            worker.join(timeout=3)
            assert not worker.is_alive()


def counters(metrics, vhost="metrics-guide"):
    status, _, data = request(metrics)
    assert status == 200 and CANARY.encode() not in data
    result = Counter()
    for line in data.decode().splitlines():
        if not line.startswith("fluxheim_edge_policy_events_total{"):
            continue
        labels, value = line.split("} ")
        fields = dict(re.findall(r'(\w+)="([^"]*)"', labels))
        if set(fields.values()) == {"overflow"}:
            assert int(value) == 0
            continue
        assert set(fields) == {"vhost", "scope", "route", "policy", "outcome"}
        assert fields["vhost"] == vhost
        assert fields["scope"] == ("route" if fields["route"] else "vhost")
        key = fields["route"], fields["policy"], fields["outcome"]
        assert key not in result
        result[key] = int(value)
    return result


def websocket_status(public):
    with closing(http.client.HTTPConnection("127.0.0.1", public, timeout=3)) as client:
        client.request("GET", "/socket", headers={
            "Host": "metrics.example.test", "Connection": "Upgrade", "Upgrade": "websocket",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13",
        })
        return client.getresponse().status


def exercise(binary):
    entered, release = threading.Event(), threading.Event()

    class Auth(Origin):
        status = 200
        hold = False

        def do_GET(self):
            if self.status is None:
                return  # close without a response: a transport error, not a denial
            if self.hold:
                entered.set()
                assert release.wait(5)
            self.send_response(self.status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with private_fixture(fixture_parent(False)) as root, endpoint(Auth) as auth, endpoint(Origin) as origin:
        public, metrics = port(), port()
        while metrics == public:
            metrics = port()
        base = (EXAMPLE.read_text().replace(":8080", f":{public}").replace(":9091", f":{metrics}")
                .replace(":9001", f":{origin}").replace('token_file = "metrics-token"', ""))
        base += """
websocket = true
[vhosts.access]
enabled = true
allow = ["127.0.0.1"]
[vhosts.routes.access]
enabled = true
allow = ["127.0.0.1"]
[vhosts.routes.proxy.auth_request]
enabled = true
max_in_flight = 1
""" + f'url = "http://127.0.0.1:{auth}/auth"\n'
        with server(binary, root, base, metrics):
            assert not counters(metrics)
            for outcome, expected in ((200, 200), (403, 403), (None, 502)):
                Auth.status = outcome
                status = request(public, f"/{CANARY}")[0]
                assert status == expected, (outcome, status, expected)
            Auth.status = 403
            assert websocket_status(public) == 403
            Auth.status = 200
            Auth.hold = True
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(request, public, "/hold")
                try:
                    assert entered.wait(1)
                    assert request(public, "/busy")[0] == 503
                finally:
                    release.set()
                assert first.result(timeout=3)[0] == 200
            Auth.hold = False
            assert request(public, "/recovered")[0] == 200
            assert counters(metrics) == {
                ("", "access", "allow"): 7, ("application", "access", "allow"): 7,
                ("application", "auth_request", "allow"): 3,
                ("application", "auth_request", "deny"): 2,
                ("application", "auth_request", "error"): 2,
            }
        with server(binary, root, base + '\n[[vhosts.routes]]\nname="private"\n'
                    'path_prefix="/private"\n[vhosts.routes.access]\nenabled=true\n'
                    'require_client_cert=true\n[vhosts.routes.proxy]\n'
                    f'upstreams=["127.0.0.1:{origin}"]\n', metrics):
            assert request(public, "/%70rivate")[0] == 400
            assert not counters(metrics)
            assert request(public, "/private")[0] == 403
            assert counters(metrics) == {
                ("", "access", "allow"): 1,
                ("private", "access", "deny"): 1,
            }
        for mode, second_status, outcome in (("delay", 200, "delay"), ("nodelay", 429, "reject")):
            rate = f"""
[vhosts.routes.rate_limit]
enabled = true
requests_per_second = 1
burst = 1
mode = "{mode}"
max_delay_ms = 1200
"""
            with server(binary, root, base + rate, metrics):
                assert request(public, "/one")[0] == 200
                assert request(public, "/two")[0] == second_status
                counts = counters(metrics)
                assert counts["application", "rate_limit", "allow"] == 1
                assert counts["application", "rate_limit", outcome] == 1
        for queue_ms in (0, 100):
            limits = f"""
[vhosts.concurrency]
enabled = true
max_in_flight = 2
[vhosts.routes.concurrency]
enabled = true
max_in_flight = 1
max_queue = 1
queue_timeout_ms = {queue_ms}
status = 503
"""
            entered.clear()
            release.clear()
            with server(binary, root, base + limits, metrics), ThreadPoolExecutor(max_workers=1) as pool:
                Auth.hold = True
                first = pool.submit(request, public, "/hold")
                try:
                    assert entered.wait(1)
                    assert request(public, "/busy")[0] == 503
                finally:
                    release.set()
                assert first.result(timeout=3)[0] == 200
                Auth.hold = False
                assert request(public, "/recovered")[0] == 200
                counts = counters(metrics)
                assert counts["", "concurrency", "allow"] == 3
                assert counts["application", "concurrency", "allow"] == 2
                assert counts["application", "concurrency", "reject"] == 1
    print("edge policy: scoped ACL, authorization, upgrade, rate and concurrency decisions passed")


def certificates(binary):
    from smoke_access_examples import TLS_EXAMPLE, generate, tls_status
    with private_fixture(fixture_parent(False)) as root:
        (root / "site").mkdir()
        (root / "site/index.html").write_text("ok")
        generate(root, "server", ["site.example.test"])
        fingerprint = generate(root, "client", ["client.example.test"], client=True).hex()
        (root / "client-ca.pem").write_bytes((root / "client.pem").read_bytes())
        public, metrics = port(), port()
        while metrics == public:
            metrics = port()
        source = TLS_EXAMPLE.read_text().replace("0" * 64, fingerprint).replace(":8443", f":{public}")
        source += f'\n[metrics]\nenabled=true\nlisten="127.0.0.1:{metrics}"\n'
        with server(binary, root, source, metrics):
            assert tls_status(root, public, "client") == 200
            assert tls_status(root, public) == 403
            assert counters(metrics, "site") == {("", "access", "allow"): 1, ("", "access", "deny"): 1}
    print("edge policy: verified client certificate and missing identity counted separately")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--certificates", action="store_true", help="also generate a local CA fixture with openssl")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    exercise(binary)
    if args.certificates:
        certificates(binary)
