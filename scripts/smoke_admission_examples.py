#!/usr/bin/env python3
"""Live HTTP rate, request admission and WebSocket tunnel lifetimes."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import queue
import socket
import socketserver
import threading
import time

from smoke_cors_examples import gateway, origin, request
from smoke_geoip_examples import replace_once
from smoke_protocol_examples import ACCEPT, FRAME, exact, head, websocket_request

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/limits/local.toml"


def get(port, path="/", headers=None):
    return request(port, path=path, origin_value=None, extra=headers)


@contextmanager
def held_origin(websocket=False):
    entered = threading.Event()
    release = threading.Event()
    failures = queue.Queue(maxsize=8)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try:
                received = head(self.request)
                entered.set()
                if websocket:
                    self.request.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + ACCEPT + b"\r\n\r\n")
                    assert exact(self.request, len(FRAME)) == FRAME
                    self.request.sendall(b"\x81\x04pong")
                else:
                    if b" /hold " in received:
                        assert release.wait(10), "fixture release deadline"
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except Exception as error:
                failures.put_nowait(error)

    # Only the fixed local test opens connections; all handler I/O is bounded.
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1], entered, release
        finally:
            release.set()
            server.shutdown()
            worker.join(timeout=5)
            assert not worker.is_alive()
            server.server_close()
            if not failures.empty():
                raise failures.get_nowait()


def rates(source):
    with origin() as (upstream, hits):
        with gateway(source, upstream) as port:
            assert get(port, "/limited")[0] == 200
            count = len(hits)
            status, headers, _ = get(port, "/limited/second", {"X-Forwarded-For": "198.51.100.1"})
            assert status == 429 and headers["retry-after"] == "1"
            assert len(hits) == count
            assert get(port, "/other")[0] == 200
            time.sleep(1.05)
            assert get(port, "/limited")[0] == 200
        global_rate = replace_once(source, "[vhosts.rate_limit]\nenabled = false", "[vhosts.rate_limit]\nenabled = true")
        global_rate = replace_once(global_rate, "[vhosts.routes.rate_limit]\nenabled = true", "[vhosts.routes.rate_limit]\nenabled = false")
        with gateway(global_rate, upstream) as port:
            assert get(port, "/")[0] == 200
            assert get(port, "/limited")[0] == 429
        # Keep the disabled global policy unchanged; change only the route mode.
        delayed = replace_once(source, 'mode = "nodelay"\nmax_delay_ms = 1200', 'mode = "delay"\nmax_delay_ms = 1200')
        with gateway(delayed, upstream) as port:
            assert get(port, "/limited")[0] == 200
            started = time.monotonic()
            assert get(port, "/limited")[0] == 200
            assert time.monotonic() - started >= 0.5
        trusted = replace_once(global_rate, "trusted_proxies = []", 'trusted_proxies = ["127.0.0.1"]')
        for limit in (1, 15, 16, 17):
            small = replace_once(trusted, "table_max_entries = 65536", f"table_max_entries = {limit}")
            with gateway(small, upstream) as port:
                before = len(hits)
                statuses = [get(port, headers={"X-Forwarded-For": f"192.0.2.{last}"})[0]
                            for last in range(1, 33)]
                # Consecutive last octets visit all 16 overflow shards.
                allowed = min(limit + 16, len(statuses))
                assert statuses == [200] * allowed + [429] * (len(statuses) - allowed), statuses
                assert len(hits) == before + allowed
        expiring = replace_once(trusted, "table_max_entries = 65536", "table_max_entries = 1")
        expiring = replace_once(expiring, "entry_ttl_secs = 300", "entry_ttl_secs = 1")
        with gateway(expiring, upstream) as port:
            before = len(hits)
            a, b = ({"X-Forwarded-For": f"198.51.100.{last}"} for last in (1, 2))
            assert get(port, headers=a)[0] == 200
            assert get(port, headers=b)[0] == 200
            assert get(port, headers=b)[0] == 429
            time.sleep(1.1)
            assert get(port, headers=b)[0] == 200
            assert get(port, headers=a)[0] == 200
            assert get(port, headers=a)[0] == 429
            assert len(hits) == before + 4
    print("admission: rate rejection/refill, scopes, delay, spoof resistance, exact table cap and expiry: ok")


def concurrency(source):
    for timeout in (0, 150):
        variant = replace_once(source, "max_queue = 0\nqueue_timeout_ms = 0", f"max_queue = 1\nqueue_timeout_ms = {timeout}")
        with held_origin() as (upstream, entered, release), gateway(variant, upstream) as port:
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(get, port, "/hold")
                try:
                    assert entered.wait(3)
                    status, headers, _ = get(port)
                    assert status == 503 and headers["retry-after"] == "1"
                finally:
                    release.set()
                assert first.result(timeout=5)[0] == 200
            assert get(port)[0] == 200
    queued = replace_once(source, "max_queue = 0\nqueue_timeout_ms = 0", "max_queue = 1\nqueue_timeout_ms = 2000")
    with held_origin() as (upstream, entered, release), gateway(queued, upstream) as port:
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(get, port, "/hold")
            assert entered.wait(3)
            timer = threading.Timer(0.2, release.set)
            timer.start()
            try:
                assert get(port)[0] == 200
            finally:
                release.set()
                timer.cancel()
                timer.join(timeout=3)
            assert first.result(timeout=5)[0] == 200
    print("admission: active rejection, bounded queue timeout, queued success and release recovery: ok")


def tunnels(source):
    source = replace_once(source, 'path_prefix = "/limited"', 'path_prefix = "/socket/"')
    source = replace_once(source, "[vhosts.routes.rate_limit]\nenabled = true", "[vhosts.routes.rate_limit]\nenabled = false")
    source = replace_once(source, '[vhosts.routes.proxy]', '[vhosts.routes.proxy]\nwebsocket = true')
    handshake = websocket_request("/socket/echo").replace(b"app.example.test", b"api.example.test")
    for scope in ("vhosts", "vhosts.routes"):
        other = "vhosts.routes" if scope == "vhosts" else "vhosts"
        variant = replace_once(source, f"[{other}.concurrency]\nenabled = true",
                               f"[{other}.concurrency]\nenabled = false")
        with held_origin(websocket=True) as (upstream, entered, _), gateway(variant, upstream) as port:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as active:
                active.sendall(handshake)
                assert head(active).startswith(b"HTTP/1.1 101 ")
                entered.clear()
                with socket.create_connection(("127.0.0.1", port), timeout=3) as second:
                    second.sendall(handshake)
                    rejection = head(second)
                    assert rejection.startswith(b"HTTP/1.1 503 "), (scope, rejection)
                    assert b"retry-after: 1" in rejection.lower()
                    assert not entered.is_set()
                active.sendall(FRAME)
                assert exact(active, 6) == b"\x81\x04pong"
            deadline = time.monotonic() + 3
            while True:
                with socket.create_connection(("127.0.0.1", port), timeout=3) as next_client:
                    next_client.sendall(handshake)
                    status = head(next_client)
                    if status.startswith(b"HTTP/1.1 101 "):
                        next_client.sendall(FRAME)
                        assert exact(next_client, 6) == b"\x81\x04pong"
                        break
                    assert status.startswith(b"HTTP/1.1 503 ") and time.monotonic() < deadline
                    time.sleep(0.02)
    print("admission: vhost and route limits retained through WebSocket relay and released on close: ok")


def main():
    source = EXAMPLE.read_text()
    rates(source)
    concurrency(source)
    tunnels(source)


if __name__ == "__main__":
    main()
