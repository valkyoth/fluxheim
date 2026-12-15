#!/usr/bin/env python3
"""Actual Fluxheim HTTP against a bounded loopback FastCGI protocol fixture.

This captures wire behavior; it is not PHP interpreter/application qualification.
"""
from contextlib import contextmanager
import json
import os
import socket
import socketserver
import struct
import threading
import time

from smoke_geoip_examples import replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_php_examples import EXTERNAL, gateway, port, prepare, request


def exactly(stream, length):
    data = bytearray()
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise EOFError("truncated fixture input")
        data.extend(chunk)
    return bytes(data)


def parameters(data):
    offset, result = 0, {}
    while offset < len(data):
        lengths = []
        for _ in range(2):
            if offset >= len(data):
                raise ValueError("missing length")
            width = 4 if data[offset] & 128 else 1
            if offset + width > len(data):
                raise ValueError("truncated length")
            lengths.append(int.from_bytes(data[offset:offset + width], "big") & 0x7fffffff)
            offset += width
        name, value = lengths
        if offset + name + value > len(data):
            raise ValueError("truncated parameter")
        key = data[offset:offset + name].decode("utf-8")
        result[key] = data[offset + name:offset + name + value].decode("utf-8")
        offset += name + value
    return result


@contextmanager
def backend(status=200, delay=0, stderr=b"", unix_path=None, drip=False):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.server.connections.append(True)
            self.request.settimeout(5)
            try:
                while True:
                    params, body = bytearray(), bytearray()
                    keepalive, begun = False, False
                    for _ in range(128):
                        version, kind, identity, size, padding, _ = struct.unpack(
                            "!BBHHBB", exactly(self.request, 8))
                        if version != 1 or identity == 0:
                            raise ValueError("unexpected FastCGI framing")
                        data = exactly(self.request, size)
                        exactly(self.request, padding)
                        if kind == 1:
                            begun = True
                            keepalive = len(data) >= 3 and bool(data[2] & 1)
                        elif kind == 4:
                            params.extend(data)
                        elif kind == 5:
                            body.extend(data)
                            if not size and begun:
                                break
                        if len(params) > 16384 or len(body) > 16384:
                            raise ValueError("fixture input bound")
                    else:
                        raise ValueError("fixture record bound")
                    self.server.seen.append((parameters(params), bytes(body)))
                    if self.server.stop.wait(delay):
                        return
                    payload = json.dumps({"received": len(body)}).encode()
                    output = (f"Status: {status}\r\nContent-Type: application/json\r\n\r\n".encode()
                              + payload)
                    if drip:
                        for _ in range(8):
                            if self.server.stop.wait(0.25):
                                return
                            self.request.sendall(struct.pack("!BBHHBB", 1, 6, identity, 1, 0, 0) + output[:1])
                            output = output[1:]
                    for kind, data in ((7, stderr), (6, output), (6, b""), (3, bytes(8))):
                        self.request.sendall(struct.pack("!BBHHBB", 1, kind, identity, len(data), 0, 0) + data)
                    if not keepalive:
                        self.request.shutdown(socket.SHUT_WR)
                        drained = 0
                        while data := self.request.recv(4096):
                            drained += len(data)
                            if drained > 65536:
                                raise ValueError("trailing input bound")
                        return
            except (EOFError, ConnectionError, TimeoutError):
                return
            except Exception as error:
                self.server.errors.append(error)

    base = socketserver.ThreadingUnixStreamServer if unix_path else socketserver.ThreadingTCPServer

    class Server(base):
        daemon_threads = False

    server = Server(str(unix_path) if unix_path else ("127.0.0.1", 0), Handler)
    server.seen, server.errors, server.connections, server.stop = [], [], [], threading.Event()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server
    finally:
        server.stop.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=6)
        assert not thread.is_alive() and not server.errors, server.errors


def php_fields(source, text):
    return replace_once(source, "[vhosts.php]\n", "[vhosts.php]\n" + text + "\n")


def deadline_checks(root, listen):
    for unix_path in ([None, root / "fpm.sock"] if os.name == "posix" else [None]):
        with backend(unix_path=unix_path, drip=True) as fpm:
            if unix_path:
                source = prepare(EXTERNAL.read_text(), listen, 9000)
                source = replace_once(source, 'tcp = "127.0.0.1:9000"', 'socket = "fpm.sock"')
            else:
                source = prepare(EXTERNAL.read_text(), listen, fpm.server_address[1])
            source = replace_once(source, "request_timeout_secs = 10", "request_timeout_secs = 1")
            with gateway(root, source, listen):
                started = time.monotonic()
                assert request(listen)[0] == 502
                assert 0.9 <= time.monotonic() - started < 1.9
                assert len(fpm.seen) == 1
    with backend(503, delay=0.55) as first, backend(delay=0.85) as second:
        source = prepare(EXTERNAL.read_text(), listen, first.server_address[1])
        source = replace_once(source, f'tcp = "127.0.0.1:{first.server_address[1]}"',
                              f'tcp_upstreams = ["127.0.0.1:{first.server_address[1]}", '
                              f'"127.0.0.1:{second.server_address[1]}"]\nretry_statuses = [503]')
        source = replace_once(source, "request_timeout_secs = 10", "request_timeout_secs = 1")
        with gateway(root, source, listen):
            started = time.monotonic()
            status = request(listen)[0]
            elapsed = time.monotonic() - started
            assert status == 502 and 0.9 <= elapsed < 1.4, (status, elapsed)
            assert len(first.seen) == len(second.seen) == 1
    # A shorter retry budget must not shorten the original request.
    with backend(delay=1.15) as fpm:
        source = prepare(EXTERNAL.read_text(), listen, fpm.server_address[1])
        source = replace_once(source, 'mode = "external"', 'mode = "external"\nretry_timeout_secs = 1')
        with gateway(root, source, listen):
            assert request(listen)[0] == 200 and len(fpm.seen) == 1
    print("PHP wire: total attempts, drip-fed response, original vs retry deadline: ok")


def main():
    if not __debug__:
        raise SystemExit("smoke requires assertions")
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        (root / "public").mkdir()
        (root / "public/index.php").write_text("<?php // protocol fixture only\n")
        listen = port()
        deadline_checks(root, listen)
        with backend() as fpm:
            source = prepare(EXTERNAL.read_text(), listen, fpm.server_address[1])
            for spool in (False, True):
                extra = ""
                if spool:
                    extra = ('request_body_spool_threshold_bytes = "32B"\n'
                             'request_body_spool_dir = "spool"')
                for forward in (False, True):
                    for headers in (False, True):
                        fields = (extra + f"\npass_request_body = {str(forward).lower()}"
                                  f"\npass_request_headers = {str(headers).lower()}")
                        with gateway(root, php_fields(source, fields), listen):
                            for data in (b"", b"x" * 32, b"x" * 128):
                                expected = data if forward else b""
                                assert request(listen, method="POST", body=data,
                                               headers={"X-Test": "yes"})[0] == 200
                                params, body = fpm.seen[-1]
                                assert params["CONTENT_LENGTH"] == str(len(expected))
                                assert body == expected and params["REQUEST_METHOD"] == "POST"
                                assert "HTTP_CONTENT_LENGTH" not in params
                                assert ("HTTP_X_TEST" in params) == headers
                                assert not (root / "spool").exists() or not list((root / "spool").iterdir())
            keepalive = replace_once(source, 'mode = "external"', 'mode = "external"\nkeepalive = true')
            connections_before = len(fpm.connections)
            with gateway(root, keepalive, listen):
                for _ in range(3):
                    assert request(listen)[0] == 200
                assert len(fpm.connections) == connections_before + 1
        print("PHP wire: memory/spooled replay, suppressed input and CGI length and keepalive: ok")

        with backend(503, delay=0.25) as first, backend(200, delay=1.3) as second:
            source = prepare(EXTERNAL.read_text(), listen, first.server_address[1])
            source = replace_once(source, f'tcp = "127.0.0.1:{first.server_address[1]}"',
                                  f'tcp_upstreams = ["127.0.0.1:{first.server_address[1]}", '
                                  f'"127.0.0.1:{second.server_address[1]}"]\n'
                                  'max_retries = 0\nretry_timeout_secs = 1\nretry_statuses = [503]')
            with gateway(root, source, listen):
                started = time.monotonic()
                status = request(listen)[0]
                elapsed = time.monotonic() - started
                assert status == 502 and 0.9 <= elapsed < 1.45, (status, elapsed)
                assert len(first.seen) == len(second.seen) == 1
            for count, forward in enumerate(("true", "false"), start=2):
                with gateway(root, php_fields(source, f"pass_request_body = {forward}"), listen):
                    assert request(listen, method="POST", body=b"no-replay")[0] == 503
                    assert len(first.seen) == count and len(second.seen) == 1
                    assert first.seen[-1][1] == (b"no-replay" if forward == "true" else b"")
        print("PHP wire: automatic multi-endpoint retry, in-flight retry deadline, POST no-retry: ok")

        with backend(stderr=b"fixture-fatal") as fpm:
            source = prepare(EXTERNAL.read_text(), listen, fpm.server_address[1])
            with gateway(root, php_fields(source, 'stderr_failure_patterns = ["fixture-fatal"]'), listen):
                assert request(listen)[0] == 502
        print("PHP wire: configured STDERR failure pattern rejects response: ok")


if __name__ == "__main__":
    main()
