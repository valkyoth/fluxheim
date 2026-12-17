#!/usr/bin/env python3
"""Exercise all four generated RPC shapes through the real TLS listener."""

import argparse
from concurrent import futures
from pathlib import Path
import shutil
import socket
import subprocess
import threading

import grpc

from smoke_geoip_examples import replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture, request, wait_for

ROOT = Path(__file__).resolve().parents[1]
messages, services = grpc.protos_and_services("grpc_greeter.proto")
METADATA = (("trace-bin", b"\x00\xff"), ("trace-bin", b"\x01\x00"))


class Greeter(services.GreeterServicer):
    def __init__(self):
        self.next_reply = threading.Event()
        self.got_first = threading.Event()
        self.cancelled = threading.Event()

    def Hello(self, request, context):
        context.set_trailing_metadata(METADATA)
        if request.text == "denied":
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "permission denied")
        return messages.Greeting(text="hello " + request.text)

    def Watch(self, request, context):
        context.set_trailing_metadata(METADATA)
        if request.text == "cancel":
            context.add_callback(self.cancelled.set)
            yield request
            self.cancelled.wait(8)
            return
        yield request
        if not self.next_reply.wait(4):
            context.abort(grpc.StatusCode.DEADLINE_EXCEEDED, "first reply was buffered")
        yield messages.Greeting(text="second")

    def Collect(self, requests, context):
        first = next(requests)
        self.got_first.set()
        return messages.Greeting(text=first.text + "".join(r.text for r in requests))

    def Chat(self, requests, context):
        context.set_trailing_metadata(METADATA)
        for request in requests:
            if request.text == "denied":
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "permission denied")
            yield request


def streaming(stub, service):
    first = messages.Greeting(text="first")
    second = messages.Greeting(text="second")
    watch = stub.Watch(first, timeout=8)
    assert next(watch) == first
    try:
        stub.Hello(first, timeout=2)
    except grpc.RpcError as error:
        assert error.code() == grpc.StatusCode.UNAVAILABLE, error
    else:
        raise AssertionError("an open server stream released admission early")
    service.next_reply.set()
    assert list(watch) == [second]
    assert tuple(watch.trailing_metadata()) == METADATA

    def requests(gate):
        yield first
        if gate.wait(4):
            yield second

    reply = stub.Collect(requests(service.got_first), timeout=8)
    assert reply.text == "firstsecond", "first request was buffered"
    gate = threading.Event()
    chat = stub.Chat(requests(gate), timeout=8)
    assert next(chat) == first
    gate.set()
    assert list(chat) == [second]
    assert tuple(chat.trailing_metadata()) == METADATA

    chat = stub.Chat(iter([first, messages.Greeting(text="denied")]), timeout=5)
    assert next(chat) == first
    try:
        next(chat)
    except grpc.RpcError as error:
        assert error.code() == grpc.StatusCode.PERMISSION_DENIED, error
        assert tuple(error.trailing_metadata()) == METADATA
    else:
        raise AssertionError("streaming denial did not terminate RPC")

    watch = stub.Watch(messages.Greeting(text="cancel"), timeout=10)
    assert next(watch).text == "cancel"
    assert watch.cancel()
    assert service.cancelled.wait(3), "origin did not see cancellation"
    assert stub.Hello(first, timeout=5).text == "hello first"


def exercise(root, origin, service, *, process_limit=False, metrics=False):
    with socket.socket() as public, socket.socket() as secure:
        public.bind(("127.0.0.1", 0))
        secure.bind(("127.0.0.1", 0))
        port = secure.getsockname()[1]
        source = (ROOT / "examples/proxy/grpc.toml").read_text()
        source = replace_once(source, 'listen = ["127.0.0.1:8080"]',
                              f'listen = ["127.0.0.1:{public.getsockname()[1]}"]\n'
                              f'tls_listen = ["127.0.0.1:{port}"]')
    source = replace_once(source, "127.0.0.1:9001", f"127.0.0.1:{origin}")
    source = replace_once(source, "app.example.test", "localhost")
    if metrics:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            metrics_port = reservation.getsockname()[1]
        source += f'\n[metrics]\nenabled = true\nlisten = "127.0.0.1:{metrics_port}"\n'
    if process_limit:
        source = replace_once(source, "[server.process]", "[server.process]\nmax_grpc_streams = 1")
    else:
        source += """
[vhosts.routes.concurrency]
enabled = true
max_in_flight = 1
queue_timeout_ms = 0
status = 503
"""
    config = root / "fluxheim.toml"
    config.write_text(source + """
[tls]
enabled = true
backend = "rustls"
alpn = "http1-and-http2"
[[tls.certificates]]
cert_path = "cert.pem"
key_path = "key.pem"
""")
    for kind in ("cert", "key"):
        dest = root / f"{kind}.pem"
        shutil.copyfile(ROOT / f"tests/fixtures/tls/localhost-{kind}.pem", dest)
        dest.chmod(0o600)
    creds = grpc.ssl_channel_credentials((root / "cert.pem").read_bytes())
    command = [str(ROOT / "target/debug/fluxheim"), "--config", str(config)]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL) as gateway:
        try:
            with grpc.secure_channel(f"127.0.0.1:{port}", creds, options=(
                    ("grpc.ssl_target_name_override", "localhost"),
                    ("grpc.enable_http_proxy", 0))) as channel:
                grpc.channel_ready_future(channel).result(timeout=10)
                stub = services.GreeterStub(channel)
                reply, call = stub.Hello.with_call(messages.Greeting(text="world"), timeout=5)
                assert reply.text == "hello world" and call.code() == grpc.StatusCode.OK
                assert tuple(call.trailing_metadata()) == METADATA
                try:
                    stub.Hello(messages.Greeting(text="denied"), timeout=5)
                except grpc.RpcError as error:
                    assert error.code() == grpc.StatusCode.PERMISSION_DENIED, error
                    assert error.details() == "permission denied"
                    # A trailers-only reply also carries the gateway's response-policy headers.
                    assert tuple(item for item in error.trailing_metadata() if item.key == "trace-bin") == METADATA
                else:
                    raise AssertionError("denied RPC unexpectedly succeeded")
                streaming(stub, service)
                if metrics:
                    def complete():
                        status, data = request(metrics_port, "/metrics")
                        assert status == 200
                        # The unary denial is trailers-only; the duplex denial follows DATA.
                        lines = data.splitlines()
                        return (b'fluxheim_grpc_calls_active{mode="streaming",vhost="app"} 0' in lines
                                and b'fluxheim_grpc_calls_total{mode="streaming",status="7",vhost="app"} 2' in lines
                                and b'fluxheim_grpc_calls_total{mode="streaming",status="0",vhost="app"} 5' in lines)
                    wait_for(complete)
        finally:
            if gateway.poll() is None:
                gateway.terminate()
            try:
                gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metrics", action="store_true", help="also check a metrics-enabled build")
    args = parser.parse_args()
    with private_fixture(fixture_parent(False)) as directory, futures.ThreadPoolExecutor(2) as pool:
        server = grpc.server(pool)
        service = Greeter()
        services.add_GreeterServicer_to_server(service, server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            exercise(Path(directory), port, service, metrics=args.metrics)
            for event in (service.next_reply, service.got_first, service.cancelled):
                event.clear()
            exercise(Path(directory), port, service, process_limit=True, metrics=args.metrics)
        finally:
            server.stop(0).wait(timeout=5)
    print("Generated gRPC unary, server/client streaming, duplex, cancellation and trailers passed")


if __name__ == "__main__":
    main()
