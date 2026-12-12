#!/usr/bin/env python3
"""Use grpcio-tools' generated unary client and server through the real TLS listener."""

from concurrent import futures
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

import grpc

from smoke_geoip_examples import replace_once

ROOT = Path(__file__).resolve().parents[1]
messages, services = grpc.protos_and_services("grpc_greeter.proto")
METADATA = (("trace-bin", b"\x00\xff"), ("trace-bin", b"\x01\x00"))


class Greeter(services.GreeterServicer):
    def Hello(self, request, context):
        context.set_trailing_metadata(METADATA)
        if request.text == "denied":
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "permission denied")
        return messages.Greeting(text="hello " + request.text)


def exercise(root, origin):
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
        finally:
            if gateway.poll() is None:
                gateway.terminate()
            try:
                gateway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway.kill()


def main():
    parent = ROOT / "target"
    with tempfile.TemporaryDirectory(dir=parent) as directory, futures.ThreadPoolExecutor(2) as pool:
        server = grpc.server(pool)
        services.add_GreeterServicer_to_server(Greeter(), server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            exercise(Path(directory), port)
        finally:
            server.stop(0).wait(timeout=5)
    print("Generated gRPC unary success, denial and duplicate binary trailers passed")


if __name__ == "__main__":
    main()
