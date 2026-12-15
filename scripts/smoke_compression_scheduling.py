#!/usr/bin/env python3
"""Check executor progress under a bounded loopback compression workload."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import random
import socket
import threading
import time

from smoke_compression_examples import EXAMPLE, gateway, origin, replace_once

DATA = random.Random(159).randbytes(32 * 1024).hex().encode("ascii")
CACHE = """
[vhosts.cache]
enabled = true
local_static = true
status_header = "x-cache"
content_types = ["text/plain"]
extensions = ["txt"]
[vhosts.cache.memory]
enabled = true
"""


def policy():
    source = replace_once(EXAMPLE.read_text(), "brotli = false", "brotli = true")
    source = replace_once(source, "brotli_quality = 4", "brotli_quality = 11")
    return replace_once(source, "[vhosts.web]", CACHE + "[vhosts.web]")


def fetch(port, path, coding, sent=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET", path, headers={"Host": "compress.example.test",
                                                "Accept-Encoding": coding})
        if sent is not None:
            sent.set()
        response = connection.getresponse()
        data = response.read(len(DATA) + 1)
        assert len(data) <= len(DATA)
        return response.status, response.getheader("content-encoding"), response.getheader("x-cache"), data
    finally:
        connection.close()


def progress(pool, port, measure):
    sent = threading.Event()
    start = time.monotonic()
    expensive = pool.submit(fetch, port, "/asset.txt", "br, identity;q=0", sent)
    assert sent.wait(5)
    time.sleep(0.02)
    probe = time.monotonic()
    status, _, _, data = fetch(port, "/small.txt", "identity")
    elapsed = time.monotonic() - probe
    assert status == 200 and data == b"small"
    concurrent = not expensive.done()
    status, encoding, cache, body = expensive.result(timeout=32)
    assert status == 200 and encoding == "br" and 0 < len(body) < len(DATA)
    total = time.monotonic() - start
    print(f"{cache}: small={elapsed:.3f}s expensive={total:.3f}s concurrent={concurrent}", flush=True)
    if not measure and total > 0.15:
        assert concurrent, "unrelated request delayed until after compression"
    return cache, body


def load(pool, port, first, required):
    # Warm cache: all requests share an asset, not a codec job.
    barrier = threading.Barrier(6)
    def worker():
        barrier.wait(timeout=5)
        return fetch(port, "/asset.txt", "br, identity;q=0" if required else "br")

    results = [pool.submit(worker) for _ in range(6)]
    encoded = 0
    for result in results:
        status, coding, _, body = result.result(timeout=32)
        if coding == "br":
            assert status == 200 and body == first
            encoded += 1
        elif required:
            assert status == 406 and not body
        else:
            assert status == 200 and body == DATA
    assert 0 < encoded < len(results), encoded
    print(f"required={required}: encoded={encoded}, overload={len(results) - encoded}")


def abandon(port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        stream.sendall(b"GET /asset.txt HTTP/1.1\r\nHost: compress.example.test\r\n"
                       b"Accept-Encoding: br\r\nConnection: close\r\n\r\n")
        time.sleep(0.02)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    with origin() as upstream, gateway(policy(), upstream, asset=DATA, require_shutdown=not args.measure) as port:
        with ThreadPoolExecutor(max_workers=8) as pool:
            cold, first = progress(pool, port, args.measure)
            warm, second = progress(pool, port, args.measure)
            assert cold == "MISS" and warm == "HIT" and first == second
            if args.measure:
                return
            load(pool, port, first, False)
            load(pool, port, first, True)
            abandon(port)
            assert fetch(port, "/small.txt", "identity")[3] == b"small"
            assert fetch(port, "/asset.txt", "br, identity;q=0")[3] == first
            abandon(port)
    print("compression: progress, bounded overload, disconnect, recovery and stop: ok")


if __name__ == "__main__":
    main()
