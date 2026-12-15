#!/usr/bin/env python3
"""Compare loopback FastCGI activity with the real PHP metrics and log stream."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import time

from smoke_geoip_examples import replace_once
from smoke_log_file_rotation import fixture_parent, private_fixture
from smoke_metrics_examples import request as scrape, server
from smoke_php_examples import EXTERNAL, port, prepare, request
from smoke_php_transport import backend, php_fields

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/debug/fluxheim"
CANARY = "fixture-diagnostic-content"
DIAGNOSTIC = b"PHP Warning: " + CANARY.encode() + b"\r\n\x1b\x00\xff fixture-fatal"


def source(listen, metrics, fpm, level="info"):
    config = prepare(EXTERNAL.read_text(), listen, fpm.server_address[1])
    return config + f'''
[logging]
level = "{level}"
format = "json"
[metrics]
enabled = true
listen = "127.0.0.1:{metrics}"
'''


def capture(metrics):
    status, _, text = scrape(metrics)
    assert status == 200 and CANARY.encode() not in text
    return [line for line in text.decode().splitlines() if line.startswith("fluxheim_php_")]


def count(lines, family, **labels):
    return sum(float(line.rsplit(" ", 1)[1]) for line in lines
               if line.startswith("fluxheim_php_" + family + "{")
               and all(f'{key}="{value}"' in line for key, value in labels.items()))


def records(root):
    data = b"\n".join((root / name).read_bytes() for name in ("stderr.log", "stdout.log"))
    assert CANARY.encode() not in data and b"fixture-fatal" not in data
    return [json.loads(line) for line in data.splitlines() if b"fluxheim::php_fpm::stderr" in line]


def wait_for_summaries(root, expected):
    # Process termination on Windows does not flush async logging workers.
    end = time.monotonic() + 5
    while True:
        complete = sum(line.endswith(b"\n") and b"fluxheim::php_fpm::stderr" in line
                       for name in ("stderr.log", "stdout.log")
                       for line in (root / name).read_bytes().splitlines(keepends=True))
        if complete >= expected:
            return
        if time.monotonic() >= end:
            raise AssertionError("PHP summaries did not reach the log")
        time.sleep(0.02)


def pooled(root, listen, metrics):
    with backend(stderr=DIAGNOSTIC) as fpm:
        recipe = php_fields(source(listen, metrics, fpm), 'stderr_max_bytes = "16B"')
        recipe = replace_once(recipe, 'mode = "external"',
                              'mode = "external"\nkeepalive = true\nidle_timeout_secs = 1')
        with server(BINARY, root, recipe, metrics):
            for _ in range(2):
                assert request(listen)[0] == 200
            assert len(fpm.connections) == 1
            time.sleep(1.1)
            assert request(listen)[0] == 200
            assert len(fpm.connections) == 2 and len(fpm.seen) == 3
            lines = capture(metrics)
            observed = {event: count(lines, "fpm_pool_events_total", event=event)
                        for event in ("connect", "reuse", "drop_stale", "return")}
            assert count(lines, "requests_total") == 3
            assert observed == {"connect": 2, "reuse": 1, "drop_stale": 1, "return": 3}, (
                observed, count(lines, "stderr_events_total"), len(records(root)))
            assert count(lines, "fpm_pool_idle_connections") == 1
            assert count(lines, "stderr_events_total", state="truncated") == 3
            assert count(lines, "stderr_events_total") == 3
            wait_for_summaries(root, 3)
        entries = records(root)
        assert len(entries) == 3 and all(item["level"] == "WARN" for item in entries)
        assert all("truncated" in item["message"] for item in entries)


def retry(root, listen, metrics):
    for status, reason in [(503, "status"), (200, "invalid_response"), (None, "connection_error")]:
        with backend(status or 200, stderr=DIAGNOSTIC) as first, backend() as other:
            recipe = source(listen, metrics, first)
            if status == 200:
                recipe = php_fields(recipe, 'stderr_failure_patterns = ["fixture-fatal"]')
            start = first.server_address[1] if status else port()
            recipe = replace_once(recipe, f'tcp = "127.0.0.1:{first.server_address[1]}"',
                                  f'tcp_upstreams = ["127.0.0.1:{start}", "127.0.0.1:{other.server_address[1]}"]\n'
                                  'keepalive = true\nretry_statuses = [503]\nretry_invalid_response = true')
            with server(BINARY, root, recipe, metrics):
                assert request(listen)[0] == 200
                assert len(other.seen) == 1 and len(first.seen) == int(status is not None)
                lines = capture(metrics)
                assert count(lines, "requests_total") == 1
                assert count(lines, "fpm_retries_total", reason=reason) == 1, (reason, count(lines, "fpm_retries_total"))
                assert count(lines, "fpm_retries_total") == 1
                assert count(lines, "stderr_events_total") == int(status is not None)
                if status is None:
                    assert count(lines, "fpm_pool_events_total", event="connect_error") == 1
                else:
                    wait_for_summaries(root, 1)
            assert len(records(root)) == int(status is not None)


def abandoned(root, listen, metrics):
    # The retry budget, not the longer FastCGI I/O timeout, cancels attempt two.
    with backend(503, delay=0.1) as first, backend(delay=3) as other:
        recipe = replace_once(source(listen, metrics, first), f'tcp = "127.0.0.1:{first.server_address[1]}"',
                              f'tcp_upstreams = ["127.0.0.1:{first.server_address[1]}", "127.0.0.1:{other.server_address[1]}"]\n'
                              'keepalive = true\nretry_statuses = [503]\nretry_timeout_secs = 1')
        with server(BINARY, root, recipe, metrics):
            assert request(listen)[0] == 502 and len(other.seen) == 1
            lines = capture(metrics)
            assert count(lines, "fpm_retries_total", reason="status") == 1
            assert count(lines, "fpm_pool_events_total", event="abandoned") == 1
            assert count(lines, "fpm_pool_events_total", event="exchange_error") == 0
            assert count(lines, "requests_total") == 1
            assert count(lines, "fpm_pool_idle_connections") == 1


def levels(root, listen, metrics):
    with backend(stderr=DIAGNOSTIC) as fpm:
        for level, threshold, enabled in (("debug", "debug", True), ("info", "info", True),
                                          ("error", "warn", True), ("debug", "warn", True),
                                          ("warn", "info", False)):
            settings = (f'stderr_log = {str(enabled).lower()}\nstderr_log_level = "{level}"\n'
                        'stderr_max_bytes = "16B"\nstderr_failure_patterns = ["fixture-fatal"]')
            recipe = php_fields(source(listen, metrics, fpm, threshold), settings)
            visible = enabled and not (level == "debug" and threshold == "warn")
            with server(BINARY, root, recipe, metrics):
                # The failure marker is after byte 16. Filtering and truncation
                # cannot change whether that response is accepted.
                assert request(listen)[0] == 502
                assert count(capture(metrics), "stderr_events_total") == int(enabled)
                if visible:
                    wait_for_summaries(root, 1)
            entries = records(root)
            if visible:
                assert len(entries) == 1 and entries[0]["level"] == level.upper()
                assert entries[0]["message"] == "PHP FastCGI STDERR: class=warning bytes=16 state=truncated"
            else:
                assert not entries


def quiet_or_failed_sink(root, listen, *, privacy):
    with backend(stderr=DIAGNOSTIC) as fpm:
        recipe = php_fields(prepare(EXTERNAL.read_text(), listen, fpm.server_address[1]),
                            'stderr_failure_patterns = ["fixture-fatal"]')
        config = root / "fluxheim.toml"
        config.write_text(recipe)
        env = {k: v for k, v in os.environ.items() if k.casefold() not in ("rust_log", "fluxheim_config")}
        dest = root / "stderr.log" if privacy else Path("/dev/full")
        with dest.open("wb") as err, (root / "stdout.log").open("wb") as out:
            process = subprocess.Popen([str(BINARY), "--config", str(config)], stdout=out,
                                       stderr=err, cwd=root, env=env)
            try:
                end = time.monotonic() + 15
                while True:
                    assert process.poll() is None, "PHP diagnostics fixture exited early"
                    try:
                        with socket.create_connection(("127.0.0.1", listen), timeout=0.5):
                            break
                    except OSError:
                        if time.monotonic() >= end:
                            raise AssertionError("gateway did not listen") from None
                        time.sleep(0.05)
                for _ in range(8):
                    assert request(listen)[0] == 502
                assert len(fpm.seen) == 8
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        if privacy:
            assert not records(root)


def main():
    if not __debug__:
        raise SystemExit("smoke requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("--privacy", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    with private_fixture(fixture_parent(False)) as root:
        (root / "public").mkdir()
        (root / "public/index.php").write_text("<?php // protocol fixture only\n")
        listen, metrics = port(), port()
        while metrics == listen:
            metrics = port()
        if args.privacy or Path("/dev/full").is_char_device():
            quiet_or_failed_sink(root, listen, privacy=args.privacy)
            if args.privacy:
                print("PHP diagnostics: privacy silence and independent rejection: ok")
                return
        levels(root, listen, metrics)
        abandoned(root, listen, metrics)
        retry(root, listen, metrics)
        pooled(root, listen, metrics)
        print("PHP diagnostics: filters, rejection, retry, cancellation, reuse, pruning and bounded STDERR: ok")


if __name__ == "__main__":
    main()
