#!/usr/bin/env python3
"""Prove the shipped Prometheus rules over a real five-minute sink failure and restart."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import time

from collector_files import open_runtime_file
from collector_lifecycle import verify_sink
from collector_stack import ASSETS, Stack, api, http, poll, write
from smoke_collectors import metric, query


def configure(root):
    for name in ("alerts.yml", "alert-receiver.py"):
        write(root, name, (ASSETS / name).read_text())
    write(root, "prometheus.json", {
        "global": {"scrape_interval": "2s", "evaluation_interval": "2s"},
        "rule_files": ["/etc/alerts.yml"],
        "alerting": {"alertmanagers": [{"api_version": "v2",
            "static_configs": [{"targets": ["127.0.0.1:8081"]}]}]},
        "scrape_configs": [{"job_name": "fluxheim",
                            "static_configs": [{"targets": ["127.0.0.1:9091"]}]}],
    })
    write(root, "fluxheim.toml", '''[server]
listen = ["0.0.0.0:8088"]
[server.process]
threads = 1
pid_file = "/fixture/fluxheim.pid"
upgrade_sock = "/fixture/upgrade.sock"
certificate_reload_sock = "/fixture/reload.sock"
grace_period_seconds = 1
graceful_shutdown_timeout_seconds = 3
[logging]
format = "json"
[logging.access]
enabled = true
[logging.file]
enabled = true
path = "/fixture/logs/events.log"
[metrics]
enabled = true
listen = "127.0.0.1:9091"
[proxy]
upstreams = ["127.0.0.1:8081"]
''')


def serve(stack):
    status, body = http(stack.ports[8088])
    assert status == 200 and body == b"ok"
    return None, None, {"status": status}


def active(stack):
    alerts = api(stack.ports[9090], "/api/v1/alerts")["data"]["alerts"]
    return {a["labels"]["alertname"]: a["activeAt"] for a in alerts
            if a["state"] == "firing" and a["labels"].get("lane") == "ordinary"}


def healthy(stack):
    return len(query(stack, 'fluxheim_log_dispatch_state{job="fluxheim",state="alive"} == 1')) == 4


def verify(stack):
    recent = "FluxheimLogSinkFailure"
    sustained = "FluxheimLogWorkerUnavailable"
    poll(lambda: http(stack.ports[9090], "/-/ready")[0] == 200, "Prometheus startup")
    poll(lambda: healthy(stack) and serve(stack), "all logging lanes alive")
    poll(lambda: query(stack, 'count_over_time(fluxheim_log_dispatch_events_total{lane="ordinary",outcome="sink_errors"}[1m]) >= 2'),
         "healthy counter baseline")
    assert not active(stack)
    verify_sink(stack, serve, metric, job="fluxheim")
    started = time.monotonic()
    poll(lambda: recent in active(stack), "recent error alert", seconds=30)
    print("alerts: recent failure firing, waiting for persistent state", flush=True)
    poll(lambda: sustained in active(stack), "persistent failure alert", seconds=150)
    firing = active(stack)[sustained]
    poll(lambda: {recent, sustained} == set(json.loads(http(stack.ports[8081], "/received")[1])),
         "both alerts delivered to the isolated receiver", seconds=35)
    print("alerts: both notifications delivered, checking uninterrupted worker alert", flush=True)
    while time.monotonic() - started < 310:
        assert active(stack).get(sustained) == firing, "worker alert resolved or restarted"
        time.sleep(5)
    alerts = active(stack)
    assert alerts.get(sustained) == firing and recent not in alerts
    serve(stack)
    with open_runtime_file(stack.data / "logs/events.log") as log:
        length = os.fstat(log.fileno()).st_size
    stack.stop("fluxheim")
    stack.restart("fluxheim")
    poll(lambda: serve(stack) and healthy(stack) and not active(stack), "real worker recovery", seconds=45)
    with open_runtime_file(stack.data / "logs/events.log") as log:
        assert os.fstat(log.fileno()).st_size > length, "restart did not resume log output"
    print("alerts: terminal failure outlived recent errors; restart restored logging and cleared alert")


def main():
    if not __debug__:
        raise SystemExit("log-alert qualification requires Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", choices=("podman", "docker"), default="podman")
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="fh-log-alerts-", dir="/tmp") as directory:
        root = Path(directory) / "control"
        root.mkdir()
        stack = Stack(args.runtime, root)
        (stack.data / "logs").mkdir(parents=True)
        configure(root)
        image = stack.candidate(args.image)
        try:
            stack.backend("origin", ["python", "/fixture/alert-receiver.py"],
                          stack.mount("alert-receiver.py", "/fixture/alert-receiver.py"),
                          owner=True, ports=(8081, 8088, 9090))
            stack.backend("prometheus", ["--config.file=/etc/prometheus.json", "--storage.tsdb.path=/prometheus"],
                          stack.mount("prometheus.json") + stack.mount("alerts.yml"))
            mounts = ["--tmpfs", "/fixture:rw,nosuid,nodev,noexec,mode=0755,size=1m"]
            mounts += stack.mount("fluxheim.toml", "/fixture/fluxheim.toml")
            mounts += stack.runtime_mount("logs", writable=True)
            stack.start("fluxheim", image, ["--config", "/fixture/fluxheim.toml"], mounts, owner=True)
            verify(stack)
        finally:
            stack.close()


if __name__ == "__main__":
    main()
