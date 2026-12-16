#!/usr/bin/env python3
"""Qualify snapshot guide state transitions with a trusted local Fluxheim executable."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import time
import tomllib

from smoke_admin_examples import CONTROL, EXAMPLE, OBSERVER, request, server
from smoke_log_file_rotation import fixture_parent, private_fixture, records, wait_for
from smoke_logging_examples import replace_once
from smoke_operational_events import port


def cli(binary, root, *args, success=True):
    env = {name: value for name, value in os.environ.items()
           if not name.casefold().startswith("fluxheim_") and name.casefold() != "rust_log"}
    result = subprocess.run([str(binary), *map(str, args)], cwd=root, env=env,
                            capture_output=True, timeout=20, check=False)
    assert (result.returncode == 0) == success, "unexpected snapshot CLI outcome"
    assert CONTROL.encode() not in result.stdout + result.stderr
    assert OBSERVER.encode() not in result.stdout + result.stderr
    return result.stdout.decode()


def stored_id(root):
    value = (root / "snapshots/current").read_text().strip()
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
    return value


def action(admin, route, *, method="POST", expected=200):
    code, _, body = request(admin, "/_fluxheim/" + route, CONTROL, method)
    assert code == expected, f"unexpected snapshot route outcome: {code}, expected {expected}"
    return json.loads(body)


def prepare(root, *, window=120):
    for name, value in (("control-token", CONTROL), ("observer-token", OBSERVER),
                        ("snapshot-integrity.key", "0123456789abcdef0123456789abcdef")):
        (root / name).write_text(value)
        (root / name).chmod(0o600)
    for name, content in (("public", "ready"), ("candidate-public", "candidate"),
                          ("third-public", "third")):
        (root / name).mkdir()
        (root / name / "index.html").write_text(content)
    public, admin = port(), port()
    while public == admin:
        admin = port()
    base = replace_once(EXAMPLE.read_text(), "127.0.0.1:8080", f"127.0.0.1:{public}")
    base = replace_once(base, "127.0.0.1:9090", f"127.0.0.1:{admin}")
    base = replace_once(base, "[admin.self_healing]\nenabled = false", "[admin.self_healing]\nenabled = true")
    base = replace_once(base, "validation_window_secs = 30", f"validation_window_secs = {window}")
    base = replace_once(base, "min_successful_checks = 1", "min_successful_checks = 2")
    base = "include_conf_d = true\n" + base
    (root / "conf.d").mkdir()
    (root / "conf.d/10-process.toml").write_text("[server.process]\ngrace_period_seconds = 2\n")
    (root / "baseline.toml").write_text(base)
    (root / "candidate.toml").write_text(replace_once(base, 'root = "public"', 'root = "candidate-public"'))
    (root / "third.toml").write_text(replace_once(base, 'root = "public"', 'root = "third-public"'))
    return base, public, admin


def store_args(root):
    return ("--store", root / "snapshots", "--integrity-key-file", root / "snapshot-integrity.key")


def publish(binary, root, filename):
    cli(binary, root, "--config", root / filename, "snapshot", *store_args(root), "--message", "guide fixture")
    return stored_id(root)


def access_context_reload(binary):
    with private_fixture(fixture_parent(False)) as root:
        source, public, admin = prepare(root)
        source += '\n[logging.file]\nenabled = true\npath = "access.log"\n'
        candidate = source + (
            "\n[logging.access]\ninclude_context = true\n"
            "log_client_ip = true\nlog_request_path = true\n"
        )
        (root / "context.toml").write_text(candidate)

        def access():
            return [record for record in records(root / "access.log")
                    if record.get("data", {}).get("kind") == "access"]

        with server(binary, root, source, public):
            wait_for(lambda: len(access()) == 1)
            assert "access_context" not in access()[0]
            baseline = action(admin, "snapshot", expected=201)["snapshot"]
            publish(binary, root, "context.toml")
            action(admin, "reload")
            assert request(public, "/index.html?secret=private-query-canary")[2] == b"ready"
            wait_for(lambda: len(access()) == 2)
            assert access()[1]["access_context"] == {
                "vhost": "admin.example.test", "client_ip_family": "ipv4",
                "client_ip": "127.0.0.1", "request_path": "/index.html", "path_pattern": "fallback",
            }
            action(admin, f"rollback?live=true&to={baseline}")
            assert request(public, "/index.html")[2] == b"ready"
            wait_for(lambda: len(access()) == 3)
            assert "access_context" not in access()[2]
            assert "private-query-canary" not in json.dumps(access())
    print("access context: snapshot opt-in and live rollback passed")


def reconcile_restart(binary):
    with private_fixture(fixture_parent(False)) as root:
        source, public, admin = prepare(root)
        candidate = publish(binary, root, "candidate.toml")
        with server(binary, root, source, public):
            status = action(admin, "status", method="GET")
            assert status["snapshot_current"] == candidate
            assert status["runtime_snapshot"] is None and status["runtime_identity"] == "unbound"
            assert status["known_good_snapshot"] is None
            assert action(admin, "operational-status", method="GET")["readiness"] == "recovery_required"
            action(admin, "reload", expected=409)
            assert request(public, "/")[2] == b"ready"
            capture = action(admin, "snapshot", expected=201)
            assert capture["enrolled"]
            baseline = capture["snapshot"]
            candidate = publish(binary, root, "candidate.toml")
            action(admin, "reload")
            assert action(admin, "self-heal/report?health=ok")["action"] == "recorded"
            pending = action(admin, "status", method="GET")["pending_validation"]
            assert not action(admin, "snapshot", expected=201)["enrolled"]
            assert request(public, "/")[2] == b"candidate"
        selected = stored_id(root)
        recovery = root / "snapshots/self-healing.toml"
        before = recovery.read_bytes()
        with server(binary, root, (root / "third.toml").read_text(), public,
                    rejection=b"snapshot recovery identity mismatch"):
            assert recovery.read_bytes() == before and stored_id(root) == selected
        with server(binary, root, (root / "candidate.toml").read_text(), public,
                    expected_body=b"candidate"):
            status = action(admin, "status", method="GET")
            assert status["runtime_snapshot"] == candidate and status["known_good_snapshot"] == baseline
            assert status["pending_validation"] == pending
        (root / "public/index.html").write_text("revised asset")
        with server(binary, root, source, public, expected_body=b"revised asset"):
            status = action(admin, "status", method="GET")
            assert status["snapshot_current"] == selected and status["pending_validation"] is None
            assert status["runtime_snapshot"] == status["known_good_snapshot"] == baseline
            assert action(admin, "operational-status", method="GET")["readiness"] == "ready"
        assert stored_id(root) == selected
    print("snapshot guide: unbound startup, signed enrollment, pending restart and recovery passed")


def run(binary):
    access_context_reload(binary)
    reconcile_restart(binary)
    with private_fixture(fixture_parent(False)) as root:
        source, public, admin = prepare(root, window=3)
        with server(binary, root, source, public):
            baseline = action(admin, "snapshot", expected=201)["snapshot"]
            publish(binary, root, "candidate.toml")
            action(admin, "reload")
            state = tomllib.loads((root / "snapshots/self-healing.toml").read_text())
            expiry = tomllib.loads(state["state_toml"])["pending_validation"]["expires_unix_secs"]
        wait_for(lambda: time.time() >= expiry)
        with server(binary, root, (root / "candidate.toml").read_text(), public,
                    expected_body=(b"candidate", b"ready")):
            # Only data-plane requests: expiry must be driven by the watchdog.
            wait_for(lambda: request(public, "/")[2] == b"ready" and stored_id(root) == baseline)
            def rollback_saved():
                state = tomllib.loads((root / "snapshots/self-healing.toml").read_text())
                recorded = tomllib.loads(state["state_toml"])
                return "pending_validation" not in recorded and recorded["runtime_snapshot"] == baseline

            wait_for(rollback_saved)
    print("snapshot guide: deadline elapsed during shutdown, automatic rollback after restart passed")
    with private_fixture(fixture_parent(False)) as root:
        source, public, admin = prepare(root)
        cli(binary, root, "--config", root / "baseline.toml", "--validate-config")
        impact = cli(binary, root, "--reload-from", root / "baseline.toml", "--config", root / "candidate.toml")
        assert "reload impact: snapshot" in impact
        with server(binary, root, source, public):
            # HTTP captures memory, not edits to the original source file.
            (root / "fluxheim.toml").write_text((root / "candidate.toml").read_text())
            baseline = action(admin, "snapshot", expected=201)["snapshot"]
            captured = tomllib.loads((root / f"snapshots/configs/{baseline}.toml").read_text())
            assert Path(captured["vhosts"][0]["web"]["root"]) == root / "public"
            process = captured["server"]["process"]
            assert process["threads"] == 2 and process["grace_period_seconds"] == 2
            assert Path(process["pid_file"]) == root / "fluxheim.pid"
            assert "include_conf_d" not in captured
            initial = action(admin, "status", method="GET")
            assert initial["snapshot_current"] == baseline
            assert initial["runtime_snapshot"] == initial["known_good_snapshot"] == baseline
            assert initial["runtime_identity"] == "bound"
            candidate = publish(binary, root, "candidate.toml")
            assert request(public, "/")[2] == b"ready"
            action(admin, "reload")
            assert request(public, "/")[2] == b"candidate"
            pending = action(admin, "status", method="GET")["pending_validation"]
            assert pending["previous_snapshot"] == baseline
            assert action(admin, "self-heal/fail")["rollback_target"] == baseline
            assert action(admin, "status", method="GET")["pending_validation"] is None
            assert request(public, "/")[2] == b"ready"

            candidate = publish(binary, root, "candidate.toml")
            action(admin, "reload")
            assert action(admin, "self-heal/report?health=ok")["action"] == "recorded"
            pending = action(admin, "status", method="GET")["pending_validation"]
            generation = action(admin, "operational-status", method="GET")["configuration"]["generation"]
            before = (root / "snapshots/self-healing.toml").read_bytes()
            retry = action(admin, "reload")
            assert retry["unchanged"] and not retry["live_apply"]
            assert pending["previous_snapshot"] == baseline and pending["successful_checks"] == 1
            assert action(admin, "status", method="GET")["pending_validation"] == pending
            third = publish(binary, root, "third.toml")
            assert action(admin, "reload", expected=409)["error"] == "snapshot_validation_pending"
            for rejected in (candidate, third):
                action(admin, f"rollback?live=true&to={rejected}", expected=409)
            status = action(admin, "status", method="GET")
            assert status["snapshot_current"] == third and status["runtime_snapshot"] == candidate
            assert status["known_good_snapshot"] == baseline and status["pending_validation"] == pending
            assert action(admin, "operational-status", method="GET")["configuration"]["generation"] == generation
            assert (root / "snapshots/self-healing.toml").read_bytes() == before
            assert request(public, "/")[2] == b"candidate"
            assert action(admin, "self-heal/fail")["rollback_target"] == baseline
            assert request(public, "/")[2] == b"ready"
            status = action(admin, "status", method="GET")
            assert status["known_good_snapshot"] == baseline and status["pending_validation"] is None

            action(admin, f"rollback?live=true&to={baseline}")
            cli(binary, root, "rollback", *store_args(root), "--to", candidate)
            action(admin, "reload")
            assert action(admin, "self-heal/report?health=ok")["action"] == "recorded"
            assert action(admin, "self-heal/report?health=ok")["action"] == "confirmed"
            assert request(public, "/")[2] == b"candidate"
            assert "authenticated" in cli(binary, root, "snapshots", *store_args(root), "verify", candidate)
            assert "changed: vhosts" in cli(binary, root, "snapshots", *store_args(root), "diff", baseline, candidate)
            assert "healthy: true" in cli(binary, root, "snapshots", *store_args(root), "doctor")
            cli(binary, root, "rollback", *store_args(root), "--to", baseline)
            assert request(public, "/")[2] == b"candidate", "pointer-only rollback changed runtime"

        with server(binary, root, source, public):
            # Source A and selected A take precedence over a stale persisted B.
            assert request(public, "/")[2] == b"ready"
            status = action(admin, "status", method="GET")
            assert status["snapshot_current"] == baseline
            assert status["runtime_snapshot"] == status["known_good_snapshot"] == baseline
            action(admin, f"rollback?live=true&to={baseline}")
            assert action(admin, "status", method="GET")["runtime_snapshot"] == baseline
            assert "generation:" in cli(binary, root, "snapshots", *store_args(root), "show", baseline)
            assert "unverified" in cli(binary, root, "snapshots", "--store", root / "snapshots", "verify", baseline)
            restart = root / "restart.toml"
            restart.write_text(replace_once(source, "threads = 2", "threads = 3"))
            impact = cli(binary, root, "--reload-from", root / "baseline.toml", "--config", restart)
            assert "reload impact: process-upgrade" in impact
            selected = publish(binary, root, "restart.toml")
            assert action(admin, "reload", expected=409)["error"] == "process_upgrade_required"
            assert stored_id(root) == selected and request(public, "/")[2] == b"ready"
            action(admin, f"rollback?live=true&to={baseline}")

        changed = root / f"snapshots/configs/{selected}.toml"
        original = changed.read_bytes()
        changed.write_bytes(original + b"\n# fixture tampering\n")
        cli(binary, root, "snapshots", *store_args(root), "verify", selected, success=False)
        cli(binary, root, "snapshots", *store_args(root), "doctor", success=False)
        changed.write_bytes(original)
        cli(binary, root, "snapshots", *store_args(root), "prune", success=False)
        cli(binary, root, "snapshots", *store_args(root), "prune", "--keep", "0")
        assert stored_id(root) == baseline
        assert "healthy: true" in cli(binary, root, "snapshots", *store_args(root), "doctor")

    with private_fixture(fixture_parent(False)) as root:
        source, public, admin = prepare(root, window=2)
        baseline = publish(binary, root, "baseline.toml")
        with server(binary, root, source, public):
            publish(binary, root, "candidate.toml")
            action(admin, "reload")
            assert request(public, "/")[2] == b"candidate"
            # Publication precedes durable bookkeeping; wait for both without driving admin recovery.
            def recovered():
                if request(public, "/")[2] != b"ready" or stored_id(root) != baseline:
                    return False
                with (root / "snapshots/self-healing.toml").open("rb") as handle:
                    raw = handle.read(65537)
                assert len(raw) <= 65536
                state = tomllib.loads(tomllib.loads(raw.decode())["state_toml"])
                return state.get("known_good_snapshot") == baseline and "pending_validation" not in state

            wait_for(recovered)

            def watchdog_finished():
                # The durable update precedes release of the watchdog's guard.
                code, _, body = request(admin, "/_fluxheim/status", CONTROL)
                if code == 409 and json.loads(body)["error"] == "snapshot_transition_in_progress":
                    return False
                assert code == 200 and json.loads(body)["pending_validation"] is None
                return True

            wait_for(watchdog_finished)
            assert "healthy: true" in cli(binary, root, "snapshots", *store_args(root), "doctor")
    print("snapshot guide: capture/publish/apply/confirm/pointer-only/restart/watchdog checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    run(parser.parse_args().binary.resolve(strict=True))
