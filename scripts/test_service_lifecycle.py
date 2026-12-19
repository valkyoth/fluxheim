#!/usr/bin/env python3
"""Keep process recipes and packaged shutdown budgets consistent."""

import configparser
from pathlib import Path
import re
import tomllib
import unittest
from unittest.mock import patch

from smoke_service_lifecycle import EXAMPLE, UNSUPPORTED, child_environment, prepare

ROOT = Path(__file__).resolve().parents[1]


class ServiceLifecycleTests(unittest.TestCase):
    def test_recipe_keeps_private_paths_and_supervised_defaults(self):
        config = tomllib.loads(prepare(EXAMPLE.read_text(), 54321))
        self.assertEqual(config["server"]["listen"], ["127.0.0.1:54321"])
        process = config["server"]["process"]
        self.assertEqual(process["graceful_shutdown_timeout_seconds"], 1)
        for field in ("pid_file", "upgrade_sock", "certificate_reload_sock"):
            self.assertEqual(Path(process[field]).parent, Path("."))
        self.assertFalse(set(UNSUPPORTED) & process.keys())
        self.assertEqual(set(UNSUPPORTED), {"daemon", "error_log", "listener_tasks_per_fd",
                                           "work_stealing", "max_retries"})
        self.assertFalse(config["cache"]["enabled"])
        self.assertEqual(config["vhosts"][0]["web"]["root"], "site")

    def test_listener_and_timeout_drift_rejected(self):
        original = EXAMPLE.read_text()
        for source in (original.replace("127.0.0.1:8080", "0.0.0.0:8080"),
                       original.replace("graceful_shutdown_timeout_seconds = 5",
                                        "graceful_shutdown_timeout_seconds = 4")):
            with self.assertRaises(ValueError):
                prepare(source, 54321)

    def test_child_does_not_inherit_supervisor_metadata(self):
        values = {"LISTEN_PID": "123", "LISTEN_FDS": "1", "LISTEN_FDS_FIRST_FD": "9",
                  "NOTIFY_SOCKET": "/wrong", "FLUXHEIM_CONFIG": "/wrong",
                  "RUST_LOG": "off", "PATH": "/usr/bin"}
        with patch.dict("os.environ", values, clear=True):
            environment = child_environment("fixture")
            self.assertEqual(environment, {"PATH": "/usr/bin", "NOTIFY_SOCKET": "@fixture"})

    def test_guide_covers_every_process_field(self):
        source = (ROOT / "crates/fluxheim-config/src/config_server.rs").read_text()
        fields = re.findall(r"pub (\w+):", source.split("pub struct ServerProcessConfig {", 1)[1]
                            .split("\n}", 1)[0])
        self.assertEqual(len(fields), 17)
        guide = (ROOT / "docs/guides/service-lifecycle.md").read_text()
        for field in fields:
            self.assertIn(f"| `{field}` |", guide)
        for requirement in ("not a total process-exit deadline",
                            "CTRL_BREAK", "SIGHUP", "exit status zero"):
            self.assertIn(requirement, guide)

    def test_capacity_example_sets_separate_process_budgets(self):
        guide = (ROOT / "docs/guides/service-lifecycle.md").read_text()
        section = guide.split("### Size Streaming And Upload Capacity", 1)[1]
        server = tomllib.loads(section.split("```toml", 1)[1].split("```", 1)[0])["server"]
        self.assertEqual(server["trusted_proxies"], ["192.0.2.10"])
        self.assertEqual(server["process"], {"max_grpc_streams": 128, "max_php_uploads": 32})

    def test_unit_leaves_headroom_for_defaults_and_packaged_examples(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "packaging/systemd/fluxheim.service")
        service = unit["Service"]
        self.assertEqual(service["KillSignal"], "SIGTERM")
        self.assertEqual(service["Type"], "notify")
        self.assertTrue(service.getboolean("SendSIGKILL", fallback=True))
        self.assertRegex(service["TimeoutStopSec"], r"^[1-9][0-9]*s$")
        stop = int(service["TimeoutStopSec"].removesuffix("s"))
        runtime = (ROOT / "src/runtime_shutdown.rs").read_text()
        drain = int(re.search(r"DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS: u64 = (\d+)", runtime)[1])
        self.assertGreaterEqual(stop, drain + 15)
        self.assertLessEqual(stop, 120)
        for recipe in [ROOT / "packaging/default/fluxheim.toml",
                       *(ROOT / "packaging/container").glob("*.toml")]:
            with self.subTest(recipe=recipe):
                settings = tomllib.loads(recipe.read_text())["server"].get("process", {})
                configured = settings.get("grace_period_seconds", 0) + settings.get(
                    "graceful_shutdown_timeout_seconds", drain)
                self.assertGreaterEqual(stop, configured + 15)
        self.assertIn(f"TimeoutStopSec={stop}s", (ROOT / "docs/guides/systemd.md").read_text())

    def test_rpm_and_installers_reuse_the_packaged_unit(self):
        source = (ROOT / "packaging/rpm/fluxheim.spec").read_text()
        self.assertRegex(source, r"(?m)^Source3:\s+fluxheim\.service$")
        self.assertIn("%{SOURCE3} %{buildroot}%{_unitdir}/fluxheim.service", source)
        builder = (ROOT / "scripts/build_fluxheim_rpm.py").read_text()
        self.assertIn("install -Dm0644 packaging/systemd/fluxheim.service", builder)
        self.assertNotIn("TimeoutStopSec=", builder + source)


if __name__ == "__main__":
    unittest.main()
