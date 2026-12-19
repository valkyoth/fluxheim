#!/usr/bin/env python3
import os
from pathlib import Path
import stat
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import smoke_peer_variants as smoke


class PeerVariantFixtureTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "Unix fixture modes")
    def test_container_mounts_only_private_peer_secret_read_only(self):
        with tempfile.TemporaryDirectory() as parent:
            config = Path(parent) / "fluxheim.toml"
            config.touch()
            secret = Path(parent) / "peer.secret"
            secret.touch(mode=0o600)
            with patch.object(smoke.runner.container, "engine") as engine, patch.object(smoke.runner.ContainerProcess, "poll", return_value=0):
                with smoke.runner.server(config, None, "a" * 64, peer_secret=True):
                    self.assertIn(f"{secret}:/peer.secret:ro,Z", engine.call_args.args)
                    self.assertIn("--userns=keep-id:uid=65532,gid=65532", engine.call_args.args)
                secret.chmod(0o644)
                with self.assertRaises(ValueError), smoke.runner.server(config, None, "a" * 64, peer_secret=True):
                    self.fail("public fixture was accepted")

    @unittest.skipUnless(os.name == "posix", "Unix directory modes")
    def test_native_cache_root_is_private_even_with_permissive_umask(self):
        with tempfile.TemporaryDirectory() as parent, patch.object(smoke.runner, "server") as launch:
            with patch.object(smoke.runner.smoke, "wait_for"):
                old = os.umask(0)
                try:
                    with smoke.node(Path(parent), 18081, "storage-bin", True, (), None):
                        root = launch.call_args.args[0].parent
                        for path in (root / "state", root / "state/cache"):
                            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                finally:
                    os.umask(old)

    def test_each_tier_and_vary_source(self):
        for tier in ("memory", "filesystem", "storage-bin"):
            for configured in (False, True):
                config = tomllib.loads(smoke.configuration(18080, 18081, tier, configured, (18082, 18083), False))
                cache = config["cache"]
                self.assertEqual(cache.get("vary_request_headers", []), ["x-edition"] if configured else [])
                self.assertEqual(cache["memory"]["enabled"], tier == "memory")
                self.assertTrue(cache["peer_fill"]["fail_open"])
                self.assertEqual(len(cache["peer_fill"]["peers"]), 2)
                if tier != "memory":
                    self.assertEqual(cache["disk"]["backend"], tier)

    def test_container_paths_are_guest_private(self):
        config = tomllib.loads(smoke.configuration(18080, 18081, "storage-bin", True, (), True))
        self.assertEqual(config["cache"]["disk"]["path"], "/var/cache/fluxheim/peer")
        self.assertEqual(config["server"]["process"]["pid_file"], "/run/fluxheim/fluxheim.pid")

    def test_native_receiving_peer_loads_secret_without_outbound_fills(self):
        config = tomllib.loads(smoke.configuration(18080, 18081, "memory", True, (), False, True))
        peer = config["cache"]["peer_fill"]
        self.assertFalse(peer["enabled"])
        self.assertEqual(peer["shared_secret_file"], "peer.secret")

    def test_rejects_unknown_tier_and_invalid_peer_ports(self):
        with self.assertRaises(ValueError):
            smoke.configuration(18080, 18081, "invalid", True, (), False)
        for peer in (0, -1, 65536, '18082"\n'):
            with self.assertRaises(ValueError):
                smoke.configuration(18080, 18081, "memory", True, (peer,), False)


if __name__ == "__main__":
    unittest.main()
