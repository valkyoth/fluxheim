#!/usr/bin/env python3
"""Exercise the release validator against complete and understated Rust minima."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ReleaseMetadataTests(unittest.TestCase):
    def validate(self, cargo_rust, toolchain, rpm_rust, overrides=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixtures = {
                "Cargo.toml": (
                    '[package]\nversion = "1.8.3"\n'
                    f'rust-version = "{cargo_rust}"\nlicense = "EUPL-1.2"\n'
                ),
                "rust-toolchain.toml": f'[toolchain]\nchannel = "{toolchain}"\n',
                "Containerfile": f"ARG RUST_IMAGE=docker.io/library/rust:{toolchain}-bookworm\n",
                "LICENSE": "EUROPEAN UNION PUBLIC LICENCE v. 1.2\n",
                "CHANGELOG.md": "## 1.8.3 (unreleased)\n",
                "release-notes/RELEASE_NOTES_1.8.3.md": "# Fluxheim 1.8.3 Release Notes\n",
                "README.md": "[Releases](https://github.com/valkyoth/fluxheim/releases/latest)\n",
                "docs/guides/build-and-podman.md": "v1.8.3\n",
                "packaging/rpm/fluxheim.spec": f"Version: 1.8.3\n%global rust_min_version {rpm_rust}\n",
                "Cargo.lock": "",
                "deny.toml": "",
                ".cargo/audit.toml": "",
            }
            fixtures.update(overrides or {})
            for relative, content in fixtures.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return subprocess.run(
                ["sh", str(ROOT / "scripts/validate-release-metadata.sh")],
                cwd=root, capture_output=True, text=True, check=False,
            )

    def test_matching_patch_minimum_passes(self):
        result = self.validate("1.99.1", "1.99.1", "1.99.1")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_older_bootstrap_image_requires_pinned_toolchain_install(self):
        image = "ARG RUST_IMAGE=docker.io/library/rust:1.100.0-bookworm@sha256:example\n"
        result = self.validate("1.101.0", "1.101.0", "1.101.0", {
            "Containerfile": image + "RUN rustup toolchain install 1.101.0 --profile minimal\n",
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.validate("1.101.0", "1.101.0", "1.101.0", {
            "Containerfile": image + "RUN rustup toolchain install 1.100.0 --profile minimal\n",
        })
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pinned toolchain is not installed", result.stderr)

    def test_version_neutral_readme_still_requires_release_link(self):
        result = self.validate("1.99.1", "1.99.1", "1.99.1", {"README.md": "# Fluxheim\n"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("README.md must link", result.stderr)

    def test_version_neutral_readme_does_not_hide_wrong_release_notes(self):
        result = self.validate("1.99.1", "1.99.1", "1.99.1", {
            "release-notes/RELEASE_NOTES_1.8.3.md": "# Fluxheim 1.8.2 Release Notes\n",
        })
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wrong title", result.stderr)

    def test_understated_patch_minimum_fails(self):
        for rpm_rust in ("1.99", "1.99.0"):
            with self.subTest(rpm_rust=rpm_rust):
                result = self.validate("1.99.1", "1.99.1", rpm_rust)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("RPM Rust minimum", result.stderr)

    def test_minor_only_cargo_minimum_passes(self):
        result = self.validate("1.99", "1.99.0", "1.99")
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
