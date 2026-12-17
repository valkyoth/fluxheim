#!/usr/bin/env python3
"""Keep development coverage mandatory and costly qualification fail-closed."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

import ci_qualification as policy
import ci_public_images


FULL = "needs.qualification-scope.outputs.full == 'true'"
BASE, HEAD = "a" * 40, "b" * 40


class QualificationTests(unittest.TestCase):
    def test_runtime_and_documentation_commits_use_development_gate(self):
        changes = Mock(return_value=["src/admin/security.rs", "crates/fluxheim-server/src/lib.rs", "docs/guides/cache.md"])
        self.assertFalse(policy.full_qualification("push", "refs/heads/main", {"before": BASE}, HEAD, changes))
        changes.assert_called_once_with(BASE, HEAD)

    def test_sensitive_release_inputs_trigger_full_gate(self):
        for path in ("Cargo.lock", "crates/fluxheim-config/Cargo.toml", "rust-toolchain.toml",
                     "build.rs", ".cargo/config.toml", "packaging/container/full.toml",
                     "Containerfile", "containers/Containerfile.wolfi", "scripts/build_release_assets.ps1",
                     "scripts/feature-policy.sh", "scripts/validate-features.sh",
                     "scripts/generate_feature_policy.py", "src/config_tester_capabilities.rs",
                     "scripts/reproducible_build_check.sh", "scripts/native_archive.py",
                     "scripts/portable_release_plan.py", "scripts/smoke_windows_archive_profiles.ps1",
                     "scripts/test_native_archives.py", "scripts/generate-sbom.sh",
                     ".github/workflows/ci.yml", "scripts/ci_qualification.py",
                     "scripts/create_release_archives.py", "scripts/ci_linux_worktree.sh"):
            with self.subTest(path=path):
                self.assertTrue(policy.release_paths_changed([path]))

    def test_archive_generator_and_gate_changes_force_full_on_push_and_pr(self):
        for path in ("scripts/create_release_archives.py", "scripts/ci_qualification.py",
                     ".github/workflows/ci.yml"):
            for name, event in (("push", {"before": BASE}),
                                ("pull_request", {"pull_request": {"base": {"sha": BASE}}})):
                with self.subTest(path=path, event=name):
                    self.assertTrue(policy.full_qualification(name, "", event, HEAD,
                                                             Mock(return_value=[path])))

    def test_tags_and_manual_runs_cannot_skip_full_qualification(self):
        changes = Mock(side_effect=AssertionError("must not inspect a diff"))
        for event, ref in (("push", "refs/tags/v1.9.0"), ("workflow_dispatch", "refs/heads/main")):
            self.assertTrue(policy.full_qualification(event, ref, {}, HEAD, changes))

    def test_pull_request_uses_base_to_checked_out_merge_commit(self):
        changes = Mock(return_value=["Cargo.toml"])
        self.assertTrue(policy.full_qualification("pull_request", "refs/pull/1/merge",
                                                {"pull_request": {"base": {"sha": BASE}}}, HEAD, changes))
        changes.assert_called_once_with(BASE, HEAD)

    def test_unknown_history_and_diff_errors_fail_to_full(self):
        for base in ("", "0" * 40, "--help", "x" * 40, None):
            self.assertTrue(policy.full_qualification("push", "refs/heads/main", {"before": base}, HEAD, Mock()))
        for error in (OSError(), subprocess.CalledProcessError(128, "git"), subprocess.TimeoutExpired("git", 60)):
            self.assertTrue(policy.full_qualification("push", "refs/heads/main", {"before": BASE}, HEAD, Mock(side_effect=error)))
        self.assertTrue(policy.full_qualification("unknown", "", {}, HEAD, Mock()))

    def test_diff_preserves_deleted_names_and_nul_boundaries(self):
        result = subprocess.CompletedProcess([], 0, stdout=b"Cargo.lock\0docs/a\nb.md\0")
        with patch.object(policy.subprocess, "run", return_value=result) as run:
            self.assertEqual(policy.git_changed_paths(BASE, HEAD), ["Cargo.lock", "docs/a\nb.md"])
        args, kwargs = run.call_args
        self.assertIn("--no-renames", args[0])
        self.assertIn("--no-ext-diff", args[0])
        self.assertIn("-z", args[0])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs["timeout"], 60)

    def test_main_emits_only_boolean_outputs_and_malformed_events_fail_full(self):
        with tempfile.TemporaryDirectory() as directory:
            event, output = Path(directory) / "event.json", Path(directory) / "output"
            for content, expected in ((json.dumps({"before": BASE}), "false"), ("{bad", "true"), ("[]", "true")):
                event.write_text(content)
                output.write_text("")
                with patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event), "GITHUB_OUTPUT": str(output),
                                             "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": HEAD}), \
                        patch.object(policy, "git_changed_paths", return_value=["src/lib.rs"]):
                    policy.main()
                self.assertEqual(output.read_text(), f"full={expected}\n")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.load((policy.ROOT / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader)
        self.jobs = self.workflow["jobs"]

    def test_public_pulls_use_isolated_config_before_the_required_gate(self):
        for job, group, gate in (("acme-operation-scope", "acme", "check_acme_scope.sh"),
                                 ("collectors", "collectors", "check_collectors.sh")):
            step = next(s for s in self.jobs[job]["steps"] if gate in s.get("run", ""))
            self.assertEqual(step["env"]["DOCKER_CONFIG"], "${{ runner.temp }}/fluxheim-public-docker")
            self.assertNotIn("continue-on-error", step)
            self.assertLess(step["run"].index("ci_public_images.py " + group), step["run"].index(gate))
            with patch.object(subprocess, "run") as run:
                for image in ci_public_images.images(group):
                    ci_public_images.pull(image)
                    run.assert_called_with(["docker", "pull", "--quiet", "--", image],
                                           check=True, timeout=180)

    def test_public_pull_retries_are_bounded_and_do_not_accept_mutable_tags(self):
        image = ci_public_images.images("acme")[0]
        failure = subprocess.CalledProcessError(1, ["docker", "pull"])
        with patch.object(ci_public_images.time, "sleep") as sleep, patch.object(subprocess, "run") as run:
            with self.assertRaises(ValueError):
                ci_public_images.pull("docker.io/library/rust:latest")
            run.assert_not_called()
            run.side_effect = [failure, None]
            ci_public_images.pull(image)
            self.assertEqual(run.call_count, 2)
            sleep.assert_called_once_with(10)
            run.reset_mock()
            run.side_effect = subprocess.TimeoutExpired(["docker", "pull"], 180)
            with self.assertRaises(subprocess.TimeoutExpired):
                ci_public_images.pull(image)
            self.assertEqual(run.call_count, 3)

    def test_linux_tls_jobs_use_private_worktree_and_upload_its_report(self):
        private = "/fluxheim-ci/source"
        for name in ("checks", "acme-operation-scope", "linux-native-archives"):
            job = self.jobs[name]
            self.assertEqual(job["defaults"]["run"]["working-directory"], private)
            checkout, setup = job["steps"][:2]
            self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
            self.assertEqual(setup["working-directory"], "${{ github.workspace }}")
            self.assertEqual(setup["run"], "bash scripts/ci_linux_worktree.sh")
        upload = self.jobs["linux-native-archives"]["steps"][-1]
        self.assertEqual(upload["with"]["path"], private + "/native-archives.json")

    def test_manual_full_run_and_complete_git_history(self):
        self.assertIn("workflow_dispatch", self.workflow["on"])
        scope = self.jobs["qualification-scope"]
        self.assertEqual(scope["steps"][0]["with"]["fetch-depth"], "0")
        self.assertEqual(scope["outputs"]["full"], "${{ steps.scope.outputs.full }}")
        self.assertEqual(scope["steps"][1]["run"], "python3 scripts/ci_qualification.py")

    def test_only_listed_release_rehearsals_and_artifacts_are_deferred(self):
        self.assertEqual(self.jobs["linux-native-archives"]["if"], FULL)
        gated = {"Install SBOM tool", "Generate SBOM", "Verify reproducible release build",
                 "Build 1.0 core release matrix", "Build all macOS portable archives",
                 "Build and test Windows portable archives"}
        gated.update({
            "Validate panic policy on feature profiles", "Run incubator feature build tests",
            "Clean build artifacts before config validation", "Validate example configs",
            "Validate OpenSSL FIPS-capable profile", "Validate rustls/AWS-LC FIPS-capable profile",
            "Run localhost smoke tests", "Check macOS portable profiles",
            "Run macOS native parity smoke", "Compile Windows portable profiles",
            "Run Windows native runtime parity smoke", "Test Windows protected log rotation",
            "Test macOS bounded logging and real pipe backpressure",
            "Install pinned Kestrel sample SDK", "Test ASP.NET Core behind Fluxheim",
        })
        for platform in ("macOS", "Windows"):
            for suite in ("privacy guide", "load-balancer retry and latency policy",
                          "stale-cache failure policy", "live request and trace correlation",
                          "operational API contract"):
                gated.add(f"Test {platform} {suite}")
        found = set()
        for name in ("checks", "macos-portable", "windows-x86_64-portable"):
            job = self.jobs[name]
            self.assertNotIn("if", job)
            self.assertEqual(job["needs"], "qualification-scope")
            for step in job["steps"]:
                if step.get("name") in gated:
                    found.add(step["name"])
                    self.assertEqual(step.get("if"), FULL)
                elif step.get("uses", "").startswith("actions/upload-artifact@"):
                    self.assertEqual(step.get("if"), FULL)
                else:
                    self.assertNotIn("if", step, step.get("name"))
        self.assertEqual(found, gated)
        for job in ("collectors", "acme-operation-scope", "container-refresh-policy"):
            self.assertNotIn("if", self.jobs[job])

    def test_full_runs_pin_and_test_the_native_kestrel_candidate(self):
        for job in ("checks", "macos-portable", "windows-x86_64-portable"):
            steps = self.jobs[job]["steps"]
            install, = [s for s in steps if s.get("name") == "Install pinned Kestrel sample SDK"]
            smoke, = [s for s in steps if s.get("name") == "Test ASP.NET Core behind Fluxheim"]
            # The operational API smoke reuses the observability binary from
            # the correlation step. The core build replaces that executable.
            api, = [s for s in steps if s.get("name", "").endswith("operational API contract")]
            self.assertLess(steps.index(api), steps.index(smoke))
            self.assertLess(steps.index(install), steps.index(smoke))
            self.assertEqual(install["if"], FULL)
            self.assertEqual(smoke["if"], FULL)
            self.assertRegex(install["uses"], r"^actions/setup-dotnet@[0-9a-f]{40}$")
            self.assertEqual(install["with"]["global-json-file"], "examples/aspnet-core/global.json")
            self.assertEqual(smoke["env"]["FLUXHEIM_BUILD_ID"], "qualification-g${{ github.sha }}")
            python = "python" if job.startswith("windows") else "python3"
            self.assertEqual(smoke["run"].splitlines(), [
                "cargo build --locked --no-default-features --features profile-core --bin fluxheim",
                f'{python} scripts/smoke_aspnet_core.py --expect-commit "$GITHUB_SHA"',
            ])

    def test_development_runs_native_workspace_and_security_gates(self):
        for name in ("checks", "macos-portable", "windows-x86_64-portable"):
            commands = [s.get("run") for s in self.jobs[name]["steps"] if "if" not in s]
            self.assertIn("cargo test --workspace --locked", commands, name)
            self.assertIn(
                "cargo test --locked -p fluxheim-geoip --features runtime\n"
                "cargo test --locked -p fluxheim-config --features geoip geoip\n"
                "cargo test --locked -p fluxheim -p fluxheim-config -p fluxheim-server --no-default-features "
                "--features fluxheim/profile-observability,fluxheim/geoip --lib -- geoip native_request_telemetry metrics::protocols\n",
                commands, name,
            )
        linux = "\n".join(s.get("run", "") for s in self.jobs["checks"]["steps"] if "if" not in s)
        for command in ("cargo fmt --all --check", "cargo clippy --all-targets -- -D warnings",
                        "cargo deny check", "cargo audit", "--features tls-openssl --lib contract_tests",
                        "scripts/smoke_linux_overlay_acl.sh", "scripts/smoke_acme_mount_boundary.sh",
                        "bash scripts/check_dns_fallback_tls.sh docker"):
            self.assertIn(command, linux)
        self.assertIn("v*", self.workflow["on"]["push"]["tags"])

    def test_slice_smoke_builds_required_profile_after_cache_smoke(self):
        steps = self.jobs["checks"]["steps"]
        smoke = next(step for step in steps if step.get("name") == "Run localhost smoke tests")
        lines = [line.strip() for line in smoke["run"].splitlines() if line.strip()]
        index = lines.index("python3 scripts/smoke_slice_upstreams.py target")
        self.assertEqual(lines[index - 1], "cargo build --locked --no-default-features --features profile-load-balancer,acme-client --bin fluxheim")
        self.assertLess(lines.index("sh scripts/smoke_proxy_cache.sh"), index - 1)


if __name__ == "__main__":
    unittest.main()
