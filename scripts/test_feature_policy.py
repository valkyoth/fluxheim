#!/usr/bin/env python3
"""Exercise the POSIX packaging interface independently of the Cargo graph check."""

import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest

from generate_feature_policy import INTERNAL, ROOT, tester_features
from portable_release_plan import PROFILES
from validate_wasm_release_profile import check_engine, check_resolved

POLICY = ROOT / "scripts/validate-features.sh"
FEATURES = tomllib.loads((ROOT / "Cargo.toml").read_text())["features"]


def run(*selections, cwd=ROOT):
    # Git for Windows can expand a literal "*" before sh runs the script.
    env = os.environ.copy()
    if os.name == "nt":
        env["MSYS"] = (env.get("MSYS", "") + " noglob").strip()
    return subprocess.run(
        ["sh", POLICY, *selections], cwd=cwd, check=False,
        text=True, capture_output=True, timeout=5, env=env,
    )


class FeaturePolicyTests(unittest.TestCase):
    def test_tester_package_must_cover_every_portable_runtime(self):
        closures = {name: {name} for name in FEATURES}
        required = {name for features in PROFILES.values() for name in features.split(",")}
        closures["profile-development"].update(required)
        profiles = tester_features(closures)
        self.assertIn("php-fpm", profiles["php"])
        self.assertNotIn("php-fpm", profiles["proxy"])
        self.assertNotIn("proxy", profiles["web-php"])
        closures["profile-cache-edge"].add("future-module")
        with self.assertRaisesRegex(ValueError, "cannot validate cache"):
            tester_features(closures)

    def accept(self, selection):
        result = run(selection)
        self.assertEqual(result.returncode, 0, (selection, result.stderr))
        self.assertEqual(result.stdout, "")

    def reject(self, selection, message):
        result = run(selection)
        self.assertNotEqual(result.returncode, 0, selection)
        self.assertIn(message, result.stderr, selection)

    def test_all_public_choices_and_release_bundles(self):
        for choice in sorted(set(FEATURES) - INTERNAL):
            self.accept(choice)
        for selection in PROFILES.values():
            self.accept(selection)

    def test_duplicate_order_and_explicit_defaults(self):
        self.accept("default,tls-rustls,default,profile-core")
        self.accept("tls-openssl-fips tls-openssl\tprofile-iso19790-openssl")
        self.accept("profile-privacy,privacy-mode")
        self.accept("profile-iso19790-rustls,tls-rustls-fips,tls-rustls-iso19790")
        self.reject("default,tls-openssl", "only one Fluxheim TLS")
        self.reject("privacy-mode,default", "the cache feature")

    def test_provider_combinations(self):
        providers = [
            ["tls-rustls", "profile-core", "profile-full", "profile-wasm", "profile-observability"],
            ["tls-rustls-fips", "tls-rustls-iso19790", "profile-fips-rustls", "profile-iso19790-rustls"],
            ["tls-openssl", "tls-openssl-fips", "tls-openssl-iso19790",
             "profile-fips-openssl", "profile-iso19790-openssl"],
        ]
        for index, choices in enumerate(providers):
            for other in providers[index + 1:]:
                for a in choices:
                    for b in other:
                        self.reject(f"{a},{b}", "only one Fluxheim TLS")
                        self.reject(f"{b},{a}", "only one Fluxheim TLS")

    def test_privacy_conflicts(self):
        for conflict in (
            "cache", "metrics", "metrics-otlp", "otel-tracing", "otel-otlp",
            "geoip", "compression", "compression-gzip", "compression-brotli",
            "compression-zstd", "wasm", "wasm-wasi", "wasm-proxy-abi",
            "profile-core", "profile-development", "profile-web-server",
            "profile-proxy-edge", "profile-full", "profile-wasm", "profile-observability",
        ):
            self.reject(f"privacy-mode,{conflict}", "privacy-mode cannot be combined")
        for feature in ["metrics", "metrics-otlp", "otel-tracing", "otel-otlp"]:
            self.reject(f"profile-privacy,{feature}", f"cannot be combined with {feature}")

    def test_rejects_unrecognized_inputs_even_after_expansion(self):
        for value in [*INTERNAL, "default,tls", "tls-rustls,tls-rustls-backend",
                      "php-fpm,php", "dep:tokio", "fluxheim-server/wasm", "tls-boringssl",
                      "profile-fast", "DEFAULT", "proxy;unused", "*", "--all-features"]:
            self.reject(value, "unknown or internal")
        for args in [(), ("",), (", ,",), ("proxy", "web")]:
            self.assertEqual(run(*args).returncode, 2)

    def test_script_does_not_depend_on_callers_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(run("profile-full", cwd=temp).returncode, 0)
            self.assertEqual(run("profile-fips-openssl,tls-rustls", cwd=temp).returncode, 1)

    def test_builder_policy_precedes_compilation(self):
        recipes = [ROOT / "Containerfile", *(ROOT / "containers").rglob("Containerfile.*")]
        self.assertGreaterEqual(len(recipes), 8)
        for recipe in recipes:
            with self.subTest(recipe=recipe):
                source = recipe.read_text()
                if "COPY . ." not in source:
                    self.assertIn("COPY scripts/validate-features.sh scripts/feature-policy.sh ./scripts/", source)
                check = source.index("RUN scripts/validate-features.sh ")
                self.assertLess(check, source.index("cargo build --locked"))
                self.assertIn("--no-default-features", source[check:])


class WasmDistributionTests(unittest.TestCase):
    def setUp(self):
        manifest = ROOT / "crates/fluxheim-wasm/Cargo.toml"
        self.dependencies = tomllib.loads(manifest.read_text())["dependencies"]
        self.packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
        self.version = check_engine(self.dependencies, self.packages)

    def test_paired_compatible_floor_and_locked_family(self):
        for name in ("wasmtime", "wasmtime-wasi", "wasmtime-environ"):
            older = [dict(p, version="50.0.3") if p["name"] == name else p for p in self.packages]
            with self.assertRaises(ValueError):
                check_engine(self.dependencies, older)
        with self.assertRaises(ValueError):
            check_engine(self.dependencies, [*self.packages, {"name": "wasmtime", "version": self.version}])
        for name in ("wasmtime", "wasmtime-wasi"):
            self.dependencies[name]["version"] = "50.0.3"
        with self.assertRaises(ValueError):
            check_engine(self.dependencies, self.packages)

    def test_runtime_and_wasi_must_remain_explicit_and_optional(self):
        for name in ("wasmtime", "wasmtime-wasi"):
            for change in ({"default-features": True}, {"optional": False}, {"features": ["extra"]},
                           {"version": "51.0.0"}):
                with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                    check_engine({**self.dependencies, name: {**self.dependencies[name], **change}},
                                 self.packages)

    def test_resolved_features_must_match_the_selected_artifact(self):
        runtime = f"wasmtime v{self.version}|async,component-model,cranelift,once_cell,runtime,std,wasmtime-jit-icache-coherence"
        wasi = f"wasmtime-wasi v{self.version}|p1,p2"
        tree = f"{runtime}\n{wasi}\n{runtime} (*)"
        for profile in ("config-tester", "wasm"):
            check_resolved(profile, self.version, tree)
            for changed in (runtime, wasi, tree.replace("p1,p2", "p1,p2,p3"),
                            tree.replace("runtime,std", "runtime,std,threads"),
                            tree.replace(self.version, "0.0.1")):
                with self.assertRaises(ValueError):
                    check_resolved(profile, self.version, changed)
        for profile in ("full", "php", "proxy", "cache", "load-balancer"):
            check_resolved(profile, self.version, "fluxheim v1.9.0|proxy")
            with self.assertRaises(ValueError):
                check_resolved(profile, self.version, tree)


if __name__ == "__main__":
    unittest.main()
