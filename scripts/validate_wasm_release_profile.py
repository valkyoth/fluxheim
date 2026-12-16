#!/usr/bin/env python3
"""Validate the explicit Wasm distribution boundary."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

from portable_release_plan import PROFILES

ROOT = Path(__file__).resolve().parents[1]
DIRECT = {"wasmtime": {"cranelift", "runtime", "std"}, "wasmtime-wasi": {"p1"}}
# WASI p1 includes p2 and, through it, component-model and async internally.
# This is the resolved dependency set, not a list of imports granted to guests.
RESOLVED = {
    "wasmtime": DIRECT["wasmtime"] | {"async", "component-model", "once_cell",
                                      "wasmtime-jit-icache-coherence"},
    "wasmtime-wasi": {"p1", "p2"},
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def contains(path: str, text: str) -> bool:
    return text in (ROOT / path).read_text(encoding="utf-8")


def check_engine(dependencies: dict, packages: list[dict]) -> str:
    minimum = dependencies["wasmtime"]["version"]
    require(re.fullmatch(r"50\.0\.[0-9]+", minimum) is not None
            and int(minimum.split(".")[-1]) >= 4, "review the Wasmtime compatibility floor")
    for name, features in DIRECT.items():
        declaration = dependencies[name]
        require(declaration["version"] == minimum and declaration.get("optional") is True
                and declaration.get("default-features") is False
                and set(declaration["features"]) == features, f"unexpected {name} declaration")
    family = [p for p in packages if p["name"].startswith(("wasmtime-", "pulley-", "wiggle-"))
              or p["name"] in ("wasmtime", "wiggle")]
    require(all(sum(p["name"] == name for p in family) == 1 for name in DIRECT),
            "expected one locked Wasmtime/WASI pair")
    versions = {p["version"] for p in family}
    require(len(versions) == 1, "Wasmtime family version mismatch")
    version = versions.pop()
    require(re.fullmatch(r"50\.0\.[0-9]+", version) is not None
            and int(version.split(".")[-1]) >= int(minimum.split(".")[-1]),
            "locked engine is below the reviewed floor or outside the reviewed release line")
    return version


def check_resolved(profile: str, version: str, tree: str) -> None:
    expected = RESOLVED if profile in ("wasm", "config-tester") else {}
    seen = set()
    for row in tree.splitlines():
        package, _, flags = row.removesuffix(" (*)").partition("|")
        name, _, resolved = package.partition(" v")
        if name in DIRECT:
            require(name in expected and resolved == version
                    and set(flags.split(",")) == expected[name],
                    f"{profile}: unexpected resolved {name} version or features")
            seen.add(name)
    require(seen == expected.keys(), f"{profile}: missing runtime dependencies")


def validate_distribution_graph() -> None:
    manifest = tomllib.loads((ROOT / "crates/fluxheim-wasm/Cargo.toml").read_text())
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    version = check_engine(manifest["dependencies"], packages)
    for profile, features in PROFILES.items():
        tree = subprocess.run(
            ["cargo", "tree", "--color", "never", "--locked", "-p", "fluxheim", "--no-default-features",
             "--features", features, "--edges", "normal", "--prefix", "none",
             "--format", "{p}|{f}"],
            cwd=ROOT, timeout=180, check=True, text=True, stdout=subprocess.PIPE,
        )
        check_resolved(profile, version, tree.stdout)
    print(f"Wasmtime/WASI {version}: {len(PROFILES)} distribution graphs checked")


def main() -> int:
    validate_distribution_graph()
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    features = cargo["features"]
    full = set(features["profile-full"])
    wasm = set(features["profile-wasm"])

    require(
        full.isdisjoint({"wasm", "wasm-proxy-abi", "wasm-wasi"}),
        "profile-full must remain Wasm-free",
    )
    require(
        wasm == {"profile-full", "wasm-proxy-abi", "wasm-wasi"},
        "profile-wasm must be profile-full plus both reviewed Wasm surfaces",
    )
    require(
        contains(".github/workflows/images.yml", "name: wasm")
        and contains(
            ".github/workflows/images.yml",
            "features: profile-wasm,acme-client,metrics,metrics-otlp,otel-tracing,otel-otlp",
        ),
        "container image matrix must publish the Wasm profile",
    )
    require(
        contains(
            "scripts/portable_release_plan.py",
            '"wasm": "profile-wasm,acme-client,metrics,metrics-otlp,otel-tracing,otel-otlp"',
        ),
        "portable release plan must package the Wasm profile",
    )
    require(
        contains(
            "scripts/build_release_assets.sh",
            "scripts/portable_release_plan.py",
        ),
        "release builder must consume the portable release plan",
    )
    require(
        contains(
            "scripts/smoke_wasm_all.sh", "scripts/smoke_wasm_release_asset.sh"
        ),
        "complete Wasm smoke must execute the packaged release binary",
    )
    require(
        contains(
            "docs/guides/build-and-podman.md",
            "/srv/infra/fluxheim/plugins:/etc/fluxheim/plugins:ro,Z",
        ),
        "container documentation must include the read-only plugin mount",
    )
    require(
        contains(
            "scripts/smoke_wasm_container.sh",
            "$TMP_DIR/plugins:/etc/fluxheim/plugins:ro,Z",
        )
        and contains(
            "scripts/smoke_wasm_container.sh",
            "Wasm container read-only plugin mount smoke: ok",
        ),
        "Wasm image must have a live read-only plugin-mount smoke",
    )
    require(
        contains(
            "docs/guides/wasm-extensibility.md",
            "## Deploying In Containers",
        )
        and contains(
            "docs/guides/wasm-extensibility.md",
            "**not host-side replacement**",
        )
        and contains(
            "docs/guides/wasm-extensibility.md",
            "derivative image. Pin the base image and deployed image by digest",
        )
        and contains(
            "docs/guides/wasm-extensibility.md",
            "Keep keys, tokens and ACME credentials outside the image.",
        ),
        "Wasm container docs must preserve the host-mount threat model",
    )
    print("Wasm release profile: ok")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as error:
        print(f"Wasm release profile: {error}", file=sys.stderr)
        raise SystemExit(1) from error
