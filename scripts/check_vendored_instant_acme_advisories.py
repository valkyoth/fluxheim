#!/usr/bin/env python3
"""Audit the registry identity of Fluxheim's locally patched instant-acme."""

import pathlib
import subprocess
import sys
import tomllib


ROOT = pathlib.Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "instant-acme"


def main() -> int:
    manifest = tomllib.loads((VENDOR / "Cargo.toml").read_text())
    locked = tomllib.loads((ROOT / "Cargo.lock").read_text())
    package = manifest["package"]
    matches = [item for item in locked["package"] if item["name"] == "instant-acme"]
    if len(matches) != 1 or matches[0]["version"] != package["version"]:
        raise ValueError("vendored instant-acme version differs from Cargo.lock")
    if "source" in matches[0]:
        raise ValueError("instant-acme is no longer vendored; update this check")

    lockfile = (
        'version = 4\n\n[[package]]\nname = "instant-acme"\n'
        f'version = "{package["version"]}"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )
    result = subprocess.run(
        ["cargo", "audit", "--file", "-", "--deny", "warnings"],
        input=lockfile,
        text=True,
        check=False,
        cwd=ROOT,
        timeout=120,
    )
    return result.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"vendored instant-acme advisory check failed: {error}", file=sys.stderr)
        sys.exit(1)
