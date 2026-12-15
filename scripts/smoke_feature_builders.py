#!/usr/bin/env python3
"""Check feature preflight using only the pinned local builders' POSIX tools."""

from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from generate_feature_policy import ROOT
from portable_release_plan import PROFILES

BASE = re.compile(
    r"ARG (?:RUST|UBI)_IMAGE=(docker\.io/library/rust|registry\.access\.redhat\.com/ubi9/ubi-minimal)"
    r":[\w.-]+(@sha256:[0-9a-f]{64})"
)


def builders():
    images = set()
    for recipe in [ROOT / "Containerfile", *(ROOT / "containers").rglob("Containerfile.*")]:
        match = BASE.fullmatch(recipe.read_text().splitlines()[0])
        if not match:
            raise ValueError(f"unrecognized builder: {recipe.name}")
        images.add(match[1] + match[2])
    return sorted(images)


def main():
    choices = {"default": 0, "profile-fips-rustls": 0, "profile-fips-openssl": 0,
               "privacy-mode,geoip": 1, "profile-fips-openssl,tls-rustls": 1, "unknown": 2}
    choices.update(dict.fromkeys(PROFILES.values(), 0))
    with tempfile.TemporaryDirectory(prefix="fluxheim-features-") as directory:
        for name in ("validate-features.sh", "feature-policy.sh"):
            shutil.copy(ROOT / "scripts" / name, Path(directory) / name)
        for image in builders():
            for value, expected in choices.items():
                result = subprocess.run(
                    ["podman", "run", "--pull=never", "--rm", "--network=none",
                     "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                     "--pids-limit=64", "--entrypoint=/bin/sh",
                     "-v", f"{directory}:/fixture:ro,Z", image,
                     "/fixture/validate-features.sh", value],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                if result.returncode != expected:
                    raise RuntimeError(f"{image} {value}: {result.stderr[-512:]}")
            print(f"{image}: {len(choices)} preflight checks passed")


if __name__ == "__main__":
    main()
