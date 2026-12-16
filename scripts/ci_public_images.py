"""Warm the CI Docker cache without retrying builds or test mutations."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]


def images(job):
    if job == "acme":
        from smoke_acme_scope import PYTHON
        recipe = "Containerfile.wolfi"
        fixtures = [PYTHON]
    elif job == "collectors":
        recipe = "Containerfile.debian"
        manifest = ROOT / "examples/observability/images.json"
        fixtures = [item["image"] for item in json.loads(manifest.read_text()).values()]
    else:
        raise ValueError("unknown CI job")
    bases = dict(re.findall(r"^ARG (RUST_IMAGE|RUNTIME_IMAGE)=(\S+)$",
                            (ROOT / "containers" / recipe).read_text(), re.MULTILINE))
    return [bases["RUST_IMAGE"], bases["RUNTIME_IMAGE"], *fixtures]


def pull(image):
    if not re.fullmatch(r"(?:docker\.io|cgr\.dev)/[a-z0-9._/-]+(?::[\w.-]+)?@sha256:[0-9a-f]{64}", image):
        raise ValueError("expected a digest-pinned public image")
    for delay in (10, 30, None):
        try:
            subprocess.run(["docker", "pull", "--quiet", "--", image], check=True, timeout=180)
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if delay is None:
                raise
            time.sleep(delay)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("job", choices=("acme", "collectors"))
    for reference in images(parser.parse_args().job):
        pull(reference)
