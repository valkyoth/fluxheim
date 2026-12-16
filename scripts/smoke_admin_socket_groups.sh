#!/usr/bin/env sh
# Disposable Linux account and group test. Nothing in the checkout is writable by the guest.
set -eu
cd "$(dirname "$0")/.."
case "${1:-podman}" in
    podman) engine=podman ;;
    docker) engine=docker ;;
    *) exit 2 ;;
esac
image=$(python3 -c 'import json; print(json.load(open("examples/observability/images.json"))["origin"]["image"])')
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
install -m 0555 target/debug/fluxheim "$tmp/fluxheim"
install -m 0444 scripts/smoke_admin_socket_groups.py "$tmp/check"
install -m 0444 examples/admin/local.toml "$tmp/example"
"$engine" run --rm --network none --read-only --cap-drop ALL --cap-add CHOWN \
    --cap-add DAC_OVERRIDE --cap-add SETUID --cap-add SETGID --cap-add FOWNER --cap-add KILL \
    --security-opt no-new-privileges --pids-limit 96 --user 0:0 --workdir /work \
    --tmpfs /work:rw,nosuid,nodev,noexec,mode=0755,size=16m \
    -v "$tmp/fluxheim:/fluxheim:ro,Z" -v "$tmp/check:/check:ro,Z" -v "$tmp/example:/example:ro,Z" \
    "$image" python /check
