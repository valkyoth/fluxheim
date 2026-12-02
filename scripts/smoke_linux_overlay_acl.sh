#!/usr/bin/env bash
# Qualify the trusted reader against actual overlay and tmpfs descriptors.
set -euo pipefail
case "${1:-docker}" in
    podman) engine=podman ;;
    docker) engine=docker ;;
    *) exit 2 ;;
esac
image=${FLUXHEIM_ACME_MOUNT_TEST_IMAGE:-docker.io/library/debian:13.3-slim@sha256:1d3c811171a08a5adaa4a163fbafd96b61b87aa871bbc7aa15431ac275d3d430}
binary=$(cargo test --locked -p fluxheim-config --lib --no-run --message-format=json |
    jq -r 'select(.reason=="compiler-artifact" and .target.name=="fluxheim_config" and .executable!=null) | .executable' |
    tail -1)
[[ -x $binary ]]
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cp -- "$binary" "$fixture/check"
result=$("$engine" run --rm --network none --user 0:0 --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 \
    --tmpfs /fh-private:rw,nosuid,nodev,noexec,mode=0700,size=1m \
    --tmpfs /etc/fh-nested:rw,nosuid,nodev,noexec,mode=0700,size=1m \
    -v "$fixture:/probe:ro,Z" --entrypoint /bin/sh "$image" -ec '
        chmod u+w /
        umask 077
        : > /fh-overlay-leaf
        exec /probe/check overlay_inputs_fail_closed_but_direct_private_mounts_work --ignored
    ') || {
    printf '%s\n' "$result" >&2
    exit 1
}
printf '%s\n' "$result"
grep -Fq '1 passed; 0 failed' <<<"$result"
