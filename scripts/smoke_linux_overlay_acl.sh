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
# Stage the probe inside the disposable layer: capability-free container root
# cannot traverse a mode-0700 host fixture owned by the CI runner.
result=$("$engine" run --rm -i --network none --user 0:0 --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 \
    --tmpfs /fh-private:rw,nosuid,nodev,noexec,mode=0700,size=1m \
    --tmpfs /etc/fh-nested:rw,nosuid,nodev,noexec,mode=0700,size=1m \
    --entrypoint /bin/sh "$image" -ec '
        chmod u+w /
        umask 077
        cat > /fh-acl-check
        chmod 0500 /fh-acl-check
        : > /fh-overlay-leaf
        exec /fh-acl-check --exact fs_trust::acl_tests::overlay_inputs_fail_closed_but_direct_private_mounts_work --ignored
    ' < "$binary") || {
    printf '%s\n' "$result" >&2
    exit 1
}
printf '%s\n' "$result"
grep -Fq '1 passed; 0 failed' <<<"$result"
