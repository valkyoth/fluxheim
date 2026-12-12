#!/usr/bin/env bash
# Run the hosts-file-dependent Rust test without changing the runner's DNS.
set -euo pipefail
case "${1:-}" in
    docker|podman) runtime=$1 ;;
    *) echo "usage: bash scripts/check_dns_fallback_tls.sh docker|podman" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."

# Match the features of the server library suite already built in Linux CI.
binary=$(cargo test --locked -p fluxheim-server --lib --features wasm,php-fpm,tls-rustls,load-balancer \
    --no-run --message-format=json | jq -ser '
    map(select(.reason == "compiler-artifact" and .target.name == "fluxheim_server"
        and .profile.test == true and .executable != null) | .executable)
    | if length == 1 then .[0] else error("expected one server library test executable") end')

test_name=native_proxy_transport_contract_tests::dns_fallback_tls_contract
image=docker.io/library/debian:13.3-slim@sha256:1d3c811171a08a5adaa4a163fbafd96b61b87aa871bbc7aa15431ac275d3d430
status=0
report=$("$runtime" run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 --user 0:0 \
    --tmpfs /target:rw,nosuid,nodev,noexec,size=8m,mode=0700 \
    --add-host fluxheim-fallback.test:127.0.0.2 --add-host fluxheim-fallback.test:127.0.0.3 \
    --workdir / --entrypoint /server-tests -v "$binary:/server-tests:ro,Z" \
    "$image" --exact "$test_name" --ignored) || status=$?
printf '%s\n' "$report"
if (( status != 0 )); then exit "$status"; fi
# libtest exits zero if a renamed test no longer matches the filter.
grep -Fxq "test $test_name ... ok" <<< "$report"
