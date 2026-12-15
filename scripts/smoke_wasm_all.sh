#!/usr/bin/env sh
set -eu

scripts/build_wasm_policy_examples.sh
scripts/validate-wasm-config-registry.sh
scripts/smoke_wasm_sandbox.sh
cargo build --locked --no-default-features --features profile-wasm --bin fluxheim
python3 scripts/smoke_wasm_runtime.py
cargo test --locked -p fluxheim-server --features wasm \
    wasm_guest_id_decoders_are_total
scripts/smoke_wasm_policy_examples.sh
scripts/smoke_wasm_release_asset.sh

echo "wasm complete smoke: ok"
