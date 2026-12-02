# Route capture qualification

The [routing guide](../guides/routing.md#required-captures) describes the
shared rewrite and request-header contract.

- On Linux x86_64, macOS arm64, and Windows x64, the native server's
  `regex_contract` tests exercised both HTTP/1.1 and HTTP/2. A loopback
  origin received the expected path, unchanged query and diagnostic
  header on valid requests. A separate listening origin received no
  connection for empty, unmatched, oversized or over-expanded values.
- The same wire tests ran in rootless Podman with only loopback networking.
- The configuration and matcher tests cover unknown references, the last
  supported capture position, numeric and named aliases, whole-match
  substitution, multibyte values, and patterns with up to 128 groups.
- The Linux routing guide smoke passed 19 cases including priority, method
  selection, static and proxy dispatch, redirects, and strict host routing.

To repeat the checks:

```sh
cargo test --locked -p fluxheim-server --features tls-rustls --lib regex_contract
cargo test --locked -p fluxheim-config --lib routing_guide
cargo build --locked --no-default-features --features profile-web-server --bin fluxheim
python3 scripts/smoke_routing_examples.py
```
