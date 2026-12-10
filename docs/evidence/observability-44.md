# Traffic Mirror Request Qualification

The [mirror guide](../guides/traffic-mirroring.md) defines eligibility.
The live gateway smoke compares origin and shadow observations for bodyless,
fixed-length and chunked GETs and an excluded POST. A shadow returning 503
does not change the primary response. Credentials are excluded by default.

Native socket tests send HTTP/2 DATA with no Content-Length, and check a
zero-byte DATA control on the same connection. The shadow receives the control
with its query and two explicitly allowlisted Cookies joined by a semicolon.
A subsequent primary request succeeds while the only shadow slot is busy.
HTTP/1 coverage also checks spoofed mirror markers. Projection tests cover
declared and actual trailers, ambiguous length, non-safe methods and reserved
or connection-nominated headers. These tests are not a delivery guarantee.

The server suite ran natively on Linux x86_64, macOS arm64 and Windows x64.
The focused tests also ran in a non-root Debian container with loopback-only
networking.

```sh
cargo test --locked -p fluxheim-server --features auth-request,traffic-mirror,fluxheim-config/traffic-mirror,load-balancer --lib mirror
cargo build --locked --bin fluxheim --features proxy,traffic-mirror,tls-rustls
python3 scripts/smoke_proxy_hooks.py
```
