# External Authorization Request Context

The [authorization input table](../guides/external-authorization.md#forward-only-required-context)
defines which fields come from the connection or routed request.

- A loopback authorization service recorded the actual subrequest at root,
  vhost and rewritten-route proxy scopes. For HTTP/1.1, HTTP/2 over TCP and
  WebSocket upgrades, the recorded URI followed the route rewrite, the scheme
  was HTTP, and a separately allowlisted application field arrived unchanged.
  Repeated inbound IP assertions did not change the result: the sidecar saw
  the direct peer in normal builds and neither IP field in privacy builds,
  whether or not the peer was a configured trusted proxy.
- An executable smoke test used a verified local TLS connection. The sidecar
  saw `https` despite the request carrying `X-Forwarded-Proto: http`.
- Input-builder tests cover requests without a peer, including when an
  effective client address is known, missing or ambiguous Host, and repeated
  Cookie fields. These cases do not require fabricating a missing socket peer
  on a real connection.
- Native server checks ran on Linux x86_64, macOS arm64 and Windows x64.
  The focused socket suite also passed in both profiles inside a non-root
  Debian container with loopback-only networking.

```sh
cargo test --locked -p fluxheim-server --features auth-request,load-balancer --lib auth_
cargo test --locked -p fluxheim-server --features auth-request,privacy-mode,fluxheim-config/privacy-mode,fluxheim-headers/privacy-mode --lib auth_
cargo build --locked --bin fluxheim --features proxy,traffic-mirror,tls-rustls
python3 scripts/smoke_proxy_hooks.py --auth-tls
```
