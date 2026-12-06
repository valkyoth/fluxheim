# WebSocket authorization qualification

The [handshake contract](../guides/external-authorization.md#websocket-upgrades)
was tested with real loopback TCP connections, separate authorization and
application listeners, and the native HTTP/1 router.

- Root, vhost and rewritten-route proxy actions were exercised with static and
  managed upstreams. The authorization service saw the expected target. Neither
  application listener accepted a connection on denial. After an allow, the
  selected origin received the identity header and exchanged tunnel bytes.
- The regressions cover ordinary HTTP, 401 and 403 denials, an upgrade carrying
  a body, a silent service, a response exceeding the configured byte limit, and
  a downstream disconnect while the authorization worker still holds capacity.
- Linux x86_64, macOS arm64 and Windows x64 passed the server library suite
  with `auth-request,load-balancer`. Each skipped the existing manual capacity
  test. The authorization contract also passed in a non-root, loopback-only
  Podman container with capabilities dropped.

```sh
cargo test --locked -p fluxheim-server --features auth-request,load-balancer --lib
cargo test --locked -p fluxheim-server --no-default-features --lib config_policy_tests
```
