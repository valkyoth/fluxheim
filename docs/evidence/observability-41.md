# Authenticated Header Ownership Qualification

The [authorization guide](../guides/external-authorization.md#who-supplies-identity)
describes the output contract and cache migration.

- A loopback authorizer and application observed the credential and final
  identity separately. HTTP/1 and HTTP/2 used the same proxy cache: Alice
  and Bob each received a MISS followed by their own HIT across protocols.
  The application sent no `Vary`. An optional anonymous response stayed
  separate; a missing required identity could not serve the already-warm URL.
- Blank, repeated and connection-specific outputs failed closed. Post-auth
  proxy header settings could not supply an omitted identity or overwrite a
  returned one. Tests also cover mixed-case input, trailers, reserved output
  names, configuration fragment merges and incompatible cache configurations.
- WebSocket tests exercised root, vhost and rewritten-route proxy actions
  with static and managed origins. A successful authorization without the
  required user returned 502 before origin contact; a valid identity reached
  the application and the tunnel exchanged bytes.
- The server suite ran natively on Linux x86_64, macOS arm64 and Windows x64.
  The focused socket tests also passed in a non-root Debian container with
  loopback-only networking, capabilities dropped and a private fixture mount.
  No external identity provider or per-message authorization is implied.

```sh
cargo test --locked -p fluxheim-server --features auth-request,load-balancer --lib auth_contract
cargo test --locked -p fluxheim-config --lib conf_d_proxy_nested
```
