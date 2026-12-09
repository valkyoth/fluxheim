# External Authorization Timeout Qualification

The [authorization guide](../guides/external-authorization.md#options-and-transport)
documents when each timer starts. These checks use loopback fixtures, not
Internet timeouts or unroutable addresses.

- With a one-second connect limit and a four-second read limit, a TCP peer
  accepted the connection and received the TLS ClientHello, but did not
  complete the handshake. The client reported the connect deadline.
- With the limits reversed, response headers and a response body were each
  delivered gradually. Both failed under their respective read phases, even
  though bytes continued to arrive.
- A delayed response head followed by a trickling body hit the overall
  deadline before the body deadline. The tests check the client's specific
  timeout reason and permit release rather than exact wall-clock timing.
- A running Fluxheim executable returned 502 for a silent HTTP authorizer;
  the application received nothing, and a later allowed request succeeded.
- The native server tests ran on Linux, macOS and Windows. The focused
  authorization suite also passed in a non-root Debian container with
  loopback-only networking. Local DNS and TCP dialing limits are checked in
  the transport configuration; the tests do not simulate an OS resolver outage.

```sh
cargo test --locked -p fluxheim-server --features auth-request,load-balancer --lib auth_
cargo build --locked --bin fluxheim --features proxy,traffic-mirror,tls-rustls
python3 scripts/smoke_proxy_hooks.py
```
