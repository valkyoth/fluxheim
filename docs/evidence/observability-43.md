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
  loopback-only networking.
- A controlled blocking lookup outlived its caller's deadline. With the test
  slots occupied, additional hostname calls failed without invoking lookup,
  numeric IPv4/IPv6 still resolved, and releasing the stalled workers restored
  capacity. A loopback hostname test exercises the actual authorization agent:
  no slot means no authorization; after recovery the service sees its original
  Host header. These tests do not depend on disrupting the machine's DNS.
- Four timed-out workers shared the quota of one authorizer across request
  clones. Further calls on that instance could still use a numeric address;
  another authorizer could resolve a hostname using the remaining process
  capacity. Releasing the workers restored the first instance's capacity.

```sh
cargo test --locked -p fluxheim-server --features auth-request,load-balancer --lib auth_
cargo build --locked --bin fluxheim --features proxy,traffic-mirror,tls-rustls
python3 scripts/smoke_proxy_hooks.py
```
