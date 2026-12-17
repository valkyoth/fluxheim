# WebSocket Proxying

WebSocket starts with an HTTP/1.1 request and, after a successful 101 upgrade,
becomes a bidirectional byte stream. Fluxheim can tunnel that stream to an
HTTP/1 origin, including an HTTPS origin when outbound TLS is configured.
It does not interpret application messages or provide a message broker.

If the proxy has [external authorization](external-authorization.md#websocket-upgrades)
enabled, the handshake must pass it before Fluxheim contacts an origin. This
does not authorize individual WebSocket messages. The application remains
responsible for message permissions and for sessions revoked after upgrade.

**Plan for simultaneous tunnels.** Each upgrade occupies the applicable
vhost and route slots through the upstream handshake and until the relay ends.
With `max_in_flight = 1` and `queue_timeout_ms = 0`, a second upgrade is
rejected while the first is active. Short HTTP requests share the same vhost
budget. See [admission limits](rate-and-concurrency-limits.md) for sizing
and bounded waiting.

## Configure A Dedicated Route

The complete [local recipe](../../examples/proxy/websocket.toml) uses a loopback
listener and an origin on port 9001. Its route is:

```toml
[[vhosts.routes]]
name = "socket"
path_prefix = "/socket/"

[vhosts.routes.proxy]
upstreams = ["127.0.0.1:9001"]
upstream_http_version = "http1"
websocket = true
connect_timeout_secs = 2
send_timeout_secs = 2
read_timeout_secs = 30
```

Keep `websocket = false` (the default) for ordinary HTTP routes. The setting
also exists on root/vhost proxy blocks, but a dedicated route makes the boundary
clearer. Do not strip the prefix unless your application expects another path.
Run `fluxheim --config examples/proxy/websocket.toml --validate-config` with the
binary you deploy; use the `proxy` feature/profile. No separate WebSocket Cargo
feature or TOML subsection is needed.

For public `wss://` service, configure the normal [TLS listener](tls.md). To
encrypt the separate origin connection, configure [upstream TLS](upstream-tls.md).
TLS on one side does not enable TLS on the other. HTTP/2 extended CONNECT
WebSockets are not supported by this HTTP/1 upgrade path.

## Wasm Handshake Policy

To allow or deny an upgrade with a [Wasm policy](wasm-extensibility.md),
attach just the access decision to the dedicated route. This fragment assumes
that your enabled plugin `socket_access` declares that phase:

```toml
[[wasm.attachments]]
plugin = "socket_access"
vhost = "app"
route = "socket"
phases = ["access-decision"]
```

Omitting `phases` inherits **all** the plugin's phases. Fluxheim rejects
route-decision and request/response-header hooks on WebSocket-enabled proxy
scopes, including vhost-wide attachments when any proxy route enables
WebSocket. Keep those hooks on HTTP-only routes, even in fail-open mode.
An access denial returns 403 before origin contact; an execution error returns
503. Allowing the handshake does not authorize later messages.
See the [ABI reference](../reference/wasm-policy-abi.md#websocket-upgrades).

## Upgrade And Message Behavior

Use an HTTP/1.1 GET with `Upgrade: websocket`, `Connection: Upgrade`, a
single `Sec-WebSocket-Version: 13` and one `Sec-WebSocket-Key` containing
16 random bytes encoded in standard Base64. Use a fresh key per connection.
Do not send a request body or trailers. Fluxheim rejects malformed offers on
the upgrade path with 400 before contacting the WebSocket origin. Request
header rules must not replace the key or change the offered subprotocols.

WebSocket upgrades never act as cache peer lookups or traffic mirrors.
If peer authentication is required, an invalid peer request receives 403.
Otherwise Fluxheim strips `X-Fluxheim-Peer-Fill`, all `X-Fluxheim-Peer-Fill-*`
fields, `X-Fluxheim-Mirror` and `X-Fluxheim-Mirror-Signature` before external
authorization. These fields cannot be forwarded to the WebSocket origin,
even through request header rules.

Fluxheim checks the origin's HTTP/1.1 101, Connection and Upgrade fields and
computes the expected `Sec-WebSocket-Accept` from the client key. This check
confirms the handshake, **not** the user's identity. Keep application
authentication and origin checks enabled.

- A client may offer up to 32 distinct subprotocol tokens. For example, with
  `Sec-WebSocket-Protocol: chat, binary`, the origin may select `chat`, select
  `binary`, or select neither. `Chat` and a list of both are invalid answers.
- Extension offers such as `permessage-deflate` are stripped. The origin must
  not select an extension. Clients that require compression cannot use this
  tunnel.
- Fluxheim rebuilds the 101 with Connection, Upgrade, the verified accept and
  any selected subprotocol. It does not forward `Set-Cookie`, other origin
  fields or ordinary response-header rewrites. Establish cookies on a normal
  HTTP route before opening the socket.
- The proxy uses one origin per handshake, with no redirect following, retry
  or failover mid-tunnel. It retains bytes read ahead in both directions and
  forwards them only after a valid upgrade. Cache, mirror and HTTP body
  processing do not apply to frames. The endpoints handle masking, message
  limits, close frames and reconnects.

## Timeouts Are Not All Idle Timers

`connect_timeout_secs` controls connection setup. `send_timeout_secs` bounds
the request write and separately the transfer of any initial client bytes.
`read_timeout_secs` covers the origin's complete handshake reply, including
any rejection body. Sending the handshake to the client is bounded by the
shorter of the downstream write and total response timeouts (a missing write
timeout falls back to 30 seconds).

After setup, `read_timeout_secs` starts again as an **absolute tunnel lifetime**.
The example's active tunnel closes after roughly 30 seconds even if messages
are flowing. That is also the default. Choose a value up to 86400 seconds and
plan for reconnects.

## Rejection And Troubleshooting

Check [handshake and tunnel metrics](metrics.md#websocket-and-grpc) separately.
A written 101 opens a tunnel, even if it later fails. Failed handshakes never
increment active tunnels. The access event is produced at the end of the
tunnel, so a busy server can have more successful handshakes than completed
access events in a short time window.

A valid non-101 reply stays HTTP. Fluxheim returns the status and body,
adds `Cache-Control: no-store`, and closes the client connection. It preserves
only end-to-end `WWW-Authenticate`, `Retry-After`, `Location`, `Content-Type`,
`Content-Encoding`, `Content-Language` and `Sec-WebSocket-Version` fields,
with fresh HTTP framing. The same cookie and response-rewrite restrictions
apply as for a 101. Browser WebSocket APIs may hide rejection details from
JavaScript even when the HTTP response arrived.

| Result | What to check |
| --- | --- |
| 401 or 403 | Check the user's session and the authorization service or origin decision. |
| 3xx | Fluxheim relays the redirect, not a second upgrade. Connect directly to the intended WebSocket URL. |
| 502 | Check origin connectivity, accept and subprotocol values, framing and rejection size. The body limit is the smaller of 64 KiB and the upstream body limit. |
| 503 | Check pool membership, readiness and capacity. |
| 504 | Check setup timeouts, including a stalled origin rejection body. |

Check these separately:

1. The route matched and `websocket = true` is on that route's proxy.
2. Both public and origin TLS policies match their respective endpoints.
3. The client really uses HTTP/1.1 upgrade and the origin accepts that path.
4. Check whether the origin was contacted: external authorization can deny
   the handshake before that point.
5. Disconnect timing matches the absolute tunnel lifetime, not an idle timer.

The [live protocol smoke](../../scripts/smoke_protocol_examples.py) sends a
valid handshake and a fixed masked text frame through the actual local binary,
verifies the echo and checks the origin's 403 status and body. It is a bounded wire fixture,
not a complete WebSocket interoperability or browser conformance suite.
See the [coverage ledger](../reference/documentation-coverage.md) for remaining
platform and correction qualification.
