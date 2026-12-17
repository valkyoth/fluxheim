# gRPC Routes And Current Limits

gRPC uses HTTP/2 to carry RPC messages and trailing metadata. An HTTP 200 alone
does **not** mean an RPC succeeded: the final `grpc-status` usually arrives in
response trailers. With HTTP/2 on both sides, Fluxheim supports unary,
server-streaming, client-streaming and bidirectional calls. For example, an origin can return HTTP 200 and then
`grpc-status: 7`. The client receives `PERMISSION_DENIED`, not a successful
RPC. HTTP access logs and HTTP metrics still report 200; monitor RPC outcomes
in the application too.

Fluxheim generates `te: trailers` on upstream H2 gRPC POSTs. It passes through
the final status, message and repeated binary metadata, including a trailers-only
error sent as the first and only header block. Missing status is not converted
to success. Header limits and configured response-field removals still apply.
Do not remove or overwrite RPC status fields. Responses with trailing fields
skip proxy cache storage and HTTP response compression.

## Choose A Body Mode

- Leave `streaming = false` (the default) for buffered unary RPCs. Fluxheim
  finishes reading the request before contacting the origin and receives the
  full reply before sending it. This lets it report a bad origin response as
  an HTTP error before delivering any data.
- Use `streaming = true` for incremental RPCs. A client can receive a chat
  reply before sending the next message, or watch events without waiting
  for the server to close the call. Unary calls also work on this route.
  A reset, deadline or invalid trailer after delivery begins can interrupt
  the stream. Treat a missing final status as a failed call, even if some
  messages arrived. Never retry a partially processed RPC without application
  knowledge of whether it is safe.

## Configure The Route

The complete [local configuration](../../examples/proxy/grpc.toml) demonstrates
the fields without exposing a public service:

```toml
[[vhosts.routes]]
name = "rpc"
path_prefix = "/example.Greeter/"

[vhosts.routes.grpc]
enabled = true
require_content_type = true
streaming = true

[vhosts.routes.proxy]
upstreams = ["127.0.0.1:9001"]
upstream_http_version = "http2"
upstream_h2_max_streams = 32
read_timeout_secs = 30
send_timeout_secs = 30

[vhosts.routes.cache]
enabled = false
```

The route path follows the service/method shape, for example
`/example.Greeter/Hello`. Do not casually rewrite it. These are the only gRPC
route fields:

| Field | Meaning |
| --- | --- |
| `enabled` | Default false; applies the gRPC method/content-type guard to a proxy route |
| `require_content_type` | Default true; must remain true when enabled |
| `streaming` | Default false; enable incremental delivery with HTTP/2 on both hops |

Streaming requires enabled gRPC and an explicit `http2` proxy without h2c
upgrade, WebSocket takeover or load-balancer retries. Calls are never replayed.
For buffered calls validation requires a proxy action with `http2` or `http1-and-http2`, and rejects
explicitly enabled route caching. Prefer explicit `http2` for known RPC origins;
mixed-mode fallback permits an HTTP/1 origin connection, which cannot carry
native gRPC. See [reverse proxy](reverse-proxy.md) for pool limits. Disable response caching
at all applicable scopes, not just on the route.

No separate `grpc` Cargo feature is needed for this route filter. Use a proxy
binary; add a supported TLS backend for HTTPS. There is no protobuf schema
registry, reflection server, JSON transcoding or gRPC-Web translation in this
setting.

## What The Filter Actually Checks

- Methods other than POST produce HTTP 405 with `Allow: POST` and diagnostic
  gRPC status/message headers.
- A missing, duplicate or unaccepted Content-Type produces HTTP 415. Accepted
  media types are case-insensitive `application/grpc` and the
  `application/grpc+` prefix, with optional parameters. This is not protobuf
  payload validation.
- Streaming requires HTTP/2. With streaming disabled, an HTTP/1 POST can
  reach the filter too. The HTTP/1 writer does not forward trailing
  fields or turn them into initial headers. Use HTTP/2 for native gRPC.

## HTTP/2 On Both Sides

The recipe's plain `server.listen` is useful for inspecting the route's method
and media-type rejection. It is **not a downstream h2c listener recipe**. For a
real HTTP/2 client, configure `server.tls_listen` and TLS ALPN using the
[TLS guide](tls.md); keep SNI, vhost host names and certificate identity aligned.
For example, add `tls_listen = ["127.0.0.1:8443"]` to the existing `[server]`
section and add these tables using your own service certificate and key:

```toml
[tls]
enabled = true
backend = "rustls"
alpn = "http1-and-http2"

[[tls.certificates]]
cert_path = "/etc/fluxheim/tls/app.crt"
key_path = "/etc/fluxheim/tls/app.key"
```

On the origin side, `upstream_http_version = "http2"` without TLS means cleartext
H2 prior knowledge. Use that only for a deliberately local/private origin that
supports it. For an encrypted origin add verified [upstream TLS](upstream-tls.md).
Avoid treating the h2c OPTIONS upgrade probe as a gRPC compatibility mechanism.

## Streaming Limits

A stream relays opaque HTTP/2 DATA, not decoded protobuf messages. The gateway
waits for outbound flow-control capacity before returning inbound credit.
Per-connection limits, the upstream stream pool, route and vhost concurrency
limits and a separate process limit apply. Set
[`server.process.max_grpc_streams`](service-lifecycle.md#size-streaming-and-upload-capacity)
to 1 through 1024 (default 256). This counts calls using the streaming
transport, including unary RPCs on a streaming route. Buffered unary
routes do not use these slots. After
route admission and authorization, each effective IPv4 address or IPv6 /64
can hold up to 16 streaming calls across the process. Unknown addresses
share a limit. Saturation returns HTTP 503 before opening the upstream call.
Clients behind the same proxy may share capacity unless trusted forwarding
is configured. A live call
occupies its [concurrency slots](rate-and-concurrency-limits.md) until the
relay ends, even after response headers have been sent. Size limits
apply to the **sum of DATA bytes** in each direction, not to each message.
Request metadata belongs in the initial headers. Native gRPC requests end with
DATA; late request trailers are rejected. Responses can use trailing metadata.
HTTP compression and whole-body digests are not generated for streamed replies.

The current HTTP/2 handler lifetime caps a streaming call at 30 seconds in the
standard listener. A shorter client `grpc-timeout` shortens this absolute
deadline; receiving a message does not extend it. Request body, upstream
read/write and downstream send limits can end a call sooner. Cancellation stops
the exchange, not work that the application already committed. For subscriptions
longer than these bounds, design an explicit resume mechanism. Buffered mode
only forwards the application deadline header.

## Observe RPCs

Use [the gRPC counters and duration histogram](metrics.md#websocket-and-grpc)
to separate HTTP success from RPC success. For example, HTTP 200 with
`grpc-status: 7` counts under status `7`, not `0`. A call cancelled before
delivery completes counts as cancelled. Streaming mode identifies the route
setting, not whether one or both peers sent several messages.

## Verify All Four Shapes

From the repository root, with `grpcio-tools==1.86.0` installed in a Python
virtual environment, run:

```sh
cargo build --locked --no-default-features --features proxy,tls-rustls --bin fluxheim
python3 scripts/smoke_grpc_trailers.py
```

The [smoke test](../../scripts/smoke_grpc_trailers.py) generates a client and
server for the example service and verifies interleaved delivery, cancellation,
success, denial and repeated binary metadata through a local TLS listener. The [routed H2 tests](../../crates/fluxheim-server/src/native_grpc_contract_tests.rs)
also cover resets, missing status and excessive trailer counts.
[Load-balancer gRPC health checks](load-balancer.md) are separate from RPC routing.
