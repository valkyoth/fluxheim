# gRPC Routes And Current Limits

gRPC uses HTTP/2 to carry RPC messages and trailing metadata. An HTTP 200 alone
does **not** mean an RPC succeeded: the final `grpc-status` usually arrives in
response trailers. With HTTP/2 on both sides, Fluxheim supports **buffered
unary calls**. For example, an origin can return HTTP 200 and then
`grpc-status: 7`. The client receives `PERMISSION_DENIED`, not a successful
RPC. HTTP access logs and HTTP metrics still report 200; monitor RPC outcomes
in the application too.

Fluxheim generates `te: trailers` on upstream H2 gRPC POSTs. It passes through
the final status, message and repeated binary metadata, including a trailers-only
error sent as the first and only header block. Missing status is not converted
to success. Header limits and configured response-field removals still apply.
Do not remove or overwrite RPC status fields. Responses with trailing fields
skip proxy cache storage and HTTP response compression.

**Streaming limitation:** Fluxheim collects the request and response bodies
before forwarding them. Do not rely on incremental delivery, long-lived server
streams or bidirectional exchanges. Increasing buffer limits does not change this.

## Configure The Existing Route Filter

The complete [local configuration](../../examples/proxy/grpc.toml) demonstrates
the fields without exposing a public service:

```toml
[[vhosts.routes]]
name = "rpc"
path_prefix = "/example.Greeter/"

[vhosts.routes.grpc]
enabled = true
require_content_type = true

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

Validation requires a proxy action with `http2` or `http1-and-http2`, and rejects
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
- The filter does not require that the original downstream request was H2;
  HTTP/1 POST can reach it too. The HTTP/1 writer does not forward trailing
  fields or turn them into initial headers. Use HTTP/2 for native gRPC.

## HTTP/2 On Both Sides

The recipe's plain `server.listen` is useful for inspecting the route's method
and media-type rejection. It is **not a downstream h2c listener recipe**. For a
real HTTP/2 client, configure `server.tls_listen` and TLS ALPN using the
[TLS guide](tls.md); keep SNI, vhost host names and certificate identity aligned.

On the origin side, `upstream_http_version = "http2"` without TLS means cleartext
H2 prior knowledge. Use that only for a deliberately local/private origin that
supports it. For an encrypted origin add verified [upstream TLS](upstream-tls.md).
Avoid treating the h2c OPTIONS upgrade probe as a gRPC compatibility mechanism.

HTTP/2 headers, concurrent streams, body retention and deadlines remain bounded.
`read_timeout_secs` is a transport policy, not an implementation of the
application's `grpc-timeout` semantics. An incoming deadline header can be
forwarded to the origin; do not assume Fluxheim schedules a complete RPC deadline
from it. Compression and HTTP status handling are not substitutes for gRPC
message compression and final RPC status.

## Verify Unary Calls

From the repository root, with `grpcio-tools==1.86.0` installed in a Python
virtual environment, run:

```sh
cargo build --locked --no-default-features --features proxy,tls-rustls --bin fluxheim
python3 scripts/smoke_grpc_trailers.py
```

The [smoke test](../../scripts/smoke_grpc_trailers.py) generates a client and
server for the example service and verifies success, denial and repeated binary
metadata through a local TLS listener. The [routed H2 tests](../../crates/fluxheim-server/src/native_grpc_contract_tests.rs)
also cover resets, missing status and excessive trailer counts.
[Load-balancer gRPC health checks](load-balancer.md) are separate from RPC routing.
