# Rate and Concurrency Limits

Rate limits control how frequently a client can start work. Concurrency limits
control how many admitted requests or tunnels may be active at once. They solve different
problems and often belong together: a slow origin can exhaust capacity even at
a modest request rate, while a fast origin can receive too many requests without
ever reaching a concurrency cap.

Both are local to a Fluxheim process and configured per vhost and/or route.
They are not distributed quotas, billing counters or application authentication.
Use [access policy](access-control.md) and application authorization separately.
TCP stream limits and PHP-pool capacity have separate controls.

**Upgrade note:** A slow download or long-lived WebSocket now keeps its slot
after the handler returns. Size shared vhost limits for the expected number of
simultaneous transfers and tunnels, with headroom for short requests. Consider
a separate, lower route cap for long-lived traffic.

Do not treat these settings as a complete connection or memory ceiling. Keep independently qualified listener,
upstream and deployment-level resource controls in place.

## Start With a Small Local Example

The [complete recipe](../../examples/limits/local.toml) forwards to a loopback
origin on port 9001. The vhost allows one active request and rejects excess work
immediately. `/limited` additionally allows one request per second per client,
with an initial burst of one. Other paths have no rate limit in this demo.

```toml
[vhosts.concurrency]
enabled = true
max_in_flight = 1
max_queue = 0
queue_timeout_ms = 0
status = 503

[[vhosts.routes]]
name = "limited"
path_prefix = "/limited"
[vhosts.routes.proxy]
upstreams = ["127.0.0.1:9001"]
[vhosts.routes.rate_limit]
enabled = true
requests_per_second = 1
burst = 1
status = 429
```

These tiny values make tests observable; they are not recommended production
capacity. Measure origin latency, resource use and burst requirements before
choosing production limits. Requests from users behind the same NAT may share
one client-IP bucket.

## Every Rate-Limit Option

The fields are identical under `[vhosts.rate_limit]` and
`[vhosts.routes.rate_limit]`. There is no global `[rate_limit]` table.

| Field | Default | Meaning / validation when enabled |
| --- | --- | --- |
| `enabled` | `false` | Activate this scope's token buckets. |
| `requests_per_second` | `0` | Refill rate; must be an integer from 1 to 1,000,000 when enabled. |
| `burst` | `0` | Bucket capacity, not extra requests added to the rate. Zero uses requests_per_second; otherwise 1 to 1,000,000. New buckets start full. |
| `status` | `429` | HTTP rejection code; any integer 400 through 599 is accepted. |
| `table_max_entries` | `65536` | Strict total number of client identities for this policy; 1 to 1,000,000. |
| `entry_ttl_secs` | `300` | Inactive-entry cleanup threshold; 1 to 86,400 seconds. Not a periodic reset of every bucket. |
| `mode` | `nodelay` | `nodelay` spends available tokens or rejects; `delay` reserves future capacity and waits within limits. |
| `max_delay_ms` | `1000` | Maximum individual rate-delay decision. At most 60,000; must be positive in delay mode. Zero is accepted in nodelay mode. |
| `reject_indeterminate` | `false` | Reject when client IP is unavailable; otherwise missing identities share one anonymous bucket in this scope. |

Unknown fields and invalid TOML types/enums fail parsing. Disabled rate policy
skips these numeric validation checks; revalidate before enabling it. Disabled
does not mean permissive parsing of unknown names or arbitrary types.

### Token-Bucket Behavior

For example, `requests_per_second = 10` and `burst = 20` starts with 20 tokens,
consumes one per admitted rate decision, and replenishes continuously at ten
per second up to 20. It is not a fixed calendar-second counter. The bucket is
per IPv4 address or IPv6 /64, not per URL, method, login, request ID or API key.
IPv4-mapped IPv6 addresses use their IPv4 address. Devices on the same
IPv6 /64 share tokens, even if they use different temporary addresses.

With no trusted proxy context, the socket peer determines the client. Only
configured trusted peers may supply the forwarded chain used by ACL/rate
selection. [Request forwarding](request-headers.md) explains the same
client selection used for generated headers; do not widen trust to evade a shared bucket.
In privacy builds, forwarded-header restoration is disabled, so a proxy may
share one peer-IP bucket. Existing validated listener effective context remains
distinct from trusting an arbitrary HTTP header.

Newly constructed policies start with empty tables/full new buckets. State is
in memory, not durable or shared between processes. Restart or policy
reconstruction is not a way to preserve a strict long-term client quota.

### Delay Mode

```toml
[vhosts.rate_limit]
enabled = true
requests_per_second = 20
burst = 10
mode = "delay"
max_delay_ms = 250
reject_indeterminate = true
```

Available tokens still proceed immediately. When depleted, delay mode reserves
future tokens and sleeps; it rejects when debt is already at the burst boundary
or the calculated wait exceeds max_delay_ms. This is not an unlimited queue.
Cancelling a delayed request does not refund its reserved rate token; elapsed
time refills the bucket normally.

Pair delay mode with enabled concurrency limits. Request processing, including WebSocket upgrades,
holds the vhost permit during vhost delay and the relevant route permits during
route delay. Without enabled concurrency controls, a short sleep is not by itself
a bound on the total number of tasks. Different scopes have separate waits;
max_delay_ms is not a single end-to-end request deadline.

### Table Size and Cleanup

Count the distinct clients likely to be active within the idle period, not
just requests per second. For example, to track at most 10,000 clients on
one route, with an idle threshold of two minutes:

```toml
[vhosts.routes.rate_limit]
enabled = true
requests_per_second = 5
burst = 10
table_max_entries = 10000
entry_ttl_secs = 120
```

The 16 internal shards share one budget. A single busy shard may use all
10,000 slots. A limit of 1 tracks only one identity individually, including
the shared anonymous identity if used. Existing clients continue using their
own buckets. When all slots are occupied, a new identity uses the overflow
bucket of its shard. Each of the 16 shards has one such bucket with the same
rate, burst and delay policy. In this example, clients in the same overflow
bucket share 5 requests per second and a burst of 10. Across all shards that
allows up to 80 additional requests per second sustained. A busy client can
exhaust its shard's allowance but cannot spend another shard's tokens.
If enough clients exhaust all 16 overflow buckets, new visitors can still
receive 429 (or the configured rejection status) until tokens refill or a
table slot becomes available. Size `table_max_entries` for the expected
active client population, not just the request rate.
Storage allocation failure still rejects. There is no waiting list or
guaranteed admission order. Each policy has its own budget per process;
the setting bounds identities, not bytes or allocator capacity.

At capacity, a new identity triggers one bounded cleanup attempt. Fluxheim
rotates across shards, skipping busy ones. It checks up to 128 entries in
one shard, at most once per second per shard. Cleanup removes a bucket only
when its idle time exceeds `entry_ttl_secs` **and** its tokens have completely
refilled. This prevents a short TTL from resetting a large burst or cancelling
delay debt. Rejected checks of a known identity refresh its last-seen time.
Idle entries may remain until later scans, so retries can still be rejected
after the TTL.

## Every Concurrency Option

The same settings work under `[vhosts.concurrency]` and
`[vhosts.routes.concurrency]`.

| Field | Default | Meaning / validation when enabled |
| --- | --- | --- |
| `enabled` | `false` | Activate this scope's shared semaphore and waiting count. |
| `max_in_flight` | `0` | Active requests and tunnels; 1 to 1,000,000 when enabled. Shared across client IPs. |
| `max_queue` | `0` | Waiting tasks; 0 to 1,000,000. Zero derives min(4 * max_in_flight, 1,000,000), rather than disabling the queue. |
| `status` | `503` | Rejection code; 400 through 599. |
| `queue_timeout_ms` | `0` | Zero rejects immediately when no permit is available. Positive values allow waiting, at most 60,000 milliseconds per acquisition. |

To disable waiting, use **queue_timeout_ms = 0**, not max_queue = 0.
A small bounded queue can absorb a short spike:

```toml
[vhosts.concurrency]
enabled = true
max_in_flight = 32
max_queue = 16
queue_timeout_ms = 100
status = 503
```

When active capacity is exhausted, a request joins only if a queue slot is
available. It rejects immediately when the queue is full, or on timeout while
waiting. Dropping a queued acquisition releases its queue slot; dropping a held
permit releases active capacity. A cloned handler shares these budgets, rather
than creating fresh capacity for each connection. Disabled policies skip numeric
validation just as rate policies do.

An admitted vhost request may hold its vhost permit while waiting for a route
permit. Therefore one busy route can consume shared vhost capacity. Queue sizes
are per scope and not one global memory allocation budget.

### When a Slot Becomes Free

An admitted request holds each acquired slot during work and downstream
response writing. This includes locally generated errors after admission.
A write failure, timeout or cancellation ends that work and releases its slots.

| Traffic | How long is a slot held? |
| --- | --- |
| HTTP/1.1 | Through the response write and flush. An idle keep-alive connection uses no request slot. |
| HTTP/2 | Per stream, including waits for send capacity, until the final data or trailers are handed to the HTTP/2 transport. |
| [Streaming gRPC](grpc.md) | Through the streamed exchange, not just the initial response headers. |
| [WebSocket](websocket.md) | Through the upstream handshake and the lifetime of the tunnel, including graceful draining. |

A finished write does not prove that the remote application read the bytes.
These are not TCP connection limits or a limit on clients still sending request
headers. A client disconnect frees capacity when Fluxheim detects it and the
work ends; keep finite transport timeouts.

For example, use the following on a dedicated WebSocket route to admit up to
20 simultaneous upgrades or tunnels. The next request receives 503 immediately
while all slots are occupied, without opening another origin connection.

```toml
[vhosts.routes.concurrency]
enabled = true
max_in_flight = 20
queue_timeout_ms = 0
status = 503
```

## Scope, Ordering and Rejections

Before HTTP routing, each native TCP listener defaults to 1,024 connections
total and 128 per IPv4 address or IPv6 /64. To adjust the per-client
allowance (1 to 1,024), set it before starting the listener:

```toml
[server.limits]
max_connections_per_client = 256
```

With [PROXY protocol](proxy-protocol.md), the proxy has a separate allowance
of the same size for pending preambles. A validated connection counts against
the reported client instead, or the direct peer if no source was supplied.
The total limit applies throughout. HTTP forwarding headers arrive too late
to change connection admission. Without PROXY protocol, clients behind the
same reverse proxy or NAT share the direct peer's allowance.

Prefer PROXY protocol for connection limits by original client. For a
[header-only balancer](proxy-protocol.md#header-only-load-balancers), set
`server.limits.max_connections_per_trusted_proxy` to its aggregate concurrent
socket budget (1 to 1,024). It requires a nonempty `server.trusted_proxies`
list and `server.proxy_protocol = "off"`. Omit it to keep the ordinary
per-client limit for every peer. Changes require a process restart or upgrade.

With that setting, each trusted balancer gets a separate counter keyed by
its direct socket IP. Two trusted IPv6 addresses in one /64 get independent
allowances. An IPv4 address and its IPv4-mapped IPv6 form count as one.
Ordinary IPv6 clients still share their /64 limit. All counters draw from
the same 1,024 sockets per listener. Leave headroom for other traffic:
one proxy with a limit of 1,024 can fill the listener. The proxy allowance
does not guarantee fairness among visitors behind that proxy.

TCP admission warnings identify the limit reached: `scope=listener` for
the total, `scope=client` for direct peers or clients identified by a trusted
PROXY preamble, `scope=trusted-proxy` for the
header-only allowance, or `scope=pending-proxy-preamble` while waiting for
PROXY protocol metadata. The accompanying `limit` is the cap for that scope.
The logged `peer` is always the direct socket peer, not the forwarded address.

Fluxheim emits at most one connection-capacity warning per second per listening
socket across native HTTP, HTTPS and Unix listeners. A warning shows one refusal;
other limits may also have been reached during that second. For the full count,
monitor [`fluxheim_listener_connections_total{outcome="rejected"}`](metrics.md).
Warning suppression does not suppress the counter.

Restrict `server.trusted_proxies` to the actual balancers, have them replace
untrusted forwarding headers, and apply a vhost or route rate limit to
the verified request identity. A single HTTP/2 connection may carry many
such identities. In privacy mode enforce those visitor limits at the balancer.

HTTP requests and WebSocket upgrades check access first, then acquire vhost concurrency,
check/wait for vhost rate, acquire route concurrency and check/wait for route
rate before executing the selected action. Both vhost and route limits apply;
disabling a route limiter does not disable its vhost limiter. Different route
policies have separate state, while the vhost rate budget spans its routes.

An alternate [decoded or parameter-free path](routing.md) that selects a
different route or fallback returns 400 before admission, including on WebSocket
upgrades. Otherwise the selected route is charged only once.

Rate consumption is not transactional across scopes. For example, a vhost token
already spent is not refunded if route admission later rejects. Failed origin
requests also consume admission. ACL rejections occur before rate consumption;
requests with no action can return 404 before admission. These are not successful
response quotas.

Generated rate and concurrency rejections include `Retry-After: 1`. It is a fixed
hint, not an exact next-slot calculation; selected status numbers may differ from
the generic HTTP/1 reason phrase. Ordinary HTTP/1 rejection closes the connection.
Only the [early rejection header subset](response-headers.md) applies, not the full
response policy.

With metrics enabled outside privacy mode, `fluxheim_edge_policy_events_total`
counts each enabled scope evaluated: `rate_limit` reports `allow`, `delay` or
`reject`; `concurrency` reports `allow` after acquisition or `reject` for a
full/expired queue. Cancellation while queued is not a rejection. A rate delay
is counted when decided, even if the request later disconnects. Vhost and route
counts are separate decisions, not unique requests. Inspect response codes as well
as [operational metrics](observability.md).

## Test and Troubleshoot

With the local origin available:

```bash
fluxheim --config examples/limits/local.toml --validate-config
fluxheim --config examples/limits/local.toml
curl -i -H 'Host: api.example.test' http://127.0.0.1:8080/limited
curl -i -H 'Host: api.example.test' http://127.0.0.1:8080/limited
```

Two requests within one refill interval should show a successful first response
and a 429 second response. A slow human pause may refill the token, so use the
bounded automated smoke for repeatable rejection, queued work and recovery:

```bash
cargo build --locked --bin fluxheim --no-default-features --features proxy,web,tls-rustls
python3 scripts/test_admission_examples.py
python3 scripts/smoke_admission_examples.py
```

The smoke starts actual loopback server/origin processes, holds a request with
explicit synchronization, checks exact table sizes and observes rejection and
recovery. It also keeps a WebSocket open, verifies the next upgrade is denied,
then closes the first and retries successfully. Native unit tests separately cover cancellation, queue fullness,
missing identity and frozen token accounting. A local functional smoke is not a
load benchmark, native-platform qualification or denial-of-service guarantee.

| Symptom | Check |
| --- | --- |
| Many users share 429s | NAT/proxy peer identity, trusted-proxy configuration, privacy behavior and vhost-wide bucket. |
| A new client is rejected despite low rate | Check distinct identities across the scope. Cleanup requires both idle time and a refilled bucket. |
| max_queue = 0 still waits | Zero derives queue capacity; set queue_timeout_ms to zero to disable waiting. |
| 503 while another route is busy | Shared vhost concurrency, including its delayed or route-waiting requests. |
| Delayed client retries too soon | Retry-After is fixed, scopes are independent, and consumed tokens are not refunded. |
| Unexpected 503 on a short request | Check for long-lived downloads, gRPC calls and WebSocket tunnels sharing the vhost. |
| Counters stay empty | Check metrics, privacy mode and whether the request reached the enabled policy. |
