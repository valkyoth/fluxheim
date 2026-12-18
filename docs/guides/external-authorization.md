# External Authorization For Proxy Requests

An authorization service answers whether a request may reach your application.
Fluxheim calls it first and forwards the application request only after an
accepted response. The service must validate the credential/session; Fluxheim
does not turn a bearer string into a verified user by itself.

This is a proxy-action hook, not the admin API token system or a blanket policy
for static files, PHP, redirects or CORS preflights. Protect each action
explicitly. The binary's `proxy` feature includes native `auth-request` support;
custom server-library builds need that feature.

## WebSocket Upgrades

With `websocket = true` on a protected HTTP/1 proxy, Fluxheim asks the same
authorization service before choosing or connecting to the application server.
An accepted decision applies the configured response headers to the handshake.
A denial returns an ordinary HTTP response and closes the connection; no
tunnel opens. An unavailable authorization service returns 502, or 503 if
authorization capacity is exhausted. This check is per handshake, not per
message after the tunnel opens.

On versions before this correction, keep upgrades disabled or enforce
authorization independently at the origin.

## Who Supplies Identity?

Names in `allow_response_headers` belong to the authorization service. After
an allow, Fluxheim removes all incoming copies of those names from request
headers and trailers, including on an upgrade. If a 204 reply contains no
identity, the origin receives none. On a protected proxy, proxy header-policy
set/append/remove operations cannot replace those outputs.

To require a named user, put the field in **both** lists:

```toml
[vhosts.routes.proxy.auth_request]
enabled = true
url = "http://127.0.0.1:9002/check"
forward_headers = ["authorization"]
allow_response_headers = ["x-auth-request-user", "x-auth-request-team"]
required_response_headers = ["x-auth-request-user"]
```

In this example a successful reply must include one nonblank user; the team
can be omitted. An unusable 2xx reply (missing required field, blank, repeated,
non-text or connection-specific output) returns 502, without contacting the
origin or serving a cache hit. The authorizer should send 401 or 403 for an
ordinary denial. Fluxheim treats each returned field as one opaque value; the
application and authorizer must agree on its meaning. Incoming credentials are
still available to the auth call if explicitly listed in `forward_headers`.
Use application metadata names, not protocol, forwarding or proxy-owned fields.
A downstream `Connection` option nominating an output is rejected with 400.

### Caching Personalized Responses

Leave caching disabled for private pages unless the application explicitly
supports caching. When caching is enabled on an identity-producing proxy,
list **every** auth output in that scope's `vary_request_headers`, and leave
peer fill off. Otherwise Fluxheim rejects the configuration. For the route
above, an opt-in memory cache would look like:

```toml
[vhosts.routes.cache]
enabled = true
vary_request_headers = ["x-auth-request-user", "x-auth-request-team"]
[vhosts.routes.cache.memory]
enabled = true
```

Authorization still runs on hits. The final authenticated values (including an
absent optional value) select the variant; normal cache admission and credential
bypass rules still apply. Include any *other* inputs that change the response as
well. Existing persistent caches under configurations with auth outputs start
cold on upgrade; old files are not erased.

## Configure A Protected Application

Use the complete [auth recipe](../../examples/proxy/auth.toml). It listens on
loopback for `app.example.test`, forwards to port 9001 and asks a sidecar on
9002. Its essential fragment under an existing vhost is:

```toml
[[vhosts.routes]]
name = "protected"
path_prefix = "/"

[vhosts.routes.headers.request]
remove = ["x-auth-request-user"]

[vhosts.routes.proxy]
upstreams = ["127.0.0.1:9001"]
websocket = false

[vhosts.routes.proxy.auth_request]
enabled = true
url = "http://127.0.0.1:9002/check"
forward_headers = ["authorization", "cookie", "x-original-uri", "x-forwarded-host", "x-forwarded-proto"]
allow_response_headers = ["x-auth-request-user"]
connect_timeout_secs = 1
read_timeout_secs = 2
max_response_bytes = "1KiB"
max_in_flight = 8
```

The explicit route's header stage removes the untrusted identity before auth;
an accepted auth reply can then supply it. Strip **every** identity/role header
the application trusts. Moving removal to a later stage is not equivalent: it
could remove the newly authorized identity. Do not authenticate applications
using arbitrary client-supplied headers.

The sidecar receives GET `/check`, not the application method or body. The real
POST/body reaches the origin after authorization. Method/body-dependent
authorization therefore still belongs in the application; this hook has no
built-in method-context header synthesis. Route rewrites and route header
policy have already run, so `x-original-uri` can contain a rewritten target.
See [routing](routing.md). Ordinary requests authorize before proxy cache
lookup too; no auth-decision cache is provided.

## Interpret Responses

| Auth result | Fluxheim behavior |
| --- | --- |
| 2xx with bounded readable body | Allow; inject allowlisted response headers into the origin request |
| 4xx/5xx | Return that status and bounded body; no origin request |
| Other returned status, such as 302 | Return 500; redirects are not followed |
| Transport failure or oversized response | Return 502; no origin request |
| Admission capacity exhausted | Return 503 without unlimited queueing |

Successful bodies are consumed within the limit and discarded. Prefer a small
204 with required identity headers. Denial bodies are client-visible: do not
include secrets or internal diagnostics. `Location`, `WWW-Authenticate` and
cookies are not automatically forwarded to the browser. This is not a complete
browser login/session middleware.

Only allowlist
deliberate application metadata, not Host, Content-Length, Connection or other
protocol-control fields.

## Forward Only Required Context

No client headers go to auth by default. Repeated Cookie fields are joined with
`; `. Only known list fields such as Accept and Accept-Language are joined
with commas. Repeated credentials or ambiguous custom fields return 400
instead of forwarding a combined value. Projection is limited to 128 values
and 64 KiB per field, including separators. The built-in forwarding aliases
are omitted except for the generated context below. Allowlisted credentials remain
sensitive even when sent to an internal service.

| Allowlisted name | Current native source |
| --- | --- |
| `x-original-uri`, `x-forwarded-uri`, `x-auth-request-redirect` | Current target at the proxy hook, not an absolute login URL |
| `x-forwarded-host` | Current request Host (HTTP/2 authority); omitted if absent, blank or ambiguous. This is a requested hostname, not proof of identity. |
| `x-forwarded-proto` | Actual downstream TLS flag, `http` or `https` |
| `x-forwarded-for`, `x-real-ip` | One resolved client IP, as used by access control; omitted in privacy mode |
| Other names | Matching request header values |

Fluxheim never copies client-supplied values of these seven context headers.
**Migration:** If your authorization service previously allowlisted the load
balancer's address, review that policy before upgrading. A verified listener
PROXY address takes priority. Otherwise Fluxheim uses the validated address
from a trusted proxy's X-Forwarded-For chain, or the direct peer if there is
no trusted claim. For example, a trusted proxy at `192.0.2.10` reporting
`198.51.100.7` now produces `198.51.100.7` in both selected IP fields.
See [request headers](request-headers.md) for trust and rejection rules.
If there is no resolved address, or the build enables privacy mode, neither IP
header is sent. Configure your auth service to handle missing context explicitly.
This rule does not redact other allowlisted application headers or cookies.

## Options And Transport

Use `[proxy.auth_request]`, `[vhosts.proxy.auth_request]` or
`[vhosts.routes.proxy.auth_request]` for the intended proxy action. Do not assume
a vhost fallback proxy policy protects every explicit route.

| Field | Default | Meaning / limits |
| --- | --- | --- |
| `enabled` | false | Enable hook; requires URL |
| `url` | absent | HTTPS endpoint with path, or HTTP on numeric loopback only; no userinfo/query/fragment |
| `forward_headers` | empty | At most 32 distinct case-insensitive names sent to auth |
| `allow_response_headers` | empty | At most 32 distinct names copied from successful replies to the origin request |
| `required_response_headers` | empty | Distinct subset of the output allowlist that must be present in a successful reply |
| `connect_timeout_secs` | 2 | Limit for local DNS resolution, and separately for connection setup (TCP, proxy negotiation and TLS). |
| `read_timeout_secs` | 5 | Limit for sending the auth GET headers, receiving the response headers, and reading the response body, each measured separately. |
| `max_response_bytes` | 64 KiB | Body limit, 1 byte through 1 MiB; integer or size string |
| `max_in_flight` | 64 | Per-instance admission ceiling, 1 through 256 |

Both values are whole seconds from 1 through 86400. The entire outbound
exchange also has a deadline equal to their sum, starting at DNS lookup.
For example, with connect set to 1 and read to 5, a silent TLS handshake
gets at most one second, and the entire exchange gets at most six. Receiving
part of a header or body does not restart its timer. A timeout fails closed
with 502; the application does not receive the request.

Each configured auth instance can use up to four DNS slots (fewer if
`max_in_flight` is lower), out of 16 shared across the process. For example,
four stalled lookups in one instance leave 12 slots for other instances.
Separate configurations for the same hostname do not share an instance limit;
several stalled instances can still exhaust the global pool.

A timed-out lookup keeps both slots until the OS returns. If either limit
is reached, new calls needing a lookup fail with 502 rather than queuing.
Numeric addresses bypass DNS; a configured
proxy may still need its own hostname resolved. Hostnames continue to be
resolved on demand and remain the names used for TLS verification.

Per-instance admission is additionally constrained by the process-wide auth
ceiling (256) and shared blocking-work budgets (auth class 96). A configured
ceiling is not guaranteed available capacity. Blocking calls retain their
permits until completion even if the waiting request task is cancelled.

Auth HTTPS uses the separate outbound HTTP client. Main proxy CA, SNI and mTLS
fields do not configure it; this block has no custom CA/client-key equivalents.
HTTPS is required except for HTTP endpoints on `127.0.0.1` or `[::1]`.
Use an explicit loopback address instead of `http://localhost`; use HTTPS
for DNS names and private networks. FIPS/ISO-required mode
restricts the hook to numeric loopback HTTP sidecars; see [FIPS](fips.md).

With metrics enabled outside privacy mode, query
`fluxheim_edge_policy_events_total{policy="auth_request"}`. Each completed
check produces one result: `allow` after identity headers are applied, `deny`
for a denial, or `error` for failures including saturation. A cancelled check
without a decision adds nothing. Ordinary requests and WebSocket upgrades use
the same counter; retries to the application do not repeat the auth decision.

## Test The Integration

```bash
cargo build --locked --bin fluxheim --no-default-features --features proxy,web,tls-rustls,traffic-mirror
python3 scripts/smoke_proxy_hooks.py
```

The harness starts synthetic auth, origin and mirror services on loopback and
uses the actual recipes. It proves allow/deny, non-followed redirects,
oversized-response rejection, body separation and pre-auth identity scrubbing.
Its `Bearer allow` string is a fixture command, not a production auth scheme.

For deployment, test valid/expired/missing/forged credentials, omitted identity,
slow/unavailable auth, cache hits and every enabled transport. The
[native contract tests](../../crates/fluxheim-server/src/native_http1_proxy_tests/auth_contract.rs)
check the headers actually received by the origin.
