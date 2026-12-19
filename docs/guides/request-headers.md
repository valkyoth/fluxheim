# Request Forwarding and Header Templates

Request policy changes what Fluxheim sends to an application. It can replace
spoofable forwarding fields, remove application-specific identity headers, add
static values and render a limited set of templates. It does not authenticate
the values a client supplied. Response policy and [CORS](cors.md) are separate.

The `[headers]` policy groups the `request`, `response` and `cors` subtables.
This guide describes `[headers.request]`; use the linked guides for the other two.

By default, Fluxheim keeps only incoming field names made of ASCII letters,
digits and hyphens. After HTTP syntax and size checks, it drops other names
before routing or forwarding, including on HTTP/1 upgrades and in HTTP/2
trailers. For example, a backend might map both `X-User` and `X.User` to
`HTTP_X_USER`. The filter does not change field **values**.

For a legacy application that requires underscores, the opt-in is server-wide:

```toml
[server.limits]
allow_underscore_headers = true
```

This permits names such as `api_key`, not dots, tildes or other punctuation.
Underscore aliases of forwarding fields, `X-Auth-Request-*`, `X-Fluxheim-*`,
`X-Original-URI`, `Content-Length` and hop-by-hop fields are still dropped.
When removing or replacing protected fields, Fluxheim treats hyphens and
underscores as equivalent. For example, if the authorizer owns `X-Org-ID`,
the client cannot supply `X_Org-ID` in its place.

Requests that retain an underscore in a field name bypass the
[shared proxy cache](cache.md), even for a field such as `api_key` that
is not listed in `Vary`. Use hyphenated field names for cacheable requests.

Keep the default if an application or intermediary conflates these names.
List any custom identity fields in `additional_identity_headers` and prefer
hyphenated names. The built-in PHP handler retains its own field restrictions.

Use the [complete local recipe](../../examples/headers/request.toml) for direct
clients. It keeps trusted proxies empty, replaces client-IP fields and removes
one example application identity field. It also demonstrates a regex route
whose rewritten path and capture are forwarded as diagnostic headers.

Fluxheim chooses the client address **before** changing the request headers.
Access checks, IP limits, GeoIP, `{remote_addr}` and the generated client-IP
fields use that decision. Only trust those fields at origins that restrict
access to Fluxheim and where you control the entire forwarding policy.

## Direct-Client Configuration

```toml
[server]
trusted_proxies = []

[headers.request]
enabled = true
strip_inbound_client_ip_headers = true
x_forwarded_for = "replace"
x_real_ip = true
x_forwarded_host = true
x_forwarded_proto = true
forwarded = true
remove = ["x-internal-user"]
```

This fragment belongs in a complete configuration with a listener and action.
For direct HTTP clients, a forged X-Forwarded-For is discarded and the upstream
gets the connection's peer IP. Generated host comes from the inbound Host;
generated scheme comes from the Fluxheim listener's TLS state, not a supplied
X-Forwarded-Proto. A TLS-terminating proxy connecting over HTTP therefore does
not automatically make `{scheme}` become `https`.

Only allow the application to receive traffic through the intended gateway, and
keep application authentication independent. If a downstream service recognizes
custom identity fields, list them in the same request table:

```toml
[headers.request]
additional_identity_headers = ["X-Vendor-IP", "X-Internal-User"]
```

Fluxheim removes all incoming copies from headers and trailers before proxy
authorization, mirroring and header generation. This applies even to trusted
peers and when generation is disabled. It does not prevent an explicit
replacement or a trusted authorization response from supplying a new value.
The list defaults to empty. Fluxheim cannot infer which custom fields an
application trusts. Inventory those names when adding or changing an upstream.
Configure the application to trust only the canonical field the gateway supplies.

For a name-by-name shortcut covering request, response and admin fields, use the
[HTTP header quick reference](../reference/supported-headers.md).

## Every Request Setting

These fields are accepted under `[headers.request]`, `[vhosts.headers.request]`
and `[vhosts.routes.headers.request]`. Unknown fields fail parsing. The defaults
below describe the ordinary build; privacy behavior is discussed separately.

| Field | Default | Behavior |
| --- | --- | --- |
| `enabled` | `true` | False skips generation and custom mutations. Built-in stripping still applies to untrusted input. |
| `strip_inbound_client_ip_headers` | `true` | Remove known identity fields before generation. False only allows pass-through from a trusted HTTP peer, without a listener-supplied PROXY address. |
| `additional_identity_headers` | `[]` | Extra inbound identity names to strip, case-insensitive. Vhost and route lists extend inherited names. Up to 128 distinct names of at most 128 bytes each. |
| `x_forwarded_for` | `replace` | `off`: remove X-Forwarded-For. `replace`: write one effective client IP. `append`: regenerate a normalized chain ending in the observed proxy. Neither mode copies unchecked prefixes. |
| `x_real_ip` | `true` | Replace X-Real-IP with the effective client IP, or remove it when unavailable. False stops generation; it does not remove an existing field when stripping is also false. |
| `x_forwarded_host` | `true` | Replace X-Forwarded-Host with Host captured before generic mutations. False with stripping off can preserve spoofed input. |
| `x_forwarded_proto` | `true` | Replace X-Forwarded-Proto with `http` or `https` from the downstream listener. False with stripping off can preserve spoofed input. |
| `forwarded` | `false` | Generate one Forwarded element with client IP, quoted host and listener protocol. Does not append an inbound Forwarded chain. False with stripping off leaves an inbound field untouched. |
| `unset` | `[]` | Legacy removal list. |
| `remove` | `[]` | Remove all current occurrences of each name before generic replacements. |
| `set` | empty map | Legacy replacement map. |
| `add` | empty map | Replace all current occurrences, render the value, then insert it if nonempty. This does not mean append. |
| `append` | empty map | One string or a list per name; render and append separate values. Existing inbound values remain unless explicitly removed. Never use for trusted identity assertions. |
| `operations` | empty | Nested `remove` list and `add` map aliases; no nested append option. |

Example static replacements and multi-valued metadata:

```toml
[headers.request.add]
x-gateway = "public-edge"

[headers.request.append]
x-edge-note = ["region-a", "gateway"]
```

Equivalent nested mutation spelling:

```toml
[headers.request.operations]
remove = ["x-internal-user"]
[headers.request.operations.add]
x-gateway = "public-edge"
```

Do not define the same field through multiple replacement aliases at one scope.
Use lowercase names consistently. Limits apply to effective collections: 128
removal names, 128 replacement names and 128 append names, with at most 32 values
per appended name. Static values must be nonempty after trimming and contain no
non-printable characters. See the rendering limits below.

## Trusted Proxies and Client Identity

`server.trusted_proxies` accepts IP/CIDR entries. Trust only actual controlled
proxies that sanitize incoming forwarding fields, never the entire Internet or
an unnecessarily broad shared container/LAN subnet. For example, after the
identity correction is qualified, an intended edge topology might declare:

```toml
[server]
trusted_proxies = ["192.0.2.10/32", "2001:db8::10/128"]
```

These are documentation addresses, not deployable allowlist values. Replace them
with the observed proxy peer addresses. This declaration expresses trust; it is
not a firewall rule and does not prevent other peers reaching the listener.

Fluxheim first checks for a source supplied by a trusted
[PROXY protocol](proxy-protocol.md) listener. That source takes precedence
over any HTTP claim. Otherwise only a trusted socket peer can supply
X-Forwarded-For. Forwarded, CF-Connecting-IP and other names are not inputs.

For a trusted HTTP peer, Fluxheim walks all X-Forwarded-For fields from
the right, skipping trusted proxies until the first untrusted IP. Only this
examined suffix counts toward 32 hops and 4096 bytes, including separators.
Earlier claims are discarded but still count toward the request head limit.
If every hop is trusted, Fluxheim uses the nearest reported address. If
the field is absent, it uses the socket peer. An empty or malformed examined
hop or an over-limit suffix instead returns **400** before access decisions.
IPv4-mapped IPv6 addresses are normalized to IPv4.

For [load-balancer affinity](load-balancer.md#keep-related-requests-together),
visitors behind an untrusted CDN peer or shared NAT can share one address.
When the table is full, their IPv4 /24 or IPv6 /64 shares at most 64 live
evictions per pool per one-second window, and sometimes fewer. New requests
still run but may not get a sticky assignment. Trust only verified proxies;
adding a NAT gateway cannot recover addresses it does not forward.

For example, the trusted socket peer `192.0.2.10` sends this field, with
`2001:db8::10` also trusted as in the example above:

```http
X-Forwarded-For: 203.0.113.99, 198.51.100.9, 2001:db8::10
```

The client is `198.51.100.9`. Fluxheim drops the earlier claim
`203.0.113.99`. Keep stripping enabled and choose the output you need:

```toml
[headers.request]
x_forwarded_for = "append"
forwarded = true
```

- Default `replace` sends `X-Forwarded-For: 198.51.100.9`.
- `append` sends `X-Forwarded-For: 198.51.100.9, 2001:db8::10, 192.0.2.10`.
  It avoids consecutive duplicates. With a known PROXY source it uses only
  that source and the observed peer. A direct untrusted peer gets just its own IP.
- X-Real-IP, the generated Forwarded `for` parameter and `{remote_addr}`
  all use the same client, irrespective of how many hops are emitted.
  With no address available, no client-IP fields are generated.

The built-in stripping list is:

```text
x-forwarded-*, x-real-ip, forwarded, front-end-https, x-url-scheme,
cf-connecting-ip, true-client-ip, x-client-ip, client-ip, x-cluster-client-ip,
fastly-client-ip, x-envoy-external-address, x-original-forwarded-for,
x-azure-clientip, fly-client-ip, x-proxyuser-ip, cf-visitor, cf-ipcountry,
x-original-url, x-rewrite-url, x-original-host, x-host, x-originating-ip,
x-remote-ip, x-remote-addr, ssl-client-cert, x-client-cert, x-ssl-client-cert,
x-client-verify, x-arr-ssl
```

It does not remove arbitrary names such as `x-internal-user`, Authorization,
Cookie or every possible custom client-address field. Define application policy
explicitly. A generic replacement can override a generated field, so configuration
authors can still create misleading identity assertions; validation is not an
authorization proof.

## Template Support in the Native Runtime

```toml
[headers.request.add]
x-public-host = "{host}"
x-request-target = "{uri}"
x-request-path = "{path}"
x-request-query = "{query}"
x-client-address = "{remote_addr}"
x-downstream-scheme = "{scheme}"
x-diagnostic-id = "{request_id}"
```

| Variable | Actual source / current limit |
| --- | --- |
| `{host}` | The single Host value (HTTP/2 authority) before replacements. `host = "{host}"` preserves it. |
| `{remote_addr}` | Resolved client IP without a port; empty in privacy builds. |
| `{scheme}` | Downstream TLS boolean: `http` or `https`. Not forwarded proxy metadata. |
| `{uri}` | Current request target, after route rewriting. |
| `{path}` | Current target before its query delimiter. |
| `{query}` | Current query without `?`; empty when absent. |
| `{request_id}` | The configured correlation field after listener validation or generation, empty when managed correlation is disabled or unavailable. Standalone handlers outside a listener read X-Request-Id. Diagnostic only, never an authentication token. |
| `{http.upgrade}` | Current Upgrade header; not permission to establish a tunnel. Use the [WebSocket route controls](websocket.md). |
| `{http.user-agent}` | A single User-Agent field. This is client-supplied diagnostic text, not a verified identity. |
| `{tls.version}` | Listener-provided TLS protocol when available. Empty on plain HTTP or absent context. |
| `{tls.client_cert_sha256}` | Listener-provided client certificate fingerprint when available. Configure certificate verification/access policy independently. |
| `{tls.client_cert_serial}` | Listener-provided client certificate serial when available. Not a unique authorization principal by itself. |
| `{tls.cipher}` | Negotiated downstream cipher, using the active TLS provider's name. Empty over plaintext. |
| `{tls.client_cert_organization}` | A single organization from the verified client certificate subject, if present and representable as 1-256 printable ASCII bytes without surrounding whitespace. |
| `{route.regex.<name>}` / `{route.regex.<number>}` | Use in a regex route's request-header policy. Position 0 is the whole match; positions 1 through 15 and their names access groups. A required capture must match 1 to 256 bytes or the request is rejected. See [Required Captures](routing.md#required-captures). |

The recipe maps `/items/alpha?q=one` to `/internal/alpha?q=one`; `{path}` sees
`/internal/alpha`, `{query}` sees `q=one`, and `{route.regex.id}` sees `alpha`.
These headers do not preserve the original pre-rewrite URL automatically.

A missing optional value becomes empty. When the complete result is empty,
Fluxheim omits that field. For example, `prefix-{http.user-agent}` produces
`prefix-fixture` for User-Agent `fixture`, or `prefix-` if the field is missing.
Required regex captures instead reject the request when unavailable.

Only `{http.upgrade}` and `{http.user-agent}` can read named headers. Other
`http.*` templates, including Cookie and Authorization, are rejected at
validation. Remove old expressions that previously expanded to empty text.
Ordinary input fields can still pass through the proxy unless filtered. A
template reading repeated field lines rejects the request rather than guessing
which value to use. Treat even a single User-Agent as client-controlled.

Use printable ASCII. Each template and its result are limited to 8,192 bytes,
with up to 64 variable references per value. Each policy application can
produce 64 KiB of replacements and appends, counting field names, values and
four bytes per field. Oversized or invalid expansions reject the request before
forwarding; values are not truncated. Unknown names and unmatched braces fail
configuration validation. Response header strings are separate, literal values.

## Host and TLS Identity Examples

Normally leave Host untouched. Fluxheim's HTTP/1 upstream writer preserves it
when present and uses the upstream authority if it is missing. A fixed backend
virtual host can be selected deliberately:

```toml
[vhosts.routes.headers.request.add]
host = "backend.example.test"
```

This does not change the already selected Fluxheim route or the downstream TLS
identity. Configure [upstream TLS/SNI](upstream-tls.md) separately. To override
the upstream HTTP Host (HTTP/2 authority) while retaining the public name in a
diagnostic field, use:

```toml
[vhosts.routes.headers.request.add]
host = "backend.example.test"
x-public-host = "{host}"
```

For an incoming Host of `shop.example.test`, the application receives
`Host: backend.example.test` and `X-Public-Host: shop.example.test`.
The two lines can appear in either order. To preserve the public Host, leave
it alone or use `host = "{host}"`. Explicitly remove Host instead if you need
the upstream authority fallback.

For verified client-certificate forwarding, use replacement, not append:

```toml
[vhosts.routes.headers.request.add]
x-client-cert-sha256 = "{tls.client_cert_sha256}"
x-client-cert-serial = "{tls.client_cert_serial}"
x-client-tls-version = "{tls.version}"
x-client-tls-cipher = "{tls.cipher}"
x-client-org = "{tls.client_cert_organization}"
x-diagnostic-agent = "{http.user-agent}"
```

Pair this with [TLS client authentication and access rules](tls.md). Configure
the upstream to accept such assertions only from the gateway. A missing value
removes the inbound copy when using replacement; append would preserve a
potentially spoofed value, and configuration therefore rejects TLS templates
under request append. Plain HTTP must not acquire trusted client identity merely
because a client sent a similarly named header.

## Inheritance, Order and Privacy

Omitted child scalar fields inherit; explicit scalar values replace. Generic
operations follow the [same scoped rules as response headers](response-headers.md#scoped-header-operations).
A child removal or replacement clears earlier replacements **and** appends
for that name, even if the casing or alias differs. Append alone extends
the inherited list. A child removal followed by a child append starts a new
list and drops any inbound values. Example inside an existing route:

```toml
[vhosts.routes.headers.request]
remove = ["X-Internal-User", "X-Edge-Note"]
[vhosts.routes.headers.request.append]
x-edge-note = ["reports", "read-only"]
```

For upgrades, check existing removals: parent additions previously could
reappear. Avoid duplicate replacement keys or append maps differing only by
case; declare a single list instead. Use replacement for Host and authorization
fields. A generic operation cannot override an identity owned by an external
authorization service.

The listener handles correlation before routing. Route captures use the
matched path, but URL variables see the rewritten target. Fluxheim then:

1. Applies typed forwarding and removes explicitly unset fields.
2. Reads the remaining inputs without changing them, rendering **all**
   replacement and append values. Fields owned by the external authorizer
   cannot be read or changed by this step.
3. Removes every replacement destination and installs the rendered results
   followed by appends. An empty replacement clears the field.

On upgrade, replace any chain of substitutions that relied on alphabetical
order. For instance, setting User-Agent and then using `{http.user-agent}`
in another header copies the incoming value, not your replacement. Removing
User-Agent explicitly makes it unavailable to templates.

In a privacy build, typed client/host/protocol forwarding generation is compiled
out. Known spoofable identity fields are stripped even when request policy is
disabled; when enabled they are stripped after generic mutations too.
`{remote_addr}` is empty. This is not a universal anonymizer: unrelated custom
fields, request targets, diagnostic IDs and available TLS metadata can still
be forwarded. Only expose necessary metadata, and inspect the actual upstream
request in the intended build profile.

Configure each origin to trust only the generated address field agreed with
the gateway, for example X-Real-IP. Use `additional_identity_headers` for custom aliases.
Stripping covers trailers too. Repeating singleton credentials or asking
`Connection` to remove identity, framing, authorization outputs or configured
replacement/append fields makes a proxy request invalid (400). Connection
options are limited to 128 entries and 8192 bytes across field values.
Empty entries and duplicates count toward the limit. The HTTP/1 parser
also limits origin responses to 128 options. An origin cannot use
`Connection` to remove protected fields such as `Set-Cookie`, `Cache-Control`
or `Strict-Transport-Security`; Fluxheim rejects that response.
Only a single `chunked` transfer coding is accepted on HTTP/1.1. An upstream
must not send both `Transfer-Encoding` and `Content-Length`.
If present, `Content-Length` must be a single unsigned decimal value
(`5`, not `+5`). These checks also apply to HEAD and 304 responses.
A declared chunk must fit the remaining body limit before its payload is read.
HTTP/1 CONNECT requests cannot carry a body.
HTTP/2 requires lowercase field names and rejects values that start or end
with spaces or tabs. Fluxheim checks these rules before request conversion,
rejects connection-specific fields and allows `te` only for `trailers`.

Transport rules also apply: HTTP/1 hop-by-hop fields and Connection-nominated
fields are filtered, framing is owned by the writer, and Via/internal peer-fill
fields have separate ownership. Disabling header policy does not disable those
transport rules. Do not use custom Connection/Upgrade fields as a substitute for
the supported WebSocket configuration. PHP FastCGI parameters and auth/mirror
subrequests have their own projection paths; this ordinary proxy guide does not
promise identical behavior for them.

## Verify and Troubleshoot

With the complete recipe and an HTTP origin on port 9001:

```bash
fluxheim --config examples/headers/request.toml --validate-config
fluxheim --config examples/headers/request.toml
curl -i 'http://127.0.0.1:8080/items/alpha?q=one' \
  -H 'Host: api.example.test' -H 'X-Forwarded-For: 198.51.100.90'
```

Inspect the **upstream request**, not just the downstream response. The automated
test creates a bounded loopback origin that returns its observed request fields:

```bash
cargo build --locked --bin fluxheim --no-default-features --features proxy,web,tls-rustls
python3 scripts/test_request_headers_examples.py
python3 scripts/smoke_request_headers.py
```

| Symptom | Check |
| --- | --- |
| Host becomes the backend address | Check for explicit Host removal or an empty replacement. Preserve Host by leaving it untouched or setting `host = "{host}"`. |
| A template header vanishes | Native support table, absent context, explicit removals, authorizer ownership and an empty final value. |
| Rewritten URL appears in diagnostic fields | `{uri}`, `{path}`, `{query}` use the current target, not the original URL. |
| Different ACL and origin client IP | Check for disabled policy, custom overrides, the direct socket peer and an additional proxy between Fluxheim and the origin. |
| Spoofed header survives | Disabled normal policy, stripping disabled, a custom name outside the built-in list or append retaining the original value. |
| A removed field is still present | Check for a replacement or append in the same scope, typed forwarding, and transport-owned fields. |
| Proxy terminated HTTPS but scheme is HTTP | The downstream Fluxheim connection is HTTP; do not blindly trust a public forwarded-proto input. |

## Verification

The listener tests compare headers received by a real backend over HTTP/1.1
and HTTP/2 with TLS and mutual TLS. The live example also verifies plaintext
requests do not populate TLS replacements from inbound copies.
