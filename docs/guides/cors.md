# CORS: Browser Access to Another Origin

CORS lets a browser application read selected responses from a different
origin. For example, a page at `https://app.example.test` can call an API at
`https://api.example.test`. The allowed origin is the **page's** origin, not the
API hostname. Scheme and port matter. CORS is not login, authorization, CSRF
protection or a firewall: an ordinary request may reach the application even
when the browser cannot read its reply. Some browser requests first send an
OPTIONS preflight. See the [Fetch CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol).

Fluxheim has a dedicated request-aware CORS policy. Prefer it to manually adding
`Access-Control-*` strings. Use explicit request method and header names.
This guide covers the native routed HTTP implementation, not WebSocket Origin
validation or an HTTP/3 implementation. CORS has no separate Cargo feature;
the selected action still needs its normal proxy, web or PHP build support.

## Start With an Explicit Allowlist

The complete [local recipe](../../examples/headers/cors.toml) listens only on
`127.0.0.1:8080` and proxies to a local HTTP origin on port 9001. Its policy is:

```toml
[headers.cors]
enabled = true
allow_origins = ["https://app.example.test"]
allow_methods = ["GET", "HEAD", "POST"]
allow_headers = ["authorization", "content-type", "x-request-id"]
expose_headers = ["x-request-id"]
allow_credentials = true
max_age_secs = 600
```

Use a real application's exact origin in deployment. Keep the backend's own
authentication and authorization. `allow_headers` permits the browser's
requested header names; it does not create an Authorization header, verify a
token or grant access. `expose_headers` makes named response metadata available
to browser JavaScript; it does not create those headers. This example assumes
the application already emits an appropriate request ID.

For a simple local exercise, serve a file from a throwaway directory:

```bash
python3 -m http.server 9001 --bind 127.0.0.1 --directory /path/to/public-fixture
```

In another terminal, with a proxy-capable binary:

```bash
fluxheim --config examples/headers/cors.toml --validate-config
fluxheim --config examples/headers/cors.toml
```

Use the same filesystem permissions and service identity as the real server.
This HTTP example is local only; use [HTTPS](tls.md) for deployed APIs. A static
Python fixture does not implement authenticated POST operations.

## Every Setting

All settings below are available at `[headers.cors]`, `[vhosts.headers.cors]`
and `[vhosts.routes.headers.cors]`. Unknown fields fail validation.

| Setting | Default at the global scope | Meaning and bounds |
| --- | --- | --- |
| `enabled` | `false` | Enable Fluxheim's local preflight handling and ownership of CORS response fields. Disabled means leave origin CORS fields alone, not forcibly remove them. |
| `allow_origins` | `[]` | Up to 64 distinct HTTP/HTTPS origins, each at most 2048 bytes. Required when enabled. No path, trailing slash, query, fragment, credentials, opaque `null`, regex or subdomain pattern. `"*"` must be the only entry and cannot be combined with credentials. |
| `allow_methods` | `["GET", "HEAD", "POST"]` | Up to 32 unique uppercase HTTP tokens; nonempty when enabled. Lists actual request methods, not a requirement to add OPTIONS for preflight. `"*"` is rejected. This is not a route-method or application-method restriction. |
| `allow_headers` | `[]` | Up to 64 distinct valid header names, compared case-insensitively to names requested in preflight. Enumerate every required name. Empty permits a preflight with no requested headers. `"*"` is rejected. |
| `expose_headers` | `[]` | Up to 64 distinct valid response-header names, serialized into Access-Control-Expose-Headers. Use explicit names or a single `"*"` without credentials. It neither generates the fields nor exposes cookie values to JavaScript. |
| `allow_credentials` | `false` | Emit Access-Control-Allow-Credentials: true for an allowed origin/method. Requires specific origins, never wildcard origin. Does not set cookies or change their attributes. |
| `max_age_secs` | omitted | Optional integer 0 through 86400 sent on handled preflights. Omission emits no Max-Age; zero requests no preflight caching. Browsers can impose their own limits. This is not an HTTP response-cache TTL. |

Duplicate list entries are rejected case-insensitively. Configuration validation
also checks list limits and syntax when `enabled = false`. It checks the final
merged policy, so a child wildcard origin cannot inherit `allow_credentials = true`.
Origin matching compares the configured serialized string case-insensitively;
it does not resolve DNS or normalize optional default ports. Copy the origin
actually sent by the browser. Never derive an allowlist by blindly reflecting
an arbitrary inbound Origin value.

### Migrating Wildcard Lists

An older configuration with `allow_methods = ["*"]` or `allow_headers = ["*"]`
passed validation but compared the asterisk literally. Fluxheim now rejects
these entries even mixed with other values or in a disabled policy. Replace
them with the methods and request headers your application actually uses.
For example, to permit a WebDAV client to send an Authorization header:

```toml
[headers.cors]
enabled = true
allow_origins = ["https://files.example.test"]
allow_methods = ["GET", "PROPFIND"]
allow_headers = ["authorization", "depth"]
expose_headers = ["etag"]
```

This does not add WebDAV support to the backend or authenticate the client.
List `authorization` explicitly when needed. The response setting
`expose_headers` never authorizes incoming headers. A single `"*"` in
`expose_headers` is allowed only with effective `allow_credentials = false`;
use explicit response names when enabling credentials on a child.

The Fetch specification gives `*` in exposed headers wildcard meaning only for
non-credentialed requests. Explicit names avoid that credential-dependent
interpretation. Browser cookie policy and CORS permission are separate checks;
`allow_credentials = true` cannot override the browser's cookie restrictions.
See [credentials](https://fetch.spec.whatwg.org/#cors-protocol-and-credentials).

## Global, Vhost and Route Policies

Omitted child fields inherit. A supplied list **replaces** the parent list;
it is not appended. The recipe's `/reports` route accepts POST and uses:

```toml
[vhosts.routes.headers.cors]
allow_origins = ["https://reports.example.test"]
allow_methods = ["POST"]
allow_headers = ["content-type"]
expose_headers = []
max_age_secs = 0
```

It inherits `enabled = true` and `allow_credentials = true`, removes inherited
exposed fields and does not allow the parent's application origin. Add this
table to an existing route with an action; it is not a complete route by itself.
To configure one vhost instead, use `[vhosts.headers.cors]` with the same fields.
TOML has no null value to remove an inherited optional Max-Age; use zero when
you need to disable caching of its preflight permission.

To keep Fluxheim out of CORS handling entirely:

```toml
[headers.cors]
enabled = false
```

Check that no vhost/route re-enables it and that the origin's own CORS policy is
appropriate. For example, to let an application take over CORS for one path
under an enabled vhost, accept both the actual method and OPTIONS:

```toml
[[vhosts.routes]]
name = "app-cors"
path_prefix = "/app"
methods = ["POST", "OPTIONS"]
[vhosts.routes.proxy]
upstreams = ["127.0.0.1:9001"]
[vhosts.routes.headers.cors]
enabled = false
```

With this configuration both requests go through the ordinary proxy path,
including any external authorization. The origin must answer the preflight
itself. A static route that accepts OPTIONS at routing time instead returns
its normal method error (405).

If the route lists **only POST**, and the vhost would handle OPTIONS locally,
Fluxheim returns 403 on a preflight for POST. It cannot grant the vhost's
permission on the child's behalf or send OPTIONS to a POST-only action.
Bare OPTIONS still uses ordinary method routing. A preflight for a different
method, such as GET, uses the scope that would handle that method.

## What Happens to a Request

1. Routing can use Access-Control-Request-Method to select a method-specific
   route. Its effective CORS policy wins, including an explicit opt-out. In the recipe, OPTIONS for POST `/reports` reaches
   that route's CORS policy even though the route lists only POST.
2. Vhost/route access checks, concurrency/rate limits and applicable Wasm access
   checks run before local CORS handling. HTTPS redirection also precedes it.
   A redirect or early rejection is not a successful preflight.
3. A recognized OPTIONS request with one nonempty requested-method value checks
   its Origin, requested method and requested header names. Allowed preflights
   return 204 with an empty body; rejected ones return 403. Neither contacts the
   origin. Header names can span comma-separated lists and repeated lines;
   malformed/empty entries are rejected and names are deduplicated ignoring case.
4. Local preflight precedes the proxy's external authorization hook. It approves
   browser request mechanics, not the actual operation. The actual request
   must still pass application/route authorization.
5. Ordinary requests proceed normally. An allowed origin and allowed method
   receive CORS response fields. Other requests normally retain the action's
   status/body but receive no CORS permission from this policy. A disallowed
   Origin is **not** a general server-side 403 rule.

A bare OPTIONS request without Access-Control-Request-Method is not handled as
a preflight; the selected action receives it. When Fluxheim handles CORS,
a present but empty, malformed or repeated requested-method field returns 403.
Origin must also be present exactly once and valid. Even a second empty Origin
invalidates a permission request. Denied preflights carry no CORS grant.
When neither the target method nor OPTIONS has CORS enabled, Fluxheim leaves
OPTIONS handling to the configured action.

## Header Ownership, Caching and Errors

When enabled and applied, CORS removes upstream or generic configured values of:

- Access-Control-Allow-Origin
- Access-Control-Allow-Credentials
- Access-Control-Expose-Headers
- Access-Control-Allow-Methods
- Access-Control-Allow-Headers
- Access-Control-Max-Age
- Access-Control-Allow-Private-Network

It writes its own allow-origin, optional credentials and exposed-header fields
only for allowed actual requests. Handled preflights also receive configured
methods, allowed headers and optional Max-Age. There is no setting here to
grant private-network access. General response-header changes run first; CORS
then owns these fields even if `[headers.response].enabled = false`.

Explicit-origin and wildcard actual responses merge `Origin` into Vary even when no CORS
permission is emitted. Successful preflights merge `Origin`,
`Access-Control-Request-Method` and `Access-Control-Request-Headers`. Existing
Vary values are retained; Vary `*` remains `*`. Early access/rate/body-limit or protocol
rejections can return before the response-policy stage. Do not promise CORS
fields on every error or use those headers as proof an operation succeeded.

Vary is a cache-selection signal, not authorization or a cache purge. Verify
intermediaries and application cache policy separately; credentialed data must
not become shared public content merely because an origin is allowed. See
[cache policy](cache.md) and [compression](compression.md).

## Public Non-Credentialed Content

For truly public resources, the accepted configuration is:

```toml
[headers.cors]
enabled = true
allow_origins = ["*"]
allow_methods = ["GET", "HEAD"]
allow_headers = []
expose_headers = []
allow_credentials = false
```

For an allowed GET with a single valid Origin, Fluxheim returns
`Access-Control-Allow-Origin: *`. Without Origin, or for an invalid or repeated
Origin, it omits that grant. **Both responses vary on Origin.** This applies
when the policy runs on HEAD, a 304, or a cache hit as well. If a response
already varies on Accept-Encoding, the combined result looks like this:

```http
Vary: Accept-Encoding, Origin
```

Fluxheim can reuse one stored public body and apply these CORS headers on
each request. That does not make different backend bodies interchangeable:
if the origin itself selects content based on Origin, configure and verify
its cache key separately or disable caching. Downstream caches need to
honor Vary. When upgrading or changing the policy, purge old intermediary
entries or wait for them to expire; a fresh cached response will not learn
about the new header until it is replaced. Allow for more downstream cache
variants if many origins access a URL.

Never use wildcard CORS for content intended to be private just because it
is on an internal network. For credentialed browser access use specific
origins and `allow_credentials = true`.

## Test and Troubleshoot

```bash
curl -i -X OPTIONS http://127.0.0.1:8080/resource \
  -H 'Host: api.example.test' \
  -H 'Origin: https://app.example.test' \
  -H 'Access-Control-Request-Method: POST' \
  -H 'Access-Control-Request-Headers: authorization, content-type'

curl -i http://127.0.0.1:8080/ \
  -H 'Host: api.example.test' -H 'Origin: https://app.example.test'
```

The first should return 204 without involving the backend. The second should
return the backend response with one matching allow-origin value. Changing the
preflight's Origin to `https://denied.example.test` should return 403. curl does
not enforce browser CORS; inspect your browser's network panel as well.

| Symptom | Check |
| --- | --- |
| Preflight 403 | Exact origin/scheme/port, effective route list, requested method and every requested header. Use explicit names rather than wildcard header/method entries. |
| Preflight works, request fails | Application auth, body/method rules, backend failure and cookie policy. A preflight never proves the action will succeed. |
| Actual request is 200 but browser reports CORS failure | Response lacks permission for the actual origin/method, error bypassed policy, or an intermediary reused a response with different CORS metadata. |
| OPTIONS reaches the backend | CORS is disabled at the selected scope or the request is not recognized as a preflight. |
| Origin's CORS fields disappear | Enabled Fluxheim CORS intentionally replaces them. Choose one policy owner. |
| Header not readable in JavaScript | Expose the response-header name and ensure the application actually emits it. |
| Child list seems to lose values | Lists replace rather than merge. Repeat all required entries. |

Repository qualification with a locally built binary:

```bash
cargo build --locked --bin fluxheim --no-default-features --features proxy,web,tls-rustls
python3 scripts/test_cors_examples.py
python3 scripts/smoke_cors_examples.py
# With php-fpm and cache features add --php --cache to the preceding command.
python3 scripts/smoke_cors_browser.py  # Linux with /usr/bin/google-chrome
```

The [Fetch cache discussion](https://fetch.spec.whatwg.org/#cors-protocol-and-http-caches)
explains why conditional CORS headers need matching cache variation.
The route-scope checks exercise HTTP/1.1 and HTTP/2 on Linux, macOS and
Windows. The browser check uses a second loopback origin and verifies the
actual POST count, not just the preflight status.
