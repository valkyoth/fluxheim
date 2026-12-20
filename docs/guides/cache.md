# Caching

Caching lets Fluxheim reuse a public response instead of asking the origin server
for it on every request. It is most useful for static assets such as images,
stylesheets, fonts and JavaScript. It is not an automatic full-page cache for
WordPress, an application session store, or a replacement for the origin.

This guide covers the native proxy cache and the smaller local-file memory cache.
Use the [option reference](../reference/cache-options.md) for settings/defaults,
[cache operations](cache-operations.md) for warming/purge/inspection commands,
[cache recovery](cache-recovery.md) for restart, reload and layout changes,
and [encryption](cache-encryption.md) for local-key and OpenBao configuration.
The [backend reference](cache-backends.md) compares resource costs and storage
layouts. The [coverage ledger](../reference/documentation-coverage.md) separates
reviewed behavior from remaining recipe/platform qualification and runtime fixes.

## Choose A Cache

| Need | Configuration | Important boundary |
| --- | --- | --- |
| Fast proxy hits without persistent state | Memory enabled, disk disabled | Cold after restart; budget is per runtime policy, not total process RAM |
| Persistent proxy objects | Disk enabled, memory disabled | Disk I/O on hits; still requires RAM for requests/responses |
| Hot objects in memory, persistent objects on disk | Both tiers enabled | Each tier has its own byte budget |
| Many disk objects in larger container files | Disk `backend = "storage-bin"` | Bin sizing, index recovery and eviction still matter; not a distributed cache |
| Local files served by `[web]` | `local_static = true`, memory enabled, disk disabled | Native local-static caching does not support disk or tiered storage |

Use a binary with the `cache` feature and the required proxy/web capabilities.
The full and cache profiles include caching; enabling it in a binary without
that feature is an error, not a fallback. See [build profiles](../reference/features.md).
Validate with the same binary and service account that will run the server.

## Try A Public Asset

The complete [local example](../../examples/cache/local.toml) listens only on
`127.0.0.1:8088` and forwards to `127.0.0.1:9001`. It caches CSS responses for
120 seconds, with an 8 MiB memory budget and a 256 KiB maximum object body.
It deliberately bypasses requests containing cookies or a `preview` query.
TLS is disabled only for this loopback demonstration.

From the repository root, start the fixture origin in one terminal:

```sh
python3 -m http.server 9001 --bind 127.0.0.1 --directory examples/cache/site
```

Start Fluxheim in another terminal (substitute your installed binary path):

```sh
fluxheim --config examples/cache/local.toml --validate-config
fluxheim --config examples/cache/local.toml
```

Then request the same file twice:

```sh
curl -i http://127.0.0.1:8088/asset.css
curl -i http://127.0.0.1:8088/asset.css
```

Expect `x-cache-status: MISS`, then `HIT`, with the same CSS body. A hit also
includes `Age`. Do not use `curl -I` to test proxy hits: `HEAD` currently bypasses
proxy caching even though it appears in the default method list.

The fixture's Python server does not emit a freshness policy, so the example
explicitly sets `status_ttls = { "200" = 120 }`. For a production origin that
already emits `Cache-Control: public, max-age=...`, remove that override to let
the origin choose its lifetime. The override is appropriate only for content
you have established is public; normal refusal of private/no-store responses
and `Set-Cookie` remains active.

## Decide What Is Public

An eligible URL alone does not guarantee storage. Fluxheim checks request
method and extension, bypass rules, response status and content type,
freshness, size and safe variance. By default the allowed types/extensions
cover common static assets, not HTML or arbitrary JSON API responses.

Keep these boundaries in place:

- Requests with `Authorization` or `Proxy-Authorization` always bypass shared
  cache lookup and storage. An empty configurable bypass list cannot disable it.
- Responses carrying `Set-Cookie`, private/no-store/no-cache or zero freshness
  are not ordinarily admitted. Keep `ignore_origin_cache_headers = false`.
- Any `Cookie` header bypasses shared lookup and storage, even if empty or
  unrecognized. Cookie selectors cannot relax this rule. For public assets
  that need high hit rates, serve them from a host that receives no cookies.
- Do not strip `Set-Cookie` to make a personalized response cacheable. Header
  removal happens before admission and removes that safety signal.
- Keep the host and query in the key unless you can prove they never change
  content. Omitting them can make different requests share the same object.
- Do not add credentials to `vary_request_headers`; sensitive headers are
  rejected. Bypass personalized traffic rather than sharing it by credential.

For example, these must bypass the example cache, including when the normal
asset is already warm:

```sh
curl -i -H 'Cookie: session=example' http://127.0.0.1:8088/asset.css
curl -i -H 'Authorization: Bearer example' http://127.0.0.1:8088/asset.css
curl -i 'http://127.0.0.1:8088/asset.css?preview=1'
```

`asset.css?v=one` and `asset.css?v=two` use different keys with `include_query =
true`. This is important for asset versioning. Ignoring queries is not the same
as bypassing requests with queries.

## Add Persistent Storage

Append the tables from [filesystem.toml](../../examples/cache/filesystem.toml)
to the local example. They add a 32 MiB disk tier alongside memory:

```toml
[cache.disk]
enabled = true
backend = "filesystem"
path = "state/cache"
max_size_bytes = "32MiB"
```

The path is relative to the configuration file. Create an owner-controlled
directory writable by the Fluxheim service, not a world-writable shared
temporary directory. On Unix a private `0700` directory is a suitable starting
point; on Windows grant access only to the service identity and trusted
administrators. Keep every parent trustworthy and avoid symlinks/reparse points.
For a container, persist the directory in a correctly owned, labeled volume.

On Windows, new cache objects, indexes, manifests and bins get a protected
ACL at creation. Bins allow concurrent opens by authorized processes; temporary
files stay exclusive until publication. **Run Fluxheim under a dedicated
service account.** The ACL identifies an account, not a particular process.
Another program running as that account can read, modify, rename or delete
shared bins. Do not run untrusted applications or jobs under that identity.

Upgrades do not rewrite existing file ACLs. Before reusing a cache directory,
check that only the service
identity, Local System and trusted administrators can read the files.
Otherwise start with a fresh private directory. Keep lock files and the
directory itself private too.

To use disk only, change the existing `[cache.memory]` table to `enabled =
false`. Do not append another `[cache.memory]` table: duplicate TOML tables
are invalid. Every enabled tier's budget must be at least `max_object_bytes`.

Alternatively use [storage-bin.toml](../../examples/cache/storage-bin.toml)
instead of the filesystem fragment. It groups objects into 1 MiB bins, with
four open bins allowed. The bin must fit a maximum object and must not exceed
the disk budget. Start with `preallocate = false` unless you intentionally
want the backend to reserve bin space.

With either disk backend, the same fresh asset should remain a hit after a
normal server restart with the same configuration and disk directory. A memory
cache starts cold. Cache contents are disposable acceleration data, not the
only copy of application content. Do not rename/delete live index or bin files
to perform an operational purge; use the protected cache operations.

Neither a disk-only cache nor its byte budget means zero response buffering.
The native ordinary proxy admission path receives a materialized response body.
Plan RAM for in-flight requests, response limits, metadata and concurrency in
addition to memory-tier budgets. Budget limits are not a process RSS ceiling.

## Local Static Files

Use [static.toml](../../examples/cache/static.toml) instead of the proxy example:

```sh
fluxheim --config examples/cache/static.toml --validate-config
fluxheim --config examples/cache/static.toml
curl -i http://127.0.0.1:8088/asset.css
curl -i http://127.0.0.1:8088/asset.css
```

Stop the proxy example first because both use port 8088. This serves the checked-in
CSS file directly, without the Python origin. The policy requires all of
`enabled = true`, `local_static = true`, memory enabled and disk disabled.
Do not enable a disk tier and expect a local-static memory fallback.

The native local cache stores eligible `200` file responses in memory and keys
them using request identity plus canonical file identity metadata. Normal
conditional and range handling still applies. It is not the proxy's stale
origin-recovery system: the local cache uses a fresh lifetime, not the proxy's
stale-while-revalidate/stale-if-error windows. Do not assume every proxy-specific
setting changes local-file behavior merely because both share a config type.

## Scope And Variants

Cache policy can be selected at global, vhost or route scope using `[cache]`,
`[vhosts.cache]` and `[vhosts.routes.cache]`. Keep a policy close to the routes
whose public-content contract you have reviewed. The route policy and action
must agree: local-file recipes are not interchangeable with proxy recipes.
See [vhost configuration](vhost-config.md) for inheritance and fragment loading.

A named vhost does not automatically inherit the root `[cache]` policy: enable
and configure `[vhosts.cache]` explicitly. Do not mistake a valid TOML file for
proof that the chosen host has caching enabled. The
[operations example](../../examples/cache/operations.toml) shows a complete
vhost-owned policy and its own tiers.

`key_namespace = "public-css-v2"` separates new objects from the old namespace
without changing public URLs. It is not a purge: old disk objects can still
occupy space until expiry/eviction/purge. Use different namespaces when changing
what a route serves or how it varies.

Proxy keys also include a versioned digest of the effective router
configuration and the root/vhost/route scope. Origin destinations, injected
headers, rewrites, authorization policy and configured Wasm content pins bind
this identity. An old generation's delayed fill cannot become a new origin's
cache hit, including after restart. Legacy keys without this identity start
cold; their files are not automatically deleted.

The identity also binds cache admission, stored-header filtering, bypass and
variation rules, origin cache-header handling, TTL/stale/range rules and peer
sources. Tightening those settings makes previous entries cold after restart;
for example, an object stored before adding `hide_response_headers` cannot be
returned as a HIT under the new policy. This filters cached headers, not every
fresh origin response; use the response-header policy for that broader purpose.
The `context-v3` format starts cold for both v1 and v2 keys so previously
stored cookie-dependent responses cannot become anonymous hits. Plan for
extra origin traffic during warm-up and retire old files separately.

The identity deliberately covers the whole router: unrelated routing changes
can also invalidate entries. Admin/metrics listener settings, server listen and
process settings, cache status-header names, memory/disk controls, fill locks,
predictor and origin-concurrency controls are excluded. Other cache fields are
retained by default, including peer configuration and the user namespace. The
configured `key_namespace` is an additional input, not a replacement for the
internal identity. Key preview reports your configured namespace while its
computed keys include the internal context.

This is configuration identity, not continuous origin attestation. Dynamic
discovery membership, an external authorization service and files changed in
place do not automatically become new identities. For an external trust-domain
change, rotate `key_namespace` on every affected policy, use a fresh cache root,
and retire or purge previous roots and affected peers as part of incident
response. A stop/start alone does not detect external changes. The namespace
can be a non-secret deployment epoch such as `tenant-policy-2026-11-14`; it must
be updated by your deployment process, not supplied by a client. No mandatory
epoch setting or automatic certificate/discovery-content hashing is claimed.
With caching and Wasm enabled, every
configured plugin must have a valid `sha256` content pin. See
[cache recovery](cache-recovery.md) before changing a live disk root.

Origin `Vary` is handled with bounded, hashed variant keys. If an origin varies
on a safe header but forgets to emit `Vary`, configure it explicitly, for example
`vary_request_headers = ["accept-language"]`. All requests for a stored variant
must use the matching header value. Never use this to share authenticated data.

## Freshness And Origin Failures

Requests with a body, trailers, a client certificate or a method override
(`X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override`) bypass
shared proxy lookup and storage, including slices. These inputs are absent
from the shared key. Ordinary HTTPS without a client certificate is unaffected.

The shared proxy cache also bypasses lookup and storage if any forwarded
request field **name** contains an underscore. This includes range slices.
For example, with [legacy headers enabled](request-headers.md), `X_Lang`
can reach the application, but its response is not shared: an origin may
treat it as `X-Lang` while HTTP `Vary` distinguishes those names. Underscores
in field values do not cause this bypass.

This also applies to headers Fluxheim adds or appends through effective
request-header rules and to identity headers supplied by an authorization
service. `allow_underscore_headers = false` only controls incoming client
headers. A configured `X_Edge_Id` therefore bypasses the shared cache even
when that switch is off; use `X-Edge-Id` for cacheable traffic and update the
origin and `vary_request_headers` together. Fluxheim warns at startup if a
cache-enabled proxy can emit an underscore-named field. Monitor the
`underscore-header` cache bypass reason when diagnosing unexpected origin
traffic. The warning does not mean every request necessarily carries the field.

**Upgrading:** Before serving traffic, purge all legacy shared proxy cache
entries or rotate `key_namespace` and retire the old namespace. Do this even
if you do not expect your origin to use these inputs: older entries do not
record which inputs produced them. Upgrade every peer and clear or rotate
its cache before enabling peer fills again.

For a cacheable, bodyless GET, Fluxheim evaluates the visitor's conditions on
the selected response, including after a shared fill or eligible stale fallback.
A conditional miss still uses fill locking and origin admission. An
`only-if-cached` miss returns 504 without fetching. Revalidation uses the
stored object's validators, not the visitor's. A weak and strong ETag with
the same opaque value can match. A conflicting or repeated ETag cannot refresh
the cached body. If a 304 cannot refresh the object, the foreground request
can make one unconditional GET on the selected backend, without another retry
sequence. Budget for two origin requests in this case, for example when a
304 changes freshness to `max-age=0`. Full-object revalidation and refetch
omit both `Range` and `If-Range`: a resumed download may receive a complete
200 response instead of bytes from a different version.

The memory tier tracks expiry and insertion order. If the purge index fills,
one admission can reclaim up to 64 rows, expired first and then oldest. A
primary key may have up to 64 memory variants. A new variant at capacity
replaces an expired sibling first, otherwise the oldest sibling.

Fresh objects can be served without an origin request. An expired retained
object with validators can be revalidated using ETag/Last-Modified; a valid
`304` refreshes metadata rather than replacing the body with an empty response.
The following are opt-in, per-policy behaviors:

- `stale_while_revalidate_secs`: permit a bounded stale response while a
  background refresh runs. Choose a window consistent with the content's risk.
- `stale_if_error_secs`: permit a retained stale response after selected upstream
  errors, within a bounded window. Choose error categories and HTTP statuses.
- `allow_client_cache_refresh`: let client no-cache/max-age=0/Pragma requests
  trigger revalidation. Off by default to limit public origin amplification.
- `status_ttls`: explicitly cache selected statuses, such as a short-lived 404
  for an immutable asset URL. Negative caching can delay visibility of a new file.

The [policy fragment](../../examples/cache/policy.toml) demonstrates these
controls and four concurrent origin fills. **Merge its fields into the existing
cache table**; do not concatenate duplicate tables. Its 404 TTL does not retain
the example's 200 override if you replace the entire `status_ttls` map. Configure
both entries explicitly if that is your intention. Origin cache restrictions
such as mandatory revalidation can still forbid stale reuse.

### Choose The Failure Categories

`stale_if_error_on` selects exact categories, not every error that happened
during that phase. The native HTTP/1 and HTTP/2 clients preserve typed transport
information; classification does not search error-message text.

| Category | When it applies |
| --- | --- |
| `timeout` | A timeout in any phase, including TLS, reading or writing |
| `tls` | A non-timeout TLS handshake or certificate-verification failure |
| `connection-closed` | A reset, aborted connection, broken pipe or premature EOF outside the TLS handshake; also an HTTP/2 reset or GOAWAY failure |
| `protocol` | Malformed HTTP, framing/header validation errors or other HTTP/2 protocol failures outside TLS |
| `connect` | Remaining connection-setup failures, including refusal |
| `read` | Remaining transport failures while receiving the origin response |
| `write` | Remaining transport failures while sending the origin request |
| `http-status` | Eligible upstream 5xx responses and local upstream buffer exhaustion (503), filtered by `stale_if_error_statuses` |
| `other` | Unclassified failures; permission errors outside TLS remain here |

The table is ordered by precedence for overlapping transport errors. For
example, a read timeout requires `timeout`, not `read`; a broken pipe while
writing requires `connection-closed`, not `write`.
If the full GET after a 304 fails, the same categories and stored stale
window apply. To exclude local buffer pressure, omit 503 from a nonempty
status allowlist or disable the `http-status` category.

For public content where an origin outage may be covered by a previously
cached response, merge these settings into the applicable cache table:

```toml
[cache]
stale_if_error_secs = 60
stale_if_error_on = ["connect", "timeout", "connection-closed", "http-status"]
stale_if_error_statuses = [502, 503, 504]
```

This example deliberately excludes `tls` and `protocol`. Add `tls` only when
serving previously trusted content during a certificate failure is acceptable.
It does **not** disable certificate verification, accept the failed connection,
or cache data from it. No stale object, an expired stale window, or an origin
mandatory-revalidation directive still prevents reuse. Successful recovery can
replace the stale object normally.

**Compatibility:** older builds did not emit `read`, `write` or `tls` and lost
HTTP/2 transport reasons. Policies that used `other` or `protocol` to cover
those failures must now name the actual category. In particular, TLS failures
require `tls`, while HTTP/2 resets require `connection-closed`. Do not expand
the allowlist indiscriminately. Retry decisions and normal successful responses
are unchanged; stale selection does not create an additional origin retry.

## Protect The Origin

Cache locks collapse matching concurrent misses into a single fill. They are
enabled by default. A waiter that exceeds its bounded wait receives `503` with
`Retry-After: 1`; it should not turn into another simultaneous origin fetch.
Choose lock timeouts above normal origin latency but below the user-facing
deadline. Writer age can shorten the effective reader wait.

Origin protection caps fills across different keys in one runtime cache scope.
It is not a cross-cluster limit. `min_uses` delays storing one-off objects;
`pass_uncacheable_after` can temporarily bypass repeated uncacheable keys.
The opt-in predictor uses bounded, expiring counters, not a promised LRU policy.
Inspect rejection reasons before enabling it so temporary pass decisions do not
hide an origin header/configuration mistake.

## WordPress And Advanced Cases

`preset = "wordpress"` adds bypasses for administration/login/feed endpoints,
WordPress cookie families and query-bearing requests. It is an additional guard,
not a plugin, a FastCGI page cache, or proof that every plugin's private URL is
covered. Review your application's own session cookies and preview parameters.
Enable [FastCGI page caching](php.md#cache-public-php-pages) separately for
public PHP responses. For site layout see [PHP recipes](php-fpm-app-recipes.md).

Use separate reviewed recipes for [range/slice caching](cache-ranges.md),
[peer-assisted fill](cache-peer-fill.md), and
[encrypted storage](cache-encryption.md). Do not copy an advanced fragment into
an unrelated route and assume it supplies all the required origin, trust and
storage settings. Their full option-by-option recipe audit remains tracked in
the coverage ledger.

## Diagnose And Operate

| Symptom | Check first |
| --- | --- |
| No cache header | Selected route, feature/profile, enabled policy and whether this response enters caching |
| `BYPASS` | Method (`HEAD`), credentials/cookies, query/path rules and diagnostic reason |
| Repeated `MISS` | Response content type, extension, positive TTL, size, Set-Cookie/private headers, min-use threshold |
| `STALE` | Retained object window, refresh result and configured error policy |
| 503 during a miss burst | Fill-lock timeout and origin protection, then upstream health/latency |
| Disk does not survive restart | Same resolved path/namespace/policy, ownership, actual disk writes and expiry |
| RAM exceeds the tier budget | In-flight bodies, concurrency, metadata and additional policies, not just stored body bytes |

Cache-status/reason headers are optional diagnostics. Review their exposure
before enabling them on public endpoints. Use `cache-key` to inspect eligibility
and identity, `cache-lookup` to inspect persisted objects, and `cache-warm` to
make real requests through the selected policy. These tools are not a way to
inspect another process's private memory directly. The protected admin API
provides live status and purge operations; keep its control token private.
See [cache operations](cache-operations.md) for command syntax, safe warm inputs,
hard/soft/tag/prefix purge and bounded stale cleanup.
