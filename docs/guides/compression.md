# Response Compression

Compression reduces response bytes at the cost of CPU and working memory.
Use it for public HTML, CSS, JavaScript, JSON and other text. It does not
decompress uploads, optimize images or turn a buffered response into a stream.

Fluxheim supports gzip, Brotli (`br`) and Zstandard (`zstd`). Compression is
disabled by default in configuration. The native runtime buffers the body,
encodes it on a bounded blocking worker and sends the completed result.
When there is no capacity for another job, Fluxheim serves the original
representation if the client accepts it.

## Choose A Build

| Cargo feature | Provides |
| --- | --- |
| `compression` | Integration feature; select at least one actual codec below |
| `compression-gzip` | gzip encoder |
| `compression-brotli` | Brotli encoder |
| `compression-zstd` | Zstandard encoder |

The full, Wasm, cache, proxy, load-balancer and PHP release profiles include all
three codecs; consult [feature profiles](../reference/features.md) for the
selected artifact. Minimal developer builds do not. A compiled codec remains
inactive until configuration enables compression and selects that codec.
`privacy-mode` application builds forbid compression; do not combine it with
codec features. This is a compile-time boundary, not a runtime toggle.

For the complete local tests below:

```sh
cargo build --locked --bin fluxheim --no-default-features --features cache,proxy,web,tls-rustls,compression-gzip,compression-zstd,compression-brotli
```

Config validation alone does not prove a selected codec exists in the binary.
Do not configure a Brotli-only policy in a gzip-only build and expect Brotli.
Check actual Content-Encoding with an accepting client.

## Run The Example

The complete [local recipe](../../examples/compression/local.toml) provides a
static site, an inherited-compression proxy route, and an uncompressed route.
All listeners/origins in this example are loopback-only.

From the repository root, prepare a file large enough to pass the 1 KiB minimum:

```sh
mkdir -p examples/compression/site
python3 -c 'from pathlib import Path; Path("examples/compression/site/asset.txt").write_text("public text example\n" * 200)'
target/debug/fluxheim --config examples/compression/local.toml --validate-config
target/debug/fluxheim --config examples/compression/local.toml
```

In another terminal:

```sh
curl -sS -D - --compressed -H 'Host: compress.example.test' http://127.0.0.1:8080/asset.txt
curl -sS -D - -H 'Host: compress.example.test' -H 'Accept-Encoding: identity' http://127.0.0.1:8080/asset.txt
curl -sS -D - --compressed -H 'Host: compress.example.test' http://127.0.0.1:8080/plain/asset.txt
```

`--compressed` asks curl for supported encodings and decodes the response. Look
at Content-Encoding to see what the server chose; displayed plaintext alone is
not evidence that compression was skipped. HEAD is not compressed, so
`curl -I` is not a compression test.

The `/origin/` route requires an HTTP origin on `127.0.0.1:9001`. The repository
smoke starts its own bounded fixture and tests that route automatically:

```sh
python3 scripts/test_compression_examples.py
python3 scripts/smoke_compression_examples.py
python3 scripts/smoke_compression_scheduling.py
```

For deployment, change listener/host/root settings deliberately, use [TLS](tls.md)
for HTTPS, and review [static serving](static-files.md) and [proxy](reverse-proxy.md)
limits. The example's default vhost is for local testing, not a strict host allowlist.

## Configure Every Option

```toml
[compression]
enabled = true
gzip = true
zstd = false
brotli = false
min_bytes = "1KiB"
max_input_bytes = "1MiB"
max_output_bytes = "2MiB"
gzip_level = 4
zstd_level = 3
brotli_quality = 4
```

| Field | Default | Meaning and accepted values |
| --- | --- | --- |
| `enabled` | `false` | Enable this policy; at least one codec boolean must be true |
| `gzip` | `true` | Consider gzip when compiled and accepted by the client |
| `zstd` | `false` | Consider Zstandard when compiled and accepted |
| `brotli` | `false` | Consider Brotli when compiled and accepted |
| `min_bytes` | `1KiB` | Inclusive minimum original size; positive, no larger than max_input_bytes |
| `max_input_bytes` | `1MiB` | Inclusive maximum original size; positive, at most 64 MiB |
| `max_output_bytes` | `2MiB` | Maximum logical encoded output; at least min_bytes, at most 128 MiB |
| `gzip_level` | `4` | Integer 0 through 9; 0 still emits gzip framing, it is not a disable switch |
| `zstd_level` | `3` | Integer 1 through 19 |
| `brotli_quality` | `4` | Integer 0 through 11 |

Sizes accept integer bytes or size strings: `min_bytes = 1024` and
`max_input_bytes = "1MiB"`. Higher levels trade CPU for potential savings,
not guaranteed smaller output. There is no custom MIME allowlist, minimum
saving ratio, compression deadline, worker-count or codec concurrency setting.

Bounds and levels are checked when the policy is enabled, including levels
for unselected codecs. A disabled policy's bounds are not validated until enabled.

## Global, Vhost And Route Policy

A vhost without a compression block uses `[compression]`. A route without one
uses its vhost's effective policy. **Declaring a child block replaces the whole
policy**, with omitted fields taking built-in defaults, not parent values.
For example, a route declaring only `enabled = true` resets a parent's gzip
level 8 to default 4 and its size limits to defaults.

Disable an entire existing site:

```toml
[vhosts.compression]
enabled = false
```

Or enable all codecs on one existing route with explicit bounds:

```toml
[vhosts.routes.compression]
enabled = true
gzip = true
zstd = true
brotli = true
min_bytes = "1KiB"
max_input_bytes = "1MiB"
max_output_bytes = "2MiB"
gzip_level = 4
zstd_level = 3
brotli_quality = 4
```

These are fragments, not standalone configurations. The full recipe demonstrates
inheritance and route opt-out. Include-fragment merging is separate from scope
selection; it does not make child policies inherit individual parent fields.

## Eligibility

**Migration for proxy and PHP routes:** Fluxheim now compresses application
responses, including cache hits, only when the effective response explicitly
declares that it is public. For example, a shared product catalog might send
`Cache-Control: public, max-age=60`. A lifetime alone does not opt in. Put
`public` on a Cache-Control line without quoted arguments. Static files do not
need this opt-in. Do not mark personalized pages public to regain compression:
that directive also affects shared caches.

All these conditions must hold:

- Request method is GET and response status is exactly 200.
- Policy is enabled and a compiled, selected codec is accepted by the client.
- No client certificate, external authorization, or request or response trailers.
- No Cookie, Authorization, Proxy-Authorization, X-API-Key, X-Auth-Token,
  X-CSRF-Token or X-XSRF-Token on either side, even with an empty value.
  Responses varying on these fields are also excluded.
- No response Set-Cookie, Authentication-Info, Proxy-Authentication-Info or Content-Range.
- For application responses, no request query string or payload.
- No active Content-Encoding. Explicit `identity` is not active; encoded origin
  responses are not decoded and recompressed.
- No request or response Cache-Control field contains `private`, `no-store`
  or `no-transform`, including qualified forms such as `private="Set-Cookie"`.
  A restriction on a second line overrides `public` on the first.
- Content-Type is `text/*`, `application/javascript`, `application/json`,
  `application/xml` or `image/svg+xml`, ignoring case and parameters.
- Original length is within the configured inclusive bounds.

Other/missing media types are skipped, including ordinary image, video, font
and archive types. `application/problem+json` is not automatically included.
Eligibility uses Content-Type, not filename. No operator switch bypasses the
sensitive-header exclusions.

The native filter uses known response length or the already-buffered body size.
An origin response without Content-Length can therefore be compressed after
collection; unknown origin length does not imply streaming or exclusion.
A range response with status 206 is skipped; an origin ignoring Range and
returning a full eligible 200 can still be compressed.

Both request and response `Cache-Control: no-transform` prevent Fluxheim from
encoding a response. An application that never wants transformation should
set the response directive or disable compression for the route. The advisory request directive is
described in [RFC 9111 section 5.2.1.6](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.1.6).

## Negotiation And Metadata

All Accept-Encoding field values are considered. Quality values range from 0
to 1 with up to three decimal places. Explicit coding entries override wildcards;
duplicate entries for a coding use the lowest quality. At equal quality the
preference is `br`, then `zstd`, then `gzip`, then explicitly requested
`identity` (no coding). When identity has no explicit quality, Fluxheim uses
it as the fallback, unless excluded.

```text
Accept-Encoding: br, zstd, gzip                 -> br when all are enabled
Accept-Encoding: br;q=0.1, gzip;q=1             -> gzip
Accept-Encoding: gzip;q=0, *;q=1                -> no gzip
Accept-Encoding: gzip;q=0.1, identity;q=1       -> identity
Accept-Encoding: gzip, identity;q=0             -> gzip or 406
Accept-Encoding: *;q=0, identity;q=0.5         -> identity
Accept-Encoding: *;q=0                          -> 406
```

No field, an empty field, malformed quality, unknown parameter, duplicate quality
parameter or empty list member currently leaves the response uncompressed.
Unknown valid coding names are not themselves malformed.

Successful compression removes original ETag, Content-Digest and Repr-Digest,
sets Content-Encoding and keeps existing Vary fields. The native HTTP/1 writer emits a fresh Content-Length for the
completed encoded body, not the original length. Configured digest generation
on the proxy finishing path can calculate fresh metadata after encoding.

For public resources that can be compressed, Fluxheim adds
`Vary: Accept-Encoding` **before** choosing the encoding. This includes an
identity response, an encoder falling back to identity, and HEAD or 304
responses, even if those responses omit the usual size or type information.
Existing field names such as `Origin` and `Accept-Language` are preserved.
A pre-existing `Vary: *` remains a wildcard. An existing Accept-Encoding is
not duplicated. An opted-out route does not receive automatic variation.
This also applies to the vhost's PHP-FPM fallback, not just explicit routes.

### When Fluxheim Returns 406

`identity;q=0` excludes plain content. So does `*;q=0` unless an explicit
identity preference overrides it. On GET and HEAD, Fluxheim checks successful
200, 203, 206 and 304 representations even in a binary without codecs.
An unacceptable result becomes **406 Not Acceptable** with an empty body
and `Cache-Control: private, no-store`. This includes small files, skipped
or sensitive responses, byte ranges, routes with compression switched off,
and encoder failures. The server never overrides a no-transform or privacy
rule just because the client insists on compression. HEAD and 304 do not
run a compressor, so allow identity for these requests. Redirects and
application errors retain their own status.

For example, the following route disables compression. The first request
can use plain bytes; the second explicitly rejects them:

```sh
curl -i -H 'Host: compress.example.test' -H 'Accept-Encoding: gzip' http://127.0.0.1:8080/plain/asset.txt
curl -i -H 'Host: compress.example.test' -H 'Accept-Encoding: gzip, identity;q=0' http://127.0.0.1:8080/plain/asset.txt
```

If an origin already encoded the response, each coding must be acceptable.
A missing Accept-Encoding allows an existing coding, whereas an empty or
malformed preference list only allows identity. Fluxheim neither decodes
nor transcodes an existing coding. In addition to its built-in names it
tracks at most 32 distinct extension coding names of up to 128 bytes each.
If that budget overflows, wildcard acceptance is not inferred for untracked
extension names.

## Caches And Validators

The native proxy stores origin responses before final downstream compression;
compression applies to returned responses, including cache hits. It is not a
persistent precompressed-variant store. Origin-supplied encodings, Vary admission,
personalized responses and keys still require the [cache policies](cache.md).

No manual Vary override is needed for Fluxheim's own compression. If an
upstream chooses the representation itself it must supply its own correct
`Vary`. In particular, do not replace `Vary: Origin` with just
`Vary: Accept-Encoding`. Clear downstream caches of older responses lacking
the variation field when enabling this behavior.

Files such as `app.js.br` or `app.js.gz` are not automatically selected.
There is no precompressed-sidecar mapping or hardware-accelerator selection.
Do not expose sidecars as ordinary JavaScript without correct negotiation,
Content-Encoding, MIME and caching.

## Resource And Security Boundaries

The maximum configurable input and output limits are 64 MiB and 128 MiB.
All three encoders enforce the configured limits across the whole stream.
A chunk that would exceed the remaining input budget is rejected before the
codec reads it. The bounded sink rejects writes before crossing its logical
output limit. A failed or finalized encoder cannot be reused.

The worker takes ownership of the complete response, checks its headers again
immediately before encoding and reads the body from that same response.
Each job runs once. It cannot authorize one page and then accept another
page's bytes. Encoding failure returns
the original response if acceptable, otherwise an empty 406. There is no
partial encoded output. Encoded output can
be larger than input; no saving is required.

Encoding runs outside the async request executor. There are two process-wide
admission checks: at most **four jobs** and a **512 MiB scheduling budget**.
Jobs also share the server's non-critical blocking-work capacity. Both checks
are immediate: there is no unbounded compression queue. A busy server can
return identity, or 406 if identity is excluded. No second codec is attempted.

Each job reserves its input buffer capacity, twice the configured output limit
for buffer growth, and a codec weight, rounded up to 64 KiB units:

| Codec | Workspace weight |
| --- | ---: |
| gzip | 4 MiB |
| Brotli quality 0-9 or Zstandard level 1-16 | 64 MiB |
| Brotli quality 10-11 or Zstandard level 17-19 | 192 MiB |

For example, even small responses at Brotli quality 11 can occupy at most
two slots simultaneously. A successful response retains the encoded buffer's
capacity charge through the downstream write; the worker slot is returned
when encoding finishes. These weights are conservative scheduling choices,
not guarantees about allocator overhead, RSS or CPU time. They are not
configuration options. Keep input limits and quality levels modest for busy
sites and measure both bandwidth and latency.

A cancelled request drops queued work where possible. If a codec has already
started, it runs to completion with its permits held, even if its client
disconnects or the server starts draining. Shutdown can therefore wait for
running jobs. There is no separate hard codec deadline.

Size variation can leak information when secrets and attacker-controlled input
share a compressed response. Header/cache-policy exclusions cannot recognize
custom authentication or every personalized body. Disable compression for
routes that reflect user input or contain secrets, including custom login
routes; do not remove protective headers to force compression. Admin/metrics
listeners are separate control surfaces, not public compression examples.

## Troubleshooting And Evidence

| Symptom | Check |
| --- | --- |
| No Content-Encoding | Actual GET, client encoding, effective scope, compiled codec, size, status, MIME and sensitive/cache headers |
| Route unexpectedly uses default levels | A child block replaces the policy; repeat intended fields |
| Curl prints readable text | It decodes with --compressed; inspect headers |
| Compression without origin Content-Length | Body was collected first; this is current native behavior |
| 406 Not Acceptable | Check identity and wildcard exclusions, active codecs, no-transform and upstream Content-Encoding |
| Identity after a codec attempt | Worker/byte budget busy, output cap or encoder failure; diagnose without logging bodies |
| CPU spikes / delayed unrelated requests | Reduce high quality levels, check concurrent traffic and compare the scheduling smoke with your host limits |

The live smoke verifies gzip byte-for-byte decoding and encoded length,
static/proxy inheritance, route opt-out, exclusions, missing-origin-length
handling, variation on cache hits, pre-encoded origins and identity exclusions.
Codec tests independently decode gzip, Brotli and Zstandard streams and exercise
output-limit failures. To test a binary with a single codec or none, pass
`--only-codec gzip`, `--only-codec br`, `--only-codec zstd` or
`--only-codec none` to the smoke script.
