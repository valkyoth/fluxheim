# Static Files And Directory Listings

Fluxheim can serve a directory of HTML, CSS, images and other public files
without an application server. Static serving reads files; it does not execute
PHP, render templates or automatically provide a single-page-app fallback.
Never put secrets, application source or private backups in a public root.
Use the [PHP guide](php-runtime-support.md) for executable PHP applications.

This guide covers the native runtime's `web` feature. Check your package's
[feature profile](../reference/features.md) before enabling it. HTTPS is
configured separately through [TLS](tls.md). Known directory URL, conditional
request and file-publication gaps are listed below; documentation is not a fix.

## Start A Local Site

The complete [static recipe](../../examples/web/static.toml) listens only on
loopback. From the repository root, create a small public site:

```sh
mkdir -p examples/web/site/docs
printf '<!doctype html><title>My site</title><h1>Hello</h1>\n' > examples/web/site/index.html
printf 'download example\n' > examples/web/site/hello.txt
fluxheim --config examples/web/static.toml --validate-config
fluxheim --config examples/web/static.toml
```

In another terminal:

```sh
curl -i -H 'Host: app.example.test' http://127.0.0.1:8080/
curl -I -H 'Host: app.example.test' http://127.0.0.1:8080/hello.txt
curl -i -H 'Host: app.example.test' -H 'Range: bytes=0-7' http://127.0.0.1:8080/hello.txt
```

`root = "site"` is relative to the configuration file, not the terminal's
working directory. For a deployed service, use an absolute root such as
`/srv/sites/example/public` or a TOML literal Windows path
`root = 'C:\sites\example\public'`. Create it before starting the server.
The service account needs directory traversal and file-read permission.
Use real directories, not symlink-based `current` deployment paths.
At request time, a permission denial or symlink loop returns 403 instead
of falling through to a proxy or PHP front controller. Fluxheim logs at most
one static access warning per second per process. Use access logs to count
individual 403 responses.

The recipe has a default vhost so local testing is convenient. For a production
host allowlist, use [strict host routing](routing.md#select-a-site-by-hostname) and review
the default-vhost behavior. Do not assume a `hosts` list alone rejects every
unmatched host.

## Where Static Settings Apply

Use `[web]` for the root/default handler, `[vhosts.web]` for a selected site,
or `[vhosts.routes.web]` for one route. There is no `web.enabled` option:
providing a root enables the handler. These are handler settings, not a promise
of automatic inheritance between all three scopes.

For a site that must return 404 when a file is missing, prefer an explicit
static-only vhost like the recipe. Root-level static lookup can fall through
to the default proxy handler on a miss. A vhost with both static and proxy
behavior can also fall through; see [routing](routing.md) before combining them.
Only GET and HEAD are served as static files. Other methods are not uploads;
the static-only vhost recipe returns 404 for POST because routing finds no
eligible action. The lower-level static handler's standalone rejection is 405.

To expose a directory under a URL prefix, add this route to a vhost:

```toml
[[vhosts.routes]]
name = "assets"
path_prefix = "/assets"
strip_prefix = "/assets"

[vhosts.routes.web]
root = "/srv/sites/example/assets"
index_files = ["index.html"]
deny_dotfiles = true
cache_control = "public, max-age=3600"

[vhosts.routes.web.directory_listing]
enabled = false
```

`/assets/logo.png` reads `/srv/sites/example/assets/logo.png`. Without stripping,
the request path still includes `/assets`. Stripping and rewriting change only
the filesystem lookup. Generated links use the public URL.

## Every Web Option

All options below are available in the three `web` scopes above. Listing
settings belong in the corresponding `directory_listing` table.

| Field | Default | Meaning / example |
| --- | --- | --- |
| `root` | Absent | Directory containing public files. `root = "/srv/sites/example/public"`; a real existing directory is required at runtime |
| `index_files` | `["index.html"]` | Ordered directory-index candidates. `index_files = ["index.html", "default.html"]`; first existing regular file wins. Nonempty list, at most 32 names; no nested paths, empty names, `.` or `..` |
| `deny_dotfiles` | `true` | Reject requested path components beginning with `.` and hide dotfiles from listings. Set `false` only for a deliberately public tree; it is not a substitute for access control |
| `public_extensions` | Absent | Allow only these static filename extensions. Example: `public_extensions = ["css", "png"]`. PHP sites have a restricted default; see below |
| `cache_control` | `"public, max-age=60"` | Literal response header for files. Use `"no-store"` for content that must not be retained by clients/intermediaries; this does not grant authentication |
| `expires` | Absent | Optional literal header value, not a duration. For example `expires = "Thu, 01 Jan 1970 00:00:00 GMT"`; no automatic date calculation or date-format validation, only header-safety validation |
| `enabled` (listing) | `false` | Generate an HTML directory listing only when no configured index file is found |
| `exact_size` | `false` | With `true`, show file byte counts. With `false`, show `-`, **not** a rounded/human-readable size. Directories show `-` |
| `local_time` | `false` | With `true`, show the server's local time with UTC offset; otherwise GMT HTTP-date. This is not the browser's timezone |

On an unrestricted static-only site, configured index filenames are
operator-selected: `deny_dotfiles` does not
filter that candidate list. Do not name a private `.secret` file as an index.
Likewise, `index_files = ["index.php"]` in a static-only handler serves source,
not executed PHP. Leave private material outside the root regardless of names.

## Publishing Application Assets

When a vhost runs PHP, all its static responses (including custom error
pages) use an asset allowlist. It also applies on other vhosts whose
canonical web root is the same directory as a PHP root, inside one or a
parent of one. A separate static-only site with its own tree keeps the
unrestricted default. Do not rely on detection across different mounts
or filesystem aliases; configure an explicit list or separate the data.

The default application list is `avif bmp css eot gif htm html ico jpeg jpg
js mjs mp3 mp4 ogg otf pdf png svg ttf txt wav webm webp woff woff2`.
To serve only images and PDFs from a reviewed download tree:

```toml
[[vhosts.routes]]
name = "downloads"
path_prefix = "/downloads/"
strip_prefix = "/downloads"

[vhosts.routes.web]
root = "/srv/site/public-downloads"
public_extensions = ["jpg", "png", "pdf"]
```

- A list replaces the defaults. Supply 0 to 64 distinct lowercase ASCII
  alphanumeric suffixes of 1 to 32 bytes, without dots. An empty list
  publishes no static files. Filenames match case-insensitively.
- On a PHP site, an explicit `vhosts.web.public_extensions` is a ceiling:
  routes and error pages inherit it and can only narrow it. To add ZIP
  downloads when the vhost has a list, add `"zip"` there and to the desired
  route list. The corresponding PHP execution list stays independent.
- The final file relative to the web root is checked after decoding,
  rewriting and index selection. A blocked index is not skipped to try the
  next one. This check also applies to HEAD, ranges and cached files.
  Restricted roots do not generate directory listings or serve hard links.
- A restricted tree excludes dotfiles, backup names containing `~`, and
  sensitive suffixes, even inside compound names such as `index.php.txt`.
  Reserved suffixes are `php*`, `phtml pht phar inc env ini conf config key
  pem sql sqlite sqlite3 log bak backup old orig save swp tmp dist disabled`.
  On application trees, any configured PHP script suffix in the router is
  also excluded, even when present in an explicit asset list.

File extensions do not verify content. A renamed file can still contain
private data or active HTML. Publish only trusted assets; use a separate
origin and explicit access rules for untrusted uploads.

## Directories And Listings

The [listing recipe](../../examples/web/listing.toml) enables a public download
index on `files.example.test`. Run it instead of the static recipe on port 8080:

```sh
mkdir -p examples/web/site/downloads
printf 'public download\n' > examples/web/site/downloads/readme.txt
fluxheim --config examples/web/listing.toml --validate-config
fluxheim --config examples/web/listing.toml
curl -i -H 'Host: files.example.test' http://127.0.0.1:8080/downloads/
```

Listing responses use `Cache-Control: private, no-store` even if file responses
are cacheable. Names are HTML-escaped, leaf link names are percent-encoded,
directories sort before files, and names sort within each group. Symlinks,
special files, non-UTF-8 names and (by default) dotfiles are omitted.

For a directory with a usable index or an enabled listing, GET and HEAD
redirect to the slash-terminated public URL with **308 Permanent Redirect**.
For example, `/assets/docs?view=1` redirects to `/assets/docs/?view=1`.
The browser then resolves `child.txt` as `/assets/docs/child.txt` even when
the route strips `/assets` or rewrites it to another folder. No host name
is copied into the redirect. An already encoded path stays encoded once.

Listings use relative links. For example, a file named `a & b#.txt` uses
`a%20%26%20b%23%2Etxt`. The browser retains the encoded parent directory
even if its name contains a space or a Unix question mark (`%3F`).
Configure the route to match both the directory URL and its descendants.
An exact-match rule for only the slashless URL cannot serve its children.

A directory can contain **4,096 names**, including hidden files and other
names skipped for display. Fluxheim checks for one more name to detect
overflow. Displayed names may total at most 1 MiB of UTF-8 bytes before HTML
escaping. Going over either limit returns a private, non-cacheable 500 for
GET and HEAD, never a successful truncated listing. There is no pagination.

A directory scan is not an atomic snapshot. Detected changes during a scan can
also return 500. For busy or larger directories, publish an `index.html`
generated from your release manifest, or split downloads into subdirectories.
An index file is served before enumeration, so the listing limits do not
apply to it.

## Validators And Byte Ranges

Ordinary file responses include MIME type, cache policy, `Accept-Ranges: bytes`,
an `ETag`, and `Last-Modified` when filesystem modification time is available.
The ETag is weak and based on file length and timestamp, not a content hash.
HEAD reports the response headers without reading/sending the file body.

| Request | Current behavior |
| --- | --- |
| GET / HEAD with no conditions | 200; HEAD has no body |
| Matching `If-None-Match` | 304 without a body, including with a refresh directive |
| `If-Modified-Since` at/after mtime | 304 when `If-None-Match` is absent |
| `If-Match: *` for an existing file | Allows serving; a missing file remains a routing miss |
| `If-Match` with the weak ETag returned by Fluxheim | 412; weak validators do not satisfy a strong match |
| `If-Unmodified-Since` before mtime | 412 when `If-Match` is absent |
| `Range: bytes=2-4`, `bytes=8-`, `bytes=-3` | GET: single inclusive, open-ended or suffix range; 206 with Content-Range |
| Unsatisfiable or malformed single `bytes=` range | 416 with `Content-Range: bytes */length` |
| Multiple ranges, repeated Range fields or unknown range units | Ignored; full 200, no multipart response |
| `If-Range` with returned weak ETag | Full response; cannot establish a strong validator match |
| `If-Range` with a date matching Last-Modified exactly | Allows range evaluation |
| HEAD with Range | Ignores Range; full length without a body on 200 |

Use the returned `Last-Modified` date for `If-Range` when resuming a download.
A different (even newer) date, malformed value or repeated `If-Range` gives a
full response. A range starting beyond the file, including any byte of an
empty file, is unsatisfiable. Multipart byte ranges are not implemented.

Repeated `If-Match` or `If-None-Match` lines form one tag list. A wildcard
must stand alone. A malformed list cannot match. A repeated or invalid
`If-Modified-Since` or `If-Unmodified-Since` is ignored. The tag condition
takes precedence over its corresponding date field. Failed prerequisites
(412) are checked before not-modified responses (304), then ranges.

`Cache-Control: no-cache`, `no-store` and `Pragma: no-cache` do not cancel
a validator. Conditional, HEAD and range requests bypass the local static
body cache and do not replace its full GET entry. For example, take the
ETag from the first request and paste it into the second:

```sh
curl -i -H 'Host: app.example.test' http://127.0.0.1:8080/index.html
curl -i -H 'Host: app.example.test' -H 'Cache-Control: no-cache' \
  -H 'If-None-Match: W/"replace-with-returned-tag"' http://127.0.0.1:8080/index.html
```

## Memory, File Publication And Caching

File response bodies are buffered. The maximum selected response body is
64 MiB; a larger full GET returns 413. HEAD can describe a larger file, and a
small single range of that file can succeed. Concurrent buffering is also
subject to the server's shared retained-byte admission policy; increasing a
request-body limit does not remove this static-response limit.

Paths are decoded once; traversal, backslashes, NUL and residual percent escapes
are rejected. Symlinked roots, intermediate directories and leaf files are not
supported. Unix file opens traverse with no-follow directory handles; Windows
uses its handle-relative security helper. Files must be regular files.

On Windows, use a local NTFS or ReFS volume with full file ID support.
FAT and exFAT are not supported for static file identity. Use the real path,
including every directory above the site root. Startup must be able to read
the directory ACLs. Opening a known file does not require listing its parents.
Junctions, UNC shares and mapped network drives are not supported. Use long
filenames in URLs. A requested component shaped
like a DOS short name (for example, `REPORT~1.TXT`) is refused even if it is
the file's literal name. Rename such files before deploying.

Publish a completed file by renaming it into place on the same filesystem.
Fluxheim opens the file before planning the response. A request that already
opened the old version can finish with its old bytes, range and headers; a
later open sees the replacement. The local memory cache distinguishes the two
file identities, even if they have the same size and timestamp.

Do not edit a live file in place. Fluxheim checks length and modification time
before serving a file (including HEAD, conditional responses and cache hits)
and again after reading its bytes. Detected changes or short reads return 500
instead of serving a partial file. This is not a snapshot: same-size writes
within a timestamp tick or preserved timestamps may escape those checks.
The weak ETag can also repeat across files with identical metadata. For assets
cached by browsers or CDNs, use immutable versioned URLs such as
`/assets/app.a392c1.js` and update the page that links to them.

Client caching and Fluxheim's own cache are different. `cache_control` and
`expires` govern response headers. Local static-memory caching is a separate
opt-in, with no native static disk-cache support:

```toml
[cache]
enabled = true
local_static = true

[cache.memory]
enabled = true

[cache.disk]
enabled = false
```

Use a cache-capable build and review the [static-cache recipe and policy](cache.md#local-static-files).
Do not treat cache TTLs as a fix for concurrent file publication or validators.

## MIME Types And Additional Headers

The built-in extension map is case-insensitive:

| Extensions | Content-Type |
| --- | --- |
| html, htm | `text/html; charset=utf-8` |
| css | `text/css; charset=utf-8` |
| js | `application/javascript; charset=utf-8` |
| txt | `text/plain; charset=utf-8` |
| json | `application/json` |
| gif / png / webp / svg | `image/gif` / `image/png` / `image/webp` / `image/svg+xml` |
| jpg, jpeg / ico | `image/jpeg` / `image/x-icon` |
| wasm | `application/wasm` |
| Anything else, or no extension | `application/octet-stream` |

There is no `web.mime_types` table, extension allowlist or automatic precompressed
sidecar selection in this module. For a narrowly matched route, set an explicit
MIME type through response headers, for example for PDF downloads:

```toml
[[vhosts.routes]]
name = "manual"
path_exact = "/manual.pdf"
[vhosts.routes.web]
root = "/srv/sites/example/public"
[vhosts.routes.headers.response.add]
content-type = "application/pdf"
x-content-type-options = "nosniff"
```

Do not override every asset with one MIME type. [Compression](compression.md),
CORS, browser controls and response-header transformations are separate policies.
Gateway error pages also use static files but have their own status/condition
handling; see [reverse proxy error pages](reverse-proxy.md).

## Troubleshooting And Verification

| Symptom | Check |
| --- | --- |
| Startup rejects root | Existing real directory, no symlinked ancestors, service-account access and config-relative base; Windows trusted ACL policy |
| 404 for directory | Index filenames/order; listing disabled; route strip/rewrite; Host selection |
| 500 for directory | Count hidden and skipped entries too; check directory changes, or publish an index file |
| 502 for a missing file | Root/static-plus-proxy fallback may be trying an origin; use an explicit static-only vhost if that is not intended |
| 403 for a file or directory | Check the service account's read and directory traversal permissions, symlink loops, dotfile rules and access policy. Do not disable path checks to expose private files |
| 413 for download | Selected body exceeds 64 MiB; not the request upload setting |
| Broken relative links | Check that the public route matches the slash-terminated path and all child URLs, including encoded names |
| Download instead of browser rendering | Extension falls back to octet-stream; use a narrow response-header override |
| Unexpected conditional status | Check ETag strength, condition precedence, repeated fields and exact date equality |

Repository qualification (from the repository root):

```sh
cargo build --locked --bin fluxheim --no-default-features --features proxy,web,tls-rustls
python3 scripts/test_static_examples.py
python3 scripts/smoke_static_examples.py
```

The smoke starts the actual local binary on private loopback ports, validates
the complete recipes and probes files, listings, range and condition handling,
and index precedence at the inventory limit. The Rust suite also exercises
HTTP/2, in-flight file replacement and scan limits while a directory changes.
