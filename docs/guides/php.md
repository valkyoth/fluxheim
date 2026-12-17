# PHP And FastCGI

Fluxheim accepts HTTP requests; PHP-FPM executes the PHP code. They communicate
using FastCGI, not HTTP. PHP remains a separate installation and process. A PHP
script is not executed merely because a static web root contains a `.php` file.

This guide covers deployment, script selection and static assets. See
[advanced PHP runtime settings](php-runtime-support.md) for transport, process
supervision and response controls, and [application recipes](php-fpm-app-recipes.md)
for framework layouts. Those advanced sections are still undergoing the
[documentation audit](../reference/documentation-coverage.md); do not infer
support from a migration checklist alone.

## Choose A Deployment

| Deployment | Configure | Who starts PHP? |
| --- | --- | --- |
| External local Unix socket | `mode = "external"`, `socket` | Your service manager |
| External TCP, including a separate container | `mode = "external"`, `tcp` or `tcp_upstreams` | Your service manager/container |
| Managed local PHP-FPM on Unix | `mode = "managed"`, `php_fpm_binary`, `socket_dir` | Fluxheim |
| Windows | External TCP FastCGI | You; managed mode is rejected |

Use a PHP-capable binary (`php-fpm` feature). A full Fluxheim binary does not
install PHP or its extensions. The focused `php` container images include PHP;
ordinary full/proxy/cache images do not thereby include a PHP interpreter.
See [features](../reference/features.md) and [container runtime refresh](container-runtime-refresh.md).

FastCGI endpoints must remain private. Fluxheim does not add TLS or application
authentication to FastCGI. Do not publish port 9000 to the Internet. For numeric
loopback/private/link-local addresses, set `allow_private_tcp_upstreams = true`.
This is an explicit address-policy opt-in, not encryption. Hostnames are not a
network isolation boundary; control DNS, routing and firewall access yourself.

## Run An External PHP Pool

Start with [external.toml](../../examples/php/external.toml). It listens only on
`127.0.0.1:8080`, expects PHP-FPM at `127.0.0.1:9000`, and uses a `public`
directory beside the configuration. Relative filesystem paths resolve against
the configuration directory, not the shell's current working directory.

Create this minimal `public/index.php`:

```php
<?php
header('Content-Type: text/plain');
echo "PHP is running\n";
```

Create `public/style.css` containing `body { color: black; }`. Configure your
external PHP-FPM pool to listen on the private address, then run:

```sh
fluxheim --config /srv/fluxheim-demo/external.toml --validate-config
fluxheim --config /srv/fluxheim-demo/external.toml
curl --noproxy '*' -H 'Host: php.example.test' http://127.0.0.1:8080/index.php
curl --noproxy '*' -H 'Host: php.example.test' http://127.0.0.1:8080/style.css
```

Use an owner-controlled configuration directory and run as the intended service
user. Validation checks path trust; startup also needs the real document root.
Neither a successful parse nor a listening FastCGI socket proves that PHP has
the required application extensions or database access.

To use a Unix socket, **replace**, rather than supplement, the FPM block:

```toml
[vhosts.php.fpm]
mode = "external"
socket = "/run/php/site.sock"
```

External mode accepts exactly one of `socket`, `tcp`, or a nonempty
`tcp_upstreams`. It rejects managed-only settings. Keep socket ownership and
directory access appropriate for both service identities; do not fix permission
errors by making sockets or their parents world-writable.

## Let Fluxheim Start PHP-FPM

[managed.toml](../../examples/php/managed.toml) has the same site and static
asset setup, with this Unix-only pool:

```toml
[vhosts.php.fpm]
mode = "managed"
php_fpm_binary = "/usr/sbin/php-fpm"
socket_dir = "/run/fluxheim/php"
workers = 4
process_manager = "dynamic"
start_servers = 2
min_spare_servers = 1
max_spare_servers = 4
```

Install PHP-FPM first. Set `php_fpm_binary` to the actual trusted executable on
your distribution, not a guessed path or symlink wrapper. Fluxheim validates the
binary and its ancestors and uses a retained executable handle on Unix. The
`socket_dir` must be private and usable by the service user. Keep it short:
Unix-domain sockets have platform-specific pathname limits. Fluxheim creates
its own socket; do not also configure `socket`, `tcp` or `tcp_upstreams`.

The default script list is `["php"]`. For an application that really uses
`.phtml` templates as executable entry points, add this to its existing
`[vhosts.php]` or `[vhosts.routes.php]` section, not the `.fpm` section:

```toml
allowed_extensions = ["php", "phtml"]
deny_path_prefixes = ["/uploads/"]
```

In managed mode this generates `security.limit_extensions = .php .phtml`.
Use the exact filename case. An extra extension authorizes execution,
not just downloading that file. Keep uploads outside script directories.
Changing this list on a managed pool requires process replacement. For an
external pool, you must configure its extension policy yourself.

`workers` means the maximum PHP child count (1 through 256), not Fluxheim's HTTP
thread count. The choices are:

- `static`: fixed `workers` children. Remove all dynamic/ondemand sizing fields.
- `dynamic`: grow/shrink between spare-worker limits, up to `workers`.
  `min_spare_servers` and `max_spare_servers` are required. If omitted,
  `start_servers` is the midpoint of the spare limits, clamped to those limits.
- `ondemand`: create children as needed, up to `workers`. Remove dynamic fields;
  optionally set `process_idle_timeout_secs`.

For example, replace the dynamic settings with:

```toml
process_manager = "ondemand"
workers = 4
process_idle_timeout_secs = 10
```

Default process-manager mode is `static`, default workers is 4, and default
`max_requests_per_worker` is 1000. The latter recycles a worker after that many
requests; zero disables that recycling. PHP remains responsible for its own
interpreter limits, extensions, upload limits and database credentials.

Managed configuration uses a minimal child environment, not the complete
Fluxheim environment. Do not assume exported shell secrets reach PHP workers.
When intentionally starting PHP as root and dropping workers to another
identity, configure `user` and `group` together, and separately arrange socket,
session and upload-directory access. Do not run Fluxheim as root merely to avoid
planning permissions. See the advanced guide for those settings and supervision.

## Choose Allowed Methods

By default both `[vhosts.php]` and `[vhosts.routes.php]` let PHP receive
GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. To restrict an application,
put `allowed_methods` inside its PHP table, **before** its `.fpm` subtable.
For instance, to support only reading a site:

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
allowed_methods = ["GET", "HEAD"]

[vhosts.php.fpm]
tcp = "127.0.0.1:9000"
allow_private_tcp_upstreams = true
```

For a separate API, choose the methods it actually implements:

```toml
[[vhosts.routes]]
name = "orders"
path_prefix = "/orders/"

[vhosts.routes.php]
enabled = true
root = "/srv/orders/public"
try_files = "front-controller"
allowed_methods = ["GET", "HEAD", "POST", "PATCH"]

[vhosts.routes.php.fpm]
tcp = "127.0.0.1:9001"
allow_private_tcp_upstreams = true
```

- Write at least one of the seven names, in uppercase, with no duplicates.
  Include HEAD explicitly if monitoring tools need it. HEAD sends no response body.
- Route `methods` chooses a handler; a mismatch can select a different route or
  fallback. PHP `allowed_methods` is enforced **after** selection. A method
  rejected there gets 405 and an `Allow` header without contacting FastCGI.
  Configure every PHP handler that can reach the same application.
- A [CORS](cors.md) preflight handled locally does not invoke PHP. An ordinary
  OPTIONS request must be allowed to reach the application.
- Passing the method check neither authorizes a user nor changes body limits,
  FastCGI retry rules, or static file handling. The application still controls
  what each operation may do.

**Migration:** explicit PHP actions previously allowed only GET, HEAD and POST.
Add `allowed_methods = ["GET", "HEAD", "POST"]` to retain that restriction.
Fallback applications that used other methods outside the seven now get 405.

## Understand Request Routing

`[vhosts.php]` is the fallback PHP handler for a vhost. Explicit routes win
first. For a request reaching vhost fallback, PHP script selection runs before
the ordinary static fallback. A found non-PHP file is declined by PHP so that
`[vhosts.web]` can serve it. Missing application paths can execute the front
controller. A denied PHP script does not fall through into static source output.

Use **both** `php.root` and `web.root` for the common mixed application:

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
index = "index.php"
try_files = "front-controller"
allowed_extensions = ["php"]
path_info = "disabled"

[vhosts.php.fpm]
tcp = "127.0.0.1:9000"
allow_private_tcp_upstreams = true

[vhosts.web]
root = "/srv/site/public"
index_files = ["index.html"]
deny_dotfiles = true
```

This is a vhost fragment, not a complete standalone configuration. Keep roots
identical unless you have deliberately reviewed the two separate trees. Static
file serving does not itself execute PHP. Avoid static-only routes over source,
configuration or backup directories; see [static files](static-files.md).

| Request | Current behavior with the mixed front-controller setup |
| --- | --- |
| `/index.php?x=1` | Execute the existing script, pass the query separately |
| `/missing.php` | 404; never pretend the missing explicit script exists |
| `/news/article` with no matching file | Execute `/index.php` |
| `/style.css` when it exists | Serve through `web.root` |
| `/index.php/user` with default `path_info` | Reject, rather than split implicitly |
| A denied upload `.php` script | 403, not PHP source |
| `/blog?tag=a&tag=b` with `blog/index.php` | 308 to `/blog/?tag=a&tag=b` before executing PHP |

### Directory URLs and CGI variables

The slash redirect keeps the public path and the original query, including
repeated fields and percent escapes. For example, `/news%20desk?q=a%2Fb`
redirects to `/news%20desk/?q=a%2Fb`. The redirected request runs the
directory's own index, not the site's top-level index.

| For `/blog/?tag=a` | Value with the default index |
| --- | --- |
| `REQUEST_URI` | `/blog/?tag=a` |
| `QUERY_STRING` | `tag=a` |
| `SCRIPT_NAME`, `DOCUMENT_URI` | `/blog/index.php` |
| `SCRIPT_FILENAME` | `blog/index.php` under the FPM-visible document root |

If you set `index = "start.php"`, the script variables point to
`/blog/start.php`. With a separate `fpm_root`, `DOCUMENT_ROOT`,
`SCRIPT_FILENAME` and `PATH_TRANSLATED` use the worker's filesystem.
For example, with `path_info = "split"`, `/blog/index.php/user/1` still
selects `/blog/index.php`; `PATH_INFO` is `/user/1` and `PATH_TRANSLATED`
is the FPM-visible root followed by `user/1`.

Route prefixes affect what PHP sees. A route that strips `/app` and rewrites
to `/blog` redirects `/app?x=1` to `/app/?x=1`, but PHP receives
`REQUEST_URI=/blog/?x=1`. Set the application's public base URL accordingly.

### Missing files and path info

`try_files` defaults to `front-controller`. `wordpress` has the same native
selection behavior; `strict` disables missing-path front-controller fallback,
while still permitting existing scripts and directory indexes. For a strict
script endpoint change the PHP block to:

```toml
try_files = "strict"
path_info = "split"
```

Then `/missing/page` is 404 and `/index.php/user/1` executes the existing
`index.php` with `PATH_INFO=/user/1`. The older spelling `path_info = "strict"`
means **split**, not strict file existence. Use the unambiguous `split` spelling.

`[vhosts.routes.php]` is an explicit PHP **action**, not a mixed static/PHP
fallback. Give it its own root and FPM settings. An existing `.css` file matched
by that PHP action returns 404; it does not retry another action. Use separate
static routes or the mixed vhost setup. Read [routing](routing.md) before adding
prefix stripping or rewrites; they change the URI seen by the action.

## Protect Uploaded And Private Files

`preset = "wordpress"` adds these PHP execution denies without removing your
own `deny_path_prefixes`: `/wp-content/uploads/`, `/wp-content/blogs.dir/`,
`/blogs.dir/`, `/uploads/` and `/files/`. It selects WordPress front-controller
mode when `try_files` is the default; an explicit `strict` mode stays strict.
Setting `try_files = "wordpress"` alone does **not** add the deny list.

```toml
[vhosts.php]
enabled = true
preset = "wordpress"
root = "/srv/site/public"
deny_path_prefixes = ["/private/", "/config.php"]
```

These are script-name execution rules, not general HTTP path ACLs. A text
file in `/private/` can still be served by a broad static root. Keep secrets
outside public roots and expose only reviewed asset directories for flat-root
applications. Directory listing is off by default; keep it off for applications.
Application authentication and database security remain the application's job.

**Upgrade:** check every static fallback, explicit asset route and custom
error page against the [application asset list](static-files.md#publishing-application-assets).
For example, to publish a ZIP release alongside a stylesheet, set
`public_extensions = ["zip", "css"]` under that route's `web` section. List
every intended type; this replaces the defaults. Do not add `zip` to
`php.allowed_extensions`, which controls script execution. Move backups and
private uploads out of the web root, including archives with public suffixes.

## Map A Separate Container Root

Fluxheim must see local script files to validate them even when PHP is remote.
Mount the same deployed code in both environments:

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
fpm_root = "/app/public"

[vhosts.php.fpm]
tcp = "php-fpm:9000"
allow_private_tcp_upstreams = true
```

For a validated local `/srv/site/public/index.php`, PHP receives
`SCRIPT_FILENAME=/app/public/index.php`. `fpm_root` does not copy files or check
the remote deployment. PHP must see that file and have permission to read it.
In a separate container, `127.0.0.1` refers to that container, not the database or
PHP container next to it. Connect containers on a private network and use their
service names. A WordPress database is still configured in `wp-config.php`.

`resolve_root_symlink = true` allows only the **last component of php.root** to
be a trusted symlink, resolved at startup. If `current` is the symlink, use
`root = "/srv/app/current"` with `current` pointing directly at the public
directory. `/srv/app/current/public` has a symlinked parent and is rejected.
This option does not relax `web.root`; use its real trusted directory separately.
Changing the symlink does not hot-switch the running PHP root.

## Limits And Troubleshooting

The examples set both `server.limits.max_request_body_bytes` and
`vhosts.php.max_request_body_bytes` to `"1MiB"`. Set the outer HTTP and
PHP limits intentionally; a higher PHP limit cannot override an earlier HTTP
rejection. Also configure PHP's own `post_max_size` and `upload_max_filesize`.
`max_in_flight` defaults to 8 (valid 1 through 4096) per PHP handler and returns
503 with `Retry-After: 1` when busy. It is not an application-wide database pool
limit. `request_timeout_secs` defaults to 30. Retry and phase semantics require
the advanced transport settings, not an assumption of streaming end to end.

For larger uploads, [configure private spooling](php-runtime-support.md#bodies-spooling-and-memory)
on the PHP handler. Fluxheim can write the body to disk as it arrives, then
send the completed upload to PHP. Keep the spool outside the public directory.

| Symptom | Check |
| --- | --- |
| PHP module not compiled | Use a PHP-capable build/image; a configuration option cannot add a compiled feature |
| Missing/unsafe PHP binary | Correct managed executable path, owner and ancestor permissions; external mode does not start that executable |
| 502 `php-fpm failed` | Pool running, correct private socket/address, matching deployed files, bounded response, PHP error logs |
| PHP works, assets 404 | Configure `web.root`; do not route all assets through an explicit PHP action |
| Missing MySQL extension | Inspect the actual FPM runtime's modules, not a different host CLI installation |
| Database connection error | Check the application's DB credentials and container network; localhost is not another container |
| 413 | Check HTTP and PHP body limits; PHP's own upload settings are separate |
| 503 | Check PHP worker capacity, shared HTTP body budget, and free space and permissions on the configured upload spool |

## PHP downloads and expiry

Let PHP decide whether the visitor may download a file, then let Fluxheim
deliver the bytes. This is opt-in. Use a dedicated directory containing
only files intended for delivery. If users must go through PHP first, do
**not** also expose that directory through `web.root` or a static route.
For example, use a PHP-only virtual host:

```toml
[vhosts.php]
enabled = true
root = "/srv/app"
offload_path_prefixes = ["/downloads/"]
offload_extensions = ["pdf", "zip"]
max_response_bytes = "16MiB"

[vhosts.php.fpm]
tcp = "127.0.0.1:9000"
allow_private_tcp_upstreams = true
```

In `/srv/app/download.php`, after the application has checked access, send
**one** of these instructions for a known file. Never copy a URL parameter
directly into a file header.

```php
<?php
header('Content-Disposition: attachment; filename="report.pdf"');
header('X-Accel-Redirect: /downloads/report.pdf');
exit;
```

Alternatively use `header('X-Sendfile: ' . __DIR__ . '/downloads/report.pdf');`.
If PHP sees `/var/www/app` and Fluxheim sees `/srv/app`, set
`fpm_root = "/var/www/app"` in the PHP block. A worker path of
`/var/www/app/downloads/report.pdf` maps to the local file
`/srv/app/downloads/report.pdf`. The URI form always starts at the PHP
root, not the public route prefix, and never starts another HTTP request.

- Set **both** lists under `vhosts.php` or `vhosts.routes.php`. Use up to
  32 non-root directory prefixes with trailing slashes and up to 32
  extensions without dots. The filename may use ASCII letters, digits,
  spaces, dots, hyphens and underscores. Use `%20` for a space in a URI.
- Only a `200` FastCGI response to `GET` or `HEAD` may select a file.
  Disabled, conflicting, malformed or unavailable targets return `502`
  instead of the PHP response body. Directories, scripts, dotfiles,
  `deny_path_prefixes`, links and files above `max_response_bytes` (at
  most 64 MiB) are not eligible. The limit applies even to a short range.
- The file supplies its own type, length, ETag and modification time.
  Ranges and conditional requests work as for [static files](static-files.md).
  Downloads are `private, no-store`. Fluxheim keeps disposition, language,
  cookies, Vary and supported security headers from PHP, not stale body
  metadata. It strips all three internal controls from the client response.

For **ordinary** PHP responses, use `header('X-Accel-Expires: 120');` for
two minutes of freshness or `header('X-Accel-Expires: @' . (time() + 120));`
for a Unix timestamp. An anonymous `200` GET/HEAD with no existing cache
directives gets `Cache-Control: max-age=120` (at most one year). Positive
hints do not override existing cache directives or
`ignore_origin_cache_headers = true`. They never promote a cookie-bearing,
authenticated, private, no-cache, no-store or `Vary: *` response to shared
caching. `header('X-Accel-Expires: 0');`, negative values and past times
force `private, no-store`. Invalid or repeated controls fail with `502`.
Expiry metadata alone never enables a server-side cache.

## Cache Public PHP Pages

Use this only for pages that are the same for every anonymous visitor, such
as a public news index. A hit returns the saved response **without running
PHP**. Do not use it for checkout, account pages, personalized content or
pages that rely on PHP to check IP bans, permissions or rate limits on every
request. Put those checks before the cache or bypass the path entirely.
Prefer a dedicated public route. A PHP runtime is still required for misses.

Build with both `php-fpm` and `cache`, for example
`cargo build --locked --no-default-features --features web,proxy,tls-rustls,php-fpm,cache`.
The dedicated PHP profile alone does not include cache support. Append this
to the [external PHP example](../../examples/php/external.toml) or
[managed PHP example](../../examples/php/managed.toml):

```toml
[vhosts.cache]
enabled = true
fastcgi = true
preset = "wordpress"
content_types = ["text/html"]
status_ttls = { "200" = 60 }
max_object_bytes = "64KiB"
status_header = "x-page-cache"
status_reason_header = "x-page-cache-reason"
bypass_path_prefixes = ["/account/", "/cart/", "/checkout/"]

[vhosts.cache.memory]
enabled = true
max_size_bytes = "1MiB"
```

For an explicit PHP route put both tables under `vhosts.routes.cache` instead.
Enable caching in the same scope as PHP. Keep static assets on a separate
route if you also want a local static cache. The PHP WordPress preset governs
script selection; the cache preset adds bypass rules for login, administration
and other dynamic paths. Neither enables page caching on its own.

PHP must explicitly allow sharing. For example, before sending the body of
a public HTML page, use **one** of these response policies:

```php
// Allow browser and shared caches to reuse this public page for 60 seconds.
header('Cache-Control: public, max-age=60');

// Alternatively, set a lifetime specifically for shared caches:
// header('Cache-Control: s-maxage=30');
```

Without `public` or a positive `s-maxage`, Fluxheim returns the PHP response
with `BYPASS` when the status header is enabled. A configured TTL, `max-age`
alone or `X-Accel-Expires` alone does not grant sharing. This also applies
to WordPress: the preset does not mark pages public. Do not add a blanket
public header to an entire site.

Try two anonymous GETs to the same opted-in URL. Expect `X-Page-Cache: MISS`
then `HIT` with an `Age` header. Try the URL with a query or a cookie and
expect `BYPASS`. A cache-only request (`Cache-Control: only-if-cached`) without
a usable entry returns 504. See the [complete fragment](../../examples/php/page-cache.toml)
for a custom no-store signal and [fill locks](cache.md#protect-the-origin).

- Only plain-path GETs with one Host and no body, trailers, cookies, credentials,
  client certificate identity, query, split PATH_INFO, range, conditional or
  refresh headers are eligible. HEAD executes normally. Script selection and
  access rules still run on hits. The vhost PHP fallback now applies the
  same request-header policy as an explicit PHP route.
- The page cache accepts Host, Accept, Accept-Encoding, Accept-Language,
  User-Agent, Connection, Content-Length, cache-only lookup directives and
  standard forwarding fields (Forwarded, X-Forwarded-For, X-Real-IP,
  X-Forwarded-Host and X-Forwarded-Proto). Other application headers bypass
  the cache, even when later removed by policy. Request and correlation IDs,
  traceparent and tracestate are not passed to PHP on a shared page fill.
- When PHP runs, it receives the normal `REMOTE_ADDR`, `REMOTE_PORT` and
  policy-approved headers, including User-Agent. Client addresses and
  browser identifiers do not split public pages by default. A public page
  must not echo or branch on User-Agent or forwarding headers without
  declaring the corresponding `Vary` fields. Existing PHP entries start
  cold after the upgrade.
- If PHP selects a public layout by browser, return `Vary: User-Agent` or
  add `vary_request_headers = ["User-Agent"]` to the same cache table.
  This caches each distinct value separately, which
  can reduce hits. For IP-dependent pages, use a separate uncached route
  or add the path to `bypass_path_prefixes` **before** the first request.
  Bypass uses the normal PHP request policy. Also return
  `Cache-Control: private, no-store` for personalized content.
- Only nonempty 200 responses of allowed types and sizes can be stored.
  The configured TTL is a ceiling and applies to `public` responses without
  a freshness lifetime. A shorter shared lifetime wins. Set-Cookie, private, no-cache,
  no-store, zero age limits, Vary: *, Expires, offloaded files and error
  pages are not cached. Do not hide these signals or ignore origin headers.
- Method, host and public path are mandatory keys. The scheme, full authority,
  rewritten target and resolved script distinguish variants, alongside supported
  Vary fields. One of the 16 configured variation slots is reserved internally.
  On expiry Fluxheim calls PHP again. Stale reuse, peer fill, client refresh,
  range caching and local static caching cannot be enabled in this scope.
- Memory and [persistent tiers](cache.md#add-persistent-storage) share the
  [admin purge commands](cache-operations.md). Purge the public path to remove
  all its variants, or use a prefix for a group of pages. Purge on application
  updates or rotate `key_namespace`: changing a script's contents in place
  does not change its path. Offline proxy lookup cannot reconstruct a PHP
  execution plan. Use live status headers and a PHP execution counter instead.

## Verification Scope

`scripts/smoke_php_examples.py` starts the actual debug Fluxheim binary and real
installed PHP-FPM over private loopback, then tests managed static/dynamic/
ondemand pools. It covers PHP execution, POST body/query, static assets,
front-controller/strict/PATH_INFO routing, upload execution denial, hidden paths,
HEAD, declared oversized uploads, page caching and method restrictions. Use
the feature selection in the page cache example above. Each rejected method
is checked against the application execution counter. For an external-only
native run, put a trusted PHP CGI executable and its dependencies in
`target/php-fixture/` (`php-cgi.exe` on Windows, `php-cgi` on Unix) and run
`python3 scripts/smoke_php_examples.py --external-cgi`. This does not start
managed pools. WordPress/database and image tests remain separate gates.
