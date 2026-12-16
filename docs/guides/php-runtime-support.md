# PHP Runtime, Transport And Operations

Start with [PHP deployment and routing](php.md) for a working site. This guide
covers what happens between Fluxheim and PHP-FPM. The complete field/default
inventory is [PHP options](../reference/php-options.md).

PHP is a separately installed interpreter. Fluxheim implements the FastCGI
RESPONDER role, one request at a time per connection. It does not embed PHP,
multiplex simultaneous FastCGI requests on a connection, or implement the
AUTHORIZER/FILTER roles. HTTP application servers written in PHP belong behind
a normal [reverse proxy](reverse-proxy.md), not a FastCGI endpoint.

## Connections And Keepalive

External mode chooses exactly one socket, TCP endpoint or list of TCP endpoints.
For a multi-pool deployment, replace the FPM block with:

```toml
[vhosts.php.fpm]
mode = "external"
tcp_upstreams = ["127.0.0.1:9000", "127.0.0.1:9001"]
allow_private_tcp_upstreams = true
keepalive = false
connect_timeout_secs = 2
read_timeout_secs = 10
write_timeout_secs = 10
retry_methods = []
```

The list is bounded to 64 distinct authorities. Initial selection rotates
through it; this is not the HTTP load balancer's health/weight/stickiness system.
Keep PHP sessions, deployed code and application state consistent across pools.
Numeric private addresses require explicit opt-in. DNS endpoints use the host
resolver; this setting is not an egress firewall or DNS rebinding defense.

With `keepalive = false` (default), each attempt opens a new FastCGI connection.
To enable reuse, replace that setting and add:

```toml
keepalive = true
pool_max_idle = 4
idle_timeout_secs = 30
```

The idle cap is **per endpoint, per PHP handler**, not a total connection cap.
Idle entries are pruned when checking a connection in or out, not by a background
expiry timer. Active requests are separately bounded by `php.max_in_flight`.
Do not configure more retained connections than PHP workers can sensibly serve.
FastCGI transport errors/timeouts discard the checked-out connection. Application
response validation happens after collection; do not assume every rejected CGI
header or retryable status discards a successfully collected connection.

## PHP Deadlines

`php.request_timeout_secs` (default 30) is one execution budget per request.
It starts when the PHP handler gets an execution slot, after the HTTP upload,
script selection and any cache wait. It includes preparing the replay body,
checking out or opening a connection, sending input, collecting FastCGI output
and retrying. Changing pools or endpoints does not restart this clock.

- Connect budget: the smaller of request timeout and configured connect timeout.
- Exchange budget: the smallest of request timeout, read timeout and write
  timeout. This covers sending FastCGI input and collecting the complete output,
  not separate idle read/write timers.
- Optional `retry_timeout_secs`: a second clock starting with the first
  FastCGI attempt. It limits **additional** attempts, including one in
  progress. It does not shorten the first attempt or extend the total.

For example, with a 10-second PHP budget and the 5-second retry window below,
an initial retryable response after 4 seconds leaves at most 1 second for all
retries. If the first response arrives after 6 seconds, Fluxheim returns it
without retrying. An exchange that runs out of time returns 502 and its
connection is discarded. Timing out does not stop work already running in PHP.
HTTP upload and handler deadlines, downstream response delivery and managed
pool startup remain separate. The PHP setting is not a browser latency limit.

## Retries And Application Side Effects

For an allowed retry method, the retry count is the greater of `max_retries`
and the number of alternative endpoints. Thus `max_retries = 0` does **not**
disable failover with multiple endpoints. Set `retry_methods = []` to disable
automatic retries altogether.

Defaults permit GET, HEAD and OPTIONS. Configuration permits only GET, HEAD,
OPTIONS and TRACE in that list, never POST/PUT/PATCH/DELETE. Applications must
still avoid side effects on methods they permit to be replayed. A method name
alone cannot prove that repeating a request is harmless.

Explicit response retries look like this:

```toml
[vhosts.php.fpm]
tcp_upstreams = ["127.0.0.1:9000", "127.0.0.1:9001"]
allow_private_tcp_upstreams = true
max_retries = 1
retry_methods = ["GET", "HEAD"]
retry_statuses = [502, 503, 504]
retry_invalid_response = false
retry_timeout_secs = 5
```

Leave response retries off unless your application tolerates replay. A received
503 can follow completed application work. `retry_invalid_response` similarly
permits replay after invalid CGI output or a configured STDERR failure match.
Connect timeouts are retryable; exchange timeouts are not. Error classification
depends on the transport error actually returned; library errors converted to
generic I/O errors are not equivalent to a known pre-dispatch connection failure.

## Bodies, Spooling And Memory

By default, Fluxheim keeps the request in memory and transfers ownership to
FastCGI without making a second full copy. To reduce memory use on upload
endpoints, set both spool options on the PHP handler (vhost or route):

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
max_request_body_bytes = "8MiB"
request_body_spool_threshold_bytes = "1MiB"
request_body_spool_dir = "/var/lib/fluxheim/php-spool/site"
request_body_spool_max_in_flight = 8
max_in_flight = 4
max_response_bytes = "8MiB"
max_response_header_bytes = "32KiB"
```

This is a fragment; retain your FPM endpoint and outer HTTP body limits. The
directory and threshold must appear together. The threshold must be positive and lower than
the PHP limit when both are supplied. Above the threshold, the runtime creates
the directory if missing and rejects unsafe writable paths.

With this example, a 1 MiB request stays in memory. An upload with a known
length of 6 MiB goes to disk from the first body bytes. For HTTP/1 chunked
uploads or HTTP/2 without a length, Fluxheim keeps up to 1 MiB, writes that
prefix to disk once the upload crosses 1 MiB and releases the prefix. Further
bytes go to the same file. HTTP/2 returns flow-control credit after each
write. With `pass_request_body = false`, the server counts and discards the
input without creating a replay file.

Fluxheim still finishes and validates the whole upload **before** invoking
PHP. File-backed retries read from byte zero. The route and its configuration
stay pinned during a direct upload. If a WebAssembly route-decision hook can
change the destination, the HTTP layer must buffer first; PHP can move the
body to disk after selection, but that does not lower peak ingress memory.

The shared `server.limits.max_buffered_request_body_bytes` budget still
counts the **full** upload, including disk-backed bytes. By default a process
can hold 64 PHP upload files across receivers, writers and replay readers.
Set [`server.process.max_php_uploads`](service-lifecycle.md#size-streaming-and-upload-capacity)
to 1 through 256 to change this total. It does not enable spooling by itself.
Each PHP handler has a separate `request_body_spool_max_in_flight` limit
(default 16, range 1 to 64; set it only with spooling enabled). In this
example up to eight files can be in use while up to four calls execute in
PHP. One client can hold at most four files across handlers. IPv6 clients
share a /64; missing addresses share one allowance. Configure trusted proxies
carefully when many users connect through the same address.

Once direct spooling starts, the sender gets five seconds of read time.
Each KiB of decoded payload earns a second, up to five seconds in reserve.
Chunk framing does not count. The overall body timeout still applies.

Keep the spool outside the web root and give it enough space for concurrent
uploads. A failed direct write or exhausted spool capacity returns 503
instead of switching to unbounded memory. A size violation returns 413 and
a request body timeout returns 408. Disconnects and rejected requests release
their files; an already running filesystem operation can finish first.

Unix spool files are created exclusively with mode 0600 relative to an opened
directory and immediately unlinked. Windows uses an exclusive handle, protected
confidential ACL and delete-on-close; a directory entry can remain while the
handle is live. Readers have independent offsets and bounded 64 KiB positional
reads. Replay memory and temporary read buffers use secret-clearing storage.
This does not erase previously written disk blocks: use encrypted storage or
appropriate memory-backed storage when remnants matter.

For a reproducible Linux comparison, build the PHP profile and run
`python3 scripts/smoke_php_examples.py --upload-memory` with local PHP-FPM.
One debug run with three concurrent 4 MiB uploads reported peak gateway RSS
of 44,660 KiB in memory and 33,648 KiB with a 64 KiB spool threshold. Expect
different values with other allocators, workloads and builds.

The PHP concurrency permit is acquired after reception. The response
is collected too: `max_response_bytes` bounds combined FastCGI STDOUT/STDERR,
not just the final HTTP body. Copies, HTTP buffers, connection state and already
returned downstream responses add overhead. It is not valid to calculate a
process-wide memory ceiling as merely max_in_flight times max_response_bytes.

## Forwarded Headers And CGI Parameters

`pass_request_headers = true` translates supported request headers to CGI
HTTP_* fields. Cookie lines are combined for PHP, and the Proxy header is
excluded to prevent HTTP_PROXY injection. Core CGI fields are generated by
Fluxheim rather than accepted from administrator-supplied parameter overrides.

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
pass_request_headers = true
pass_request_body = true
server_port = 443

[vhosts.php.params]
APP_ENV = "production"
```

The custom parameter map permits bounded literal names/values. It cannot override
SCRIPT_FILENAME, CONTENT_LENGTH, HTTPS or other protected CGI fields, HTTP_PROXY,
PHP_VALUE or PHP_ADMIN_VALUE. Configure interpreter ini settings in PHP instead.
Turning off header forwarding does not suppress generated CGI metadata such as
CONTENT_TYPE, REQUEST_METHOD or QUERY_STRING.

SERVER_PORT normally uses an explicit Host port, otherwise 443 for downstream
TLS or 80 for cleartext. Use an explicit override for externally published ports.
HTTPS/REQUEST_SCHEME reflect the downstream TLS context, not a client-supplied
X-Forwarded-Proto assertion. Review [request headers](request-headers.md) and
[trusted client identity](access-control.md) before trusting application headers.

Leave body forwarding on for forms, JSON APIs and file uploads. If a handler
uses only request metadata, it can explicitly suppress the body:

```toml
[vhosts.routes.php]
enabled = true
root = "public"
pass_request_body = false
max_request_body_bytes = "64KiB"

[vhosts.routes.php.fpm]
socket = "/run/php/app.sock"
```

In this example, a POST with 1 KiB of input is still a POST but PHP sees an
empty input stream and `CONTENT_LENGTH=0`. Fluxheim still reads and limits the
HTTP request. A 65 KiB body is rejected before PHP runs. Suppressed input
does not create a PHP replay file, cannot be restored by forwarding HTTP
headers, and does not make POST eligible for retry.

## Response Policy And Errors

`hide_response_headers` removes named response fields case-insensitively.
Hop-by-hop headers and fields named by Connection are removed. Fluxheim computes
HTTP content length from the collected PHP body; HEAD suppresses body delivery.

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
hide_response_headers = ["x-powered-by", "x-internal"]
ignore_origin_cache_headers = false
intercept_error_statuses = [500, 503]
```

`ignore_origin_cache_headers = true` removes PHP Cache-Control, Expires and
Pragma. Do not enable it casually: removing no-store/private can weaken the
application's privacy policy at downstream caches. This setting does not wire
FastCGI caching into Fluxheim.

A configured interception status becomes a generic error unless a matching
local PHP error page is supplied:

```toml
[[vhosts.php.error_pages]]
status = 503
path = "/503.html"

[vhosts.php.error_pages.web]
root = "/srv/errors"
index_files = ["index.html"]
```

The error-page status itself enables interception. The file is a static response,
not another PHP execution or arbitrary upstream fetch. PHP transport failure
returns the generic 502 path; do not assume an error-page entry catches every
transport/early validation failure.

See [PHP downloads and expiry](php.md#php-downloads-and-expiry) for the
two file allowlists, split-root mapping and `X-Accel-Expires` rules.
For explicitly public content see [FastCGI page caching](php.md#cache-public-php-pages).
It requires the cache feature and cannot be combined with ignoring origin cache headers.

## Diagnostics And Metrics

`stderr_failure_patterns` is a list of case-sensitive literal substring matches
against the bounded FastCGI STDERR result, not regular expressions. A match
invalidates the response even with STDERR logging disabled:

```toml
[vhosts.php]
enabled = true
root = "/srv/site/public"
stderr_log = true
stderr_log_level = "warn"
stderr_max_bytes = "2KiB"
stderr_failure_patterns = ["PHP Fatal error:"]
```

For each completed FastCGI response with nonempty STDERR, Fluxheim submits
one summary to the bounded logger under `fluxheim::php_fpm::stderr`. For example:

```text
PHP FastCGI STDERR: class=warning bytes=2048 state=truncated
```

`bytes` is capped at `stderr_max_bytes`. The prefix within that cap determines
the class: `warning`, `notice`, `deprecated`, `fatal`, `parse` or `other`.
Fluxheim never copies the raw message into this log. Use PHP's private error
log for the application details. The cap is **not** a wire limit. Failure
patterns still see the full STDERR within the combined response limit.

Use `stderr_log = false` to suppress the summary and its STDERR counter.
Otherwise the normal log filter applies to the selected level. A filtered or
dropped log is not a failed request, and the counter measures backend output,
not log delivery. Privacy mode suppresses these diagnostics.

This only measures STDERR sent on the FastCGI connection. For example, PHP
with `fastcgi.logging = 0` or a separate PHP error log may send no messages
to Fluxheim even if PHP itself reports errors.

With [metrics](metrics.md) enabled, a successful retry counts as one PHP
request and one additional attempt. The following series use configured vhost
and pool names, never request headers, paths or STDERR text:

| Metric | What to look for |
| --- | --- |
| `fluxheim_php_stderr_events_total` | One per nonempty FastCGI STDERR result with logging enabled: `observed` or `truncated`, including rejected responses. |
| `fluxheim_php_fpm_retries_total` | Each retry that starts, classified as `connect_timeout`, `connection_error`, `status`, `invalid_response` or `other`. |
| `fluxheim_php_fpm_pool_idle_connections` | Last idle count at checkout or return. Idle expiry is checked on pool use, not by a periodic timer. |
| `fluxheim_php_fpm_pool_events_total` | `connect`, `reuse`, `return`, `discard_full`, `drop_stale` (one pruning pass), `connect_error`, `exchange_error` or `abandoned` (including cancellation by a deadline). |

Pool metrics require `[vhosts.php.fpm]` or `[vhosts.routes.php.fpm]` with
`keepalive = true`. The default pool is named `default`; multiple endpoints
add a zero-based suffix. A series may be absent until its first event.
For a retry rate over the last five minutes in Prometheus:

```promql
sum by (vhost, reason) (rate(fluxheim_php_fpm_retries_total[5m]))
```

## Managed Process Lifecycle

Managed mode uses the same FastCGI path, but starts a private FPM master on Unix.
It generates a private pool file, pid and socket names under socket_dir. The
master runs from a validated retained executable handle in a dedicated process
group, with inherited environment cleared and a fixed system PATH. User/group
changes affect workers only as supported by PHP-FPM; configure filesystem access
for the real identities. On macOS the binary must be on a volume that can
resolve its file ID through `/.vol`. Fluxheim checks that identity against the
open file. If the volume cannot resolve it, use an external FastCGI service;
managed startup never falls back to launching the original pathname.

Startup waits for socket readiness using connect_timeout_secs or five seconds,
clamped to 1-60 seconds. The watchdog checks the child roughly once a second,
cleans the old process group and restarts with bounded exponential backoff
(capped at 30 seconds, reset after stable operation). This is availability
recovery, not a guarantee that in-flight application work is replayed safely.

Dropping the managed pool requests shutdown and schedules group cleanup. Normal
cleanup sends TERM, waits up to roughly five seconds, then escalates to KILL.
It removes generated socket/config/pid files. Error/slow logs are retained; plan
their permissions, retention and disk usage separately. Forced Fluxheim exit can
leave files/process state requiring service-manager cleanup. Never remove files
belonging to a live pool just to make a restart succeed.

Managed pool additions/removals and process-policy changes require process
replacement according to the reload classifier. Request policy/transport changes
can be snapshot-classified separately; inspect the actual diff/reload plan.
Classification is not a claim that every pool lifecycle was requalified here.
See [configuration snapshots](config-snapshots.md).

**Upgrade check:** managed pools previously ran only `.php`, even when
`allowed_extensions` listed other suffixes. Review the list **before**
replacing the process. Remove any suffix not intended for execution.
The [managed pool example](php.md) shows how to allow `.phtml`. Managed
suffixes are literal, at most 32 bytes each, with `php` required for the
index. A change to this list is a managed process-policy change. External
FPM configuration is never rewritten by Fluxheim.

## PHP Images And Application Checks

The PHP image extension baseline is recorded in
[php-required-modules.txt](../../packaging/container/php-required-modules.txt).
Package lists are distribution-specific; do not assume a host PHP CLI describes
the FPM binary inside a container. Check for module load warnings as well as
module names, especially dependent MySQLnd/MySQLi modules.

The PHP image smoke validates modules and a real request for Wolfi, Alpine,
Debian and SUSE BCI; other SUSE profiles use Micro. Application recipes live in
[PHP application recipes](php-fpm-app-recipes.md). A new WordPress/database or
four-image smoke is a separate qualification, not implied by this source audit.

## Reproduce The Checks

```sh
cargo build --locked --bin fluxheim --no-default-features --features web,proxy,tls-rustls,php-fpm,cache
python3 scripts/smoke_php_examples.py
python3 scripts/smoke_php_transport.py
cargo test --locked -p fluxheim-php-fpm --lib
cargo test --locked -p fluxheim-server --features php-fpm --lib
```

The first smoke uses real installed PHP-FPM on a non-root Unix host, including
managed pools. To use a locally built FPM on macOS, install the test binary at
`target/php-fixture/php-fpm` and add `--fixture-fpm` to the first smoke command.
For Windows use `target/php-fixture/php-cgi.exe` and `--external-cgi` instead.
The second uses a bounded loopback protocol fixture to inspect
FastCGI parameters, body replay, keepalive, retry timing and fatal-pattern
handling. It is not a PHP interpreter. Native Windows/macOS and a new managed
crash/respawn/reload run remain distinct required evidence for runtime changes.
