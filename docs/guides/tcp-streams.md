# TCP Stream Proxying

A stream route forwards a TCP connection to another TCP service. Use it for
an opaque application protocol, database connection or TLS passthrough. Fluxheim
does not interpret HTTP requests on this path: vhosts, HTTP routing, cache,
headers, compression, PHP, GeoIP, external authorization and HTTP rate/concurrency
policies do **not** run. Each stream route has its own listeners and limits.

This is separate from [HTTP reverse proxying](reverse-proxy.md) and
[beta UDP](../reference/config-reference.md#udp-beta). It requires the
`stream-proxy` Cargo feature; outbound TLS also requires a TLS backend. Check
your chosen [build profile](../reference/features.md), not just its image name.

## Start With A Local Service

Set `[stream]` `enabled` to `true`; its `routes` array is configured with
one `[[stream.routes]]` table per forwarding policy.

[Complete local example](../../examples/stream/local.toml): Fluxheim listens on
`127.0.0.1:18080` and forwards to your TCP service at `127.0.0.1:19001`.
HTTP listeners and cache are disabled. Start the upstream separately, then run:

```sh
fluxheim --config examples/stream/local.toml --validate-config
fluxheim --config examples/stream/local.toml
```

The example's process files are relative to the configuration directory, which
must be private and writable by the service user. It deliberately accepts only
local IPv4 clients. Replace both addresses and the source policy before a real
deployment. Binding `0.0.0.0` or `[::]` exposes additional interfaces; use a
firewall as well as Fluxheim's source policy. Do not share a listening address
with an HTTP, TLS, metrics, admin or another TCP service.

The essential section is:

```toml
[stream]
enabled = true

[[stream.routes]]
name = "database"
listen = ["127.0.0.1:15432"]
upstream = "10.0.0.11:5432"
connect_timeout_secs = 5
idle_timeout_secs = 300
max_connections = 128
allow_sources = ["127.0.0.1/32"]
```

Every accepted connection gets a new upstream connection. There is no upstream
connection pool, HTTP health-check inheritance or application transaction retry.
TCP half-close is propagated: a client can finish sending and still receive
the upstream's remaining response.

## Multiple Upstreams, Weights And Backups

Replace `upstream` with `upstreams`; never set both:

```toml
upstreams = ["10.0.0.11:5432", "10.0.0.12:5432", "10.0.0.13:5432"]
upstream_weights = [2, 1, 1]
upstream_aliases = ["primary-a", "primary-b", "standby"]
backup_upstreams = ["10.0.0.13:5432"]
drain_upstreams = []
```

Selection is route-local weighted round-robin over non-drained primaries.
Weights occupy consecutive slots, not a smooth least-load schedule. Without
weights each primary has weight one. Backup weights do not determine ordinary
traffic share. Aliases label diagnostics; they are not DNS names or subset keys.

On DNS/connect/TLS failure, Fluxheim tries the remaining primaries in configured
order, then backups in configured order. It does not continuously check health
or remember a failed upstream for later connections. Each candidate gets its
own connect timeout. Once an upstream connects, a PROXY-write or copying failure
ends the connection; Fluxheim does not replay application bytes elsewhere.

For maintenance, add an authority to `drain_upstreams`. The selector excludes
it from new connections; this is not an admin command that migrates existing
sessions. **Stream configuration changes require a process restart**, including
weights, drain lists, ACLs and limits. The reload classifier reports a stream
service change. Coordinate restarts with clients rather than promising a live
drain or zero-disruption session migration.

Hostname upstreams resolve during setup. The DNS guard rejects private/reserved
answers by default for plain TCP **and** TLS. Numeric IP upstreams are explicit
and bypass that guard. For trusted internal DNS only:

```toml
upstream = "database.internal.example:5432"
upstream_dns_allow_private_addresses = true
```

Fluxheim inspects up to 32 DNS answers, filters each through the private-address
policy, and tries up to eight distinct permitted addresses in resolver order.
The attempts are sequential and share the connect timeout; a slow address only
gets its share of the remaining time. After TCP connects, Fluxheim uses the
configured TLS identity, not the fallback IP. A TLS failure does not cause
another address of that hostname to be tried. Selection of another configured
upstream is separate.

## Admission, Time And Byte Budgets

```toml
connect_timeout_secs = 5
proxy_header_timeout_secs = 10
idle_timeout_secs = 60
max_connection_secs = 3600
max_connection_bytes = 1073741824
max_connections = 128
```

`max_connections` is shared by all listeners of one route. A slot is held before
reading a PROXY header, through setup and copying, and returned when processing
ends. Excess connections are closed; there is no HTTP error response or waiting
queue. Other routes have separate budgets. Zero explicitly disables this cap.

`connect_timeout_secs` covers DNS, TCP and outbound TLS **per candidate**.
`proxy_header_timeout_secs` is an absolute downstream preamble deadline; sending
one byte at a time does not refresh it. `idle_timeout_secs` starts at copying
and refreshes on successful writes in either direction, including partial writes.
Reading buffered data without forwarding it does not count as progress.

`max_connection_secs` starts when Fluxheim accepts the TCP connection. The
downstream PROXY header, source checks, DNS, each connection attempt, TLS,
outbound PROXY header and both directions of data transfer share that time.
Traffic and failover cannot extend it. A shorter phase timeout still applies.
For example, with a ten-second total, three seconds reading a preamble and
four seconds trying the primary leave at most three seconds for a backup
**and** all remaining data transfer.

**Upgrading:** Earlier builds started the timer only when copying began. Allow
time for setup in the new total, or omit `max_connection_secs` to keep just
the phase and idle limits. A lifetime timeout closes the sockets and returns
the route slot. A system DNS lookup already in progress may finish separately;
its late result cannot start another connection.

`max_connection_bytes` is a separate cap in each direction, not the combined
total. A read chunk that would cross the cap is rejected before forwarding that
chunk, so it may close before delivering exactly the remaining allowance.
PROXY framing is not charged as copied application bytes. Each direction has a
16 KiB buffer; forwarded ranges and buffers on drop are wiped. This is not a
whole-process memory or per-route aggregate traffic cap.

## Client Identity And PROXY Protocol

With PROXY receive off, source rules inspect the TCP peer, not HTTP forwarding
headers. To receive a trusted load balancer's PROXY v1 preamble:

```toml
downstream_proxy_protocol = "v1"
trusted_proxies = ["10.0.0.10/32"]
allow_sources = ["198.51.100.0/24"]
deny_sources = ["198.51.100.99"]
proxy_header_timeout_secs = 5
```

The direct peer must be in this route's `trusted_proxies`; only then is its
claimed client address evaluated. `deny_sources` wins; a nonempty allow list
requires a known matching source. Use `"v2"` for binary framing and `"off"`
for none. Do not expose a PROXY-enabled port to untrusted senders or list an
entire client network as trusted proxies. Ordinary clients without a preamble
cannot use that port. Global HTTP `server.proxy_protocol` and
`server.trusted_proxies` do not configure it.

For PROXY v1, separate fields with a single ASCII space and terminate the line
with CRLF. Write both ports as unsigned decimal numbers without leading zeros
(for example, `443`, not `0443`). These rules also apply to HTTP listeners
using PROXY v1. A broad source ACL such as `0.0.0.0/0` is not a valid proxy
trust grant.

**If either source list has entries, the client address is required.** A
trusted proxy's own address never substitutes for the missing client. PROXY v1
`UNKNOWN`, v2 `LOCAL` or `UNSPEC`, and unspecified source addresses such as
`0.0.0.0` or `::` are rejected on filtered routes before dialing an origin.

| Route filters | No client address | Known client address |
| --- | --- | --- |
| Neither | Accepted | Accepted |
| Allow only | Rejected | Must match the allow list |
| Deny only | Rejected | Must not match the deny list |
| Both | Rejected | Must match the allow list and not the deny list |

This table applies after validating the immediate peer and the required
preamble. Malformed frames or untrusted senders are rejected even without
filters. **Upgrading a deny-only route:** have your load balancer supply a
client address. If its health probes use address-free frames, use a separate
private health endpoint or change the probe; do not remove production filters.

Stream policies and proxy trust use the same [IP matching rules](access-control.md)
as HTTP. For example, `deny_sources = ["192.0.2.0/24"]` blocks both
`192.0.2.1` and `::ffff:192.0.2.1`, including sources reported by a trusted
PROXY sender. The equivalent mapped network is `::ffff:192.0.2.0/120`.
Native IPv6 networks do not match mapped clients. Review existing allow and
trust lists before upgrading, remove padding, and use canonical networks
(no host bits in a CIDR). The configuration validator checks these rules
before startup.

For an upstream that explicitly expects PROXY framing:

```toml
upstream_proxy_protocol = "v2"
upstream_tls = false
```

This is independent of receiving PROXY downstream. Source is the accepted peer
or trusted reported client; destination is Fluxheim's local listener address,
not the inbound preamble's original destination. Unknown identity produces the
protocol's unspecified form. Do not enable it against an ordinary database
port. Combining outbound PROXY with outbound TLS is rejected, not silently
ignored. See also [HTTP PROXY protocol](proxy-protocol.md) for that separate path.

## TLS Passthrough And Outbound TLS

**Passthrough:** keep `upstream_tls = false`. Client TLS bytes are opaque;
the backend terminates TLS. Fluxheim does not select stream upstreams by SNI,
present a downstream certificate, run ACME on that listener or enforce HTTP
client-certificate pins. Application authentication remains the backend's job.

**Outbound TLS:** Fluxheim wraps the upstream connection in TLS. This does not
encrypt a plaintext client's connection to Fluxheim. It also does not implement
protocol-specific STARTTLS/PostgreSQL SSL negotiation. Use only a backend
expecting TLS immediately:

```toml
upstream = "10.0.0.11:9443"
upstream_tls = true
upstream_sni = "backend.example.test"
upstream_verify_cert = true
upstream_verify_hostname = true
upstream_ca_path = "/etc/fluxheim/upstreams/backend-ca.pem"
# For a backend requiring client authentication, set both:
# upstream_client_cert_path = "/etc/fluxheim/upstreams/client-chain.pem"
# upstream_client_key_path = "/etc/fluxheim/upstreams/client-key.pem"
```

Without a custom CA bundle, native trust roots are loaded. A custom bundle
replaces them for this route. Material is loaded at connector construction;
restart to refresh it, rather than using downstream certificate reload.
Paths resolve relative to the config and must pass filesystem trust checks;
keep keys private. The shared upstream-reader limitations in
[upstream TLS](upstream-tls.md#files-reloads-and-current-limits) remain relevant.

Hostname upstreams derive SNI from the authority unless explicitly overridden.
Numeric upstreams with verification enabled require explicit `upstream_sni`.
TLS 1.2/1.3 are supported; there is no per-stream HTTP ALPN or TLS-policy table.
Disabling hostname verification weakens identity checking. Disabling certificate
verification also requires `upstream_verify_hostname = false`; this is not a
solution for a missing CA or wrong name. Rustls still needs a nonempty root
store to construct its connector in that mode.

### Different Routing And Certificate Names

Usually the SNI name also identifies the certificate. If an origin uses one
name to select a service but presents a certificate issued for another name,
set the verification name explicitly:

```toml
# Inside the existing [[stream.routes]] table
upstream = "10.0.0.11:9443"
upstream_tls = true
upstream_sni = "routing.example.test"
upstream_alternative_cn = "database.example.test"
upstream_ca_path = "/etc/fluxheim/upstreams/backend-ca.pem"
```

Fluxheim sends `routing.example.test` in the TLS handshake. Both Rustls and
OpenSSL verify the certificate against **only** `database.example.test`.
The override does not change the destination, DNS lookup or SNI. A certificate
valid only for the routing name is rejected. Despite the historical option
name, use a certificate with a DNS subject alternative name for the expected
service. Normal chain, validity and server-usage checks still apply.

**Upgrading:** Older Rustls stream builds ignored this setting. Remove an
unused override or correct the expected name before restarting. Supply a
single DNS hostname for each explicit name, without a port, wildcard, IP
address, surrounding whitespace or trailing dot. An override requires TLS
and both verification flags enabled; otherwise configuration is rejected.

## Complete Option Checklist

Options below belong to `[[stream.routes]]` unless noted. Omitted optional
numbers are unset; zero is not a substitute for unset unless specified.

| Option | Default | Contract |
| --- | --- | --- |
| `[stream].enabled` | `false` | Enabling requires routes and the compiled feature |
| `[stream].routes` | Empty | At most 128; nonempty routes with disabled stream are rejected; fragment lists replace rather than append |
| `name` | Required | Nonempty, at most 128 bytes; unique ignoring ASCII case |
| `listen` | Empty | Required numeric socket addresses; at most 64 per route; duplicate strings across stream routes rejected |
| `upstream` | Absent | One host:port; mutually exclusive with plural form |
| `upstreams` | Empty | 1..64 unique authorities, compared ignoring ASCII case |
| `upstream_weights` | Empty | Plural only, one per upstream, 1..1000 each, total at most 65535 |
| `upstream_aliases` | Empty | Plural only, one per upstream, unique ignoring ASCII case; 1..64 ASCII letters/digits/dot/dash/underscore |
| `backup_upstreams` | Empty | Exact authority subset, plural list of at least two; disjoint from drain; one active primary required |
| `drain_upstreams` | Empty | Same subset rules; excludes new selections, not a live control |
| `connect_timeout_secs` | `5` | 1..86400, per candidate setup |
| `idle_timeout_secs` | `300` | 1..86400, successful-copy progress |
| `proxy_header_timeout_secs` | `10` | 1..60, complete receive preamble |
| `max_connection_secs` | Absent | 1..86400 when set; total seconds from acceptance |
| `max_connection_bytes` | Absent | Positive u64, per direction |
| `max_connections` | `1024` | At most 1000000; zero means unlimited |
| `downstream_proxy_protocol` | `off` | `off`, `v1`, `v2`; enabling requires route-local trusted proxies |
| `trusted_proxies` | Empty | Direct-peer IP/CIDR trust, at most 256 entries; unspecified addresses rejected, IPv4 prefixes at least /8, IPv6 at least /29; prefer exact peers |
| `allow_sources` | Empty | Client IP/CIDR list, at most 256; duplicates rejected ignoring ASCII case; nonempty requires known source |
| `deny_sources` | Empty | Same size/duplicate rules; nonempty requires known source; deny wins |
| `upstream_proxy_protocol` | `off` | `off`, `v1`, `v2`; incompatible with upstream TLS |
| `upstream_tls` | `false` | Immediate outbound TLS, not client-facing termination |
| `upstream_dns_allow_private_addresses` | `false` | Allow trusted DNS to select internal addresses |
| `upstream_sni` | Absent | Derived from hostname; explicit name required for verified numeric origins |
| `upstream_verify_cert` | `true` | Certificate trust verification |
| `upstream_verify_hostname` | `true` | Expected-name verification; requires verify-cert |
| `upstream_alternative_cn` | Absent | DNS verification name instead of SNI; requires verified TLS |
| `upstream_ca_path` | Absent | PEM root bundle; requires TLS and verify-cert |
| `upstream_client_cert_path` | Absent | PEM client chain; requires TLS and paired key |
| `upstream_client_key_path` | Absent | PEM client key; requires TLS and paired chain |

## Observe And Troubleshoot

With metrics compiled and enabled, connection results feed
`fluxheim_stream_connections_total{route,outcome}`. Copied bytes feed
`fluxheim_stream_bytes_total{route,direction}` **only on successful completion**;
bytes already transferred before timeout/error are not included. These counters
are not a live active-session gauge, exhaustive traffic accounting or HTTP APM.

| Symptom | Check |
| --- | --- |
| Listener never starts | Compiled feature, duplicate/busy port, process paths and startup diagnostics |
| Immediate close, no backend connection | Route connection cap, source policy, trusted peer and preamble format |
| Internal DNS origin fails | DNS guard; explicit trusted-private-DNS opt-in rather than disabling TLS checks |
| Backup never used | Primary TCP/TLS succeeds; application failure is not connect failover |
| Data stops despite regular traffic | Check the absolute connection lifetime, including time spent connecting |
| TLS fails with an alternative name | Confirm SNI selects the intended backend and its certificate covers the override and chains to the route CA |
| Editing drain or CA file has no effect | Stream service/connector restart required |

## Test Your Build

```sh
cargo build --locked --bin fluxheim --no-default-features --features stream-proxy,tls-rustls
python3 scripts/smoke_stream_examples.py
sh scripts/smoke_stream_proxy.sh
```

To exercise the alternate TLS backend separately, rebuild with
`--no-default-features --features stream-proxy,tls-openssl` and run
`python3 scripts/smoke_stream_examples.py --backend openssl`. The switch labels
the result; both builds must pass the same checks.

The Python smoke runs the server and temporary loopback origins. It checks
source filters, identity-free and malformed frames, connection limits,
failover, TLS verification names, SNI and mTLS. Use `--transport-only` for
the TCP and PROXY cases without the OpenSSL certificate generator. The shell
smoke also tests a slow preamble against its own header timeout.
