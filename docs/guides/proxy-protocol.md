# PROXY Protocol

PROXY protocol is connection metadata sent before application bytes. A trusted
load balancer can use it to tell Fluxheim the original client's address. It is
not an HTTP header, a forward-proxy API, encryption or authentication. Both ends
of the connection must agree on its version before connecting.

There are two independent settings:

| Direction | Setting | Current HTTP implementation |
| --- | --- | --- |
| Load balancer to Fluxheim | `server.proxy_protocol = "v1"` or `"v2"` | Required before plaintext HTTP or TLS; direct peer must be trusted |
| Fluxheim to origin | `proxy.upstream_proxy_protocol = "v1"` or `"v2"` | Native HTTP/1 origin only; emitted before HTTP or outbound TLS |

Both default to `off`. Enabling one does not automatically enable the other.
Stream routes have independent `downstream_proxy_protocol`,
route-local `trusted_proxies` and `upstream_proxy_protocol` policies; see the
[TCP stream guide](tcp-streams.md). Do not infer their
TLS combinations from HTTP proxy support.

## HTTPS Behind A Load Balancer

For TLS passthrough, add these settings to the existing `[server]` section
of your [HTTPS configuration](tls.md). Replace the example address with the
load balancer's backend address and configure it to send PROXY v2.

```toml
[server]
proxy_protocol = "v2"
trusted_proxies = ["192.0.2.10"]
```

The order on the wire is TCP, PROXY, TLS, then HTTP/1.1 or HTTP/2. Rustls
and OpenSSL read the preamble once per connection, before the TLS handshake.
All streams on that connection share the asserted client address. Do not
multiplex different clients over one such connection. The preamble is outside
TLS; restrict network access to the load balancer. The usual certificate
and client-authentication settings still apply.

**Upgrading:** older HTTPS listeners ignored this setting. Check every
listener and health probe before enabling it. Direct TLS without a preamble
now fails, even from a trusted address. Leave the setting `off` if clients
connect directly or the load balancer cannot supply the preamble.

## Header-Only Load Balancers

If the balancer sends only `X-Forwarded-For` or reuses one backend connection
for multiple visitors, leave PROXY protocol off. Give the balancer its own
aggregate allowance without raising the limit for direct visitors:

```toml
[server]
proxy_protocol = "off"
trusted_proxies = ["192.0.2.10"]

[server.limits]
max_connections_per_client = 128
max_connections_per_trusted_proxy = 512
```

Only the **direct TCP peer** can qualify for the second limit. HTTP headers
arrive too late to change socket admission. The example allows 512 concurrent
sockets from the balancer, not 512 per visitor. List only the actual balancer
addresses: every trusted IP gets its own allowance, even within one IPv6 /64.
All sockets still count against the listener total of 1,024. Without the
second setting the balancer shares the normal per-client allowance across
its visitors and Fluxheim warns at startup.

Enforce **per-visitor connection limits at the balancer** in this mode.
A single visitor can otherwise consume the balancer's entire allowance.
Fluxheim can limit requests using a trusted forwarded address after parsing
HTTP, but that cannot reserve socket capacity for another visitor. This is
especially important when the balancer pools connections across visitors.

Use the [PROXY v2 example above](#https-behind-a-load-balancer) or `"v1"` for
connection accounting by original client only when each backend connection
represents one client. Remove
`max_connections_per_trusted_proxy` when switching to either preamble mode.
See [connection sizing](rate-and-concurrency-limits.md) for request limits.

## Local End-To-End Recipe

The [complete recipe](../../examples/proxy/proxy-protocol.toml) sets both
directions to v1 for a test sender and origin that understand the format:

```toml
[server]
listen = ["127.0.0.1:8080"]
proxy_protocol = "v1"
trusted_proxies = ["127.0.0.1"]

# Inside the application vhost:
[vhosts.proxy]
upstreams = ["127.0.0.1:9001"]
upstream_http_version = "http1"
upstream_proxy_protocol = "v1"
```

An ordinary `curl http://127.0.0.1:8080/` is no longer sufficient: the listener
requires a preamble on every connection. Ordinary health checks need to send it
too. The [protocol smoke](../../scripts/smoke_protocol_examples.py) supplies a
bounded local sender and matching origin, verifies v1 and v2 receive/send and
checks that a non-trusted peer never reaches the origin.

For a real private edge, use its exact reachable backend IP or narrowly scoped
CIDR in `trusted_proxies`, and bind to a private address reachable only from
that edge. Do not copy `127.0.0.1` unless the actual direct peer is local. Do not
trust an entire container/cloud network merely because it is private. Any
trusted peer can assert another client's identity.

## Formats, Identity And Bounds

v1 is a text preamble; v2 is binary. Fluxheim does not automatically negotiate
or detect versions. The listener checks the socket peer against the trust list
before reading identity. A missing/wrong/malformed preamble closes the connection;
it is not silently treated as ordinary HTTP.

- v1 input is bounded to 108 bytes; TCP4/TCP6 source information and UNKNOWN
  are handled by the parser.
- v2 uses a 16-byte header and at most 4096 payload bytes. TCP4/TCP6 and
  LOCAL/UNSPEC are supported; bounded TLVs are skipped, not promoted to trusted
  application claims such as client-certificate identity.
- Reading the preamble is bounded by the request-head timeout. Partial clients
  do not get an unbounded wait.
- The PROXY source becomes effective client context while the direct socket
  peer remains available. The listener's actual local socket remains its local
  context; do not assume all original-destination/TLV information is relayed.
- `trusted_proxies` also governs forwarded-header trust. Keep origin-generated
  client-IP policy explicit and do not treat request IDs as identity.

## Outbound Origin Requirements

Enable `upstream_proxy_protocol` only when the origin listener is configured to
parse it. Sending a PROXY line to an ordinary HTTP/TLS server causes protocol
failure. Native H2 origin mode is rejected with PROXY enabled.

The outbound header uses effective client context and the gateway's local
address. When client identity came from a forwarded HTTP header without a known
port, source port 0 represents that unknown value. A usable same-family pair
produces TCP4/TCP6; otherwise v1 uses UNKNOWN and v2 uses UNSPEC. No arbitrary
input TLVs are forwarded.

Origin HTTP/1 idle pooling is disabled when PROXY is enabled: one connection's
client identity must not leak into another client's request. For HTTP-origin
TLS, the preamble is written on TCP before the TLS handshake, with normal
verification afterward. The inbound and outbound versions need not match.

## Troubleshooting

Check the direct peer address, configured version, required trust entry and
whether the origin expects a preamble. Connection resets before HTTP headers
usually need transport logs rather than an HTTP error-page diagnosis. Never
solve a trust rejection by allowing every address: broad catch-all ranges are
rejected by validation, and network access should be restricted independently.
