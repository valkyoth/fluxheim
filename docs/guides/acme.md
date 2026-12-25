# Automatic Certificates With ACME

ACME lets a certificate authority (CA) verify that you control a domain and
issue its TLS certificate. Fluxheim can obtain, store and renew that certificate,
then load it for new HTTPS connections. It does not create DNS records or open
your firewall. You still own those parts of deployment.

This guide describes the current implementation, including known scheduling
limitations. See the [complete ACME options](../reference/acme-options.md) for
defaults, [recovery and incident operations](acme-recovery.md), and the
[certificate lifecycle guide](certificate-renewal.md) for deeper details. Configuration
examples are templates: replace domains, paths, contact and issuer agreement.
They do not authorize accepting a CA's terms on your behalf.

## Choose A Workflow

| Workflow | Configuration | Who runs renewal? |
| --- | --- | --- |
| One serving process | `automation = "background"` | Fluxheim checks certificates, then sleeps for `check_interval_secs` after each tick |
| Timer or separate renewal container | `automation = "external"` | Your scheduler runs `fluxheim-acme renew`; the server still serves challenges |
| Certificates supplied by another tool | Static `[vhosts.tls.certificate]` paths | That tool; do not enable managed ACME for the same certificate |

Use a build with `acme-client` for issuance. The companion validates the ACME
parts of the same server configuration without requiring unrelated cache/PHP
features or a PHP executable. Starting the webserver still requires full server
validation. Do not switch to a full image just to renew a PHP site's certificate.

Choose one renewal owner per deployment. Sharing state does not make two
independent schedulers a coordinated fleet. Keep the server and companion on
the same protected storage and compatible configuration; do not independently
copy only the certificate file while dropping its private key or account state.

## First HTTP-01 Deployment

Start with [the HTTP-01 template](../../examples/acme-http-01.toml). It explicitly
listens on loopback HTTP 8080 and HTTPS 8443. Those are application ports, not a
promise of public reachability. A container deployment would normally bind
inside the container on its interfaces and publish public TCP 80 to 8080 and
TCP 443 to 8443. A loopback-only listener inside a container cannot receive that
published traffic. On a host, configure the desired public listen addresses
and arrange port forwarding or privileged-port binding separately.

1. Point every requested public domain at the gateway. Make any advertised
   IPv6 path work as well as IPv4. Use real domains you control, not `.test`.
2. Create a private persistent ACME directory accessible to the service user.
   On Unix use mode `0700`; private keys and EAB secret files need `0600`.
   On Windows use the documented private ACL policy, not Unix mode commands.
3. Set the contact email, storage, vhost hosts and certificate domains. `hosts`
   selects requests; `domains` selects names on the certificate. Adding a name
   to a certificate alone does not configure HTTP routing for that name.
4. Begin with a staging CA. Define an explicit issuer entry and review its
   advertised HTTPS terms URL. Only then set agreement to true. An explicit
   issuer array replaces the built-in list, so include every issuer you use.
5. Validate the configuration and storage as the service user, then run the
   server. Ensure public HTTP port 80 reaches its challenge handler.
6. After issuance, verify HTTPS from outside the deployment, including SNI and
   the returned chain. Staging certificates are not publicly trusted. Change to
   your intended production issuer only after testing and reviewing its terms.

The template intentionally leaves agreement false:

```toml
[[tls.acme.issuers]]
name = "letsencrypt-staging"
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
terms_of_service_agreed = false
# After reviewing the CA's exact advertised URL:
# terms_of_service_url = "https://..."
# Change terms_of_service_agreed above to true; do not duplicate the key.
```

These commands check local configuration/state, not public validation:

```bash
fluxheim --config /etc/fluxheim/fluxheim.toml --check-tls-storage
fluxheim-acme --config /etc/fluxheim/fluxheim.toml targets
fluxheim-acme --config /etc/fluxheim/fluxheim.toml status
fluxheim-acme --config /etc/fluxheim/fluxheim.toml doctor
```

`doctor` is offline by default but is **not read-only**: it creates storage and
recovers managed certificate transactions. With `doctor --online`, HTTP-01
also writes a temporary probe and requests the domain's HTTP port 80. Neither doctor mode replaces real issuance.

Managed certificates can initially be missing. The server may start with that
SNI pending; HTTPS then uses an available fallback or fails until issuance and
reload. This exception does not allow missing operator-provided static keys.

## Challenge Selection

HTTP-01 serves token files beneath `/.well-known/acme-challenge/`. Keep that
path reachable by the CA even when the rest of the site redirects to HTTPS.
Fluxheim's managed challenge handling has its own route; an external HTTP-01
forwarder takes precedence if you enable one on the same vhost.
An interrupted managed renewal stops serving its token without waiting for
disk cleanup. When upgrading a gateway and a separate companion, upgrade the
gateway first. See [challenge cleanup and recovery](acme-recovery.md#challenge-cleanup).

**Use TLS-ALPN-01 when the CA can reach your gateway on TCP 443 but not port
80.** In your existing managed ACME configuration, set:

```toml
[tls.acme]
challenge = "tls-alpn-01"
```

Use a Rustls gateway with the ACME client, a TLS listener, and a managed DNS
vhost. OpenSSL, required compliance mode and downstream client authentication
are not supported for this challenge; use HTTP-01 instead. Forward raw TLS
to this gateway: a proxy terminating TLS in front of it cannot answer on its
behalf. All addresses advertised for each name must reach the active gateway.
Do not distribute validation connections across independent gateway instances.

Both background renewal and a separate companion publish to a private local
socket at `<storage>/.alpn/s`, including on Windows. Use the same service
identity and local ACME storage, with a short absolute path that fits the OS
socket-path limit. On Unix, the storage root and its `.alpn` directory must
belong to that service UID and have mode `0700`; their ancestors must belong
to root or the service UID and must not be group- or other-writable or
symlinks. Missing directories are created privately. The gateway will not
take ownership or repair permissions on existing directories. In particular,
do not run a root gateway against a less-privileged user's TLS-ALPN storage;
run the gateway and companion as that user instead. HTTP-01 is unaffected.

For a container or root-squashed mount, check ownership **inside the gateway's
namespace**, not just on the host. If `/` appears owned by neither UID 0 nor
the service UID (for example, UID 65534 with a service running as UID 1000),
the gateway refuses TLS-ALPN at startup and the companion refuses publication.
An unmapped UID can stand for multiple owners; matching its number on another
directory would not establish trust. Use a namespace with trusted ownership
from `/` to storage, or choose HTTP-01. Changing only the socket permissions
will not help.

Configure each managed name once. The gateway acknowledges
publication before the companion signals readiness to the CA. Only that SNI
offering exactly `acme-tls/1` receives the temporary certificate. Ordinary
HTTPS still uses the site's certificate; TLS resumption is disabled on this
listener so an old challenge session cannot survive removal.

Certificates for challenges are generated in memory, expire after at most
three minutes, and disappear on release, disconnect or gateway restart.
Do not copy challenge key files into the storage directory. On Windows this
local channel publishes **challenges**, not ordinary certificate reloads: an
external scheduler can use `renew --no-reload` and then restart the gateway
under its normal supervisor to activate the installed site certificate.
DNS-01 and wildcard issuance are not supported.

To forward HTTP-01 to a different ACME agent instead of Fluxheim's token store:

```toml
[vhosts.acme_challenge]
enabled = true
upstream = "127.0.0.1:8090"
connect_timeout_secs = 5
read_timeout_secs = 10
send_timeout_secs = 10
```

That agent must actually serve the challenge path. This does not run the agent,
register an account, copy its certificate or reload Fluxheim for it. Prefer a
single challenge owner. See the option reference for multiple upstreams/TLS.

## Issuers And External Account Binding

The built-in names are `letsencrypt`, `letsencrypt-staging`, `actalis`,
`google-trust-services` and `google-trust-services-staging`. These are configured
directory mappings, not guarantees of current CA availability or eligibility.
Custom issuers require a unique name and HTTPS directory URL. Use a private
`ca_bundle_file` for the issuer's HTTPS API. Independently, set
`served_ca_bundle_file` for private or staging signing roots that the host
does not trust. Run `fluxheim-acme doctor` to check the signing roots locally.
The actual chain must still verify before installation. See the
[two-bundle example](certificate-renewal.md) before upgrading a private CA.

All ACME requests, including renewal information (ARI), must use the directory's
HTTPS host and effective port. A missing port means 443. Split-origin issuers
are not supported. Stored account credentials must name the exact directory URL;
use a different issuer name and register a separate account when switching
directories. An unavailable ARI lookup falls back to local renewal policy.
The terms URL is compared as metadata, not fetched.

Some issuers require External Account Binding (EAB). This binds a new ACME
account to credentials from that issuer. The [Actalis template](../../examples/acme-actalis.toml)
uses systemd credentials. Containers can instead mount two read-only secret
files and replace its EAB table with:

```toml
[tls.acme.issuers.eab]
key_id_file = "/fh-actalis-eab-kid"
hmac_key_file = "/fh-actalis-eab-hmac-key"
```

Environment and systemd-credential alternatives, constraints and defaults are
listed in the reference. Select exactly one source for each value. Never put
the HMAC secret into a command argument, checked-in TOML, diagnostic output or
this documentation. Protect secret parents as well as the files themselves.

Both EAB files (including systemd credential files) must be private to the
service: use mode `0400` or `0600` on Unix or a confidential ACL on Windows.
CA bundles may be public (`0644`). Both types require trusted owners and
ancestors, no symlinks and no untrusted write access. In containers, mount
the files directly as in the [Compose example](../../examples/podman-compose-acme.yml);
read-only mounts do not correct unsafe host permissions or an overlay-backed
parent directory.

Certificate readers and writers wait up to ten seconds for a contended file
lock. This limits lock contention, not the duration of a filesystem operation
already in progress. Issuer diagnostics are single-line and capped at 4096 bytes.

## Renewal, Holds And Reload

`fluxheim-acme status` shows the local plan and observed expiry, not a live CA
decision. Choose the policy under `[tls.acme.renewal]`:

| Goal | Settings | What happens |
| --- | --- | --- |
| Normal renewal (default) | `enabled = true`, no `renew_after` | Use the local schedule and issuer renewal information (ARI). |
| Delay routine renewals | Future `renew_after`, `hold_mode = "elective"` (default) | Missing certificates, a signing-root mismatch, entry into the emergency window, or a due issuer-advised renewal can override the date. |
| Freeze automatic issuance | Future `renew_after`, `hold_mode = "absolute"` | No unforced order or ARI lookup until the deadline. Explicit force still works. A missing certificate can stay missing. |
| Turn renewal off | `enabled = false` | No background or CLI renewal targets, even with force. Existing certificates stay installed. Re-enable explicitly; no date re-enables renewal. |

For example, to freeze automatic issuance until a maintenance window:

```toml
[tls.acme.renewal]
hold_mode = "absolute"
renew_after = 2027-01-01T02:00:00+02:00
```

Before midnight UTC on January 1 in this example, background and CLI due runs
skip even missing and expired certificates, without contacting the CA. Neither
issuer renewal information (ARI) nor the emergency window overrides the hold.
At the deadline normal scheduling resumes; it does not force a fresh certificate
to renew. Only an explicit forced renewal bypasses the hold. Choose the deadline
carefully: a held site can remain without a usable certificate.

To delay only routine work, change the example to `hold_mode = "elective"`.
If upgrading from a development build that treated every date as an absolute
freeze, set `hold_mode = "absolute"` explicitly to preserve that behavior.
To switch off both scheduled and forced renewals, use:

```toml
[tls.acme.renewal]
enabled = false
```

With renewal off, run `fluxheim-acme --config /etc/fluxheim/fluxheim.toml status`
to check the installed leaf certificate for every managed vhost. Add
`--vhost NAME` after `status` to check just one. This is a local read:
it does not create storage, read the private key, contact the CA or renew.
For example, `target: shop status=missing renewal=off not_after=missing`
means the vhost is managed but no certificate is installed.

With renewal off, the exit status is nonzero if a selected leaf is missing,
invalid, unreadable, not yet valid, expired, expires within seven days
(inclusive), or fails chain verification. All selected vhosts are reported
even when one fails. A parsed leaf reports its expiry as Unix seconds.
The check uses the configured signing roots, not a particular client's
trust store. It does not prove which certificate the live listener serves.

With renewal on or off, `status=trust-mismatch` exits nonzero. Check that
`served_ca_bundle_file` contains the intended signing roots. An unforced
repair is due on observation unless renewal is off or absolutely held.
Failures before submission use normal backoff, including during trust repair.
Check the [rotation procedure](certificate-renewal.md#retry-policy)
before manually requesting another order.

Other scheduling considerations:
- Both the routine lead time (`renew_before_secs`) and the seven-day emergency
  window are capped at one third of the installed leaf's validity period.
  A fresh 24-hour certificate therefore enters its emergency window with eight
  hours left, not immediately. Disabled-renewal inventory still warns at seven days.
- Background checks wake early for upcoming deadlines. A two-hour leaf with
  the default one-hour interval gets a check after one hour and again at
  80 minutes. External timers must be scheduled separately, more frequently
  than the shortest renewal window, leaving time for retries.
- A batch can renew through up to four issuers concurrently. Work for one
  issuer stays serial. After two consecutive failures to connect, the background
  worker gives the deferred sites priority next pass. A slow order alone does
  not defer other sites. After five minutes the background worker stops starting
  new orders for this pass. If time ran out with work left, it lets active
  orders finish and schedules another pass one second later.
- Ordinary failures, including local signing-root preflight and API TLS
  verification errors, affect only that vhost. The delay starts at
  `retry_initial_secs`, doubles after consecutive failures up to `retry_max_secs`,
  and resets on success. If the certificate is missing or in the emergency
  window, the cooldown is capped at one hour and shortened further for
  short-lived certificates. Expiry alone cannot shorten it below five minutes.
- Before finalization, Fluxheim saves the order reference and private key in
  protected storage. If the reply or download is lost, the next eligible
  attempt checks that same order. Only a CA status of `ready` permits
  finalization with the saved key. The background retry delay for a pending
  order is capped at five minutes. The reservation survives restarts for up
  to `retry_max_secs`. An invalid order is retired for normal retry.
  An order lookup returning HTTP 404 with a matching ACME problem also
  retires the reservation. A generic error page, conflicting status or
  failure downloading the certificate does not.
  See [pending order recovery](acme-recovery.md#pending-order-recovery)
  before replacing an account or changing the target.
- If an already issued chain fails trust verification, the batch skips the
  remaining sites on that issuer. The background worker pauses that issuer
  for `retry_max_secs`, even in the emergency window, to preserve CA quota.
  An absolute hold still takes precedence.
  CLI invocations share the pending order but not the background issuer pause.
  See the [retry example](certificate-renewal.md#retry-policy).
- Background and companion renewals install on disk before attempting activation.
  Set `reload_after_renewal = false` to leave the current listener unchanged.
  See the [reload migration](certificate-renewal.md#reload-migration) for older
  configurations and external Windows activation.

For a deliberate pause, stop the external timer/renewal invocation and use
`automation = "external"` to stop background scheduling. Leaving
`renewal.enabled = true` keeps targets available for intentional companion
operations. Setting it false removes renewal targets, including forced
renewals. Apply changes through the supported config/service lifecycle; editing
the TOML alone does not update a running process. Monitor expiry during any pause.

ARI is an advisory CA renewal window. The implementation uses bounded lookups
and a process-local cache, with expiry-based fallback and an emergency
window of at most seven days. It is separate from failed-issuance backoff. A fresh companion
process does not inherit a previous process's ARI cache.

For an external workflow on Unix:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml renew
fluxheim-acme --config /etc/fluxheim/fluxheim.toml status --vhost site.example.test
fluxheim-acme --config /etc/fluxheim/fluxheim.toml reload
```

`renew --vhost NAME` selects one target; `--force-renew` bypasses ordinary due
selection and can consume CA limits. `--no-reload` installs without requesting
the gateway's Unix certificate-reload socket. The legacy `fluxheim acme-renew`
also installs but does not request that socket. Installation and serving the
new certificate are distinct steps; verify the certificate on a new connection.

If the Unix reload socket is at its concurrency limit, the gateway closes
the excess connection and pauses acceptance for 100 ms. Retry the reload
after a short delay rather than issuing another certificate.

The companion's reload command requires Unix sockets and is unavailable on
Windows. For external Windows renewal use `--no-reload`, then the supported
server lifecycle to load the new pair. Background renewal uses the in-process
handle and is a different path. Do not infer socket support from Windows ACME
issuance support.

## Operations And Troubleshooting

A running renewal worker can still fail to renew or activate a certificate.
Have your monitoring system check each public TLS hostname independently of
the gateway. For example, run this Python 3 check hourly with a 30-second
job timeout and alert on nonzero status, timeout or a missing run:

```bash
python3 scripts/check_certificate_expiry.py site.example.test --days 14
```

Exit 0 means the listener presented a trusted certificate for that hostname
with more than 14 days left. Exit 1 means the leaf is within the warning
window, including the boundary. Exit 2 means the check failed, for example
because the certificate expired or verification failed. Use `--port 8443`
for a different port or `--ca-file /etc/fluxheim/internal-ca.pem` for a
private issuer. Behind a CDN this checks the CDN certificate; monitor the
origin separately from a network that resolves the hostname to the gateway.

| Symptom | Check |
| --- | --- |
| No targets | Global TLS/ACME, vhost TLS/ACME, concrete domains and renewal enabled |
| Agreement error | Exact issuer entry, reviewed terms URL, explicit acceptance |
| HTTP-01 failure | DNS, public port 80, container listen/publish addresses, correct vhost, external-forwarder precedence |
| TLS-ALPN-01 failure | Check TCP 443 reaches the active Rustls gateway on all advertised addresses. Run the companion's online doctor with the gateway's local storage and service identity. |
| Files renewed but old certificate served | Reload result, serving process storage, default-vhost/SNI routing; use a new TLS connection |
| EAB/ownership error | Secret source, service identity, mounts, symlinks and writable ancestors; do not solve by making keys public |
| Repeated renewal failures | Check CA limits, clock and credentials; allow for the background retry delay, or correct the external timer's cadence |

For issuer selection, registration, EAB and account incident limitations, see
[ACME accounts and issuers](acme-accounts.md). In particular, account deactivation
requires a confirmed issuer response. After an uncertain outcome, the pending
credentials remain protected; do not rerun deactivation to find out what happened.

Keep the persistent storage through upgrades; account credentials are not
disposable cache. Use the [recovery guide](acme-recovery.md) for backups, ambiguous transaction
recovery and revocation. `account-deactivate --issuer NAME --confirm` and
`revoke --vhost NAME --confirm` are destructive remote operations, not smoke
tests. `account-rollover` is exposed by the CLI but currently fails closed
because crash-safe key rollover is not implemented. Do not delete recovery
journals to force an ambiguous operation through.

The [coverage ledger](../reference/documentation-coverage.md#review-records-and-publication)
separates configuration tests, current-behavior reproductions and outstanding
real-CA/platform qualification. This guide is not a claim that all certificate
lifecycle failure cases have been freshly retested.
