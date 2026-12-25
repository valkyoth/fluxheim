# Certificate Renewal And Reload

For first setup, use the [ACME operator guide](acme.md) and
[complete option reference](../reference/acme-options.md). This page retains
the deeper lifecycle and recovery details; its historical implementation notes
are not a substitute for the current limitations listed in that guide.
For incident procedures and current crash/cleanup limitations, read
[ACME recovery](acme-recovery.md) before changing managed state.

Fluxheim supports both operator-owned certificates and ACME-managed
certificates. Manual certificates are configured with `cert_path` and `key_path`.
ACME certificates are configured per vhost and managed under `tls.acme.storage`.
Fluxheim derives managed certificate paths under
`<storage>/certificates/<safe-vhost-segment>/fullchain.pem` and
`<storage>/certificates/<safe-vhost-segment>/privkey.pem`; the segment is
sanitized and hash-suffixed by Fluxheim, not supplied by the operator.
For HTTP-01, Fluxheim also derives a local challenge store at
`<storage>/http-01/<safe-vhost-segment>/` and serves safe challenge token files
directly when `tls.acme.challenge = "http-01"`.
HTTP-01 requires port 80. For a Rustls gateway on port 443, see the
[TLS-ALPN-01 requirements](acme.md#challenge-selection). DNS-01 is not
supported. HTTP-01 tokens must be single URL-safe path segments, and
key-authorizations are bounded and checked for control bytes.
ACME account credentials are stored separately at
`<storage>/accounts/<safe-issuer-segment>/credentials.json`, again using a
Fluxheim-generated sanitized and hash-suffixed segment rather than a raw config
value.

Downstream TLS listeners are explicit in `server.tls_listen`. The runtime uses
the first global `[[tls.certificates]]` entry as the default certificate for
those listeners. If no global certificate is configured, `server.default_vhost`
may provide the fallback through either `[vhosts.tls.certificate]` or
`[vhosts.tls.acme]`. Other vhosts can override that certificate with their own
static or ACME-managed source; Fluxheim selects the matching certificate by SNI
during the downstream TLS handshake.

Managed ACME certificates may be absent during first issuance. Reloadable SNI
TLS backends, including the default rustls build, treat missing
Fluxheim-managed ACME certificate files as pending instead of refusing startup.
HTTP-01 challenge routes and the cleartext listener can still serve the issuer
validation request, while HTTPS handshakes for that pending SNI either use an
available fallback certificate or fail until the certificate files are issued.
After the background ACME worker installs the files, Fluxheim reloads the
downstream SNI certificate resolver so new handshakes can use them without a
process restart. Static certificate paths remain fail-closed: a missing
operator-owned certificate is still a configuration/runtime error.

## Storage Permissions

Fluxheim has a runtime storage checker for operator-owned certificates and ACME
storage directories.

Recommended Unix permissions:

- private keys: `0600`
- ACME storage directory: `0700`
- public certificate chains: normal read permissions are acceptable, for example
  `0644`

The checker reports missing certificate/key files, non-file certificate/key
paths, non-directory ACME storage paths, symlinked certificate/key/EAB/storage
paths including symlinked parent directories, group/world-readable private keys,
and group/world-accessible ACME storage directories. Config parsing stays
separate from filesystem checks so configuration can still be validated before
files are provisioned.

Run the gateway, doctor and renewal commands as the same service user. On Unix,
provision storage as that user with mode `0700` and account credentials with
mode `0600`. Use a path without symlinks, with ancestors owned by root or the
service user and not writable by group or others. Root no longer adopts a
different storage owner's identity. Running a command as root against another
user's storage is refused before creating locks or keys. For an existing mixed
installation, stop all writers, verify ownership and permissions offline and
correct them before restarting as the service user.

Root-run reconciliation pins the storage boundary and opens descendants
relative to it. Linux requires `openat2(2)` with `RESOLVE_BENEATH`,
`RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, and `RESOLVE_NO_XDEV`.
Other Unix platforms compare directory device identifiers.

The Linux bind-mount regression is deliberately marked ignored in ordinary
Rust test runs because it requires mount capability and an isolated mount
namespace. CI, the deep release gate, and `scripts/test_starter.py` execute
`scripts/smoke_acme_mount_boundary.sh`, which runs that exact ignored test in a
root-mapped user namespace and a private mount namespace. When a host prohibits
unprivileged user namespaces, including GitHub-hosted runners, the script uses
a digest-pinned disposable container with networking disabled, a read-only root
filesystem, all capabilities dropped except `SYS_ADMIN`, and
`no-new-privileges`. Docker's AppArmor profile is disabled for this one-shot
container because that profile denies `mount(2)` independently of capabilities;
Docker's seccomp profile and the other restrictions remain active. The script
never uses unrestricted `--privileged` access. A normal test inventory therefore
reports the Rust test as ignored rather than as a false pass. All smoke modes
also require Podman or Docker to run a separate ownership test with two UIDs
in a private tmpfs. Selecting the user-namespace mount backend does not skip it.

```bash
fluxheim --config path/to/fluxheim.toml --check-tls-storage
```

## Secret Handling

ACME issuers that require External Account Binding, such as Actalis and Google
Trust Services, need a key identifier and HMAC key. Fluxheim supports
environment variables and files for these values, but production deployments
should prefer file-backed secrets:

- systemd credentials mounted under `/run/credentials/<unit>/`
- Docker or Podman secrets mounted under `/run/secrets/`
- Kubernetes secret volumes

These mechanisms keep secrets out of static config files, process environment
listings, and container image metadata. They also fit Fluxheim's existing
storage checks because the application only needs to read ordinary files with
tight ownership and permissions.
At runtime, Fluxheim reads EAB secrets with a bounded file reader, trims only
surrounding whitespace, rejects empty or oversized values, opens files without
following final symlinks on Unix, and stores loaded key IDs, HMAC keys, account
JSON, and generated private keys in `sanitization` secret containers.

Example systemd service override:

```ini
[Service]
LoadCredential=actalis-eab-kid:/etc/fluxheim/secrets/actalis-eab-kid.cred
LoadCredential=actalis-eab-hmac-key:/etc/fluxheim/secrets/actalis-eab-hmac-key.cred
```

Matching Fluxheim config. Credential names resolve below
`$CREDENTIALS_DIRECTORY` when Fluxheim is launched by systemd, and below
`/run/secrets` for normal container-style secret mounts:

```toml
[[tls.acme.issuers]]
name = "actalis"
directory_url = "https://acme-api.actalis.com/acme/directory"
terms_of_service_agreed = true
terms_of_service_url = "https://replace-with-the-current-issuer-terms.example/"

[tls.acme.issuers.eab]
key_id_credential = "actalis-eab-kid"
hmac_key_credential = "actalis-eab-hmac-key"
```

Built-in issuer names:

- `letsencrypt`: `https://acme-v02.api.letsencrypt.org/directory`
- `letsencrypt-staging`: `https://acme-staging-v02.api.letsencrypt.org/directory`
- `actalis`: `https://acme-api.actalis.com/acme/directory`, EAB required
- `google-trust-services`: `https://dv.acme-v02.api.pki.goog/directory`, EAB required
- `google-trust-services-staging`: `https://dv.acme-v02.test-api.pki.goog/directory`, EAB required

Google Trust Services EAB credentials are environment-specific and single-use
for account registration. Fluxheim keeps separate production and staging
defaults:

- production: `FLUXHEIM_GTS_EAB_KID`, `FLUXHEIM_GTS_EAB_HMAC_KEY`
- staging: `FLUXHEIM_GTS_STAGING_EAB_KID`, `FLUXHEIM_GTS_STAGING_EAB_HMAC_KEY`

For containers, mount the same two values as secrets and point Fluxheim at the
mounted files:

```toml
[tls.acme.issuers.eab]
key_id_credential = "actalis-eab-kid"
hmac_key_credential = "actalis-eab-hmac-key"
```

Environment variables remain useful for local testing, but they should not be
the recommended production path for EAB secrets.

## Account Credentials

ACME account credentials contain account identity and private key material. They
are not kept in the TOML config. Fluxheim derives their storage path from the
issuer name and writes them below `tls.acme.storage`:

```text
<storage>/accounts/<safe-issuer-segment>/credentials.json
```

The credential file is bounded, parsed as JSON, written through a temporary
file, and installed with owner-only permissions on Unix. Unix directory trees
are created and reopened one component at a time through descriptor-relative
no-follow operations; account mutation locks and certificate read locks reuse
that traversal. The exact path segment is generated by Fluxheim, so issuer names
cannot create path traversal or hidden filesystem locations.

Initial account creation is a durable per-issuer transaction. Before contacting
the issuer, Fluxheim generates the account key and writes an owner-only,
bounded, no-follow pending record at
`<storage>/accounts/<safe-issuer-segment>/.credentials.bootstrap.pending`.
The record binds the key to the configured issuer-directory digest and is
synced with its directory while the account lifecycle lock remains held. A
concurrent process waits for that transaction rather than creating another
account. After a crash or ambiguous response, Fluxheim first asks the issuer for
an existing account with the same pending key. It creates an account with that
key, the configured contacts, and EAB only when the issuer explicitly reports
`accountDoesNotExist`. Credentials are synced before the pending record is
removed. Active credentials and a leftover matching pending record therefore
recover automatically; mismatched state fails closed.

Async account operations never perform a blocking lifecycle-lock wait on a
Tokio worker. Fluxheim attempts the filesystem lock nonblockingly on a blocking
worker, sleeps asynchronously between contended attempts, logs the first wait,
and returns a visible error after 10 seconds. Credential reads, bootstrap,
deactivation start, credential promotion, rollback, and completion follow this
boundary. This keeps a slow issuer from combining a held bootstrap lock with a
blocked single-thread runtime or an exhausted Tokio worker pool.

Crate consumers running inside Tokio should use
`load_account_credentials_async`, `store_account_credentials_async`, and
`remove_account_credentials_async`. Their synchronous counterparts are
intended for synchronous startup and maintenance code and may wait indefinitely
on the advisory lifecycle lock; each is marked with a Rustdoc `# Blocking`
contract. Both API families reject ordinary credential stores and removals while
a bootstrap or ambiguous deactivation journal exists, so recovery state cannot
be hidden by publishing a second active credential file.

Pending account-key buffers use `sanitization::SecretVec`. The pending file is
overwritten, synced, truncated, and unlinked after durable
credential promotion; storage devices and copy-on-write filesystems may retain
historical physical blocks, so filesystem encryption remains required for
at-rest confidentiality. The checked-in
`instant-acme 0.8.5` patch exposes only the existing internal account-creation
path with a caller-provided key; it does not change ACME signing or protocol
behavior. Patch provenance and removal criteria are recorded in
`vendor/instant-acme/PATCH.md`. Release validation independently pins unchanged
published upstream files, each intentionally patched file, and the aggregate
patch set without creating a predictable temporary path.

Certificate issuance and TLS-ALPN challenges use a signing adapter instead of
keeping another serialized private key in rcgen. P-256 generation uses a
drop-cleared PKCS#8 document. Fluxheim-owned key buffers use
`sanitization::SecretVec`; Ring's live key state does not provide a verifiable
wipe. Restrict core dumps and access to process memory.
Installation checks the requested DNS identities and the issuer names and
signatures of supplied chain links. This does not establish client trust in a
root or require the server to send a root certificate.

The pinned client also owns serialized account PKCS#8 bytes in
`sanitization::SecretVec` rather than a bare heap vector. Account creation,
recovery, credential JSON Base64 encoding, and Base64 decoding keep transient
key material behind drop-cleared containers. New P-256 keys are generated in a
zeroizing RustCrypto secret-key type and serialized into a zeroizing PKCS#8
document before Ring imports the active signing key. The active cryptographic
signing key remains inside Ring for the lifetime of the account, as required to
sign the nonce, account, order, authorization, and finalize requests in one ACME
operation. Ring's opaque `EcdsaKeyPair` does not expose a verifiable memory
clearing operation. Fluxheim records this as an accepted upstream residual and
does not claim that provider-owned active key state is zeroized. Constructing a
fresh key for each signature is not compatible with the account-bound ACME
identity. High-assurance deployments should retain the existing process,
core-dump, swap, and host-memory protections and revisit this boundary when the
selected provider exposes a zeroizing key representation.

New account creation is refused until the selected issuer records both
`terms_of_service_agreed = true` and the exact HTTPS
`terms_of_service_url` reviewed by the operator. Fluxheim never silently
accepts an issuer's current or future terms. Before creating an account or
reporting an online probe as healthy, Fluxheim parses the bounded ACME
directory, requires HTTPS `newNonce`, `newAccount`, and `newOrder` endpoints,
and requires the advertised `meta.termsOfService` value to match the configured
URL exactly. If a private ACME directory deliberately omits that metadata, the
operator may set `allow_unadvertised_terms_of_service = true`; this never
permits a mismatch and is valid only with explicit terms acceptance and an
HTTPS terms URL. Existing stored accounts remain loadable so an operator can
review a changed agreement deliberately.

The current ACME client fetches the directory again while creating an account
and does not expose a validation callback for that second response. Therefore,
an issuer changing its advertised terms between Fluxheim's validated probe and
the client's account request remains a narrow upstream API limitation. Fluxheim
does not weaken the explicit configured acceptance, and closing this residual
fully requires the client to create from the already validated directory
snapshot or expose its second response for comparison.

The issuer's HTTPS connection and the certificate served to visitors have
separate trust settings. Both default to platform roots. Each override replaces
only its own trust store with a no-follow PEM bundle of at most 1 MiB.
The API bundle (`ca_bundle_file`) also has a 128-certificate limit. The
signing bundle (`served_ca_bundle_file`) has no separate count limit. For example:

```toml
[[tls.acme.issuers]]
name = "internal-ca"
directory_url = "https://acme.internal.example/directory"
terms_of_service_agreed = true
terms_of_service_url = "https://acme.internal.example/terms/v2"
ca_bundle_file = "/etc/fluxheim/acme/internal-ca.pem"
served_ca_bundle_file = "/etc/fluxheim/acme/site-signing-roots.pem"
```

**Migration for private and staging CAs:** provision the signing roots from
an independent trusted source before renewing. Do not copy trust anchors from
an order response. `ca_bundle_file` alone never authorizes a served certificate.
Run `fluxheim-acme --config /etc/fluxheim/fluxheim.toml doctor` before rollout.
Both doctor and renewal check that the signing roots load before opening an
order. Doctor warns when a custom API bundle or built-in staging issuer relies
on system signing roots. A successful check cannot tell whether the CA will
actually issue under those roots. Avoid chains requiring ECDSA P-521 signature
verification; the ACME verifier built with ring does not support them.

Fluxheim checks the server-auth chain, validity and every requested DNS name
before replacing the active files. A leaf without intermediates is acceptable
only if verification succeeds against a configured anchor. A missing or
untrusted chain leaves the installed pair untouched. Clients still need to
trust the same signing authority. TLS-ALPN challenge certificates are temporary
proofs, not ordinary served identities.

When Fluxheim is built with `acme-client`, it can load stored credentials
or recoverably create a new issuer account through `instant-acme`.
EAB HMAC keys are treated as base64/base64url
encoded ACME MAC keys before they are passed to the issuer client. The same
feature implements the HTTP-01 order: publish the challenge, mark it ready,
finalize the CSR, retrieve and install the chain, and clean up owned files.
See [challenge cleanup](acme-recovery.md#challenge-cleanup) for cancellation
and restart behavior.

Production packages and container images ship the `fluxheim-acme` companion as
the preferred external renewal command. It uses the same ACME engine, storage
layout, issuer credentials, and vhost target planner as the integrated gateway,
but keeps renewal scheduling outside the traffic-serving process:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml targets
fluxheim-acme --config /etc/fluxheim/fluxheim.toml status
fluxheim-acme --config /etc/fluxheim/fluxheim.toml renew
fluxheim-acme --config /etc/fluxheim/fluxheim.toml doctor
fluxheim-acme --config /etc/fluxheim/fluxheim.toml doctor --online
```

By default `renew` observes the managed certificate files and attempts only
missing or due certificates. If nothing needs renewal, it exits successfully
with `acme attempted: 0` and a status message saying no certificates are due.
First issuance normally does not need `--force-renew`: missing certificate files
are due targets. An unreadable certificate pair is reported as failed and does
not trigger a CA order. A readable but invalid pair is eligible for replacement.
Before ordering, renewal also checks local transaction recovery and storage
writability; a failed check must be resolved locally before retrying.
The background worker rechecks unreadable files within the configured initial
retry delay or one hour, whichever is shorter, subject to the time taken by
the current pass. A readable pair that fails verification against successfully
loaded signing roots is reported as `trust-mismatch`. The planner retains its
actual expiry but schedules repair now. Neither an elective hold nor ARI
postpones the repair. An absolute hold or disabled renewal still prevents
automatic orders. A missing or unreadable trust bundle blocks issuance.
The command prints every target with `status=due`,
`status=skipped`, or `status=forced`, then reports per-target `renewed:` and
`failed:` lines. For HTTP-01 failures after challenge files are published, the
failure includes `published_http_01=` URLs so operators can test the exact
public challenge paths that the issuer should have reached. It exits non-zero
if any target failed, while still reporting successful renewals from the same
run.

Certificate issuance, installation on disk, and activation by the running
gateway are separate steps. After at least one successful installation,
`fluxheim-acme renew` requests reload when both the command's default reload
behavior and `tls.acme.renewal.reload_after_renewal` are enabled. It does not
silently skip an unreachable `server.process.certificate_reload_sock`: a reload
error makes the command fail even though new certificate files may already be
installed. Preserve those files and repair activation rather than forcing another
issuance just because the command returned an error.

`renew --no-reload` explicitly installs without requesting activation. The external
reload command requires a Unix socket and is not available on Windows; use the
supported service restart/activation procedure there. Check the certificate
actually served after activation. Use `reload` explicitly after manually
installing managed files:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml reload
```

The legacy integrated command is kept for manual compatibility, but new
automation should use `fluxheim-acme`:

```bash
fluxheim --config /etc/fluxheim/fluxheim.toml acme-renew
```

Use `--force-renew` only for deliberate emergency rotation or testing when you
really need to reissue certificates that are still valid; repeated forced
renewals can hit issuer rate limits:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml renew --force-renew
```

The legacy `fluxheim acme-renew --all` alias prints a deprecation warning; it is
not a `fluxheim-acme renew` flag and should not be used in new automation.

`doctor` checks target consistency, storage, account credentials, explicit
terms acceptance, system time, transaction recovery/locking, and
certificate/key pair presence. `--online` also probes each used issuer
directory through the bounded client, resolves every requested name, and exercises
HTTP-01 through a temporary challenge file. Reachability is measured from the machine running `doctor`; it
does not replace a CA-side validation test or external monitoring. Remote
lifecycle changes require explicit confirmation:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml account-rollover --issuer letsencrypt --confirm
fluxheim-acme --config /etc/fluxheim/fluxheim.toml revoke --vhost example.com --confirm
fluxheim-acme --config /etc/fluxheim/fluxheim.toml account-deactivate --issuer letsencrypt --confirm
```

Account key rollover currently fails before making a remote change. The ACME
client generates the replacement key internally, so Fluxheim cannot durably
journal that exact key before activation at the issuer; enabling rollover would
create an account-orphaning crash window. Deactivation first moves local
credentials into a locked pending state and requires an explicit deactivated
account object from the issuer before deleting them. An uncertain response,
timeout or interruption leaves credentials quarantined. To investigate without
repeating the mutation, see `account-reconcile` in the
[account guide](acme-accounts.md) and [incident workflow](acme-recovery.md).
`fluxheim-acme doctor` reports `account-rollover=unavailable` explicitly so
operators can see this capability limit before an incident.

See [revocation recovery](acme-recovery.md) for reason codes, refusal handling,
transaction reconciliation and retired-key removal.

The companion can revoke a managed certificate with renewal disabled. Do not
enable scheduling to perform incident response. Fluxheim quarantines the certificate and key under
the same mutation lock used by TLS readers, then reads and submits the exact
quarantined certificate while retaining that lock so concurrent renewal cannot
substitute another identity. A durable fixed-name journal records
prepared, pair-quarantined, remote-pending, and remote-confirmed phases with
validated transaction-derived filenames. A crash before remote contact restores
the complete pair; an ambiguous remote-pending outcome remains quarantined for
operator resolution; a confirmed outcome retains the certificate for
incident review but removes the retired key before replacement. The companion then
requests a live certificate reload and reports
`replacement_required=true`. If reload fails, stop or isolate the listener
until a replacement certificate is installed; do not continue serving the
revoked in-memory identity.
Disk quarantine alone does not remove an already loaded certificate. Ambiguous
remote failure also returns before requesting reload, and the external Windows
command cannot use the Unix reload socket. Preserve state and isolate the
listener rather than inferring CA or serving state from the command exit code.

Official RPM and container release assets include `acme-client` by default. If
you compile from source with a custom feature list, include it explicitly:

```bash
cargo build --release --locked --no-default-features --features profile-core,acme-client
```

## Initialize ACME

Packaged builds include an initializer for the global issuer setup. Even in
interactive mode it requires explicit terms acceptance and the issuer's reviewed
HTTPS terms URL. Choose one issuer, review its terms, and set `ACME_TERMS_URL`
to that URL before running the corresponding command:

```bash
sudo fluxheim acme-init actalis \
  --terms-of-service-url "${ACME_TERMS_URL:?Set the reviewed issuer terms URL}" \
  --accept-terms-of-service
# Alternatives, using the terms URL for the selected issuer:
sudo fluxheim acme-init letsencrypt \
  --terms-of-service-url "${ACME_TERMS_URL:?Set the reviewed issuer terms URL}" \
  --accept-terms-of-service
sudo fluxheim acme-init letsencrypt-staging \
  --terms-of-service-url "${ACME_TERMS_URL:?Set the reviewed issuer terms URL}" \
  --accept-terms-of-service
```

For Actalis, the command asks for the contact email, EAB key id, and EAB HMAC
key. The HMAC prompt is hidden. By default it writes:

- `/etc/fluxheim/conf.d/acme.toml`
- `/etc/fluxheim/secrets/actalis-eab-kid`
- `/etc/fluxheim/secrets/actalis-eab-hmac-key`
- `/etc/systemd/system/fluxheim.service.d/actalis-eab.conf`

It refuses to overwrite existing files unless `--force` is supplied. The default
Actalis drop-in is for the gateway only: configure the companion's credentials
as described below before starting its service. Initialization writes local
configuration and secret files; it does not issue a certificate. Ensure the main
configuration includes the generated fragment and add the vhost ACME settings.

Automation should pass secrets through files, not command-line values:

```bash
sudo fluxheim acme-init actalis \
  --email info@example.com \
  --terms-of-service-url "${ACME_TERMS_URL:?Set the reviewed issuer terms URL}" \
  --accept-terms-of-service \
  --kid-file /root/actalis-eab-kid \
  --hmac-key-file /root/actalis-eab-hmac-key \
  --non-interactive
```

After initialization and credential setup for both services, add
`[vhosts.tls.acme]` blocks to the vhosts that should receive managed certificates.
Prepare the shared state directory for the service user and confirm that the
gateway can serve HTTP-01 challenges before starting renewal. On a packaged
systemd installation:

```bash
sudo systemctl daemon-reload
sudo systemctl restart fluxheim
sudo systemctl start fluxheim-acme.service
sudo systemctl status fluxheim-acme.service --no-pager
```

## Packaged Actalis Credentials

RPM installs create `/etc/fluxheim/secrets` with root-only permissions and ship
an optional systemd drop-in example at:

```text
/usr/share/doc/fluxheim/systemd/actalis-eab.conf
```

To use Actalis EAB with systemd credentials:

```bash
sudo install -d -m 0700 -o root -g root /etc/fluxheim/secrets
sudo install -m 0600 -o root -g root actalis-eab-kid /etc/fluxheim/secrets/actalis-eab-kid
sudo install -m 0600 -o root -g root actalis-eab-hmac-key /etc/fluxheim/secrets/actalis-eab-hmac-key

sudo install -d /etc/systemd/system/fluxheim.service.d /etc/systemd/system/fluxheim-acme.service.d
sudo cp /usr/share/doc/fluxheim/systemd/actalis-eab.conf \
  /etc/systemd/system/fluxheim.service.d/actalis-eab.conf
sudo cp /usr/share/doc/fluxheim/systemd/actalis-eab-acme.conf \
  /etc/systemd/system/fluxheim-acme.service.d/actalis-eab.conf
sudo systemctl daemon-reload
sudo systemctl restart fluxheim
```

Each unit needs its own `LoadCredential` configuration. A manually invoked
`sudo fluxheim-acme` does not inherit the gateway's systemd credential directory.
Use the configured companion service, or an explicitly provisioned file-based
credential configuration for manual execution. Do not make root-only source
secrets world-readable to work around a missing service credential.

The following is an issuer fragment, not a complete ready-to-register policy.
Retain the reviewed `terms_of_service_url` and explicit acceptance in the full
issuer configuration. Credential names can be shared across both configured
units; containers must provide the corresponding files in their credential
directory (for example `/run/secrets`):

```toml
[[tls.acme.issuers]]
name = "actalis"
directory_url = "https://acme-api.actalis.com/acme/directory"

[tls.acme.issuers.eab]
key_id_credential = "actalis-eab-kid"
hmac_key_credential = "actalis-eab-hmac-key"
```

## Renewal Queue Planning

Fluxheim derives renewal targets from validated vhost ACME config. The planner
is implemented and produces queue items with:

- vhost name
- issuer name
- concrete certificate domains
- challenge type
- certificate expiration time
- next renewal time

The local planner caps both `renew_before_secs` and the seven-day emergency
window at one third of the leaf's lifetime. Each renewal pass runs up to four
issuer queues concurrently and serializes work within each queue. Set `renew_after` to
a TOML offset datetime such as `2027-01-01T00:00:00Z` to defer routine work.
The default elective hold permits missing, expired, untrusted and emergency-window
certificates to renew immediately; a due ARI recommendation can also override
the date. Use `hold_mode = "absolute"` for a timed freeze that skips ARI and
all unforced renewal, or `enabled = false` to turn renewal off, including
force. With renewal off, `status` still checks installed certificates and exits
nonzero if any selected leaf needs attention. See the
[policy table and status examples](acme.md#renewal-holds-and-reload).

When Fluxheim is built with `acme-client`, the runtime registers a background
renewal service when ACME-managed vhosts are configured and
`tls.acme.automation = "background"`. This is the default for simple
single-process installs. `tls.acme.renewal.check_interval_secs` sets the normal
cadence. The worker subtracts time spent on a pass and wakes earlier for due,
emergency or retry deadlines, including those of newly installed leaves. It
warns if the configured interval spans an observed leaf's entire lifetime.
Checks are at least one second apart. An in-progress pass, slow storage or
an unavailable issuer can still delay issuance. Monitor expiry independently.
External timers must run often enough for the shortest expected lifetime;
Fluxheim cannot wake an external scheduler.

After successful background renewal with `reload_after_renewal = true`, Fluxheim reloads the downstream SNI certificate
resolver or callback so new handshakes can use the freshly installed files
without restarting. If a TLS backend or listener shape cannot provide a reload
handle, Fluxheim logs that a restart or process reload is required.

Automatic activation does not depend on the renewal caller staying alive.
The installer records a generation in the [certificate transaction](acme-recovery.md#install-recovery).
Each gateway checks at startup, on local install notifications and every 30
seconds, even if no certificate is due. It records a generation as loaded in
memory only after a successful TLS reload. An unreadable generation marker
is retried on the next scan without hiding changes to other pairs.
The companion can request an immediate reload over the Unix socket without
waiting for the scan or requiring valid markers. Actual TLS reloads run one
at a time and still validate the certificate files. A later automatic scan
may repeat the reload to acknowledge a pending generation. A lost
reply does not mean activation failed: check a fresh connection with the
intended SNI. Install-only commands do not request automatic activation;
as with any certificate file change, a later listener-wide reload or restart
can load those files.

For `fluxheim-acme` crate users, the former `certificate_reload_generation`
reader now has two explicit entry points. After an install notification,
use `certificate_reload_generation_async(&paths).await?` in Tokio. The
installer releases its lock before notifying, but another writer may already
hold it. Reserve `certificate_reload_generation_blocking(&paths)?` for
synchronous code or a batch already running on a blocking worker, as in the
gateway. A notification can cover several installs, so check all managed pairs.

### Reload migration

Before upgrading to 1.9, delete `zero_downtime_reload` from the main TOML and
included files, whether its value was true or false. Older releases accepted
it but did not use it. The new parser rejects it. Use one setting instead:

```toml
[tls.acme.renewal]
reload_after_renewal = false # install on disk; activate during planned maintenance
```

Omit the setting (or set it to true) for live activation after renewal. With
false, the background worker does not change its active TLS handle and the
server does not create the Unix reload socket. Restart the service during your
chosen maintenance window. If you only want to stage a single renewal on Unix,
leave the setting true and use `fluxheim-acme renew --no-reload`, then
`fluxheim-acme reload` when ready. On Windows, background activation is
in-process; for external renewal use `renew --no-reload`, restart your
Fluxheim service, and check a new TLS connection. No flag restarts the process.

This reload happens inside the long-running Fluxheim process. The gateway also
owns a local Unix-domain certificate reload socket at
`server.process.certificate_reload_sock`, defaulting to:

```text
/run/fluxheim/fluxheim-cert-reload.sock
```

The socket accepts only the narrow `reload-certificates` operation and is
created with owner-only permissions by the running gateway. It is intended for
the same runtime user or container pod, not remote administration. The
long-running gateway caps concurrent reload-control requests, and each accepted
request still uses a short fixed read timeout. The
companion accepts a complete `ok` line (including its newline), without waiting
for EOF. It limits the response to 4096 bytes and the entire socket exchange
(connect, write and read) to 15 seconds. Timeout means activation was not
confirmed; verify the served leaf before retrying activation, not issuance.

Production packages include the `fluxheim-acme` companion binary while keeping
the integrated background worker for simple installs. In this model,
`fluxheim.service` stays focused on serving traffic and challenge files, while
the one-shot `fluxheim-acme.service` and scheduled `fluxheim-acme.timer` run
renewals as the Fluxheim runtime user. The companion command reuses the same
ACME engine and storage layout as the legacy `fluxheim acme-renew` command,
uses systemd credentials or container secrets for EAB material, and writes
certificates below the configured `tls.acme.storage`. When certificates are
renewed, it asks the running gateway to reload its certificate handles through
`server.process.certificate_reload_sock`. Set `tls.acme.automation =
"external"` in this mode so the webserver does not also run the background
renewal loop.

Preview targets without contacting the issuer:

```bash
sudo -u fluxheim fluxheim-acme --config /etc/fluxheim/fluxheim.toml targets
```

Check due/missing/valid state before issuing:

```bash
sudo -u fluxheim fluxheim-acme --config /etc/fluxheim/fluxheim.toml status
sudo -u fluxheim fluxheim-acme --config /etc/fluxheim/fluxheim.toml status --vhost example.com
```

Run renewal and request live certificate activation after successful issuance:

```bash
sudo -u fluxheim fluxheim-acme --config /etc/fluxheim/fluxheim.toml renew
sudo -u fluxheim fluxheim-acme --config /etc/fluxheim/fluxheim.toml renew --vhost example.com
```

Request only the live certificate-handle reload, for example after manually
installing files below `tls.acme.storage`:

```bash
sudo -u fluxheim fluxheim-acme --config /etc/fluxheim/fluxheim.toml reload
```

Enable the packaged timer after ACME config and credentials are installed:

```bash
sudo install -d /etc/systemd/system/fluxheim-acme.service.d
sudo cp /usr/share/doc/fluxheim/systemd/actalis-eab-acme.conf \
  /etc/systemd/system/fluxheim-acme.service.d/actalis-eab.conf
sudo systemctl daemon-reload
sudo systemctl enable --now fluxheim-acme.timer
sudo systemctl start fluxheim-acme.service
```

Do not make the webserver spawn a long-lived helper process; let the service
manager or container orchestrator supervise the companion.

## Container Renewal

Runtime images include both `/usr/local/bin/fluxheim` and
`/usr/local/bin/fluxheim-acme`. The companion can run inside the already running
gateway container with `podman exec`, or as a separate one-shot container. In
both cases it must see the same config, ACME storage and referenced secrets.
Commands that request certificate reload also need the gateway's private
socket directory (`/fh-run` in the examples below).

### Renewal And Server Validation

Starting with **1.9.0 (currently unreleased)**, `fluxheim acme-renew` and the
`fluxheim-acme` commands validate the certificate operation rather than all
server runtime prerequisites. A renewal container can read the unchanged
gateway configuration even when it contains managed PHP-FPM or enabled cache:
the renewal container does not need the PHP executable or compiled cache support.
This correction is not present in the released 1.8.3 images.

This does not bypass configuration parsing or certificate security checks.
Includes, vhost identities, TLS policy, issuer URLs, ACME storage and referenced
CA/secret paths are still checked. The ACME engine retains its protected secret
reads, challenge publication and certificate installation checks. Referenced
static TLS material must also remain accessible. Unknown fields and malformed
TOML still fail. Reload/control operations additionally validate the control
socket path before use; renew/revoke commands that request reload validate it
before certificate mutation.

For a one-shot renewal-only container, mount:

- The config file and its includes read-only, preserving their relative layout.
- The same ACME state directory as the gateway, read-write and owned by the
  service identity. HTTP-01 must remain reachable through the running gateway;
  the renewal process alone is not an HTTP challenge server.
- Any configured EAB files, credential directories and CA/TLS files at their
  configured paths. Keep secrets private to the service user, not world-readable.
- The private runtime directory only when requesting certificate reload.

PHP document roots, PHP-FPM executables, cache volumes and ordinary server log
directories are not required merely to renew. A full Wolfi image can therefore
renew for a PHP gateway without bundling PHP. `fluxheim-acme renew --no-reload`
installs certificates without activating them in the running server;
`fluxheim acme-renew` also does not send a reload request. Arrange certificate
reload separately or use the companion's default reload behavior.

Normal server startup, `--validate-config` and `--check-config` still require
the enabled features and runtime prerequisites. In particular, the packaged
PHP profile does **not** include cache, and the full Wolfi runtime does **not**
bundle PHP-FPM. A server reporting `cache module not compiled` needs a build
with cache support or an intentionally cache-disabled server configuration.
A missing managed PHP executable requires a PHP-capable image/configuration.
Do not weaken permissions or remove live PHP/cache settings just to make a
certificate-only command succeed.

### Sharing The Reload Socket

The gateway and companion must share `server.process.certificate_reload_sock`.
For the container commands and Compose examples below, override the packaged
default in the shared TOML:

```toml
[server.process]
certificate_reload_sock = "/fh-run/reload.sock"
```

Mount the directory directly at `/fh-run`. Mounting only `/run/fluxheim`
can leave its parent `/run` on the image's OverlayFS layer, which the
socket directory checks reject. Keep the host-side directory private to
the gateway service UID and mount it read-write into both containers:

```bash
install -d -m 0700 /srv/infra/fluxheim/run
```

If the gateway container is already running, the simplest operational commands
are:

```bash
podman exec fluxheim_gateway \
  /usr/local/bin/fluxheim-acme \
  --config /fh-control/fluxheim.toml \
  targets

podman exec fluxheim_gateway \
  /usr/local/bin/fluxheim-acme \
  --config /fh-control/fluxheim.toml \
  status

podman exec fluxheim_gateway \
  /usr/local/bin/fluxheim-acme \
  --config /fh-control/fluxheim.toml \
  renew
```

`podman exec` naturally shares the gateway container filesystem, secrets, and
reload socket. It is useful for manual checks, but scheduled renewals are often
cleaner as a one-shot companion container. For the 1.9.0 workflow below, set
`FLUXHEIM_RENEWAL_IMAGE` to a tested image containing this correction (prefer
an immutable digest); do not assume a currently published `latest` image has it.
On SELinux hosts, use shared `:z` labeling for mounts shared by the gateway and
companion. Private `:Z` relabeling can deny access to the already running
gateway. Prepare ownership once for their common service UID; do not recursively
chown live state as part of each renewal.

For the mounts below, set `tls.acme.storage` to `"/fh-state/acme"` in the
shared configuration. Point the issuer's EAB `key_id_file` at
`/fh-actalis-eab-kid` and its `hmac_key_file` at `/fh-actalis-eab-hmac-key`. These are container
paths: the existing host state and secret files do not move. Update any
explicit certificate/key paths into the same state tree as well. The
[trusted mount layout](tls.md#replace-server-certificates-safely) matters
on overlay-root runtimes.

```bash
podman run --rm --ulimit core=0:0 \
  --name fluxheim_acme_due \
  --network gateway_net \
  --entrypoint /usr/local/bin/fluxheim-acme \
  -v /srv/infra/fluxheim/config:/fh-control:ro,z \
  -v /srv/infra/fluxheim/run:/fh-run:z \
  -v /srv/infra/fluxheim/state:/fh-state:z \
  -v /srv/infra/fluxheim/secrets/actalis-eab-kid:/fh-actalis-eab-kid:ro,z \
  -v /srv/infra/fluxheim/secrets/actalis-eab-hmac-key:/fh-actalis-eab-hmac-key:ro,z \
  "${FLUXHEIM_RENEWAL_IMAGE:?Set a tested renewal image}" \
  --config /fh-control/fluxheim.toml \
  renew
```

Use `status` before `renew` when testing a new mount layout:

```bash
podman run --rm --ulimit core=0:0 \
  --network gateway_net \
  --entrypoint /usr/local/bin/fluxheim-acme \
  -v /srv/infra/fluxheim/config:/fh-control:ro,z \
  -v /srv/infra/fluxheim/state:/fh-state:z \
  -v /srv/infra/fluxheim/secrets/actalis-eab-kid:/fh-actalis-eab-kid:ro,z \
  -v /srv/infra/fluxheim/secrets/actalis-eab-hmac-key:/fh-actalis-eab-hmac-key:ro,z \
  "${FLUXHEIM_RENEWAL_IMAGE:?Set a tested renewal image}" \
  --config /fh-control/fluxheim.toml \
  status
```

Both the gateway and companion handle secrets. Current Linux executables mark
themselves non-dumpable before loading config. Keep core-file limits at zero too;
container limits alone do not disable a host's piped collector. Review the
[memory-dump policy](../../SECURITY.md#fatal-termination-and-memory-dumps)
for older binaries and other platforms.

For Compose, use the same state, configuration, secrets and reload-socket mounts;
the companion does not need the gateway's cache or PHP application mounts.
Set `FLUXHEIM_GATEWAY_IMAGE` to the tested profile required by the server and
`FLUXHEIM_RENEWAL_IMAGE` to a tested image with the operation-scoped renewal
behavior described above. These can be different profiles. Prefer immutable
digests and do not assume `latest` includes an unreleased correction.

This fragment uses Compose's default shared network. Add any site roots and
server-specific volumes required by your gateway configuration. The complete
[example](../../examples/podman-compose-acme.yml) uses an existing `gateway_net`
network instead. The `renewal` profile keeps the one-shot command out of a normal
`compose up`. `depends_on` provides startup ordering, not challenge readiness:
check the gateway and public HTTP-01 reachability before invoking renewal.

```yaml
services:
  fluxheim:
    ulimits:
      core:
        soft: 0
        hard: 0
    image: "${FLUXHEIM_GATEWAY_IMAGE:?Set a tested gateway image}"
    command: ["--config", "/fh-control/fluxheim.toml"]
    ports:
      - "80:8080"
      - "443:8443"
    volumes:
      - /srv/infra/fluxheim/config:/fh-control:ro,z
      - /srv/infra/fluxheim/run:/fh-run:z
      - /srv/infra/fluxheim/state:/fh-state:z
      - /srv/infra/fluxheim/secrets/actalis-eab-kid:/fh-actalis-eab-kid:ro,z
      - /srv/infra/fluxheim/secrets/actalis-eab-hmac-key:/fh-actalis-eab-hmac-key:ro,z

  fluxheim-acme:
    ulimits:
      core:
        soft: 0
        hard: 0
    image: "${FLUXHEIM_RENEWAL_IMAGE:?Set a tested renewal image}"
    profiles: ["renewal"]
    restart: "no"
    entrypoint: ["/usr/local/bin/fluxheim-acme"]
    command: ["--config", "/fh-control/fluxheim.toml", "renew"]
    depends_on:
      - fluxheim
    volumes:
      - /srv/infra/fluxheim/config:/fh-control:ro,z
      - /srv/infra/fluxheim/run:/fh-run:z
      - /srv/infra/fluxheim/state:/fh-state:z
      - /srv/infra/fluxheim/secrets/actalis-eab-kid:/fh-actalis-eab-kid:ro,z
      - /srv/infra/fluxheim/secrets/actalis-eab-hmac-key:/fh-actalis-eab-hmac-key:ro,z
```

Run it on demand with:

```bash
podman compose -f examples/podman-compose-acme.yml --profile renewal run --rm --no-deps fluxheim-acme
```

The command assumes the gateway is already running and ready. If you saved the
fragment elsewhere, substitute its filename. A one-shot container is not a timer.
The complete example allows 45 seconds for gateway shutdown; increase that
budget when using an additional grace period or slower teardown, as described
in [service lifecycle](service-lifecycle.md#readiness-and-replacement).
For scheduled container renewals, use a host systemd timer, Kubernetes CronJob,
or the platform scheduler to start the one-shot companion. Keep
`tls.acme.automation = "external"` so the gateway does not also run the
background renewal loop.

## Runtime Crate Candidates

This heading is retained for older links; runtime selection is no longer an
operator choice. The `acme-client` feature uses the vendored `instant-acme`
integration. Its upstream base and deliberate local changes are recorded in
[the patch inventory](../../vendor/instant-acme/PATCH.md). The deployed dependency
graph is defined by the manifests and lockfile, not a candidate list in this
guide. Another ACME client cannot be selected through TOML.

## FIPS/ISO-Required Deployments

Managed Fluxheim ACME is intentionally outside the strict FIPS/ISO-required
runtime boundary. A config with `[tls.fips] required = true` or
`[tls.iso19790] required = true` rejects `[tls.acme] enabled = true` because
ACME account key generation, JWS account signing, External Account Binding
HMAC, outbound ACME HTTPS transport, and TLS-ALPN challenge certificate
generation are not fully routed through the selected validated provider.

For regulated deployments, use local static certificate files in
`[vhosts.tls.certificate]` and renew them with an external process that has its
own evidence package. If that external process is ACME-based, keep the ACME
client version, host FIPS/ISO mode, key-generation policy, CA/audit evidence,
and renewal logs with the deployment evidence. Certificate key algorithms,
sizes and chains must satisfy your assessed deployment policy; this guide does
not qualify a particular profile. See the [FIPS deployment guide](fips.md).

The Fluxheim ACME storage path hashing uses SHA-256 and does not use MD5 for
local account or certificate directory labels, but that is not enough to make
managed ACME part of the approved cryptographic boundary. Treat `fluxheim-acme`
as a normal automation tool unless and until managed ACME has provider-routed
signing, key generation, EAB, and outbound TLS evidence.

## Retry Policy

For background automation, configure how often to check and the minimum time
to wait before retrying a failed vhost:

```toml
[tls.acme.renewal]
check_interval_secs = 60
retry_initial_secs = 300
retry_max_secs = 3600
```

In this example, ordinary consecutive failures wait at least 5, 10, 20, 40 and then
60 minutes outside the emergency window. A successful renewal clears that
vhost's streak. Each issuer returns to the back of the queue after an attempt.
Two consecutive failures to connect defer that issuer's remaining targets
for this pass only. Deferred targets do not count as attempts. The background
worker tries the longest-deferred eligible targets first on the next pass.
The worker allows five minutes to start orders per pass, then finishes any
in progress. Work deferred by that budget brings the next pass forward to
one second after completion. An issuer outage alone does not trigger this.
Order polling, response and preparation deadlines do not defer other sites.
Failed issuance does not replace the installed certificate.

An unreadable or invalid signing bundle at preflight and a rejected HTTPS
certificate on the CA API use the ordinary per-site delay. In the example
above, the first retry is eligible after five minutes. These errors do not
pause other sites using the same issuer.

If you change signing roots, run `fluxheim-acme status` with the same config
and storage as the gateway. A mismatch returns a nonzero exit code even if
the certificate has months left. For a planned migration, include both
trusted roots during the transition when appropriate. For a mistaken change,
correct the bundle: the next observation rechecks it without needing a restart.
If a repair fails before submission, normal backoff and the emergency
adjustments below apply, just as for an ordinary renewal. A failed
replacement does not remove the installed pair. Verify the served chain after
activation; local status is not a live handshake.

Before submitting a CSR, Fluxheim saves the order reference and a deadline
in `.issuance.json` and the matching private key in `.issuance.key` beside
the managed pair. Treat the whole directory and its backups as private key
material. Do not copy, edit or remove individual files to force a retry.

If the finalization reply or download is lost, the next eligible attempt
asks the CA for the same order using the original account. If the CA reports
`ready`, Fluxheim rebuilds the CSR with the saved private key and submits it
to that order. This also covers a stop before the original submission.
Pending and processing orders wait for the CA; valid orders are downloaded.
An invalid order releases the reservation and returns to ordinary backoff.
Retrieval backs off with a five-minute ceiling, and installation still checks
the key, names and current signing roots. Background and CLI renewals,
including forced renewals, share this reservation on the same storage.

Successful publication clears the reservation. A failed connection before
the first submission or a definite refusal such as `badCSR` releases it for
ordinary retry. On resumed finalization, only a definitive key, CSR or
identifier rejection releases it early. A timeout or `orderNotReady` can
mean an earlier request succeeded, so Fluxheim checks that same order again.
Otherwise a new order is allowed only after `retry_max_secs` from
reservation (one hour in this example, 24 hours by default). This deadline
uses the system clock and survives restarts. A deadline farther ahead than
the configured maximum is shortened on disk when read. A changed target
can start a different order immediately; see
[pending order recovery](acme-recovery.md#pending-order-recovery) for the
consequences of changing the issuer, domain set or account.

If Fluxheim cannot verify the chain **after issuance**, the CA may already
have counted the order against its quota. The batch skips the remaining
orders for that configured issuer. The background worker pauses that issuer
for `retry_max_secs` from the rejection, even in an emergency. For example,
if three sites use the same incorrect signing bundle, the first rejection
prevents the other two from wasting orders. Other issuers continue normally.
Check the signing roots and chain before retrying manually. A manual retry
does not lift the issuer pause.

The worker's in-memory backoff runs from completion of the failed attempt, using monotonic time
without jitter. The worker checks eligibility at the start of a tick.
An elapsed delay permits a due check, not an immediate order. If renewal is
no longer due or is on hold, the worker resumes its normal check schedule.
When a manual installation supplies a missing certificate or changes its
expiry, the next observation clears the site's old failure streak.

For ordinary per-site failures, if the certificate is missing, expired or
in the emergency window, the cooldown is at most one hour from the last
failure. For an unexpired leaf in that window the worker can shorten the wait
to one third of the remaining validity, but never below five minutes through
this adjustment. Shorter configured delays still apply.
The worker checks expiry on
each tick, so entering the emergency window shortens an existing cooldown too.
An absolute hold still prevents issuance until the hold ends.
CA renewal advice (ARI) has a separate cache; an unsuccessful advice lookup is
not itself a failed issuance.

Both retry values must be positive when renewal is enabled, with
`retry_initial_secs <= retry_max_secs <= 604800` (seven days). If an older
configuration set a higher maximum while these knobs were inactive, lower it
before upgrading. Replacing the worker clears ordinary failure streaks
and issuer pauses, not pending orders. There is no durable CA-wide rate limit.
A graceful stop waits for
the current tick and does not schedule another. External timers and one-shot
commands do not consult in-memory delays; space those invocations independently.

## Atomic Install

Renewed certificates must be installed atomically:

1. Write certificate and key to temporary files in the ACME storage directory.
2. Validate that the certificate parses, matches the private key, and covers the
   configured domains.
3. Flush files and directory metadata where the platform supports it.
4. Rename temporary files into place.
5. Keep the previous certificate available until the new one is active.

The installer validates the chain, current leaf validity, server-auth usage,
exact requested DNS SAN set, and certificate/private-key match before touching
active files. It uses a per-target advisory lock, random transaction names, a
durable phase journal, backups, and crash recovery. Rustls and OpenSSL readers
take a shared lease while loading the pair, so reload cannot combine files from
different transactions. Failed issuance or installation preserves the previous
pair when recovery completes before publication is committed. A failure after
publication may instead leave the new pair installed while cleanup reports an
error. **Current limitation:** recovery can itself be interrupted after consuming a
backup without recording that progress; its next attempt then fails on the
missing backup. Do not assume recovery is restart-idempotent. The recovery guide
describes the current phase behavior and when operator intervention is needed.
A secondary recovery/cleanup failure is logged without replacing the primary
error; inspect state rather than equating any error with an unchanged pair.

The renewal worker uses ACME Renewal Information (ARI) when the issuer supports
RFC 9773. Fluxheim selects a stable certificate-derived point inside the
suggested window to avoid synchronized renewals. Unsupported, malformed,
failed, or timed-out ARI requests fall back to the configured renewal window.
ARI planning uses four concurrent lookups, a 10-second deadline per target, and
a 30-second planning budget, executes due renewals progressively, and caches
successful or unsupported responses until a bounded `Retry-After` deadline.
Cache entries are namespaced by issuer directory plus certificate identifier.
Refresh deadlines use checked arithmetic, and a poisoned advisory-cache lock
causes cached decisions to be discarded and rebuilt instead of terminating the
process.
ARI can never postpone renewal inside the emergency window, and windows extending beyond `notAfter` are rejected. The cache is
process-local: external timer invocations retain the concurrency and time
budgets but do not retain `Retry-After` state between processes. Persisting ARI
state would require authenticated, crash-safe storage and is intentionally not
implemented as an unauthenticated cache file.

## No-Downtime Reload

Runtime state should be immutable snapshots behind an atomic pointer. Existing
requests keep their current snapshot. New requests use the latest snapshot after
reload. Fluxheim's proxy routing state already uses this model for vhost,
upstream, cache, and static web policy snapshots. This model applies to:

- vhost routing
- upstream pools
- cache policies
- certificate lookup maps

Listener changes are process-level changes and should use Fluxheim's supervised
zero-downtime process replacement path rather than in-place mutation.

## Reload Classification

Fluxheim classifies a config change before applying it:

- `Noop`: old and new config are identical.
- `Snapshot`: safe for in-place snapshot swap.
- `ProcessUpgrade`: requires supervised zero-downtime process replacement.

Operators can check the impact of a planned config change:

```bash
fluxheim --reload-from /etc/fluxheim/current.toml --config /etc/fluxheim/next.toml
```

Durable config history and rollback commands are documented in
[Config Snapshots And Rollback](config-snapshots.md).

Snapshot reload is intended for routing, cache policy, static web policy, and
certificate lookup changes that do not alter listeners or startup-owned
background services.

The classifier uses an explicit snapshot-safe allowlist. Any changed field that
has not been assigned snapshot ownership fails closed as `ProcessUpgrade`; new
schema fields cannot silently inherit snapshot-safe behavior.

Process upgrade is required when:

- listener addresses change
- listener trust, PROXY protocol, or request limits change
- downstream TLS mode changes
- downstream client authentication or compliance mode changes
- the configured TLS backend changes
- stream or UDP service definitions change
- global ACME settings or managed vhost ACME identity, issuer, or domain targets change
- managed PHP-FPM pools or their process/supervision settings change
- cache-purger, tracing, admin, metrics, or Wasm services change
- load-balancer background service registration/ownership changes

This keeps the hot-reload path conservative until Fluxheim has explicit runtime
ownership for adding and removing background services after startup.
