# ACME Storage, Recovery And Incident Operations

Use [ACME setup](acme.md) for first deployment and the
[option reference](../reference/acme-options.md) for configuration. This guide
explains what to preserve, what the recovery code can do, and when to stop for
operator investigation. A command failure does not necessarily mean that the
CA or the local filesystem remained unchanged.

## Know The Three States

Keep these separate when diagnosing a certificate incident:

1. **CA state:** whether an account/order/certificate was created, deactivated
   or revoked remotely. Losing a response does not undo a request.
2. **Disk state:** the managed certificate/key pair, account credentials,
   temporary challenges, backups and transaction journals.
3. **Serving state:** certificate objects already loaded by the gateway. Changing
   files does not remove those objects from memory or terminate existing TLS
   connections. Verify activation using a new connection with the intended SNI.

`status` is a local renewal report, not a CA revocation lookup or a test of the
certificate served publicly. `doctor` can change disk state through recovery;
it is not a forensic read-only command.

## Before Upgrading

Stop certificate writers and check the storage layout before running recovery.
On Unix, keep managed private keys owned by the service with mode `0600`;
group-readable keys such as `0640` fail confidential-file checks. Do not
grant group access to solve a renewal permission error.

If an old install journal sits alongside a revocation journal or retired
files, confirm the active certificate's status with the issuer before
restarting. Recovery refuses overlapping journals and a previous pair that
disappeared during publication. Isolate that listener and preserve evidence;
never restore a potentially revoked key just to clear the error. Empty or
damaged legacy pending account records also need issuer reconciliation.

Use a service manager to restart and monitor the gateway. Release builds
abort on panic; callback isolation in unwind builds cannot restart an aborted
process. Verify challenge readiness and the served certificate after restart.

### Managed Name Migration

Fluxheim 1.9 uses all 64 hexadecimal digits of SHA-256 instead of the first
16. **Migrate before starting the new binaries.** A gateway can treat a
certificate at the old path as missing. Account and certificate writers
refuse to start a second lifecycle beside the old directory.

1. Stop the gateway, companion, timers and any other writers. Back up the
   complete protected storage tree. Use the same configuration names during
   the upgrade. Finish or reconcile any live challenges first.
2. Match each directory under `accounts/` to the exact issuer name, and
   each under `certificates/` and `http-01/` to the exact owning vhost name.
   For a shared certificate use the original owner's name, not a DNS alias.
   Check the account and certificate inventory against your configuration
   and backups. The old suffix alone is not proof of ownership.
3. Keep the existing readable prefix. Replace only the final 16 hex digits
   with the full lowercase SHA-256 of the original name (UTF-8, case
   preserved, no newline). For example, to print the suffixes for `abc`:

   ```sh
   python3 -c 'import hashlib,sys; h=hashlib.sha256(sys.argv[1].encode()).hexdigest(); print(h[:16], h)' abc
   ```

   Rename `abc-ba7816bf8f01cfea` to
   `abc-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.
   Rename each whole directory in place as the service owner, preserving
   permissions, hidden files, pending keys and journals. Do not copy just
   the PEM files, create symlinks or merge directories. Stop if the old
   suffix differs, the destination exists, or ownership is uncertain.
4. Upgrade gateway and companion together. Check local certificate status
   and the chain actually served for each SNI before restarting timers.
   Do not roll back to an old writer against the renamed storage.

**If both certificate directories exist**, Fluxheim refuses renewal and
revocation for that certificate, even for a compromised key and even if the
old directory is empty. Check for leftover short names after every rollback
or backup restore.

Stop all writers and inspect both directories for private keys, pending
orders and transaction journals, including hidden files. Confirm which
certificate you intend to revoke or renew. If the new directory holds the
correct state, move the old directory intact to a private location outside
the ACME storage tree, preserving its permissions. Do not merge the
directories or delete the old one until you have confirmed nothing in it
is still needed.

New writes bind persistent directories to the configured name in
`.fluxheim-name`. Preserve this file with the directory. A mismatched
binding is an error; investigate the mapping instead of deleting the file.

## Preserve Persistent State

`tls.acme.storage` contains both long-lived secrets and temporary material:

| Location under storage | Purpose | Handling |
| --- | --- | --- |
| `accounts/<issuer-segment>/credentials.json` | Account identity and private key | Private persistent secret; retain across upgrades |
| `accounts/<issuer-segment>/.credentials.bootstrap.pending` | Recoverable registration key and issuer binding | Do not delete to force a new registration |
| `accounts/<issuer-segment>/.credentials.deactivation.pending` | Quarantined credentials during deactivation | Ambiguous state requires investigation |
| `certificates/<vhost-segment>/fullchain.pem` and `privkey.pem` | Installed site certificate/key | Treat as one coherent pair |
| `.issuance.json` and `.issuance.key` in a certificate directory | Pending order, new-order deadline and matching private key | Preserve together with the original account. Protect the pending key like the installed key. |
| `.install.transaction` and `.revocation.transaction` in a certificate directory | Install/revocation phase records | Preserve with their referenced files; never hand-edit phases |
| `.reload-generation` in a certificate directory | Latest automatic activation request, a random transaction ID | Preserve with the pair. Its presence does not prove a listener loaded it. |
| `.fullchain.pem.previous`, `.privkey.pem.previous`, `.revoked-<transaction>-...` files | Recovery/incident material | Not arbitrary cache; private-key material remains sensitive |
| `http-01/<vhost-segment>/` | HTTP-01 token responses | Temporary, but deletion can invalidate an active order |
| `.alpn/s` | Private local publication socket | One gateway owns this endpoint. Restart starts with no challenge identities. |

Segments are generated and hash-suffixed by Fluxheim. Do not construct them by
concatenating an untrusted domain or rename them after changing a vhost/issuer
name. Use the paths reported by the installed tooling and preserve their layout.

For backups, first stop renewal writers and other certificate/account mutations.
Stop or isolate the gateway too if you cannot establish that the whole state is
quiescent. Back up the complete protected state, configuration and required EAB
sources with restrictive permissions and encrypted storage. A copy made halfway
through a two-file transaction is not automatically a consistent backup.

Do not back up only `fullchain.pem`, mix a private key from another generation,
or restore old credentials after a confirmed account deactivation. Filesystem
backup does not reverse a CA-side mutation. Keep backup access restricted just
like live access; deleting files is not guaranteed physical erasure on SSD/COW
storage. Restore drills belong on isolated state, not the serving directory.

## Pause Before Recovery

For a deployment controlled by an external scheduler, stop that timer/job and
ensure the gateway uses:

```toml
[tls.acme]
# Keep storage, contact and issuer configuration unchanged.
automation = "external"
```

Replace the field in the existing table. Apply the change through the supported
service lifecycle; merely editing a file does not change the running process.
A future `renew_after` with `hold_mode = "absolute"` holds unforced issuance,
not explicit forced renewals. The default elective hold permits emergency or CA-directed renewal and repair of a signing-root mismatch. Monitor expiry
while paused. The companion's incident-target gate currently also rejects
`renewal.enabled = false`, so disabling that flag is not equivalent
to pausing just the scheduler. Do not turn it back on under an active background
worker simply to make an incident command accept the target.

Before a recovery attempt, preserve a restricted backup, the error and the
affected target/issuer names. Do not include account JSON, private keys or EAB
values in a support report. Run tooling as the same service identity with the
same protected mounts/configuration, rather than making state world-readable.

## Pending Order Recovery

After an interruption, normally keep the same storage, issuer, account and
domain set. During the [reservation interval](certificate-renewal.md#retry-policy)
the next eligible renewal checks the existing order with the CA. If the CA
still reports `ready`, Fluxheim finalizes that order with its original key.
If the chain was rejected, check the signing roots before retrying.

Changing the configured issuer name, directory URL or domain set retires
the old reservation and its key on the next attempt. Reordering the same
names does not. This does **not** cancel the order at the CA. Avoid switching
back and forth: each new order can consume quota.

If you replaced the account at the same issuer, or the pending order record
is damaged, stop renewal writers and check the order with the CA first.
If you accept losing the ability to retrieve that certificate, run:

```sh
fluxheim-acme --config /etc/fluxheim/fluxheim.toml discard-pending-order --vhost example --confirm
```

Use the configured vhost name. This local command removes only pending order
state and its key. It refuses to interrupt an active order. It does not remove
the installed pair, resolve a revocation or contact the CA. Resume normal
renewal afterwards. If cleanup fails, correct storage permissions or layout
before retrying; do not replace the key by hand.

## Install Recovery

The 180-second renewal deadline ends when the issuer returns the certificate.
Fluxheim then waits for the installation result and challenge cleanup, even
if they take the total time past 180 seconds. A successful install still
counts toward reload when challenge cleanup fails. Allow for storage latency
when setting supervisor timeouts. If you interrupt the process, check both
the on-disk pair and the certificate served by the listener before retrying.

Fluxheim validates issued material before publication: parsing, current leaf
validity, server-auth use, requested DNS names and private-key match. Installation
uses temporary files, backups, a journal and a per-target lock. This is a
transactional two-file operation, not one filesystem rename covering both files.
Cooperating TLS readers take a shared lock when loading the pair; the journal
supports recovery after an interrupted writer.

| Install journal phase | Current recovery action |
| --- | --- |
| `prepared` | Active files have not entered publication; remove transaction temporary/backup material |
| `publishing` | Restore the old files where they existed; remove newly introduced active slots otherwise |
| `published` | Keep the install-only pair, remove any earlier automatic activation request and finish cleanup |
| `published-reload` | Verify the committed pair, restore its activation generation and finish cleanup |
| `rolled-back` | Verify the restored pair and finish cleanup, even if one backup has already been removed |

Recovery runs before another install and through `doctor` for managed targets, even with scheduling off:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml doctor
fluxheim-acme --config /etc/fluxheim/fluxheim.toml status --vhost site.example.test
```

If recovery stops after restoring only the certificate, run `doctor` again.
Recovery retains both backups until the restored pair is durable. New journals
fingerprint both files and refuse recovery when their recorded identities do
not match. Older journals have no fingerprints and still require each indicated
backup during rollback. If an older recovery already consumed a required
backup, keep the listener isolated and preserve the directory for repair.
Do not delete a journal or substitute an unrelated certificate or key.

An install can also publish the new pair and then report a cleanup error.
Therefore “command failed” does not universally mean “old files are still
active.” Inspect the phase and coherent pair, then the served identity. If disk
state is incomplete/ambiguous, keep the affected listener isolated until repaired.

## Challenge Cleanup

**When a renewal stops:** managed HTTP-01 tokens are served only while their
publisher holds an operating-system lock. A cancelled renewal, timeout or dead
companion releases that lock. A new lookup no longer serves its token, even if
the file is still on disk. The native TLS-ALPN listener never reads staged
challenge files: its in-memory publication ends when the owner disconnects.
Use a private filesystem shared by gateway and companion that supports
cross-process file locking and atomic directory rename.

**What gets removed:** each HTTP vhost or TLS challenge domain has a private
`.fluxheim-order` directory. Cancellation hands deletion to a bounded worker;
gateway startup and the next order retry cleanup for configured targets. A live
order is never swept. Independent files are processed even if one removal fails.
A changed file, unexpected link or unknown file is left out of service under
`retired` for inspection. The same slot cannot publish again until it is clear.
Do not delete lock files to force a renewal or recursively clean live storage.

**When cleanup fails:** an installed certificate still follows your configured
activation policy. The companion distinguishes installation from pending
challenge cleanup and returns nonzero. Check the served leaf before reissuing.
Stop writers before inspecting the affected slot; repair permissions or move
the unexpected file to protected storage, then restart or retry. If you remove
a vhost or domain, its directories are no longer visited at startup.

**Upgrading an external companion:** finish or stop old orders first. Upgrade
the gateway before enabling the new companion. Older gateways do not know the
managed layout. Flat challenge files from older versions or manual provisioning
remain readable and are never swept: inspect any leftovers offline. No
configuration migration is needed for a gateway that renews its own certificates.

## Revocation

Before downgrading, finish or reconcile pending revocations with the current
binary. Older versions cannot read the newer `.revocation.transaction`
format and will stop recovery. Do not delete the journal to force a downgrade.

Revocation tells the issuer to invalidate the installed certificate. It is not
renewal and does not automatically create a replacement. Only run this command
after choosing the affected identity and planning traffic isolation/replacement:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml revoke --vhost site.example.test --confirm
```

The engine quarantines the pair under the certificate mutation lock, reads the
quarantined certificate and journals the remote-operation phase:

| Revocation phase | Recovery behavior |
| --- | --- |
| `prepared` / `pair-quarantined` | Remote contact has not started; restore the pair |
| `remote-pending` | Remote outcome may be ambiguous; retain quarantine and fail closed on disk |
| `remote-confirmed` | Keep the certificate, remove the private key, then permit replacement issuance |

Leave renewal disabled during incident response. The companion can revoke a
managed target without enabling issuance or scheduling a replacement. A vhost
with ACME disabled is not a managed target.

After successful remote revocation, the companion requests the Unix reload
socket. On failure or an ambiguous remote result, do not assume the running
server stopped presenting the old in-memory certificate. Stop/isolate the
listener and investigate. The external Windows path cannot use that Unix socket;
do not interpret a command's reload error as proof that remote revocation did
not happen. Never blindly repeat a destructive command just because it failed.

Revocation requires the existing account for the configured issuer directory.
Use `--reason key-compromise` for a compromised key. Other supported reasons
are `superseded`, `affiliation-changed` and `cessation-of-operation`.
An already-revoked response confirms revocation. A definite refusal normally
restores the pair; a key-compromise request that reaches the pending phase
keeps it quarantined instead. Timeouts and unclear responses are not refusals.

For a **compromised key**, leave traffic isolated. Check for a second
certificate: a pending renewal key was stored beside the installed key and
may also have been exposed. Fluxheim retires the pending key and preserves
its order metadata as `.revocation-order-<transaction>.json` in the same
private directory. Keep this file restricted, even after the revocation
journal is gone. It is an incident record, not a resumable order.

Check the order with the issuer using its trusted account interface. Review
the CA's issuance history and, for public names, Certificate Transparency
logs for unexpected certificates, even if there is no local record. Revoke
any other affected certificates separately. Revoking the installed
certificate does not revoke a certificate issued for the pending key.

Fix connectivity or the CA
configuration, then retry the same quarantined certificate using the 32 hex
characters from the error's `transaction=` field or the matching
`.revoked-<transaction>-fullchain.pem` filename:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml revoke --vhost site.example.test --reason key-compromise --transaction "$TX" --confirm
```

This sends a new revocation request, not an account lookup or a replacement
order. It requires the matching transaction. If an interruption left part of
a recorded compromise in the active slots, retry completes quarantine before
loading the account. It refuses to guess between conflicting copies.
It never restores the pair, even on a definite refusal. New key-compromise
journals also reject local restoration. Older journals may not record the
reason; do not restore them if compromise is suspected. An issuer response of
`alreadyRevoked` counts as confirmation. Check activation separately.

If you cannot recover a usable account and must replace a compromised key
before the issuer confirms revocation, you can explicitly retire it locally:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml abandon-compromised --vhost site.example.test --transaction "$TX" --confirm
```

This is irreversible. It applies only to a recorded key compromise. It removes
the managed key, keeps the public certificate and archives the transaction as
`.revocation-unconfirmed-<transaction>.json` in the certificate directory.
It allows a replacement but **does not revoke the certificate**, contact the CA,
or change the certificate in a running listener. The original transaction can
no longer be retried through Fluxheim. Follow up with the issuer separately.
Keep traffic isolated until you verify the new key and certificate on the listener.

For `remote-pending`, keep the listener isolated. **Independently verify the
certificate's status with the issuer** before recording the result locally.
Take the 32 hexadecimal characters from the matching
`.revoked-<transaction>-fullchain.pem` filename. For example, after confirmation
of revocation, with `TX` set to that transaction:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml revoke-reconcile --vhost site.example.test --transaction "$TX" --outcome revoked --confirm
```

This permits replacement. Only use `--outcome not-revoked` to restore a pair
confirmed valid and safe to use. Never restore a compromised key. Reconciliation
does not query the CA, repeat revocation or reload the listener. If the outcome
is unknown, leave the journal intact unless intentionally retiring a compromised
key as described above. Verify the replacement on the listener
before resuming traffic.

For **all revocation reasons**, confirmation removes the retired private key
and retains the public certificate. Normal rotation also retires the previous
key once rollback is no longer needed. Overwriting is best effort. A warning
indicates an overwrite failure or additional hard links: Fluxheim removes
only its own name and never overwrites a shared file. Review backup copies
separately. If removal itself fails, recovery retries before replacement.
Use encrypted storage, including for backups and snapshots.

For a retired key left by an **older version**, verify the matching transaction
and confirmed revocation before removing that key with:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml purge-revoked-key --vhost site.example.test --transaction "$TX" --confirm
```

This unlinks the key, not the certificate. It does not erase backups, snapshots
or physical media. Keep all retained material private.

## Account Lifecycle

Credential removal renames the secret to a reserved temporary name under
the issuer lock before overwriting it. Interrupted cleanup is retried on
later account access. This temporary file is not a pending registration
or a pending deactivation and must not be restored as active credentials.

Registration records a pending key before remote creation. A retry can recover
the same key/account rather than silently creating another identity. A matching
pending record left beside active credentials can be reconciled; mismatched
issuer/key state fails closed. Do not manually copy credentials between issuer
directories to bypass that check.

`account-rollover --issuer NAME --confirm` currently fails before remote mutation
because safe pre-journaling of the replacement account key is unavailable.
It is not a working rotation command despite being listed in CLI help.

Account deactivation is destructive and requires explicit confirmation:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml account-deactivate --issuer letsencrypt --confirm
```

Credentials are quarantined before sending the request. A confirmed deactivation
removes them. After an uncertain response or interruption, ordinary loading is
blocked until the pending transaction is resolved. A separate local cleanup
error after remote confirmation does not mean the account is active.

Pause automation and preserve a private backup before any account incident
operation. Establish account status through the issuer's authenticated support
or account-management channel. Do not retry blindly, remove pending records or
copy a backup into active use just because the command failed. Deactivating an
account is not a substitute for certificate revocation. See
[accounts and issuers](acme-accounts.md#account-incident-commands) for the
`account-reconcile` command and what to do if the CA refuses the status read.
Only after independent issuer confirmation of deactivation, use
`account-confirm-deactivated --issuer letsencrypt --confirm` to remove pending
credentials without another CA request. A 401 response is not confirmation.

## Verify Recovery Separately From Activation

After a verified repair, check storage and local target status, load the pair
through the supported server lifecycle, and inspect a new HTTPS connection from
outside the deployment. On Unix the companion reload command is:

```bash
fluxheim-acme --config /etc/fluxheim/fluxheim.toml reload
```

The Unix client requires a complete acknowledgement within 4096 bytes and a
15-second socket exchange. A timeout means activation is unknown, not that
an earlier install or revocation did not happen. Inspect the leaf from a new
TLS connection before retrying. See the [reload migration](certificate-renewal.md#reload-migration)
for install-only configurations and Windows activation.

Record the target, public certificate fingerprint/expiry, CA-side outcome,
recovery result and independently observed serving result. Keep secrets out of
that record. The [coverage ledger](../reference/documentation-coverage.md)
states which failure paths have local tests and which still need real-CA/native
qualification; none of the documented defects is fixed merely by this guide.
