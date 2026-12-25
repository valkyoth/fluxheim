# Fluxheim instant-acme patch

This directory is the crates.io `instant-acme 0.8.5` source published from
upstream Git commit `c8c16a211d01bee3586c2639da00dcd96e70dcd2`. The original
crate checksum is
`9f05ad37c421b962354c358d347d4a6130151df9407978372d3ad7f0c8f71a64`.

Fluxheim adds caller-key account bootstrap and recovery methods around the
existing private `create_inner` implementation. Account credential PKCS#8 bytes
are owned by `sanitization 2.1` `SecretVec`, and key JSON encoding/decoding uses
drop-cleared Base64 buffers. New P-256 account material is generated through a
zeroizing RustCrypto `SecretKey` and serialized through a zeroizing
`SecretDocument` before the selected Ring/AWS-LC-compatible provider imports it
as the active signing key. This downstream patch therefore raises the vendored
client's effective MSRV from 1.70 to 1.85. These APIs let Fluxheim durably journal
the account key before the issuer can activate it while preserving configured
contacts and EAB.

Account deactivation now requires HTTP 200 and an account object with status
`deactivated`. A separate signed POST-as-GET reads the existing account for
operator reconciliation. A directory URL accessor lets Fluxheim verify that
stored credentials still belong to the configured issuer before using them.
Neither operation creates an account or changes the client's TLS trust.

Directory and nonce request construction propagates invalid URI errors.
Retry-After dates and delays are capped at seven days with checked arithmetic.
Order lookup distinguishes a matching HTTP 404 and ACME 404 problem from
ambiguous failures so Fluxheim can retire a missing order safely.

The selected provider's active signing-key representation is opaque and does
not expose a verifiable memory-clearing operation. The patch protects transient
PKCS#8 copies but does not claim to zeroize Ring/AWS-LC-owned active key state,
which remains live for the ACME account operation. This is an accepted upstream
residual until the provider API offers an auditable zeroizing representation.

Remove this patch when an upstream release exposes an equivalent API. Before
updating it, compare every vendored file with the corresponding crates.io source
and retain a focused test proving key identity, contacts, and EAB behavior.
`scripts/validate-instant-acme-patch.sh` checks unchanged published files against
`UPSTREAM-SHA256SUMS`, checks the four intentionally modified files against
`FLUXHEIM-PATCHED-SHA256SUMS`, and verifies an aggregate patch-set digest in
`FLUXHEIM-PATCH-SHA256`. The validator also requires every bounded account API
marker and the protected credential-storage primitives, so neither unchanged
upstream code nor reviewed patched files can drift without an explicit policy
update.
