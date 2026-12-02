# TLS file trust qualification

The downstream and upstream readers use the same open-file trust checks and
bounded reads. These checks cover files Fluxheim opens, not changes to trust
already held by live connections or a TLS provider's native system root store.

- Linux: server library tests with Rustls and ACME (670 passed) and OpenSSL
  and ACME (663 passed). Each profile excludes the manual disk-capacity test.
- Linux and native macOS: both backends passed the TLS crate suite, including
  reload, client CA and CRL tests. Native macOS also passed the server's
  TLS-filtered Rustls and OpenSSL tests.
- Native Windows: Rustls TLS library, server TLS tests and configuration
  filesystem trust/ACL tests passed. Windows OpenSSL was not qualified here.
- Linux, each backend: seven downstream and eight upstream live guide cases.
  The reload case checks the served leaf over fresh, verified connections
  before a replacement, after rejection and after permission repair. The
  upstream cases cover mTLS, CA rejection, hostname rejection, distinct SNI
  and verification names, and preservation of HTTP Host.
- Rootless Podman: a non-root gateway served a verified HTTPS request with
  its certificate and `0400` private key mounted read-only.

To repeat the live checks locally, build `fluxheim` with `proxy`, `web`,
`acme-client` and the selected TLS backend. Run
`python3 scripts/smoke_tls_examples.py --backend rustls --check-reload` (or
`--backend openssl` for the OpenSSL binary), then
`python3 scripts/smoke_upstream_tls_examples.py`. The reload case uses the
Unix control socket and does not request a real certificate.

## Descriptor ACL follow-up

- On native macOS, the filesystem tests checked a private key with mode
  `0600` and an additional read grant, a directory with a write grant, and a
  deny-only ACL. The live reload test for each backend checked a fresh TLS
  handshake after ACL rejection and again after repair. The upstream mTLS
  tests checked CA and client-key ACL rejection before serving a valid request.
- On Linux, filesystem regressions checked masked grants, default directory
  ACLs, repaired paths, and refusal of an unqualified filesystem. The full
  locked workspace passed. A rootless kernel OverlayFS container served HTTPS
  using a private key mounted read-only.
- These are checks on the opened objects, not attestations of file history.
  Windows continues to use its separate handle/ACL implementation.

## Linux overlay boundary

The earlier container result did not qualify the backing layers. Protected
files and their directories may no longer reside on OverlayFS. An overlay
namespace root can lead directly to a separate qualified mount; it does not
qualify any overlay child. The container regression checks both trusted read
APIs against a mode-private overlay file, a qualified top-level tmpfs, and a
tmpfs hidden behind an overlay ancestor. It also checks that changing the
accepted file's mode to `0666` makes both readers reject it.

On rootless Podman the non-root gateway also served verified HTTPS from a
read-only mount with a `0400` key. The packaged ACME checks issued and served
certificates using HTTP-01 and TLS-ALPN-01. Both FIPS evidence images generated
their synthetic keys at runtime on a private anonymous volume and completed
their verified downstream-to-upstream TLS exchange.

Run `bash scripts/smoke_linux_overlay_acl.sh podman` (or `docker`) with a
kernel OverlayFS engine on Linux.
