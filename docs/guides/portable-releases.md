# Portable Releases

Fluxheim uses a shared portable archive contract for Linux, macOS and Windows.
Start with [installation and package selection](installation.md) if you are
choosing a download. Shared archive naming does not imply that every Linux
deployment integration has a native equivalent on macOS or Windows.

## Archive Contract

Each supported operating-system target uses the same public profile names:

| Archive profile | Cargo feature set |
| --- | --- |
| `full` | `profile-full` plus ACME and observability exporters |
| `wasm` | `profile-wasm` plus ACME and observability exporters |
| `cache` | `profile-cache-edge` plus ACME |
| `proxy` | `profile-proxy-edge` plus ACME |
| `load-balancer` | `profile-load-balancer-edge` plus ACME |
| `php` | `profile-web-server`, PHP-FPM, and ACME |
| `config-tester` | `profile-development,profile-wasm` |

The tester artifact's Cargo build profile is distinct from its runtime
`--profile` policy filter. See [CLI and tester documentation](command-line.md)
for examples and the target feature matrix; validate deployment
with the actual server artifact as well.

`full` intentionally remains Wasm-free. Select `wasm` when in-process policy
execution and its reviewed proxy-ABI and WASI capability surfaces are needed.

Every staged directory is emitted internally as both `.tar.gz` and `.zip` so
the archive builder can verify that both formats contain the same paths and
file payloads. Publication format is platform-specific: Linux publishes
`.tar.gz`, unsigned macOS CLI previews publish `.tar.gz`, and Windows will
publish `.zip` after its exact-tag native gate passes. Windows binaries retain their
`.exe` suffix. Archive names use normalized platform labels such as:

```text
fluxheim-VERSION-wasm-x86_64-linux.tar.gz
fluxheim-VERSION-wasm-aarch64-macos.tar.gz
fluxheim-VERSION-wasm-x86_64-windows.zip
```

Windows uses the same naming contract starting with `1.8.2`. Publish those
archives only after the native x86_64 runtime and exact-tag release-evidence
gates pass. Windows ARM64 is not a supported release target.

The shared matrix can be inspected without compiling:

```bash
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | sed -n '1p')"
scripts/build_release_assets.sh "$VERSION" --kind linux --plan
scripts/build_release_assets.sh "$VERSION" --kind macos --plan
scripts/build_release_assets.sh "$VERSION" --kind windows \
  --target x86_64-pc-windows-msvc --plan
scripts/validate_portable_release_plan.py
```

The POSIX and PowerShell asset builders consume the same native Python
release-plan module. Plan validation and Windows packaging therefore do not
require Git Bash or WSL.

Build on the operating system and architecture represented by the target:

```bash
scripts/build_release_assets.sh "$VERSION" --kind macos --profile wasm
```

Cross-compiling a Windows MSVC binary from Linux is not authoritative release
proof because it does not execute the Windows ACL, locking, shutdown, and live
runtime checks. The Windows release builder must run natively on x86_64 and
use `scripts/build_release_assets.ps1`. See
[Windows Release Builders](windows-release-builders.md). The same host-native
rule applies to Apple SDK and linker validation.

## Current Support Level

The `1.8.0` CI baseline compiled the portable static-site, reverse-proxy,
full, Wasm, and development profiles on native macOS and built representative
`full` and `wasm` archives. The `1.8.1` release gate runs on native Apple
Silicon, builds all seven public archive profiles for ARM64 macOS, and exercises
live static, proxy, downstream/upstream TLS, cache, admin, load-balancer, local
observability, and packaged Wasm behavior. Intel macOS is not a supported
release target and does not receive official archives.
External Prometheus and Jaeger collector integration remains in the Linux gate
because the macOS portable gate does not require a container runtime.

`1.8.0` did not publish Windows binaries. Release `1.8.2` implements
native owner/ACL trust checks for configuration and runtime paths, Windows-safe
static and cache file handling, all seven MSVC profile builds, and native live
static, downstream/upstream TLS, memory and persistent disk cache, proxy,
load-balancer, integrity-authenticated snapshot create/list/rollback and doctor
verification, admin, metrics, graceful-shutdown, external FastCGI, ACME
storage, and packaged-Wasm checks. Every packaged executable must also launch
and report the expected version. These checks preserve the existing trust
boundary instead of replacing it with permissive cross-platform fallbacks, and
must pass natively on x86_64 before Windows archives are published.

The normal native x86_64 CI gate now passes that complete matrix, including
crash-restart storage-bin recovery and execution of all seven generated ZIP
profiles. Exact-tag execution on a freshly provisioned disposable host with an
Administrator-controlled read-only Rust toolchain remains mandatory. Like the
Linux ARM and macOS release flows, that host reproduces the default release
binary in two clean target directories, builds each public archive once, and
emits checksums and native test evidence for aggregation.
Windows ARM64 is deferred until sustainable native build and test
infrastructure can provide the same evidence; no ARM64 Windows archive is
currently generated or supported.

Windows filesystem parity uses protected DACLs for newly created secret and
private state, rejects untrusted read access to credentials, and rejects
untrusted write or delete-child access throughout configured runtime paths.
Static response bodies are opened component-by-component relative to retained
directory handles with reparse processing disabled. Cache, snapshot, ACME,
logging, PHP spool, and configuration paths also fail closed when an ancestor
is writable by an untrusted principal. These controls deliberately trust the
Fluxheim service identity, `SYSTEM`, and local Administrators; do not run
untrusted workloads under the same Windows account or grant them Administrator
access. Use a dedicated service account and dedicated runtime directories when
the host runs mutually untrusted applications.

Live platform parity remains staged:

- `1.8.1` completes the defined unsigned native macOS runtime and archive
  smoke matrix while retaining explicit foreground and filesystem-policy
  limitations.
- `1.8.2` completes the defined unsigned native Windows x86_64 runtime and
  archive smoke matrix.
- `1.8.3` compares all published profiles and records intentional platform
  differences.

Linux-only deployment material can still be present inside an archive as
documentation, but it is not a native integration promise. In particular:

- systemd and RPM units are Linux deployment assets;
- the TCP admin listener is the portable Windows control plane; the local Unix
  operations socket is unavailable and must remain disabled;
- systemd activation and Unix certificate-reload sockets do not have Windows
  service replacements. The separate [native worker handoff](zero-downtime-upgrades.md#native-worker-handoff)
  uses a private local socket and Winsock duplication on Windows;
- managed PHP-FPM process supervision is Unix-only, while external TCP
  FastCGI remains the portable PHP path;
- launchd and Windows service integration are later platform milestones.

Any profile that cannot meet its advertised platform contract must be called
out explicitly before release rather than silently omitted.

## Unsigned Preview Policy

macOS and Windows archives are unsigned portable previews until Fluxheim has
company-backed publisher credentials. SHA-256 checksums prove downloaded-byte integrity against the
published release metadata; they do not establish a signed publisher identity.

The public macOS preview uses only `.tar.gz`. Fluxheim is a command-line server,
and the documented terminal download and extraction flow avoids presenting an
unsigned ZIP as a Finder installation experience. ZIP remains an internal
archive-equivalence check and is not attached to the GitHub release. This is a
temporary distribution policy, not a substitute for Developer ID signing and
notarization.

Install a runtime profile without embedding a release number in automation:

```bash
VERSION="REPLACE_WITH_RELEASE_VERSION"
PROFILE="full"
ARCHIVE="fluxheim-${VERSION}-${PROFILE}-aarch64-macos.tar.gz"
BASE_URL="https://github.com/valkyoth/fluxheim/releases/download/v${VERSION}"

curl -fLO "${BASE_URL}/${ARCHIVE}"
curl -fLO "${BASE_URL}/SHA256SUMS-aarch64-macos.txt"
grep "  ${ARCHIVE}$" SHA256SUMS-aarch64-macos.txt | shasum -a 256 -c -
tar -xzf "$ARCHIVE"

install -d "$HOME/.local/bin"
install -m 0755 "fluxheim-${VERSION}-${PROFILE}-aarch64-macos/fluxheim" \
  "$HOME/.local/bin/fluxheim"
install -m 0755 "fluxheim-${VERSION}-${PROFILE}-aarch64-macos/fluxheim-acme" \
  "$HOME/.local/bin/fluxheim-acme"
```

Ensure `$HOME/.local/bin` is on `PATH`. The `config-tester` profile contains
`fluxheim-config-tester` instead of the two runtime binaries. Administrators
may install into `/usr/local/bin` with appropriate privileges instead.

Use the terminal workflow above even if the archive was first downloaded in a
browser. Do not disable Gatekeeper globally. If Finder or another graphical
extractor produces a quarantined executable, download and extract it again with
the documented command-line workflow. Signed and notarized `.pkg`/`.dmg`
installation is a later platform milestone.

Operators are responsible for local Gatekeeper, SmartScreen, ACL, and
execution-policy decisions for these unsigned archives. Fluxheim will not
recommend disabling platform security globally. Apple Developer ID
signing/notarization, Windows Authenticode, MSI/MSIX, and Store delivery remain
separate later milestones.

## Wasm Container Modules

The dedicated Wasm container does not embed operator modules. Mount a private
host directory read-only:

```yaml
volumes:
  - /srv/infra/fluxheim/plugins:/etc/fluxheim/plugins:ro,Z
```

Set `wasm.plugin_roots = ["/etc/fluxheim/plugins"]` and use hash-pinned plugin
configuration. A writable log mount such as `/var/log/fluxheim` is unrelated
to plugin loading and must not be reused as a plugin directory.

The read-only flag applies inside the container only. For high-assurance
deployments, build a derivative image containing reviewed modules and
non-secret configuration, pin both the Fluxheim base and deployed derivative
by manifest digest, and treat plugin changes as image releases. See
[Wasm Extensibility](wasm-extensibility.md#container-plugin-trust-models) for
the threat model and example.
