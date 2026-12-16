# Release Runbook

This is the maintainer procedure for publishing a Fluxheim release. It is the
step-by-step operational companion to the broader release checklist.

Use a clean checkout of the intended release branch: `1.8.x` for 1.8
maintenance releases, or `main` for its next minor release. Never tag the
development branch as a maintenance release. Update the clean checkout before
deriving release variables, then reuse them through the commands below:

```bash
RELEASE_BRANCH="$(git branch --show-current)"
test -n "${RELEASE_BRANCH}"
git status --short --branch
test -z "$(git status --porcelain)"
git pull --ff-only origin "${RELEASE_BRANCH}"
RELEASE_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')"
TAG="v${RELEASE_VERSION}"
TITLE="Fluxheim ${RELEASE_VERSION}"
RELEASE_NOTES="release-notes/RELEASE_NOTES_${RELEASE_VERSION}.md"
TARGET="$(rustc -vV | sed -n 's/^host: //p')"
```

Prepare version changes before this final qualification procedure: use
`scripts/bump_version.py` with the intended version for mechanical package and
RPM fields, then update the human-facing release text. The metadata validator
checks their consistency; do not change the version of an already tested
candidate during tagging.

## 1. Preflight

Confirm you are on the release commit and the worktree is clean:

```bash
git status --short --branch
test "$(git branch --show-current)" = "${RELEASE_BRANCH}"
test -z "$(git status --porcelain)"
```

Run the local release checks that match the release scope:

```bash
cargo fmt --all --check
cargo test --locked
cargo clippy --locked -- -D warnings
cargo audit
scripts/generate-sbom.sh
scripts/reproducible_build_check.sh
scripts/validate-release-metadata.sh
scripts/validate-owasp-top10-2025.sh check
scripts/podman_smoke.sh
scripts/smoke_load_balancer_container.sh
FLUXHEIM_CONTAINER_VARIANTS="debian alpine" scripts/podman_smoke_variants.sh
```

For humans doing focused local evidence collection, use the test starter to
discover and run the available live smokes without memorizing every script name:

```bash
scripts/test_starter.py --list
scripts/test_starter.py --category load-balancer
scripts/test_starter.py --run privacy
scripts/test_starter.py --run images
scripts/test_starter.py --run wasm
```

For PHP-FPM releases, also run:

```bash
scripts/smoke_wordpress_php_fpm.sh both
scripts/smoke_wordpress_proxy_tls.sh
scripts/smoke_fluxheim_php_images.sh
```

When collecting release evidence on a host that cannot build every FIPS
backend, use the per-backend evidence skips and attach the missing backend
evidence from its supported builder. For example, rolling distro compilers may
be too new for `aws-lc-fips-sys`, so rustls/AWS-LC FIPS evidence can be
collected in the Bookworm container documented in
[Release Checklist](release-checklist.md):

```bash
scripts/release_evidence.sh "${RELEASE_VERSION}" --skip-fips-rustls
```

For stable or release-candidate builds, prefer the stable gate:

```bash
scripts/stable_release_gate.sh release
```

In `release` mode this stable gate is intentionally tag-blocking for container
images: it runs the root image smoke plus representative Debian and Alpine
variant image smokes before a tag should be pushed. Use
`FLUXHEIM_GATE_IMAGE_VARIANTS="debian alpine wolfi suse-micro"` when the release
needs full local variant evidence. Use `FLUXHEIM_SKIP_IMAGE_GATE=1` only when
equivalent image evidence has already been collected on another builder.
Set `FLUXHEIM_GATE_LOAD_BALANCER_CONTAINER=1`, or use
`scripts/stable_release_deep_gate.sh release`, to also build and run the
focused load-balancer image against two local origins before tagging.
The deep gate also enables the smoke dependency image check, OpenBao cache
encryption, database health checks, WordPress, Wasm sandbox execution, PHP
image matrix, RPM build, privacy mode, framing, and fuzz-target compile checks by
default. The observability smoke starts disposable Prometheus and Jaeger
containers unless external URLs are configured; Prometheus scrape and OTLP
metrics ingestion are required in that self-contained mode, while Jaeger trace
ingestion remains opt-in through `FLUXHEIM_JAEGER_REQUIRE_TRACE=1` until native
span export is implemented.
Disable an individual deep gate only when equivalent evidence has already been
captured on another builder.

For the `1.3` and later lines this stable gate includes the proxy cache and
local observability smoke suites, plus compile and packaged-config checks for
the published image profiles. That keeps cache, Prometheus/OpenTelemetry
basics, and focused image feature wiring covered by the same command used for
release evidence.

If `cargo audit` reports a known upstream advisory that cannot be fixed in this
repository yet, record it explicitly in the release notes with the package,
advisory ID, impact, and removal condition.

## 2. Commit The Release Prep

Commit any release-note, README, packaging, or metadata changes:

```bash
git add.
git commit -S -m "Prepare Fluxheim ${RELEASE_VERSION} release"
git push origin "${RELEASE_BRANCH}"
```

If Git reports `nothing to commit`, continue from the current `HEAD`.

Record the commit:

```bash
git rev-parse HEAD
```

Wait for the exact commit's GitHub CI and security checks, plus the required
pentest/retest and native-platform evidence. A green run for another branch or
an earlier runtime revision is not release approval. Documentation-only final
edits may reference the preceding identical-runtime candidate's native test
evidence, but the final commit still needs its own CI run before tagging.

### Development And Full CI Qualification

Ordinary pushes and pull requests run the locked workspace tests on Linux,
macOS and Windows. Linux also runs formatting, Clippy, RustSec, cargo-deny,
feature-specific regression tests (including the OpenSSL transport contracts)
and selected live security and API checks. Collector and ACME container checks
continue in parallel. GitHub-managed CodeQL is separate from Rust CI: Windows
packaging is not part of code scanning.

The full gate additionally runs the portable and specialized feature matrices,
the complete example-config and localhost smoke suites, extended Windows and
macOS deployment tests, and optimized builds. It builds and tests the native
archives, generates the SBOM and checks reproducibility. It runs when:

- A version tag is pushed.
- Rust CI is started manually (always a full run).
- The change includes Cargo manifests/lockfiles, build scripts, Rust toolchain,
  Cargo configuration, packaging/container definitions or release/archive tools.
- The comparison history is missing or cannot be inspected safely.

The exact path policy is in `scripts/ci_qualification.py`. Changes to that policy,
the Rust CI workflow or the shared archive generator force full qualification
too. A runtime-source change alone does not force archive qualification. Native
tests still run; deferred jobs/steps are explicitly skipped, not passed.

Run a full checkpoint after a substantial group of related corrections and
**require one for the final candidate before tagging**. In Actions, select
**Rust CI -> Run workflow** on the candidate branch, or run:

```bash
gh workflow run ci.yml --ref main
```

Use the actual maintenance branch instead of `main` when appropriate. Check the
run's full commit SHA against the candidate; do not accept an older successful
run or a newer branch tip by accident. Require successful Linux/macOS/Windows
archive steps and their `native-archives-*` evidence, the optimized core matrix,
SBOM and reproducibility checks, not merely an overall green development run.
Verify that the [Kestrel application checks](../evidence/aspnet-core.md) passed
on the same SHA on Linux, macOS Apple Silicon and Windows x64. These run only
in full CI. The separate Linux Podman example cannot substitute for a native run.
The automatic full run on the signed tag must also pass before publication.
Native ARM64 Linux and other release-specific gates remain required separately.

When changing Linux service packaging or shutdown behavior, run the real
stop-budget checks on a builder with a running user systemd instance:

```bash
cargo build --locked --bin fluxheim
python3 scripts/test_service_lifecycle.py
python3 scripts/smoke_systemd_shutdown.py
```

Record the observed timing and result of all four transient units. The short
negative control must time out, and neither of the configured drain timeouts
may cause an external kill. Do not exercise this on the installed service.

## 3. Create And Push The Signed Tag

Create a signed tag:

```bash
git tag -s "${TAG}" -m "${TITLE}"
git tag -v "${TAG}"
git push origin "${TAG}"
```

Record the `Good "git" signature...` line from `git tag -v`.

Pushing the tag starts the container image workflow.

## 4. Build The Binary Release Assets

Build Linux runtime and config-tester release assets with the helper script.
It names artifacts by normalized platform label instead of raw Rust target
triple:

| Rust target | Artifact label |
| --- | --- |
| `x86_64-unknown-linux-gnu` | `x86_64-linux` |
| `aarch64-unknown-linux-gnu` | `aarch64-linux` |
| `aarch64-apple-darwin` | `aarch64-macos` |
| `x86_64-pc-windows-msvc` | `x86_64-windows` |

Build the current Linux host target:

```bash
scripts/build_release_assets.sh "${RELEASE_VERSION}" --kind linux
```

Build Linux ARM64 on an ARM64 Linux builder or configured cross-builder:

```bash
rustup target add aarch64-unknown-linux-gnu
scripts/build_release_assets.sh "${RELEASE_VERSION}" --kind linux --target aarch64-unknown-linux-gnu
```

This produces, for each Linux target, the
full/wasm/cache/proxy/load-balancer/php runtime archives and the config-tester
archive. Every staged directory is emitted as both `.tar.gz` and `.zip`; the
two formats contain the same files:

```text
fluxheim-${RELEASE_VERSION}-full-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-wasm-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-cache-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-proxy-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-load-balancer-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-php-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-config-tester-x86_64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-full-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-wasm-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-cache-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-proxy-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-load-balancer-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-php-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-config-tester-aarch64-linux.tar.gz
fluxheim-${RELEASE_VERSION}-full-x86_64-linux.zip
fluxheim-${RELEASE_VERSION}-wasm-x86_64-linux.zip
#...matching.zip files for every profile and architecture above
```

Build and live-test only the packaged Wasm profile during development:

```bash
scripts/smoke_wasm_release_asset.sh
```

The smoke extracts the release archive and runs the F5 iRules-style,
OpenResty-style, HAProxy Lua/SPOE-style, and VCL-like policy examples through
that exact packaged binary.

Validate the common operating-system archive plan without compiling:

```bash
scripts/validate_portable_release_plan.py
```

Build the seven portable profiles on a matching supported host. Native CI
builds every public archive profile on Apple Silicon. Intel macOS is not a
supported release target. Windows archives additionally require
native x86_64 builder evidence; do not publish them when that gate is
incomplete:

```bash
scripts/build_release_assets.sh "${RELEASE_VERSION}" --kind macos
sh scripts/smoke_macos_native_parity.sh
```

Run `scripts/run_windows_release_builder.ps1` on the prepared native x86_64
host. The exact-tag Linux aggregator can invoke it over OpenSSH. Windows ARM64
is deferred and must not be published. See
[Windows Release Builders](windows-release-builders.md).

The official Windows builder must be a fresh disposable host with the
Administrator-provisioned read-only Rust toolchain. Run
`scripts/release_helper.sh` from the Linux release machine and provide the
Linux ARM and Windows hosts and SSH keys when prompted. The helper invokes the
exact-tag Windows build, verifies its seven ZIP checksums and evidence, builds
macOS over SSH or imports its evidence, and creates the complete Markdown
checksum report used for the GitHub release.

Build the macOS set first with `scripts/release_helper_macos.sh`, then transfer
its output directory to the Linux release machine. Set
`FLUXHEIM_MACOS_ASSET_DIR` to that directory or enter it when prompted. The
Linux helper accepts the Rust and Fluxheim versions as positional arguments:

```bash
scripts/release_helper.sh 1.100.0 1.9.0
```

Alternatively, set `FLUXHEIM_MACOS_HOST` to an SSH alias such as
`macosbuilder` (or enter it at the prompt). Keep `release_helper_macos.sh`
beside `release_helper.sh`. The coordinator copies that helper to a unique
directory on the Mac, checks the same signed tag and exact commit, runs native
parity and packaged Wasm tests, builds all seven profiles, and downloads the
archives and evidence automatically. The final Markdown report is unchanged.
Remote macOS artifacts remain under `~/.fhr/job.*/` for recovery.

macOS connections use `~/.ssh/config`, including the alias's user and key.
Use `FLUXHEIM_MACOS_SSH_CONFIG` to select another SSH config. This is separate
from the Linux/Windows `FLUXHEIM_RELEASE_SSH_CONFIG` setting. Configure the
trusted `gpg.ssh.allowedSignersFile` on the Mac first; the helper does not
copy private signing keys or bypass tag verification. Install Rust and Xcode
command-line tools on the Mac, provision the Windows build account/toolchain,
and install Rust, a C compiler and pkg-config on the ARM builder first.

Use `FLUXHEIM_RELEASE_PREFLIGHT_ONLY=1` with the same arguments and environment
to check remote access and basic prerequisites without building. Establish SSH
host trust beforehand; preflight uses noninteractive authentication. Remote
Rust commands include `~/.cargo/bin` even when SSH does not load a login profile.
These checks are not substitutes for the native build and test gates.

The helper refuses an existing release-output directory instead of deleting
completed or imported packages. Preserve a partial run and select a new
`FLUXHEIM_RELEASE_OUTPUT_DIR` for a fresh build. Automatic resume is not yet
supported; do not assume partial archives constitute a completed release.

This example targets the upcoming 1.9.0 release. Do not run the exact-tag
packaging step until the release is approved and its signed tag exists.

For unattended use, set `FLUXHEIM_AARCH64_LINUX_HOST`,
`FLUXHEIM_LINUX_SSH_KEY`, `FLUXHEIM_WINDOWS_X64_HOST`, and
`FLUXHEIM_WINDOWS_SSH_KEY`. The corresponding user variables default to
`ubuntu` and `fluxheim-build`. No machine address, account, or key path is
stored in the repository.

Destroy both disposable cloud builders after the evidence and archives are
collected.

The native matrix must also execute
`scripts/smoke_wasm_policy_examples_binary.sh` against the staged `wasm`
archive binary. Do not substitute source-tree Wasm tests for packaged-binary
evidence.

Future Windows binaries retain `.exe`. The builder creates matching `.tar.gz`
and `.zip` payloads as an equivalence check, but public release formats are
platform-native: `.tar.gz` for Linux and the unsigned macOS CLI preview, and
`.zip` for Windows. These archives are unsigned previews, not notarized or
Authenticode-signed installers. See [Portable Releases](portable-releases.md).

The older combined macOS development artifact remains available for local
developer workflows:

```bash
scripts/build_release_assets.sh "${RELEASE_VERSION}" --kind macos-dev
```

Apple Silicon Macs produce
`fluxheim-${RELEASE_VERSION}-dev-aarch64-macos.{tar.gz,zip}` for local
validation. These remain unsigned development conveniences and are not public
release assets. Intel macOS developer archives are not published.

Record all runtime and config-tester binary checksums.

Generate SBOMs for the tagged source tree:

```bash
scripts/generate-sbom.sh
sha256sum target/release-evidence/fluxheim.spdx.json
sha256sum target/release-evidence/fluxheim.cyclonedx.json
```

Upload both SBOM files as release assets, and record their checksums in the
release notes.

Verify that the local release builder can reproduce the release binary from two
separate target directories:

```bash
scripts/reproducible_build_check.sh
```

Record the reported binary hash as reproducible-build evidence.

Do not commit `dist/`; it is local release output.

### Optional FIPS-Capable Evidence

For releases that changed FIPS-capable TLS code or docs, capture the local
backend evidence when the release builder has the selected provider/toolchain
installed:

```bash
scripts/validate-fips-openssl.sh release
scripts/validate-fips-rustls.sh release
```

Record the command output, package/provider version, provider or build config,
and the selected module Security Policy reference. The rustls/AWS-LC validation
requires the `aws-lc-fips-sys` build toolchain, including CMake, Go, and a C
compiler. If the local builder can collect OpenSSL FIPS evidence but not
rustls/AWS-LC evidence, use `scripts/release_evidence.sh VERSION
--skip-fips-rustls` locally and attach rustls/AWS-LC evidence from the
supported builder separately. If the release builder does not have a FIPS
provider/toolchain installed, record the expected fail-closed output instead.
OpenSSL `release` mode fails closed by default; set
`FLUXHEIM_REQUIRE_FIPS_PROVIDER=0` only for explicit stub-only validation
environments where provider evidence is intentionally not being collected.

### Optional Common Criteria-Aligned Evidence

For releases that changed security-enforcing behavior, complete the relevant
sections of [Compliance Evidence Package Template](../evidence/compliance-evidence-template.md)
and record any relevant notes from
[Common Criteria Readiness Roadmap](../roadmap/common-criteria-roadmap.md):

- TOE boundary assumptions affected by the release.
- Security Target-style draft notes: security problem, objectives, and
  security-relevant interfaces affected by the release.
- Security-relevant interfaces changed by the release.
- Validation scripts or pentest regressions that provide evidence.
- External dependencies and operational-environment assumptions.
- Vulnerability-analysis records for pentest, CodeQL, audit, or internal
  findings, including the fixed/accepted/false-positive/deferred decision and
  remediation commit.

This is evidence organization only. Do not describe the release as Common
Criteria certified, Protection Profile compliant, or EAL compliant.

### OWASP Baseline Evidence

For releases that changed request parsing, TLS, authentication-adjacent
controls, PHP-FPM handling, config validation, or observability, capture the
mapped in-repo OWASP Top 10 2025 baseline:

```bash
scripts/validate-owasp-top10-2025.sh run
```

Record the script output as release evidence. This is an engineering baseline
for Fluxheim-owned controls, not an OWASP compliance claim for applications
served behind Fluxheim.

## 5. Draft The GitHub Release

On GitHub:

1. Open Releases.
2. Draft a new release.
3. Select the tag from `$TAG`.
4. Use `$TITLE` as the release title.
5. Paste the contents of `$RELEASE_NOTES`.
6. Upload the `.tar.gz` runtime profile archives built for Linux:
   `dist/fluxheim-${RELEASE_VERSION}-{full,wasm,cache,proxy,load-balancer,php}-{x86_64,aarch64}-linux.tar.gz`.
7. Upload the `.tar.gz` unified config-tester archives built for Linux:
   `dist/fluxheim-${RELEASE_VERSION}-config-tester-{x86_64,aarch64}-linux.tar.gz`.
8. If the release includes unsigned portable previews, upload every
   successfully gated macOS `.tar.gz` profile from
   `dist/fluxheim-${RELEASE_VERSION}-{full,wasm,cache,proxy,load-balancer,php,config-tester}-aarch64-macos.tar.gz`,
   plus `SHA256SUMS-aarch64-macos.txt`. Upload only `.zip` for any separately
   gated Windows profiles. ZIP output from the macOS builder is
   validation-only.
   Do not upload an untested target or describe these files as signed
   installers.
9. Upload `target/release-evidence/fluxheim.spdx.json`.
10. Upload `target/release-evidence/fluxheim.cyclonedx.json`.
11. Publish the release.

It is normal to publish before every evidence field is filled. Source archives
and container digests are available only after the tag/release and image
workflow exist.

## 6. Record Source Archive Checksums

After the tag is visible on GitHub, download GitHub's generated source archives
and hash them:

```bash
mkdir -p dist/checksums
curl -L -o "dist/checksums/fluxheim-${RELEASE_VERSION}.tar.gz" "https://github.com/valkyoth/fluxheim/archive/refs/tags/${TAG}.tar.gz"
curl -L -o "dist/checksums/fluxheim-${RELEASE_VERSION}.zip" "https://github.com/valkyoth/fluxheim/archive/refs/tags/${TAG}.zip"
sha256sum "dist/checksums/fluxheim-${RELEASE_VERSION}.tar.gz"
sha256sum "dist/checksums/fluxheim-${RELEASE_VERSION}.zip"
```

Edit the GitHub release notes and add these checksums.

After the tag and image workflows are available, the maintainer helper can
collect the release evidence block:

```bash
scripts/release_evidence.sh "${RELEASE_VERSION}"
```

The helper includes OpenSSL and rustls/AWS-LC FIPS-capable evidence by running
`scripts/validate-fips-openssl.sh release` and
`scripts/validate-fips-rustls.sh release`, and OWASP Top 10 2025 baseline
evidence by running `scripts/validate-owasp-top10-2025.sh run`. Use
`--skip-fips-openssl` or `--skip-fips-rustls` when that backend's evidence is
collected on another builder. Use `--skip-fips` or `--skip-owasp` only for
release lines where that evidence is not relevant.

## 7. Publish And Verify Container Images

The image workflow publishes the configured image variants after the tag push.
Wait for the workflow to finish before collecting digests.

For GHCR, the package must be public if anonymous users should pull it:

1. Open the Fluxheim container package on GitHub.
2. Open Package settings.
3. Use Danger Zone -> Change visibility -> Public.

Then collect immutable digests:

```bash
for image in \
  "${TAG}-wolfi" \
  "${TAG}-alpine" \
  "${TAG}-suse-micro" \
  "${TAG}-debian" \
  "${TAG}-cache-wolfi" \
  "${TAG}-cache-alpine" \
  "${TAG}-cache-suse-micro" \
  "${TAG}-cache-debian" \
  "${TAG}-proxy-wolfi" \
  "${TAG}-proxy-alpine" \
  "${TAG}-proxy-suse-micro" \
  "${TAG}-proxy-debian" \
  "${TAG}-php-wolfi" \
  "${TAG}-php-alpine" \
  "${TAG}-php-debian" \
  "${TAG}-php-suse-bci"
do
  podman pull "ghcr.io/valkyoth/fluxheim:${image}"
  podman inspect "ghcr.io/valkyoth/fluxheim:${image}" --format '{{index.RepoDigests 0}}'
done
```

If Docker Hub publishing is enabled, repeat the same pull/inspect process for
the Docker Hub tags. If Quay publishing is enabled, repeat it for the Quay
release tags as well:

```bash
for image in \
  "${TAG}-wolfi" \
  "${TAG}-alpine" \
  "${TAG}-suse-micro" \
  "${TAG}-debian" \
  "${TAG}-cache-wolfi" \
  "${TAG}-cache-alpine" \
  "${TAG}-cache-suse-micro" \
  "${TAG}-cache-debian" \
  "${TAG}-proxy-wolfi" \
  "${TAG}-proxy-alpine" \
  "${TAG}-proxy-suse-micro" \
  "${TAG}-proxy-debian" \
  "${TAG}-php-wolfi" \
  "${TAG}-php-alpine" \
  "${TAG}-php-debian" \
  "${TAG}-php-suse-bci"
do
  podman pull "quay.io/valkyoth/fluxheim:${image}"
  podman inspect "quay.io/valkyoth/fluxheim:${image}" --format '{{index.RepoDigests 0}}'
done
```

For `v1.5.x` and newer tags, also collect the `load-balancer` image profile
digests, for example `${TAG}-load-balancer-wolfi`.

Edit the GitHub release notes and add one digest per image variant.

## 8. Final Release Evidence Format

The release notes should end with concrete evidence, not placeholders:

```markdown
## Checksums And Signatures

- Source archive checksums:
  - `...  fluxheim-${RELEASE_VERSION}.tar.gz`
  - `...  fluxheim-${RELEASE_VERSION}.zip`
- Binary checksums:
  - `...  fluxheim-${RELEASE_VERSION}-linux-x86_64.tar.gz`
- SBOM checksums:
  - `...  fluxheim.spdx.json`
  - `...  fluxheim.cyclonedx.json`
- Reproducible build:
  - `...  target/reproducible-a/release/fluxheim`
- Container digests:
  - GHCR full/default Wolfi: `ghcr.io/valkyoth/fluxheim@sha256:...`
  - GHCR full/default Alpine: `ghcr.io/valkyoth/fluxheim@sha256:...`
  - GHCR full/default SUSE Micro: `ghcr.io/valkyoth/fluxheim@sha256:...`
  - GHCR full/default Debian: `ghcr.io/valkyoth/fluxheim@sha256:...`
  - GHCR cache/proxy/php variants: `ghcr.io/valkyoth/fluxheim@sha256:...`
  - Quay full/default Wolfi: `quay.io/valkyoth/fluxheim@sha256:...`
  - Quay full/default Alpine: `quay.io/valkyoth/fluxheim@sha256:...`
  - Quay full/default SUSE Micro: `quay.io/valkyoth/fluxheim@sha256:...`
  - Quay full/default Debian: `quay.io/valkyoth/fluxheim@sha256:...`
  - Quay cache/proxy/php variants: `quay.io/valkyoth/fluxheim@sha256:...`
- Tag signature:
  - `Good "git" signature for...`
```

## 9. Post-Release Smoke

Pull one published image and confirm the packaged default site starts:

```bash
podman run --rm -d --ulimit core=0:0 --stop-timeout 45 --name fluxheim-release-smoke -p 127.0.0.1:18080:8080 "ghcr.io/valkyoth/fluxheim:${TAG}-wolfi"
curl -I http://127.0.0.1:18080/
podman logs fluxheim-release-smoke
podman stop fluxheim-release-smoke
```

Expected result:

- HTTP status is `200 OK`.
- The response includes `server: fluxheim`.
- Logs do not show startup errors.

## 10. Local Cleanup

Remove local release artifacts when no longer needed:

```bash
rm -rf dist/
```

Keep the signed tag and GitHub release immutable unless a serious release
mistake requires a documented replacement release.
