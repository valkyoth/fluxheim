# ASP.NET Core Reverse Proxy Qualification

**Runtime candidate:** `3687014709e16d2d88f058b89bd106f697dfbdb3` (Fluxheim 1.9.0
development build). Tested on 2026-12-16. The following example, harness,
documentation and CI wiring add no Fluxheim runtime changes. This is not a
release signature or evidence for a different build.

Each host built its own `profile-core` binary with Rust 1.100.0 and
`--locked --no-default-features`. The test checked the full candidate ID in
`fluxheim --version` before starting the listener. This checks build labeling,
not independent artifact provenance. All three native SDK archives were
verified with the SHA-512 values from
[Microsoft release metadata](https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json)
before extraction. SDK 10.0.405 built the same application on each platform.
The harness checks that both Microsoft.NETCore.App and Microsoft.AspNetCore.App
are pinned to 10.0.16 with roll-forward disabled.

| Platform | Gateway and Kestrel | Stopped Kestrel | Recovery |
| --- | --- | --- | --- |
| openSUSE Tumbleweed, Linux x86_64 | Native, pass | 502, 0.002 s | Pass |
| macOS 27.2.1, Apple Silicon arm64 | Native, pass | 502, 0.004 s | Pass |
| Windows 11 build 26300, x86_64 VM | Native, pass | 504, 2.045 s | Pass |
| Linux x86_64, rootless Podman | Local binary on Wolfi, separate ASP.NET runtime container, pass | 502, 0.003 s | Pass |

Times are individual loopback observations, not latency targets. The stopped
origin must return 502 or 504 within six seconds. Windows reached the configured
two-second connect timeout. The same gateway process served the recovery checks.

## Reproduce

From the checkout with the pinned SDK on PATH, set `FLUXHEIM_BUILD_ID` to
`qualification-g` followed by the **full SHA of the candidate being tested**.
Do not use the historical SHA on a different revision. For example in Bash,
from a clean checkout containing the test harness:

```sh
candidate=$(git rev-parse HEAD)
FLUXHEIM_BUILD_ID="qualification-g$candidate" cargo build --locked \
  --no-default-features --features profile-core --bin fluxheim
python3 scripts/smoke_aspnet_core.py --expect-commit "$candidate"
```

The [native harness](../../scripts/smoke_aspnet_core.py) publishes offline from
the [sample project](../../examples/aspnet-core/GatewaySample.csproj), supplies
the local test certificate and runs an HTTPS listener on a temporary port. The
[Podman harness](../../scripts/smoke_aspnet_podman.py) uses the same checks with
a separate private app container. See the [operator guide](../guides/aspnet-core.md)
for prerequisites and the interactive example.

Before and after the origin restart, every application request went through
Fluxheim. The client verified the TLS certificate and negotiated HTTP/1.1.
The tests checked the HTML body, JSON POST round trip, exact absolute HTTPS
redirect, and observed client and public authority with and without incoming
forwarding fields. Linux used distinct loopback addresses for client and proxy.
An unconfigured host returned 421 and an unexpected public port returned 400
without a redirect. The container check additionally verified the published
loopback port. No private application port was published.

This is HTTP reverse-proxy qualification only. It does not cover integrated
hosting, other .NET versions, SignalR, Blazor, WebSocket or gRPC workloads.
Repeat on the release candidate with the full CI gate; these runs do not
replace archive, signing or deployment qualification.
