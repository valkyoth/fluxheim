# Service Lifecycle And Process Settings

Fluxheim runs in the foreground. A supervisor such as systemd or your container
runtime should start it, collect its logs and restart it after failure. On a
terminal, keep the process attached and use Ctrl+C to stop it normally.

## Start A Local Server

The complete [example](../../examples/service-lifecycle/fluxheim.toml) serves a
small static page on numeric loopback. From the repository root:

```bash
cargo build --locked --no-default-features --features profile-static-site
target/debug/fluxheim --config examples/service-lifecycle/fluxheim.toml --validate-config
target/debug/fluxheim --config examples/service-lifecycle/fluxheim.toml
```

From a second terminal:

```bash
curl --fail -H 'Host: lifecycle.example.test' http://127.0.0.1:8080/
```

Expect `service-lifecycle-ok`. The example uses two worker threads, a two-second
handoff delay and a five-second drain timeout. It does not enable TLS, ACME,
admin, cache or telemetry exporters. Paths are relative to the TOML file.
See [configuration loading](configuration.md) before splitting it into files.

## Process Options

Every current `[server.process]` field is listed below. These are process-wide
settings, not per-vhost limits. Use the supported controls directly. Old
configuration files can still name the fixed defaults, but changing those
defaults is rejected rather than silently ignored.

| Setting | Default / accepted values | Actual native behavior |
| --- | --- | --- |
| `threads` | `1`; integer `1..1024` | Number of Tokio async worker threads. Not the total OS thread count or a request concurrency limit. |
| `max_grpc_streams` | `256`; integer `1..1024` | Active [streaming gRPC calls](grpc.md#streaming-limits) across listeners. Each client is still limited to 16. |
| `max_php_uploads` | `64`; integer `1..256` | Open [PHP upload files](php-runtime-support.md#bodies-spooling-and-memory) across handlers. Each client is still limited to four. |
| `upstream_keepalive_pool_size` | `128`; integer `1..16384` | Passed to native HTTP proxy client construction for connection reuse. Not a global connection/admission budget; see [proxy transport](reverse-proxy.md). |
| `grace_period_seconds` | Omitted; positive integer seconds when set | Wait before asking listeners/background services to stop. New requests can still arrive during this delay. Omit it for no delay; `0` is rejected. |
| `graceful_shutdown_timeout_seconds` | Omitted means effective `30`; positive integer seconds when set | Bounds the tracked async task drain after the grace delay. Ongoing work is aborted on timeout. It is not a total process-exit deadline. |
| `fail_on_drain_timeout` | `false`; boolean | When true, return a failure status if the drain deadline forces an abort. A clean stop still succeeds. Changing this requires a process restart. |
| `certificate_reload_sock` | `/run/fluxheim/fluxheim-cert-reload.sock`; nonempty safe path | Unix ACME certificate-reload endpoint when that service is enabled. Not an HTTP socket or general config-reload endpoint. Windows does not provide this Unix endpoint. |
| `daemon` | `false` only | Run in the foreground. Configure the service manager to start and restart Fluxheim. |
| `error_log` | Must be omitted | Use `[logging]` or `[logging.file]` as shown below. |
| `write_pid_file` | `false`; boolean | When true, publish the foreground PID on startup. It is the stable supervisor PID when handoff is active. |
| `pid_file` | `/run/fluxheim/fluxheim.pid`; safe path | Active only with `write_pid_file = true`. Use a private directory and a simple name ending in `.pid`. |
| `handoff_slot` | Omitted; `"a"` or `"b"` | Select a preinstalled HTTP/HTTPS worker. Omit for a single foreground server. See [native handoff](zero-downtime-upgrades.md#native-worker-handoff). |
| `upgrade_sock` | `/run/fluxheim/fluxheim-upgrade.sock`; safe path | Only with a slot selected: private local control socket for the `upgrade` command, not the admin API. Use a short path ending in `.sock`. |
| `listener_tasks_per_fd` | `1` only | The native accept loop is not configurable. |
| `work_stealing` | `true` only | The runtime controls worker scheduling. |
| `max_retries` | `16` only, for compatibility | Does not enable retries or set an origin retry limit. Configure [HTTP retries](load-balancer.md) in the proxy policy. |

Naming a path alone never activates either feature. Paths are still checked even when no file/socket is created;
an unsafe PID path can therefore fail validation. Relative paths use the defining
configuration file's directory, not the working directory. These fields do not
create missing runtime directories or relax filesystem ownership requirements.

### Size Streaming And Upload Capacity

For example, to allow up to 128 simultaneous gRPC streams and 32 PHP spool
files behind a single gateway, merge these settings into your configuration:

```toml
[server]
trusted_proxies = ["192.0.2.10"]

[server.process]
max_grpc_streams = 128
max_php_uploads = 32
```

Replace the example address with your actual proxy or use only reviewed
[CDN ranges](cloudflare-origin-support.md). The edge must supply accurate
`X-Forwarded-For` values. Without trusted forwarding, visitors behind one
proxy may all count as one client. Omit `trusted_proxies` for direct traffic.
Each effective IPv4 address or IPv6 /64 shares a client allowance. Raising
the totals does not raise individual limits. Restart or replace the process
to change either total; a snapshot reload cannot resize them.

### Track A Process

Prefer the supervisor's process identity when available. If an external tool
needs a numeric PID, merge these keys into your existing process table:

```toml
[server.process]
write_pid_file = true
pid_file = "run/gateway.pid"
```

Create `run` next to the configuration first. Use a local, service-owned
directory (mode `0700` on Unix, a private, inheritable ACL on Windows), not
shared temporary storage. On Windows, use NTFS or ReFS with full file ID
support for PID ownership checks, not FAT or exFAT. Use simple ASCII filenames
starting with a letter or digit, followed by letters, digits, dots, underscores
or hyphens, at most 100 bytes including the suffix. Socket paths also have a
platform length limit.

Fluxheim writes its decimal PID and a newline; **this is not readiness**.
Startup refuses an unrelated existing PID file or a second owner. A normal
exit removes its own file. The adjacent `.fluxheim.lock` file stays in
place so all instances lock the same file. After a forced exit a matching
record can be reclaimed on restart. If a file was changed, or a publication
was interrupted, stop all users of the path, verify the owner and contents,
then quarantine mismatched files before restarting. Never signal a process
based only on a stale number or remove a lease while a service is running.

### Migrating Legacy Settings

For 1.9, remove `error_log` and any tuning overrides that differ from the
fixed values above. These checks apply to the server, config tester (even with
`--no-runtime-paths`) and saved snapshots. Validate configuration before
replacing the running binary. If a previously saved snapshot contains an
unsupported value, correct the source and publish a new snapshot; do not edit
a signed snapshot in place. Certificate-only ACME commands still check their
own configuration and the certificate reload endpoint independently.

For a file instead of the supervisor's standard error stream, prepare a private
log directory and use [managed logging](logging.md):

```toml
[logging.file]
enabled = true
path = "/var/log/fluxheim/events.log"
append = true
```

For HTTP origin retries, use a build with load balancing and set an explicit
per-pool budget. Do not copy the legacy value of 16 into the proxy policy.
See the [retry recipe](../../examples/load-balancer/retry-contract.toml) for
a complete policy and its separate attempt and time limits.

The runtime also has a fixed maximum of 384 Tokio blocking threads; this is not
a TOML tuning option. Additional components can have their own workers. Use
supervisor CPU/memory limits and the documented [request admission controls](rate-and-concurrency-limits.md)
instead of interpreting `threads` as a complete resource bound.

## Stop Without Dropping All Work Immediately

After startup, Unix builds handle SIGINT (Ctrl+C), SIGTERM and SIGQUIT through
the same shutdown path. Windows handles console CTRL_C and CTRL_BREAK. Forced
termination, SIGKILL, Task Manager termination and a service wrapper's stop
behavior are not equivalent to these handled signals. This is not a native
Windows Service Control Manager registration or a promise about console-close
events. No SIGHUP/SIGUSR2 reload/upgrade protocol is implemented here.

For example, ask your supervisor to stop the tracked process:

```bash
sudo systemctl stop fluxheim.service
# For a container configured with SIGTERM as its stop signal:
podman stop --time 45 fluxheim
```

The shutdown sequence is:

1. On Linux, send best-effort `STOPPING=1` notification to the supervisor.
2. Wait the configured grace period, if any. Accept loops remain active.
3. Request process-wide shutdown; listeners stop accepting new connections.
4. Allow established tasks to finish within the drain timeout. Existing
   keep-alive, HTTP/2 and WebSocket sessions can keep this phase busy.
5. Abort remaining tracked work at timeout, then perform remaining teardown.

The grace period applies to an ordinary stop. When enabled, the background
ACME renewal worker, certificate activation monitor, certificate reload
control socket and admin self-healing watchdog are critical. An individual
renewal, reload or rollback error does not stop the gateway: the worker
continues its loop. If the worker itself returns or is cancelled unexpectedly,
the runtime requests immediate shutdown, even during startup or the grace
period. A running gateway drains under the same timeout and exits with an
error identifying the first failed task and its outcome.

If a listener or background task fails during drain, the gateway keeps the
first observed drain error and gives the remaining tasks the rest of the
original timeout. Cancelling a wait for critical workers does not stop them. The gateway
explicitly aborts remaining work at the drain deadline. Once shutdown starts,
normal returns and cancellation are expected. In builds that unwind, a critical
worker panic still counts as a failure during cleanup. Release builds use
`panic = "abort"` and terminate immediately on panic without a graceful drain.

By default a drain timeout is logged as a warning but can still produce exit status zero.
Set `fail_on_drain_timeout = true` under `[server.process]` to report a forced
abort as an error (exit status 1). Check your service manager's restart policy
before opting in. Neither setting extends the deadline or masks earlier errors.

Zero is not proof that every request finished. Clients need ordinary timeout,
reconnect and safe-retry behavior. Already executing blocking work and exporter
shutdown can outlast async task cancellation; the process's Tokio runtime is
dropped normally after `block_on`. Keep an external hard stop limit with room
for teardown rather than relying on the drain timeout as a whole-process bound.

For the example's 2 + 5 second timing, a 20-second supervisor budget leaves
headroom. For default 30-second draining, use at least a 45-second budget and
increase it when adding a grace period or slower teardown. These are deployment
examples, not hard upper bounds for arbitrary workloads.

The shipped unit uses `TimeoutStopSec=45s`. Check for older drop-ins and
apply a [systemd override](systemd.md#reload-and-restart) if your settings
need more time. For containers, set `--stop-timeout` (seconds) or
`stop_grace_period` (for example `45s`) on the actual service. Supplying
`--time` to one stop command does not change future stops.

## Readiness And Replacement

`--validate-config` checks configuration but does not bind listeners, complete
every runtime initialization or prove origins/collectors are healthy. Normal
startup constructs the runtime, prepares public/admin listeners and waits for
configured background readiness acknowledgements before starting those accept
loops. Linux then emits `READY=1`; an invalid/unreachable configured
`NOTIFY_SOCKET` causes startup to fail. Other platforms do not emit systemd
notifications. The supervisor must enforce its own startup deadline.

Readiness is not a successful request, a fresh ACME certificate, verified cache
persistence or exporter delivery. In particular, the known
[disk initialization finding](cache.md) remains open. Probe the actual route,
TLS identity and dependencies you need before switching traffic.

For replacement, see [zero-downtime upgrades](zero-downtime-upgrades.md).
Ordinary `systemctl restart` stops the old service before starting its
replacement. A persistent socket can queue new connections during the gap, but
does not preserve old connections or provide automatic old-generation rollback.
For eligible HTTP/HTTPS-only services, opt in to [native worker
handoff](zero-downtime-upgrades.md#native-worker-handoff). Other deployments
need a separate supervisor or fronting layer and independent generation paths.

Use the [admin/snapshot workflow](config-snapshots.md) for documented live config
changes and [ACME](acme.md) for certificate activation. Do not assume every
process field can be changed live. The upgrade socket is only for worker
replacement, never snapshot reload. Partial `[server.process]` fragments retain omitted paths and settings in
1.9. Keep the table in one authoritative fragment during a mixed-version rollout.

## Reproduce The Checks

```bash
python3 scripts/test_service_lifecycle.py
cargo build --locked --no-default-features --features profile-static-site
python3 scripts/smoke_service_lifecycle.py
cargo build --locked --no-default-features --features profile-development --bin fluxheim
python3 scripts/smoke_native_handoff.py
sh scripts/smoke_systemd_socket_activation.sh
sh scripts/smoke_zero_downtime_upgrade.sh
# Linux with a running user systemd instance, as an ordinary user:
python3 scripts/smoke_systemd_shutdown.py
```

Add `--tester` when `target/debug/fluxheim-config-tester` is available. The
smoke checks the supported defaults and individual invalid overrides on all
platforms. On Linux and macOS it also tests signals, grace-period requests,
established-connection drain and timeout termination. Linux checks readiness
and stopping notifications. The native handoff smoke uses a real supervisor,
two worker binaries, HTTP and HTTPS. The shell smokes emulate a separate
supervisor, not an installed unit. The [native Windows smoke](../../scripts/smoke_windows_native.ps1)
uses a dedicated console for CTRL_BREAK.

The shutdown smoke creates temporary user services with the packaged stop
policy, tests clean and timed-out drains with an established client, and
checks that a deliberately short one-second limit really cuts off the
fixture. It tests timing, not the installed system unit's identity or sandbox.
It never starts or stops `fluxheim.service`.
