# Zero-Downtime Upgrades

This guide distinguishes connection-aware shutdown, persistent listening
sockets and readiness-gated replacement. They solve different parts of an
upgrade. For startup commands and every process option, see
[service lifecycle](service-lifecycle.md).

Zero downtime requires one component outside the replaceable Fluxheim process
to keep ownership of the public listening socket. Replacing a process that is
the sole owner of a bound port necessarily creates a listener gap, regardless
of how quickly the replacement starts.

## Drain Contract

Native shutdown behavior is explicit:

1. After startup, Fluxheim receives SIGINT, SIGTERM or SIGQUIT on Unix, or
   console CTRL_C/CTRL_BREAK on Windows.
2. An optional `server.process.grace_period_seconds` delay allows a supervisor
   to finish its handoff sequence before Fluxheim starts draining.
3. Fluxheim requests process-wide shutdown. Native HTTP, HTTPS, HTTP/2, admin,
   and local Unix HTTP listeners stop accepting and drop their listener handle.
4. Accepted connection tasks remain alive. Existing HTTP/1 keep-alive,
   WebSocket/takeover, TLS, and HTTP/2 connections may finish normally.
5. The tracked async task drain is bounded by
   `server.process.graceful_shutdown_timeout_seconds`. If the field is omitted,
   Fluxheim applies a 30-second effective timeout.
6. Work still active at the timeout is explicitly aborted, including when the
   runtime is used through Fluxheim's library entry point.

The service manager or container stop timeout must exceed the grace period plus
the graceful drain timeout. Otherwise it can send `SIGKILL` before Fluxheim's
own bound is reached.

Leave additional teardown headroom. Exporter shutdown and already running
blocking tasks are not bounded by this async drain timer. A drain timeout
aborts tracked work but can still return exit status zero by default. To report
a forced abort as a failure, set `server.process.fail_on_drain_timeout = true`.
A retiring worker's failure does not stop its active replacement. The shipped systemd
stop budget needs an override until the documented limitation is corrected; see
[systemd deployment](systemd.md#reload-and-restart).

This drain contract improves normal restarts. Inherited public HTTP/HTTPS TCP
listeners let an external socket owner remove connection refusal during
replacement.

## Native Worker Handoff

Use this option to replace the HTTP/HTTPS worker **without changing the
listening ports**. It works in the foreground on Linux, macOS and Windows
with local AF_UNIX support. The supervisor owns the public sockets. Workers
inherit duplicates via descriptor passing on Unix or Winsock duplication on
Windows. No external load balancer is needed for this particular switch.

### Prepare Two Slots

1. Install the trusted supervisor as `fluxheim` and the initial, compatible
   server as `fluxheim-worker-a` beside it. Use the same build for both to
   try this locally. Append `.exe` to each name on Windows. The installer,
   not the running server, supplies both files. Use a protected binary
   directory, regular files, and no symlinks, set-ID bits or writable shared
   directories. Validate packages before installation. On Linux, workers
   are started through the verified open file using `/proc/self/fd`; keep
   procfs available to the supervisor. Replace slots by atomic rename,
   never by rewriting an installed binary in place.
2. Start with the [local example](../../examples/service-lifecycle/fluxheim.toml)
   and its `site` directory. Create a private `run` directory beside the
   TOML file, owned by the service account (Unix mode `0700` or private
   inherited Windows ACL). Keep the absolute socket path short.
3. Replace its process table with the following. Both opt-ins are independent.
   Remove `write_pid_file` to run a handoff without a PID file. Remove
   `handoff_slot` instead for single-process service.

```toml
[server.process]
threads = 2
write_pid_file = true
pid_file = "run/fluxheim.pid"
upgrade_sock = "run/upgrade.sock"
certificate_reload_sock = "run/reload.sock"
handoff_slot = "a"
graceful_shutdown_timeout_seconds = 30
```

From your installation directory, run as the service account:

```sh
./fluxheim --config gateway.toml --validate-config
./fluxheim --config gateway.toml
```

On Windows use `./fluxheim.exe`. Pass an explicit configuration file or
directory. Validation checks the selected worker file and control address;
it does not launch a candidate. The PID belongs to the supervisor and stays
the same through a successful switch. Leave the adjacent lease files in
place; see [PID ownership](service-lifecycle.md#track-a-process).

### Switch And Roll Back

Install the next trusted build as `fluxheim-worker-b` in the same directory.
Use a worker that understands this bootstrap protocol, the same effective
configuration and the enabled features. Change `handoff_slot` to `"b"` in the
original source. From another terminal under the same service identity:

```sh
./fluxheim --config gateway.toml --validate-config
./fluxheim --config gateway.toml upgrade
curl --fail -H 'Host: lifecycle.example.test' http://127.0.0.1:8080/
```

The command sends only the selected slot. The supervisor reads its own
source again. It rejects a listener, proxy-protocol, trusted-proxy or control
path change, a duplicate active slot, or a request while another worker is
draining. During startup the candidate must confirm the same effective
configuration and prepare its routes, TLS material and background services
before accepting traffic. The startup handshake has a 30-second limit.

Success means the new worker reported serving. The old worker drains
established connections without the normal shutdown grace delay; a brief
overlap is possible. Existing keep-alive requests can still see the previous
version. Budget enough memory and connections for **both** workers. Their
memory caches, limits and application state are independent. Drain timeout
can still interrupt long sessions. The supervisor enforces an additional
ten-second teardown allowance after the worker's shutdown budget.

- **Declined:** the existing generation remains selected. Correct the
  candidate, or restore the original configuration before a restart. If a
  previous worker is still draining, wait until it exits before switching.
- **Unknown outcome:** a missing acknowledgement does not undo activation.
  Inspect the logs and probe the live deployment before issuing a new command.
- **Roll back:** after draining, restore the previous source including slot
  `"a"` and run the same validation and upgrade commands. Keep the old binary
  until you have verified the new one. Do not overwrite an active worker.
- **Worker failure after activation:** the supervisor exits on unexpected
  loss of the active worker. Configure external restart and monitoring.
  A retiring worker's failure does not stop the replacement. To replace the
  supervisor itself, use a separate service manager or fronting layer.

### When To Use Another Supervisor

Handoff requires fixed numeric TCP addresses and nonzero ports. It supports
public HTTP and HTTPS with stderr logs. Use external certificates and, for
PHP, externally supervised FastCGI. It excludes admin and metrics listeners,
local ops sockets, TCP stream and UDP services, automatic ACME, managed PHP,
disk caching, cache purgers, active backend health checks, persisted pool
state, file/crash logs and stdout logging. Other process settings that cannot
be changed live need a restart. For workloads needing shared budgets, a
separate functional probe **before** cutover, or independent release rollback,
use an external load balancer. This feature does not switch host-port
publishing between containers.

## Native Binary And systemd Design

The supported native design uses systemd socket activation:

- a `.socket` unit owns each public TCP listener;
- systemd passes those already-listening file descriptors to Fluxheim;
- Fluxheim validates the descriptor count, socket type, and bound address
  against the native launch plan before serving;
- Fluxheim never silently mixes inherited and newly bound public listeners;
- the new process validates configuration, initializes TLS/routes/cache policy,
  adopts every expected listener, and reports readiness;
- systemd retains the listening sockets while either process exits.

An ordinary single-service `systemctl restart` stops the old process before
starting the new one. The socket can queue new connections during that gap;
requests can still time out and a failed replacement does not leave the old
process serving. It is not automatic blue/green deployment.

A separate two-generation supervisor can keep the old process until the new
one signals readiness, then ask the old generation to drain. The native upgrade
smoke below implements that sequence. It is not supplied as a production
supervisor by the packaged systemd service. The [native option](#native-worker-handoff)
is separate and requires an explicit slot.

The inherited descriptor environment is part of the trusted process-launch
boundary. Fluxheim must fail closed on missing, duplicate, unexpected, or
wrong-address descriptors. It must not infer HTTP versus HTTPS from a port;
descriptor assignment remains tied to the explicit `listen` and `tls_listen`
launch plan.

Fluxheim accepts only the standard systemd FD-3 protocol. `LISTEN_FDS` must be
between 1 and 128, `LISTEN_PID` must equal the current process, and an optional
`LISTEN_FDNAMES` list must contain the declared number of names. The
non-standard `LISTEN_FDS_FIRST_FD` extension is rejected. Every inherited item
must be a TCP socket in listening state whose bound address exactly matches one
planned public HTTP/HTTPS address; configured port `0` is therefore not valid
for activated production listeners.

Descriptor receipt never clears or changes `LISTEN_PID`, `LISTEN_FDS`, or
`LISTEN_FDNAMES`. Mutating process environment storage after Tokio worker
threads exist is not memory-safe on Unix. The focused `fluxheim-systemd` crate
independently bounds the declared listener count before non-mutating libsystemd
receipt, explicitly verifies `SOCK_STREAM`, `SO_PROTOCOL=TCP`, internet-family,
and listening state, and contains the single audited raw-FD ownership transfer
required to construct owned Rust listeners.

Descriptor adoption is process-wide and one-shot. Concurrent or repeated
calls fail before reading FD 3. Fluxheim converts the complete declared set to
owned descriptors before validating individual listeners, so a malformed item
closes the entire inherited set and the process cannot retry against descriptor
numbers that the operating system may later reuse.

When any activation variable is present, validation failure is fatal. Fluxheim
does not bind missing listeners as a fallback. This prevents a partially
activated process from serving a different listener set than its supervisor
intended.

Socket activation for public HTTP/HTTPS listeners is the first target. Admin,
metrics, stream, UDP, and local control sockets remain separately owned until
their handoff semantics have dedicated tests.

## Readiness Requirements

Opening or inheriting a socket is not sufficient readiness. The replacement is
ready only after all startup-blocking work succeeds, including:

- complete configuration validation and `conf.d` merge;
- route and vhost construction;
- TLS certificate/key loading and SNI resolver construction;
- cache policy and required disk-tier initialization (not a guarantee of later
  write durability; follow the [root ownership and reload rules](cache-recovery.md));
- load-balancer pool construction;
- required Wasm module validation and compilation;
- binding or adopting every required listener;
- receiving the explicit ready signal from every configured background service.

On Linux, Fluxheim sends `READY=1` with status `Fluxheim native runtime ready`
after those steps. A background service that exits before its ready signal
fails startup. Public HTTP/HTTPS, admin, and local-ops listeners are prepared
but their accept loops do not start until background readiness succeeds. If
`NOTIFY_SOCKET` is configured but malformed or unreachable, startup fails and
any newly started accept loops are drained instead of logging a false-ready
state. On shutdown it sends `STOPPING=1` and a draining status before applying
the optional grace period. Linux abstract notification sockets and filesystem
sockets are both supported.

For readiness-gated overlap, if readiness fails, the old process must remain active and the replacement must
exit without asking it to drain. A timeout or failed health probe is a failed
upgrade, not permission to continue.

Readiness acknowledgements are not upstream health, successful exporter
delivery or successful requests. Apply a bounded supervisor startup deadline
and a functional probe of the required routes/TLS before switching traffic.

## Podman Design

A Podman container that directly publishes `80:8080` and `443:8443` owns those
host-port forwarding rules for its lifetime. A second container cannot replace
the same published ports atomically. Stopping the old container before starting
the new one therefore has a real listener gap.

True zero-downtime Podman upgrades require a stable fronting owner. Supported
design candidates are:

- a host systemd socket or small host-level listener that passes/forwards to
  the active Fluxheim generation;
- a stable, separately upgraded front proxy/load balancer that readiness-gates
  blue and green Fluxheim containers;
- an orchestrator service/load-balancer abstraction that keeps the public
  listener stable while endpoints roll.

The blue/green sequence is:

1. Start the green container on a distinct private address/port without
   changing public routing.
2. Wait for Fluxheim readiness and an external functional probe.
3. Atomically switch the stable fronting layer to green.
4. Put blue into drain mode.
5. Wait for blue to exit within the configured bound, then remove it.
6. Roll back routing to blue if green fails before the switch.

Two containers using `SO_REUSEPORT` directly are not the default design. It
does not provide deterministic readiness-gated routing, and traffic may still
reach the old generation until its listener closes.

`scripts/smoke_podman_blue_green.sh` builds a reduced Fluxheim image and proves
this boundary with real rootless containers. It verifies that a second
direct-published container cannot claim blue's host port, then runs blue and
green on distinct private ports behind one stable test listener. It keeps
routing on blue when an invalid replacement exits, probes green before the
switch, routes new connections to green, and lets an established blue
keep-alive connection finish after `SIGTERM`. The Python front listener is a
test harness, not a production proxy; production deployments should use a
maintained load balancer, orchestrator service, or host socket owner with the
same readiness and rollback sequence.

## Shared State

Blue and green processes must not concurrently mutate storage that has a
single-writer contract. Cache storage-bin leases, snapshot stores, ACME state,
managed PHP-FPM state, active control sockets, and other process-owned paths need
separate generation paths or an explicit shared-state handoff.

Read-only configuration, certificate material, and static content may be shared
when their existing filesystem trust requirements are preserved. Operators
must not bypass storage leases to make overlapping generations start.

## Native Acceptance Evidence

`scripts/smoke_zero_downtime_upgrade.sh` provides a live upgrade smoke that
proves:

- an old process serves a persistent connection;
- a new process adopts the same externally owned public listener;
- readiness is observed before old-process drain starts;
- new connections reach the new generation without connection refusal;
- the established old-process connection completes during drain;
- the old process exits within the configured timeout;
- failed replacement startup leaves the old generation serving.

Inherited-listener adoption, readiness signaling, bounded drain, and the native
two-generation handoff are implemented. Podman still requires a stable fronting
owner; directly published containers are documented as non-zero-downtime and
have separate live deployment smoke coverage rather than being represented as
equivalent to inherited native sockets.
