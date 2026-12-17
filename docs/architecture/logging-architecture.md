# Logging Architecture

## Current Status

Legacy runtime messages use `log` with bounded asynchronous output. Their
JSON records have timestamp, level, target and message strings; stderr is the
default. stdout and an optional protected file are supported. `RUST_LOG`
overrides the configured startup filter. env_logger supplies matching only; it
does not write runtime records. The [Commit 04 contract](../evidence/observability-04.md)
defines count/byte limits, overflow, shutdown and native qualification gaps.

Explicit invariant aborts use a [separate synchronous fatal path](../evidence/observability-04-fatal.md),
not those queues: finite reason codes go to stderr or an optional private
`logging.crash_file`. A prestarted parked watchdog bounds diagnostic stalls with
a 250 ms grace period after wake-up, plus OS scheduling latency. Fail-stop takes
priority over diagnostic delivery; this is not guaranteed durability. Critical
listener exits use the same mechanism. See the [watchdog retest](../evidence/observability-04-watchdog.md).

Typed operational events now use independent bounded ordinary/security/audit
queues with admission before encoding and worker-only sink I/O. Their envelope
differs from legacy JSON. Authenticated admin status exposes per-lane losses and
worker health. See the [structured event contract](structured-events.md) and
[security remediation evidence](../evidence/observability-03-security.md).
Admin mutations now [reserve audit admission before execution](../evidence/observability-03-audit-admission.md)
and fail closed when unavailable; disabled audit outcomes also block mutations.
Outcome delivery requires a bounded writer acknowledgement, including data
sync on file output. This is not a durable audit journal. Runtime `log` calls use a fourth,
independent worker. File output now shares one protected, record-serialized
handle across those four workers, with automatic reopen checks on worker writes.
See the [file lifecycle guide](../guides/logging.md) and
[Commit 05 qualification](../evidence/observability-05.md). Native cross-platform
and performance acceptance must not be inferred from Linux tests.

Native request completion and trusted-peer/local request-ID correlation are now
implemented. With `logging.access.include_context` enabled, six selectors
control bounded log-only fields. Actual path and IP require additional opt-ins.
The fixed-size context never enters operational measurements, other event
families or request-correlation scope. Use the [logging guide](../guides/logging.md) for current
options/schema and [tracing guide](../guides/opentelemetry-tracing.md) for lifecycle
coverage. The [Commit 01 inventory](../evidence/observability-baseline.md) records
the earlier baseline, not current implementation status.

## Historical Design (Not A Configuration Reference)

The remainder preserves earlier proposals and Pingora-era behavior. Proposed
fields and features below are not necessarily implemented or in 1.9.0 scope.
The [active plan](../roadmap/observability-commit-plan.md) supersedes the stages below:
no mandatory switch to tracing, remote logging protocol or durable spool is
approved. Use the [config reference](../reference/config-reference.md) for accepted settings.

Fluxheim logging should be structured, asynchronous, and explicit about the
tradeoff between request latency and durability. Logging must never hide
security-relevant events, and remote logging failure must not break normal
traffic.

## Goals

- Use `tracing` as the core instrumentation API.
- Emit production logs as JSON through serde-backed formatting.
- Keep stdout available as the default sink for systemd, Podman, and local
  debugging.
- Avoid disk or network writes on request worker hot paths.
- Add remote logging only behind explicit config and optional compile features.
- Make overflow behavior explicit instead of pretending logs are always both
  non-blocking and lossless.

Latest reviewed crates:

- `tracing 0.1.44`, MIT.
- `tracing-subscriber 0.3.23`, MIT.
- `tracing-appender 0.2.5`, MIT.
- `tracing-serde 0.2.0`, MIT.

## Log Classes

Fluxheim should split logs by intent:

- `access`: one event per completed request.
- `error`: internal failures and unexpected runtime errors.
- `security`: rejected requests, request-smuggling attempts, admin auth
  failures, path traversal, denied PHP/CGI execution, and TLS/cert permission
  failures.
- `audit`: admin operations such as snapshot, rollback, reload, purge, cache
  activity reset, load-balancer member-state, member-weight, or backend-set
  mutation, certificate renewal, and future account/key changes.

Security and audit logs should not be silently disabled per vhost. They may be
rerouted or filtered by level, but Fluxheim should make disabling them an
explicit high-risk operator choice.

## Event Fields

Access events should include:

- timestamp
- level
- target/module
- request_id
- vhost
- method
- path
- query_present
- protocol
- status
- latency_ms
- remote_addr
- user_agent, length-capped
- referer, length-capped
- upstream, when proxied
- cache_status, when cache participates
- tls, when known
- legacy_protocol, when future legacy static listeners are used

Audit/security events should include action/outcome fields and avoid raw secret
values.

## Pipeline

The desired pipeline has three stages:

1. Capture: request path emits `tracing` events with structured fields.
2. Buffer: events enter a bounded async queue.
3. Dispatch: a background dispatcher writes to configured sinks.

The request worker must never perform slow remote network logging directly.

## Overflow Policy

Fluxheim must expose an explicit overflow policy:

- `drop_new`: fastest; increments dropped-log metrics.
- `block`: preserves logs but can slow request handling.
- `spool`: writes to a bounded durable disk queue; best durability but more
  operational complexity.

Without `spool`, Fluxheim must not claim zero data loss. With `block`, Fluxheim
must not claim zero request latency impact.

## Sinks

Initial sinks:

- `stdout`: default.
- `file`: optional structured local file.
- `remote_tcp_tls`: future production sink for Vector, Logstash, or similar.
- `remote_udp`: future non-critical sink only; never for audit/security.

Remote sinks should be optional compile-time support, for example
`logging-remote`. Durable disk queue support should be behind `logging-spool`.

## Circuit Breaker

Remote dispatch should use a circuit breaker:

- `connected`: send to remote sink.
- `tripped`: remote failed; write to stdout or spool.
- `recovering`: attempt periodic reconnect/heartbeat.

On send failure, the dispatcher should immediately fallback for that event,
trip the remote sink, and increment metrics. Reconnect attempts should use
bounded exponential backoff.

## Security Requirements

- Redact `Authorization`, `Cookie`, `Set-Cookie`, admin bearer tokens, ACME EAB
  values, API keys, and configured sensitive headers/fields.
- Never log request bodies by default.
- Length-cap paths, headers, error messages, and upstream error text.
- Use serde/JSON formatting, not hand-built JSON strings.
- Mark fallback source, for example `log_sink="stdout-fallback"` or
  `log_sink="spool-fallback"`.
- Make audit/security logs available to stdout even when remote logging fails.
- Protect local log files and spool directories with owner-only permissions
  where supported.

## Config Shape

Initial target:

```toml
[logging]
level = "info"
format = "json"
target = "stderr"
queue_size = 65536
overflow = "spool" # drop_new | block | spool

[logging.access]
enabled = true
include_host = true
include_path = true
request_id = true
request_id_header = "x-request-id"

[logging.security]
enabled = true

[logging.audit]
enabled = true

[logging.file]
enabled = false
path = "/var/log/fluxheim/fluxheim.jsonl"

[logging.remote]
enabled = false
protocol = "tcp_tls"
address = "10.0.0.5:5044"
timeout_secs = 2
retry_initial_secs = 5
retry_max_secs = 300

[logging.spool]
enabled = true
path = "/var/lib/fluxheim/log-spool"
max_size_bytes = "1GiB"
```

Historical Pingora baseline: `logging.access.enabled` controlled a compact JSON access
event emitted from Pingora's `logging` hook. It records method, optional raw
host, vhost,
optional query-free path, status, low-cardinality status class, error flag,
request ID, request body bytes seen, response body bytes seen, and latency. If
request IDs are enabled, Fluxheim reuses a valid inbound request ID from
`request_id_header` or generates one and passes it upstream before normal header
policy mutations run. This baseline uses the existing `log` stack. stderr/stdout
and a disabled-by-default
`[logging.file]` sink are implemented; the async dispatcher and remote sinks
remain future work.

`logging.level` and `logging.format` are applied at startup through
`env_logger`; `RUST_LOG` can still override the level for local debugging.
Changing either setting after startup currently requires a process upgrade
because the logger is initialized once. JSON format emits structured internal
runtime records, while access events remain direct JSON access records.

## Implementation Stages

1. Add typed access-log config, request IDs, and baseline JSON access events
   through `log`.
2. Add `tracing`, JSON stdout formatting, and bridge existing `log` records.
3. Add access/security/audit event schema and request ids.
4. Add bounded dispatcher queue with `drop_new` and `block` policies.
5. Add file sink and protected local spool directory.
6. Add remote TCP/TLS sink with circuit breaker and fallback.
7. Expose log health through Prometheus/admin status:
   dropped logs, spooled logs, remote failures, current circuit state, and
   reconnect attempts.

## Tests

Required tests:

- JSON output contains expected request fields.
- Secret fields are redacted.
- Long fields are capped.
- Queue overflow follows configured policy.
- Remote failure falls back to stdout/spool.
- Circuit breaker trips and recovers.
- Audit/security events are emitted for admin failures and denied requests.
- File/spool path validation rejects insecure paths where possible.
