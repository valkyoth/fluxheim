# Load Balancer HA Design Notes

Fluxheim supports managed affinity cookies within one process. This document
separates that behavior from planned cluster support.

## Current Behavior

- `mode = "managed-cookie"` emits an encrypted cookie on eligible 2xx/3xx
  backend responses. The backend identifier and expiry are authenticated.
- The token carries its own expiry and needs no persistence table entry.
- Encryption keys rotate daily. The current and previous generations
  can decrypt unexpired cookies.
- Persistence tables and encryption keys are not shared between Fluxheim nodes.
- Process restart invalidates managed cookies. Table-backed affinity can
  survive restart with a configured runtime state file.

## Future Active-Active Shape

The planned HA track should replicate only bounded, operationally useful state:

- application-cookie or header persistence decisions when explicitly opted in;
- administrative member overrides such as `disable`, `forced_down`, and
  `drain`;
- optionally passive-health/circuit state after split-brain and freshness rules
  are proven.

Retry budgets, queue counters, high-cardinality telemetry, and low-value
per-request counters should stay node-local unless a later design proves that
replication is bounded and useful.

## Peer Protocol Requirements

Any cookie-mirroring implementation must include:

- mutually authenticated peers;
- bounded message size and bounded table sizes;
- per-entry TTL and table eviction;
- replay protection through monotonic sequence numbers or signed timestamps;
- explicit fail-open/fail-closed behavior when peers are unavailable;
- audit events for peer joins, state import/export, and rejected updates;
- metrics for replication lag, dropped updates, rejected updates, and peer
  health;
- key rotation that supports overlap across the cluster, not only one process.

## Current Limits

Fluxheim does not implement shared encryption keys, cross-node persistence-table
synchronization or active-active cookie mirroring. Stateless cookie failover
would require common backend identities, encryption keys and an expiry model
that works across processes.
