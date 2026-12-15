# Configuration Composition Reference

Use the [configuration-loading guide](../guides/configuration.md) for complete
recipes, trust requirements and troubleshooting. These are **current** loader
semantics, not a promise of generic recursive TOML merging. Request-time policy
inheritance is documented separately by each feature.

## Top-Level Inventory

| Root key | Cross-file behavior | Feature details |
| --- | --- | --- |
| `include_conf_d` | Defaults false; only the selected main file's value controls sibling inclusion; directory mode always includes the immediate child | [Loading guide](../guides/configuration.md#split-a-configuration) |
| `server` | Explicit top-level fields merge; nested exceptions below | [Server](config-reference.md#server) |
| `admin` | Optional-field fragments merge, including nested transport, socket, health, throttle, self-healing and client-certificate policies | [Admin](config-reference.md#admin) |
| `metrics` | Explicit fields merge, including OTLP; omitted token settings survive | [Observability](../guides/observability.md) |
| `tracing` | Explicit fields merge, including OTLP | [Tracing](../guides/opentelemetry-tracing.md) |
| `logging` | Explicit fields merge, including file and access settings | [Logging](../guides/logging.md) |
| `headers` | Global request/response/CORS fields merge; supplied maps and lists replace; vhost overlays are separate | [Request headers](../guides/request-headers.md), [response headers](../guides/response-headers.md), [CORS](../guides/cors.md) |
| `tls` | Explicit fields and nested policy fragments merge; supplied certificate/cipher/curve arrays replace their earlier arrays | [TLS options](tls-options.md) |
| `proxy` | Explicit fields and nested auth/mirror/load-balancer fragments merge; upstream-source rules and explicit list replacement still apply | [Proxy options](proxy-transport-options.md) |
| `compression` | Explicit fields merge | [Compression](../guides/compression.md) |
| `cache` | Explicit fields and nested cache fragments merge; presets apply after file composition | [Cache options](cache-options.md) |
| `cache_purger` | Explicit fields merge | [Cache operations](../guides/cache-operations.md) |
| `web` | Explicit fields merge | [Static files](../guides/static-files.md) |
| `geoip` | Explicit fields merge; supplied databases replace the entire list | [GeoIP](../guides/geoip.md) |
| `stream` | Explicit enabled/routes fields merge; an explicitly supplied routes list replaces, not appends | [TCP streams](../guides/tcp-streams.md) |
| `udp` | Explicit fields merge; supplied routes replace the entire list | [UDP](../guides/udp.md) |
| `wasm` | Optional scalars/default fields merge; roots, plugins and attachments append; final validation checks conflicts and bounds | [Wasm options](wasm-options.md) |
| `vhosts` | Append declarations; not a merge by name; final duplicate-name/host checks apply | [Vhosts](../guides/vhost-config.md) |

In 1.9 the global metrics, tracing, logging, headers, GeoIP, UDP and nested
server tables merge field by field. An omitted setting keeps its previous value.
An explicit `false`, zero or default is still a value and replaces the previous
one, subject to validation. Within these tables, list and map fields are
replaced as a unit: for example, supplying `[headers.response.set]` with one
name discards any other names from an earlier global `set` map. An explicit
empty map or list clears that collection where allowed.

An empty policy table does not reset a configured table. The first declaration
of an optional table such as `[headers.response.hsts]` or
`[headers.response.permissions_policy]` does create it with its own defaults,
even when empty. Use an explicit `enabled = false` to disable it. For older
or mixed deployments, keep one authoritative table per policy until the new
composition behavior has been qualified. See the [migration example](../guides/configuration.md).

## Server Exceptions

| Field | Current merge rule |
| --- | --- |
| `listen`, `tls_listen` | Supplied array replaces; an explicit empty array clears it, subject to final listener validation |
| `default_vhost` | Supplied value replaces; omission retains the earlier value; empty name is invalid |
| `trusted_proxies` | Append entries not already present by exact string equality; empty array does not clear previous entries |
| `proxy_protocol`, `regex_enabled` | Explicit scalar replaces |
| `limits` | Explicit fields merge; a header-count change leaves the body limit intact |
| `process` | Explicit fields merge; omitted paths retain their original location |
| `https_redirect` | Explicit fields merge; omission of the port keeps the earlier target |
| `host_routing` | Explicit strictness replaces; an empty table retains the setting |

TOML does not provide a general `null` reset. To remove an earlier optional
path or empty an append-only list, edit its defining configuration rather than
assuming omission/`[]` in a later fragment erases it. Validation happens against
the final object; declarations can refer to vhosts introduced in later files.

## Path Resolution

Each fragment resolves its configured relative filesystem paths before merge.
The loader delegates to the owning policy's path resolver:

| Scope | Examples of resolved paths |
| --- | --- |
| `server.process` | PID, upgrade/certificate-reload sockets, error log |
| `admin` | Control/observer token files, snapshot/key paths, Unix operations socket |
| `metrics`, `tracing` | Token files, OTLP bearer files and CA files |
| `logging` | Managed log path and optional crash file |
| `tls` | Certificate/key pairs, mTLS CA/CRL, ACME storage and issuer file inputs |
| `proxy` | Upstream discovery file/bearer token, TLS/mTLS inputs, load-balancer state and error-page web roots |
| `cache` | Disk storage, encryption/key-provider and peer-fill files |
| `web`, `geoip` | Static roots and database paths |
| `stream` | Route TLS and client-certificate inputs |
| `wasm` | Plugin roots and module paths |
| `vhosts` and their routes | Feature-owned web/PHP/proxy/TLS/cache paths, resolved from that vhost's file |

No resolver is needed for plain policy sections without filesystem fields.
This is path joining, not shell/environment expansion or permission repair.
Feature-specific validation may require an existing file, permit a missing
final state directory, or require a private secret file; consult that feature's
guide. Do not treat accepted path syntax as proof a later runtime open succeeds.

## Implementation And Proof

- [Fragment schema](../../crates/fluxheim-config/src/config_fragment.rs).
- [File/directory composition and final validation](../../crates/fluxheim-config/src/config_root_load.rs).
- [Selection, bounds and retained-file reading](../../crates/fluxheim-config/src/config_loader.rs).
- [Filesystem trust and identity](../../crates/fluxheim-config/src/config_loader_trust.rs).
- [Typed policy fields and path resolution](../../crates/fluxheim-config/src/config_policy_fragment.rs).
- [Server merge rules](../../crates/fluxheim-config/src/config_server.rs).
- [Guide and composition regressions](../../crates/fluxheim-config/src/config_tests_loader_contract.rs).
- [Live configuration recipes](../../scripts/smoke_configuration_examples.py).

Per-file checks are not an atomic multi-file snapshot. The [snapshot check](../../scripts/smoke_snapshot_examples.py)
verifies the captured configuration contains the merged process values and
resolved paths. Reopening a snapshot does not read the fragments again.
