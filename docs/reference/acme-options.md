# ACME Option Reference

Use the [operator guide](../guides/acme.md) first. Tables list the public fields
in `config_acme.rs`, `config_acme_issuer.rs` and `config_acme_challenge.rs`.
Unknown fields are rejected. Optional fields are omitted, not written as TOML
`null`. Duration fields below are integer seconds, not strings such as `"1h"`.

## Global ACME

`[tls.acme]` also requires `[tls] enabled = true` for managed targets. TLS
listeners are separate `server.tls_listen` settings, not created by ACME.

| Field | Default | Meaning / constraint |
| --- | --- | --- |
| `enabled` | `false` | Enable managed ACME configuration |
| `storage` | Absent | Required when enabled; persistent, private directory; relative paths resolve against config base |
| `contact_email` | Absent | Required when enabled; operator contact, not an EAB identifier |
| `default_issuer` | `"letsencrypt"` | Exact configured issuer name |
| `challenge` | `"http-01"` | HTTP-01 or [TLS-ALPN-01 on native Rustls](../guides/acme.md#challenge-selection) |
| `automation` | `"background"` | `background` or `external`; external stops the in-process renewal task, not challenge serving |
| `renewal` | Table below | Scheduling and reload settings |
| `issuers` | Five built-in entries | `[[tls.acme.issuers]]`; maximum 128, unique nonempty names; an explicit list replaces built-ins |

The [HTTP-01](../../examples/acme-http-01.toml) and
[external/EAB](../../examples/acme-actalis.toml) templates show both automation
modes. Do not paste a second `[tls.acme]` table to override the first.

## Renewal

`[tls.acme.renewal]`:

| Field | Default | Meaning / current limitation |
| --- | --- | --- |
| `enabled` | `true` | Permit renewal target generation; false also suppresses CLI forced targets |
| `renew_before_secs` | `2592000` | Local planner's pre-expiry window (30 days); positive when renewal enabled; ARI may influence actual execution |
| `renew_after` | Absent | Offset datetime, e.g. `2027-01-01T00:00:00Z`. Sets a timed hold; normal scheduling resumes at this instant. |
| `hold_mode` | `"elective"` | Elective permits missing, last-seven-days, expired and due ARI renewals. `"absolute"` suppresses all unforced issuance and ARI lookups during the hold. Without a future date there is no hold. |
| `check_interval_secs` | `3600` | Normal background check interval including work time. Upcoming renewal or retry deadlines can shorten it. |
| `retry_initial_secs` | `300` | Initial per-site delay, including signing-root preflight and issuer HTTPS verification failures. Positive, no greater than max. |
| `retry_max_secs` | `86400` | Maximum doubling delay (at most 604800 seconds). Missing or emergency certificates cap per-site backoff at one hour. Rejection of an already issued chain instead pauses that configured issuer for the full maximum. |
| `reload_after_renewal` | `true` | Activate after successful background or companion installation and enable the Unix reload socket. Set false for install-only, or use companion `renew --no-reload` for one run. |

One-shot renewals do not share background retry history. See the
[retry policy](../guides/certificate-renewal.md#retry-policy). Local
datetimes without offsets are rejected. An explicit forced renewal bypasses the
hold, but does not re-enable a disabled renewal target.

## Per-Vhost Certificate

Inside each `[[vhosts]]`, enable `[vhosts.tls]`, then configure
`[vhosts.tls.acme]`:

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Use a managed certificate for this vhost |
| `issuer` | Absent | Override global default with an existing issuer name |
| `domains` | `[]` | Explicit concrete names (at most 64); otherwise derive from vhost hosts, excluding wildcard hosts |

```toml
[vhosts.tls]
enabled = true
[vhosts.tls.acme]
enabled = true
issuer = "letsencrypt-staging"
domains = ["site.example.test", "www.site.example.test"]
```

Names are validated and duplicates rejected. Wildcard routing is not wildcard
issuance; DNS-01 is unavailable. The server's `default_vhost` can provide a
fallback managed certificate when no global static default is configured.

## Issuer And Agreement

`[[tls.acme.issuers]]`:

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | Required | Nonempty unique identifier; referenced by vhosts/default |
| `directory_url` | Required | HTTPS ACME directory, not a certificate download URL |
| `terms_of_service_agreed` | `false` | Explicit acceptance for new-account registration |
| `terms_of_service_url` | Absent | Reviewed HTTPS terms URL; required when accepting |
| `allow_unadvertised_terms_of_service` | `false` | Explicit exception for an issuer that does not advertise terms; requires acceptance and URL; not permission to ignore mismatched advertised terms |
| `ca_bundle_file` | Absent | Optional trusted CA bundle for the issuer client; protected path, relative to config base |
| `served_ca_bundle_file` | System roots | PEM trust roots for checking the site's installed and newly issued certificate chains. This is separate from the issuer API's `ca_bundle_file`. Relative paths resolve against the config base. |
| `eab` | Absent for custom entries | Optional external-account-binding table |

Built-in entries start with terms unaccepted. Their EAB environment mappings are:

| Issuer | Key-ID variable | HMAC-key variable |
| --- | --- | --- |
| Actalis | `FLUXHEIM_ACTALIS_EAB_KID` | `FLUXHEIM_ACTALIS_EAB_HMAC_KEY` |
| GTS | `FLUXHEIM_GTS_EAB_KID` | `FLUXHEIM_GTS_EAB_HMAC_KEY` |
| GTS staging | `FLUXHEIM_GTS_STAGING_EAB_KID` | `FLUXHEIM_GTS_STAGING_EAB_HMAC_KEY` |

Use explicit file/credential mappings when environment secrets are unsuitable.

## EAB Sources

`[tls.acme.issuers.eab]` has six optional fields, all absent by default for a
custom table. Choose exactly one key-ID source and one HMAC-key source:

| Key-ID field | HMAC field | Source |
| --- | --- | --- |
| `key_id_env` | `hmac_key_env` | Name of a process environment variable, not the secret value |
| `key_id_file` | `hmac_key_file` | Protected file path; relative paths resolve against config base |
| `key_id_credential` | `hmac_key_credential` | Valid systemd credential name under its credential directory |

Example alternatives to the guide's file mapping:

```toml
[tls.acme.issuers.eab]
key_id_env = "FLUXHEIM_ACTALIS_EAB_KID"
hmac_key_env = "FLUXHEIM_ACTALIS_EAB_HMAC_KEY"
```

```toml
[tls.acme.issuers.eab]
key_id_credential = "actalis-eab-kid"
hmac_key_credential = "actalis-eab-hmac-key"
```

Use one table, not both. The HMAC key must have the issuer's expected base64url
representation. See [secret storage](../guides/certificate-renewal.md) for
bounded loading, permissions and systemd unit examples.

## External HTTP-01 Forwarding

`[vhosts.acme_challenge]` is independent of managed issuance. Enabling it
selects an external challenge route instead of the managed token handler:

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Forward `/.well-known/acme-challenge/`; exempt this route from HTTPS redirect |
| `upstream` | Absent | Single `host:port` authority; no URL path |
| `upstreams` | `[]` | Alternative list, maximum 64 unique authorities; mutually exclusive with `upstream` |
| `upstream_tls` | `false` | TLS to the upstream agent; normal proxy verification still applies |
| `connect_timeout_secs` | Absent | Optional positive connection timeout; otherwise proxy defaults |
| `read_timeout_secs` | Absent | Optional positive read timeout; otherwise proxy defaults |
| `send_timeout_secs` | Absent | Optional positive send timeout; otherwise proxy defaults |

```toml
[vhosts.acme_challenge]
enabled = true
upstreams = ["challenge-a.example.test:8443", "challenge-b.example.test:8443"]
upstream_tls = true
connect_timeout_secs = 5
read_timeout_secs = 10
send_timeout_secs = 10
```

The agents must share the needed challenge state and present verifiable TLS
identities. This example is a deployment template, not a live-tested HA setup.
For the ordinary local agent, prefer the single-loopback example in the guide.
