# DNS providers (ADM-005)

Dynamic-DNS is abstracted behind a provider interface — deployments
pick a backend by config, and the updater service keeps the record
current with bounded retries and honest logging.

## Backends

| Provider | Selection | Credentials | Notes |
|---|---|---|---|
| `duckdns` | default when `DUCKDNS_TOKEN` present | `DUCK_DOMAIN` + `DUCKDNS_TOKEN` | automatic migration for pre-abstraction installs |
| `cloudflare` | `DNS_PROVIDER=cloudflare` or `CF_API_TOKEN` present | `CF_DOMAIN` + `CF_API_TOKEN` (+`CF_ZONE` optional) | proxied=false, ttl=120; `CF_RECORD_IP` pins the record explicitly |
| `manual` | `DNS_PROVIDER=manual` or a domain with no updater creds | none — operator owns DNS | `update_record` reports resolution truthfully instead of pretending to act |
| `selfsigned` | no domain at all | none | LAN mode; update/verify are trivially satisfied by design |

Explicit `DNS_PROVIDER` always wins over credential inference.

## The contract every provider honors

1. **Secrets never exposed** — `redact_config()` is the only config
   view allowed into logs; tokens appear as `set`/`missing` only.
2. **Errors normalized** — `DnsProviderError.kind` is one of
   `auth/ratelimit/network/invalid/notfound`; the updater decides
   backoff from the kind, never by parsing vendor strings.
3. **Idempotent updates** — updating to the already-current record is
   a successful no-op.
4. **Timeouts everywhere** — no network call without an explicit one.

## Updater service behavior

`dns_updater` (plugin, supervised like every service): success sleeps
`DUCKDNS_UPDATE_INTERVAL` minutes; failure backs off exponentially
capped at 1h and resets on first success. Auth/invalid failures are
config errors — they back off to the cap immediately rather than
hammering the vendor (they don't heal by retrying, but config can be
fixed live, so the loop never gives up permanently).

Gate: `DNS_UPDATER_ENABLED` explicit, or auto-on when update-capable
credentials exist.

## Writing a new provider

1. Subclass `DnsProvider` in `core/dns_providers/` implementing the
   seven interface methods — `validate_config`, `get_current_record`,
   `update_record`, `verify_propagation`, `delete_managed_record`,
   `redact_config`, `diagnose`.
2. All HTTP through `security.http_client.secure_request` — the
   pinned/SSRF-guarded client. Never raw urllib/requests.
3. Normalize every vendor failure into `DnsProviderError` kinds.
4. Register in `core/dns_providers/__init__.py` `get_provider` —
   explicit selection branch plus, if applicable, credential
   inference.
5. Tests: config validation, redaction proof (token value must not
   appear in any rendered view), error normalization, idempotent
   no-op update. Use `MockDnsProvider` for updater-loop tests — no
   real network in unit tests.
