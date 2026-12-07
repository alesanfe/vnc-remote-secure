# Forward-auth / edge IdP integration (IAM-001/002)

How to place VNC Remote Secure behind an edge identity provider
(Authelia, Keycloak-forward-auth, oauth2-proxy, Cloudflare Access…)
and the exact security contract that makes it safe.

## The contract — read this first

**The application never trusts edge-provided identity.** There is no
code path that reads `X-Forwarded-User`, `REMOTE_USER` or any
edge-injected assertion to make an authorization decision. Every
request is authorized by the application's own auth gateway against
its own sessions (`vnc_op` operator cookie, `vnc_ephemeral` share
grants) — the edge IdP is purely additive defense in depth:

```
internet ──▶ edge IdP (outer gate, additive)
                 │
                 ▼
           nginx (TLS termination)
                 │
                 ▼
           auth gateway ← the ONLY authority — own sessions,
                          own MFA, own step-up, own rate limits
                 │
                 ▼
              services
```

Consequences of the contract:

1. **Edge down ≠ insecure.** If the IdP/forward-auth layer is
   misconfigured or bypassed (direct origin access), the application
   is exactly as secure as standalone — never less. Deployments where
   the edge IS the security boundary violate this contract; do not
   build them.
2. **Edge up ≠ trusted.** A user past Authelia still needs a valid
   operator session or ephemeral grant. There is no "already
   authenticated" fast path — deliberately. (Embedded OIDC trust is
   deferred post-1.0, TD-07, and will be an explicit opt-in with its
   own threat model.)
3. **Strip inbound spoof headers.** Because the app ignores identity
   headers *today*, spoofing them does nothing *today* — but the
   contract must survive future features. nginx must strip
   `X-Forwarded-User`, `X-Forwarded-Groups`, `Remote-User` and similar
   from client requests before proxying (see below).

## Reference topology (production canary)

The production Raspberry Pi deployment runs:

```
public endpoint ──▶ nginx :443 ──▶ Authelia forward-auth
                           │              (auth_request subrequest)
                           └──▶ 127.0.0.1:8080 landing (SPA)
                           └──▶ 127.0.0.1:6080 noVNC assets
                           └──▶ 127.0.0.1:*   loopback-only services
```

All application services bind to loopback; the only public surface is
nginx itself (`_backend bind enforcement` tested in the suite).

## nginx integration sketch

```nginx
# strip client-supplied identity headers — the app ignores them, but
# the contract must hold against future readers
proxy_set_header X-Forwarded-User "";
proxy_set_header X-Forwarded-Groups "";
proxy_set_header Remote-User "";

# forward-auth subrequest (Authelia example)
auth_request /authelia-verify;
auth_request_set $auth_user $upstream_http_remote_user;  # captured, NOT forwarded
location = /authelia-verify {
    internal;
    proxy_pass http://127.0.0.1:9091/api/verify;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
}
```

Note `auth_request_set` captures the IdP identity into an nginx
variable that is *never proxied downstream* — the edge identity is
used only for the edge's own allow/deny decision.

## Failure modes worth knowing

| Failure | Effect | Why acceptable |
|---|---|---|
| IdP unreachable | edge returns 502/401; users locked out at edge | availability loss, not security loss |
| edge bypassed (origin exposed) | app auth gateway is the only gate — same as standalone deployment | the contract |
| mis-ordered `auth_request` on static assets | intermittent 401s on SPA chunks | cosmetic — test with browser devtools network tab, fix the nginx location ordering |
| IdP session longer than operator session | user re-authenticates at app layer mid-IdP-session | intended: app session TTLs are independent (`session create --expires`) |

## Operational guidance

- The IdP session and the application session are independent
  credentials — rotate/revoke independently. A compromised edge
  account does not yield an operator session.
- Share links (`/share#t=`) must remain reachable *through* the edge
  for external guests, or the edge must allowlist `/share` and
  `/api/v1/session/*` — decide explicitly which; both are coherent
  under the contract because the grant itself is the authorization.
- `vnc-remote doctor` runs against the app layer; edge health is the
  IdP's own concern (Authelia exposes `/api/health`).
