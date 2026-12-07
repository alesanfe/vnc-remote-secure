# Runbook: Authelia / edge IdP failure (OPS-001)

## Symptoms

Users see 502/401 at the edge before reaching any application page.
The application itself may be completely healthy — verify before
touching it.

## Diagnosis

```bash
# 1. Is the APP healthy? Bypass the edge from the host itself:
curl -sk https://127.0.0.1:8443/healthz || vnc-remote status
# 2. Is Authelia alive?
systemctl status authelia 2>/dev/null || docker ps | grep authelia
# 3. Is nginx failing on the auth subrequest?
sudo tail -50 /var/log/nginx/error.log | grep -i authelia
```

## Decision tree

- **App unhealthy** → this is not an edge problem; go to the VNC or
  service runbook. Never debug two layers at once.
- **App healthy, Authelia down** → restart the IdP
  (`systemctl restart authelia`). Users re-authenticate at the edge;
  application sessions are unaffected (independent credentials — see
  `docs/installation/forward-auth.md`).
- **Authelia up, nginx 502 on `/authelia-verify`** → upstream address
  drifted (container restart changed the IP/socket). Fix the nginx
  upstream or use a stable loopback port, then `nginx -t && systemctl
  reload nginx` — reload, never restart (REL-012).
- **Intermittent 401 on SPA chunks** → `auth_request` ordering issue
  on static locations; the SPA needs the auth subrequest only on
  document loads, not assets. Review location blocks.

## What NOT to do

- Do not bypass the edge "temporarily" by exposing the origin — the
  app remains secure standalone, but you lose the outer gate and the
  audit trail of who passed the edge. If emergency access is needed,
  SSH tunnel to the host instead.
- Do not restart the application stack — it is not involved.

## Recovery validation

`curl -s https://<public-host>/` returns the SPA login page through
the edge; an edge login followed by an app login reaches the portal.
