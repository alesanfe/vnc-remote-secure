# Runbook: noVNC / terminal failure (OPS-004)

## Symptoms

Desktop unreachable through the browser but VNC itself healthy, or
the web terminal dead while the desktop works.

## Diagnosis

```bash
vnc-remote status --json   # per-service states + dependency impact
vnc-remote doctor          # frontend bundle, API registry checks
```

## Common causes

- **Frontend bundle missing/stale** — doctor's frontend-bundle check
  reports it; rebuild with `npm run build` in `frontend/` (emits to
  `web/static/admin/`) — PKG-008 covers reproducibility.
- **websockify dead** — the WS→RFB bridge; without it the browser
  reaches noVNC assets but never the desktop. Selective restart:
  `vnc-remote restart websockify`.
- **Terminal backend down** — FastAPI/uvicorn worker; restart
  `terminal` only. The watchdog dependency matrix already prevents
  useless terminal restarts while VNC itself is down.
- **Auth gateway rejecting** — symptoms look like service failure but
  are 401/403s; check the audit log before restarting anything.

## Recovery validation

Browser end-to-end: portal → desktop → terminal. Do not validate by
probing raw service ports (TigerVNC blacklist risk applies to RFB).
