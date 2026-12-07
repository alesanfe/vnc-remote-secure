# Runbook: VNC service failure (OPS-003)

## Symptoms

noVNC shows connection errors or a black screen while the web
terminal and portal still work.

## Diagnosis

```bash
vnc-remote status --json     # dependency_impact shows the chain
vnc-remote doctor            # display conflicts, lock residue
ss -tlnp | grep 590          # who owns the RFB port
```

## Common causes (in order of likelihood)

1. **Display/port conflict** — the error messages are actionable by
   design (REL-004): real Xvnc running vs foreign process vs stale
   X11 lock. Follow the exact command the error prints.
2. **Stale X11 lock residue** after unclean shutdown — doctor detects
   it; the lock is safe to clean when no Xvnc owns the display.
3. **TigerVNC blacklist** after repeated failed auth probes — do NOT
   probe the raw RFB port to "test" it; every failed handshake can
   extend the blacklist. Check `Xvnc` logs instead.
4. **Crash loop capped** — the watchdog backoff cap means a
   persistently crashing VNC stops restarting (by design, REL-007).
   `vnc-remote status` shows it; fix the cause, then
   `vnc-remote restart vnc`.

## Recovery

`vnc-remote restart vnc` — the dependency matrix restarts affected
dependents selectively; websockify/noVNC recover without a full stack
bounce. Validate with the browser, not by probing the RFB port.
