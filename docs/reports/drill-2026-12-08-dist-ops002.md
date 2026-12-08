# Clean-host validation drill — 2026-12-08 (DIST-029 + OPS-002)

Host: debian:12-slim container, no prior state, no project checkout.
Artifact: `dist/vnc-remote-secure_0.4.0_offline.tar.gz` built on the Pi.

## Result: PASS (after two real packaging bugs found and fixed)

```
checksums:   286/286 files OK (sha256sum -c SHA256SUMS.txt)
install.sh:  completes; offline deps installed from bundled wheels
CLI:         vnc-remote 0.4.0 (correct metadata, not 0.0.0)
validate:    correctly CRITICAL on empty VNC_PASSWORD
restore:     prod backup restored in 1.06s — .env sha256 matches
             production byte-for-byte (6eea94f798909de5…)
doctor:      27 ok / 4 warn / 2 fail / 14 skipped — the failures are
             missing host deps (tigervnc/systemd) absent in slim,
             correctly reported rather than hidden
```

## Bugs found BY the drill (both fixed in this commit)

1. **SHA256SUMS.txt unverifiable** — generator sed produced 3-space
   separators, so `sha256sum -c` parsed a leading space into every
   filename and failed all 286 entries. Fixed with anchored regex.
2. **Tarball could not install itself** — `INCLUDE_RE` omitted the
   `vnc-remote` CLI wrapper and `.env.example` (both pre-flight
   requirements of install.sh), and install.sh never installed Python
   dependencies, so even a manual completion produced
   ModuleNotFoundError on first run. Fixed: wrapper+example included;
   install.sh now installs bundled wheels into `/opt/vnc-remote-secure/
   venv` offline and points the CLI at that interpreter; systemctl
   absence degrades gracefully.

## RTO data (OPS-007)

| Scenario | Measured |
|---|---|
| Install artifact → working CLI (clean slim host) | ~90s incl. apt python |
| Restore config+state from encrypted backup | 1.06s |
| Full verification of backup (CRC+decrypt) | <1s |
