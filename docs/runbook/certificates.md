# Runbook: certificate failure (OPS-002)

## Symptoms

Browser warnings, `curl` TLS errors, noVNC failing to connect while
the terminal still works (or vice versa — different endpoints).

## Diagnosis

```bash
vnc-remote doctor            # certificate state + expiry checks
echo | openssl s_client -connect <host>:443 2>/dev/null | openssl x509 -noout -dates -issuer
```

## Common causes and fixes

| Cause | Fix |
|---|---|
| Let's Encrypt renewal failed (DNS challenge) | `certbot certificates` → check expiry; `certbot renew --force-renewal`; verify DuckDNS record resolves to the current IP first |
| DuckDNS IP drifted | the product's own DuckDNS integration updates it — check `vnc-remote status` network section; manual: update the record, wait TTL, reissue |
| nginx serving stale cert after renewal | `systemctl reload nginx` (certbot deploy hook should do this — if manual intervention was needed, fix the hook) |
| Self-signed regeneration | `vnc-remote secrets`-adjacent tooling: regenerating TLS material is a service restart event — schedule it |

## Notes

- TLS terminates at nginx in the reference topology; the app services
  on loopback do not hold public certs — `status` reporting
  certificate state "not-configured" is honest, not a defect.
- After any certificate change verify BOTH the noVNC websocket path
  and the API path — they may be different nginx servers/locations.
