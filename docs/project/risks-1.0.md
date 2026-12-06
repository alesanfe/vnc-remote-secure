# Registro de riesgos del programa 1.0 — GOV-006

Creado: 2026-12-06 · complementa (no duplica) `docs/security/risk-register.md`,
que cubre riesgos de seguridad del producto; este registro cubre riesgos del
**programa** hacia 1.0.0. Estado inicial: todos *Open* salvo indicación.

| ID | Riesgo | Prob. | Sev. | Mitigación / respuesta | Milestone | Estado |
|----|--------|-------|------|------------------------|-----------|--------|
| R10-01 | Dependencia excesiva de DuckDNS (single provider, sin abstracción) | M | M | ADM-005: interfaz DNS + providers Cloudflare/manual/mock | 0.4 | Open |
| R10-02 | Fallos de actualización o rollback no probados end-to-end | M | A | REL-010/011, PKG-007, RC-001 upgrade matrix + rollback drill DR-006 | 0.3–RC | Open |
| R10-03 | Pérdida o corrupción de secretos sin procedimiento ensayado | M | A | DR-003/DR-004 drills; rotación probada SEC-009 | 0.7 | Open |
| R10-04 | Restauraciones nunca verificadas en host limpio | A | A | DR-002 clean-host drill; evidencia obligatoria | 0.7 | Open |
| R10-05 | Inconsistencias CLI/API/UI (acciones simuladas o divergentes) | M | A | ADM-001 parity matrix + ADM-002 React audit + contract tests | 0.4 | Open |
| R10-06 | Contratos persistentes sin versión (shared_state, backups) | M | A | FREEZE-002 versionado + migradores + golden tests | RC | Open |
| R10-07 | Dependencias frontend no reproducibles | M | M | PKG-008 lockfile + doble build + hashes (TD-12 ya resolvió artifacts en git) | 0.5 | Open |
| R10-08 | Diferencias x86_64 vs aarch64 no detectadas en CI | M | M | PKG-002/009: Pi real como canary + matrix publicada | 0.5 | Open |
| R10-09 | Falsos positivos del watchdog (restart loops o servicios sanos marcados down) | M | M | REL-002 hardening; fix EPERM ya aplicado (f14bd46) | 0.3 | Mitigando |
| R10-10 | Configuraciones inseguras de reverse proxy en despliegues de usuarios | M | A | REL-006 + SEC-008 + ADM-006 deployment de referencia Authelia | 0.3–0.6 | Open |
| R10-11 | Sesiones WebSocket huérfanas (recursos, procesos hijos) | L | M | REL-005 regresiones terminal + SEC-006 límites | 0.3 | Open |
| R10-12 | Falta de auditoría independiente (TD-17) | A | A | SEC-002/SEC-014: alcance, revisor, retest. **Bloqueador P0 de 1.0** | 0.6 | Blocked-external |
| R10-13 | Ausencia de pruebas bajo presión de disco/inodos | M | M | RC-006 chaos + OPS-005 runbook | RC | Open |
| R10-14 | Rotación de secretos incompleta (algún secreto no rota o no revoca) | M | A | SEC-009 rotación probada + DR-004 drill | 0.6–0.7 | Open |
| R10-15 | Dependencia de conocimiento tácito (single maintainer, bus factor) | M | A | DOC-001..006 + runbooks + evidencias; TD-08 mitigado con handover checklist | 0.8 | Open |

## Riesgos de planificación (del backlog §16)

- Reservar tiempo de corrección **y retest** tras la auditoría v0.6 — no
  tratarla como evento puntual.
- No ampliar la matriz de distribuciones antes de estabilizar
  Debian/Ubuntu/Pi OS.
- No declarar Windows servidor soportado sin suite equivalente de
  instalación/actualización (decisión explícita requerida en PKG-009).
- No congelar la API mientras el frontend dependa de comportamientos no
  documentados.
- No introducir relay/OIDC/multi-host durante la estabilización (regla
  contra scope creep, backlog §17).
- No publicar 1.0 por calendario con evidencias incompletas.
