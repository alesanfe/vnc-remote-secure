# Matriz de deuda técnica del programa 1.0 — GOV-005

Creado: 2026-12-06 · Vista de programa sobre `docs/TECH_DEBT.md` (que es el
registro canónico completo). Aquí solo las entradas **abiertas** con los
campos exigidos por el backlog 1.0. Probabilidad/severidad: L/M/A.
Coste: S (<1d) M (1-3d) L (>3d).

| ID | Descripción | Área | Imp. ops | Imp. sec. | Prob. | Sev. | Coste | Mitigación temporal | Versión obj. | Responsable | Fecha límite | Estado |
|----|-------------|------|----------|-----------|-------|------|-------|--------------------|--------------|--------------|--------------|--------|
| TD-01 | VNC usa DES legacy (fixed key, 8 chars) — limitación de protocolo | security | bajo (documentado) | alto si se expone sin TLS | L | A (si mal configurado) | n/a | TLS/VPN/SSH obligatorio + docs + fail-closed bind | n/a — **accepted** | maintainer | n/a | Risk accepted |
| TD-02 | `services/terminal.py` aún grande tras split | code | bajo | ninguno | L | L | S | mantener boundary; sin acción salvo crecimiento | continuo | maintainer | quarterly audit | Risk accepted |
| TD-07 | Sin SSO/OIDC embebido (delegado en reverse proxy) | security | ninguno hoy | ninguno (forward-auth cubre) | — | L | L | forward-auth documentado; ADM-006 reference deployment en 0.4 | post-1.0 (explícito) | maintainer | n/a | Deferred post-1.0 |
| TD-08 | Single maintainer (bus factor R-14) | team | alto si ocurre | medio | M | A | L | handover checklist en GOVERNANCE.md + docs/runbooks (R10-15) | 0.8 | maintainer | revisión anual | Risk accepted (mitigado) |
| TD-13 | Coverage floor 69% con rampa pendiente a 85% | qa | medio | medio (paths críticos) | M | M | L | ratchet mensual; floors por módulo ya en `tools/coverage_floors.py` | 0.7 (QA-001) | maintainer | bump por release | In progress |
| TD-17 | Sin revisión de seguridad independiente | security | — | **alto** | A | A | L | self-review interim ya archivado; **bloqueador P0** — SEC-002/014 | **0.6** | externo + maintainer | antes de RC | **Blocked-external** |

## Flakes conocidos (seguimiento REL-004)

| Test | Síntoma | Estado |
|------|---------|--------|
| `tests/e2e/test_ephemeral_rfb_e2e.py::test_control_ephemeral_key_events_forwarded` | `ConnectionError` en `_ws_recv` durante handshake RFB **solo bajo carga de suite completa**; pasa 4/4 en aislamiento. Reproducido en suites REL-001 y REL-002 (preexistente a ambos cambios) | Investigación pendiente en REL-004 — probable timing/timeout del fake RFB server bajo CPU saturada |

## Reglas de mantenimiento (del backlog GOV-005)

- Revisión mensual o por release: re-puntuar impacto, eliminar filas
  irrelevantes, enlazar incidentes a la deuda que los habilitó.
- Un PR que reduce una fila actualiza esta matriz y `TECH_DEBT.md` en el
  mismo cambio.
- Riesgo aceptado → también consta en `docs/security/risk-register.md`
  si es de seguridad; gap de implementación aceptado → solo aquí.
- Los TD resueltos no se listan: viven en `TECH_DEBT.md` con marca
  `RESOLVED`.
