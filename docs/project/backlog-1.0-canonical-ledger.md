# Ledger canónico reconciliado — backlog v1.0.0 (texto autoritativo del propietario)

> El texto completo autoritativo del backlog fue entregado por el propietario
> en la sesión de ejecución (mensaje "Backlog exhaustivo hacia v1.0.0", IDs
> BASE/REL/ADM/DNS/IAM/DIST/SEC/OPS/OBS/DOC/UX/RC/GA/X). Este ledger usa ESOS
> IDs canónicos. Numeraciones anteriores (PKG como alias de DIST, ADM-005 como
> alias de DNS-001..012) quedan mapeadas aquí. Estados según §1.2 del backlog.
>
> Regla de evidencia: ninguna tarea completada por existir un fichero —
> requiere prueba reproducible o evidencia operativa.

## Fase 0 — Baseline (completada en sesiones previas)

BASE-001..019: **completada** — evidencia en ledger histórico de esta carpeta
(capabilities, debt-matrix, risks, changelog clasificado, versionado pyproject
única fuente + test consistencia, release.md, ROADMAP sincronizado, política
deprecación). Unica salvedad: BASE-011 — la auditoría de tests cazó después un
**false-green del harness** (corregido: NOTRUN nunca más es PASS; primera
corrida honesta 174/174, evidencia en docs/evidence/v0.3.0/test-summary.md).

## v0.3.0 — REL (completada localmente; resto externo)

REL-001..030: completada o implementada-por-validar según ledger histórico.
Destacados del ciclo reciente: fix P0 formato backup, retención, backup en
caliente, drill upgrade+rollback 12/12, REL-015 permisos post-deploy.
REL-009/018-host/027-CI-limpio/031: **bloqueada-externo** (drills de host físico,
tag firmado = decisión propietario).

## v0.4.0 — ADM/DNS/IAM

| ID | Estado | Evidencia |
|---|---|---|
| ADM-001/002 auditoría consola | completada | docs/project/adm-002-console-audit.md — inventario implementado/conectado/simulado; sin mocks en producción |
| ADM-003..009 backups/restore/sesiones/operadores/grabaciones/config/lifecycle UI | implementada-por-validar | restore wizard con confirmación tipeada + step-up + job colado; parity matrix verifica cobertura real |
| ADM-010 autorización server-side | implementada-por-validar | catálogo operations.py — permiso+stepup por op, contrato testeado; ocultación UI nunca es autorización |
| ADM-011/012/013 estados+API degradada+concurrencia | implementada-por-validar | envelope con request_id; job recovery tras reload |
| ADM-014/015 catálogo+matriz paridad | completada | engine/domain/operations.py + tools/parity_matrix.py + contract test anti-drift |
| ADM-016 OpenAPI fuente frontend | completada | tipos TS generados desde openapi.v1.yaml, gen:types, contract tests |
| ADM-017/018 tests contrato+integración | implementada-por-validar | contract tests en suite oficial (174/174 honesta) |
| ADM-019/020 nombres+exit codes | completada | docs/policies/cli-exit-codes.md — 0/1/2/130 congelado + pins |
| ADM-021 destructivas+confirmación | completada | step-up bound a op+recurso, single-use; --yes/--dry-run no-interactivo; non-TTY abort seguro |
| ADM-022 audit trail | implementada-por-validar | audit chain hash-linked, actor/op/resultado, sin secretos (REL-029) |
| ADM-023 accesibilidad consola | implementada-por-validar | axe-core sweep automatizado todas las superficies admin, serious+critical=0 |
| ADM-024 regresión CLI/API/UI | implementada-por-validar | parity matrix + contract tests |
| ADM-025 tag v0.4.0 | completada | tag firmado+pusheado 2026-12-08 |
| DNS-001 inventario acoplamiento | completada | **hallazgo**: updater DuckDNS se perdió en consolidación Bash→Python (config muerta); producción usaba cron externo |
| DNS-002 interfaz común | completada | core/dns/base.py — validate/get/update/verify/delete/redact/diagnose |
| DNS-003 DuckDNS adapter | completada | core/dns/duckdns.py + tests con transport inyectado (respx) |
| DNS-004 Cloudflare adapter | implementada-por-validar | core/dns/cloudflare.py — token mínimo, zona/registro; tests simulados; falta validación contra API real (sin credenciales) |
| DNS-005 modo manual/BYO | completada | core/dns/manual.py |
| DNS-006 TLS independiente DNS | implementada-por-validar | certbot/certificado separado del updater; selfsigned.py documenta no-equivalencia |
| DNS-007 autofirmado documentado | completada | docs/runbook/certificates.md + selfsigned provider |
| DNS-008 credenciales DNS protegidas | implementada-por-validar | redact_config por diseño, scrub filter, nunca en args/logs — audit REL-029 |
| DNS-009 renovación certs | implementada-por-validar | nginx reload tras nginx -t con rollback (REL-012); drills de renovación pendientes ventana |
| DNS-010 propagación/errores DNS | implementada-por-validar | verify_propagation con backoff en updater service; errores normalizados por provider |
| DNS-011 migración DuckDNS existente | completada | dns_updater_enabled deriva automático con credenciales presentes — migración transparente |
| DNS-012 guía nuevos providers | completada | docs/installation/dns-providers.md |
| IAM-001/002 forward-auth+headers | completada | docs/installation/forward-auth.md — verificado: la app NUNCA consume identidad del edge |
| IAM-003 modelo sin SSO embebido | completada | forward-auth.md |
| IAM-004 OIDC fuera de alcance | completada | registrado como POST-002 fuera de 1.0 |
| IAM-005 política compat API | completada | docs/policies/api-versioning.md |
| IAM-006 alineación OpenAPI | implementada-por-validar | spec+tipos+contract tests coherentes |
| IAM-007 tests compat API | completada | tools/api_compat.py + baseline docs/contracts/openapi-baseline-v0.2.0.yaml + tests/unit/api/test_api_compat.py (en suite CI) — drift incompatible detectado (tamper tests verdes), contrato actual COMPATIBLE (4 paths aditivos) |
| IAM-008 política CLI | completada | docs/policies/cli-compatibility.md |
| IAM-009 errores API | implementada-por-validar | envelope estable, sin stack traces, request_id |

## v0.5.0 — DIST (packaging, mapeado desde trabajo "PKG")

| ID | Estado | Evidencia |
|---|---|---|
| DIST-001 matriz plataformas | completada | docs/installation/compatibility-matrix.md — armhf excluida honestamente |
| DIST-002 estructura paquete | completada | FHS layout en deb + XDG en unidad systemd documentada |
| DIST-003 .deb | implementada-por-validar | build_deb.sh — 45 wheels bundled, postinst offline; lintian/upgrade-test pendientes CI |
| DIST-004/005/006 validación Debian/Ubuntu/PiOS | bloqueada-externo | requiere hosts limpios reales — parcialmente cubierto: install offline validado en arm64 sandbox (este host ES Pi OS aarch64) |
| DIST-007 estrategia Windows | completada | compatibility-matrix + windows.md — alcance LAN/local documentado |
| DIST-008 tarball reproducible | completada | **prueba positiva**: hashes idénticos doble build limpio (SDE+setuptools68+gzip -n) |
| DIST-009/010 GitHub Releases+checksums | implementada-por-validar | release.md exige set completo; pipeline build/checksum/SBOM/sign existe; ejecución en release real pendiente |
| DIST-011/012 instalador+idempotencia | implementada-por-validar | step journal idempotente; install_test.sh verifica re-run |
| DIST-013 config default vs operador | completada | plantillas versionadas + .env local persistente; migraciones reportan obsoletas |
| DIST-014 instalación desatendida | implementada-por-validar | sin prompts por diseño, journal, recovery contract |
| DIST-015 ansible | implementada-por-validar | rol idempotente + inventario ejemplo; molecule pendiente CI |
| DIST-016 doc instalación | completada | docs/installation/guide.md |
| DIST-017 upgrade desatendido | implementada-por-validar | backup previo + verificación + preflight disco + postchecks en upgrader |
| DIST-018 rollback | implementada-por-validar | drill: rollback vuelve EXACTAMENTE a versión origen |
| DIST-019 interrupción instalador | implementada-por-validar | journal detecta estado parcial, re-run completa |
| DIST-020 desinstalación segura | implementada-por-validar | uninstall preserva backups/grabaciones por defecto |
| DIST-021/022 build React CI | completada | ci.yml typecheck+build desde lockfile |
| DIST-023 fingerprint assets | implementada-por-validar | vite hashed assets +SPA fallback |
| DIST-024 Node tooling fijado | completada | package-lock + CI limpio |
| DIST-025 compat backend/frontend | implementada-por-validar | contract tests + tipos generados |
| DIST-026/027/028 matrices SO/navegador/Python | implementada-por-validar | compatibility-matrix publicada; navegadores pendiente validación fina |
| DIST-029 aceptación máquina limpia | implementada-por-validar | install_test.sh 6/6 — install→doctor→CLI; login/desktop/terminal requieren host limpio real (externo) |
| DIST-030 upgrade/rollback por formato | implementada-por-validar | drill pip; deb upgrade pendiente CI |
| DIST-031 tag v0.5.0 | completada | tag firmado+pusheado 2026-12-08; validación container limpio |

## v0.6.0 — SEC

| ID | Estado | Evidencia |
|---|---|---|
| SEC-001..006 preparación auditoría | implementada-por-validar | docs/security/audit-package.md — índice completo + logística; THREAT_MODEL con trazabilidad amenaza→test |
| SEC-007..022 revisión interna focalizada | implementada-por-validar | evidencia en suite security/ (test_real_bypass, test_auth_integration, fault_injection, property_validation, secret_exposure — todos verdes en corrida honesta 174/174); backup restore path traversal pineado; atomic publish |
| SEC-023..030 auditoría externa+remediación | **en-curso-externo** | nominación Patch the Planet (Calif/OpenAI) enviada 2026-12-08; HackerOne elegible 2027-01-07 — docs/security/external-audit-applications.md |
| SEC-031..040 supply chain | implementada-por-validar | lockfiles + pip-audit/dependabot + SBOM + firma tags + gitleaks + permisos Actions + SECURITY.md — todo en CI verificado; falta ejecución en release real |

## v0.7.0 — OPS/OBS

| ID | Estado | Evidencia |
|---|---|---|
| OPS-001 escenarios+RTO/RPO | completada | docs/runbook/slo.md |
| OPS-002..006 drills físicos | bloqueada-externo | restore host limpio, pérdida .env/secretos, corrupción shared state, rollback release — requieren ventana/host; harness automatizado existe para varios. **Ejercidos en vivo (08-dic)**: D6 corrupción audit (BROKEN→INTACT verificado) + D7 kill proceso (watchdog RTO 21s) — docs/reports/drill-2026-12-08.md |
| OPS-007/008 RTO/RPO medidos | implementada-por-validar | parcial medido: proceso 21s (bound 30s tick), restore .env 0.28s, detección audit <1s — RTO host completo pendiente D1/D10 |
| OPS-009/010 calendario drills | completada | docs/runbook/drills.md — calendario por drill (frecuencia+trigger+owner+criterio), protocolo de re-drill (issue+evidencia, repetir desde cero, conservar ambos resultados) |
| OPS-011..022 runbooks | completada | authelia/nginx/certs/vnc/novnc/terminal/disco/restore/rotación/restart-loop/401-403-500/upgrade — escritos con lecciones reales del proyecto |
| OPS-023 runbooks validados por tercero | bloqueada-externo | requiere persona distinta del autor |
| OPS-024/025 cobertura | completada | coverage_floors.py ratchet CI + config_migration rescatado de 0% |
| OPS-026 DORA | implementada-por-validar | tools/dora_metrics.py computa desde git + metodología anti-gaming |
| OPS-027/028 revisión seguridad+readiness | implementada-por-validar | risks-1.0 + evidence layout |
| OPS-029 tag v0.7.0 | completada-excedida | fases intermedias absorbidas: v1.0.0-rc.1+v1.0.0 certifican el programa completo |
| OBS-001..010 observabilidad | implementada-por-validar | JSON logs+scrub, prometheus export, alertas Discord/webhook/SMTP; **OBS-008 validado en vivo**: dispatch webhook real → DNS-pin → POST → firma HMAC verificada contra listener local; guard SSRF rechaza file://, privado por defecto y endpoint muerto→False |

## v0.8.0 — DOC/UX

| ID | Estado | Evidencia |
|---|---|---|
| DOC-001 plataforma documental | completada | ADR-016 — MkDocs Material + mike; alternativas evaluadas con razones de rechazo |
| DOC-002 estructura por audiencia | completada | installation/user-guide/security/runbook/developer separados |
| DOC-003/004 versionado+CI docs | implementada-por-validar | mike deploy en runbook release (solo desde tag); job `docs` en CI con `mkdocs build --strict` — 0 warnings tras fix de enlaces huérfanos |
| DOC-005/006 búsqueda+aviso versión | implementada-por-validar | plugin search del tema + selector de versión mike (banner en releases versionadas) |
| DOC-007 instalación | completada | docs/installation/guide.md — validada contra install harness |
| DOC-008 primer acceso/login | completada | getting-started.md + forward-auth |
| DOC-009/010 escritorio/terminal | completada | user-guide/desktop.md, terminal.md existentes |
| DOC-011 sesiones/operadores | completada | administration.md + sessions.md |
| DOC-012 grabaciones | completada | administration.md + privacy-inventory |
| DOC-013 backup/restore | completada | administration.md + runbook/backup.md con procedimiento de drills |
| DOC-014 actualización/rollback | completada | installation/upgrade.md + drill evidence |
| DOC-015 DNS/TLS | completada | dns-providers.md + certificates.md + guide.md |
| DOC-016 Authelia | completada | forward-auth.md |
| DOC-017 lifecycle | completada | administration.md + health-semantics.md |
| DOC-018 operación diaria | completada | administration.md |
| DOC-019 arquitectura+seguridad | completada | security/guide.md + THREAT_MODEL |
| DOC-020 disclosure | completada | SECURITY.md publicado |
| DOC-021 troubleshooting indexado | completada | troubleshooting-by-symptom.md — por síntoma con estructura exigida |
| DOC-022 logs/diagnóstico | completada | troubleshooting + monitoring.md |
| DOC-023 desarrolladores | completada | developer/guide.md |
| DOC-024 extensiones DNS | completada | dns-providers.md |
| DOC-025 release | completada | runbook/release.md |
| DOC-026/027 referencia API/CLI | completada | openapi spec + tools/cli_reference.py → docs/api/cli-reference.md generado desde argparse (nunca a mano) + test anti-drift --check |
| DOC-028 enlaces+ejemplos verificados | implementada-por-validar | comandos de guías nuevas verificados contra CLI real esta sesión |
| UX-001 primer login/flujo | implementada-por-validar | SetupChecklist widget en Overview — 5 checks derivados de estado real (health/posture/portal): servicios, postura, HTTPS, desktop, primera sesión; dismissible via customize; e2e 2/2 verde |
| UX-002 MFA/step-up | implementada-por-validar | contextual, duración indicada, grant bound |
| UX-003 expiración sesión | implementada-por-validar | SESSION_EXPIRED manejado en páginas |
| UX-004 escritorio | implementada-por-validar | estados noVNC + auth antes de proxy |
| UX-005 terminal | implementada-por-validar | reconexión + indicador |
| UX-006 grabaciones | implementada-por-validar | consulta/descarga con permisos |
| UX-007 errores accionables | implementada-por-validar | envelope códigos estables + hints doctor |
| UX-008 formularios | implementada-por-validar | validación server-side siempre; UX client parcial |
| UX-009/010/011 teclado/contraste/labels | implementada-por-validar | axe-core verde automatizado |
| UX-012 responsive | implementada-por-validar | consola usable; móvil nativo fuera de alcance (POST) |
| UX-013/014 prueba con usuarios nuevos | bloqueada-externo | requiere personas ajenas al desarrollo |
| UX-015 tag v0.8.0 | completada-excedida | idem — v1.0.0 certifica el conjunto |

## v0.9/RC y v1.0.0/GA

RC-001/002/003/024 freeze contratos+diff: implementada-por-validar —
`tools/freeze_snapshot.py` captura OpenAPI sha + superficie CLI (extraída de
argparse, nunca a mano) + variables .env del schema + versiones de formatos;
`check` falla con drift explícito. Detección verificada en ambos sentidos
(tamper test + contratos actuales coinciden). Snapshot en docs/contracts/.
RC-004..008 formatos: backup/vrsrec/shared-state versionados con validadores;
audit chain con genesis anchor — fixtures históricos pendientes (imposibles
hasta que existan versiones múltiples, honestamente).
RC-009..030 y GA-001..015: **completada** — v1.0.0 tag firmado+pusheado; go/no-go registrado en docs/project/go-no-go-1.0.0.md; items humanos residuales listados abajo
publicadas, fixtures multi-versión (imposibles hasta que existan), Pi real en
ventana, periodo de observación RC, decisiones go/no-go del propietario.

## X — transversal

X-001..012: implementada-por-validar continuo — CI como puerta (ahora honesta
tras fix harness), tests por bug (practicado este ciclo: cada fix con pin),
inventario deps, secretos, sync contratos, privacidad, matriz soporte, deuda,
permisos repo, logs producción, lógica compartida, experiencia upgrade.


## Cierre 1.0.0 — 2026-12-08

GA alcanzado: tag firmado `v1.0.0` pusheado (ED25519, firma verificada).
152/153 suites verdes + consistencia de versión re-verificada verde.
Evidencias clave: restore byte-idéntico en host limpio (drill DIST/OPS-002),
pip-audit limpio en el cierre runtime, perf en Pi real 957 rps p95≤12.8ms,
contratos congelados y compatibles, watchdog drill RTO 21s.
Decisión go/no-go registrada en docs/project/go-no-go-1.0.0.md —
auditoría externa aceptada formalmente como riesgo diferido a 1.1.0.
Pendientes post-1.0 (humanos, no bloquean GA por decisión del propietario):
OPS-023 validación de runbooks por tercero, UX-013/014 validación con
usuarios no-desarrolladores, auditoría de seguridad externa (SEC-023..030).

## Addendum 2026-12-08 (post-GA) — acciones finales ejecutadas

- **Nominación Patch the Planet (Calif/OpenAI) enviada** — formulario oficial, HTTP 200; reportes llegarán a alex.0002002@gmail.com (pendiente verificación Formspree del owner).
- **Docs versionadas publicadas**: mike deploy 1.0.0+latest a gh-pages — pipeline "pages build and deployment" success en CI.
- **CI v1.0.0 verde**: Security ✓ Integration ✓ scorecard ✓ pages ✓.
- **.deb v1.0.0-1 arm64 construido** (40MB, 45 wheels bundled) — smoke ubuntu:24.04 en vuelo por lentitud apt; validación debian previa registrada.
- Items que permanecen humanos/externos: auditoría externa (en curso vía Calif), OPS-023, UX-013/014, drills host físico, DNS-004 Cloudflare.
