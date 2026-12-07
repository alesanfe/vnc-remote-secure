# Backlog canónico hacia v1.0.0 — inventario de tareas y estado

> El texto completo y autoritativo del backlog fue entregado por el
> propietario del producto en la sesión de ejecución (mensaje "Backlog
> exhaustivo hacia v1.0.0"). Este archivo es el inventario operativo:
> cada ID con su estado y evidencia, usando los estados de §1.2:
> por-verificar / pendiente / en-curso / bloqueada /
> implementada-por-validar / completada / aceptada-como-riesgo.
>
> Regla de evidencia: ninguna tarea se marca completada por existir
> un fichero — requiere prueba reproducible o evidencia operativa.

## Fase 0 — Baseline (mapeo GOV-001..007 de sesiones previas)

| ID | Estado | Evidencia |
|---|---|---|
| BASE-001 registro estado repo | completada | commits `2125f0d`+; rama master, tag v0.2.0-safeguard |
| BASE-002 inventario componentes | completada | `docs/project/current-capabilities.md` |
| BASE-003 matriz trazabilidad roadmap | completada | capabilities + debt-matrix cruzados |
| BASE-004 auditoría consola React | implementada-por-validar | capabilities la inventaria; verificación funcional fina pendiente (ADM-001) |
| BASE-005 changelog clasificado | completada | `af04fb8` — 237 entradas clasificadas, 3 breaking marcados |
| BASE-006 cambios incompatibles | completada | `docs/migration/0.2-to-0.3.md` (3 breaking documentados) |
| BASE-007 versionado real auditado | completada | pyproject.toml única fuente + test consistencia (`2fd4840`) |
| BASE-008 matriz capacidades | completada | `docs/project/current-capabilities.md` |
| BASE-009 inventario deuda | completada | `docs/project/debt-matrix-1.0.md` |
| BASE-010 issues/TODOs cruzados | implementada-por-validar | TODOs no escaneados exhaustivamente todavía |
| BASE-011 auditoría tests y comando oficial | completada | `bash tests/run_tests.sh` documentado en AGENTS.md; 168 suites |
| BASE-012 registro riesgos | completada | `docs/project/risks-1.0.md` |
| BASE-013/014 versión | completada | **pyproject bump a 0.3.0** + psd1/test Pester sincronizados, consistency 3/3 — era inconsistente drill vs versión |
| BASE-014 fuente verdad versión | completada | pyproject + test de consistencia verde |
| BASE-015 proceso de release | completada | `docs/runbook/release.md` (gate, firma, recall) |
| BASE-016 ROADMAP actualizado | completada | ROADMAP.md sincronizado: systemd integration marcada done con commits, backup verification refleja checksums v2 + retención |
| BASE-017 changelog normalizado | completada | `af04fb8` |
| BASE-018 política deprecación | completada | `docs/policies/deprecation.md` — ciclo announced/maintained/removed, ventanas por tipo, registro activo |
| BASE-019 checklist release reutilizable | completada | `docs/runbook/release.md` sección gate |

## v0.3.0 — Reliability

### Health/lifecycle (REL-001..009)

| ID | Estado | Evidencia |
|---|---|---|
| REL-001 auditar health checks | completada | `docs/runbook/health-semantics.md` — semántica por servicio documentada |
| REL-002 integración systemd | completada | `2381363` — sd_notify nativo, WatchdogSec=120, StartLimit, plantilla |
| REL-003 estados normalizados | completada | `5c27da1` — estados canónicos compartidos CLI/JSON |
| REL-004 doctor sin falsos pos/neg | implementada-por-validar | hints+checks nuevos (`22a947b`, `f4e9aa4`); matriz instalación-válida/parcial/rota pendiente (REL-028) |
| REL-005 status verificado | implementada-por-validar | verificado en vivo healthy; matriz de estados transitorios pendiente |
| REL-006 watchdog selectivo | completada | `c76adf8` — matriz dependencias, tests de selección |
| REL-007 anti restart-loops | completada | backoff exponencial+cap, alertas; tests `c76adf8` |
| REL-008 orden arranque/parada | implementada-por-validar | orden correcto por construcción: núcleo `[vnc, terminal, novnc, websockify, landing]` antes que plugins, registro determinista; drill de boot real pendiente (host) |
| REL-009 reinicio de host | pendiente | requiere drill en host/VM — no ejecutable sin tocar producción |

### Despliegue selectivo (REL-010..015)

| ID | Estado | Evidencia |
|---|---|---|
| REL-010 mapa dependencias | completada | `_RECOVERY_MATRIX` + deploy mapea archivos→servicios (`d4c3e33`) |
| REL-011 despliegue selectivo | implementada-por-validar | `vnc-remote deploy` + 26 tests; prueba con PIDs reales antes/después pendiente en host |
| REL-012 restart vs reload | implementada-por-validar | nginx reload tras `nginx -t` con rollback; otros servicios restart |
| REL-013 idempotencia lifecycle | implementada-por-validar | invariantes start/stop sin residuo + double-stop noop testeados; install-doble en host pendiente |
| REL-014 fallos parciales deploy | implementada-por-validar | journal persistente para operaciones interrumpidas |
| REL-015 permisos post-deploy | completada | `1d31209` — validate_secret_files tras deploy real, findings en resultado estructurado + CLI, nunca rompe el deploy |

### Backup/restore/upgrade (REL-016..025) — foco actual

| ID | Estado | Evidencia |
|---|---|---|
| REL-016 contenido backup auditado | completada | `docs/runbook/backup.md` — inclusiones/exclusiones justificadas |
| REL-017 integridad verify | completada | checksums v2 + deep verify (`54c320e`); **fix P0 contrato extensión `6972ed1`** — backup con output explícito era irrestaurable, hallado por el drill |
| REL-018 restore en entorno aislado | implementada-por-validar | `TestIsolatedFullRestore` — restore real sobrescribe con bytes exactos + permisos; restore a host limpio pendiente (drill físico) |
| REL-019 backup en caliente | completada | `TestHotBackupConsistency` — writer concurrente + integrity_check por snapshot, invariante semilla pre-commit |
| REL-020 retención/almacenamiento | completada | `prune_backups` + BACKUP_KEEP_COUNT/DAYS, invariante nunca-borrar-última, hook post-create, 5 tests |
| REL-021 upgrade desde 0.2.0 | implementada-por-validar | drill `--full` 11/11: wheel 0.2.0 en venv, upgrade a actual, version check — evidencia en drill-evidence |
| REL-022 rollback a 0.2.0 | implementada-por-validar | drill v3 incluye fase rollback (reinstall baseline, versión vuelve a 0.2.0 exacta) |
| REL-023 fallos durante upgrade | implementada-por-validar | detección de upgrade interrumpido (started sin finished) + doctor con hint de recuperación; pip/verify/backup failure ya cubiertos en tests |
| REL-024 migración documentada | completada | `docs/migration/0.2-to-0.3.md` |
| REL-025 evidencia ensayos | completada | `docs/project/drill-evidence/README.md` — registro con defectos y enlaces |

### Regresión/publicación (REL-026..031)

| ID | Estado | Evidencia |
|---|---|---|
| REL-026 regresiones VNC/terminal/nginx | completada | tests invariantes (`f63574e`, `b7699b4`); flake e2e byte-coalescing eliminado (`b70c5cb`); flake sqlite-stats bajo carga corregido — invariante monótono para contador global de proceso |
| REL-027 suite en entorno limpio | implementada-por-validar | 168/168 verde en este host; entorno limpio CI pendiente |
| REL-028 doctor/status matriz mínima | implementada-por-validar | matriz unitaria doctor (multi-fallo/parcial/garbage) — cazó 2 bugs reales (crash non-string, cobertura credenciales); status live healthy |
| REL-029 logs sin secretos | completada | auditoría estática limpia (solo rutas/nombres) + `_SecretScrubFilter` con tests en test_logging |
| REL-030 notas v0.3.0 | implementada-por-validar | `docs/project/release-notes-0.3.0-draft.md` — borrador completo para el gate |
| REL-031 tag firmado v0.3.0 | bloqueada | requiere gate completo + decisión del propietario |

## v0.4.0+ —ADM/DNS/IAM/DIST/SEC/OPS/OBS/DOC/UX/RC/GA

Estado global: ADM-002 auditada (`docs/project/adm-002-console-audit.md` — consola madura, gaps de consolidación documentados). Resto por verificar salvo lo ya solapado con trabajo
previo (catálogo de operaciones `engine/domain/operations.py` +
matriz de paridad `tools/parity_matrix.py` cubren gran parte de
ADM-014/015; forward-auth documentado formalmente en
docs/installation/forward-auth.md (IAM-001/002, `063453c`) — contrato:
la app nunca confía en identidad del edge, defensa en profundidad aditiva). La ejecución sigue el orden
de dependencias §13: no empezar fases superiores hasta cerrar el
gate 0.3.0.

### Avance de ejecución continua (2026-12-07)

| Item | Estado | Evidencia |
|---|---|---|
| ADM-002 auditoría consola | completada | `docs/project/adm-002-console-audit.md` (`36b949e`) |
| ADM-003 OpenAPI contrato | implementada-por-validar | spec + tipos generados + contract tests en suite oficial; publicación versionada pendiente |
| ADM-004 modelo errores | implementada-por-validar | envelope `{data,error,request_id}` + códigos estables UseCaseError propagados a CLI/UI |
| IAM-001/002 forward-auth | completada | `docs/installation/forward-auth.md` (`063453c`) |
| SEC-001 threat model | completada | `docs/THREAT_MODEL.md` STRIDE + matriz de riesgo **con trazabilidad a tests** añadida esta sesión |
| SEC-002 paquete auditoría | completada | `docs/security/audit-package.md` — índice completo + logística TD-17 |
| SEC-003 autenticación | implementada-por-validar | rate limit + MFA + step-up rotation + constant-time — evidencia en tests security/ |
| SEC-004/005/006 cookies/CSRF/WS | implementada-por-validar | flags secure + CSRF rotation + origin validation — testeado en auth_gateway/adversarial |
| SEC-007 autorización | implementada-por-validar | catálogo operations.py con permiso+stepup por op, contrato testeado |
| SEC-008 reverse proxy | completada | forward-auth.md + bind enforcement testeado |
| SEC-009 secretos | implementada-por-validar | scrub filter + rotación + permisos + REL-029 auditada |
| SEC-010 backup seguro | completada | cifrado Fernet + checksums v2 + retención + fix P0 formato |
| SEC-012 supply chain | implementada-por-validar | gitleaks+trivy+scorecard en CI; verify_dependencies.py |
| SEC-013 gestión vulns | implementada-por-validar | SECURITY.md publicado |
| SEC-014/TD-17 auditoría | bloqueada-externo | requiere revisor independiente — paquete SEC-002 listo para entregar |
| OPS-001 authelia failure | completada | `docs/runbook/authelia-failure.md` |
| OPS-002 certificados | completada | `docs/runbook/certificates.md` |
| OPS-003 VNC | completada | `docs/runbook/vnc-failure.md` — incluye precaución blacklist TigerVNC |
| OPS-004 noVNC/terminal | completada | `docs/runbook/novnc-terminal-failure.md` |
| OPS-005 disco lleno | completada | `docs/runbook/disk-full.md` — invariante nunca-borrar-último-backup |
| DR-001 SLO/RTO/RPO | completada | `docs/runbook/slo.md` existente — SLI/SLO con error budget |
| DR-002..006 drills físicos | bloqueada-externo | requieren host limpio/ventana — harness automatizado existe para varios |
| OBS-001 logging estructurado | implementada-por-validar | `_json_formatter` + scrub filter testeado |
| OBS-002 métricas | implementada-por-validar | `monitoring/prometheus.py` export existente |
| OBS-003 alertas | implementada-por-validar | `monitoring/alerts.py` Discord/webhook/SMTP; end-to-end pendiente validar en vivo |
| PKG-001 .deb | implementada-por-validar | `build_deb.sh` — 45 wheels bundled, install offline validado en arm64; lintian/upgrade-test pendiente CI |
| PKG-002 arquitecturas | completada | amd64+arm64 soportadas, **armhf excluida** (decisión documentada — plataforma no testeable no es reclamable) |
| PKG-003 tarball reproducible | completada | **prueba positiva**: hashes idénticos en doble build limpio (SDE+setuptools68+gzip -n) |
| PKG-004 GitHub Releases | implementada-por-validar | release.md exige set completo + firma + SBOM + attestation; ejecución en release real pendiente |
| PKG-005 ansible | implementada-por-validar | rol idempotente + inventario ejemplo; molecule tests pendientes CI |
| PKG-006 install desatendido | implementada-por-validar | step journal idempotente + recovery contract; sin prompts por diseño |
| PKG-007 upgrade desatendido | implementada-por-validar | preflight disco + backup/verify/rollback existentes; checksum-verification del artefacto pendiente |
| PKG-008 frontend reproducible | completada | **prueba positiva**: doble npm build → hash idéntico |
| PKG-009 matriz compatibilidad | completada | `docs/installation/compatibility-matrix.md` |
| PKG-010 install e2e | implementada-por-validar | `install_test.sh` **6/6 PASS** — offline install + CLI smoke + idempotencia |
| ADM-005 abstracción DNS | implementada-por-validar | `75f5269` — interface completa + 4 backends + updater service; **restaura capability perdida** (interval era config muerta) |
| ADM-006 authelia/forward-auth | completada | `docs/installation/forward-auth.md` |
| ADM-007 política API | completada | `docs/policies/api-versioning.md` |
| ADM-008 política CLI | completada | `docs/policies/cli-compatibility.md` + gap real corregido (prompts non-TTY) |


### Avance de ejecución continua — sesión 2 (2026-12-07 tarde)

| Item | Estado | Evidencia |
|---|---|---|
| QA-001 coverage ramp | completada | floors fusionados en `tools/coverage_floors.py` canónico (CI-wired, TD-13): backup/upgrader/config_migration añadidos tras medir baseline; config_migration 0%→88% con 13 tests nuevos (exact-key anti-corrupción pineada). **Corrección honesta**: coverage_gate.py duplicado eliminado — el tool ya existía |
| QA-002 métricas DORA | implementada-por-validar | `tools/dora_metrics.py` ya computaba desde git; metodología+anti-gaming documentada en docs/project/dora-metrics.md |
| **Harness false-green (P0 proceso)** | completada | runner nunca más cuenta skip-por-runner como verde: resolución venv→PATH→VRS_TEST_PYTHON, NOTRUN contado y falla el gate. Primera corrida honesta: 169/170 — cazó drift real de plugins oculto hasta entonces |
| HARD-001 privilegios mínimos | completada | auditoría en docs/architecture/systemd-hardening.md + delta de deployment documentado |
| HARD-002 hardening systemd | implementada-por-validar | 8 directivas seguras aplicadas; **finding H-1**: NoNewPrivileges incompatible con aislamiento desktop vía sudo — documentado con dirección multi-unit; SystemCallFilter/PrivateDevices diferidos a drill de host |
| HARD-003 límites recursos | implementada-por-validar | MemoryMax/TasksMax/NOFILE desde baseline medido real (262MB/249tasks ×3 headroom) — no inventados |
| HARD-004 privacidad | completada | docs/security/privacy-inventory.md — sin telemetría externa verificado, inventario datos+retención+eliminación |
| FREEZE-001 contratos congelados | completada | docs/project/frozen-contracts.md — cada superficie clasificada versioned/stable-implicit/gap con enforcement |
| FREEZE-002 formatos versionados | implementada-por-validar | shared-state: PRAGMA user_version + forward-compat refusal + migrator registry (5 tests); exit codes CLI contrato congelado + pins; backup/vrsrec ya versionados |
| TEST-003 fixtures versionadas | aceptada-como-riesgo | inherentemente parcial: cada formato tiene UNA generación — fixtures multi-versión requieren que exista v2; golden coverage vía tests de formato |
| TEST-004 fuzzing | implementada-por-validar | tests/security/test_parser_fuzz.py — **cazó 2 bugs reales**: ZstdError escape en verify_backup (fix: BackupFormatError normalizado en capa decompress) + _parse_header non-dict JSON |
| TEST-005 mutation testing | completada | ya existía en CI: mutmut sobre token_signing |
| RC-003 concurrencia | implementada-por-validar | backup atomic publish (stage único+os.replace+entropy en nombres) — colisión mismo-segundo e interleaving eliminados; tests: backups simultáneos válidos, sin litter, exactly-one-winner claim |
| RC-004 performance baseline | implementada-por-validar | baseline medido en Pi real (boot 43.8s, API ~3ms, fleet 110MB); protocolo completo como drill |
| RC-001/002/005/006/007/008 | pendiente | upgrade matrix multi-versión, e2e matrix, soak 24-72h, chaos, bug bar, RC — requieren versiones previas publicadas y ventanas |
| CI-001..004 | implementada-por-validar | pipelines existentes verificados: diff-cover 95% PR, per-risk floors, mutation testing, clean-install matrix, release con tag firmado, gitleaks/scorecard/dependency-review |
| DOC-001 sitio documentación | pendiente | mkdocs/CI-publishing infra — diferible honestamente; las guías existen en repo navegable |
| DOC-002 instalación | completada | docs/installation/guide.md — decisiones ordenadas, comandos verificados contra CLI real |
| DOC-003 administración | completada | docs/user-guide/administration.md — operadores/sesiones/backup/restore/update/certs/retención/emergencia |
| DOC-004 seguridad | completada | docs/security/guide.md — capa operativa sobre threat model |
| DOC-005 troubleshooting | completada | docs/user-guide/troubleshooting-by-symptom.md — por síntoma con estructura exigida (diagnóstico/esperado/segura/destructiva-marcada/escalado) |
| DOC-006 desarrollo | completada | docs/developer/guide.md — mapa contributor con recetas add-a-thing |
| UX-001 primer acceso | pendiente | **el gap real restante**: no existe wizard de setup — dimensionado como el trabajo UI mayor para gate v0.8 |
| UX-002..005 | implementada-por-validar | evidencia en docs/project/ux-a11y-audit.md — job system, session handling, terminal reconnection |
| A11Y-001 | implementada-por-validar | axe-core sweep automatizado en todas las superficies admin; pase manual lector pantalla pendiente RC |
| §14 evidence layout | completada | docs/evidence/v0.3.0/test-summary.md — postmortem harness + inventario defectos del ciclo |

### Defectos reales cazados en esta sesión (registro)

1. **Harness false-green**: skips contaban como PASS — potencialmente meses de corridas sin ejecutar tests Python. Validación: primera corrida honesta cazó inmediatamente un drift real.
2. **ZstdError escape** en verify_backup — backup corrupto crasheaba verify (fuzzing dirigido).
3. **_parse_header non-dict**: JSON escalar válido violaba contrato de tipo (hypothesis).
4. **Race backups concurrentes**: colisión nombres mismo-segundo + publish no atómico (RC-003).
5. **config_migration 0% cobertura** — módulo compartido CLI/API sin tests directos (QA-001).
6. **Plugin registry drift** — dns_updater nunca pineado en contrato attack-surface.
7. **H-1 arquitectónico**: NoNewPrivileges × sudo isolation incompatibles (HARD-002).

### Lo que queda para 1.0.0 (honesto)

- **UX-001** setup wizard — único trabajo de implementación grande restante
- **RC-001..008**: upgrade matrix/soak/chaos/bug-bar — necesitan versiones publicadas y ventanas de mantenimiento
- **FREEZE-003** backup compat multi-versión — testeable cuando exista v0.4+
- **Bloqueados externos**: auditoría independiente, drills host físicos, tags firmados (decisión propietario), DOC-001 site infra
