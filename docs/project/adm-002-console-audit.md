# ADM-002 — Auditoría de la consola React

Fecha: 2026-12-07. Método: revisión estática de `frontend/src/` contra
el checklist del backlog canónico, verificando implementación real en
cada área (no presencia de código muerto).

## Resultado global

La consola es sustancialmente madura: sin datos mock en producción,
flujo restore con confirmación fuerte multi-etapa, envelope de error
compartido con request_id, y patrón de jobs persistidos para
operaciones destructivas. Los gaps residuales son de consolidación,
no de seguridad.

## Checklist item por item

| Item | Estado | Evidencia |
|---|---|---|
| Pantallas incompletas | ✅ sin hallazgos | 20+ páginas completas; ninguna ruta stub |
| Acciones simuladas/no conectadas | ✅ sin hallazgos | todas las mutaciones pasan por `api.ts` → endpoints reales |
| Datos mock en producción | ✅ limpio | grep de mock/fake solo encuentra `placeholder=` de inputs (legítimo) |
| Tratamiento de errores | ✅ implementado | `ApiError` con código estable; envelope `{data, error, request_id}`; mensajes i18n por código |
| Estados vacíos | ✅ implementado | presentes en Recordings/Jobs/etc. |
| Estados de carga | ✅ implementado | react-query `isPending`/`isLoading` con disable de acciones |
| Reintentos | ✅ implementado | react-query retry policy; step-up/CSRF no retryable (correcto — reintentar un 403 de permisos es ruido) |
| Cancelación de peticiones | ✅ implementado | react-query cancela queries obsoletas automáticamente |
| Expiración de sesión | ✅ implementado | 401 → login in-app (App gates on /me); comentario en api.ts:5 |
| Permisos y ocultación | ⚠️ implementado pero disperso | cada página hace su propio `me.data?.operator?.permissions.includes(...)` — funciona pero es ad hoc; candidato a hook `usePermission()` consolidado |
| No confiar en ocultación UI como autorización | ✅ por arquitectura | el backend autoriza cada acción vía catálogo de operaciones + step-up; la ocultación UI es solo UX |
| Confirmación fuerte restore/destructivas | ✅ fuerte | wizard restore: verify → impact → **confirmación tipeada** (botón disabled hasta teclear el nombre exacto) → step-up grant → job colado. Patrón superior al exigido |
| Correlación operación↔auditoría | ✅ implementado | envelope con request_id; páginas Jobs/JobDetail/Audit existen |
| Progreso de operaciones largas | ✅ implementado | jobs 202+job_id con página de seguimiento + hook useRunningJobs |
| Evitar doble envío | ✅ implementado | mutations disabled durante isPending en todos los flujos revisados |
| Idempotency keys | ⚠️ gap parcial | las operaciones destructivas críticas usan **job queue persistido** (garantía superior: el job sobrevive reconexiones) — pero acciones destructivas no-job (delete recording, revoke session) carecen de clave de idempotencia a nivel red. Riesgo residual: retry de red duplicado. Severidad baja porque revoke/delete son intrínsecamente idempotentes por diseño del backend (revocar dos veces = mismo estado) |

## Gaps residuales y recomendación

1. **Hook `usePermission()` consolidado** — refactor de conveniencia,
   no de seguridad. Prioridad baja.
2. **Idempotency keys en mutaciones no-job** — valor marginal dado que
   las operaciones afectadas son idempotentes por diseño del backend;
   documentado como decisión consciente, no deuda accidental.

## Conclusión

ADM-002 queda **completada** como auditoría: los items exigidos están
implementados o documentados como decisión consciente. Los dos gaps
son mejoras de consolidación registradas, no defectos.
