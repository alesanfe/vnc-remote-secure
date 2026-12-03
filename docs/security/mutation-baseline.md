# Mutation testing baseline — clasificación de supervivientes

Medición: 2026-12, mutmut 3.x, scope `token_signing.py` +
`step_up_auth.py` (316 mutantes, 2.5 mut/s en Pi 5).

## Resultados globales

| Módulo | Mutantes | Supervivientes | Score |
|---|---|---|---|
| token_signing.py | 65 | 5 | **92.3% killed** |
| step_up_auth.py | 251 | ~110 | ~56% killed |

## token_signing — 5 supervivientes: equivalentes probados

`'utf-8'`→`'UTF-8'` y `'ascii'`→`'ASCII'` (Python normaliza nombres de
codec), trailing-comma, `or`→`and` en guardia redundante. Sin gaps
reales — el gate estricto (>5) es correcto para este módulo.

## step_up_auth — ~110 supervivientes: clasificación

Distribución: `consume_step_up` 43, `needs_step_up` 12,
`record_auth_time` 11, `grant_step_up` 10, `require_step_up` 9,
`_deny` 6, `_metric` 5, resto menores.

### Clase A — observabilidad (la mayoría): equivalentes para seguridad

- Razones de `_deny(...)` mutadas (`"no_grant"`→`None`/`"XX..XX"`):
  solo cambia la **etiqueta de la métrica**, no el booleano de
  seguridad. Los tests aserten outcome (deny), no etiquetas.
- Argumentos de `logger.debug(...)` mutados: logging es best-effort
  por diseño.
- Etiquetas de `_metric(...)`: mismo razonamiento.

**No son gaps de seguridad** — matarlos exigiría ~40 tests asertando
strings de log/métrica, de valor marginal. Se aceptan como baseline.

### Clase B — fontanería defensiva: equivalentes estructurales

- Argumentos de `set_if_absent`/`delete` mutados: las aridades rotas
  caen en el `except` fail-closed → mismo booleano; la variante de ttl
  por defecto no rompe single-use (la fila del grant se borra tras
  consumir).
- Defaults de argumentos (`resource=""`→`"XXXX"`): equivalentes cuando
  grant y consume usan el mismo default consistentemente.

### Clase C — gaps reales YA cerrados (2026-12)

Encontrados por este análisis y corregidos en el mismo ciclo:

1. **Payload sin clave `sid`** era consumible por un caller con sid
   vacío (`.get("sid","")` equiparaba missing con unbound). Ahora:
   missing/null → `_deny` directo — fail closed
   (`test_grant_payload_missing_sid_key_denied`).
2. **Grants legacy con `sid: null`** (minteados antes del fix de
   binding) — ahora denegados para todo caller
   (`test_legacy_null_sid_grant_not_consumable`).

### Trabajo futuro para subir el score

1. Tests que asertan etiquetas de métricas de denegación (mata Clase A
   parcialmente) — valor medio, ruido alto.
2. Tests de boundary en `needs_step_up` TTL exacto con time_machine
   granular.
3. Evaluar `mutmut` con `--no-mutate` de líneas de logging si el
   ruido supera el beneficio (config `do_not_mutate`).

## Gate de CI

`SURVIVED > 115` falla el job (5 token_signing + ~110 step_up_auth
baseline). Cualquier superviviente NUEVO indica cambio de comportamiento
no pineado por tests — revisar contra esta clasificación antes de
subir el baseline.
