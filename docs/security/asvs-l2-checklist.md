# OWASP ASVS 4.0.3 — Nivel 2: evaluación de cumplimiento

Evaluación de VNC Remote Secure contra los capítulos relevantes de
OWASP Application Security Verification Standard 4.0.3 en **Nivel 2**
(aplicaciones con datos sensibles / B2B). No es una certificación
externa: es auto-evaluación con evidencia verificable en el código.
Última revisión: 2026-12.

Leyenda: ✅ cumple · 🟡 parcial/mático · ❌ no cumple · ➖ no aplica

## V2 — Authentication

| Req | Estado | Evidencia |
|---|---|---|
| 2.1.x Password security (longitud, sin listas negras de caracteres, brechas) | ✅ | `core/validation.py` rechaza defaults y contraseñas débiles (`validate_password`); longitudes mínimas por campo en `backend/schemas.py` |
| 2.2.x Anti-automation: rate limit, lockout progresivo | ✅ | `security/rate_limit.py` + lockout persistente en backend compartido; fail2ban en Linux |
| 2.3.x Credential recovery sin secretos estáticos | ✅ | Recovery codes single-use (`secrets recovery-codes`); sin preguntas de seguridad |
| 2.4.x Almacenamiento: hash moderno, salt por usuario | ✅ | Passkeys (WebAuthn) como factor principal; contraseñas con hashing moderno en `security/credentials.py` |
| 2.5.x Gestión de credenciales (rotación, revocación) | ✅ | `security/secret_rotation.py`; revocación live de sesiones vía registry |
| 2.7.x Out-of-band / MFA | ✅ | TOTP con protección anti-replay (single-use dentro de la ventana de drift) en login y step-up |
| 2.8.x Step-up / re-autenticación para acciones sensibles | ✅ | Grants single-use ligados a operación+recurso+sesión, TTL 120 s (ADR-0013); recency solo en eventos de credencial |
| 2.10.x Sin secretos en URLs/history | ✅ | Tokens de share en fragmento `#t=`; autologin noVNC inyecta en el cuerpo del script, nunca URL (ADR-0015) |

Gap conocido: `TOTP_SECRET` sin provisionar + `MFA_REQUIRED=false` → el gate
TOTP a nivel app es no-op hasta aprovisionarse; Authelia provee el 2FA real
en el borde (deployment concreto del homelab). Documentado en ADR-0012.

## V3 — Session Management

| Req | Estado | Evidencia |
|---|---|---|
| 3.2.x Tokens de sesión generados con CSPRNG, longitud suficiente | ✅ | `secrets.token_hex`; ids de sesión/grant aleatorios |
| 3.3.x Cookies: HttpOnly, Secure, SameSite | ✅ | `SameSite=Strict` en cookies de operador (`vnc_op`, `vnc_csrf`, `vnc_session`); ephemeral sigue `SESSION_SAMESITE` |
| 3.4.x Invalidación server-side en logout | ✅ | `session.logout` revoca server-side (catalogado); logout de operador verificado por e2e |
| 3.5.x Timeout idle/absoluto | ✅ | TTLs de sesión + idle timeouts en `security/ephemeral_sessions.py`; expiración verificada por tests |
| 3.6.x Re-autenticación ante cambio de contexto | ✅ | Step-up grants para operaciones destructivas y `open_terminal` |
| 3.7.x Fijación de sesión / rotación post-auth | ✅ | Cookies regeneradas en login (`session exchange`); tests de ciclo login/logout |
| 3.8.x Protección CSRF en todos los mutantes | ✅ | `vnc_csrf` + X-CSRF-Token por sesión, validación Origin/Sec-Fetch-Site; tests e2e de rechazo cruzado |

Gap conocido: session-IP binding es **opt-in** (`_op_bind_ip`) — ADR-0012
documenta por qué (NAT/roaming en despliegues domésticos).

## V4 — Access Control

| Req | Estado | Evidencia |
|---|---|---|
| 4.1.x Verificación server-side en cada request | ✅ | `auth_gateway` conectado a todos los handlers; capability gating por ruta en `api_v1` |
| 4.2.x Catálogo de operaciones explícito | ✅ | `engine/domain/operations.py` — permiso, política de auth, modo, audit y reversibilidad declarados; contrato testeado contra rutas reales |
| 4.3.x Mínimo privilegio en procesos | ✅ | Desktop/terminal como usuarios restringidos dedicados (ADR-0014); loopback binding (ADR-0002) |
| 4.4.x Permisos granulares de invitados | ✅ | Permisos por share link (view-only RFB filtrado a nivel protocolo — `services/rfb_filter`) |
| 4.5.x Tests de autorización negativa | ✅ | Tests de denegación en `test_terminal.py`/`test_api_v1.py`; e2e de CSRF |

## V5 — Validation, Sanitization and Encoding

| Req | Estado | Evidencia |
|---|---|---|
| 5.1.x Validación server-side con esquema estricto | ✅ | Pydantic `extra='forbid'` en todos los bodies (`backend/schemas.py`) |
| 5.3.x Encoding/output correcto por contexto | ✅ | Escapes de exposición Prometheus validados por tests (quote/newline); sanitización de errores |
| 5.5.x Deserialización segura | ✅ | JSON only vía pydantic; sin pickle/yaml.load inseguro en paths de red |

## V6 — Stored Cryptography

| Req | Estado | Evidencia |
|---|---|---|
| 6.2.x Algoritmos modernos, sin custom crypto | ✅ | `security/token_signing.py` (HMAC); VNC DES documentado como limitación de protocolo, nunca como feature de seguridad |
| 6.4.x Gestión de secretos fuera del código | ✅ | `.env` gitignored, gitleaks en CI, rotación soportada |

## V7 — Error Handling and Logging

| Req | Estado | Evidencia |
|---|---|---|
| 7.1.x Errores sin secretos ni internals | ✅ | Sanitización de errores + `_SecretScrubFilter` en logging (testeado end-to-end) |
| 7.2.x Audit trail de eventos de seguridad | ✅ | `security/audit.py` con cadena SHA-256 tamper-evident + `verify_chain()` |
| 7.3.x Protección contra log injection | ✅ | Redacción centralizada (`security/redaction.py`) |
| 7.4.x Time sync / formato consistente | ✅ | ISO timestamps estructurados; JSON logging opcional |

## V8 — Data Protection

| Req | Estado | Evidencia |
|---|---|---|
| 8.2.x Datos sensibles no en caché/history | ✅ | Fragment tokens + replaceState inmediato en SharePage |
| 8.3.x Mínimo retorno de datos por endpoint | ✅ | Contratos OpenAPI con schemas exactos; tests de contrato |

## V9 — Communications

| Req | Estado | Evidencia |
|---|---|---|
| 9.1.x TLS en todo tráfico externo | ✅ | nginx único punto de entrada TLS; `--ssl-only` noVNC; loopback interno |
| 9.2.x Certificados válidos/renovables | ✅ | certbot/Let's Encrypt o self-signed con 600; gauge de días de expiración en métricas |

## V12 — Files and Resources

| Req | Estado | Evidencia |
|---|---|---|
| 12.3.x Límites de tamaño en uploads | ✅ | Rate limits + límites de body en rutas; validación de paths en files API |
| 12.4.x Path traversal prevention | ✅ | `_resolve_static` con realpath confinado al root; files API confinada |

## V13 — API and Web Service

| Req | Estado | Evidencia |
|---|---|---|
| 13.1.x Schema validation en cada endpoint | ✅ | OpenAPI spec + tests de contrato (`test_openapi_contract.py`) + parity matrix |
| 13.2.x CSRF en APIs con cookies | ✅ | Ver V3.8 |
| 13.3.x Rate limiting por ruta | ✅ | Scopes por ruta en `_ROUTES` de `api_v1` |
| 13.7.x WebSocket auth+origin validation | ✅ | Origin allow-list estricta; WS registrados para revocación live |

## Resumen

| Capítulo | Estado global |
|---|---|
| V2 Authentication | ✅ con gap documentado (provisioning TOTP) |
| V3 Session Management | ✅ con gap documentado (IP binding opt-in) |
| V4 Access Control | ✅ |
| V5 Validation | ✅ |
| V6 Cryptography | ✅ |
| V7 Error/Logging | ✅ |
| V8 Data Protection | ✅ |
| V9 Communications | ✅ |
| V12 Files | ✅ |
| V13 API/WS | ✅ |

**Veredicto**: cumplimiento sustancial de ASVS L2 en los capítulos
aplicables, con dos gaps documentados y aceptados (TOTP provisioning
delegado a Authelia en el despliegue real; IP binding opt-in por NAT).

### Trabajo pendiente para auditoría externa

1. Revisión independiente del modelo de grants (ADR-0013) por un tercero.
2. Cobertura fuzzing de payloads WS y bodies JSON (`atheris`) — backlog.
3. Pen-test manual de la superficie `stepup-bound` (race conditions reales
   concurrentes multi-proceso contra sqlite compartido).
