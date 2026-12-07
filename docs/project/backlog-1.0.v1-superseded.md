# Backlog maestro hacia v1.0.0

Tu planteamiento acierta en la definición de 1.0.0 como compromiso de estabilidad y operabilidad, no como acumulación ilimitada de funcionalidades. El backlog siguiente convierte esa visión en trabajo ejecutable, medible y auditable, separando lo que puede demostrarse automáticamente de lo que necesita validación sobre hosts reales.

Backlog maestro hacia v1.0.0
1. Principios y reglas del programa 1.0
1.1 Definición operativa de “Production Ready”

La versión 1.0.0 solo podrá publicarse cuando el proyecto pueda demostrar:

Una instalación nueva reproducible en cada plataforma soportada.
Actualización desde las versiones incluidas en la política de compatibilidad.
Rollback sin pérdida silenciosa de datos.
Restauración completa en un host limpio.
Contratos públicos estables y documentados.
Seguridad evaluada por una persona o entidad independiente.
Ausencia de vulnerabilidades críticas y altas conocidas.
Operación, diagnóstico y recuperación sin necesidad de leer el código.
Evidencias conservadas para cada criterio de salida.
Una política explícita sobre qué se soporta y qué no.
1.2 Clasificación de prioridades
Prioridad	SignificadoP0	Bloquea la publicación de 1.0.0 o puede provocar pérdida de datos, exposición de secretos o acceso no autorizado.
P1	Necesario para cumplir la definición de Production Ready.
P2	Mejora importante que puede aplazarse si existe una alternativa documentada.
P3	Conveniencia o mejora posterior a 1.0.
1.3 Estados recomendados
Proposed
Ready
In progress
Blocked
In review
Validation
Done
Deferred post-1.0
Risk accepted
1.4 Etiquetas recomendadas
milestone:0.3
milestone:0.4
milestone:0.5
milestone:0.6
milestone:0.7
milestone:0.8
milestone:rc
milestone:1.0

area:api
area:cli
area:frontend
area:auth
area:vnc
area:terminal
area:proxy
area:backup
area:restore
area:packaging
area:systemd
area:observability
area:documentation
area:security
area:supply-chain
area:testing

priority:P0
priority:P1
priority:P2
priority:P3

type:feature
type:bug
type:security
type:test
type:documentation
type:refactor
type:release
type:research

platform:debian
platform:ubuntu
platform:raspberry-pi
platform:windows

1.5 Definition of Done global

Una tarea no estará terminada solo porque el código haya sido fusionado. Salvo excepciones justificadas, deberá cumplir:

 Código implementado y revisado.
 Tests unitarios añadidos o actualizados.
 Tests de integración añadidos cuando exista interacción entre componentes.
 Test de regresión cuando la tarea corrija un bug.
 Documentación de usuario u operador actualizada.
 OpenAPI, ayuda CLI y configuración actualizadas cuando corresponda.
 Compatibilidad hacia atrás evaluada.
 Impacto en seguridad evaluado.
 Logs sin secretos ni datos sensibles.
 Manejo de errores probado.
 CI verde.
 Evidencia de validación adjunta.
 Entrada de CHANGELOG.md añadida.
 No introduce deuda crítica nueva.
2. EPIC-00: Gobernanza, inventario y baseline

Objetivo: construir una imagen fiable del estado actual antes de seguir numerando versiones.

GOV-001 — Inventariar el estado real del producto

Prioridad: P0
 Release: pre-v0.3.0

 Inventariar todos los comandos públicos de vnc-remote.
 Inventariar endpoints HTTP y WebSocket.
 Inventariar componentes del frontend React.
 Inventariar servicios systemd instalados.
 Inventariar timers, sockets, paths y targets systemd.
 Inventariar archivos de configuración públicos.
 Inventariar variables de entorno.
 Inventariar formatos persistentes.
 Inventariar scripts de instalación, actualización y desinstalación.
 Inventariar operaciones disponibles en CLI, API y UI.
 Inventariar plataformas realmente probadas.
 Inventariar sistemas de autenticación admitidos.
 Inventariar todos los documentos operativos existentes.

Entregable: docs/project/current-capabilities.md.

GOV-002 — Actualizar ROADMAP.md

Prioridad: P0

 Comparar cada elemento con el código actual.
 Marcar elementos completados.
 Dividir elementos parcialmente implementados.
 Eliminar duplicados.
 Marcar explícitamente lo aplazado después de 1.0.
 Asignar cada elemento pendiente a una versión.
 Añadir criterios de salida por versión.
 Añadir dependencias entre hitos.
 Añadir fecha de última revisión.
 Añadir responsable de mantenimiento del roadmap.
GOV-003 — Sanear CHANGELOG.md

Prioridad: P0

 Clasificar Unreleased en Added, Changed, Deprecated, Removed, Fixed y Security.
 Detectar cambios incompatibles.
 Detectar correcciones que deben tener CVE o aviso de seguridad.
 Eliminar entradas duplicadas o demasiado internas.
 Referenciar issues o pull requests.
 Identificar cambios que requieren migración.
 Decidir qué cambios forman parte de v0.3.0.
 Crear una sección de migración cuando corresponda.
 Añadir enlaces de comparación entre tags.
GOV-004 — Resolver la versión siguiente

Prioridad: P0

 Adoptar Semantic Versioning.
 Documentar cómo se aplica SemVer durante 0.x.
 Clasificar la eliminación de compatibilidad acumulada.
 Confirmar que la siguiente versión será 0.3.0.
 Sincronizar versión en todos los archivos.
 Añadir un test que detecte versiones inconsistentes.
 Generar la versión desde una única fuente de verdad.
GOV-005 — Crear matriz de deuda técnica

Prioridad: P1

Campos mínimos:

ID.
Descripción.
Área.
Impacto operativo.
Impacto de seguridad.
Probabilidad.
Severidad.
Coste estimado.
Mitigación temporal.
Versión objetivo.
Responsable.
Fecha límite.
Estado de aceptación.
GOV-006 — Crear registro de riesgos de 1.0

Incluir como mínimo:

Dependencia excesiva de DuckDNS.
Fallos de actualización o rollback.
Pérdida o corrupción de secretos.
Restauraciones no verificadas en host limpio.
Inconsistencias CLI/API/UI.
Contratos persistentes aún no congelados.
Dependencias frontend no reproducibles.
Diferencias entre x86_64 y aarch64.
Falsos positivos del watchdog.
Configuraciones inseguras en reverse proxies.
Sesiones WebSocket huérfanas.
Falta de auditoría independiente.
Ausencia de pruebas bajo presión de disco.
Rotación de secretos incompleta.
Dependencia de conocimiento tácito.
GOV-007 — Definir política de soporte
 Duración de soporte para 0.x.
 Soporte mínimo de 1.0.x.
 Política de backports.
 Política de parches de seguridad.
 Versiones de Python admitidas.
 Distribuciones admitidas.
 Arquitecturas admitidas.
 Navegadores admitidos.
 Estado exacto de Windows.
 Política para instalaciones modificadas.
 Responsabilidad sobre Authelia y otros componentes externos.
Criterios de salida de la fase 0
 No hay funciones existentes marcadas falsamente como pendientes.
 Cada elemento pendiente tiene versión o estado post-1.0.
 Unreleased está limpio y clasificable.
 La siguiente versión está acordada.
 Existe una única fuente de versión.
 Deuda y riesgos están registrados.
 La baseline puede ser revisada por una persona ajena al desarrollo.
3. v0.3.0: Reliability y consolidación

Objetivo: estabilizar lo existente y publicar pronto una baseline fiable.

REL-001 — Integrar health checks con systemd

Prioridad: P0

 Definir qué significa healthy, degraded, failed y unknown.
 Separar disponibilidad del proceso de disponibilidad funcional.
 Implementar health checks por servicio.
 Definir timeouts independientes.
 Definir número de reintentos.
 Añadir jitter para evitar comprobaciones sincronizadas.
 Impedir reinicios en bucle.
 Añadir límites con StartLimitIntervalSec y StartLimitBurst.
 Registrar motivo exacto del fallo.
 Exponer última comprobación satisfactoria.
 Exponer latencia del health check.
 Documentar degradación parcial.
 Probar proceso activo pero servicio no funcional.
 Probar timeout.
 Probar dependencia caída.
 Probar recuperación automática.
REL-002 — Endurecer el watchdog
 Crear una matriz servicio → condición → acción.
 No reiniciar servicios sanos por fallo de una dependencia no crítica.
 Aplicar backoff exponencial.
 Establecer máximo de reinicios por ventana.
 Emitir alerta al superar el máximo.
 Evitar que el watchdog se reinicie a sí mismo incorrectamente.
 Añadir modo de diagnóstico sin acciones.
 Añadir pruebas de falsos positivos.
 Probar reloj incorrecto y saltos de tiempo.
 Probar CPU saturada.
 Probar disco lleno.
 Probar DNS temporalmente inaccesible.
 Probar reverse proxy caído.
 Probar backend saludable con frontend no disponible.
REL-003 — Despliegue selectivo de servicios
 Mapear cambios de archivos a servicios afectados.
 Reiniciar terminal sin reiniciar VNC.
 Reiniciar noVNC sin invalidar innecesariamente sesiones.
 Recargar nginx cuando sea suficiente.
 Usar nginx -t antes de recargar.
 Restaurar automáticamente la configuración anterior si la validación falla.
 Mantener estado de operación para recuperarse tras interrupciones.
 Añadir --dry-run.
 Añadir salida estructurada JSON.
 Registrar qué servicios se reiniciaron y por qué.
 Probar actualización con sesiones activas.
REL-004 — Cerrar regresiones VNC
 VNC inicia tras instalación limpia.
 VNC inicia tras reinicio del host.
 VNC recupera un proceso muerto.
 VNC distingue display ocupado de proceso obsoleto.
 Limpia PID files obsoletos de forma segura.
 Valida permisos del directorio runtime.
 Valida resolución y profundidad de color.
 No expone el puerto VNC al exterior por defecto.
 Detecta conflictos de display y puerto.
 Produce errores accionables.
 Añadir test de regresión para cada fix reciente.
REL-005 — Cerrar regresiones de terminal
 Terminal inicia tras instalación limpia.
 WebSocket de terminal valida autenticación.
 WebSocket cierra correctamente al expirar la sesión.
 El proceso hijo termina al cerrar la conexión.
 No quedan procesos huérfanos.
 Tamaño de terminal se propaga correctamente.
 Manejo de señales probado.
 Entrada binaria y UTF-8 probadas.
 Límites de conexiones concurrentes definidos.
 Errores terminales no revelan comandos o secretos.
 Reconexión con comportamiento explícito.
REL-006 — Cerrar regresiones de nginx
 Configuración validada antes de aplicarse.
 Headers Upgrade y Connection correctos.
 Timeouts WebSocket documentados.
 Límite de tamaño de petición definido.
 Cabeceras de seguridad revisadas.
 Caché desactivada para contenido sensible.
 Assets estáticos con caché versionada.
 IP de cliente tratada de manera segura.
 Lista de proxies de confianza explícita.
 No confiar ciegamente en X-Forwarded-*.
 Página de error no filtra detalles internos.
REL-007 — Estabilizar doctor
 Clasificar resultados como PASS, WARN, FAIL y SKIP.
 Definir qué resultados bloquean.
 Añadir modo humano.
 Añadir --json.
 Añadir código de salida estable.
 Comprobar systemd.
 Comprobar puertos.
 Comprobar DNS.
 Comprobar certificados.
 Comprobar permisos.
 Comprobar espacio en disco e inodos.
 Comprobar secretos.
 Comprobar reverse proxy.
 Comprobar frontend.
 Comprobar API.
 Comprobar VNC.
 Comprobar terminal.
 Ocultar valores sensibles.
 Proponer solución para cada fallo conocido.
REL-008 — Estabilizar status
 Distinguir servicio parado, fallido, degradado y desconocido.
 No considerar saludable solo porque el proceso exista.
 Mostrar dependencias degradadas.
 Añadir salida JSON estable.
 Añadir timestamp de evaluación.
 Añadir versión desplegada.
 Añadir estado de migraciones.
 Añadir estado de certificados.
 Añadir estado del último backup.
 Evitar falsos negativos durante arranque.
 Documentar códigos de salida.
REL-009 — Validar backup, verify y restore
 Crear backup consistente con servicios activos.
 Definir qué componentes requieren quiesce.
 Incluir manifiesto.
 Incluir versión de esquema.
 Incluir checksums por archivo.
 Verificar integridad.
 Detectar archivos ausentes.
 Detectar archivos adicionales no permitidos.
 Detectar truncamiento.
 Restaurar en directorio temporal.
 Validar antes del reemplazo.
 Hacer cambio atómico cuando sea posible.
 Mantener copia del estado anterior.
 Recuperarse de una restauración interrumpida.
 No incluir secretos sin protección explícita.
 Documentar qué secretos quedan fuera.
 Añadir pruebas con backup corrupto.
 Añadir pruebas con versión incompatible.
 Añadir pruebas de falta de espacio.
REL-010 — Upgrade 0.2.0 → 0.3.0
 Automatizar creación de entorno 0.2.0.
 Cargar datos representativos.
 Crear sesiones, operadores y configuración.
 Ejecutar backup previo.
 Actualizar a 0.3.0.
 Validar servicios.
 Validar datos.
 Validar frontend.
 Validar terminal y escritorio.
 Validar auditoría.
 Ejecutar rollback.
 Validar retorno funcional a 0.2.0.
 Documentar cambios incompatibles.
REL-011 — Release engineering de v0.3.0
 Versión sincronizada.
 Changelog cerrado.
 Guía de migración publicada.
 Todos los tests verdes.
 Artefactos generados por CI.
 Checksums publicados.
 Tag firmado.
 Release notes con riesgos conocidos.
 Validación post-release.
 Procedimiento de retirada de release defectuosa.
Gate v0.3.0
 bash tests/run_tests.sh verde.
 doctor sin fallos bloqueantes.
 status sin falsos negativos conocidos.
 Backup, verify y restore demostrados.
 Upgrade y rollback desde 0.2.0 ejecutados.
 Cero regresiones P0/P1 abiertas.
 Tag firmado v0.3.0.
4. v0.4.0: Administración, paridad y arquitectura extensible
ADM-001 — Matriz de paridad CLI/API/UI

Crear una matriz con:

Operación.
Endpoint.
Comando CLI.
Vista o acción UI.
Permiso requerido.
Requiere step-up.
Confirmación destructiva.
Estado de prueba.
Documentación.

Operaciones mínimas:

 Estado general.
 Estado de servicios.
 Inicio, parada y reinicio.
 Health checks.
 Creación de backup.
 Verificación de backup.
 Restauración.
 Gestión de sesiones.
 Revocación de sesiones.
 Gestión de operadores.
 Roles y permisos.
 Consulta de grabaciones.
 Eliminación de grabaciones.
 Configuración.
 Certificados.
 Actualización.
 Rollback.
 Logs y diagnósticos.
 Eventos de auditoría.
ADM-002 — Auditar la consola React existente
 Detectar pantallas incompletas.
 Detectar acciones simuladas o no conectadas.
 Eliminar datos mock de producción.
 Revisar tratamiento de errores.
 Revisar estados vacíos.
 Revisar estados de carga.
 Revisar reintentos.
 Revisar cancelación de peticiones.
 Revisar expiración de sesión.
 Revisar permisos y ocultación de acciones.
 No confiar en ocultación UI como autorización.
 Añadir confirmación fuerte para restore y operaciones destructivas.
 Añadir correlación de operación con auditoría.
 Mostrar progreso de operaciones largas.
 Evitar doble envío de acciones.
 Añadir idempotency keys donde proceda.
ADM-003 — Usar OpenAPI como contrato
 Completar esquemas de entrada y salida.
 Documentar errores.
 Documentar autenticación.
 Documentar permisos.
 Documentar paginación.
 Documentar filtros.
 Documentar estados asíncronos.
 Generar tipos TypeScript.
 Impedir divergencia manual.
 Validar especificación en CI.
 Ejecutar contract tests.
 Detectar breaking changes.
 Publicar OpenAPI versionado.
ADM-004 — Modelo de errores compartido

Definir un formato estable:

{
  "error": {
    "code": "SESSION_EXPIRED",
    "message": "La sesión ha expirado",
    "request_id": "…",
    "details": {}
  }
}

 Códigos estables y documentados.
 Mensajes seguros.
 request_id correlacionable.
 Detalles validados.
 Sin stack traces en producción.
 Mapeo API → CLI.
 Mapeo API → UI.
 Mensajes accionables.
 Localización futura posible sin convertir el texto en contrato.
ADM-005 — Abstracción DNS

Definir interfaz mínima:

validate_config()
get_current_record()
update_record()
verify_propagation()
delete_managed_record()
redact_config()
diagnose()

Backends iniciales:

 DuckDNS.
 Cloudflare.
 DNS manual/BYO-DNS.
 Modo certificado autofirmado.
 Mock provider para pruebas.

Requisitos:

 Secretos nunca expuestos en logs.
 Timeouts definidos.
 Reintentos limitados.
 Backoff exponencial.
 Manejo de rate limits.
 Prueba de propagación.
 Operaciones idempotentes.
 Errores normalizados.
 Migración automática de DuckDNS existente.
 Documentación para crear nuevos providers.
ADM-006 — Modelo oficial de Authelia/forward-auth
 Publicar arquitectura de referencia.
 Proporcionar configuración mínima segura.
 Definir headers confiables.
 Eliminar headers entrantes no confiables.
 Definir red o proxy de confianza.
 Documentar MFA.
 Documentar sesión y logout coordinado.
 Documentar step-up.
 Documentar recuperación administrativa.
 Documentar fallo de Authelia.
 Probar bypass directo al backend.
 Probar spoofing de headers.
 Probar expiración de sesión.
 Probar revocación.
 Declarar OIDC embebido fuera de 1.0.
ADM-007 — Política de compatibilidad de API
 Definir qué es API pública.
 Definir cambios compatibles.
 Definir cambios incompatibles.
 Definir ciclo de deprecación.
 Definir headers de deprecación si se emplean.
 Definir ventana mínima de migración.
 Definir estrategia /api/v1.
 Definir compatibilidad durante RC.
 Crear test automático de breaking changes.
 Añadir documento docs/policies/api-versioning.md.
ADM-008 — Política de compatibilidad CLI
 Identificar comandos públicos.
 Congelar nombres antes del RC.
 Definir códigos de salida.
 Definir formato JSON.
 Mantener salida humana fuera del contrato estricto.
 Definir política de aliases y deprecaciones.
 Evitar prompts en modo no interactivo.
 Proporcionar --yes, --dry-run y --json cuando proceda.
 Normalizar stdout y stderr.
 Añadir snapshots de ayuda CLI.
Gate v0.4.0
 Todas las operaciones críticas tienen propietario CLI/API/UI.
 La autorización se prueba en backend.
 React usa tipos generados desde OpenAPI.
 No existen acciones críticas silenciosamente simuladas.
 DNS está desacoplado de DuckDNS.
 Authelia tiene deployment de referencia probado.
 Políticas API y CLI están publicadas.
 Tag firmado v0.4.0.
5. v0.5.0: Distribución e instalación reproducible
PKG-001 — Paquete .deb

Prioridad: P0

 Definir nombre y metadatos.
 Definir dependencias obligatorias.
 Definir dependencias recomendadas.
 Implementar preinst.
 Implementar postinst.
 Implementar prerm.
 Implementar postrm.
 Evitar acciones destructivas en uninstall.
 Mantener datos en purge solo cuando se solicite.
 Registrar usuarios y grupos del sistema.
 Aplicar permisos correctos.
 Instalar unidades systemd.
 Ejecutar systemctl daemon-reload.
 Gestionar conffiles.
 Probar instalación.
 Probar reinstalación.
 Probar upgrade.
 Probar downgrade soportado.
 Probar remove.
 Probar purge.
 Validar con lintian.
PKG-002 — Soporte de arquitecturas
 amd64.
 arm64.
 Determinar si armhf queda soportada o excluida.
 Evitar dependencias implícitamente específicas de x86.
 Verificar binarios frontend idénticos cuando proceda.
 Probar en Raspberry Pi real.
 Publicar arquitectura de cada artefacto.
PKG-003 — Tarball reproducible
 Contenido determinista.
 Orden estable.
 Timestamps normalizados.
 Propietarios normalizados.
 Sin archivos locales.
 Sin secretos.
 Sin cachés.
 Sin node_modules.
 Sin entornos virtuales.
 Hash reproducible entre dos builds limpios.
 Instrucciones de instalación.
 Manifiesto de contenido.
PKG-004 — GitHub Releases
 .deb por arquitectura.
 Tarball si se mantiene.
 SHA256SUMS.
 Firma de checksums.
 SBOM.
 Provenance/attestation.
 Release notes.
 Guía de upgrade.
 Guía de rollback.
 Known issues.
 Enlace a documentación versionada.
PKG-005 — Ansible mínimo
 Rol idempotente.
 Instalación desde paquete.
 Configuración segura.
 Gestión de secretos externos.
 Modo check.
 Handlers selectivos.
 No reiniciar servicios sin necesidad.
 Upgrade con backup previo.
 Rollback documentado.
 Molecule tests o equivalente.
 Inventario de ejemplo.
 Variables documentadas.
 Soporte de Debian, Ubuntu y Raspberry Pi OS.
PKG-006 — Instalación desatendida
 Modo no interactivo.
 Configuración mediante archivo.
 Validación previa.
 Fallo temprano ante valores inválidos.
 Salida JSON opcional.
 Código de salida fiable.
 Sin secretos en argumentos de proceso.
 Compatible con CI y cloud-init cuando resulte aplicable.
 Idempotencia.
 Rollback ante instalación parcial.
PKG-007 — Upgrade desatendido
 Preflight de compatibilidad.
 Verificar espacio libre.
 Verificar versión origen.
 Crear backup.
 Verificar backup.
 Descargar artefacto.
 Verificar checksum y firma.
 Aplicar migraciones.
 Reiniciar selectivamente.
 Ejecutar smoke tests.
 Confirmar nueva versión.
 Rollback automático si falla el gate.
 Conservar logs de operación.
 Evitar actualizaciones concurrentes mediante lock.
PKG-008 — Frontend reproducible
 Fijar versión de Node.js.
 Fijar gestor de paquetes.
 Usar lockfile obligatorio.
 Build con instalación limpia.
 Rechazar lockfile desactualizado.
 Evitar dependencias descargadas durante runtime.
 No incrustar secretos.
 Generar asset manifest.
 Verificar hashes.
 Publicar sourcemaps solo según política.
 Ejecutar dos builds limpios y comparar resultados.
 Documentar excepciones de no determinismo.
PKG-009 — Matriz de compatibilidad

Validar como mínimo:

 Debian 12 amd64.
 Debian 12 arm64.
 Ubuntu 22.04.
 Ubuntu 24.04.
 Raspberry Pi OS 64-bit.
 Raspberry Pi 4.
 Raspberry Pi 5.
 Firefox ESR.
 Firefox estable.
 Chromium/Chrome estable.
 Edge estable si se declara compatible.
 Python mínimo soportado.
 systemd mínimo soportado.
 nginx mínimo soportado.

Para Windows:

 Definir si es host, cliente o solo acceso LAN.
 No anunciar soporte de servidor si no está validado.
 Documentar limitaciones.
 Separar soporte experimental de soporte contractual.
PKG-010 — Test de instalación end-to-end

Secuencia obligatoria:

host limpio
→ instalar paquete
→ configurar
→ doctor
→ iniciar
→ abrir web
→ login
→ MFA si aplica
→ escritorio
→ terminal
→ backup
→ verify
→ upgrade
→ rollback
→ uninstall

Gate v0.5.0
 Instalación desde paquete en hosts limpios.
 Build reproducible.
 Upgrade desatendido probado.
 Rollback probado.
 Matriz publicada.
 Artefactos con hashes y firma.
 No existen pasos manuales ocultos.
 Tag firmado v0.5.0.
6. v0.6.0: Security hardening y auditoría externa
SEC-001 — Threat model formal

Cubrir:

Activos.
Actores.
Fronteras de confianza.
Entradas.
Flujos de datos.
Secretos.
Superficie HTTP.
Superficie WebSocket.
Acceso VNC.
Terminal.
Reverse proxy.
Backups.
Grabaciones.
Actualizaciones.
Integraciones DNS.
Authelia.
Host local.
Administrador mal configurado.

Usar STRIDE o metodología equivalente y mantener:

Amenaza.
Escenario.
Impacto.
Probabilidad.
Mitigación.
Test.
Riesgo residual.
Responsable.
SEC-002 — Preparar paquete para auditoría
 Alcance exacto.
 Diagrama de arquitectura.
 Diagrama de flujos de autenticación.
 Entorno reproducible.
 Datos de prueba.
 Cuentas por rol.
 Inventario de endpoints.
 Inventario de WebSockets.
 Modelo de permisos.
 Lista de secretos.
 Threat model.
 Historial de findings internos.
 Procedimiento de reporte.
 Contacto de seguridad.
 Ventana de retest.
SEC-003 — Autenticación
 Protección contra fuerza bruta.
 Rate limiting por identidad e IP cuando sea razonable.
 Password hashing seguro si hay credenciales propias.
 MFA validado.
 Recuperación de acceso segura.
 Sesiones revocables.
 Rotación de sesión tras elevar privilegios.
 Invalidación tras cambios sensibles.
 Logout real.
 No permitir session fixation.
 Comparaciones sensibles en tiempo constante cuando aplique.
 No filtrar existencia de usuarios innecesariamente.
SEC-004 — Cookies y sesiones
 Secure.
 HttpOnly.
 SameSite adecuado.
 Path mínimo.
 Domain no más amplio de lo necesario.
 Expiración absoluta.
 Expiración por inactividad.
 Rotación.
 Revocación.
 Persistencia segura.
 Atributos conservados durante renovación.
 Cookies antiguas eliminadas correctamente.
 Límite de sesiones por usuario definido.
 Vista y revocación de sesiones activas.
SEC-005 — CSRF
 Identificar todas las operaciones con estado.
 Tokens CSRF o diseño equivalente.
 Validación de Origin.
 Validación de Referer como defensa adicional cuando proceda.
 Verificar peticiones multipart.
 Verificar endpoints JSON.
 Verificar logout.
 Verificar acciones administrativas.
 No usar GET para operaciones mutables.
 Tests negativos automatizados.
SEC-006 — WebSockets
 Autenticación durante handshake.
 Autorización por recurso.
 Validación estricta de Origin.
 No aceptar wildcard en producción.
 Revalidar sesión cuando sea necesario.
 Cerrar al revocar sesión.
 Límites de mensaje.
 Límites de conexiones.
 Límites de frecuencia.
 Timeout de inactividad.
 Protección contra mensajes malformados.
 Limpieza de recursos.
 Auditoría de apertura y cierre.
 Pruebas Cross-Site WebSocket Hijacking.
 Pruebas de reconexión masiva.
SEC-007 — Autorización
 Matriz rol → permiso → recurso → acción.
 Deny by default.
 Autorización siempre en servidor.
 Comprobar acceso horizontal.
 Comprobar escalada vertical.
 Separar lectura, operación y administración.
 Step-up para restore, secretos, roles y actualizaciones.
 Registrar denegaciones relevantes.
 Pruebas por cada rol y endpoint.
 Pruebas con identidad deshabilitada.
 Pruebas con sesión revocada.
SEC-008 — Reverse proxy
 Backend no accesible directamente desde redes no confiables.
 Lista de proxies confiables.
 Sanitización de headers.
 Host header validado.
 TLS moderno.
 Redirección HTTP→HTTPS.
 HSTS según modelo de despliegue.
 CSP evaluada.
 X-Content-Type-Options.
 Referrer-Policy.
 Política de framing.
 Permisos de caché.
 Ocultar versiones innecesarias.
 Límites de cuerpo.
 Timeouts resistentes a abuso.
 Pruebas de request smuggling según componentes implicados.
SEC-009 — Secretos
 Inventario completo.
 Generación criptográficamente segura.
 Permisos mínimos.
 No almacenar en repositorio.
 No imprimir en logs.
 No pasar por línea de comandos.
 Redacción centralizada.
 Rotación documentada.
 Rotación probada.
 Revocación probada.
 Backup deliberado, no accidental.
 Comportamiento seguro si falta un secreto.
 Detección de secretos débiles o por defecto.
 Secret scanning en CI.
SEC-010 — Backup y restore seguro
 Evitar path traversal.
 Evitar symlink attacks.
 Validar propietarios y permisos.
 Validar esquema.
 Validar versión.
 No ejecutar contenido del backup.
 Limitar tamaño y expansión.
 Proteger contra decompression bombs.
 Validar checksum antes de restaurar.
 Confirmación reforzada.
 Registrar actor y resultado.
 Proteger secretos exportados.
 Evitar sobrescritura fuera de rutas permitidas.
 Ejecutar restore con privilegios mínimos.
SEC-011 — Grabaciones
 Autorización por grabación.
 No permitir enumeración predecible.
 Validar nombres y rutas.
 Retención documentada.
 Eliminación efectiva.
 Acceso y descarga auditados.
 Cache headers privados.
 No servir directamente desde directorio sin autorización.
 Limitar tamaño.
 Tratar metadatos como sensibles.
SEC-012 — Supply chain
 Dependencias Python bloqueadas.
 Dependencias Node bloqueadas.
 pip-audit o equivalente.
 Auditoría npm/pnpm/yarn conforme al gestor elegido.
 Dependabot o Renovate.
 Revisión de actualizaciones mayores.
 SBOM CycloneDX o SPDX.
 Attestation de build.
 Provenance SLSA si es viable.
 Tags firmados.
 Checksums firmados.
 Actions fijadas por commit SHA.
 Permisos mínimos en workflows.
 Protección de entornos.
 Evitar secretos en pull requests no confiables.
SEC-013 — Gestión de vulnerabilidades
 SECURITY.md.
 Canal privado de reporte.
 SLA de acuse.
 Clasificación CVSS.
 Proceso de embargo.
 Proceso de parche.
 Security advisories.
 Política de versiones afectadas.
 Plantilla de aviso.
 Coordinación CVE cuando corresponda.
 Retest del auditor.
SEC-014 — Cerrar TD-17
 Seleccionar revisor independiente.
 Acordar alcance.
 Congelar commit auditado.
 Entregar entorno.
 Recibir informe.
 Clasificar hallazgos.
 Corregir críticos.
 Corregir altos.
 Corregir o aceptar medios.
 Documentar bajos.
 Ejecutar retest.
 Publicar resumen no sensible.
 Cerrar formalmente TD-17.
Gate v0.6.0
 Auditoría independiente completada.
 Ningún finding crítico abierto.
 Ningún finding alto abierto.
 Hallazgos medios corregidos o aceptados formalmente.
 Retest completado.
 Threat model actualizado.
 Supply chain verde.
 Security policy publicada.
 Tag firmado v0.6.0.
7. v0.7.0: Disaster recovery, observabilidad y madurez operativa
DR-001 — Definir SLO, RTO y RPO

Propuesta inicial que deberá validarse:

Disponibilidad operativa objetivo: 99,5 % para despliegues soportados.
RPO objetivo de configuración y estado: ≤24 horas, configurable.
RTO de restauración completa: ≤2 horas en hardware soportado.
RTO de rollback de release: ≤30 minutos.
Detección de servicio crítico caído: ≤5 minutos.
Backup exitoso verificable: al menos diario.

No publicar estos valores como compromisos hasta medirlos.

DR-002 — Drill de host limpio
 Preparar host nuevo.
 Instalar exclusivamente desde artefactos publicados.
 Recuperar configuración.
 Recuperar estado.
 Recuperar secretos según procedimiento.
 Restaurar backup.
 Iniciar servicios.
 Ejecutar doctor.
 Validar login.
 Validar escritorio.
 Validar terminal.
 Validar operadores.
 Validar auditoría.
 Medir tiempo total.
 Registrar intervención manual.
 Registrar fallos y mejoras.
DR-003 — Drill de pérdida de .env
 Detectar ausencia.
 No arrancar con defaults inseguros.
 Regenerar plantilla.
 Identificar valores recuperables.
 Identificar valores no recuperables.
 Restaurar desde procedimiento documentado.
 Validar que no cambian identidades accidentalmente.
 Medir RTO.
 Actualizar runbook.
DR-004 — Drill de pérdida y rotación de secretos
 Secreto de sesión.
 Credenciales DNS.
 Secretos de integración.
 Certificados.
 Claves de firma internas si existen.
 Documentar impacto de invalidación.
 Forzar revocación de sesiones cuando proceda.
 Verificar que secretos antiguos dejan de funcionar.
 Verificar que los nuevos funcionan.
 Confirmar ausencia en logs.
DR-005 — Corrupción de shared state
 Corrupción parcial.
 Archivo truncado.
 JSON inválido.
 Versión desconocida.
 Permisos incorrectos.
 Propietario incorrecto.
 Escritura interrumpida.
 Disco lleno durante escritura.
 Recuperación desde copia consistente.
 Comportamiento fail-safe.
 Ausencia de overwrites destructivos automáticos.
DR-006 — Drill de rollback de release
 Rollback de binarios.
 Rollback de frontend.
 Rollback de configuración.
 Tratamiento de migraciones no reversibles.
 Compatibilidad de datos.
 Sesiones activas.
 Validación posterior.
 Tiempo medido.
 Puntos de no retorno documentados.
 Procedimiento de forward recovery.
OPS-001 — Runbook de fallo de Authelia
Síntomas.
Detección.
Diagnóstico.
Contención.
Acceso de emergencia.
Riesgos del bypass.
Recuperación.
Revocación del acceso temporal.
Validación.
Evidencias.
OPS-002 — Runbook de certificados
 Próxima expiración.
 Certificado expirado.
 Renovación fallida.
 DNS challenge fallido.
 Reloj incorrecto.
 Cadena incompleta.
 Certificado y clave no coinciden.
 Rollback.
 Validación externa.
OPS-003 — Runbook VNC
 Proceso no inicia.
 Display ocupado.
 Puerto ocupado.
 Archivo PID obsoleto.
 Permisos.
 Sesión negra.
 Resolución incorrecta.
 Proceso bloqueado.
 Reinicio controlado.
 Recogida de diagnóstico.
OPS-004 — Runbook noVNC y terminal
 HTTP funciona pero WebSocket no.
 WebSocket devuelve 401/403.
 Reverse proxy devuelve 502/504.
 Conexiones se cierran por timeout.
 Assets desactualizados por caché.
 Terminal deja procesos huérfanos.
 Recuperación sin reiniciar todo el stack.
OPS-005 — Runbook de disco lleno
 Umbrales de alerta.
 Inodos.
 Logs.
 Backups.
 Grabaciones.
 Temporales.
 Liberación segura.
 Evitar borrar el único backup válido.
 Comportamiento de servicios con escritura fallida.
 Recuperación de estado interrumpido.
OBS-001 — Logging estructurado
 Formato JSON opcional o predeterminado para servicio.
 Timestamp UTC.
 Nivel.
 Servicio.
 Evento.
 request_id.
 operation_id.
 Actor pseudonimizado cuando proceda.
 Resultado.
 Duración.
 Error normalizado.
 Redacción de secretos.
 Política de retención.
 Rotación.
OBS-002 — Métricas mínimas
 Estado de servicios.
 Reinicios.
 Restart loops.
 Sesiones activas.
 Sesiones creadas y cerradas.
 WebSockets activos.
 Fallos de handshake.
 Respuestas 401.
 Respuestas 403.
 Respuestas 5xx.
 Latencia API.
 Duración de backups.
 Resultado de backups.
 Duración de restores.
 Espacio en disco.
 Inodos.
 Expiración de certificados.
 Fallos DNS.
 Estado de última actualización.

Evitar etiquetas de alta cardinalidad como IDs de sesión o nombres arbitrarios.

OBS-003 — Alertas end-to-end
 Servicio no disponible.
 Reinicios repetidos.
 Tasa elevada de 5xx.
 Tasa anómala de 401/403.
 Backup ausente o fallido.
 Certificado próximo a expirar.
 Disco e inodos.
 Corrupción detectada.
 Restore fallido.
 Watchdog deshabilitado.
 Cola o proceso asíncrono bloqueado si existe.
 Alerta probada hasta el receptor final.
 Runbook vinculado desde cada alerta.
OBS-004 — Guías Prometheus/Grafana
 Endpoint de métricas seguro.
 Configuración de scrape.
 Dashboard de salud.
 Dashboard de sesiones.
 Dashboard de errores.
 Dashboard de backups.
 Dashboard de recursos del host.
 Alert rules de ejemplo.
 Recomendaciones de retención.
 Advertencias sobre datos sensibles.
QA-001 — Coverage ramp
 Medir baseline real.
 Evitar perseguir cobertura sin valor.
 Exigir cobertura alta en autorización, backup y migraciones.
 Establecer cobertura mínima por cambio.
 No permitir descensos sin justificación.
 Objetivo global de líneas: aproximadamente 85 %.
 Objetivo de ramas en código crítico: aproximadamente 80 % o superior.
 Mutation testing selectivo en autorización y validadores.
 Publicar tendencia.
QA-002 — Métricas DORA
 Frecuencia de despliegue.
 Lead time.
 Change failure rate.
 Mean time to recovery.
 Método de cálculo.
 Periodicidad.
 Fuente de datos.
 Evitar manipular la métrica fragmentando cambios artificialmente.
Gate v0.7.0
 Todos los drills P0 ejecutados.
 RTO y RPO medidos.
 Runbooks corregidos tras los ejercicios.
 Alertas críticas probadas end-to-end.
 Logs suficientes para diagnóstico.
 Métricas sin cardinalidad descontrolada.
 Evidencias archivadas.
 Tag firmado v0.7.0.
8. v0.8.0: Documentación, experiencia de usuario y accesibilidad
DOC-001 — Sitio de documentación
 Elegir MkDocs Material o Docusaurus.
 Build en CI.
 Enlaces rotos tratados como error.
 Búsqueda.
 Navegación por audiencia.
 Versionado por release.
 Última versión claramente marcada.
 Documentación de versiones antiguas.
 Código de ejemplo validado.
 Publicación automatizada.
 Dominio y HTTPS.
 Sitemap.
 Página 404 útil.
DOC-002 — Guía de instalación
 Requisitos.
 Plataformas.
 Arquitectura.
 Puertos.
 DNS.
 TLS.
 Paquete .deb.
 Ansible.
 Instalación desatendida.
 Verificación posterior.
 Desinstalación.
 Errores frecuentes.
 Instalación en Raspberry Pi.
 Limitaciones de Windows.
DOC-003 — Guía de administración
 Operadores.
 Roles.
 Permisos.
 Sesiones.
 Grabaciones.
 Backups.
 Restore.
 Actualización.
 Rollback.
 Certificados.
 DNS.
 Logs.
 Métricas.
 Retención.
 Acceso de emergencia.
DOC-004 — Guía de seguridad
 Modelo de amenazas resumido.
 Despliegue recomendado.
 Authelia.
 MFA.
 Step-up.
 Exposición de puertos.
 Proxies confiables.
 Gestión de secretos.
 Rotación.
 Backups protegidos.
 Reporting de vulnerabilidades.
 Hardening del host.
 Riesgos aceptados.
 Operaciones inseguras que deben evitarse.
DOC-005 — Troubleshooting

Organizar por síntoma, no solo por componente:

“La interfaz no abre”.
“Puedo abrir la interfaz, pero no iniciar sesión”.
“El login funciona, pero el escritorio no conecta”.
“El escritorio funciona, pero la terminal no”.
“Recibo 401”.
“Recibo 403”.
“Recibo 502/504”.
“El certificado no es válido”.
“El backup falla”.
“El restore falla”.
“La actualización se interrumpió”.
“El servicio se reinicia continuamente”.
“El disco está lleno”.

Cada entrada deberá incluir:

Síntoma.
Causas probables.
Comandos de diagnóstico.
Resultados esperados.
Acción segura.
Acción destructiva claramente marcada.
Escalado y recogida de evidencias.
DOC-006 — Documentación de desarrollo
 Arquitectura.
 Setup.
 Tests.
 Convenciones.
 OpenAPI.
 Frontend.
 Systemd.
 Packaging.
 Migraciones.
 Release process.
 Añadir DNS provider.
 Añadir comando CLI.
 Añadir endpoint.
 Añadir permiso.
 Escribir runbooks.
 Politica de contribución.
UX-001 — Primer acceso
 Estado inicial explícito.
 No usar credenciales predeterminadas universales.
 Forzar configuración segura.
 Detectar setup incompleto.
 Explicar requisitos DNS/TLS.
 Verificar conectividad.
 Confirmar zona horaria.
 Mostrar siguiente paso.
 Proporcionar recuperación ante interrupción.
 No repetir setup tras completarlo.
UX-002 — Login, MFA y step-up
 Mensajes claros sin filtrar información.
 Diferenciar credenciales inválidas de servicio indisponible sin revelar usuarios.
 Explicar expiración de sesión.
 Preservar destino tras login cuando sea seguro.
 No perder formularios innecesariamente.
 Step-up contextual.
 Indicar duración de elevación.
 Recuperación tras fallo de MFA.
 Logout visible.
 Gestión de sesiones activas.
UX-003 — Flujos del escritorio
 Estado de conexión.
 Conectando.
 Reconectando.
 Conexión perdida.
 Sesión expirada.
 Acceso denegado.
 Servidor no disponible.
 Cierre deliberado.
 Evitar reconexión infinita.
 Instrucciones accionables.
 Indicador de escritorio compartido.
 Advertencia antes de tomar control cuando proceda.
UX-004 — Terminal
 Indicador de conexión.
 Reconexión explícita.
 Confirmación al cerrar con proceso activo cuando proceda.
 Copiar y pegar.
 Navegación por teclado.
 Mensajes sin códigos crípticos.
 Protección ante doble apertura.
 Experiencia usable en pantallas pequeñas.
 Contraste suficiente.
 Foco visible.
UX-005 — Operaciones largas

Para backup, restore, upgrade y rollback:

 Estado pendiente.
 Estado en ejecución.
 Progreso real o etapas discretas.
 Posibilidad de cancelar solo si es seguro.
 Explicación si no puede cancelarse.
 Resultado final.
 Enlace a logs sanitizados.
 ID de operación.
 Recuperación tras recargar la página.
 Prevención de doble ejecución.
A11Y-001 — Accesibilidad básica
 HTML semántico.
 Labels.
 Navegación completa por teclado.
 Orden de foco lógico.
 Foco visible.
 Skip link.
 Diálogos accesibles.
 Errores vinculados a campos.
 Estados anunciados.
 Contraste WCAG 2.1 AA como objetivo.
 No depender solo del color.
 Respeto a prefers-reduced-motion.
 Zoom al 200 %.
 Reflow sin scroll horizontal innecesario.
 Pruebas con axe-core.
 Prueba manual con lector de pantalla en flujos críticos.
Gate v0.8.0
 Documentación publicada y versionada.
 Instalación ejecutada por una persona nueva usando solo la documentación.
 Operación normal ejecutada sin consultar código.
 Flujos críticos revisados.
 Errores principales son accionables.
 No hay defectos graves de teclado o contraste.
 Tag firmado v0.8.0.
9. v0.9.0 / v1.0.0-rc: congelación y estabilización
FREEZE-001 — Inventario de contratos congelados

Congelar:

 /api/v1/*.
 Esquema OpenAPI.
 Comandos CLI públicos.
 Flags CLI.
 Códigos de salida.
 Salida JSON CLI.
 Variables de entorno públicas.
 Archivos de configuración.
 Formato de backups.
 Shared state.
 Audit chain.
 .vrsrec.
 Métricas públicas.
 Nombres de servicios systemd.
 Rutas persistentes.
 Exit codes de herramientas operativas.
FREEZE-002 — Versionar formatos persistentes

Cada formato deberá disponer de:

 Identificador.
 Versión de esquema.
 Validador.
 Migrador.
 Compatibilidad hacia atrás.
 Política de rechazo.
 Protección ante corrupción.
 Ejemplos.
 Fixtures de versiones anteriores.
 Golden tests.
 Fuzz tests en parsers críticos.
FREEZE-003 — Backup compatibility
 Restaurar backup de v0.7.
 Restaurar backup de v0.8.
 Restaurar backup de v0.9/RC.
 Mensaje claro para versiones no soportadas.
 Impedir restauración parcial silenciosa.
 Migración transaccional.
 Rollback si falla migración.
 Documentar ventana de compatibilidad.
RC-001 — Upgrade matrix

Como mínimo:

 v0.7.0 → RC.
 v0.8.0 → RC.
 v0.9.0 → RC si se publica por separado.
 RC anterior → RC nueva.
 Instalación limpia → RC.
 Rollback RC → versión origen soportada.
 Repetición del upgrade tras fallo intermedio.
 Upgrade con configuración no predeterminada.
 Upgrade con grabaciones.
 Upgrade con backup histórico.
 Upgrade con poco espacio.
 Upgrade con servicio degradado.
RC-002 — E2E críticos
 Instalación.
 Setup.
 Login.
 MFA.
 Step-up.
 Logout.
 Expiración.
 Revocación.
 Escritorio.
 Terminal.
 Operadores.
 Permisos.
 Sesiones.
 Grabaciones.
 Backup.
 Verify.
 Restore.
 Upgrade.
 Rollback.
 Certificados.
 DNS.
 Recuperación tras reinicio del host.
RC-003 — Pruebas de concurrencia y carrera
 Dos backups simultáneos.
 Backup durante upgrade.
 Restore durante backup.
 Dos restores.
 Upgrade concurrente.
 Edición de configuración simultánea.
 Revocación durante WebSocket activo.
 Eliminación de operador con sesión activa.
 Reinicio durante operación larga.
 Cierre del host durante escritura persistente.
 Doble clic en operación destructiva.
RC-004 — Performance y capacidad

Definir perfiles medibles en Raspberry Pi 4 y 5:

 Tiempo de arranque.
 Tiempo hasta healthy.
 Latencia de login.
 Latencia P50/P95/P99 de API.
 Consumo RAM en reposo.
 Consumo CPU en reposo.
 Sesiones concurrentes soportadas.
 WebSockets concurrentes.
 Rendimiento de terminal.
 Duración de backup.
 Duración de restore.
 Impacto de grabaciones.
 Comportamiento bajo presión de memoria.
 Comportamiento bajo throttling térmico.

Los límites exactos deberán establecerse tras medir la baseline, no inventarse previamente.

RC-005 — Soak testing
 Ejecución continua de al menos 24 horas.
 Objetivo preferible de 72 horas para RC final.
 Sesiones conectándose y desconectándose.
 WebSockets.
 Backups periódicos.
 Renovación o simulación de certificados.
 Reinicios selectivos.
 Monitoring de memoria.
 Monitoring de file descriptors.
 Monitoring de procesos huérfanos.
 Ausencia de crecimiento no acotado.
RC-006 — Chaos y fault injection
 Matar VNC.
 Matar terminal.
 Matar backend.
 Matar nginx.
 Interrumpir DNS.
 Interrumpir Authelia.
 Retrasar red.
 Cortar WebSocket.
 Llenar disco.
 Agotar inodos.
 Quitar permisos.
 Corromper estado.
 Reiniciar host durante upgrade.
 Reiniciar host durante restore.
 Verificar recuperación y alertas.
RC-007 — Bug bar

Para publicar RC:

Cero bugs abiertos P0.
Cero bugs abiertos P1 sin mitigación aprobada.
No más de un número acordado de P2 conocidos.
Todos los P2 documentados en Known Issues.
Ningún cambio de contrato salvo seguridad o corrupción de datos.
Toda excepción firmada por responsable de release.
RC-008 — Release candidate
 Crear rama o commit de estabilización.
 Congelar features.
 Permitir solo fixes.
 Ejecutar matriz completa.
 Generar artefactos finales.
 Firmar tag.
 Publicar v1.0.0-rc.1.
 Mantener periodo de observación.
 Publicar RC adicionales si existen cambios.
 No reutilizar tags ni artefactos.
Gate RC
 Cero bugs críticos.
 Contratos congelados.
 Upgrade desde dos versiones menores.
 Restore de backups soportados.
 Raspberry Pi real validada.
 SLO de rendimiento cumplidos.
 Soak test superado.
 Auditoría sin críticos/altos.
 Documentación completa.
 Tag v1.0.0-rc.1 firmado.
10. v1.0.0: Release Production Ready
RELEASE-001 — Revisión Go/No-Go

Participantes mínimos:

Responsable técnico.
Responsable de seguridad.
Responsable de operaciones o mantenedor equivalente.
Responsable de documentación.
Release manager.
Revisor independiente cuando sea posible.

Entradas:

Estado de gates.
Bugs conocidos.
Riesgos aceptados.
Informe de auditoría.
Resultados DR.
Resultados de upgrades.
Resultados de performance.
Estado CI.
Estado supply chain.
Documentación.
Plan de rollback.
RELEASE-002 — Artefactos finales
 Paquetes por arquitectura.
 Tarball si se soporta.
 Checksums.
 Firma de checksums.
 SBOM.
 Attestation.
 OpenAPI v1.
 Release notes.
 Changelog.
 Guía de instalación.
 Guía de migración.
 Guía de rollback.
 Known Issues.
 Política de soporte.
RELEASE-003 — Validación limpia del artefacto final

No utilizar el workspace de desarrollo:

 Descargar desde la release.
 Verificar firma.
 Verificar checksum.
 Instalar en host limpio.
 Ejecutar setup.
 Ejecutar doctor.
 Validar estado.
 Validar login.
 Validar escritorio.
 Validar terminal.
 Crear y verificar backup.
 Ejecutar restore de prueba.
 Confirmar versión.
 Confirmar documentación enlazada.
RELEASE-004 — Plan de rollback de la propia 1.0
 Criterios de retirada.
 Responsable de decisión.
 Procedimiento para marcar release defectuosa.
 Reversión de documentación.
 Aviso a usuarios.
 Desactivación de actualización automática si existe.
 Downgrade soportado o forward fix.
 Preservación de datos.
 Postmortem.
RELEASE-005 — Publicación
 Cerrar CHANGELOG.md.
 Eliminar -rc.
 Crear tag firmado v1.0.0.
 Ejecutar pipeline desde el tag.
 Comprobar attestations.
 Publicar release.
 Desplegar documentación 1.0.
 Verificar enlaces.
 Ejecutar smoke test externo.
 Anunciar soporte y limitaciones.
 Abrir milestone 1.0.x.
 Programar revisión post-release.
RELEASE-006 — Vigilancia posterior

Primeras 24-72 horas:

 Vigilar fallos de instalación.
 Vigilar errores de migración.
 Vigilar fallos de frontend.
 Vigilar incidencias de autenticación.
 Vigilar incompatibilidades Raspberry Pi.
 Vigilar restore y rollback.
 Clasificar reports.
 Preparar v1.0.1 si es necesario.
 No introducir features en v1.0.1.
11. Backlog transversal de calidad
TEST-001 — Pirámide de pruebas
Unitarias
Validadores.
Configuración.
Autorización.
Parsers.
Serialización.
Migraciones.
Redacción de secretos.
Estados de health checks.
Integración
Backend con almacenamiento.
Backend con proxy.
Backend con Authelia.
WebSockets.
systemd.
DNS providers.
Backup y restore.
Instalación y upgrade.
Contrato
OpenAPI.
CLI JSON.
Exit codes.
Variables públicas.
Formatos persistentes.
E2E
Instalación.
Login.
Escritorio.
Terminal.
Administración.
Backup.
Restore.
Upgrade.
Rollback.
No funcionales
Rendimiento.
Seguridad.
Accesibilidad.
Soak.
Chaos.
Recovery.
Reproducibilidad.
TEST-002 — Evitar tests frágiles
 No depender de tiempo real sin control.
 No depender de internet salvo suite separada.
 No depender de orden no garantizado.
 Usar puertos asignados dinámicamente.
 Limpiar procesos.
 Limpiar archivos temporales.
 Controlar aleatoriedad.
 Conservar artefactos tras fallo.
 Permitir reproducción local.
 Etiquetar tests lentos.
 Detectar flaky tests.
 No reintentar indefinidamente para ocultar fallos.
TEST-003 — Test fixtures versionadas
 Backup de cada versión soportada.
 Shared state de cada versión.
 Audit chain.
 Grabaciones .vrsrec.
 Configuración mínima.
 Configuración compleja.
 Configuraciones inválidas.
 Datos corruptos.
 Secretos ficticios claramente identificados.
 Tamaños extremos razonables.
TEST-004 — Fuzzing

Priorizar:

Parsers de backup.
Formato .vrsrec.
Shared state.
Configuración.
Inputs WebSocket.
Nombres de archivo.
Rutas.
Headers.
Tokens o identificadores.
Parsers de logs si existen.
TEST-005 — Mutation testing

Aplicar selectivamente a:

Autorización.
Verificación de firmas.
Verificación de checksums.
Validación de backups.
Migraciones.
Redacción de secretos.
Condiciones de step-up.
12. Backlog transversal de CI/CD
CI-001 — Pipeline por pull request
 Lint.
 Formato.
 Type checking.
 Unit tests.
 Integration tests rápidas.
 Frontend tests.
 OpenAPI validation.
 Contract diff.
 Secret scanning.
 Dependency audit.
 Build frontend.
 Build paquete.
 Smoke install.
 Coverage.
 Upload de artefactos de fallo.
CI-002 — Pipeline nocturno
 Matriz amplia.
 ARM64.
 E2E.
 Upgrade.
 Rollback.
 Restore histórico.
 Soak reducido.
 Fuzzing con límite de tiempo.
 Análisis de flakiness.
 Verificación de documentación.
 Dependencias.
CI-003 — Pipeline de release
 Solo desde tag firmado.
 Workspace limpio.
 Dependencias fijadas.
 Permisos mínimos.
 Build reproducible.
 Tests obligatorios.
 SBOM.
 Checksums.
 Firmas.
 Attestation.
 Publicación con aprobación protegida.
 Verificación post-publicación.
CI-004 — Protección del repositorio
 Branch protection.
 Reviews obligatorias.
 CODEOWNERS para seguridad y release.
 Conversaciones resueltas.
 Commits o tags firmados según política.
 Prohibir push directo a rama principal.
 Entornos protegidos.
 Token permissions mínimos.
 Actions fijadas por SHA.
 Revisión de cambios en workflows.
13. Backlog transversal de seguridad operativa
HARD-001 — Privilegios mínimos
 Usuario de servicio dedicado.
 Grupo dedicado.
 Archivos con permisos mínimos.
 Separación entre datos y configuración.
 Separación de secretos.
 No ejecutar frontend/backend como root.
 Privilegios elevados solo en helper limitado si son imprescindibles.
 Revisar capacidades Linux.
 Documentar operaciones que requieren root.
HARD-002 — Hardening systemd

Evaluar:

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true, si es compatible.
RestrictNamespaces=true, conforme a necesidades.
SystemCallFilter=.
ReadWritePaths=.
CapabilityBoundingSet=.

Cada excepción deberá quedar documentada.

HARD-003 — Límites de recursos
 Memoria.
 CPU.
 Número de procesos.
 File descriptors.
 Tamaño de logs.
 Tamaño de uploads.
 Sesiones concurrentes.
 WebSockets.
 Operaciones administrativas simultáneas.
 Duración máxima.
 Backups conservados.
 Grabaciones conservadas.
HARD-004 — Privacidad y minimización
 Inventariar datos personales.
 Minimizar logs.
 Evitar direcciones IP cuando no sean necesarias.
 Definir retención.
 Permitir eliminación de grabaciones.
 Documentar contenido de backups.
 Documentar telemetría.
 No habilitar telemetría externa oculta.
 Evitar enviar diagnósticos sin consentimiento explícito.
14. Evidencias obligatorias

Crear docs/evidence/ o mantener evidencias como artefactos CI vinculados desde documentación.

Por release
evidence/
  v0.3.0/
    test-summary.md
    doctor.json
    status.json
    backup-restore-report.md
    upgrade-0.2-to-0.3.md
    rollback-report.md

  v0.6.0/
    external-review-summary.md
    findings-status.md
    retest-summary.md
    sbom-verification.md

  v0.7.0/
    clean-host-restore.md
    secrets-loss-drill.md
    shared-state-corruption.md
    release-rollback-drill.md
    rto-rpo-results.md

  v1.0.0-rc.1/
    compatibility-matrix.md
    raspberry-pi-results.md
    performance-report.md
    soak-test.md
    e2e-summary.md


Cada evidencia deberá incluir:

Commit.
Versión.
Fecha.
Plataforma.
Arquitectura.
Pasos.
Resultado.
Tiempo.
Logs relevantes.
Incidencias.
Responsable.
Enlace a artefactos.
15. Dependencias críticas
Baseline limpia
  ↓
v0.3 Reliability
  ↓
Contratos y paridad v0.4
  ↓
Packaging v0.5
  ↓
Auditoría sobre build instalable v0.6
  ↓
DR y operaciones sobre artefactos reales v0.7
  ↓
Documentación y UX finales v0.8
  ↓
Freeze y RC
  ↓
v1.0.0


Dependencias que no deben invertirse:

No auditar externamente un producto que todavía cambia de arquitectura cada semana.
No declarar restore probado usando únicamente el entorno del desarrollador.
No congelar API antes de cerrar las diferencias importantes entre CLI, API y UI.
No publicar documentación final antes de decidir los contratos.
No lanzar RC sin paquetes reproducibles.
No publicar 1.0 sin ejecutar recuperación sobre un host limpio.
16. Ruta crítica y bloqueadores reales
Bloqueadores P0
Auditoría externa TD-17.
Restore completo no demostrado en host limpio.
Upgrade y rollback no automatizados ni evidenciados.
Formatos persistentes sin versión o política de migración.
Paridad y autorización no verificadas entre CLI, API y UI.
Paquetes y builds no totalmente reproducibles.
RTO/RPO sin medición real.
Contratos públicos no inventariados.
Compatibilidad en Raspberry Pi real no demostrada.
Ausencia de una política clara de soporte y migración.
Riesgos de planificación
Tratar v0.6 como una auditoría puntual y no reservar tiempo para correcciones y retest.
Intentar soportar demasiadas distribuciones antes de estabilizar Debian/Ubuntu/Pi OS.
Declarar Windows soportado sin una suite de instalación y actualización equivalente.
Confundir cobertura elevada con calidad real.
Hacer un “API freeze” cuando el frontend todavía depende de comportamientos no documentados.
Introducir relay, OIDC embebido o multi-host durante la estabilización.
Depender de pruebas manuales que solo sabe ejecutar el autor.
Publicar 1.0 por calendario aunque las evidencias estén incompletas.
17. Elementos explícitamente fuera de 1.0

Mover a un milestone post-1.0:

Conectividad avanzada
Relay gestionado.
NAT traversal.
Hole punching.
Rendezvous server.
TURN.
Detección automática de topologías.
Conectividad estilo RustDesk o MeshCentral.
Identidad embebida
Servidor OIDC propio.
SAML propio.
LDAP directo.
SCIM.
Federación multi-tenant.
Enterprise SSO integrado en el núcleo.

La 1.0 debe documentar forward-auth/Authelia, no convertirse en proveedor de identidad.

Fleet management
Multi-host.
Inventario central.
Orquestación.
Despliegue masivo.
Políticas compartidas.
Panel de flota.
Alta disponibilidad del control plane.
Protocolos y streaming
RDP backend.
WebRTC.
H.264.
AV1.
Baja latencia avanzada.
Audio remoto.
Multi-monitor avanzado.
Aceleración gráfica.
Clientes
Android nativo.
iOS nativo.
Aplicaciones de escritorio nativas.
Acceso offline.
Notificaciones push.
Regla contra scope creep

Una feature post-1.0 solo podrá entrar antes de 1.0 si:

Corrige un riesgo P0.
Es necesaria para un criterio de salida ya aprobado.
Reduce objetivamente la complejidad.
Incluye pruebas, documentación y mantenimiento.
El comité Go/No-Go acepta el cambio de alcance.
18. Orden de ejecución recomendado
Primera iteración: baseline y cierre de v0.3
Inventario de capacidades.
Actualización de roadmap.
Clasificación de changelog.
Fuente única de versión.
Cierre de fixes VNC, terminal y nginx.
Health checks y watchdog.
Upgrade 0.2.0 → 0.3.0.
Rollback.
Backup y restore.
Release v0.3.0.
Segunda iteración: contratos y administración
Matriz CLI/API/UI.
Auditoría de React.
OpenAPI completo.
Modelo de errores.
Autorización automatizada.
Abstracción DNS.
Deployment Authelia.
Políticas de versión.
Release v0.4.0.
Tercera iteración: distribución
.deb.
Build ARM64.
Ansible.
Instalación desatendida.
Upgrade desatendido.
Frontend reproducible.
Matriz de compatibilidad.
E2E de instalación.
Release v0.5.0.
Cuarta iteración: auditoría
Threat model.
Hardening previo.
Paquete para auditor.
Auditoría externa.
Corrección.
Retest.
Supply chain.
Release v0.6.0.
Quinta iteración: operaciones reales
SLO/RTO/RPO.
Drills.
Runbooks.
Métricas.
Alertas.
Soak operativo.
Evidencias.
Release v0.7.0.
Sexta iteración: documentación y UX
Sitio documental.
Guías.
Troubleshooting.
Revisión de flujos.
Accesibilidad.
Validación con usuario nuevo.
Release v0.8.0.
Séptima iteración: RC
Inventario de contratos.
Congelación.
Matriz de upgrades.
Compatibilidad de backups.
E2E completo.
Performance en Pi.
Soak.
Chaos.
Corrección de bugs.
RC firmada.
Octava iteración: producción
Periodo de observación de RC.
Go/No-Go.
Rebuild final.
Validación limpia.
Firma.
Publicación de v1.0.0.
Vigilancia post-release.
Preparación de v1.0.1 si fuera necesaria.
19. Checklist ejecutivo final de v1.0.0
Producto
 API v1 estable.
 CLI estable.
 UI administrativa funcional.
 Paridad crítica verificada.
 Formatos persistentes versionados.
 Política de deprecación publicada.
Instalación
 .deb reproducible.
 amd64 y arm64 validados.
 Instalación limpia.
 Instalación desatendida.
 Upgrade automatizado.
 Rollback automatizado o completamente guiado.
 Desinstalación segura.
Seguridad
 Auditoría externa.
 Sin críticos.
 Sin altos.
 Medios corregidos o aceptados.
 Threat model.
 Security policy.
 Secret scanning.
 Dependency scanning.
 SBOM.
 Firmas y attestations.
Recuperación
 Backup probado.
 Verify probado.
 Restore en host limpio.
 Pérdida de .env ensayada.
 Rotación de secretos ensayada.
 Corrupción de estado ensayada.
 Rollback de release ensayado.
 RTO/RPO medidos.
Operaciones
 Health checks fiables.
 Watchdog sin falsos positivos conocidos.
 Logs estructurados.
 Métricas.
 Alertas end-to-end.
 Runbooks.
 Diagnóstico con doctor.
 status fiable.
Calidad
 CI verde.
 E2E críticos.
 Contract tests.
 Upgrade tests.
 Restore compatibility.
 Performance.
 Soak.
 Fault injection.
 Coverage objetivo.
 Cero flaky tests bloqueantes conocidos.
Documentación
 Instalación.
 Uso.
 Administración.
 Seguridad.
 Troubleshooting.
 Desarrollo.
 Migración.
 Rollback.
 Compatibilidad.
 Política de soporte.
 Known Issues.
 Changelog.
Release
 Artefactos finales.
 Checksums.
 Firmas.
 SBOM.
 Attestations.
 Tag firmado.
 Smoke test externo.
 Documentación 1.0 publicada.
 Plan de retirada.
 Ventana de vigilancia post-release.
Resultado esperado

La ruta queda centrada en cuatro garantías:

El producto se puede instalar y actualizar de forma repetible.
La seguridad ha sido comprobada fuera del equipo que escribió el código.
La pérdida del host o del estado se puede recuperar con procedimientos ensayados.
Los contratos públicos permanecen estables a partir de 1.0.

El principal error que debe evitarse es convertir las fases en una sucesión de features. Desde v0.5.0, el trabajo dominante debe pasar de “añadir capacidades” a producir evidencia de instalación, seguridad, compatibilidad, recuperación y estabilidad.

Cambios principales respecto al roadmap inicial: he convertido cada fase en épicas y tareas verificables, añadido dependencias, prioridades, gates de release, Definition of Done, pruebas adversariales, evidencias obligatorias y una ruta crítica. Esto reduce la ambigüedad sobre cuándo una versión está realmente terminada y evita que una función se considere completa solo porque exista en el código.
