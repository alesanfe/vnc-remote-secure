/** Spanish dictionary — canonical key set. Other locales are typed
    against `Messages` (= typeof es), so a missing key fails `tsc`. */

export const es = {
  'common.cancel': 'Cancelar',
  'common.confirm': 'Confirmar',
  'common.loading': 'Cargando…',
  'common.error': 'Operación fallida',
  'common.delete': 'Eliminar',
  'common.create': 'Crear',
  'common.close': 'Cerrar',
  'common.more': 'Más',
  'common.undo': 'Deshacer',
  'common.enabled': 'activo',
  'common.disabled': 'inactivo',
  'common.detail': 'Detalle',
  'common.search': 'Buscar…',
  'err.generic': 'Algo falló. Inténtalo de nuevo.',
  'err.network': 'Sin conexión con el servicio — comprueba la red.',
  'err.unauthorized': 'Sesión caducada — recarga la página para volver a entrar.',
  'err.forbidden': 'No tienes permiso para esta acción.',
  'err.rateLimited': 'Demasiadas solicitudes — espera un momento y reintenta.',

  'nav.summary': 'Resumen',
  'nav.sessions': 'Enlaces de acceso',
  'nav.users': 'Operadores',
  'nav.security': 'Seguridad',
  'nav.audit': 'Auditoría',
  'nav.doctor': 'Diagnóstico',
  'nav.backups': 'Backups',
  'nav.config': 'Configuración',
  'nav.jobs': 'Tareas',
  'nav.backToPortal': '← Portal',
  'nav.backToSummary': 'Volver al resumen',
  'nav.skipToContent': 'Saltar al contenido',
  'nav.logout': 'Cerrar sesión',
  'nav.adminPanel': 'panel de administración',
  'nav.group.access': 'Sesiones remotas',
  'nav.group.identities': 'Administración',
  'nav.group.operations': 'Sistema',
  'nav.connect': 'Centro de conexión',
  'nav.files': 'Archivos',
  'nav.notFound': 'Página no encontrada.',
  'nav.sessionError': 'No se pudo verificar la sesión.',
  'nav.sessionErrorNet': 'Error de red — el servicio puede estar caído.',
  'common.retry': 'Reintentar',
  'common.details': 'Detalles técnicos',
  'common.lastAttempt': 'Último intento:',
  'role.viewer': 'Solo lectura',
  'role.support': 'Soporte',
  'role.administrator': 'Administrador',
  'role.operator': 'Operador',
  'role.admin': 'Administrador',
  'role.custom': 'Personalizado',
  // Capability enums (security/ephemeral_model.py ALL_PERMISSIONS)
  'perm.view': 'ver escritorio',
  'perm.control': 'control remoto',
  'perm.keyboard': 'teclado',
  'perm.pointer': 'ratón',
  'perm.clipboard': 'portapapeles',
  'perm.clipboard_write': 'portapapeles (escritura)',
  'perm.clipboard_read': 'portapapeles (lectura)',
  'perm.file_transfer': 'transferencia de archivos',
  'perm.terminal': 'terminal',
  'perm.terminal_view': 'terminal (lectura)',
  'perm.terminal_write': 'terminal (ejecución)',
  'perm.audio': 'audio',
  'perm.gamepad': 'gamepad',
  'perm.admin': 'administración',
  'perm.admin_users': 'administración · operadores',
  'perm.admin_config': 'administración · configuración',
  'perm.admin_audit': 'administración · auditoría',
  'perm.admin_sessions': 'administración · sesiones',
  'perm.admin:*': 'administración total',
  'common.noResults': 'Sin resultados para este filtro.',
  'common.shownOf': '{{shown}} de {{total}}',
  'common.unit.minute_one': '{{count}} min',
  'common.unit.minute_other': '{{count}} min',
  'common.unit.hour_one': '{{count}} h',
  'common.unit.hour_other': '{{count}} h',
  'common.unit.day_one': '{{count}} día',
  'common.unit.day_other': '{{count}} días',
  'common.open': 'Abrir',
  'common.actions': 'Acciones',

  'login.title': 'Panel del operador',
  'login.username': 'Usuario',
  'login.password': 'Contraseña',
  'login.totp': 'Código MFA',
  'login.submit': 'Entrar',
  'login.submitting': 'Entrando…',
  'login.passkey': 'Entrar con passkey',
  'login.mfaRequired': 'MFA requerido — introduce tu código.',

  'stepup.title': 'Confirmación reforzada',
  'stepup.verify': 'Verificar y continuar',
  'stepup.reason': 'Esta operación requiere re-autenticación:',
  'stepup.onResource': 'sobre',
  'stepup.password': 'Contraseña',
  'stepup.totp': 'Código 2FA (si está activado)',
  'stepup.failed': 'No se pudo verificar la contraseña',
  'stepup.boundNote':
    'La verificación queda vinculada a esta operación y recurso, ' +
    'una sola vez (~2 min).',
  'stepup.genericNote':
    'La verificación queda vinculada a tu sesión durante ~5 minutos.',

  'confirm.typeToConfirm': 'Escribe {{name}} para confirmar',

  'jobs.title': 'Tareas',
  'jobs.subtitle':
    'Registro persistente de operaciones: ciclo de vida, ' +
    'restauraciones y actualizaciones ejecutadas por el ejecutor — ' +
    'sobreviven al reinicio del portal.',
  'jobs.loadError': 'No se pudo cargar el registro de jobs.',
  'jobs.empty': 'Sin operaciones registradas todavía.',
  'jobs.col.job': 'Job',
  'jobs.col.op': 'Operación',
  'jobs.col.resource': 'Recurso',
  'jobs.col.actor': 'Actor',
  'jobs.col.start': 'Inicio',
  'jobs.col.state': 'Estado',
  'jobs.state': 'Estado',
  'jobs.st.queued': 'en cola',
  'jobs.st.claimed': 'reclamado',
  'jobs.st.running': 'en ejecución',
  'jobs.st.done': 'completado',
  'jobs.st.failed': 'fallido',
  'jobs.progress': 'Progreso',
  'jobs.detailLabel': 'Detalle',
  'jobs.error': 'Error',

  'nav.recordings': 'Grabaciones',
  'nav.remote': 'Escritorio remoto',
  'nav.menu': 'Menú de administración',
  'nav.filter': 'Ir a… (filtrar)',
  'nav.palette': 'Ir a… (Ctrl+K)',
  'nav.paletteEmpty': 'Sin resultados.',
  'crash.title': 'Algo falló en esta vista',
  'crash.desc': 'La sección se ha cerrado. Recarga o inténtalo de nuevo — tu sesión sigue activa.',
  'nav.help': 'Ayuda',
  'config.levels': 'Nivel de configuración',
  'config.level.basic': 'Básica',
  'config.level.advanced': 'Avanzada',
  'rec.mark': 'Marcar',
  'rec.marks': 'Marcadores',
  'rec.markSeek': 'Ir al marcador',
  'rec.marksExport': 'Exportar marcadores (JSON)',
  'rec.marksClear': 'Borrar marcadores',
  'sessions.detail.tab.desktop': 'Escritorio',
  'help.title': 'Ayuda',
  'help.subtitle': 'Guía rápida del flujo de soporte remoto.',
  'help.flow.title': 'Cómo funciona',
  'help.flow.invite.title': '1. Crear una invitación',
  'help.flow.invite.desc': 'En «Enlaces de acceso» define el recurso, los permisos y la caducidad. El enlace solo revela lo que concede.',
  'help.flow.share.title': '2. Compartir el enlace',
  'help.flow.share.desc': 'Copia el enlace, el QR o envíalo por correo. La persona invitada no necesita cuenta.',
  'help.flow.consent.title': '3. Consentimiento',
  'help.flow.consent.desc': 'El invitado ve exactamente lo que podrás hacer — ver o controlar, terminal, archivos — y acepta explícitamente.',
  'help.flow.supervise.title': '4. Supervisar la sesión',
  'help.flow.supervise.desc': 'Desde el detalle de la sesión: escritorio en vivo, conexiones activas, chat y línea temporal.',
  'help.flow.close.title': '5. Cerrar',
  'help.flow.close.desc': 'La sesión expira sola o puedes revocarla en cualquier momento. La revocación queda registrada.',
  'help.glossary': 'Conceptos',
  'help.term.session': 'Sesión',
  'help.term.session.desc': 'Una conexión efímera entre un invitado y este equipo.',
  'help.term.invite': 'Invitación',
  'help.term.invite.desc': 'El enlace aún no usado que concede acceso.',
  'help.term.grant': 'Permiso temporal',
  'help.term.grant.desc': 'Lo que el enlace autoriza: recursos, control y límites.',
  'help.term.stepup': 'Verificación de identidad',
  'help.term.stepup.desc': 'Las acciones críticas (apagar, borrar grabaciones, revocar todo) piden tu contraseña otra vez.',
  'help.term.audit': 'Auditoría',
  'help.term.audit.desc': 'Registro encadenado de todo lo que ocurre; puedes verificar su integridad en Seguridad → Auditoría.',
  'help.term.sharelink': 'Enlace de acceso',
  'help.term.sharelink.desc': 'Credencial de un solo propósito entregada como URL con fragmento — nunca viaja al servidor.',
  'help.term.opsession': 'Sesión de operador',
  'help.term.opsession.desc': 'Tu propia sesión en la consola (cookie + Basic); no es lo mismo que un enlace de acceso.',
  'help.term.connection': 'Conexión viva',
  'help.term.connection.desc': 'Un socket abierto en este momento por un enlace activado — visible en el detalle de cada sesión.',
  'help.term.job': 'Tarea',
  'help.term.job.desc': 'Operación destructiva encolada en el ledger compartido (restaurar, reiniciar, actualizar).',
  'help.term.label': 'Etiqueta',
  'help.term.label.desc': 'Texto libre del inventario para agrupar enlaces por caso; nunca influye en permisos.',
  'help.links': 'Ir a…',
  'theme.auto': 'Tema: automático',
  'theme.dark': 'Tema: oscuro',
  'theme.light': 'Tema: claro',
  'theme.switch': 'Cambiar tema',
  'density.normal': 'Densidad: normal',
  'density.compact': 'Densidad: compacta',
  'density.switch': 'Cambiar densidad',
  'jobs.badge': '{{count}} tarea(s) en curso',
  'status.strip': 'Estado del sistema',
  'status.healthy': 'Sano · {{up}}/{{total}} servicios',
  'status.degraded': 'Degradado · {{up}}/{{total}} servicios',
  'status.down': 'Caído · {{up}}/{{total}} servicios',
  'status.unknown': 'Estado desconocido',
  'status.stale': 'desactualizado',
  'status.staleHint': 'La última comprobación falló — estos datos pueden no estar al día',
  'status.services': 'Servicios',
  'status.svcDown': '{{count}} servicio(s) caído(s)',
  'status.svcDownState': 'caído',
  'status.svcDownHint': 'Algunas funciones pueden no responder hasta que se recupere.',
  'status.svcAllUp': 'Todos los servicios están activos.',
  'status.lastCheck': 'Última comprobación:',
  'status.viewServices': 'Ver estado de servicios',
  'status.ok': 'Correcto',
  'status.warn': 'Advertencia',
  'status.fail': 'Error',
  'status.skip': 'Omitido',
  'status.configured': 'Configurado',
  'status.weak': 'Débil',
  'status.sessions_one': '{{count}} sesión',
  'status.sessions_other': '{{count}} sesiones',
  'status.jobs': '{{count}} tarea(s)',
  'status.criticals': '{{count}} crítica(s)',
  'nav.activity': 'Actividad',
  'activity.title': 'Actividad',
  'activity.subtitle': 'Eventos de auditoría y tareas unificados.',
  'activity.filter.kind': 'Tipo',
  'activity.kind.all': 'Todo',
  'activity.kind.audit': 'Auditoría',
  'activity.kind.jobs': 'Tareas',
  'activity.filter.severity': 'Severidad',
  'activity.sev.all': 'Todas',
  'activity.sev.info': 'Info',
  'activity.sev.warn': 'Aviso',
  'activity.sev.error': 'Error',
  'activity.filter.text': 'Buscar en eventos…',
  'activity.filter.user': 'Usuario',
  'activity.empty': 'Sin eventos con estos filtros.',
  'activity.col.when': 'Cuándo',
  'activity.col.what': 'Evento',
  'activity.col.who': 'Actor',
  'activity.col.result': 'Resultado',
  'activity.loadMore': 'Cargar más',
  'remote.title': 'Consola remota',
  'remote.chat': 'Chat',
  'remote.fullscreen': 'Pantalla completa',
  'remote.popout': 'Abrir aparte',
  'remote.immersive': 'Modo inmersivo',
  'remote.immersiveExit': 'Salir de inmersivo',
  'remote.group.capture': 'Captura',
  'remote.group.view': 'Vista',
  'remote.frameTitle': 'Escritorio remoto',
  'remote.offline': 'El servicio de escritorio remoto está apagado',
  'remote.offlineHint':
    'El iframe cargó pero no hay framebuffer detrás — arranca el ' +
    'servicio VNC desde Operación.',
  'remote.retry': 'Reintentar',
  'remote.authFailed':
    'La consola no pudo autenticarse — tu sesión de operador puede ' +
    'haber expirado. Reintenta o vuelve a entrar.',
  'guest.console': 'Escritorio remoto',
  'rec.title': 'Grabaciones de escritorio',
  'rec.subtitle':
    'Captura forense del escritorio: foto instantánea en PNG o ' +
    'grabación del framebuffer en un stream reproducible. Cada ' +
    'operación queda auditada.',
  'rec.screenshot': 'Capturar pantalla',
  'rec.record': 'Grabar escritorio',
  'rec.runningHint': 'Hay una grabación en curso — deténla antes de iniciar otra.',
  'rec.stop': 'Detener',
  'rec.play': 'Reproducir',
  'rec.close': 'Cerrar',
  'rec.pause': 'Pausar',
  'rec.seek': 'Posición',
  'rec.speed': 'Velocidad',
  'rec.playerAria': 'Reproductor de la grabación',
  'rec.download': 'Descargar',
  'rec.delete': 'Borrar',
  'rec.live': 'En curso',
  'rec.ended': 'Completa',
  'rec.truncated': 'Interrumpida',
  'rec.empty': 'Sin grabaciones todavía.',
  'rec.loading': 'Cargando…',
  'rec.loadError': 'No se pudo cargar la grabación.',
  'rec.started': 'Grabación iniciada.',
  'rec.stopped': 'Grabación detenida.',
  'rec.deleted': 'Grabación borrada.',
  'rec.startError': 'No se pudo iniciar la grabación.',
  'rec.stopError': 'No se pudo detener la grabación.',
  'rec.shotError': 'No se pudo capturar la pantalla.',
  'rec.deleteError': 'No se pudo borrar la grabación.',
  'rec.stepup.delete': 'Borrar una grabación (material forense)',
  'rec.deleteConfirmTitle': 'Borrar grabación',
  'rec.deleteConfirmBody':
    'La grabación {{id}} se eliminará permanentemente — no hay ' +
    'forma de recuperarla.',
  'rec.col.created': 'Inicio',
  'rec.col.resolution': 'Resolución',
  'rec.col.operator': 'Operador',
  'rec.col.size': 'Tamaño',
  'rec.col.state': 'Estado',

  'overview.title': 'Resumen',
  'overview.actions.newInvite': 'Nueva invitación',
  'overview.actions.console': 'Abrir escritorio remoto',
  'overview.actions.activity': 'Revisar actividad',
  'overview.actions.diag': 'Diagnóstico',
  'overview.systemControl': 'Control del sistema',
  'overview.customize': 'Personalizar panel',
  'overview.widget.banner': 'Banners',
  'overview.widget.setup': 'Lista de puesta en marcha',
  'overview.widget.actions': 'Acciones rápidas',
  'overview.widget.metrics': 'Métricas',
  'overview.widget.services': 'Servicios',
  'overview.widget.lan': 'Acceso LAN',
  'overview.widget.system': 'Control del sistema',
  'overview.recentJobs': 'Jobs recientes',
  'overview.power.title': 'Energía del equipo',
  'overview.power.shutdown': 'Apagar equipo',
  'overview.power.restart': 'Reiniciar equipo',
  'overview.power.sleep': 'Suspender equipo',
  'overview.power.accepted':
    'Acción {{action}} aceptada — se ejecuta en ~1 s.',
  'overview.power.stepup': 'acción de energía del equipo',
  'overview.power.wolMac': 'MAC del equipo a despertar',
  'overview.power.wolMacInvalid': 'Formato no válido — usa AA:BB:CC:DD:EE:FF',
  'overview.power.wolSend': 'Despertar (WoL)',
  'overview.power.wolSent': 'Paquete Wake-on-LAN enviado a {{mac}}',
  'overview.power.confirmTitle': '{{action}} el equipo',
  'overview.power.confirmLabel': 'Ejecutar',
  'overview.power.confirmBody':
    'La acción {{action}} se ejecutará sobre este equipo remoto. ' +
    'Las sesiones activas se interrumpirán.',
  'overview.col.job': 'Job',
  'overview.col.op': 'Operación',
  'overview.col.actor': 'Actor',
  'overview.col.state': 'Estado',
  'overview.col.detail': 'Detalle',
  'overview.lifecycle.title': 'Ciclo de vida',
  'overview.lifecycle.stop': 'Parar todo',
  'overview.lifecycle.restart': 'Reiniciar todo',
  'overview.lifecycle.start': 'Arrancar parados',
  'overview.lifecycle.stopping':
    'Parada en curso (job {{job}}) — esta interfaz dejará de ' +
    'responder. Reinicia con "vnc-remote start".',
  'overview.lifecycle.restarting':
    'Reinicio en curso (job {{job}}) — la interfaz volverá cuando ' +
    'el portal esté arriba de nuevo.',
  'overview.lifecycle.starting':
    'Arranque en curso (job {{job}}) de los servicios parados.',
  'overview.lifecycle.confirm.stop': 'parada de todos los servicios',
  'overview.lifecycle.confirm.restart': 'reinicio de todos los servicios',
  'overview.lifecycle.confirm.start': 'arranque de servicios',
  'overview.upgrade.run': 'Actualizar',
  'overview.upgrade.rollback': 'Rollback',
  'overview.upgrade.queued':
    'Upgrade encolado (job {{job}}) — sigue el progreso en ' +
    'Operación → Jobs; reinicia al terminar.',
  'overview.upgrade.rollbackQueued':
    'Rollback encolado (job {{job}}) — consulta su progreso en ' +
    'Operación → Jobs.',
  'overview.upgrade.confirm': 'actualización del paquete instalado',
  'overview.upgrade.confirmRollback': 'rollback a la versión anterior',
  'overview.upgrade.placeholder':
    'Fuente (wheel/URL; vacío = PyPI latest)',
  'overview.upgrade.running': 'Actualizando…',
  'overview.lifecycle.unavailable':
    'Control de servicios no disponible con este rol.',
  'overview.version.installed': 'Versión instalada',
  'overview.version.available': 'disponible',
  'overview.security.score': 'Seguridad: {{score}}/100',
  'overview.security.posture.excellent': 'Postura de seguridad excelente',
  'overview.security.posture.good': 'Buena postura de seguridad con brechas menores',
  'overview.security.posture.moderate': 'Postura moderada — hacen falta varias mejoras',
  'overview.security.posture.poor': 'Postura débil — se requiere acción inmediata',
  'overview.health.healthy': 'Salud: correcto',
  'overview.health.degraded': 'Salud: degradado',
  'overview.health.down': 'Salud: caído',
  'overview.health.unknown': 'Salud: sin datos',
  'overview.services': 'Servicios',
  'overview.services.error': 'No se pudo cargar la lista de servicios.',
  'overview.lanAccess': 'Acceso LAN',
  'overview.audioCapture.live': 'Capturando audio',
  'overview.audioCapture.idle': 'Audio inactivo',
  'overview.audioCapture.title': 'Indica si el servicio de audio está capturando el servidor (stream en vivo) o solo escuchando',
  'overview.dialog.stopTitle': 'Parar todos los servicios',
  'overview.dialog.restartTitle': 'Reiniciar todos los servicios',
  'overview.dialog.stop': 'Parar',
  'overview.dialog.restart': 'Reiniciar',
  'overview.dialog.stopBody':
    'Todos los servicios se pararán — incluido este portal. ' +
    'La interfaz dejará de responder hasta que se arranquen ' +
    'desde CLI o el gestor de servicios.',
  'overview.dialog.restartBody':
    'Los servicios se reiniciarán — incluido este portal. ' +
    'La interfaz volverá en unos segundos.',

  'backups.title': 'Backups',
  'backups.subtitle':
    'Paridad total con el CLI (vnc-remote backup | restore | verify ' +
    'backup). Crear y restaurar requieren step-up; restaurar lanza ' +
    'un job persistente.',
  'backups.created': 'Backup creado: {{name}}',
  'backups.restoreQueued':
    'Restauración de {{name}} encolada — job {{job}}.',
  'backups.listError': 'No se pudo listar los backups.',
  'backups.create': 'Nuevo backup',
  'backups.creating': 'Creando…',
  'backups.loading': 'Cargando…',
  'backups.col.file': 'Archivo',
  'backups.col.size': 'Tamaño',
  'backups.col.encrypted': 'Cifrado',
  'backups.col.date': 'Fecha',
  'backups.col.actions': 'Acciones',
  'backups.encrypted': 'CIFRADO',
  'backups.plain': 'PLANO',
  'backups.restore': 'Restaurar…',
  'backups.empty':
    'No hay backups. Usa «Nuevo backup» o vnc-remote backup.',
  'backups.stepup.create': 'creación de un backup',
  'backups.stepup.restore': 'restauración del backup {{name}}',
  'backups.verify.error': 'No se pudo encolar la restauración',
  'backups.jobLink': 'ver progreso en Jobs →',

  'wizard.title': 'Restaurar backup',
  'wizard.steps': 'Pasos',
  'wizard.verify': '1. Verificación',
  'wizard.impact': '2. Impacto',
  'wizard.confirm': '3. Confirmación',
  'wizard.verifying': 'Verificando integridad de {{name}}…',
  'wizard.verifyFailed': 'No se pudo verificar el archivo.',
  'wizard.corrupt':
    'El backup {{name}} está CORRUPTO{{msg}} — no se puede restaurar.',
  'wizard.integrity':
    '{{name}} íntegro ({{members}} entradas). La restauración ' +
    'sobrescribirá:',
  'wizard.note':
    'La restauración corre como job persistente — sobrevive a un ' +
    'reinicio del portal. Las contraseñas restauradas invalidan las ' +
    'sesiones activas.',
  'wizard.continue': 'Continuar',
  'wizard.typeName':
    'Escribe {{name}} para lanzar la restauración. El servidor ' +
    'pedirá step-up ligado a este archivo concreto.',
  'wizard.typeLabel': 'Escribe el nombre del backup',
  'wizard.launch': 'Restaurar',
  'wizard.launching': 'Encolando…',
  'wizard.impact.env': '.env — credenciales y flags de configuración',
  'wizard.impact.ssl': 'ssl/ — certificados TLS en servicio',
  'wizard.impact.config': 'config/ — perfiles y valores efectivos',
  'wizard.impact.data': 'data/ — estado de aplicación',
  'wizard.impact.run':
    'run/ — secretos firmados, sesiones efímeras y shared_state.db',

  'config.migrate.dry': 'vista previa de migración de configuración',
  'config.migrate.apply': 'migración del .env',

  'security.stepup.rotate': 'rotación del secreto {{name}}',
  'security.stepup.signing': 'rotación de la clave de firma',
  'security.stepup.recovery':
    'generación de códigos de recuperación MFA',


  // --- Security ---------------------------------------------------------------
  'security.title': 'Seguridad',
  'security.posture.error': 'No se pudo cargar la postura de seguridad.',
  'security.score': 'Puntuación',
  'security.deployment': 'Despliegue',
  'security.deployment.allowed': 'despliegue permitido',
  'security.deployment.allowedWarn': 'permitido con advertencias',
  'security.deployment.allowedWarnHint':
    'Hay avisos de severidad alta sin resolver — revísalos antes de exponer el servicio.',
  'security.deployment.blocked': 'despliegue bloqueado',
  'security.overview.error': 'El resumen de seguridad no está disponible.',
  'security.overview.score': 'Puntuación',
  'security.overview.blocking': '{{count}} hallazgo(s) bloqueantes',
  'security.overview.noBlocking': 'Sin hallazgos bloqueantes',
  'security.overview.authFails': 'Fallos auth (24h)',
  'security.overview.actors': 'actores: {{list}}',
  'security.overview.none': 'sin actores con fallos',
  'security.overview.denied': 'Denegados (24h)',
  'security.overview.sessions': '{{count}} sesiones activas',
  'security.overview.state': 'Estado',
  'security.overview.maint': 'Mantenimiento',
  'security.overview.normal': 'Operativo',
  'security.overview.jobs': '{{count}} tareas en curso',
  'security.overview.recent': 'Fallos recientes',
  'security.blockingFindings': 'Hallazgos bloqueantes',
  'security.findings': 'Hallazgos',
  'security.findings.actionRequired': '{{count}} requieren atención',
  'security.findings.allPassed': 'Todas las comprobaciones pasaron',
  'security.findings.passed': '{{count}} comprobaciones superadas',
  'security.evidence.show': 'ver',
  'security.col.check': 'Check',
  'security.col.severity': 'Severidad',
  'security.col.status': 'Estado',
  'security.col.evidence': 'Evidencia',
  // Nombres y detalles de los checks de postura (backend envía `key`)
  'security.check.tls.name': 'HTTPS/TLS habilitado',
  'security.check.tls.warn': 'TLS desactivado — el tráfico no está cifrado',
  'security.check.tls.fail': 'TLS desactivado — todo el tráfico va sin cifrar',
  'security.check.ssl_cert.name': 'Certificado SSL configurado',
  'security.check.ssl_cert.warn':
    'TLS desactivado o sin certificado SSL configurado',
  'security.check.mfa.name': 'MFA habilitado',
  'security.check.mfa.warn':
    'MFA sin configurar — solo autenticación de un factor',
  'security.check.strong_creds.name': 'Credenciales fuertes configuradas',
  'security.check.strong_creds.warn':
    'Las credenciales pueden ser débiles o faltar',
  'security.check.strong_creds.fail': 'Sin credenciales configuradas',
  'security.check.rate_limit.name': 'Rate limiting configurado',
  'security.check.rate_limit.warn': 'Sin rate limiting configurado',
  'security.check.session_secret.name':
    'Secreto de sesión persistente (FLASK_SECRET_KEY)',
  'security.check.session_secret.warn':
    'FLASK_SECRET_KEY sin definir — las sesiones se invalidan al reiniciar',
  'security.check.session_secret.ok':
    'Perfil de desarrollo — secreto efímero aceptable',
  'security.check.health_endpoint_pub.name': 'Endpoint de salud protegido',
  'security.check.health_endpoint_pub.warn':
    'El endpoint de salud no tiene token de autenticación',
  'security.check.health_endpoint_priv.name': 'Endpoint de salud protegido',
  'security.check.health_endpoint_priv.warn':
    'El endpoint de salud no tiene token (solo loopback — aceptable, pero ' +
    'define HEALTH_AUTH_TOKEN antes de exponerlo)',
  'security.check.no_placeholder_secrets.name': 'Sin secretos de plantilla',
  'security.check.no_placeholder_secrets.warn':
    'Valor de plantilla en DISCORD_WEBHOOK_URL',
  'security.check.bind_localhost.name': 'Servicios en localhost',
  'security.check.bind_localhost.warn':
    'Los servicios escuchan en {{bind}} (expuestos a la red)',
  'security.check.nginx_proxy.name': 'Reverse proxy (nginx) habilitado',
  'security.check.nginx_proxy.warn':
    'Sin reverse proxy — los servicios quedan expuestos directamente',
  'security.check.domain.name': 'Dominio configurado (DuckDNS)',
  'security.check.domain.warn': 'Sin dominio — solo acceso local',
  'security.check.session_idle.name': 'Timeout de sesión configurado',
  'security.check.session_idle.warn':
    'El timeout de sesión es {{idle}}s (considera ≤1800s)',
  'security.check.session_idle_unconfigured.name': 'Timeout de sesión',
  'security.check.session_idle_unconfigured.warn': 'No configurado',
  'security.check.temp_user_cleanup.name':
    'Usuario temporal eliminado al salir',
  'security.check.temp_user_cleanup.warn':
    'KEEP_TEMP_USER=true — el usuario temporal persiste tras salir',
  'security.check.shared_state.name':
    'Backend de estado compartido (auth entre procesos)',
  'security.check.shared_state.warn':
    'SHARED_STATE_BACKEND={{backend}} — la revocación, el uso único y ' +
    'el rate-limit solo aplican por proceso',
  'security.check.shared_state_degraded.name':
    'Backend de estado compartido (auth entre procesos)',
  'security.check.shared_state_degraded.warn':
    'SHARED_STATE_BACKEND={{backend}} degradado a memoria — la ' +
    'revocación, el uso único y el rate-limit solo aplican por proceso',
  'security.check.attack_surface.name':
    'Servicios opcionales (superficie de ataque)',
  'security.secrets.title': 'Secretos',
  'security.secrets.forbidden':
    'Gestión de secretos no disponible con este rol (requiere admin:*).',
  'security.secrets.col.secret': 'Secreto',
  'security.secrets.col.status': 'Estado',
  'security.secrets.col.actions': 'Acciones',
  'security.secrets.showMasked': 'Ver ofuscado',
  'security.secrets.rotate': 'Rotar',
  'security.secrets.rotateTitle': 'Rotar secreto',
  'security.secrets.rotateBody':
    'Se generará un valor nuevo para {{name}} y se persistirá en .env. ' +
    'Los servicios lo recogen al reiniciar; no se muestra el valor.',
  'security.secrets.rotated':
    'Rotado {{name}} (fp {{fingerprint}}) — reinicia los servicios ' +
    'para aplicarlo{{extra}}.',
  'security.secrets.rotatedRevoked':
    '; sesiones de operador revocadas',
  'security.secrets.signingTitle': 'Rotar clave de firma',
  'security.secrets.signingBody':
    'La clave de firma HMAC se rotará con una ventana de coexistencia ' +
    'de 7 días: los tokens existentes siguen verificando con la clave ' +
    'anterior durante ese plazo.',
  'security.secrets.signingRotated':
    'Clave de firma rotada — ventana de coexistencia de 7 días activa.',
  'security.secrets.rotateSigning': 'Rotar clave de firma',
  'security.secrets.recovery': 'Códigos de recuperación',
  'security.secrets.codesOnce':
    'Códigos nuevos (se muestran UNA vez — guárdalos fuera):',
  'security.secrets.copyCodes': 'Copiar todos los códigos',
  'security.secrets.fixPerms': 'Revisar y corregir permisos',
  'security.secrets.permsFixed':
    'Permisos corregidos en {{count}} archivo(s).',
  'security.secrets.permsNone':
    'Permisos de secretos correctos — nada que corregir.',
  'security.secrets.checkTitle': 'Verificación de secretos',

  // --- Audit ------------------------------------------------------------------
  'audit.title': 'Auditoría',
  'audit.chain': 'Cadena de integridad:',
  'audit.chain.intact': 'íntegra',
  'audit.chain.intactDetail': '{{n}} eventos verificados',
  'audit.chain.broken': 'ROTA',
  'audit.filter.event': 'Filtrar por evento',
  'audit.filter.user': 'Filtrar por usuario',
  'audit.user': 'Usuario',
  'audit.filter.result': 'Filtrar por resultado',
  'audit.result.all': 'Todos',
  'audit.result.success': 'Correcto',
  'audit.result.failure': 'Fallido',
  'audit.result.denied': 'Denegado',
  'audit.filter.rows': 'Filas a cargar',
  'audit.rows': '{{n}} filas',
  'audit.refresh': 'Actualizar',
  'audit.loadError': 'No se pudo cargar la auditoría.',
  'audit.caption': 'Eventos de auditoría (más recientes primero)',
  'audit.empty': 'Sin eventos que mostrar.',
  'audit.loadMore': 'Cargar más',
  'audit.col.seq': '#',
  'audit.col.timestamp': 'Fecha',
  'audit.col.event': 'Evento',
  'audit.col.user': 'Usuario',
  'audit.col.result': 'Resultado',
  'audit.col.detail': 'Detalle',

  // --- Doctor -----------------------------------------------------------------
  'doctor.title': 'Diagnóstico',
  'doctor.run': 'Ejecutar doctor',
  'doctor.running': 'Ejecutando…',
  'doctor.healthy': 'todo correcto',
  'doctor.unhealthy': 'hay problemas',
  'doctor.maintenance': 'Mantenimiento',
  'doctor.maintenance.reason':
    'Mantenimiento programado — vuelve pronto.',
  'doctor.maintenance.by': '— por {{by}}',
  'doctor.maintenance.activate': 'Activar mantenimiento',
  'doctor.maintenance.deactivate': 'Desactivar mantenimiento',
  'doctor.maintenance.forbidden':
    'Gestión de mantenimiento no disponible con este rol (admin:*).',
  'doctor.failed': 'Doctor falló',
  'doctor.passed': '{{count}} comprobaciones superadas u omitidas',
  'doctor.failedDetail': 'detalle: {{msg}}',
  'doctor.col.check': 'Check',
  'doctor.col.status': 'Estado',
  'doctor.col.message': 'Mensaje',
  'doctor.jobs.title': 'Jobs recientes',
  'doctor.jobs.recent': '{{count}} operación(es) registradas.',
  'doctor.jobs.open': 'Abrir en Tareas',
  'doctor.stepup.maintenance': 'cambio del modo mantenimiento',

  // Nombres legibles para los checks del doctor — las claves fijas se
  // traducen completas y los prefijos dinámicos (dirs./ports./deps.)
  // caen al sufijo: `dirs.tls` → "Directorios (tls)".
  'doctor.check.config.blockers': 'Findings bloqueantes de seguridad',
  'doctor.check.config.consistency': 'Consistencia del perfil',
  'doctor.check.deps': 'Dependencia de sistema',
  'doctor.check.deps.py': 'Módulo Python',
  'doctor.check.deps.psutil': 'psutil',
  'doctor.check.deps.uvicorn': 'uvicorn',
  'doctor.check.deps.vnc_server': 'Servidor VNC',
  'doctor.check.dirs': 'Directorio',
  'doctor.check.firewall.rules': 'Reglas de firewall',
  'doctor.check.gamepad.capability': 'Capacidad de gamepad',
  'doctor.check.ports': 'Puerto',
  'doctor.check.ports.nginx': 'Puerto nginx',
  'doctor.check.secrets.auth_secret': 'Secreto de autenticación',
  'doctor.check.secrets.flask_key': 'Clave secreta de Flask',
  'doctor.check.secrets.vnc_password': 'Contraseña VNC',
  'doctor.check.security.public_listeners': 'Escuchas públicas',
  'doctor.check.state.backend': 'Backend de estado compartido',
  'doctor.check.state.backend.effective': 'Backend efectivo',
  'doctor.check.state.integrity': 'Integridad del estado',
  'doctor.check.terminal.isolation': 'Aislamiento del terminal',
  'doctor.check.tls.certificates': 'Certificados TLS',
  'doctor.check.webauthn': 'WebAuthn',
  'doctor.check.webauthn.credentials': 'Passkeys registradas',
  'doctor.check.webauthn.origin': 'Origen WebAuthn',

  // Mensajes de findings del doctor — clave msg_key emitida por
  // doctor.py; el mensaje inglés del servidor queda como fallback.
  'doctor.msg.config_blockers': '{{n}} finding(s) bloqueante(s): {{details}}',
  'doctor.msg.config_blockers_ok': 'Sin findings de seguridad bloqueantes',
  'doctor.msg.config_consistency_ok': 'La configuración del perfil es consistente',
  'doctor.msg.dirs_missing': 'El directorio no existe: {{path}}',
  'doctor.msg.secret_ok_nondefault': 'Definido y no es el valor por defecto',
  'doctor.msg.secret_set': 'Definido',
  'doctor.msg.vnc_password_fail': 'VNC_PASSWORD está vacía o es la de fábrica',
  'doctor.msg.flask_key_warn': 'FLASK_SECRET_KEY no está definida',
  'doctor.msg.auth_secret_warn': 'AUTH_SECRET no está definido',
  'doctor.msg.tls_missing': 'TLS activado pero no se encuentran los certificados',
  'doctor.msg.tls_disabled': 'TLS desactivado',
  'doctor.msg.webauthn_unavailable': 'módulo no disponible',
  'doctor.msg.webauthn_hardened':
    'desactivado — el perfil endurecido exige políticas resistentes ' +
    'al phishing que ningún método puede cumplir',
  'doctor.msg.webauthn_disabled': 'desactivado',
  'doctor.msg.webauthn_pkg_missing':
    'WEBAUTHN_ENABLED=true pero el paquete webauthn no está ' +
    'instalado (pip install vnc-remote-secure[webauthn])',
  'doctor.msg.webauthn_origin_ok': 'origen/RP ID explícito o despliegue directo',
  'doctor.msg.webauthn_creds_missing':
    'El perfil endurecido exige políticas resistentes al phishing ' +
    'pero no hay ninguna passkey registrada — registra una ' +
    'credencial de admin antes de depender de este perfil',
  'doctor.msg.webauthn_creds_ok': '{{n}} passkey(s) registrada(s)',
  'doctor.msg.webauthn_store_unreadable': 'almacén ilegible',
  'doctor.msg.state_sqlite_ok':
    'Estado compartido SQLite (garantías entre procesos)',
  'doctor.msg.state_memory_dev':
    'Backend en memoria — las claims de un solo uso, la revocación ' +
    'y el rate limiting son locales al proceso (solo desarrollo)',
  'doctor.msg.state_memory_hardened':
    'Backend en memoria en un perfil endurecido — las sesiones ' +
    'revocadas y las claims TOTP no se propagan entre los procesos ' +
    'de servicio. Define SHARED_STATE_BACKEND=sqlite',
  'doctor.msg.state_unknown':
    "Backend desconocido '{{backend}}' — se usará memoria",
  'doctor.msg.state_fallback_fail':
    'El backend SQLite no pudo inicializarse — funcionando con ' +
    'memoria. Las revocaciones y claims de un solo uso NO se ' +
    'propagan entre procesos. Revisa el error de init de SQLite ' +
    'en los logs.',
  'doctor.msg.state_effective_ok': 'Backend efectivo: {{backend}}',
  'doctor.msg.state_probe_fail': 'No se pudo sondear el backend efectivo: {{err}}',
  'doctor.msg.integrity_ok': 'integrity_check de shared_state.db correcto',
  'doctor.msg.integrity_fail':
    'shared_state.db corrupta: {{err}} — ver ' +
    'docs/runbook/recovery.md §2',
  'doctor.msg.integrity_probe_fail': 'No se pudo ejecutar integrity_check: {{err}}',
  'doctor.msg.psutil_ok':
    'psutil presente — recolección de procesos huérfanos activada',
  'doctor.msg.psutil_missing':
    'psutil no instalado — los procesos huérfanos de los servicios ' +
    'no se recogen al reiniciar. Instala con: ' +
    'pip install "vnc-remote-secure[ops]"',
  'doctor.msg.uvicorn_ok':
    'uvicorn presente — las superficies web las sirve el servidor ASGI',
  'doctor.msg.uvicorn_missing':
    'uvicorn no instalado — los servicios web no pueden arrancar. ' +
    'Instala con: pip install "vnc-remote-secure"',
  'doctor.msg.term_sandbox_off':
    'TERMINAL_WINDOWS_SANDBOX=off — las shells del terminal pueden ' +
    'leer el directorio de datos del servicio (auth_secret.key, ' +
    'shared_state.db)',
  'doctor.msg.term_appcontainer':
    'Sandbox AppContainer ({{mode}}) — las shells del terminal no ' +
    'pueden leer el perfil de usuario ni los secretos del servicio',
  'doctor.msg.term_sid_fail':
    'Falló la derivación del SID de AppContainer — las shells del ' +
    'terminal se ejecutan sin sandbox',
  'doctor.msg.term_sandbox_unknown':
    'No se pudo verificar la disponibilidad del sandbox AppContainer',
  'doctor.msg.term_webterm_user':
    'WEBTERM_USER={{user}} — la shell baja privilegios',
  'doctor.msg.term_root_warn':
    'Ejecutando como root sin WEBTERM_USER — las shells del ' +
    'terminal se crean como root. Define WEBTERM_USER con un ' +
    'usuario sin privilegios',
  'doctor.msg.term_bwrap_ok':
    'sandbox bubblewrap activo — los directorios de secretos ' +
    '(run, config, ssl, data, log) quedan ocultos a las shells ' +
    'del terminal',
  'doctor.msg.term_bwrap_ns':
    'bubblewrap instalado pero los user namespaces sin privilegios ' +
    'están desactivados — las shells del terminal pueden leer los ' +
    'directorios de estado del servicio (auth_secret.key, ' +
    'shared_state.db)',
  'doctor.msg.term_no_isolation':
    'Sin root y sin bubblewrap — las shells del terminal se ' +
    'ejecutan como la cuenta del servicio y pueden leer ' +
    'auth_secret.key / escribir shared_state.db. Instala ' +
    'bubblewrap, define TERMINAL_COMMAND_ALLOWLIST o restringe ' +
    'el acceso al terminal',
  'doctor.msg.gamepad_vigem':
    'ViGEm disponible — mando virtual X360 XInput real (funciona ' +
    'incluso sin sesión interactiva)',
  'doctor.msg.gamepad_session0':
    'GAMEPAD_ENABLED pero sin sesión de consola interactiva ni ' +
    'driver ViGEmBus — SendInput no puede inyectar desde la ' +
    'Sesión 0. Instala ViGEmBus + `pip install vgamepad` o ' +
    'ejecuta el servicio en la sesión del usuario',
  'doctor.msg.gamepad_sendinput':
    'Solo inyección SendInput (sesión interactiva presente) — ' +
    'inyecta eventos de teclado/ratón, NO un gamepad XInput. ' +
    'Instala ViGEmBus + `pip install vgamepad` para emular un ' +
    'mando real',
  'doctor.msg.gamepad_verify_fail':
    'No se pudo verificar la sesión interactiva para SendInput',
  'doctor.msg.gamepad_no_evdev':
    'GAMEPAD_ENABLED pero evdev no está instalado — el reenvío ' +
    'de gamepad queda desactivado. pip install evdev',
  'doctor.msg.gamepad_uinput_ok':
    'uinput disponible — se puede crear el gamepad virtual',
  'doctor.msg.gamepad_no_uinput':
    'Falta /dev/uinput — carga el módulo uinput (modprobe uinput) ' +
    'o la inyección de gamepad fallará',
  'doctor.msg.fw_rules_ok': '{{n}} regla(s) VncRemoteSecure encontrada(s)',
  'doctor.msg.fw_rules_missing':
    'No hay reglas de firewall VncRemoteSecure (bind público ' +
    '{{host}} configurado)',
  'doctor.msg.fw_not_needed': 'No necesario (despliegue solo en loopback)',
  'doctor.msg.fw_unavailable': 'Chequeo de firewall no disponible: {{err}}',
  'doctor.msg.listeners_skip': 'No se pudieron enumerar los sockets en escucha',
  'doctor.msg.pl_websockify':
    'Puente websockify escuchando en {{addr}} — el gateway de ' +
    'autenticación puede saltarse directamente',
  'doctor.msg.pl_rfb_fail':
    'Puerto RFB {{port}} escuchando públicamente — la credencial ' +
    'DES de 8 caracteres es la única barrera; activa LoopbackOnly ' +
    'o mantén el perfil honesto',
  'doctor.msg.pl_ports_nginx':
    'Puertos de backend públicos siendo nginx el punto de ' +
    'entrada — posible bypass del gateway: {{ports}}',
  'doctor.msg.pl_ports_warn':
    'Puertos de backend expuestos públicamente (sin nginx): {{ports}}',
  'doctor.msg.pl_rfb_warn':
    'Puerto RFB público en {{addr}} — los clientes VNC directos ' +
    'dependen de una contraseña DES de 8 caracteres; prefiere ' +
    'nginx+websockify',
  'doctor.msg.pl_ok':
    'Ningún puerto de servicio interno expuesto públicamente',
  'doctor.msg.port_disabled': 'Desactivado vía {{env}}=false',
  'doctor.msg.port_listening': 'Escuchando en {{addr}}',
  'doctor.msg.port_not_listening': 'Sin escucha en {{addr}}',
  'doctor.msg.nginx_down':
    'NGINX_ENABLED=true pero nada escucha en {{port}} — el ' +
    'punto de entrada público está caído',
  'doctor.msg.bin_found': 'Encontrado',
  'doctor.msg.bin_missing': 'No encontrado en PATH',
  'doctor.msg.vnc_server_missing_win':
    'winvnc.exe no encontrado (puede seguir funcionando)',
  'doctor.msg.vnc_server_missing':
    'vncserver no está en PATH (puede seguir funcionando)',
  'doctor.msg.mod_installed': 'Instalado',
  'doctor.msg.mod_missing': 'Falta — instala con: pip install {{pip}}',

  // --- Config page --------------------------------------------------------------
  'config.page.title': 'Configuración',
  'config.page.subtitle':
    'Paridad con vnc-remote config: vista efectiva con provenance, ' +
    'validación, diff de perfiles y migración.',
  'config.filter': 'Filtrar variables',
  'config.vars': '{{count}} variables',
  'config.profile': 'Perfil',
  'config.profile.live': 'Entorno actual',
  'config.profile.activeMark': '(perfil activo)',
  'config.loadError': 'No se pudo cargar la configuración.',
  'config.col.var': 'Variable',
  'config.col.value': 'Valor',
  'config.col.source': 'Origen',
  'config.col.actions': 'Acciones',
  'config.explain': 'Explicar {{name}}',
  'config.explainLive': 'Mostrando el valor del perfil «{{profile}}»; lo anterior es la procedencia en vivo.',
  'config.ops.title': 'Operaciones',
  'config.ops.valid': 'Configuración válida',
  'config.ops.findings': '{{count}} hallazgo(s) de validación',
  'config.ops.diff': 'Diff de perfiles',
  'config.ops.preview': 'Vista previa',
  'config.ops.apply': 'Aplicar migración',
  'config.ops.noDiffs': 'Sin diferencias entre perfiles.',
  'config.ops.noMigrations': 'Sin migraciones pendientes.',
  'config.ops.migrationsApplied': 'Aplicadas {{count}} migración(es):',
  'config.ops.migrationsWould': 'Se aplicarían {{count}} migración(es):',
  'config.ops.migrateFailed': 'La migración falló',
  'config.history.title': 'Historial de configuración',
  'config.history.unavailable': 'Historial no disponible.',
  'config.history.empty':
    'Aún no hay snapshots — el primero se crea antes de la próxima mutación de .env.',
  'config.history.col.when': 'Cuándo',
  'config.history.col.snapshot': 'Snapshot',
  'config.history.col.actor': 'Actor',
  'config.history.col.reason': 'Motivo',
  'config.history.col.changes': 'Cambios',
  'config.history.col.file': 'Archivo',
  'config.history.restore': 'Restaurar',
  'config.history.keysChanged': 'Claves: {{keys}}',
  'config.history.restartAfter':
    'Reiniciar servicios tras restaurar (mismo step-up)',
  'config.history.restartQueued': 'reinicio encolado · job {{id}}',
  'config.history.restored':
    'Snapshot {{id}} restaurado',
  'config.history.error': 'El rollback falló',
  'config.history.stepup':
    'Restaurar este snapshot sobrescribe la configuración viva — confirma tu identidad.',
  'config.history.confirmTitle': 'Restaurar snapshot de configuración',
  'config.history.confirmBody':
    'Esto sobrescribe {{source}} con el snapshot {{id}}. El estado actual se snapshottea primero, así que el rollback es reversible.',

  // --- Portal ----------------------------------------------------------------
  'portal.metrics.host': 'Host',
  'portal.metrics.os': 'SO',
  'portal.metrics.uptime': 'Uptime',
  'portal.metrics.cpu': 'CPU',
  'portal.metrics.ram': 'RAM',
  'portal.metrics.disk': 'Disco',
  // Formatos de métricas — el backend emite <nombre>_fmt {key,params}
  // junto al string en inglés; el SPA localiza con estas plantillas.
  'metrics.fmt.cpu_load': 'Carga: {{load}}',
  'metrics.fmt.cpu_pct': '{{pct}}%',
  'metrics.fmt.mem_usage': '{{pct}}% ({{used}} MB de {{total}} MB)',
  'metrics.fmt.disk_linux':
    '/ {{size}} ({{used}} usados, {{pct}} lleno)',
  'metrics.fmt.disk_win': '{{drive}} {{pct}}% ({{free}} GB libres)',
  'metrics.fmt.uptime': '{{h}} h {{m}} min',
  'portal.lan.title': 'Acceso LAN',
  'portal.lan.desc': 'Direcciones locales del equipo.',
  'portal.lan.viaPublic': 'Servicios accesibles vía el dominio público:',
  'portal.services.title': 'Servicios',
  'portal.services.port': 'Puerto',
  'portal.services.link': 'Abrir',
  'portal.status.online': 'ONLINE',
  'portal.status.offline': 'OFFLINE',
  'portal.vncDirect.title': 'VNC directo',
  'portal.vncDirect.desc':
    'Acceso VNC nativo (sin navegador) disponible en loopback.',
  'portal.vncDirect.loopback': 'Solo loopback',
  'portal.banner.title': 'Sesión invitada activa',
  'portal.banner.role': 'Permiso',
  'portal.banner.expiresIn': 'Expira en',
  'portal.banner.viewOnly': 'Solo visualización',
  'portal.banner.noTerminal': 'Sin terminal',
  'portal.banner.singleUse': 'Uso único',
  'portal.sessions.title': 'Sesiones activas',
  'portal.sessions.empty': 'No hay sesiones efímeras activas.',
  'portal.sessions.role': 'Permiso',
  'portal.sessions.expires': 'Expira',
  'portal.sessions.uses': 'Usos',
  'portal.sessions.revoke': 'Revocar',
  'portal.sessions.revokeError': 'No se pudo revocar la sesión.',
  'portal.gamepad.desc': 'Reenvío de mando en directo para juegos.',
  'portal.gamepad.resume': 'Reanudar mando',
  'portal.gamepad.stop': 'Detener',
  'portal.error.restricted': 'Acceso restringido a operadores.',
  'portal.error.load': 'No se pudo cargar el portal.',
  'portal.adminLink': 'Panel de administración →',
  'portal.shell.system': 'shell del sistema',
  'portal.skipLink': 'Saltar al contenido',
  'portal.tagline': 'Portal de acceso a servicios',
  'portal.sysinfo': 'Información del sistema',
  'portal.maintenance.title': 'Mantenimiento',
  'portal.maintenance.desc':
    'El acceso está temporalmente limitado a administradores.',
  'portal.features.title': 'Funcionalidades',
  'portal.features.desktop.title': 'Escritorio remoto',
  'portal.features.desktop.desc':
    'Sesión VNC completa en el navegador vía noVNC sobre {{os}}.',
  'portal.features.terminal.title': 'Terminal web',
  'portal.features.terminal.desc':
    'Shell interactivo del sistema en el navegador ({{os}} · {{shell}}).',
  'portal.features.monitoring.title': 'Monitorización',
  'portal.features.monitoring.desc':
    'Panel de salud con métricas en vivo del host.',
  'portal.features.vnc.title': 'Acceso VNC',
  'portal.features.vnc.desc':
    'Servidor VNC escuchando en el puerto {{port}} (cliente nativo).',
  'portal.features.tls.title': 'TLS',
  'portal.features.tls.secure': 'Cifrado activo — certificado válido.',
  'portal.features.tls.insecure': 'Sin certificado — HTTP plano.',
  'portal.features.lan.title': 'Red local',
  'portal.features.lan.desc':
    'El portal es accesible desde otros equipos de tu LAN.',
  'portal.creds.title': 'Credenciales',
  'portal.creds.desc1': 'Las credenciales viven en ',
  'portal.creds.desc2': ' y en ',
  'portal.creds.desc3':
    ' — nunca se muestran en esta interfaz.',
  'portal.firewall.title': 'Firewall ({{os}})',
  'portal.firewall.desc':
    'Reglas necesarias para acceso externo:',
  'portal.ssl.title': 'Certificado SSL',
  'portal.ssl.desc': 'Estado del certificado TLS del portal.',

  // --- Share link ---------------------------------------------------------------
  'share.error.network': 'Error de red — inténtalo de nuevo.',
  'share.error.expired': 'Enlace expirado o ya utilizado.',
  'share.error.noToken': 'Enlace incompleto — falta el token.',
  'share.flag.viewOnly': 'solo visualización',
  'share.flag.singleUse': 'uso único',
  'share.flag.noTerminal': 'sin terminal',
  'share.flag.maxUses': 'máx. {{n}} usos',
  'share.title': 'Acceso compartido',
  'share.discarded':
    'Por seguridad, el token se eliminó de la barra de dirección.',
  'share.checking': 'Comprobando el enlace…',
  'share.grantPre': 'Este enlace te concede acceso',
  'share.action.view': 'de visualización',
  'share.action.viewControl': 'de visualización y control',
  'share.grantPost': 'a esta máquina.',
  'share.role': 'Permiso',
  'share.expiresIn': 'Expira en',
  'share.restrictions': 'Restricciones',
  'share.activating': 'Activando sesión…',
  'share.accept': 'Aceptar y entrar',
  'share.capTitle': 'Este enlace permitirá al operador remoto:',
  'share.cap.viewDesktop': 'Ver tu escritorio',
  'share.cap.controlDesktop': 'Controlar tu teclado y ratón',
  'share.cap.terminal': 'Abrir una terminal en tu equipo',
  'share.cap.audio': 'Escuchar el audio de tu equipo',
  'share.cap.gamepad': 'Usar un mando en tu equipo',
  'share.cap.files': 'Acceder a tus archivos',
  'share.cap.chat': 'Chatear contigo',
  'share.cap.controlWarn':
    'El control remoto permite escribir y actuar en el equipo como ' +
    'si la otra persona estuviera delante.',
  'share.expiresAuto':
    'La sesión se cerrará automáticamente en {{time}}.',
  'share.neverExpires':
    'Este enlace no caduca — sigue activo hasta que el operador lo revoque.',
  'share.endAnytime':
    'Puedes finalizarla en cualquier momento desde el portal.',
  'share.details': 'Detalles técnicos',
  'share.boundResource': 'Recurso vinculado',

  // --- Audio ------------------------------------------------------------------
  'audio.title': 'Audio remoto',
  'audio.connect': 'Conectar',
  'audio.disconnect': 'Desconectar',
  'audio.volume': 'Volumen',
  'audio.info.initial':
    'Pulsa Conectar para recibir el audio del equipo remoto.',
  'audio.error.conn': 'No se pudo conectar el audio.',
  'audio.state.streaming': 'emitiendo',
  'audio.state.connecting': 'conectando',
  'audio.state.error': 'error',
  'audio.state.disconnected': 'desconectado',
  'audio.bt.title': 'Altavoz Bluetooth',
  'audio.bt.desc':
    'El audio sale por el dispositivo de reproducción por defecto ' +
    'del navegador.',

  // --- Gamepad ------------------------------------------------------------------
  'gamepad.title': 'Gamepad remoto',
  'gamepad.connect': 'Conectar',
  'gamepad.disconnect': 'Desconectar',
  'gamepad.scan': 'Buscar mandos',
  'gamepad.info.initial':
    'Pulsa Conectar y después Buscar mandos para vincular tu gamepad ' +
    'local al juego remoto.',
  'gamepad.info.connected': 'Canal de gamepad abierto.',
  'gamepad.error.conn': 'No se pudo conectar el canal de gamepad.',
  'gamepad.pad.none': 'Ningún mando detectado.',
  'gamepad.pad.connected': 'Mando {{id}} enviando.',
  'gamepad.pad.disconnected': 'Mando desconectado.',
  'gamepad.pad.found': 'Mando detectado: {{id}}.',
  'gamepad.pad.notFound':
    'No se encontró ningún mando — pulsa un botón en el mando y ' +
    'reintenta.',
  'gamepad.state.connected': 'conectado',
  'gamepad.state.connecting': 'conectando',
  'gamepad.state.error': 'error',
  'gamepad.state.disconnected': 'desconectado',
  'gamepad.bt.title': 'Mando Bluetooth',
  'gamepad.bt.desc':
    'El navegador expone el mando vía la Gamepad API; los eventos se ' +
    'reenvían al host por WebSocket.',
  'gamepad.stick.left': 'Stick izquierdo',
  'gamepad.stick.right': 'Stick derecho',

  // --- Audio/Gamepad short aliases (as used by the pages) ---------------------------
  'audio.unauthorized': 'Sesión no autorizada para audio.',
  'audio.noService':
    'Este enlace no incluye acceso al audio del equipo remoto.',
  'audio.connectingTo': 'Conectando a {{url}}…',
  'audio.receiving': 'Recibiendo audio…',
  'audio.status':
    '{{clients}} oyente(s) · dispositivo {{device}} · {{bitrate}} kbps',
  'audio.closed': 'Conexión cerrada por el servidor.',
  'audio.error': 'Error: {{msg}}',
  'gamepad.unauthorized': 'Sesión no autorizada para gamepad.',
  'gamepad.closed': 'Conexión cerrada por el servidor.',
  'gamepad.revoked': 'Sesión revocada.',
  'gamepad.serviceOff':
    'El servicio de gamepad no está activo en el host o tu sesión ' +
    'no incluye ese permiso.',
  'gamepad.error': 'Error: {{msg}}',
  'portal.error.adminLink': 'Panel de administración →',

  // --- Terminal -------------------------------------------------------------------
  'terminal.unauthorized': 'Sesión no autorizada para el terminal.',
  'terminal.title': 'Terminal',
  'terminal.search': 'Buscar en el historial (Ctrl+F)',
  'terminal.reconnect': 'Reconectar',
  'terminal.find': 'Buscar en el historial (Enter: siguiente, Shift+Enter: anterior)',
  'terminal.findPrev': 'Coincidencia anterior',
  'terminal.findNext': 'Coincidencia siguiente',
  'terminal.download': 'Descargar historial de la sesión',
  'terminal.state.connected': 'conectado',
  'terminal.state.connecting': 'conectando',
  'terminal.state.error': 'error',
  'terminal.state.disconnected': 'desconectado',

  // --- Login (extra) ----------------------------------------------------------------
  'login.networkError': 'Error de red — el servicio puede estar caído.',
  'login.invalidCredentials': 'Credenciales no válidas.',
  'login.passkeyFailed': 'Falló la autenticación con passkey.',
  'webauthn.cancelled': 'Ceremonia cancelada.',
  'login.passkeyWaiting': 'Esperando el dispositivo…',
  'login.auditNote':
    'Los intentos de acceso quedan registrados en la auditoría.',

  // --- Sessions ----------------------------------------------------------------
  'sessions.title': 'Enlaces de acceso',
  'sessions.createTitle': 'Nueva sesión compartida',
  'sessions.role': 'Permiso',
  'sessions.ttl': 'Duración del enlace (s)',
  'sessions.filterRole': 'Filtrar por rol',
  'sessions.allRoles': 'Todos los roles',
  'sessions.maxUses': 'Usos máximos',
  'sessions.resource': 'Recurso',
  'sessions.ipRestriction': 'Restricción por IP',
  'sessions.ipPlaceholder': 'p. ej. 192.168.1.10',
  // Severidades de findings — etiqueta legible; el rank/colour sigue
  // viniendo del token del backend.
  'security.sev.critical': 'Crítica',
  'security.sev.high': 'Alta',
  'security.sev.medium': 'Media',
  'security.sev.low': 'Baja',
  'security.sev.warn': 'Aviso',
  'security.sev.info': 'Info',
  'sessions.viewOnly': 'Solo visualización',
  'sessions.noTerminal': 'Sin terminal',
  'sessions.singleUse': 'Uso único',
  'sessions.createLink': 'Crear enlace',
  'sessions.createdTitle': 'Enlace creado',
  'sessions.createdOnce':
    'Este enlace se muestra UNA vez — compártelo ahora.',
  'sessions.copy': 'Copiar',
  'sessions.createError': 'No se pudo crear la sesión.',
  'sessions.revokeError': 'No se pudo revocar la sesión.',
  'sessions.revokeAllError': 'No se pudieron revocar todas las sesiones.',
  'sessions.inventory': 'Inventario de sesiones',
  'sessions.viewsAria': 'Vista de sesiones',
  'sessions.revokeAll': 'Cerrar todo',
  'sessions.revokeAllConfirm': 'CERRAR TODO',
  'sessions.loadError': 'No se pudieron cargar las sesiones.',
  'sessions.col.ref': 'Ref',
  'sessions.col.state': 'Estado',
  'sessions.col.role': 'Permiso',
  'sessions.col.perms': 'Alcance',
  'sessions.col.resource': 'Recurso',
  'sessions.col.label': 'Etiqueta',
  'sessions.col.expires': 'Expira',
  'sessions.col.flags': 'Flags',
  'sessions.col.creator': 'Creador',
  'sessions.stateActive': 'activa',
  'sessions.stateRevoked': 'revocada',
  'sessions.permCount_one': '{{count}} permiso',
  'sessions.permCount_other': '{{count}} permisos',
  'sessions.revoke': 'Revocar',
  'sessions.revokeUndo':
    'La sesión {{id}} se revocará en 10 segundos.',
  'sessions.revokeTitle': 'Revocar sesión',
  'sessions.revokeBody':
    'La sesión {{id}} ({{role}}{{resource}}) quedará ' +
    'invalidada inmediatamente.',
  'sessions.revokeBodyResource': ' sobre {{resource}}',
  'sessions.revokeAllTitle': 'Cerrar todas las sesiones',
  'sessions.revokeAllBody':
    'Las {{count}} sesiones activas quedarán revocadas. Los ' +
    'invitados conectados perderán acceso de inmediato.',
  'sessions.selectRow': 'Seleccionar el enlace {{id}}…',
  'sessions.revokeSelected': 'Revocar seleccionadas ({{count}})',
  'sessions.bulkTitle': 'Revocar {{count}} sesiones',
  'sessions.bulkBody':
    'Los {{count}} enlaces seleccionados dejarán de ser válidos. ' +
    'Los invitados que aún no hayan entrado perderán el acceso.',
  'sessions.bulkRevokeUndo':
    'Se revocarán {{count}} sesiones en 10 segundos.',
  'sessions.revokeSomeFailed':
    '{{ok}} sesiones revocadas; {{failed}} fallaron.',
  'sessions.loadMore': 'Cargar más',
  'sessions.stepup.revokeAll': 'cierre de todas las sesiones activas',

  // --- Session creation wizard ---------------------------------------------------------
  'sessions.wizard.resources': 'Recurso',
  'sessions.wizard.permissions': 'Permisos',
  'sessions.wizard.limits': 'Duración y restricciones',
  'sessions.wizard.review': 'Revisión',
  'sessions.wizard.next': 'Siguiente',
  'sessions.wizard.back': 'Atrás',
  'sessions.wizard.stepOf': 'Paso {{n}} de {{total}}',
  'sessions.wizard.resourceHint':
    'Recomendado: vincular el enlace a un solo recurso. Sin ' +
    'vinculación, el token alcanza todos los recursos que sus ' +
    'permisos permitan.',
  'sessions.wizard.roleHint':
    'viewer = solo ver; support = asistencia; operator = control ' +
    'y gestión de sesiones; administrator = control total; ' +
    'custom = eliges los permisos uno a uno.',
  'sessions.wizard.summaryTitle': 'Resumen del acceso',
  'sessions.wizard.ttlQuick': 'Duración rápida',
  'sessions.wizard.ttlPreset.900': '15 min',
  'sessions.wizard.ttlPreset.1800': '30 min',
  'sessions.wizard.ttlPreset.3600': '1 h',
  'sessions.wizard.ttlPreset.28800': '8 h',
  'sessions.wizard.ttlPreset.86400': '1 día',
  'sessions.wizard.custom': 'personalizado',
  'sessions.wizard.ttlNever': 'Indefinido',
  'sessions.wizard.neverHint':
    'El enlace no caduca nunca — solo se puede cortar revocándolo ' +
    'desde esta pantalla.',
  'sessions.wizard.riskNever':
    'Este enlace no caduca: permanecerá activo hasta que lo revoques ' +
    'manualmente.',
  'sessions.wizard.permCustom': 'Permisos a conceder',
  'sessions.wizard.permsRequired': 'Marca al menos un permiso.',
  'sessions.wizard.customPermsHint':
    'El enlace concede exactamente los permisos marcados, sin ' +
    'expansión de rol. Los permisos de administración solo están ' +
    'disponibles con el rol administrator.',
  'sessions.never': 'Nunca',
  'sessions.wizard.restrictions': 'Restricciones',
  'sessions.wizard.restrictionsNone':
    'Ninguna — reutilizable desde cualquier IP hasta que expire.',
  'sessions.wizard.riskUnbound':
    'Sin vinculación de recurso: el enlace alcanzará todos los ' +
    'recursos permitidos por su rol.',
  'sessions.wizard.riskAdmin':
    'Permiso administrator: control total del sistema remoto.',
  'sessions.wizard.maxUsesN': 'máx. {{count}} usos',
  'sessions.wizard.ipOnly': 'solo desde {{ip}}',
  'sessions.wizard.permission': 'Permiso',
  'sessions.wizard.duration': 'Duración',
  'sessions.wizard.ttlInvalid': 'Entre 60 segundos y 7 días (604800 s).',
  'sessions.wizard.maxUsesInvalid': 'Entre 0 (sin límite) y 1000.',
  'sessions.wizard.ipInvalid':
    'IP o CIDR válidos (p. ej. 192.168.1.10 o 10.0.0.0/24), ' +
    'o "first-observed".',
  'sessions.wizard.emailInvalid': 'No parece una dirección de correo válida.',
  'sessions.res.desktop': 'Escritorio remoto',
  'sessions.res.terminal': 'Terminal',
  'sessions.res.audio': 'Audio',
  'sessions.res.gamepad': 'Gamepad',
  'sessions.res.all': 'Todos los recursos permitidos',
  'sessions.res.files': 'Archivos',
  'sessions.qrAlt': 'Código QR del enlace de invitación',
  'sessions.emailTo': 'Enviar el enlace por email a (opcional)',
  'sessions.emailPlaceholder': 'destinatario@dominio.com',
  'sessions.label': 'Etiqueta (opcional)',
  'sessions.labelPh': 'p. ej. soporte Juan, demo Q3',
  'sessions.labelEditAria': 'Editar etiqueta (Enter guarda, Esc cancela)',
  'sessions.labelAdd': 'Añadir etiqueta',
  'sessions.labelError': 'No se pudo guardar la etiqueta.',
  'sessions.emailedOk': 'Enlace enviado por email a {{to}}.',
  'sessions.emailedFail':
    'No se pudo enviar el email — copia el enlace manualmente.',
  'sessions.access.view': 'Solo visualización',

  // --- Access lifecycle split + detail -----------------------------------------
  'sessions.tab.invitations': 'Invitaciones',
  'sessions.tab.connections': 'Conexiones',
  'sessions.tab.history': 'Historial',
  'sessions.empty.invitations': 'No hay invitaciones pendientes.',
  'sessions.empty.createCta': '↑ Crear un enlace nuevo',
  'sessions.empty.connections': 'No hay conexiones en uso.',
  'sessions.empty.history': 'No hay accesos finalizados.',
  'sessions.stateExpired': 'expirada',
  'sessions.stateUsed': 'en uso',
  'sessions.stateInvitation': 'invitación',
  'sessions.detail.title': 'Acceso',
  'sessions.detail.created': 'Creado',
  'sessions.detail.createdBy': 'Creado por',
  'sessions.detail.uses': 'Usos',
  'sessions.detail.notFound':
    'Acceso no encontrado — pudo expirar o depurarse.',
  'sessions.detail.back': '← Volver a accesos',
  'sessions.detail.lastUsed': 'Último uso',
  'sessions.detail.lastIp': 'IP de uso',
  'sessions.detail.lastConnected': 'Última conexión',
  'sessions.detail.lastDisconnected': 'Última desconexión',
  'sessions.detail.connectionCount': 'Conexiones acumuladas',
  'sessions.detail.liveConnections': 'Conexiones activas ahora',
  'sessions.detail.duration': 'Duración',
  'sessions.tl.title': 'Línea temporal',
  'sessions.tl.created': 'Invitación creada',
  'sessions.tl.activated': 'Enlace usado',
  'sessions.tl.connected': 'Conexión iniciada',
  'sessions.tl.disconnected': 'Conexión cerrada',
  'sessions.tl.revoked': 'Sesión revocada',
  'sessions.detail.tabsAria': 'Secciones de la sesión',
  'sessions.detail.tab.summary': 'Resumen',
  'sessions.detail.tab.activity': 'Actividad',
  'sessions.detail.tab.chat': 'Chat',
  'sessions.detail.noActivity': 'Sin conexiones activas.',
  'sessions.detail.chatEnded':
    'La sesión ya no está activa — el chat está cerrado.',
  'sessions.detail.exportAudit': 'Exportar auditoría de la sesión',

  // --- Entity detail pages ----------------------------------------------------
  'users.detail.title': 'Operador',
  'users.detail.back': '← Volver a operadores',
  'jobs.detail.title': 'Tarea',
  'jobs.detail.notFound': 'Tarea no encontrada.',
  'jobs.detail.back': '← Volver a tareas',
  'jobs.detail.started': 'Inicio',
  'jobs.detail.finished': 'Fin',
  'jobs.detail.claimedBy': 'Ejecutor',
  'jobs.detail.payload': 'Parámetros',

  // --- Guest portal (/guest) -------------------------------------------------
  'guest.title': 'Portal de invitado',
  'guest.subtitle':
    'Los recursos a los que da acceso tu enlace compartido.',
  'guest.role': 'Permiso',
  'guest.expires': 'Expira',
  'guest.neverExpires': 'nunca caduca',
  'guest.resources': 'Recursos disponibles',
  'guest.endSession': 'Terminar sesión',
  'guest.none':
    'No hay sesión de invitado activa — esta página es para ' +
    'destinatarios de enlaces compartidos.',
  'guest.expired': 'La sesión ha expirado o fue revocada.',
  'guest.expiringSoon':
    'Quedan menos de 10 minutos de sesión — pide una nueva invitación al operador si necesitas más tiempo.',
  'guest.portalLink': 'Volver al portal',
  'guest.resDesc.desktop': 'Escritorio remoto en el navegador',
  'guest.resDesc.terminal': 'Terminal web',
  'guest.resDesc.audio': 'Receptor de audio en vivo',
  'guest.resDesc.gamepad': 'Reenvío de gamepad',
  'guest.resDesc.files': 'Carpeta compartida de archivos',
  'chat.title': 'Chat de la sesión',
  'chat.placeholder': 'Escribe un mensaje…',
  'chat.send': 'Enviar',
  'chat.sendError': 'No se pudo enviar el mensaje',
  'chat.empty': 'Sin mensajes todavía.',
  'chat.unavailable': 'Chat no disponible.',
  'chat.notify': 'Notificar mensajes nuevos',
  'files.title': 'Archivos compartidos',
  'files.subtitle':
    'Carpeta compartida del equipo remoto.',
  'files.dropHint': 'Arrastra archivos a esta página para subirlos.',
  'files.breadcrumb': 'Ruta actual',
  'files.rootDir': 'Carpeta raíz',
  'files.upload': 'Subir',
  'files.queue': 'Transferencias',
  'files.clearDone': 'Limpiar completadas',
  'files.st.queued': 'en cola',
  'files.st.uploading': 'subiendo…',
  'files.st.done': 'completada',
  'files.st.error': 'error',
  'files.st.cancelled': 'cancelada',
  'files.cancelUpload': 'Cancelar esta subida',
  'files.newDir': 'nueva-carpeta',
  'files.mkdir': 'Crear carpeta',
  'files.download': 'Descargar',
  'files.col.name': 'Nombre',
  'files.col.size': 'Tamaño',
  'files.col.mtime': 'Modificado',
  'files.empty': 'Carpeta vacía.',
  'files.truncated': 'Listado truncado: demasiadas entradas.',
  'files.loadError': 'No se pudo listar la carpeta.',
  'files.forbidden': 'Tu enlace no incluye acceso a archivos.',
  'files.forbiddenHint':
    'Pide al operador un enlace con el permiso de transferencia de ' +
    'archivos si necesitas subir o descargar.',
  'files.readOnlyHint': 'Consulta los archivos compartidos.',
  'files.uploadError': 'La subida falló.',
  'files.mkdirError': 'No se pudo crear la carpeta.',
  'files.renameError': 'No se pudo renombrar.',
  'files.deleteError': 'No se pudo borrar.',
  'files.tooBig': 'El archivo excede el límite permitido.',
  'files.rename': 'Renombrar',
  'files.delete': 'Borrar',
  'files.deleteTitle': '¿Borrar {{name}}?',
  'files.deleteDirTitle': '¿Borrar la carpeta {{name}}?',
  'files.deleteBody':
    'El archivo se eliminará de la carpeta compartida del equipo. ' +
    'Esta acción no se puede deshacer.',
  'files.deleteDirBody':
    'La carpeta y todo su contenido se eliminarán de la carpeta ' +
    'compartida del equipo. Esta acción no se puede deshacer.',

  // --- Connection center (/admin/connect) ------------------------------------
  'connect.title': 'Conexiones',
  'connect.subtitle':
    'Accesos directos al sistema remoto y enlaces compartidos.',
  'connect.direct': 'Acceso directo',
  'connect.directDesc':
    'Superficies de conexión disponibles en este host.',
  'connect.grants': 'Enlaces activos',
  'connect.grantsDesc':
    'Accesos compartidos vigentes — gestión completa en Sesiones.',
  'connect.newLink': 'Crear enlace',
  'connect.manage': 'Gestionar',
  'connect.guestView': 'Vista del invitado',
  'connect.empty': 'No hay enlaces activos.',

  // --- Recovery (/recovery) ----------------------------------------------------
  'recovery.title': 'Acceso de emergencia',
  'recovery.subtitle':
    'Usa un código de recuperación de un solo uso si perdiste tu ' +
    'segundo factor.',
  'recovery.username': 'Usuario',
  'recovery.password': 'Contraseña',
  'recovery.code': 'Código de recuperación',
  'recovery.submit': 'Entrar',
  'recovery.busy': 'Verificando…',
  'recovery.error': 'Credenciales no válidas.',
  'recovery.usedNote':
    'Cada código de recuperación es de un solo uso: se consume al ' +
    'entrar.',
  'recovery.where':
    '¿Sin códigos? Un administrador puede generarlos desde ' +
    'Seguridad → Secretos o con "vnc-remote secrets recovery-codes".',
  'recovery.back': '← Volver al portal',

  // --- Users (operators) --------------------------------------------------------------
  'users.title': 'Operadores',
  'users.confirmDeleteWord': 'ELIMINAR',
  'users.subtitle':
    'Cuentas de operador, permisos, sesiones y passkeys.',
  'users.loadError': 'No se pudieron cargar los operadores.',
  'users.loadErrorHint': 'No puedes editar cuentas hasta recuperar la conexión.',
  'users.newOperator': 'Nuevo operador',
  'users.username': 'Usuario',
  'users.role': 'Rol',
  'users.state': 'Estado',
  'users.perms': 'Permisos',
  'users.created': 'Creado',
  'users.actions': 'Acciones',
  'users.empty': 'No hay operadores registrados.',
  'users.systemTitle': 'Usuarios del sistema',
  'users.systemSubtitle':
    'Cuentas del SO gestionadas por la aplicación.',
  'users.sessionsRevoked':
    'Sesiones del operador {{name}} revocadas.',
  'users.stepup.delete': 'eliminación del operador {{name}}',
  'users.stepup.revoke':
    'revocación de sesiones del operador {{name}}',
  'users.revokeTitle': 'Revocar sesiones',
  'users.revokeAll': 'Revocar sesiones',
  'users.revokeBody':
    'Todas las sesiones activas del operador {{name}} quedarán ' +
    'invalidadas.',
  'users.deleteTitle': 'Eliminar operador',
  'users.deleteBody':
    'El operador {{name}} quedará marcado como eliminado ' +
    '(borrado lógico, con registro en auditoría).',
  'users.tempPassword': 'Contraseña temporal:',
  'users.createFailed': 'No se pudo crear el operador.',
  'users.creating': 'Creando…',
  'users.statusActive': 'activo',
  'users.statusDisabled': 'deshabilitado',
  'users.filterRole': 'Filtrar por rol',
  'users.allRoles': 'Todos los roles',
  'users.filterState': 'Filtrar por estado',
  'users.allStates': 'Todos los estados',
  'users.permCount_one': '{{count}} permiso',
  'users.permCount_other': '{{count}} permisos',
  'users.enable': 'Habilitar',
  'users.disable': 'Deshabilitar',
  'users.revokeSessions': 'Revocar sesiones',
  'users.detailError': 'No se pudo cargar el detalle del operador.',
  'users.passkeyCount_one': '{{count}} passkey',
  'users.passkeyCount_other': '{{count}} passkeys',
  'users.protected': 'protegido',
  'users.passkeys': 'Passkeys',
  'users.noPasskeys': 'Sin passkeys registradas.',
  'users.passkeyName': 'Nombre',
  'users.passkeyRegistered': 'Passkey registrada.',
  'users.passkeySigns': 'Firmas',
  'users.passkeyRenameAria': 'Renombrar passkey',
  'users.rename': 'Renombrar',
  'users.revoke': 'Revocar',
  'users.registerFailed': 'No se pudo registrar la passkey.',
  'users.passkeyNameAria': 'Nombre de la passkey',
  'users.passkeyNamePlaceholder': 'Portátil del trabajo',
  'users.registering': 'Registrando…',
  'users.registerPasskey': 'Registrar passkey',
  'users.webauthnUnsupported':
    'Este navegador no soporta WebAuthn.',
  'users.passkeysUnavailable':
    'Passkeys no disponibles: WebAuthn no está habilitado en el ' +
    'servidor (falta el extra webauthn o la configuración RP).',
  'users.stepup.passkey': 'registro de una passkey',
  'users.passkeyRevokeTitle': 'Revocar passkey',
  'users.passkeyRevokeBody':
    'La passkey {{ref}} dejará de poder autenticarse.',

  // --- System users ----------------------------------------------------------------
  'systemUsers.loadError': 'No se pudieron cargar los usuarios del sistema.',
  'systemUsers.loadErrorHint': 'No puedes gestionar cuentas del sistema hasta recuperar la conexión.',
  'systemUsers.opCreate': 'creación de un usuario del sistema',
  'systemUsers.opDelete': 'eliminación del usuario {{name}}',
  'systemUsers.username': 'Usuario',
  'systemUsers.password': 'Contraseña',
  'systemUsers.passwordHint': 'La contraseña se aplica a la cuenta del sistema operativo; usa una contraseña segura única.',
  'systemUsers.usernameAria': 'Nombre del usuario del sistema',
  'systemUsers.usernamePlaceholder': 'p. ej. vnc-operator',
  'systemUsers.passwordAria': 'Contraseña del usuario del sistema',
  'systemUsers.passwordPlaceholder': 'contraseña segura',
  'systemUsers.create': 'Crear usuario del sistema',
  'systemUsers.home': 'Carpeta personal',
  'systemUsers.uid': 'Identificador (UID)',
  'systemUsers.actions': 'Acciones',
  'systemUsers.empty': 'No hay usuarios del sistema gestionados.',
  'systemUsers.deleteTitle': 'Eliminar usuario del sistema',
  'systemUsers.confirmWord': 'ELIMINAR',
  'systemUsers.deleteBody':
    'El usuario {{name}} será eliminado del sistema. Esto no ' +
    'afecta a operadores del panel.',

  // --- Deleted operators ---------------------------------------------------------
  'deletedOps.title': 'Operadores eliminados',
  'deletedOps.subtitle':
    'Borrado lógico: restorable mientras persista el registro.',
  'deletedOps.username': 'Usuario',
  'deletedOps.role': 'Rol',
  'deletedOps.deletedAt': 'Eliminado',
  'deletedOps.actions': 'Acciones',
  'deletedOps.restore': 'Restaurar',
  'deletedOps.restoreTitle': 'Restaurar operador',
  'deletedOps.restoreBody':
    'El operador {{name}} volverá a estar activo con sus permisos ' +
    'previos.',
  'deletedOps.stepup.restore': 'restauración del operador {{name}}',
  'deletedOps.restoreFailed': 'No se pudo restaurar el operador.',
  'deletedOps.loadError': 'No se pudo cargar la lista de operadores eliminados.',

  // --- DataTable / bits -----------------------------------------------------------
  'table.errorText': 'Error al cargar los datos.',
  'table.emptyText': 'Sin datos que mostrar.',
  'table.selectAll': 'Seleccionar todas las filas',
  'table.selectRow': 'Seleccionar fila',
  'bits.expired': 'expirado',
  'bits.ago': 'hace {{d}}',
  'bits.copyRef': 'Copiar referencia {{id}}',
  'bits.copied': 'Copiado al portapapeles.',
  'bits.copyFail': 'No se pudo copiar al portapapeles.',
  'keys.title': 'Atajos de teclado',
  'keys.palette': 'Paleta de comandos — salta a cualquier sección',
  'keys.this': 'Esta ayuda',
  'keys.esc': 'Cierra diálogos, paneles y el modo inmersivo',
  'keys.tab': 'Recorre los controles del diálogo',
  'setup.title': 'Lista de puesta en marcha',
  'setup.subtitle': 'Todo lo de abajo se lee en vivo del sistema — un ✓ significa verificado, no asumido.',
  'setup.services': 'Servicios base arriba',
  'setup.services.ok': '{up}/{total} en ejecución',
  'setup.services.pending': 'hay servicios caídos — ejecuta el diagnóstico',
  'setup.posture': 'Postura de seguridad limpia',
  'setup.posture.ok': 'puntuación {score}/100, sin hallazgos bloqueantes',
  'setup.posture.pending': 'revisa los hallazgos en Seguridad',
  'setup.https': 'HTTPS / acceso externo',
  'setup.https.ok': 'TLS habilitado',
  'setup.https.pending': 'configura TLS o pon un reverse proxy delante',
  'setup.desktop': 'Escritorio remoto alcanzable',
  'setup.desktop.ok': 'backend VNC en ejecución',
  'setup.desktop.pending': 'abre la consola y revisa el servicio VNC',
  'setup.invite': 'Primer enlace de acceso',
  'setup.invite.ok': 'ya existe una sesión',
  'setup.invite.pending': 'crea tu primera invitación para compartir acceso',
  'setup.open': 'Abrir',
  'setup.dismiss': 'Oculta esta lista cuando quieras desde «Personalizar panel».',
  'lang.label': 'Idioma',
};

export type Messages = typeof es;
