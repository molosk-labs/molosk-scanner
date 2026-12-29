//! Spanish messages. Same keys and parameters as `pt_br.rs`.

const TEMPLATE: &str = r#"# Configuración de Molosk Scanner para este proyecto.
# Este archivo puede ir al repositorio. El token NUNCA va aquí:
# use `molosk login` o la variable de entorno MOLOSK_TOKEN.

# Dirección del panel Molosk al que este proyecto envía (solo se usa con --upload).
# Es una comprobación, no un destino: el token solo va al servidor de
# `molosk login`, de --server o de MOLOSK_SERVER, y el envío se rechaza cuando
# ese servidor no es el que está escrito aquí.
# server = "https://molosk.ejemplo.com"

# Nombre del proyecto en el panel. Por defecto: el nombre de la carpeta.
# project = "mi-proyecto"

# Idioma de la salida: "en" (por defecto), "pt-BR", "es", "de", "fr" o "zh-CN".
# La opción --lang y la variable MOLOSK_LANG tienen prioridad sobre esta clave.
# lang = "es"

# Carpetas y archivos fuera del análisis (patrones al estilo .gitignore).
# El .gitignore del proyecto ya se respeta, y carpetas como node_modules,
# target, vendor, dist, build y .venv siempre se ignoran.
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# Bibliotecas privadas (internas de la empresa). Los nombres que coinciden con
# estos patrones NUNCA se consultan en OSV ni en otro servicio externo, y
# aparecen marcados como "privada" en el informe. Acepta * y ?.
# Para limitar a un stack, use el prefijo: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = [
    # "@mi-empresa/*",
    # "nuget:MiEmpresa.*",
]

# Puerta de calidad para CI: el comando termina con código 1 cuando falla.
[gate]
# Falla si hay un hallazgo con esta gravedad o peor: blocker, critical, major, minor.
# fail_on = "critical"
# Falla si alguna nota (sospecha, seguridad, fiabilidad, mantenibilidad)
# es esta o peor: A, B, C, D o E.
# fail_on_rating = "D"
# Falla si una dependencia tiene una vulnerabilidad conocida de esta gravedad o peor: critical, high, moderate o low.
# fail_on_vulnerability = "high"
# Cobertura de líneas mínima aceptada, en porcentaje. Necesita un informe de cobertura (vea [coverage]).
# min_coverage = 80
# Mayor proporción aceptada de líneas duplicadas y mayor índice de deuda técnica, en porcentaje.
# max_duplication = 5
# max_debt_ratio = 10
# Mayor número aceptado de hallazgos por tipo: suspicious, vuln, hotspot, bug, smell o total.
# max_findings = { vuln = 0, bug = 0 }
# Con --baseline, la puerta mira solo los hallazgos que son nuevos.
# new_code_only = true

# Qué reglas se ejecutan. `molosk rules` las lista todas, con ids, grupos y etiquetas.
[rules]
# "recommended" (por defecto), "strict" (también las reglas opcionales) o "security" (sin code smells).
# profile = "recommended"
# Reglas apagadas y encendidas. Un selector es un id ("C003"), un prefijo ("C0*"), "type:smell",
# "group:tests" o "tag:cwe-89". `enable` se aplica después de `disable`.
# disable = ["C003", "type:smell"]
# enable = ["C121"]
# Otra gravedad para una regla: blocker, critical, major, minor o info.
# severity = { C003 = "info", "tag:cwe-89" = "blocker" }

# Hallazgos que quedan fuera del informe. Todas las claves son opcionales: `rules` (selectores), `paths`,
# `pattern` (expresión regular probada en la línea), `reason` y `expires` (AAAA-MM-DD).
# [[ignore]]
# rules = ["V002"]
# paths = ["tests/**", "**/*.fixture.json"]
# reason = "datos de prueba"
# expires = "2027-12-31"

# En el código, un comentario silencia un hallazgo. Lo que viene después de `:` es el motivo.
#   // molosk-ignore V003: <motivo>    esta línea
#   // molosk-ignore-next-line H002    la línea siguiente
#   // molosk-ignore-file C020         todo el archivo
#   // molosk-ignore-start C0*  ...  // molosk-ignore-end
[suppress]
# false: esos comentarios no se respetan.
# comments = true
# Otros marcadores que silencian la línea en la que están.
# markers = ["NOSONAR"]

# Límites de las mediciones. Los valores de abajo son los predeterminados.
[thresholds]
# function_lines = 100
# function_complexity = 20
# cognitive_complexity = 15
# parameters = 8
# nesting = 4
# class_methods = 35
# class_lines = 1000
# imports = 40
# file_complexity = 250
# file_nesting = 6
# file_lines = 1500
# line_length = 300
# long_lines = 3
# duplicated_lines = 40

# Sus propias reglas: una expresión regular cada una. Se ejecutan con las demás y aparecen
# en `molosk rules`. Solo `id`, `title` y `pattern` son obligatorios.
# [[rule]]
# id = "ACME001"
# title = "Uso directo del cliente heredado"
# description = "LegacyClient se salta la política de reintentos."
# fix = "Use ResilientClient."
# type = "smell"
# severity = "major"
# languages = ["cs", "js"]
# pattern = 'new\s+LegacyClient\('
# not = 'ResilientClient'
# paths = ["src/**"]
# exclude = ["src/legacy/**"]
# type: smell (por defecto), bug, vuln, hotspot o suspicious. severity: blocker, critical,
# major (por defecto), minor o info. `not`: la línea se deja en paz cuando también coincide con ella.
# Otras claves: file_has, file_not, multiline, code_only, comments, secret, scope, max, debt, tags.

# Lenguajes que quedan fuera del análisis. `molosk rules --languages` lista los conocidos.
[languages]
# disable = ["sql", "html"]

# Informes de cobertura de pruebas (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go, Istanbul).
# El escáner solo los lee: nunca ejecuta las pruebas. Vacío: se prueban los lugares habituales.
[coverage]
# reports = ["coverage/lcov.info"]

# Licencias de las dependencias, por id SPDX. `deny` hace fallar la puerta; con `allow`, cualquier
# otra licencia se señala.
[licenses]
# deny = ["AGPL-3.0-only", "GPL-3.0-only"]
# allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]

# Datos de la petición del proyecto. `sources`: expresiones que los leen, además de las que
# el scanner ya conoce. `sanitizers`: funciones cuyo resultado es seguro, o que comprueban el valor.
[flow]
# sources = ['ctx\.input\(', 'getParam\(']
# sanitizers = ["safeUrl", "Acme.Security.Clean"]

# Dependencias que no deben existir entre las partes del proyecto. `to` acepta rutas
# de archivos y nombres tal como se escriben en la importación (con *).
# [[architecture.forbid]]
# from = ["src/domain/**"]
# to = ["src/infrastructure/**", "Acme.Infrastructure*"]
# reason = "el dominio no conoce la infraestructura"
"#;

pub static MESSAGES: &[(&str, &str)] = &[
    // ----- command line -----
    ("cli.molosk.about", "Molosk Scanner: el perro guardián de su código, del commit al deploy.\nAnaliza código y dependencias en su máquina. Nunca envía código fuente.\nSin --offline, los nombres y versiones de las dependencias se consultan en OSV (api.osv.dev)."),
    ("cli.molosk.lang", "Idioma de la salida: en (por defecto), pt-BR, es, de, fr o zh-CN (o MOLOSK_LANG, molosk.toml)"),
    ("cli.molosk.lang.value", "IDIOMA"),
    ("cli.usage", "Uso"),
    ("cli.commands", "Comandos"),
    ("cli.options", "Opciones"),
    ("cli.arguments", "Argumentos"),
    ("cli.help", "Muestra esta ayuda"),
    ("cli.version", "Muestra la versión"),
    ("cli.scan.about", "Analiza una carpeta: código, comportamiento sospechoso y dependencias"),
    ("cli.scan.path", "Carpeta a analizar"),
    ("cli.scan.format", "Formato del informe"),
    ("cli.scan.output", "Guarda el informe en este archivo en lugar de mostrarlo en pantalla"),
    ("cli.scan.output.value", "ARCHIVO"),
    ("cli.scan.fail_on", "Falla (código 1) si hay un hallazgo con esta gravedad o peor: blocker, critical, major, minor"),
    ("cli.scan.fail_on.value", "GRAVEDAD"),
    ("cli.scan.fail_on_rating", "Falla (código 1) si alguna nota es esta o peor: A, B, C, D, E"),
    ("cli.scan.fail_on_rating.value", "NOTA"),
    ("cli.scan.offline", "No hace ninguna llamada de red: sin consulta de vulnerabilidades (que envía nombres y versiones de las dependencias a OSV) y sin envío"),
    ("cli.scan.upload", "Envía los resultados al panel Molosk: métricas, nombre del proyecto, dirección del repositorio, rama, commit y la lista de dependencias con la ruta de cada manifiesto (código fuente solo con --with-code)"),
    ("cli.scan.with_locations", "Con --upload: incluye regla, archivo y línea de cada hallazgo (nunca el fragmento)"),
    ("cli.scan.with_code", "Con --upload: envía también las líneas de código alrededor de cada hallazgo, con los secretos ocultos, para que el panel las muestre y explique (nunca archivos completos)"),
    ("cli.scan.no_wait", "Con --upload: termina en cuanto se entregan los resultados, sin esperar a que la plataforma acabe el análisis"),
    ("cli.scan.wait_timeout", "Con --upload: cuánto esperar el análisis de la plataforma, como 90s, 45m o 2h (por defecto: 30m)"),
    ("cli.scan.wait_timeout.value", "DURACIÓN"),
    ("cli.scan.server", "Dirección del panel Molosk (o MOLOSK_SERVER, `molosk login`; por defecto https://app.molosk.com). El molosk.toml del proyecto no puede elegirla"),
    ("cli.scan.token", "Token personal del scanner (o MOLOSK_TOKEN, `molosk login`)"),
    ("cli.scan.project", "Nombre del proyecto en el informe y en el panel (por defecto: molosk.toml o el nombre de la carpeta)"),
    ("cli.scan.project.value", "NOMBRE"),
    ("cli.scan.exclude", "Patrón de archivos fuera del análisis, estilo .gitignore (se puede repetir)"),
    ("cli.scan.no_deps", "No lee los archivos de dependencias"),
    ("cli.scan.no_code", "No analiza el código (solo dependencias)"),
    ("cli.scan.no_color", "Desactiva los colores en la salida de texto"),
    ("cli.rules.about", "Lista el catálogo de reglas"),
    ("cli.rules.format", "Formato de la salida"),
    ("cli.init.about", "Crea un molosk.toml comentado en la carpeta del proyecto"),
    ("cli.init.path", "Carpeta del proyecto"),
    ("cli.init.force", "Sobrescribe un molosk.toml existente"),
    ("cli.login.about", "Valida el token y guarda el acceso al panel en la carpeta de configuración del usuario"),
    ("cli.login.server", "Dirección del panel Molosk (o variable MOLOSK_SERVER)"),
    ("cli.login.token", "Token personal del scanner, mlk_... Mejor omítalo: el token se lee de MOLOSK_TOKEN, de la entrada estándar o se pide sin eco"),
    ("cli.logout.about", "Elimina el acceso guardado"),
    ("cli.version.about", "Muestra la versión"),
    // ----- general messages -----
    ("label.error", "error"),
    ("label.warning", "aviso"),
    ("lang.invalid", "idioma no válido: \"{value}\" en {source} (use en, pt-BR, es, de, fr o zh-CN)"),
    ("err.not_dir", "{path} no es una carpeta"),
    ("err.write", "no se pudo escribir {path}: {err}"),
    ("err.read", "no se pudo leer {path}: {err}"),
    ("err.create_dir", "no se pudo crear {path}: {err}"),
    ("err.remove", "no se pudo eliminar {path}: {err}"),
    ("logout.removed", "Acceso eliminado de esta máquina."),
    ("logout.none", "No había acceso guardado."),
    ("init.exists", "{path} ya existe. Use --force para sobrescribirlo."),
    ("init.created", "Creado {path}. Ajuste las exclusiones, las bibliotecas privadas y las puertas de calidad."),
    ("init.template", TEMPLATE),
    ("login.bad_token", "token con formato inesperado. El token del scanner empieza con mlk_ y tiene 44 caracteres."),
    ("login.connected", "Conectado a {server} como {who}."),
    ("login.saved", "Acceso guardado en {path} (fuera del proyecto)."),
    ("login.validate_failed", "no se pudo validar el token en {server}: {err}"),
    ("config.invalid", "{path} no válido: {err}"),
    ("config.no_user_dir", "no se pudo localizar la carpeta de configuración del usuario"),
    ("config.bad_server", "dirección del servidor no válida: \"{url}\" (use https://host, sin usuario, query ni fragmento)"),
    ("config.bad_severity", "gravedad no válida: \"{value}\" (use blocker, critical, major o minor)"),
    ("config.bad_rating", "nota no válida: \"{value}\" (use A, B, C, D o E)"),
    ("config.bad_type", "tipo de regla no válido: \"{value}\" (use smell, bug, vuln, hotspot o suspicious)"),
    ("config.bad_rule_severity", "gravedad no válida: \"{value}\" (use blocker, critical, major, minor o info)"),
    ("config.bad_profile", "perfil de reglas no válido: \"{value}\" (use recommended, strict o security)"),
    ("config.unknown_rule", "\"{value}\" no corresponde a ninguna regla (vea `molosk rules`)"),
    ("config.bad_threshold", "el límite \"{name}\" debe ser mayor que cero"),
    ("config.bad_language", "lenguaje desconocido: \"{value}\" (vea `molosk rules --languages`)"),
    ("config.bad_pattern", "expresión no válida: {err}"),
    ("config.bad_rule", "regla \"{id}\": {err}"),
    ("config.rule.duplicate", "este id ya lo usa otra regla"),
    ("config.rule.bad_id", "el id debe empezar por una letra y tener de 2 a 40 letras, dígitos, \".\", \"_\" o \"-\""),
    ("config.rule.bad_title", "el título es obligatorio (una línea, hasta 200 caracteres)"),
    ("config.rule.bad_scope", "ámbito no válido: \"{value}\" (use prod, tests o all)"),
    ("config.bad_ignore", "entrada [[ignore]] {n}: {err}"),
    ("config.ignore.empty", "indique al menos uno entre `rules`, `paths` y `pattern`"),
    ("config.ignore.bad_date", "fecha no válida \"{value}\" (use AAAA-MM-DD)"),
    ("walk.not_found", "carpeta no encontrada: {path} ({err})"),
    ("walk.bad_exclude", "patrón de exclusión no válido \"{glob}\": {err}"),
    ("walk.bad_excludes", "patrones de exclusión no válidos: {err}"),
    ("http.network", "fallo de red: {err}"),
    ("http.not_json", "respuesta no válida (no es JSON)"),
    ("http.status", "el servidor respondió {status}"),
    ("http.status_msg", "el servidor respondió {status}: {msg}"),
    ("http.dashboard.401", "el token del escáner falta, no es válido, venció o fue revocado. Cree uno en el panel y ejecute `molosk login`, o defina MOLOSK_TOKEN."),
    ("http.dashboard.403", "esta cuenta está bloqueada o desactivada"),
    ("http.dashboard.413", "el envío supera el tamaño permitido"),
    ("http.dashboard.429", "demasiadas solicitudes, o se alcanzó el límite diario de envíos de la cuenta. Inténtelo más tarde."),
    ("http.dashboard.unavailable", "el panel no está disponible en este momento. Inténtelo de nuevo en unos instantes."),
    ("config.http_server", "la dirección del servidor \"{url}\" usa http:// (sin cifrado): el token viajaría en texto plano. Use https://. http:// solo se acepta para esta máquina (localhost, 127.0.0.1, [::1])."),
    ("http.redirect", "el servidor respondió {status}, una redirección a {to}. El token nunca acompaña una redirección: indique la dirección final en --server."),
    ("upload.project_server_untrusted", "el molosk.toml de este proyecto apunta a {project}, pero su token es de {trusted}. Un archivo del proyecto no puede elegir adónde va su token, así que no se envió nada. Si confía en {project}, indíquelo usted mismo: ejecute `molosk login --server {project}`, o pase --server {project} (o MOLOSK_SERVER) junto con un token de ese servidor."),
    ("upload.stored_token_other_server", "el token guardado por `molosk login` es de {stored}, no de {server}, y solo se envía al servidor para el que se guardó. Ejecute `molosk login --server {server}`, o pase un token de ese servidor en MOLOSK_TOKEN."),
    ("login.prompt", "Token del scanner (mlk_...)"),
    ("login.read_failed", "no se pudo leer el token: {err}"),
    ("login.no_token", "no se indicó ningún token. Escríbalo cuando se pida, páselo por la entrada estándar o defina MOLOSK_TOKEN."),
    ("login.token_flag_warning", "un token pasado con --token queda en el historial del shell y aparece en la lista de procesos. Prefiera `molosk login` sin --token (pide el token sin eco), la entrada estándar o MOLOSK_TOKEN."),
    ("write.err.symlink", "escritura rechazada en {path}: es un enlace simbólico"),
    ("write.err.outside", "escritura rechazada en {path}: la ruta lleva fuera de la carpeta del proyecto ({root})"),
    // ----- upload to the dashboard -----
    ("upload.need_server", "--upload necesita la dirección del panel: use --server, MOLOSK_SERVER o `molosk login`."),
    ("upload.need_token", "--upload necesita un token: use `molosk login`, --token o MOLOSK_TOKEN."),
    ("upload.dropped_locations", "{n} ubicación(es) de hallazgos quedaron fuera del envío para caber en los límites de la API."),
    ("upload.dropped_deps", "{n} dependencia(s) quedaron fuera del envío (nombre fuera del patrón aceptado por la API o por encima del límite de 20.000)."),
    ("upload.sent", "resultados enviados al panel (análisis {id})."),
    ("upload.code_sent", "{n} hallazgo(s) se enviaron con sus líneas de código (--with-code). Los valores que parecen secretos se ocultaron."),
    ("upload.code_dropped", "{n} hallazgo(s) se enviaron sin sus líneas de código para respetar los límites de la API."),
    ("upload.code_refused", "Si este panel todavía no acepta líneas de código, envíe los resultados sin --with-code."),
    ("upload.registered", "registrado"),
    ("upload.see", "véalo en {url}"),
    ("upload.public", "informe público: {url}"),
    ("upload.failed", "el envío al panel falló: {err}"),
    ("upload.too_big", "el envío tiene {kb} KB y supera el límite de 2 MB de la API. Envíe sin --with-locations."),
    ("upload.bad_whoami", "respuesta inesperada del servidor (sin correo). ¿La dirección es realmente de un panel Molosk?"),
    // ----- waiting for the platform -----
    ("wait.start", "esperando a que la plataforma termine el análisis (hasta {limit}; use --no-wait para no esperar)"),
    ("wait.queued", "en la cola, posición {position}"),
    ("wait.queued_plain", "en la cola"),
    ("wait.running", "analizando las bibliotecas: {pct}%"),
    ("wait.running_count", "analizando las bibliotecas: {pct}% ({current} de {total})"),
    ("wait.stalled", "el motor de análisis no responde"),
    ("wait.done", "análisis de la plataforma terminado en {time}"),
    ("wait.reputation", "reputación {value}/100"),
    ("wait.risk.trusted", "confiable"),
    ("wait.risk.attention", "requiere atención"),
    ("wait.risk.risk", "en riesgo"),
    ("wait.libraries", "bibliotecas: {public} públicas, {private} privadas"),
    ("wait.vulnerable", "{n} con vulnerabilidades abiertas"),
    ("wait.unsupported", "este panel no informa el avance del análisis: el escáner no lo esperó."),
    ("wait.failed", "la plataforma no pudo terminar el análisis. Los resultados se entregaron: vea el motivo en el panel."),
    ("wait.canceled", "el análisis fue cancelado en la plataforma."),
    ("wait.gone", "el análisis se eliminó del panel antes de terminar."),
    ("wait.lost", "los resultados se entregaron, pero no se pudo seguir el análisis: {err}"),
    ("wait.timeout", "la plataforma no terminó el análisis en {limit}. Los resultados se entregaron y el análisis continúa en el panel. Use --wait-timeout para esperar más, o --no-wait para no esperar."),
    ("wait.err.duration", "duración no válida en --wait-timeout: \"{value}\" (use 90s, 45m o 2h, de 1s a 24h)"),
    // ----- scan -----
    ("scan.saved", "informe guardado en {path} · notas: sospecha {suspicion}, seguridad {security}, fiabilidad {reliability}, mantenibilidad {maintainability} · {findings} hallazgo(s), {vulns} vulnerabilidad(es) en dependencias"),
    ("scan.gate_failed", "puerta de calidad no superada: {reasons}"),
    ("code.not_analyzed", "Código no analizado (--no-code)."),
    ("warn.unreadable", "{n} archivo(s) no se pudieron leer (permiso denegado, antivirus o archivo en uso) y quedaron fuera del análisis."),
    ("warn.manifests_limit", "{n} archivos de dependencias quedaron fuera (límite de {max})."),
    ("warn.osv_failed", "No se pudieron consultar las vulnerabilidades en OSV: {err}"),
    ("warn.truncated", "La lista de vulnerabilidades puede estar incompleta (se alcanzó el límite de consulta)."),
    ("manifest.unreadable", "no se pudo leer el archivo"),
    ("manifest.bad_json", "JSON no válido: {err}"),
    ("manifest.bad_toml", "TOML no válido: {err}"),
    ("dep.inherited", "heredada del proyecto padre"),
    ("dep.path_or_git", "ruta o git"),
    ("vuln.reason.no_deps", "dependencias no analizadas (--no-deps)"),
    ("vuln.reason.offline", "modo sin conexión: no se hizo ninguna consulta de red"),
    ("vuln.reason.failed", "la consulta a OSV falló: {err}"),
    ("gate.reason.findings", "{n} hallazgo(s) con gravedad {severity} o peor"),
    ("gate.reason.rating", "la nota de {rating} es {value} (límite: {limit} o peor)"),
    ("gate.reason.new_findings", "{n} hallazgo(s) nuevo(s) con gravedad {severity} o peor"),
    ("gate.reason.coverage", "la cobertura de líneas es {value}% (mínimo: {limit}%)"),
    ("gate.reason.no_coverage", "no se encontró ningún informe de cobertura (cobertura mínima: {limit}%)"),
    ("gate.reason.duplication", "las líneas duplicadas son {value}% (límite: {limit}%)"),
    ("gate.reason.debt", "la tasa de deuda técnica es {value}% (límite: {limit}%)"),
    ("gate.reason.count", "{n} hallazgo(s) del tipo {kind} (límite: {limit})"),
    ("gate.reason.total", "{n} hallazgo(s) en total (límite: {limit})"),
    ("gate.reason.vulns", "{n} vulnerabilidad(es) conocida(s) con gravedad {severity} o peor en las dependencias"),
    ("gate.reason.license", "{n} dependencia(s) con una licencia rechazada por el proyecto"),
    ("config.bad_gate_type", "tipo de hallazgo desconocido en [gate] max_findings: \"{value}\" (use suspicious, vuln, hotspot, bug, smell o total)"),
    ("config.bad_vuln_severity", "gravedad de vulnerabilidad no válida: \"{value}\" (use critical, high, moderate o low)"),
    ("config.bad_percent", "porcentaje no válido en [gate] {key}: {value} (use un número de 0 a 100)"),
    ("baseline.invalid", "{file} no es un informe escrito por `molosk scan --format json`"),
    ("coverage.invalid", "{file} no es un informe de cobertura que el escáner sepa leer (LCOV, Cobertura, JaCoCo, Clover, OpenCover, perfil de cobertura de Go o JSON de Istanbul)"),
    ("coverage.outside", "{file}: los informes de cobertura indicados en molosk.toml deben estar dentro del proyecto"),
    ("sbom.bad_format", "formato de SBOM no válido: \"{value}\" (use cyclonedx o spdx)"),
    ("sbom.saved", "SBOM guardado en {path} ({format}, {n} componentes)"),
    ("text.coverage", "Cobertura de pruebas: {lines}% de las líneas ({covered} de {total}){branches} · {source}"),
    ("text.coverage_branches", ", {rate}% de las ramas"),
    ("text.coverage_low", "Menos cubiertos: {list}"),
    ("text.baseline", "Comparado con {file}: {new} nuevo(s), {known} ya conocido(s), {fixed} que ya no aparece(n)"),
    ("tag.new", "nuevo"),
    ("tag.optional", "opcional"),
    ("text.suppressed", "Excluidos por el proyecto: {comment} por comentarios en el código, {config} por molosk.toml"),
    ("text.customization", "Reglas cambiadas por el proyecto: {disabled} desactivada(s), {enabled} opcional(es) activada(s), {custom} propia(s)"),
    ("text.expired", "Entradas [[ignore]] con la fecha vencida, que ya no se aplican: {list}"),
    ("text.licenses", "Licencias: declarada en {known} dependencia(s), sin declarar en {unknown}"),
    ("text.license_denied", "{name} {version}: la licencia {license} está rechazada por el proyecto"),
    ("text.license_not_allowed", "{name} {version}: la licencia {license} no está entre las aceptadas por el proyecto"),
    ("text.malicious", "PAQUETES MALICIOSOS: {list}"),
    ("rules.languages_title", "Lenguajes y tipos de archivo que lee el escáner ({n})"),
    ("rules.count", "{n} reglas"),
    ("rules.no_match", "ninguna regla coincide con \"{selector}\""),
    ("rules.standards", "Normas: {list}"),
    ("rules.languages", "Lenguajes: {list}"),
    ("verdict.none", "No se encontró ninguna técnica sospechosa."),
    ("verdict.some", "{n} señal(es) sospechosa(s); la más grave: {title}."),
    ("note.only_binaries", "El proyecto solo trae binarios compilados: no hay código fuente que leer."),
    ("note.skipped", "{n} archivo(s) demasiado grandes o por encima del límite quedaron fuera."),
    ("cap.net", "Accede a la red"),
    ("cap.shell", "Ejecuta comandos del sistema"),
    ("cap.eval", "Ejecuta código armado en tiempo de ejecución"),
    ("cap.dynload", "Carga módulos por nombre calculado"),
    ("cap.envall", "Lee todas las variables de entorno"),
    ("cap.secretfile", "Lee archivos de credenciales"),
    ("cap.blob", "Trae bloques grandes de datos codificados"),
    // ----- finding details -----
    ("detail.dup", "unas {n} líneas repetidas"),
    ("detail.build_rs", "build.rs se ejecuta al compilar el proyecto"),
    ("detail.decodes_to", "se decodifica como {value}"),
    ("detail.url_pieces", "dirección armada por partes"),
    ("detail.url_codes", "dirección escrita con códigos de carácter"),
    ("detail.url_reversed", "dirección escrita al revés"),
    ("detail.minified", "{kb} KB en {lines} línea(s)"),
    ("detail.decisions", "{decisions} puntos de decisión en {lines} líneas"),
    ("detail.nesting", "{depth} niveles de anidamiento"),
    ("detail.lines", "{lines} líneas"),
    ("detail.fn_lines", "{name}: {n} líneas de código (límite: {max})"),
    ("detail.fn_complexity", "{name}: {n} caminos por la función (límite: {max})"),
    ("detail.fn_cognitive", "{name}: complejidad cognitiva {n} (límite: {max})"),
    ("detail.fn_nesting", "{name}: {n} niveles de anidamiento (límite: {max})"),
    ("detail.fn_params", "{name}: {n} parámetros (límite: {max})"),
    ("detail.class_methods", "{name}: {n} métodos (límite: {max})"),
    ("detail.class_lines", "{name}: {n} líneas de código (límite: {max})"),
    ("detail.cohesion", "{name}: {n} grupos de métodos que no comparten ningún campo ({sizes} métodos)"),
    ("detail.imports", "{n} imports (límite: {max})"),
    ("detail.same_as", "mismo cuerpo que {name} (línea {line})"),
    ("detail.cycle", "ciclo de importación: {path}"),
    ("detail.cycle_more", "ciclo de importación de {n} archivos: {path}"),
    ("detail.layer", "importa {target}"),
    ("detail.layer_reason", "importa {target}: {reason}"),
    ("detail.flow", "{name} guarda un dato de la petición leído en la línea {line}"),
    ("detail.flow_param", "{name} lo rellena el framework con un dato de la petición"),
    ("detail.flow_call", "{name} recibe un dato de la petición en la llamada de la línea {line}"),
    ("config.bad_layer", "una entrada [[architecture.forbid]] necesita `from` y `to`"),
    ("config.bad_sanitizer", "nombre no válido en [flow] sanitizers: \"{value}\" (use el nombre de una función, como clean o Acme.Security.Clean)"),
    ("config.bad_source", "expresión no válida en [flow] sources: \"{value}\": {err}"),
    ("config.source.empty", "coincide con un texto vacío, así que cada línea sería dato de la petición"),
    ("detail.flow_own", "dato de la petición, tal como el proyecto lo define en [flow] sources"),
    ("detail.long_lines", "{n} líneas con más de 300 caracteres"),
    ("detail.dense", "{decisions} decisiones en {lines} líneas, {depth} niveles de anidamiento"),
    ("detail.fingerprint", "{n} tipos de datos de la máquina recogidos en un archivo con acceso a la red"),
    ("detail.uses", "usa {what}"),
    ("detail.what.net", "red"),
    ("detail.what.shell", "comandos del sistema"),
    ("detail.what.eval", "ejecución dinámica"),
    ("detail.secret_files_net", "archivos de credenciales + red"),
    ("detail.env_net", "todas las variables de entorno + red"),
    ("detail.blob_eval", "bloque codificado + ejecución dinámica"),
    ("detail.cmdclass", "setup.py reemplaza pasos de instalación (cmdclass)"),
    ("detail.msbuild", "el archivo .targets/.props ejecuta comandos durante el build"),
    ("detail.nuget", "{file} se ejecuta al instalar el paquete NuGet"),
    ("detail.masked", "[oculto]"),
    // ----- severity of dependency vulnerabilities -----
    ("osv.sev.critical", "Crítica"),
    ("osv.sev.high", "Alta"),
    ("osv.sev.moderate", "Media"),
    ("osv.sev.low", "Baja"),
    ("osv.sev.unknown", "Desconocida"),
    // ----- texts shared by the reports -----
    ("tag.install", "instalación"),
    ("tag.test", "prueba/ejemplo"),
    ("report.languages", "Lenguajes (líneas): {list}"),
    ("report.capabilities", "Capacidades vistas en el código: {list}"),
    ("report.install_files", "Se ejecutan en la instalación o en el build: {list}"),
    ("report.no_findings", "Ningún hallazgo."),
    ("report.vulns_not_checked", "Vulnerabilidades no consultadas: {reason}"),
    ("col.stack", "Stack"),
    ("col.library", "Biblioteca"),
    ("col.version", "Versión"),
    ("col.use", "Uso"),
    ("col.status", "Estado"),
    ("col.origin", "Origen"),
    ("dep.local", "local (ruta o git)"),
    ("dep.clean", "sin fallos conocidos"),
    ("dep.unpinned", "versión no fijada"),
    ("dep.unchecked", "no consultada"),
    ("vuln.fixed_in", "corregida en {version}"),
    ("vuln.no_fix", "sin corrección informada"),
    // ----- text report -----
    ("text.header", "Molosk Scanner {version} · el perro guardián de su código"),
    ("text.project", "Proyecto: "),
    ("text.folder", "Carpeta:  "),
    ("text.git", "Git:      "),
    ("text.date", "Fecha:    "),
    ("text.ratings_title", "NOTAS (A es la mejor, E la peor)"),
    ("text.metrics_title", "MÉTRICAS"),
    ("text.metrics_size", "Archivos analizados: {files} · Líneas: {lines} ({code_lines} de código) · Funciones: {functions}"),
    ("text.metrics_quality", "Complejidad: {complexity} ({per_function} por función) · Duplicación: {duplication}% · Deuda técnica: {debt} min ({ratio}%)"),
    ("text.metrics_skipped", "Minificados: {minified} · Binarios: {binaries} · Fuera del análisis (tamaño/límite): {skipped}"),
    ("text.findings_title", "HALLAZGOS ({n})"),
    ("text.more_findings", "... y {n} más (use --format json o html para verlos todos)"),
    ("text.deps_title", "DEPENDENCIAS ({direct} directas, {transitive} transitivas)"),
    ("text.no_manifests", "No se encontró ningún archivo de dependencias de los stacks cubiertos."),
    ("text.manifest", "{path} ({n} declaradas)"),
    ("text.manifest_lock", "{path} ({n} declaradas, versiones de {lock})"),
    ("text.vulns_known", "Vulnerabilidades conocidas: {total} en {deps} dependencia(s) · {queried} consultadas en OSV"),
    ("text.private_count", "{n} biblioteca(s) privada(s): nunca se consultan fuera de esta máquina."),
    ("text.unpinned_count", "{n} sin versión fijada: no se pueden consultar fallos sin la versión exacta (use un archivo de bloqueo)."),
    ("text.dep_private", "privada (no consultada)"),
    ("text.dep_vulns", "{n} fallo(s) abierto(s), el peor: {worst}"),
    ("text.transitive", " (transitiva)"),
    ("text.more", "... y {n} más"),
    ("text.more_deps", "... y {n} más (use --format json o html para verlas todas)"),
    ("text.verdict_title", "VEREDICTO"),
    ("text.vulns_summary", "{n} vulnerabilidad(es) conocida(s) en dependencias; la más grave: {worst}."),
    ("text.gate_failed", "PUERTA DE CALIDAD: NO SUPERADA"),
    ("text.footer", "Análisis estático por heurísticas: puede haber falsos positivos. Ningún código salió de esta máquina."),
    ("text.footer_shared", "Análisis estático por heurísticas: puede haber falsos positivos. Solo las líneas alrededor de cada hallazgo van a su panel (--with-code)."),
    ("rules.title", "Catálogo de reglas de Molosk ({n} reglas)"),
    ("rules.severities", "Gravedades"),
    ("rules.ratings", "Notas"),
    // ----- HTML report -----
    ("html.analyzed", "Analizado el {date} · {ms} ms · scanner {version}"),
    ("html.vulns_summary", "{n} vulnerabilidad(es) conocida(s) en {deps} dependencia(s); la más grave: {worst}."),
    ("html.gate_failed", "Puerta de calidad: no superada"),
    ("html.ratings", "Notas"),
    ("html.metrics", "Métricas"),
    ("html.m.files", "Archivos analizados"),
    ("html.m.code_lines", "Líneas de código"),
    ("html.m.functions", "Funciones"),
    ("html.m.complexity", "Complejidad"),
    ("html.m.per_function", "{value} por función"),
    ("html.m.duplication", "Duplicación"),
    ("html.m.debt", "Deuda técnica"),
    ("html.m.minified", "Minificados / binarios"),
    ("html.m.skipped", "Fuera del análisis"),
    ("html.findings", "Hallazgos ({n})"),
    ("html.all", "Todos ({n})"),
    ("html.deps_title", "Dependencias ({direct} directas, {transitive} transitivas)"),
    ("html.vulns_known", "{total} vulnerabilidad(es) conocida(s) en {deps} dependencia(s). {queried} consultadas en OSV (solo ecosistema, nombre y versión)."),
    ("html.files_read", "Archivos leídos:"),
    ("html.no_deps", "No se encontró ninguna dependencia de los stacks cubiertos."),
    ("html.dep_private", "privada"),
    ("html.dep_private_note", "no consultada fuera de esta máquina"),
    ("html.transitive", "transitiva"),
    ("html.footer", "Generado por Molosk Scanner {version} ({os} {arch}). Análisis estático por heurísticas: puede haber falsos positivos. Este informe es local; ningún código salió de la máquina que ejecutó el análisis."),
    ("html.footer_shared", "Generado por Molosk Scanner {version} ({os} {arch}). Análisis estático por heurísticas: puede haber falsos positivos. Este informe es local. Solo las líneas alrededor de cada hallazgo se enviaron a su panel (--with-code)."),
    ("html.findings_intro", "Cada tarjeta explica un problema: por qué importa, cómo corregirlo y dónde está. Los más graves aparecen primero."),
    ("html.why", "Por qué importa"),
    ("html.fix", "Cómo corregirlo"),
    ("html.whole_file", "Se refiere al archivo completo, no a una sola línea."),
    ("html.more", "Mostrar {n} más"),
    ("html.masked", "{mask} marca un valor oculto porque parece un secreto."),
    // ----- SARIF -----
    ("sarif.help", "{why} {fix} Tipo: {kind}. Gravedad: {severity}."),
    ("sarif.dep.short", "Dependencia con vulnerabilidad conocida"),
    ("sarif.dep.full", "La versión en uso de esta biblioteca tiene una vulnerabilidad pública registrada en OSV."),
    ("sarif.dep.help", "Actualice la biblioteca a la versión corregida indicada en el mensaje."),
    ("sarif.dep.tag", "Dependencias"),
    ("sarif.fixed_in", "Corregida en {version}."),
    ("sarif.no_fix", "Sin versión corregida informada."),
    ("sarif.srcroot", "Raíz del proyecto analizado"),
    ("cli.scan.banner", "Banners del README: modelos separados por comas, o `all` (vea `molosk banner --list`). Con --upload vienen del informe público del proyecto, que se abre"),
    ("cli.scan.banner.value", "MODELOS"),
    ("cli.scan.banner_local", "Deja los banners como archivos SVG del proyecto y no abre el informe público"),
    ("cli.scan.banner_dir", "Carpeta de los banners (por defecto: .molosk/banners en la carpeta analizada)"),
    ("cli.scan.banner_dir.value", "CARPETA"),
    ("cli.scan.banner_theme", "Tema de los banners: dark, light o both"),
    ("cli.scan.banner_theme.value", "TEMA"),
    ("cli.scan.banner_no_date", "No pone la fecha del análisis en los banners"),
    ("cli.scan.summary", "Graba el resumen en Markdown, para el resumen del pipeline"),
    ("cli.scan.summary.value", "ARCHIVO"),
    ("cli.banner.about", "Genera los banners SVG a partir de un informe JSON del scan"),
    ("cli.banner.from", "Informe generado por `molosk scan --format json`"),
    ("cli.banner.from.value", "ARCHIVO"),
    ("cli.banner.model", "Modelos, separados por comas, o `all` (por defecto: todos)"),
    ("cli.banner.model.value", "MODELOS"),
    ("cli.banner.dir", "Carpeta donde grabar los SVG"),
    ("cli.banner.dir.value", "CARPETA"),
    ("cli.banner.theme", "Tema: dark, light o both"),
    ("cli.banner.theme.value", "TEMA"),
    ("cli.banner.no_date", "No pone la fecha del análisis en los banners"),
    ("cli.banner.summary", "Graba también el resumen en Markdown, para el resumen del pipeline"),
    ("cli.banner.summary.value", "ARCHIVO"),
    ("cli.banner.list", "Lista los modelos disponibles"),
    ("cli.readme.about", "Pone o actualiza los banners en el README, entre los marcadores de Molosk"),
    ("cli.readme.path", "Carpeta del proyecto"),
    ("cli.readme.file", "Archivo README, a partir de la carpeta del proyecto"),
    ("cli.readme.file.value", "ARCHIVO"),
    ("cli.readme.dir", "Carpeta de los banners, a partir de la carpeta del proyecto"),
    ("cli.readme.dir.value", "CARPETA"),
    ("cli.readme.scanned", "Carpeta indicada a `molosk scan`, a partir de la carpeta del proyecto, cuando no fue la propia carpeta del proyecto"),
    ("cli.readme.scanned.value", "CARPETA"),
    ("cli.readme.local", "Usa los archivos SVG del proyecto, sin ninguna dirección del sitio"),
    ("cli.readme.model", "Modelos a mostrar, separados por comas (por defecto: los del último análisis, o los que están en la carpeta)"),
    ("cli.readme.model.value", "MODELOS"),
    ("cli.readme.link", "Dirección que se abre al hacer clic en los banners (por defecto: el informe público del proyecto, cuando está publicado)"),
    ("cli.readme.link.value", "URL"),
    ("cli.readme.check", "No graba: sale con código 1 si el README necesita cambiar"),
    ("banner.about.hero", "franja ancha para el inicio del README, con el perro, las notas y los totales (1200×300)"),
    ("banner.about.summary", "tarjeta resumen: las cuatro notas, vulnerabilidades, bibliotecas y código (880×270)"),
    ("banner.about.grade", "sello compacto con la nota general, la peor de las cuatro notas (A a E)"),
    ("banner.about.ratings", "sello compacto con las cuatro notas: sospecha, seguridad, fiabilidad y mantenibilidad"),
    ("banner.about.vulns", "sello compacto con las vulnerabilidades conocidas de las bibliotecas, por gravedad"),
    ("banner.about.libs", "tarjeta de bibliotecas: total, con vulnerabilidad, sin fallo conocido y no consultadas (432×244)"),
    ("banner.about.code", "tarjeta de análisis de código: hallazgos por gravedad, notas, líneas y duplicación (432×244)"),
    ("banner.alt.hero", "Molosk: visión general del proyecto"),
    ("banner.alt.summary", "Molosk: resumen del análisis"),
    ("banner.alt.grade", "Molosk: nota general"),
    ("banner.alt.ratings", "Molosk: notas de A a E"),
    ("banner.alt.vulns", "Molosk: vulnerabilidades de las bibliotecas"),
    ("banner.alt.libs", "Molosk: bibliotecas"),
    ("banner.alt.code", "Molosk: análisis de código"),
    ("banner.err.model", "modelo de banner desconocido: {value}. Modelos: {models}, o all"),
    ("banner.err.none", "no se indicó ningún modelo de banner. Modelos: {models}, o all"),
    ("banner.err.theme", "tema de banner desconocido: {value}. Use dark, light o both"),
    ("banner.err.schema", "el archivo no es un informe {schema}. Genérelo con `molosk scan --format json`"),
    ("banner.err.from", "indique el informe con --from (generado por `molosk scan --format json`), o use --list"),
    ("banner.err.json", "{path} no es un JSON válido: {err}"),
    ("banner.written", "{n} banner(s) en {dir} ({changed} modificado(s))"),
    ("banner.summary_written", "resumen en Markdown grabado en {path}"),
    ("banner.site", "los banners del README vienen de este informe, que cualquiera con la dirección puede abrir. Para dejarlo todo local, use --banner-local"),
    ("banner.site_off", "el informe público de este proyecto se desactivó en el panel, así que los banners se grabaron como archivos. Para usar los del sitio, actívelo allí"),
    ("banner.site_unsupported", "este panel todavía no sirve los banners del README, así que se grabaron como archivos"),
    ("banner.site_failed", "no se pudo abrir el informe público para los banners del README: {err}"),
    ("banner.grade.label", "nota general"),
    ("banner.grade.a", "excelente"),
    ("banner.grade.b", "bueno"),
    ("banner.grade.c", "atención"),
    ("banner.grade.d", "malo"),
    ("banner.grade.e", "crítico"),
    ("banner.vuln.critical", "críticas"),
    ("banner.vuln.high", "altas"),
    ("banner.vuln.moderate", "medias"),
    ("banner.vuln.low", "bajas"),
    ("banner.vulns.label", "Vulnerabilidades"),
    ("banner.vulns.unchecked", "no consultadas"),
    ("banner.vulns.none", "ninguna conocida"),
    ("banner.version", "scanner v{version}"),
    ("banner.summary.eyebrow", "Análisis de Molosk Scanner"),
    ("banner.findings.one", "{n} hallazgo"),
    ("banner.findings.other", "{n} hallazgos"),
    ("banner.code.title", "Análisis de código"),
    ("banner.code.skipped", "código no analizado"),
    ("banner.code.inlines", "hallazgos en {lines} líneas"),
    ("banner.code.finding", "hallazgo en el código"),
    ("banner.code.findings", "hallazgos en el código"),
    ("banner.code.foot", "{lines} líneas de código · {duplication}% de duplicación"),
    ("banner.libs.title", "Bibliotecas"),
    ("banner.libs.split", "directas: {direct} · transitivas: {transitive}"),
    ("banner.libs.skipped", "bibliotecas no analizadas"),
    ("banner.libs.total", "bibliotecas en el proyecto"),
    ("banner.libs.affected", "con vulnerabilidad"),
    ("banner.libs.clean", "sin fallo conocido"),
    ("banner.libs.unchecked", "no consultadas"),
    ("banner.libs.private.one", "{n} privada"),
    ("banner.libs.private.other", "{n} privadas"),
    ("banner.short.suspicion", "Sospecha"),
    ("banner.short.security", "Seguridad"),
    ("banner.short.reliability", "Fiabil."),
    ("banner.short.maintainability", "Manten."),
    ("banner.hero.eyebrow", "Vigilado por Molosk"),
    ("banner.hero.line", "Código y bibliotecas analizados por Molosk Scanner, el perro guardián de su código."),
    ("banner.hero.vuln.one", "{n} vulnerabilidad conocida"),
    ("banner.hero.vuln.other", "{n} vulnerabilidades conocidas"),
    ("banner.hero.lib.one", "{n} biblioteca"),
    ("banner.hero.lib.other", "{n} bibliotecas"),
    ("banner.hero.finding.one", "{n} hallazgo en el código"),
    ("banner.hero.finding.other", "{n} hallazgos en el código"),
    ("banner.md.title", "Molosk · {project}"),
    ("banner.md.rating", "Evaluación"),
    ("banner.md.grade", "Nota"),
    ("banner.md.findings", "Hallazgos"),
    ("banner.md.code", "{findings} hallazgos en {lines} líneas · {duplication}% de duplicación"),
    ("banner.md.vulns", "{total} conocidas, en {libs} bibliotecas"),
    ("banner.md.foot", "Generado por Molosk Scanner en esta ejecución. El código fuente no se envió a ningún lugar."),
    ("banner.md.coverage_label", "Cobertura de pruebas"),
    ("banner.md.coverage", "{lines}% de las líneas"),
    ("banner.md.coverage_branches", "{lines}% de las líneas, {branches}% de las ramas"),
    ("banner.md.baseline_label", "Comparado con la base"),
    ("banner.md.baseline", "{new} nuevo(s), {known} ya conocido(s), {fixed} que ya no aparece(n)"),
    ("banner.md.gate_failed", "Puerta de calidad: no superada"),
    ("readme.note", "Bloque generado por Molosk Scanner (molosk readme). No lo edite a mano: se reescribe en cada ejecución."),
    ("readme.err.outside", "la carpeta de los banners ({dir}) debe estar dentro del proyecto, para que el README apunte a ella"),
    ("readme.err.markers", "los marcadores de Molosk en el README están incompletos o repetidos. Deje un solo par: <!-- molosk:start --> y <!-- molosk:end -->"),
    ("readme.err.link", "dirección inválida en --link: {value}. Use http:// o https://"),
    ("readme.err.missing", "el modelo {model} no tiene banner en {dir}. Genérelo con `molosk scan --banner {model}`"),
    ("readme.err.empty", "ningún banner en {dir}. Genérelos con `molosk scan --banner all`"),
    ("readme.unchanged", "{path}: banners ya actualizados, nada que grabar"),
    ("readme.kept", "{path}: sin noticias del panel en esta carpeta, así que se mantuvieron los banners del sitio que ya estaban (use --local para mostrar los archivos)"),
    ("readme.outdated", "{path}: los banners del README están desactualizados"),
    ("readme.updated", "{path}: bloque de Molosk actualizado ({n} banner(s))"),
    ("banner.vuln.critical.one", "crítica"),
    ("banner.vuln.high.one", "alta"),
    ("banner.vuln.moderate.one", "media"),
    ("banner.vuln.low.one", "baja"),
];
