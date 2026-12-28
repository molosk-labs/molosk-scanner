//! German messages. Same keys and parameters as `en.rs`.

const TEMPLATE: &str = r#"# Konfiguration von Molosk Scanner für dieses Projekt.
# Diese Datei darf committet werden. Das Token gehört NIEMALS hier hinein:
# Verwenden Sie `molosk login` oder die Umgebungsvariable MOLOSK_TOKEN.

# Adresse des Molosk-Dashboards, an das dieses Projekt berichtet (nur mit --upload).
# Sie dient der Prüfung, nicht als Ziel: Das Token geht nur an den Server aus
# `molosk login`, --server oder MOLOSK_SERVER, und der Upload wird verweigert,
# wenn dieser Server nicht der hier eingetragene ist.
# server = "https://molosk.example.com"

# Projektname im Dashboard. Standard: der Ordnername.
# project = "mein-projekt"

# Ausgabesprache: "en" (Standard), "pt-BR", "es", "de", "fr" oder "zh-CN".
# Die Option --lang und die Variable MOLOSK_LANG haben Vorrang vor diesem Schlüssel.
# lang = "de"

# Ordner und Dateien, die nicht gescannt werden (Muster im Stil von .gitignore).
# Die .gitignore des Projekts wird bereits berücksichtigt, und Ordner wie node_modules,
# target, vendor, dist, build und .venv werden immer ignoriert.
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# Private Bibliotheken (firmenintern). Namen, die zu diesen Mustern passen,
# werden NIEMALS bei OSV oder einem anderen externen Dienst abgefragt und
# im Bericht als "private" gekennzeichnet. Erlaubt sind * und ?.
# Um ein Muster auf einen Stack zu beschränken, nutzen Sie ein Präfix: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = [
    # "@meine-firma/*",
    # "nuget:MeineFirma.*",
]

# Quality Gate für CI: Schlägt es fehl, endet der Befehl mit Exit-Code 1.
[gate]
# Schlägt fehl, wenn es einen Befund mit diesem oder höherem Schweregrad gibt: blocker, critical, major, minor.
# fail_on = "critical"
# Schlägt fehl, wenn eine Bewertung (Verdacht, Sicherheit, Zuverlässigkeit, Wartbarkeit)
# diese oder schlechter ist: A, B, C, D oder E.
# fail_on_rating = "D"
# Schlägt fehl, wenn eine Abhängigkeit eine bekannte Schwachstelle dieses oder höheren Schweregrads hat: critical, high, moderate oder low.
# fail_on_vulnerability = "high"
# Niedrigste akzeptierte Zeilenabdeckung in Prozent. Braucht einen Abdeckungsbericht (siehe [coverage]).
# min_coverage = 80
# Höchster akzeptierter Anteil duplizierter Zeilen und höchste Quote technischer Schulden, in Prozent.
# max_duplication = 5
# max_debt_ratio = 10
# Höchste akzeptierte Anzahl von Befunden je Typ: suspicious, vuln, hotspot, bug, smell oder total.
# max_findings = { vuln = 0, bug = 0 }
# Mit --baseline betrachtet das Gate nur die neuen Befunde.
# new_code_only = true

# Welche Regeln laufen. `molosk rules` listet alle auf, mit IDs, Gruppen und Tags.
[rules]
# "recommended" (Standard), "strict" (auch die optionalen Regeln) oder "security" (ohne Code Smells).
# profile = "recommended"
# Aus- und eingeschaltete Regeln. Ein Selektor ist eine ID ("C003"), ein Präfix ("C0*"), "type:smell",
# "group:tests" oder "tag:cwe-89". `enable` wird nach `disable` angewendet.
# disable = ["C003", "type:smell"]
# enable = ["C121"]
# Anderer Schweregrad für eine Regel: blocker, critical, major, minor oder info.
# severity = { C003 = "info", "tag:cwe-89" = "blocker" }

# Befunde, die nicht im Bericht erscheinen. Jeder Schlüssel ist optional: `rules` (Selektoren), `paths`,
# `pattern` (regulärer Ausdruck, an der Zeile geprüft), `reason` und `expires` (JJJJ-MM-TT).
# [[ignore]]
# rules = ["V002"]
# paths = ["tests/**", "**/*.fixture.json"]
# reason = "Testdaten"
# expires = "2027-12-31"

# Im Code unterdrückt ein Kommentar einen Befund. Was nach dem `:` steht, ist der Grund.
#   // molosk-ignore V003: <Grund>    diese Zeile
#   // molosk-ignore-next-line H002    die nächste Zeile
#   // molosk-ignore-file C020         die ganze Datei
#   // molosk-ignore-start C0*  ...  // molosk-ignore-end
[suppress]
# false: Diese Kommentare werden nicht beachtet.
# comments = true
# Weitere Markierungen, die ihre eigene Zeile unterdrücken.
# markers = ["NOSONAR"]

# Grenzwerte der Messungen. Die Werte unten sind die Standardwerte.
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

# Eigene Regeln: je ein regulärer Ausdruck. Sie laufen mit den anderen und erscheinen
# in `molosk rules`. Nur `id`, `title` und `pattern` sind erforderlich.
# [[rule]]
# id = "ACME001"
# title = "Direkte Nutzung des alten Clients"
# description = "LegacyClient umgeht die Wiederholungsrichtlinie."
# fix = "ResilientClient verwenden."
# type = "smell"
# severity = "major"
# languages = ["cs", "js"]
# pattern = 'new\s+LegacyClient\('
# not = 'ResilientClient'
# paths = ["src/**"]
# exclude = ["src/legacy/**"]
# type: smell (Standard), bug, vuln, hotspot oder suspicious. severity: blocker, critical,
# major (Standard), minor oder info. `not`: Die Zeile bleibt unberührt, wenn sie auch darauf passt.
# Weitere Schlüssel: file_has, file_not, multiline, code_only, comments, secret, scope, max, debt, tags.

# Sprachen, die nicht analysiert werden. `molosk rules --languages` listet die bekannten auf.
[languages]
# disable = ["sql", "html"]

# Berichte zur Testabdeckung (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go, Istanbul).
# Der Scanner liest sie nur: Er führt nie Tests aus. Leer: Die üblichen Orte werden geprüft.
[coverage]
# reports = ["coverage/lcov.info"]

# Lizenzen der Abhängigkeiten, nach SPDX-ID. `deny` lässt das Gate fehlschlagen; mit `allow` wird jede
# andere Lizenz gemeldet.
[licenses]
# deny = ["AGPL-3.0-only", "GPL-3.0-only"]
# allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]

# Anfragedaten des Projekts. `sources`: Ausdrücke, die sie lesen, zusätzlich zu denen, die der
# Scanner kennt. `sanitizers`: Funktionen, deren Ergebnis sicher ist oder die den Wert prüfen.
[flow]
# sources = ['ctx\.input\(', 'getParam\(']
# sanitizers = ["safeUrl", "Acme.Security.Clean"]

# Abhängigkeiten, die es zwischen den Teilen des Projekts nicht geben darf. `to` nimmt Dateipfade
# und Namen, wie sie im Import stehen (mit *).
# [[architecture.forbid]]
# from = ["src/domain/**"]
# to = ["src/infrastructure/**", "Acme.Infrastructure*"]
# reason = "die Domäne kennt die Infrastruktur nicht"
"#;

pub static MESSAGES: &[(&str, &str)] = &[
    // ----- command line -----
    ("cli.molosk.about", "Molosk Scanner: der Wachhund für Ihre Bibliotheken.\nScannt Code und Abhängigkeiten auf Ihrem Rechner. Lädt niemals Quellcode hoch.\nOhne --offline werden Namen und Versionen der Abhängigkeiten bei OSV (api.osv.dev) abgefragt."),
    ("cli.molosk.lang", "Ausgabesprache: en (Standard), pt-BR, es, de, fr oder zh-CN (oder MOLOSK_LANG, molosk.toml)"),
    ("cli.molosk.lang.value", "SPRACHE"),
    ("cli.usage", "Verwendung"),
    ("cli.commands", "Befehle"),
    ("cli.options", "Optionen"),
    ("cli.arguments", "Argumente"),
    ("cli.help", "Diese Hilfe anzeigen"),
    ("cli.version", "Version anzeigen"),
    ("cli.scan.about", "Einen Ordner scannen: Code, verdächtiges Verhalten und Abhängigkeiten"),
    ("cli.scan.path", "Zu scannender Ordner"),
    ("cli.scan.format", "Berichtsformat"),
    ("cli.scan.output", "Den Bericht in diese Datei schreiben, statt ihn auszugeben"),
    ("cli.scan.output.value", "DATEI"),
    ("cli.scan.fail_on", "Fehlschlagen (Exit-Code 1), wenn es einen Befund mit diesem oder höherem Schweregrad gibt: blocker, critical, major, minor"),
    ("cli.scan.fail_on.value", "SCHWEREGRAD"),
    ("cli.scan.fail_on_rating", "Fehlschlagen (Exit-Code 1), wenn eine Bewertung diese oder schlechter ist: A, B, C, D, E"),
    ("cli.scan.fail_on_rating.value", "BEWERTUNG"),
    ("cli.scan.offline", "Keine Netzwerkzugriffe: keine Schwachstellenabfrage (die Namen und Versionen der Abhängigkeiten an OSV sendet) und kein Upload"),
    ("cli.scan.upload", "Die Ergebnisse an das Molosk-Dashboard senden: Metriken, Projektname, Repository-Adresse, Branch, Commit und die Abhängigkeitsliste mit dem Pfad jedes Manifests (Quellcode nur mit --with-code)"),
    ("cli.scan.with_locations", "Mit --upload: Regel, Datei und Zeile jedes Befunds mitsenden (niemals den Codeausschnitt)"),
    ("cli.scan.with_code", "Mit --upload: auch die Codezeilen rund um jeden Befund mitsenden, mit verborgenen Geheimnissen, damit das Dashboard sie zeigen und erklären kann (niemals ganze Dateien)"),
    ("cli.scan.no_wait", "Mit --upload: beenden, sobald die Ergebnisse übermittelt sind, ohne auf den Abschluss der Analyse durch die Plattform zu warten"),
    ("cli.scan.wait_timeout", "Mit --upload: wie lange auf die Analyse der Plattform gewartet wird, z. B. 90s, 45m oder 2h (Standard: 30m)"),
    ("cli.scan.wait_timeout.value", "DAUER"),
    ("cli.scan.server", "Adresse des Molosk-Dashboards (oder MOLOSK_SERVER, `molosk login`; Standard https://app.molosk.com). Die molosk.toml des Projekts kann sie nicht festlegen"),
    ("cli.scan.token", "Persönliches Scanner-Token (oder MOLOSK_TOKEN, `molosk login`)"),
    ("cli.scan.project", "Projektname im Bericht und im Dashboard (Standard: molosk.toml oder der Ordnername)"),
    ("cli.scan.project.value", "NAME"),
    ("cli.scan.exclude", "Muster für Dateien, die nicht gescannt werden, im Stil von .gitignore (wiederholbar)"),
    ("cli.scan.no_deps", "Abhängigkeitsdateien nicht lesen"),
    ("cli.scan.no_code", "Den Code nicht analysieren (nur Abhängigkeiten)"),
    ("cli.scan.no_color", "Farben in der Textausgabe abschalten"),
    ("cli.rules.about", "Den Regelkatalog auflisten"),
    ("cli.rules.format", "Ausgabeformat"),
    ("cli.init.about", "Eine kommentierte molosk.toml im Projektordner anlegen"),
    ("cli.init.path", "Projektordner"),
    ("cli.init.force", "Eine vorhandene molosk.toml überschreiben"),
    ("cli.login.about", "Das Token prüfen und den Dashboard-Zugang im Konfigurationsordner des Benutzers speichern"),
    ("cli.login.server", "Adresse des Molosk-Dashboards (oder die Variable MOLOSK_SERVER)"),
    ("cli.login.token", "Persönliches Scanner-Token, mlk_... Am besten weglassen: Das Token wird dann aus MOLOSK_TOKEN oder von der Standardeingabe gelesen oder ohne Anzeige abgefragt"),
    ("cli.logout.about", "Den gespeicherten Zugang entfernen"),
    ("cli.version.about", "Version anzeigen"),
    // ----- general messages -----
    ("label.error", "Fehler"),
    ("label.warning", "Warnung"),
    ("lang.invalid", "unbekannte Sprache: \"{value}\" in {source} (möglich sind en, pt-BR, es, de, fr oder zh-CN)"),
    ("err.not_dir", "{path} ist kein Ordner"),
    ("err.write", "{path} konnte nicht geschrieben werden: {err}"),
    ("err.read", "{path} konnte nicht gelesen werden: {err}"),
    ("err.create_dir", "{path} konnte nicht angelegt werden: {err}"),
    ("err.remove", "{path} konnte nicht entfernt werden: {err}"),
    ("logout.removed", "Zugang von diesem Rechner entfernt."),
    ("logout.none", "Es war kein Zugang gespeichert."),
    ("init.exists", "{path} existiert bereits. Mit --force überschreiben Sie die Datei."),
    ("init.created", "{path} angelegt. Passen Sie die Ausschlüsse, die privaten Bibliotheken und die Quality Gates an."),
    ("init.template", TEMPLATE),
    ("login.bad_token", "unerwartetes Token-Format. Das Scanner-Token beginnt mit mlk_ und ist 44 Zeichen lang."),
    ("login.connected", "Mit {server} als {who} verbunden."),
    ("login.saved", "Zugang in {path} gespeichert (außerhalb des Projekts)."),
    ("login.validate_failed", "das Token konnte bei {server} nicht geprüft werden: {err}"),
    ("config.invalid", "{path} ist ungültig: {err}"),
    ("config.no_user_dir", "der Konfigurationsordner des Benutzers wurde nicht gefunden"),
    ("config.bad_server", "ungültige Serveradresse: \"{url}\" (Format https://host, ohne Benutzer, Query oder Fragment)"),
    ("config.bad_severity", "ungültiger Schweregrad: \"{value}\" (möglich sind blocker, critical, major oder minor)"),
    ("config.bad_rating", "ungültige Bewertung: \"{value}\" (möglich sind A, B, C, D oder E)"),
    ("config.bad_type", "ungültiger Regeltyp: \"{value}\" (möglich sind smell, bug, vuln, hotspot oder suspicious)"),
    ("config.bad_rule_severity", "ungültiger Schweregrad: \"{value}\" (möglich sind blocker, critical, major, minor oder info)"),
    ("config.bad_profile", "ungültiges Regelprofil: \"{value}\" (möglich sind recommended, strict oder security)"),
    ("config.unknown_rule", "\"{value}\" passt auf keine Regel (siehe `molosk rules`)"),
    ("config.bad_threshold", "der Grenzwert \"{name}\" muss größer als null sein"),
    ("config.bad_language", "unbekannte Sprache: \"{value}\" (siehe `molosk rules --languages`)"),
    ("config.bad_pattern", "ungültiger Ausdruck: {err}"),
    ("config.bad_rule", "Regel \"{id}\": {err}"),
    ("config.rule.duplicate", "diese ID wird bereits von einer anderen Regel verwendet"),
    ("config.rule.bad_id", "die ID muss mit einem Buchstaben beginnen und 2 bis 40 Buchstaben, Ziffern, \".\", \"_\" oder \"-\" enthalten"),
    ("config.rule.bad_title", "der Titel ist erforderlich (eine Zeile, höchstens 200 Zeichen)"),
    ("config.rule.bad_scope", "ungültiger Geltungsbereich: \"{value}\" (möglich sind prod, tests oder all)"),
    ("config.bad_ignore", "[[ignore]]-Eintrag {n}: {err}"),
    ("config.ignore.empty", "mindestens eines von `rules`, `paths` und `pattern` angeben"),
    ("config.ignore.bad_date", "ungültiges Datum \"{value}\" (Format JJJJ-MM-TT)"),
    ("walk.not_found", "Ordner nicht gefunden: {path} ({err})"),
    ("walk.bad_exclude", "ungültiges Ausschlussmuster \"{glob}\": {err}"),
    ("walk.bad_excludes", "ungültige Ausschlussmuster: {err}"),
    ("http.network", "Netzwerkfehler: {err}"),
    ("http.not_json", "ungültige Antwort (kein JSON)"),
    ("http.status", "der Server antwortete mit {status}"),
    ("http.status_msg", "der Server antwortete mit {status}: {msg}"),
    ("http.dashboard.401", "das Scanner-Token fehlt, ist ungültig, abgelaufen oder widerrufen. Erstellen Sie eines im Dashboard und führen Sie `molosk login` aus, oder setzen Sie MOLOSK_TOKEN."),
    ("http.dashboard.403", "dieses Konto ist gesperrt oder deaktiviert"),
    ("http.dashboard.413", "der Upload überschreitet die Größenbeschränkung"),
    ("http.dashboard.429", "zu viele Anfragen, oder das tägliche Upload-Limit des Kontos ist erreicht. Versuchen Sie es später erneut."),
    ("http.dashboard.unavailable", "das Dashboard ist vorübergehend nicht erreichbar. Versuchen Sie es gleich noch einmal."),
    ("config.http_server", "die Serveradresse \"{url}\" verwendet http:// (unverschlüsselt): Das Token würde im Klartext übertragen. Verwenden Sie https://. http:// wird nur für diesen Rechner akzeptiert (localhost, 127.0.0.1, [::1])."),
    ("http.redirect", "der Server antwortete mit {status}, einer Weiterleitung nach {to}. Das Token wird nie über eine Weiterleitung mitgesendet: Geben Sie die endgültige Adresse mit --server an."),
    ("upload.project_server_untrusted", "die molosk.toml dieses Projekts verweist auf {project}, Ihr Token gilt aber für {trusted}. Eine Projektdatei darf nicht bestimmen, wohin Ihr Token geht, daher wurde nichts gesendet. Wenn Sie {project} vertrauen, geben Sie den Server selbst an: Führen Sie `molosk login --server {project}` aus oder übergeben Sie --server {project} (oder MOLOSK_SERVER) zusammen mit einem Token für diesen Server."),
    ("upload.stored_token_other_server", "das mit `molosk login` gespeicherte Token gilt für {stored}, nicht für {server}, und wird nur an den Server gesendet, für den es gespeichert wurde. Führen Sie `molosk login --server {server}` aus oder übergeben Sie ein Token für diesen Server in MOLOSK_TOKEN."),
    ("login.prompt", "Scanner-Token (mlk_...)"),
    ("login.read_failed", "das Token konnte nicht gelesen werden: {err}"),
    ("login.no_token", "kein Token angegeben. Geben Sie es bei der Abfrage ein, übergeben Sie es über die Standardeingabe oder setzen Sie MOLOSK_TOKEN."),
    ("login.token_flag_warning", "ein mit --token übergebenes Token bleibt im Shell-Verlauf und erscheint in der Prozessliste. Besser sind `molosk login` ohne --token (fragt das Token ohne Anzeige ab), die Standardeingabe oder MOLOSK_TOKEN."),
    ("write.err.symlink", "{path} wird nicht geschrieben: Es ist ein symbolischer Link"),
    ("write.err.outside", "{path} wird nicht geschrieben: Der Pfad führt aus dem Projektordner ({root}) hinaus"),
    // ----- upload to the dashboard -----
    ("upload.need_server", "--upload benötigt die Adresse des Dashboards: Verwenden Sie --server, MOLOSK_SERVER oder `molosk login`."),
    ("upload.need_token", "--upload benötigt ein Token: Verwenden Sie `molosk login`, --token oder MOLOSK_TOKEN."),
    ("upload.dropped_locations", "{n} Fundstelle(n) wurden beim Upload weggelassen, um die Limits der API einzuhalten."),
    ("upload.dropped_deps", "{n} Abhängigkeit(en) wurden beim Upload weggelassen (Name entspricht nicht dem von der API akzeptierten Muster oder Limit von 20.000 überschritten)."),
    ("upload.sent", "Ergebnisse an das Dashboard gesendet (Scan {id})."),
    ("upload.code_sent", "{n} Befund(e) wurden mit ihren Codezeilen gesendet (--with-code). Werte, die wie Geheimnisse aussehen, wurden verborgen."),
    ("upload.code_dropped", "{n} Befund(e) wurden ohne ihre Codezeilen gesendet, um die API-Limits einzuhalten."),
    ("upload.code_refused", "Falls dieses Dashboard noch keine Codezeilen annimmt, senden Sie die Ergebnisse ohne --with-code."),
    ("upload.registered", "registriert"),
    ("upload.see", "ansehen unter {url}"),
    ("upload.public", "öffentlicher Bericht: {url}"),
    ("upload.failed", "der Upload an das Dashboard ist fehlgeschlagen: {err}"),
    ("upload.too_big", "der Upload ist {kb} KB groß und überschreitet das API-Limit von 2 MB. Senden Sie ihn ohne --with-locations."),
    ("upload.bad_whoami", "unerwartete Serverantwort (keine E-Mail-Adresse). Ist das wirklich die Adresse eines Molosk-Dashboards?"),
    // ----- waiting for the platform -----
    ("wait.start", "warte, bis die Plattform die Analyse abgeschlossen hat (höchstens {limit}; mit --no-wait überspringen)"),
    ("wait.queued", "in der Warteschlange, Position {position}"),
    ("wait.queued_plain", "in der Warteschlange"),
    ("wait.running", "Bibliotheken werden analysiert: {pct}%"),
    ("wait.running_count", "Bibliotheken werden analysiert: {pct}% ({current} von {total})"),
    ("wait.stalled", "die Analyse-Engine antwortet nicht"),
    ("wait.done", "Analyse der Plattform in {time} abgeschlossen"),
    ("wait.reputation", "Reputation {value}/100"),
    ("wait.risk.trusted", "vertrauenswürdig"),
    ("wait.risk.attention", "prüfbedürftig"),
    ("wait.risk.risk", "gefährdet"),
    ("wait.libraries", "Bibliotheken: {public} öffentlich, {private} privat"),
    ("wait.vulnerable", "{n} mit offenen Schwachstellen"),
    ("wait.unsupported", "dieses Dashboard meldet den Fortschritt der Analyse nicht: Der Scanner hat nicht darauf gewartet."),
    ("wait.failed", "die Plattform konnte die Analyse nicht abschließen. Die Ergebnisse wurden übermittelt: Den Grund sehen Sie im Dashboard."),
    ("wait.canceled", "die Analyse wurde auf der Plattform abgebrochen."),
    ("wait.gone", "der Scan wurde während der Analyse aus dem Dashboard gelöscht."),
    ("wait.lost", "die Ergebnisse wurden übermittelt, aber der Fortschritt der Analyse konnte nicht gelesen werden: {err}"),
    ("wait.timeout", "die Plattform hat die Analyse nicht innerhalb von {limit} abgeschlossen. Die Ergebnisse wurden übermittelt, und die Analyse läuft im Dashboard weiter. Mit --wait-timeout warten Sie länger, mit --no-wait gar nicht."),
    ("wait.err.duration", "ungültige Dauer in --wait-timeout: \"{value}\" (z. B. 90s, 45m oder 2h, von 1s bis 24h)"),
    // ----- scan -----
    ("scan.saved", "Bericht nach {path} geschrieben · Bewertungen: Verdacht {suspicion}, Sicherheit {security}, Zuverlässigkeit {reliability}, Wartbarkeit {maintainability} · {findings} Befund(e), {vulns} Schwachstelle(n) in Abhängigkeiten"),
    ("scan.gate_failed", "Quality Gate nicht bestanden: {reasons}"),
    ("code.not_analyzed", "Code nicht analysiert (--no-code)."),
    ("warn.unreadable", "{n} Datei(en) konnten nicht gelesen werden (Zugriff verweigert, Virenscanner oder Datei in Benutzung) und wurden nicht gescannt."),
    ("warn.manifests_limit", "{n} Abhängigkeitsdateien wurden ausgelassen (Limit: {max})."),
    ("warn.osv_failed", "Schwachstellen konnten nicht bei OSV abgefragt werden: {err}"),
    ("warn.truncated", "Die Liste der Schwachstellen ist möglicherweise unvollständig (Abfragelimit erreicht)."),
    ("manifest.unreadable", "die Datei konnte nicht gelesen werden"),
    ("manifest.bad_json", "ungültiges JSON: {err}"),
    ("manifest.bad_toml", "ungültiges TOML: {err}"),
    ("dep.inherited", "vom übergeordneten Projekt geerbt"),
    ("dep.path_or_git", "Pfad oder Git"),
    ("vuln.reason.no_deps", "Abhängigkeiten nicht analysiert (--no-deps)"),
    ("vuln.reason.offline", "Offline-Modus: keine Abfrage über das Netzwerk"),
    ("vuln.reason.failed", "die OSV-Abfrage ist fehlgeschlagen: {err}"),
    ("gate.reason.findings", "{n} Befund(e) mit Schweregrad {severity} oder höher"),
    ("gate.reason.rating", "Bewertung {rating} ist {value} (Grenze: {limit} oder schlechter)"),
    ("gate.reason.new_findings", "{n} neue(r) Befund(e) mit Schweregrad {severity} oder höher"),
    ("gate.reason.coverage", "Zeilenabdeckung ist {value}% (Minimum: {limit}%)"),
    ("gate.reason.no_coverage", "kein Abdeckungsbericht gefunden (Mindestabdeckung: {limit}%)"),
    ("gate.reason.duplication", "duplizierte Zeilen: {value}% (Grenze: {limit}%)"),
    ("gate.reason.debt", "Anteil technischer Schulden: {value}% (Grenze: {limit}%)"),
    ("gate.reason.count", "{n} Befund(e) vom Typ {kind} (Grenze: {limit})"),
    ("gate.reason.total", "{n} Befund(e) insgesamt (Grenze: {limit})"),
    ("gate.reason.vulns", "{n} bekannte Schwachstelle(n) mit Schweregrad {severity} oder höher in den Abhängigkeiten"),
    ("gate.reason.license", "{n} Abhängigkeit(en) mit einer vom Projekt abgelehnten Lizenz"),
    ("config.bad_gate_type", "unbekannter Befundtyp in [gate] max_findings: \"{value}\" (möglich sind suspicious, vuln, hotspot, bug, smell oder total)"),
    ("config.bad_vuln_severity", "ungültiger Schweregrad für Schwachstellen: \"{value}\" (möglich sind critical, high, moderate oder low)"),
    ("config.bad_percent", "ungültiger Prozentwert in [gate] {key}: {value} (möglich ist eine Zahl von 0 bis 100)"),
    ("baseline.invalid", "{file} ist kein von `molosk scan --format json` geschriebener Bericht"),
    ("coverage.invalid", "{file} ist kein Abdeckungsbericht, den der Scanner lesen kann (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go-Coverprofil oder Istanbul-JSON)"),
    ("coverage.outside", "{file}: die in molosk.toml genannten Abdeckungsberichte müssen im Projekt liegen"),
    ("sbom.bad_format", "ungültiges SBOM-Format: \"{value}\" (möglich sind cyclonedx oder spdx)"),
    ("sbom.saved", "SBOM nach {path} geschrieben ({format}, {n} Komponenten)"),
    ("text.coverage", "Testabdeckung: {lines}% der Zeilen ({covered} von {total}){branches} · {source}"),
    ("text.coverage_branches", ", {rate}% der Zweige"),
    ("text.coverage_low", "Am wenigsten abgedeckt: {list}"),
    ("text.baseline", "Verglichen mit {file}: {new} neu, {known} bereits bekannt, {fixed} nicht mehr gefunden"),
    ("tag.new", "neu"),
    ("tag.optional", "optional"),
    ("text.suppressed", "Vom Projekt ausgenommen: {comment} durch Kommentare im Code, {config} durch molosk.toml"),
    ("text.customization", "Vom Projekt geänderte Regeln: {disabled} abgeschaltet, {enabled} optionale eingeschaltet, {custom} eigene"),
    ("text.expired", "Abgelaufene [[ignore]]-Einträge, die nicht mehr gelten: {list}"),
    ("text.licenses", "Lizenzen: bei {known} Abhängigkeit(en) angegeben, bei {unknown} nicht"),
    ("text.license_denied", "{name} {version}: Lizenz {license} wird vom Projekt abgelehnt"),
    ("text.license_not_allowed", "{name} {version}: Lizenz {license} gehört nicht zu den vom Projekt akzeptierten"),
    ("text.malicious", "SCHÄDLICHE PAKETE: {list}"),
    ("rules.languages_title", "Sprachen und Dateitypen, die der Scanner liest ({n})"),
    ("rules.count", "{n} Regeln"),
    ("rules.no_match", "keine Regel passt zu \"{selector}\""),
    ("rules.standards", "Standards: {list}"),
    ("rules.languages", "Sprachen: {list}"),
    ("verdict.none", "Keine verdächtige Technik gefunden."),
    ("verdict.some", "{n} verdächtige(s) Signal(e); das schwerwiegendste: {title}."),
    ("note.only_binaries", "Das Projekt enthält nur kompilierte Binärdateien: Es gibt keinen Quellcode zu lesen."),
    ("note.skipped", "{n} Datei(en), die zu groß sind oder über dem Limit liegen, wurden ausgelassen."),
    ("cap.net", "Greift auf das Netzwerk zu"),
    ("cap.shell", "Führt Systembefehle aus"),
    ("cap.eval", "Führt zur Laufzeit zusammengesetzten Code aus"),
    ("cap.dynload", "Lädt Module über berechnete Namen"),
    ("cap.envall", "Liest alle Umgebungsvariablen"),
    ("cap.secretfile", "Liest Dateien mit Zugangsdaten"),
    ("cap.blob", "Enthält große Blöcke kodierter Daten"),
    // ----- finding details -----
    ("detail.dup", "etwa {n} wiederholte Zeilen"),
    ("detail.build_rs", "build.rs läuft beim Kompilieren des Projekts"),
    ("detail.decodes_to", "ergibt dekodiert {value}"),
    ("detail.url_pieces", "Adresse aus Einzelteilen zusammengesetzt"),
    ("detail.url_codes", "Adresse als Zeichencodes geschrieben"),
    ("detail.url_reversed", "Adresse rückwärts geschrieben"),
    ("detail.minified", "{kb} KB in {lines} Zeile(n)"),
    ("detail.decisions", "{decisions} Entscheidungspunkte in {lines} Zeilen"),
    ("detail.nesting", "{depth} Verschachtelungsebenen"),
    ("detail.lines", "{lines} Zeilen"),
    ("detail.fn_lines", "{name}: {n} Codezeilen (Grenze: {max})"),
    ("detail.fn_complexity", "{name}: {n} Pfade durch die Funktion (Grenze: {max})"),
    ("detail.fn_cognitive", "{name}: kognitive Komplexität {n} (Grenze: {max})"),
    ("detail.fn_nesting", "{name}: {n} Verschachtelungsebenen (Grenze: {max})"),
    ("detail.fn_params", "{name}: {n} Parameter (Grenze: {max})"),
    ("detail.class_methods", "{name}: {n} Methoden (Grenze: {max})"),
    ("detail.class_lines", "{name}: {n} Codezeilen (Grenze: {max})"),
    ("detail.cohesion", "{name}: {n} Gruppen von Methoden ohne gemeinsames Feld ({sizes} Methoden)"),
    ("detail.imports", "{n} Importe (Grenze: {max})"),
    ("detail.same_as", "gleicher Rumpf wie {name} (Zeile {line})"),
    ("detail.cycle", "Importzyklus: {path}"),
    ("detail.cycle_more", "Importzyklus aus {n} Dateien: {path}"),
    ("detail.layer", "importiert {target}"),
    ("detail.layer_reason", "importiert {target}: {reason}"),
    ("detail.flow", "{name} enthält Anfragedaten aus Zeile {line}"),
    ("detail.flow_param", "{name} wird vom Framework mit Anfragedaten gefüllt"),
    ("detail.flow_call", "{name} erhält Anfragedaten im Aufruf in Zeile {line}"),
    ("config.bad_layer", "ein [[architecture.forbid]]-Eintrag braucht `from` und `to`"),
    ("config.bad_sanitizer", "ungültiger Name in [flow] sanitizers: \"{value}\" (verwenden Sie den Namen einer Funktion, etwa clean oder Acme.Security.Clean)"),
    ("config.bad_source", "ungültiger Ausdruck in [flow] sources: \"{value}\": {err}"),
    ("config.source.empty", "er passt auf einen leeren Text, sodass jede Zeile als Anfragedaten gälte"),
    ("detail.flow_own", "Anfragedaten, wie das Projekt sie in [flow] sources festlegt"),
    ("detail.long_lines", "{n} Zeilen mit mehr als 300 Zeichen"),
    ("detail.dense", "{decisions} Entscheidungen in {lines} Zeilen, {depth} Verschachtelungsebenen"),
    ("detail.fingerprint", "{n} Arten von Rechnerdaten werden in einer Datei mit Netzwerkzugriff gesammelt"),
    ("detail.uses", "nutzt {what}"),
    ("detail.what.net", "Netzwerk"),
    ("detail.what.shell", "Systembefehle"),
    ("detail.what.eval", "dynamische Ausführung"),
    ("detail.secret_files_net", "Dateien mit Zugangsdaten + Netzwerk"),
    ("detail.env_net", "alle Umgebungsvariablen + Netzwerk"),
    ("detail.blob_eval", "kodierter Block + dynamische Ausführung"),
    ("detail.cmdclass", "setup.py ersetzt Installationsschritte (cmdclass)"),
    ("detail.msbuild", ".targets/.props-Datei führt beim Build Befehle aus"),
    ("detail.nuget", "{file} läuft bei der Installation des NuGet-Pakets"),
    ("detail.masked", "[verborgen]"),
    // ----- severity of dependency vulnerabilities -----
    ("osv.sev.critical", "Kritisch"),
    ("osv.sev.high", "Hoch"),
    ("osv.sev.moderate", "Mittel"),
    ("osv.sev.low", "Niedrig"),
    ("osv.sev.unknown", "Unbekannt"),
    // ----- texts shared by the reports -----
    ("tag.install", "Installation"),
    ("tag.test", "Test/Beispiel"),
    ("report.languages", "Sprachen (Zeilen): {list}"),
    ("report.capabilities", "Im Code erkannte Fähigkeiten: {list}"),
    ("report.install_files", "Wird bei Installation oder Build ausgeführt: {list}"),
    ("report.no_findings", "Keine Befunde."),
    ("report.vulns_not_checked", "Schwachstellen nicht abgefragt: {reason}"),
    ("col.stack", "Stack"),
    ("col.library", "Bibliothek"),
    ("col.version", "Version"),
    ("col.use", "Art"),
    ("col.status", "Status"),
    ("col.origin", "Quelle"),
    ("dep.local", "lokal (Pfad oder Git)"),
    ("dep.clean", "keine bekannten Schwachstellen"),
    ("dep.unpinned", "Version nicht festgelegt"),
    ("dep.unchecked", "nicht abgefragt"),
    ("vuln.fixed_in", "behoben in {version}"),
    ("vuln.no_fix", "keine Korrektur gemeldet"),
    // ----- text report -----
    ("text.header", "Molosk Scanner {version} · der Wachhund für Ihre Bibliotheken"),
    ("text.project", "Projekt:  "),
    ("text.folder", "Ordner:   "),
    ("text.git", "Git:      "),
    ("text.date", "Datum:    "),
    ("text.ratings_title", "BEWERTUNGEN (A ist die beste, E die schlechteste)"),
    ("text.metrics_title", "METRIKEN"),
    ("text.metrics_size", "Analysierte Dateien: {files} · Zeilen: {lines} ({code_lines} Code) · Funktionen: {functions}"),
    ("text.metrics_quality", "Komplexität: {complexity} ({per_function} pro Funktion) · Duplikation: {duplication}% · Technische Schulden: {debt} min ({ratio}%)"),
    ("text.metrics_skipped", "Minifiziert: {minified} · Binärdateien: {binaries} · Ausgelassen (Größe/Limit): {skipped}"),
    ("text.findings_title", "BEFUNDE ({n})"),
    ("text.more_findings", "... und {n} weitere (alle mit --format json oder html)"),
    ("text.deps_title", "ABHÄNGIGKEITEN ({direct} direkte, {transitive} transitive)"),
    ("text.no_manifests", "Keine Abhängigkeitsdatei der unterstützten Stacks gefunden."),
    ("text.manifest", "{path} ({n} deklariert)"),
    ("text.manifest_lock", "{path} ({n} deklariert, Versionen aus {lock})"),
    ("text.vulns_known", "Bekannte Schwachstellen: {total} in {deps} Abhängigkeit(en) · {queried} bei OSV abgefragt"),
    ("text.private_count", "{n} private Bibliothek(en): werden nie außerhalb dieses Rechners abgefragt."),
    ("text.unpinned_count", "{n} ohne festgelegte Version: Ohne die genaue Version können keine Schwachstellen abgefragt werden (verwenden Sie ein Lockfile)."),
    ("text.dep_private", "privat (nicht abgefragt)"),
    ("text.dep_vulns", "{n} offene Schwachstelle(n), höchster Schweregrad: {worst}"),
    ("text.transitive", " (transitiv)"),
    ("text.more", "... und {n} weitere"),
    ("text.more_deps", "... und {n} weitere (alle mit --format json oder html)"),
    ("text.verdict_title", "FAZIT"),
    ("text.vulns_summary", "{n} bekannte Schwachstelle(n) in Abhängigkeiten; höchster Schweregrad: {worst}."),
    ("text.gate_failed", "QUALITY GATE: NICHT BESTANDEN"),
    ("text.footer", "Heuristische statische Analyse: Fehlalarme sind möglich. Kein Code hat diesen Rechner verlassen."),
    ("text.footer_shared", "Heuristische statische Analyse: Fehlalarme sind möglich. Nur die Zeilen rund um jeden Befund gehen an Ihr Dashboard (--with-code)."),
    ("rules.title", "Molosk-Regelkatalog ({n} Regeln)"),
    ("rules.severities", "Schweregrade"),
    ("rules.ratings", "Bewertungen"),
    // ----- HTML report -----
    ("html.analyzed", "Gescannt am {date} · {ms} ms · Scanner {version}"),
    ("html.vulns_summary", "{n} bekannte Schwachstelle(n) in {deps} Abhängigkeit(en); höchster Schweregrad: {worst}."),
    ("html.gate_failed", "Quality Gate: nicht bestanden"),
    ("html.ratings", "Bewertungen"),
    ("html.metrics", "Metriken"),
    ("html.m.files", "Analysierte Dateien"),
    ("html.m.code_lines", "Codezeilen"),
    ("html.m.functions", "Funktionen"),
    ("html.m.complexity", "Komplexität"),
    ("html.m.per_function", "{value} pro Funktion"),
    ("html.m.duplication", "Duplikation"),
    ("html.m.debt", "Technische Schulden"),
    ("html.m.minified", "Minifiziert / Binärdateien"),
    ("html.m.skipped", "Nicht gescannt"),
    ("html.findings", "Befunde ({n})"),
    ("html.all", "Alle ({n})"),
    ("html.deps_title", "Abhängigkeiten ({direct} direkte, {transitive} transitive)"),
    ("html.vulns_known", "{total} bekannte Schwachstelle(n) in {deps} Abhängigkeit(en). {queried} bei OSV abgefragt (nur Ökosystem, Name und Version)."),
    ("html.files_read", "Gelesene Dateien:"),
    ("html.no_deps", "Keine Abhängigkeit der unterstützten Stacks gefunden."),
    ("html.dep_private", "privat"),
    ("html.dep_private_note", "wird nicht außerhalb dieses Rechners abgefragt"),
    ("html.transitive", "transitiv"),
    ("html.footer", "Erstellt von Molosk Scanner {version} ({os} {arch}). Heuristische statische Analyse: Fehlalarme sind möglich. Dieser Bericht ist lokal; kein Code hat den Rechner verlassen, auf dem der Scan lief."),
    ("html.footer_shared", "Erstellt von Molosk Scanner {version} ({os} {arch}). Heuristische statische Analyse: Fehlalarme sind möglich. Dieser Bericht ist lokal. Nur die Zeilen rund um jeden Befund wurden an Ihr Dashboard gesendet (--with-code)."),
    ("html.findings_intro", "Jede Karte erklärt ein Problem: warum es wichtig ist, wie Sie es beheben und wo es steht. Die schwersten kommen zuerst."),
    ("html.why", "Warum es wichtig ist"),
    ("html.fix", "So beheben Sie es"),
    ("html.whole_file", "Betrifft die ganze Datei, nicht eine einzelne Zeile."),
    ("html.more", "{n} weitere anzeigen"),
    ("html.masked", "{mask} steht für einen verborgenen Wert, der wie ein Geheimnis aussieht."),
    // ----- SARIF -----
    ("sarif.help", "{why} {fix} Typ: {kind}. Schweregrad: {severity}."),
    ("sarif.dep.short", "Abhängigkeit mit bekannter Schwachstelle"),
    ("sarif.dep.full", "Für die verwendete Version dieser Bibliothek ist bei OSV eine öffentliche Schwachstelle erfasst."),
    ("sarif.dep.help", "Aktualisieren Sie die Bibliothek auf die in der Meldung genannte korrigierte Version."),
    ("sarif.dep.tag", "Abhängigkeiten"),
    ("sarif.fixed_in", "Behoben in {version}."),
    ("sarif.no_fix", "Keine korrigierte Version gemeldet."),
    ("sarif.srcroot", "Stammverzeichnis des gescannten Projekts"),
    ("cli.scan.banner", "README-Banner: kommagetrennte Vorlagen oder `all` (siehe `molosk banner --list`). Mit --upload kommen sie aus dem öffentlichen Bericht des Projekts, der dafür geöffnet wird"),
    ("cli.scan.banner.value", "VORLAGEN"),
    ("cli.scan.banner_local", "Behält die Banner als SVG-Dateien des Projekts und öffnet den öffentlichen Bericht nicht"),
    ("cli.scan.banner_dir", "Banner-Ordner (Standard: .molosk/banners im gescannten Ordner)"),
    ("cli.scan.banner_dir.value", "ORDNER"),
    ("cli.scan.banner_theme", "Banner-Design: dark, light oder both"),
    ("cli.scan.banner_theme.value", "DESIGN"),
    ("cli.scan.banner_no_date", "Lässt das Scan-Datum in den Bannern weg"),
    ("cli.scan.summary", "Schreibt die Markdown-Zusammenfassung für die Laufübersicht der Pipeline"),
    ("cli.scan.summary.value", "DATEI"),
    ("cli.banner.about", "Erzeugt die SVG-Banner aus einem JSON-Scanbericht"),
    ("cli.banner.from", "Mit `molosk scan --format json` geschriebener Bericht"),
    ("cli.banner.from.value", "DATEI"),
    ("cli.banner.model", "Vorlagen, kommagetrennt, oder `all` (Standard: all)"),
    ("cli.banner.model.value", "VORLAGEN"),
    ("cli.banner.dir", "Zielordner für die SVGs"),
    ("cli.banner.dir.value", "ORDNER"),
    ("cli.banner.theme", "Design: dark, light oder both"),
    ("cli.banner.theme.value", "DESIGN"),
    ("cli.banner.no_date", "Lässt das Scan-Datum in den Bannern weg"),
    ("cli.banner.summary", "Schreibt zusätzlich die Markdown-Zusammenfassung für die Laufübersicht der Pipeline"),
    ("cli.banner.summary.value", "DATEI"),
    ("cli.banner.list", "Listet die verfügbaren Vorlagen auf"),
    ("cli.readme.about", "Fügt die Banner zwischen den Molosk-Markern in die README ein oder aktualisiert sie"),
    ("cli.readme.path", "Projektordner"),
    ("cli.readme.file", "README-Datei, relativ zum Projektordner"),
    ("cli.readme.file.value", "DATEI"),
    ("cli.readme.dir", "Banner-Ordner, relativ zum Projektordner"),
    ("cli.readme.dir.value", "ORDNER"),
    ("cli.readme.scanned", "An `molosk scan` übergebener Ordner, relativ zum Projektordner, wenn es nicht der Projektordner selbst war"),
    ("cli.readme.scanned.value", "ORDNER"),
    ("cli.readme.local", "Verwendet die SVG-Dateien des Projekts, ohne Adresse der Website"),
    ("cli.readme.model", "Anzuzeigende Vorlagen, kommagetrennt (Standard: die des letzten Scans oder die im Ordner vorhandenen)"),
    ("cli.readme.model.value", "VORLAGEN"),
    ("cli.readme.link", "Adresse, die beim Klick auf ein Banner geöffnet wird (Standard: der öffentliche Bericht des Projekts, sofern veröffentlicht)"),
    ("cli.readme.link.value", "URL"),
    ("cli.readme.check", "Schreibt nichts: endet mit Exit-Code 1, wenn die README geändert werden müsste"),
    ("banner.about.hero", "breiter Streifen für den Anfang der README, mit Hund, Bewertungen und Summen (1200×300)"),
    ("banner.about.summary", "Übersichtskarte: die vier Bewertungen, Schwachstellen, Bibliotheken und Code (880×270)"),
    ("banner.about.grade", "kompaktes Badge mit der Gesamtnote, der schlechtesten der vier Bewertungen (A bis E)"),
    ("banner.about.ratings", "kompaktes Badge mit den vier Bewertungen: Verdacht, Sicherheit, Zuverlässigkeit und Wartbarkeit"),
    ("banner.about.vulns", "kompaktes Badge mit den bekannten Schwachstellen der Bibliotheken nach Schweregrad"),
    ("banner.about.libs", "Bibliothekskarte: gesamt, anfällig, ohne bekannte Schwachstelle und ungeprüft (432×244)"),
    ("banner.about.code", "Karte zur Code-Analyse: Befunde nach Schweregrad, Bewertungen, Zeilen und Duplikation (432×244)"),
    ("banner.alt.hero", "Molosk: Projektübersicht"),
    ("banner.alt.summary", "Molosk: Scan-Übersicht"),
    ("banner.alt.grade", "Molosk: Gesamtnote"),
    ("banner.alt.ratings", "Molosk: Bewertungen von A bis E"),
    ("banner.alt.vulns", "Molosk: Schwachstellen in Bibliotheken"),
    ("banner.alt.libs", "Molosk: Bibliotheken"),
    ("banner.alt.code", "Molosk: Code-Analyse"),
    ("banner.err.model", "unbekannte Banner-Vorlage: {value}. Vorlagen: {models} oder all"),
    ("banner.err.none", "keine Banner-Vorlage angegeben. Vorlagen: {models} oder all"),
    ("banner.err.theme", "unbekanntes Banner-Design: {value}. Möglich sind dark, light oder both"),
    ("banner.err.schema", "die Datei ist kein {schema}-Bericht. Erstellen Sie ihn mit `molosk scan --format json`"),
    ("banner.err.from", "geben Sie den Bericht mit --from an (geschrieben von `molosk scan --format json`) oder verwenden Sie --list"),
    ("banner.err.json", "{path} ist kein gültiges JSON: {err}"),
    ("banner.written", "{n} Banner in {dir} ({changed} geändert)"),
    ("banner.summary_written", "Markdown-Zusammenfassung nach {path} geschrieben"),
    ("banner.site", "die README-Banner kommen aus diesem Bericht, den jeder mit der Adresse öffnen kann. Damit alles lokal bleibt, verwenden Sie --banner-local"),
    ("banner.site_off", "der öffentliche Bericht dieses Projekts wurde im Dashboard ausgeschaltet, daher wurden die Banner als Dateien geschrieben. Um die der Website zu verwenden, schalten Sie ihn dort ein"),
    ("banner.site_unsupported", "dieses Dashboard stellt die README-Banner noch nicht bereit, daher wurden sie als Dateien geschrieben"),
    ("banner.site_failed", "der öffentliche Bericht für die README-Banner konnte nicht geöffnet werden: {err}"),
    ("banner.grade.label", "Gesamtnote"),
    ("banner.grade.a", "sehr gut"),
    ("banner.grade.b", "gut"),
    ("banner.grade.c", "bitte prüfen"),
    ("banner.grade.d", "schwach"),
    ("banner.grade.e", "kritisch"),
    ("banner.vuln.critical", "kritisch"),
    ("banner.vuln.high", "hoch"),
    ("banner.vuln.moderate", "mittel"),
    ("banner.vuln.low", "niedrig"),
    ("banner.vulns.label", "Schwachstellen"),
    ("banner.vulns.unchecked", "ungeprüft"),
    ("banner.vulns.none", "keine bekannt"),
    ("banner.version", "Scanner v{version}"),
    ("banner.summary.eyebrow", "Bericht: Molosk Scanner"),
    ("banner.findings.one", "{n} Befund"),
    ("banner.findings.other", "{n} Befunde"),
    ("banner.code.title", "Code-Analyse"),
    ("banner.code.skipped", "Code nicht geprüft"),
    ("banner.code.inlines", "Befunde in {lines} Zeilen"),
    ("banner.code.finding", "Befund im Code"),
    ("banner.code.findings", "Befunde im Code"),
    ("banner.code.foot", "{lines} Codezeilen · {duplication}% Duplikation"),
    ("banner.libs.title", "Bibliotheken"),
    ("banner.libs.split", "direkt: {direct} · transitiv: {transitive}"),
    ("banner.libs.skipped", "Bibliotheken ungeprüft"),
    ("banner.libs.total", "Bibliotheken im Projekt"),
    ("banner.libs.affected", "anfällig"),
    ("banner.libs.clean", "ohne Lücken"),
    ("banner.libs.unchecked", "ungeprüft"),
    ("banner.libs.private.one", "{n} privat"),
    ("banner.libs.private.other", "{n} privat"),
    ("banner.short.suspicion", "Verdacht"),
    ("banner.short.security", "Sicherh."),
    ("banner.short.reliability", "Zuverl."),
    ("banner.short.maintainability", "Wartbark."),
    ("banner.hero.eyebrow", "Von Molosk bewacht"),
    ("banner.hero.line", "Code und Bibliotheken, gescannt von Molosk Scanner, dem Wachhund Ihrer Bibliotheken."),
    ("banner.hero.vuln.one", "{n} bekannte Schwachstelle"),
    ("banner.hero.vuln.other", "{n} bekannte Schwachstellen"),
    ("banner.hero.lib.one", "{n} Bibliothek"),
    ("banner.hero.lib.other", "{n} Bibliotheken"),
    ("banner.hero.finding.one", "{n} Befund im Code"),
    ("banner.hero.finding.other", "{n} Befunde im Code"),
    ("banner.md.title", "Molosk · {project}"),
    ("banner.md.rating", "Bewertung"),
    ("banner.md.grade", "Note"),
    ("banner.md.findings", "Befunde"),
    ("banner.md.code", "{findings} Befunde in {lines} Zeilen · {duplication}% Duplikation"),
    ("banner.md.vulns", "{total} bekannte, in {libs} Bibliotheken"),
    ("banner.md.foot", "In diesem Lauf von Molosk Scanner erstellt. Der Quellcode wurde nirgendwohin gesendet."),
    ("banner.md.coverage_label", "Testabdeckung"),
    ("banner.md.coverage", "{lines}% der Zeilen"),
    ("banner.md.coverage_branches", "{lines}% der Zeilen, {branches}% der Zweige"),
    ("banner.md.baseline_label", "Verglichen mit der Baseline"),
    ("banner.md.baseline", "{new} neu, {known} bereits bekannt, {fixed} nicht mehr gefunden"),
    ("banner.md.gate_failed", "Quality Gate: nicht bestanden"),
    ("readme.note", "Von Molosk Scanner erzeugter Block (molosk readme). Nicht von Hand bearbeiten: Er wird bei jedem Lauf neu geschrieben."),
    ("readme.err.outside", "der Banner-Ordner ({dir}) muss innerhalb des Projekts liegen, damit die README darauf verweisen kann"),
    ("readme.err.markers", "die Molosk-Marker in der README sind unvollständig oder doppelt. Behalten Sie genau ein Paar: <!-- molosk:start --> und <!-- molosk:end -->"),
    ("readme.err.link", "ungültige Adresse in --link: {value}. Verwenden Sie http:// oder https://"),
    ("readme.err.missing", "für die Vorlage {model} gibt es kein Banner in {dir}. Erstellen Sie es mit `molosk scan --banner {model}`"),
    ("readme.err.empty", "kein Banner in {dir}. Erstellen Sie die Banner mit `molosk scan --banner all`"),
    ("readme.unchanged", "{path}: Banner bereits aktuell, nichts zu schreiben"),
    ("readme.kept", "{path}: keine Nachricht vom Dashboard in diesem Ordner, daher wurden die vorhandenen Banner der Website beibehalten (mit --local werden die Dateien angezeigt)"),
    ("readme.outdated", "{path}: Die Banner in der README sind veraltet"),
    ("readme.updated", "{path}: Molosk-Block aktualisiert ({n} Banner)"),
    ("banner.vuln.critical.one", "kritisch"),
    ("banner.vuln.high.one", "hoch"),
    ("banner.vuln.moderate.one", "mittel"),
    ("banner.vuln.low.one", "niedrig"),
];
