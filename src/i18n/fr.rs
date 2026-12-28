//! French messages. Same keys and parameters as `en.rs`.

const TEMPLATE: &str = r#"# Configuration de Molosk Scanner pour ce projet.
# Ce fichier peut être versionné. Le jeton ne doit JAMAIS figurer ici :
# utilisez `molosk login` ou la variable d'environnement MOLOSK_TOKEN.

# Adresse du tableau de bord Molosk auquel ce projet envoie ses résultats (utilisée uniquement avec --upload).
# C'est une vérification, pas une destination : le jeton n'est transmis qu'au serveur de
# `molosk login`, de --server ou de MOLOSK_SERVER, et l'envoi est refusé lorsque
# ce serveur n'est pas celui qui est indiqué ici.
# server = "https://molosk.example.com"

# Nom du projet sur le tableau de bord. Par défaut : le nom du dossier.
# project = "mon-projet"

# Langue de sortie : "en" (par défaut), "pt-BR", "es", "de", "fr" ou "zh-CN".
# L'option --lang et la variable MOLOSK_LANG sont prioritaires sur cette clé.
# lang = "fr"

# Dossiers et fichiers exclus de l'analyse (motifs au format .gitignore).
# Le .gitignore du projet est déjà pris en compte, et les dossiers tels que node_modules,
# target, vendor, dist, build et .venv sont toujours ignorés.
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# Bibliothèques privées (internes à votre entreprise). Les noms correspondant à ces
# motifs ne sont JAMAIS recherchés sur OSV ni sur aucun autre service externe, et
# sont signalés comme « privés » dans le rapport. Accepte * et ?.
# Pour limiter un motif à une technologie, utilisez un préfixe : npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = [
    # "@mon-entreprise/*",
    # "nuget:MonEntreprise.*",
]

# Seuil de qualité pour la CI : la commande se termine avec le code 1 en cas d'échec.
[gate]
# Échoue s'il existe un problème de ce niveau de gravité ou plus grave : blocker, critical, major, minor.
# fail_on = "critical"
# Échoue si une des notes (suspicion, sécurité, fiabilité, maintenabilité)
# est égale ou pire que celle-ci : A, B, C, D ou E.
# fail_on_rating = "D"
# Échoue si une dépendance a une vulnérabilité connue de ce niveau ou plus grave : critical, high, moderate ou low.
# fail_on_vulnerability = "high"
# Couverture de lignes minimale acceptée, en pourcentage. Demande un rapport de couverture (voir [coverage]).
# min_coverage = 80
# Part maximale acceptée de lignes dupliquées et ratio maximal de dette technique, en pourcentage.
# max_duplication = 5
# max_debt_ratio = 10
# Nombre maximal accepté de problèmes par type : suspicious, vuln, hotspot, bug, smell ou total.
# max_findings = { vuln = 0, bug = 0 }
# Avec --baseline, le seuil ne regarde que les problèmes nouveaux.
# new_code_only = true

# Quelles règles s'exécutent. `molosk rules` les liste toutes, avec ids, groupes et étiquettes.
[rules]
# "recommended" (par défaut), "strict" (aussi les règles optionnelles) ou "security" (sans code smells).
# profile = "recommended"
# Règles désactivées et activées. Un sélecteur est un id ("C003"), un préfixe ("C0*"), "type:smell",
# "group:tests" ou "tag:cwe-89". `enable` s'applique après `disable`.
# disable = ["C003", "type:smell"]
# enable = ["C121"]
# Une autre gravité pour une règle : blocker, critical, major, minor ou info.
# severity = { C003 = "info", "tag:cwe-89" = "blocker" }

# Problèmes laissés hors du rapport. Chaque clé est optionnelle : `rules` (sélecteurs), `paths`,
# `pattern` (expression régulière testée sur la ligne), `reason` et `expires` (AAAA-MM-JJ).
# [[ignore]]
# rules = ["V002"]
# paths = ["tests/**", "**/*.fixture.json"]
# reason = "données de test"
# expires = "2027-12-31"

# Dans le code, un commentaire fait taire un problème. Ce qui suit le `:` est la raison.
#   // molosk-ignore V003: <raison>    cette ligne
#   // molosk-ignore-next-line H002    la ligne suivante
#   // molosk-ignore-file C020         tout le fichier
#   // molosk-ignore-start C0*  ...  // molosk-ignore-end
[suppress]
# false : ces commentaires ne sont pas pris en compte.
# comments = true
# Autres marqueurs qui font taire la ligne où ils se trouvent.
# markers = ["NOSONAR"]

# Limites des mesures. Les valeurs ci-dessous sont celles par défaut.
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

# Vos propres règles : une expression régulière chacune. Elles s'exécutent avec les autres et apparaissent
# dans `molosk rules`. Seuls `id`, `title` et `pattern` sont obligatoires.
# [[rule]]
# id = "ACME001"
# title = "Usage direct de l'ancien client"
# description = "LegacyClient contourne la politique de nouvelles tentatives."
# fix = "Utilisez ResilientClient."
# type = "smell"
# severity = "major"
# languages = ["cs", "js"]
# pattern = 'new\s+LegacyClient\('
# not = 'ResilientClient'
# paths = ["src/**"]
# exclude = ["src/legacy/**"]
# type : smell (par défaut), bug, vuln, hotspot ou suspicious. severity : blocker, critical,
# major (par défaut), minor ou info. `not` : la ligne est épargnée quand elle y correspond aussi.
# Autres clés : file_has, file_not, multiline, code_only, comments, secret, scope, max, debt, tags.

# Langages laissés hors de l'analyse. `molosk rules --languages` liste ceux qui sont connus.
[languages]
# disable = ["sql", "html"]

# Rapports de couverture de tests (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go, Istanbul).
# Le scanner les lit : il n'exécute jamais les tests. Vide : les emplacements habituels sont essayés.
[coverage]
# reports = ["coverage/lcov.info"]

# Licences des dépendances, par id SPDX. `deny` fait échouer le seuil ; avec `allow`, toute
# autre licence est signalée.
[licenses]
# deny = ["AGPL-3.0-only", "GPL-3.0-only"]
# allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]

# Données de la requête propres au projet. `sources` : expressions qui les lisent, en plus de
# celles que le scanner connaît. `sanitizers` : fonctions dont le résultat est sûr, ou qui vérifient la valeur.
[flow]
# sources = ['ctx\.input\(', 'getParam\(']
# sanitizers = ["safeUrl", "Acme.Security.Clean"]

# Dépendances qui ne doivent pas exister entre les parties du projet. `to` accepte des chemins
# de fichiers et des noms tels qu'ils sont écrits dans l'import (avec *).
# [[architecture.forbid]]
# from = ["src/domain/**"]
# to = ["src/infrastructure/**", "Acme.Infrastructure*"]
# reason = "le domaine ne connaît pas l'infrastructure"
"#;

pub static MESSAGES: &[(&str, &str)] = &[
    // ----- command line -----
    ("cli.molosk.about", "Molosk Scanner : le chien de garde de vos bibliothèques.\nAnalyse le code et les dépendances sur votre machine. N'envoie jamais le code source.\nSans --offline, les noms et versions des dépendances sont recherchés sur OSV (api.osv.dev)."),
    ("cli.molosk.lang", "Langue de sortie : en (par défaut), pt-BR, es, de, fr ou zh-CN (ou MOLOSK_LANG, molosk.toml)"),
    ("cli.molosk.lang.value", "LANGUE"),
    ("cli.usage", "Utilisation"),
    ("cli.commands", "Commandes"),
    ("cli.options", "Options"),
    ("cli.arguments", "Arguments"),
    ("cli.help", "Afficher cette aide"),
    ("cli.version", "Afficher la version"),
    ("cli.scan.about", "Analyser un dossier : code, comportements suspects et dépendances"),
    ("cli.scan.path", "Dossier à analyser"),
    ("cli.scan.format", "Format du rapport"),
    ("cli.scan.output", "Écrire le rapport dans ce fichier au lieu de l'afficher"),
    ("cli.scan.output.value", "FICHIER"),
    ("cli.scan.fail_on", "Échouer (code de sortie 1) s'il existe un problème de ce niveau de gravité ou plus grave : blocker, critical, major, minor"),
    ("cli.scan.fail_on.value", "GRAVITÉ"),
    ("cli.scan.fail_on_rating", "Échouer (code de sortie 1) si une note est égale ou pire que celle-ci : A, B, C, D, E"),
    ("cli.scan.fail_on_rating.value", "NOTE"),
    ("cli.scan.offline", "N'effectuer aucun appel réseau : ni recherche de vulnérabilités (qui transmet les noms et versions des dépendances à OSV) ni envoi"),
    ("cli.scan.upload", "Envoyer les résultats au tableau de bord Molosk : métriques, nom du projet, adresse du dépôt, branche, commit et liste des dépendances avec le chemin de chaque manifeste (le code source seulement avec --with-code)"),
    ("cli.scan.with_locations", "Avec --upload : inclure la règle, le fichier et la ligne de chaque problème (jamais l'extrait de code)"),
    ("cli.scan.with_code", "Avec --upload : envoyer aussi les lignes de code autour de chaque problème, secrets masqués, pour que le tableau de bord puisse les montrer et les expliquer (jamais de fichiers entiers)"),
    ("cli.scan.no_wait", "Avec --upload : quitter dès que les résultats sont transmis, sans attendre que la plateforme termine l'analyse"),
    ("cli.scan.wait_timeout", "Avec --upload : durée maximale d'attente de l'analyse par la plateforme, par exemple 90s, 45m ou 2h (par défaut : 30m)"),
    ("cli.scan.wait_timeout.value", "DURÉE"),
    ("cli.scan.server", "Adresse du tableau de bord Molosk (ou MOLOSK_SERVER, `molosk login` ; par défaut https://app.molosk.com). Le molosk.toml du projet ne peut pas la choisir"),
    ("cli.scan.token", "Jeton personnel du scanner (ou MOLOSK_TOKEN, `molosk login`)"),
    ("cli.scan.project", "Nom du projet dans le rapport et sur le tableau de bord (par défaut : molosk.toml ou le nom du dossier)"),
    ("cli.scan.project.value", "NOM"),
    ("cli.scan.exclude", "Motif des fichiers exclus de l'analyse, au format .gitignore (répétable)"),
    ("cli.scan.no_deps", "Ne pas lire les fichiers de dépendances"),
    ("cli.scan.no_code", "Ne pas analyser le code (dépendances uniquement)"),
    ("cli.scan.no_color", "Désactiver les couleurs dans la sortie texte"),
    ("cli.rules.about", "Lister le catalogue de règles"),
    ("cli.rules.format", "Format de sortie"),
    ("cli.init.about", "Créer un molosk.toml commenté dans le dossier du projet"),
    ("cli.init.path", "Dossier du projet"),
    ("cli.init.force", "Écraser un molosk.toml existant"),
    ("cli.login.about", "Valider le jeton et enregistrer l'accès au tableau de bord dans le dossier de configuration de l'utilisateur"),
    ("cli.login.server", "Adresse du tableau de bord Molosk (ou la variable MOLOSK_SERVER)"),
    ("cli.login.token", "Jeton personnel du scanner, mlk_... Mieux vaut l'omettre : le jeton est alors lu dans MOLOSK_TOKEN, sur l'entrée standard, ou demandé sans affichage à l'écran"),
    ("cli.logout.about", "Supprimer l'accès enregistré"),
    ("cli.version.about", "Afficher la version"),
    // ----- general messages -----
    ("label.error", "erreur"),
    ("label.warning", "avertissement"),
    ("lang.invalid", "langue inconnue : \"{value}\" dans {source} (utilisez en, pt-BR, es, de, fr ou zh-CN)"),
    ("err.not_dir", "{path} n'est pas un dossier"),
    ("err.write", "impossible d'écrire {path} : {err}"),
    ("err.read", "impossible de lire {path} : {err}"),
    ("err.create_dir", "impossible de créer {path} : {err}"),
    ("err.remove", "impossible de supprimer {path} : {err}"),
    ("logout.removed", "Accès supprimé de cette machine."),
    ("logout.none", "Aucun accès n'était enregistré."),
    ("init.exists", "{path} existe déjà. Utilisez --force pour l'écraser."),
    ("init.created", "{path} a été créé. Ajustez les exclusions, les bibliothèques privées et les seuils de qualité."),
    ("init.template", TEMPLATE),
    ("login.bad_token", "format de jeton inattendu. Le jeton du scanner commence par mlk_ et compte 44 caractères."),
    ("login.connected", "Connecté à {server} en tant que {who}."),
    ("login.saved", "Accès enregistré dans {path} (en dehors du projet)."),
    ("login.validate_failed", "impossible de valider le jeton auprès de {server} : {err}"),
    ("config.invalid", "{path} non valide : {err}"),
    ("config.no_user_dir", "impossible de localiser le dossier de configuration de l'utilisateur"),
    ("config.bad_server", "adresse de serveur non valide : \"{url}\" (utilisez https://host, sans utilisateur, requête ni fragment)"),
    ("config.bad_severity", "gravité non valide : \"{value}\" (utilisez blocker, critical, major ou minor)"),
    ("config.bad_rating", "note non valide : \"{value}\" (utilisez A, B, C, D ou E)"),
    ("config.bad_type", "type de règle non valide : \"{value}\" (utilisez smell, bug, vuln, hotspot ou suspicious)"),
    ("config.bad_rule_severity", "gravité non valide : \"{value}\" (utilisez blocker, critical, major, minor ou info)"),
    ("config.bad_profile", "profil de règles non valide : \"{value}\" (utilisez recommended, strict ou security)"),
    ("config.unknown_rule", "\"{value}\" ne correspond à aucune règle (voir `molosk rules`)"),
    ("config.bad_threshold", "le seuil \"{name}\" doit être supérieur à zéro"),
    ("config.bad_language", "langage inconnu : \"{value}\" (voir `molosk rules --languages`)"),
    ("config.bad_pattern", "expression non valide : {err}"),
    ("config.bad_rule", "règle \"{id}\" : {err}"),
    ("config.rule.duplicate", "cet identifiant est déjà utilisé par une autre règle"),
    ("config.rule.bad_id", "l'identifiant doit commencer par une lettre et compter de 2 à 40 lettres, chiffres, \".\", \"_\" ou \"-\""),
    ("config.rule.bad_title", "le titre est obligatoire (une ligne, 200 caractères au plus)"),
    ("config.rule.bad_scope", "portée non valide : \"{value}\" (utilisez prod, tests ou all)"),
    ("config.bad_ignore", "entrée [[ignore]] {n} : {err}"),
    ("config.ignore.empty", "indiquez au moins l'un de `rules`, `paths` et `pattern`"),
    ("config.ignore.bad_date", "date non valide \"{value}\" (utilisez AAAA-MM-JJ)"),
    ("walk.not_found", "dossier introuvable : {path} ({err})"),
    ("walk.bad_exclude", "motif d'exclusion non valide \"{glob}\" : {err}"),
    ("walk.bad_excludes", "motifs d'exclusion non valides : {err}"),
    ("http.network", "échec réseau : {err}"),
    ("http.not_json", "réponse non valide (ce n'est pas du JSON)"),
    ("http.status", "le serveur a répondu {status}"),
    ("http.status_msg", "le serveur a répondu {status} : {msg}"),
    ("http.dashboard.401", "le jeton du scanner est absent, non valide, expiré ou révoqué. Créez-en un dans le tableau de bord et exécutez `molosk login`, ou définissez MOLOSK_TOKEN."),
    ("http.dashboard.403", "ce compte est bloqué ou désactivé"),
    ("http.dashboard.413", "l'envoi dépasse la taille maximale autorisée"),
    ("http.dashboard.429", "trop de requêtes, ou la limite quotidienne d'envois du compte est atteinte. Réessayez plus tard."),
    ("http.dashboard.unavailable", "le tableau de bord est temporairement indisponible. Réessayez dans un instant."),
    ("config.http_server", "l'adresse du serveur \"{url}\" utilise http:// (sans chiffrement) : le jeton circulerait en clair. Utilisez https://. http:// n'est accepté que pour cette machine (localhost, 127.0.0.1, [::1])."),
    ("http.redirect", "le serveur a répondu {status}, une redirection vers {to}. Le jeton n'est jamais transmis lors d'une redirection : indiquez l'adresse finale avec --server."),
    ("upload.project_server_untrusted", "le molosk.toml de ce projet désigne {project}, mais votre jeton est destiné à {trusted}. Un fichier du projet n'est pas autorisé à choisir où va votre jeton : rien n'a donc été envoyé. Si vous faites confiance à {project}, désignez-le vous-même : exécutez `molosk login --server {project}`, ou passez --server {project} (ou MOLOSK_SERVER) avec un jeton pour ce serveur."),
    ("upload.stored_token_other_server", "le jeton enregistré par `molosk login` est destiné à {stored}, pas à {server}, et il n'est transmis qu'au serveur pour lequel il a été enregistré. Exécutez `molosk login --server {server}`, ou fournissez un jeton pour ce serveur dans MOLOSK_TOKEN."),
    ("login.prompt", "Jeton du scanner (mlk_...)"),
    ("login.read_failed", "impossible de lire le jeton : {err}"),
    ("login.no_token", "aucun jeton fourni. Saisissez-le à l'invite, transmettez-le sur l'entrée standard ou définissez MOLOSK_TOKEN."),
    ("login.token_flag_warning", "un jeton passé avec --token reste dans l'historique du shell et apparaît dans la liste des processus. Préférez `molosk login` sans --token (le jeton est demandé sans être affiché), l'entrée standard ou MOLOSK_TOKEN."),
    ("write.err.symlink", "refus d'écrire {path} : il s'agit d'un lien symbolique"),
    ("write.err.outside", "refus d'écrire {path} : il mène en dehors du dossier du projet ({root})"),
    // ----- upload to the dashboard -----
    ("upload.need_server", "--upload nécessite l'adresse du tableau de bord : utilisez --server, MOLOSK_SERVER ou `molosk login`."),
    ("upload.need_token", "--upload nécessite un jeton : utilisez `molosk login`, --token ou MOLOSK_TOKEN."),
    ("upload.dropped_locations", "{n} emplacement(s) de problèmes ont été exclus de l'envoi pour respecter les limites de l'API."),
    ("upload.dropped_deps", "{n} dépendance(s) ont été exclues de l'envoi (nom non conforme au format accepté par l'API ou au-delà de la limite de 20 000)."),
    ("upload.sent", "résultats envoyés au tableau de bord (analyse {id})."),
    ("upload.code_sent", "{n} problème(s) envoyé(s) avec leurs lignes de code (--with-code). Les valeurs qui ressemblent à des secrets ont été masquées."),
    ("upload.code_dropped", "{n} problème(s) envoyé(s) sans leurs lignes de code pour respecter les limites de l'API."),
    ("upload.code_refused", "Si ce tableau de bord n'accepte pas encore les lignes de code, envoyez les résultats sans --with-code."),
    ("upload.registered", "enregistré"),
    ("upload.see", "à consulter sur {url}"),
    ("upload.public", "rapport public : {url}"),
    ("upload.failed", "l'envoi au tableau de bord a échoué : {err}"),
    ("upload.too_big", "l'envoi pèse {kb} KB, au-delà de la limite de 2 MB de l'API. Envoyez-le sans --with-locations."),
    ("upload.bad_whoami", "réponse inattendue du serveur (aucune adresse e-mail). Est-ce bien l'adresse d'un tableau de bord Molosk ?"),
    // ----- waiting for the platform -----
    ("wait.start", "attente de la fin de l'analyse par la plateforme (jusqu'à {limit} ; utilisez --no-wait pour ne pas attendre)"),
    ("wait.queued", "dans la file d'attente, position {position}"),
    ("wait.queued_plain", "dans la file d'attente"),
    ("wait.running", "analyse des bibliothèques : {pct} %"),
    ("wait.running_count", "analyse des bibliothèques : {pct} % ({current} sur {total})"),
    ("wait.stalled", "le moteur d'analyse ne répond pas"),
    ("wait.done", "analyse de la plateforme terminée en {time}"),
    ("wait.reputation", "réputation {value}/100"),
    ("wait.risk.trusted", "fiable"),
    ("wait.risk.attention", "à surveiller"),
    ("wait.risk.risk", "à risque"),
    ("wait.libraries", "bibliothèques : {public} publiques, {private} privées"),
    ("wait.vulnerable", "{n} avec des vulnérabilités ouvertes"),
    ("wait.unsupported", "ce tableau de bord n'indique pas la progression de l'analyse : le scanner ne l'a pas attendue."),
    ("wait.failed", "la plateforme n'a pas pu terminer l'analyse. Les résultats ont été transmis : consultez la raison dans le tableau de bord."),
    ("wait.canceled", "l'analyse a été annulée sur la plateforme."),
    ("wait.gone", "l'analyse a été supprimée du tableau de bord pendant son traitement."),
    ("wait.lost", "les résultats ont été transmis, mais la progression de l'analyse n'a pas pu être lue : {err}"),
    ("wait.timeout", "la plateforme n'a pas terminé l'analyse en {limit}. Les résultats ont été transmis et l'analyse se poursuit dans le tableau de bord. Utilisez --wait-timeout pour attendre plus longtemps, ou --no-wait pour ne pas attendre."),
    ("wait.err.duration", "durée non valide dans --wait-timeout : \"{value}\" (utilisez 90s, 45m ou 2h, de 1s à 24h)"),
    // ----- scan -----
    ("scan.saved", "rapport écrit dans {path} · notes : suspicion {suspicion}, sécurité {security}, fiabilité {reliability}, maintenabilité {maintainability} · {findings} problème(s), {vulns} vulnérabilité(s) dans les dépendances"),
    ("scan.gate_failed", "seuil de qualité non atteint : {reasons}"),
    ("code.not_analyzed", "Code non analysé (--no-code)."),
    ("warn.unreadable", "{n} fichier(s) n'ont pas pu être lus (accès refusé, antivirus ou fichier en cours d'utilisation) et ont été exclus de l'analyse."),
    ("warn.manifests_limit", "{n} fichiers de dépendances ont été ignorés (limite de {max})."),
    ("warn.osv_failed", "Impossible de rechercher les vulnérabilités sur OSV : {err}"),
    ("warn.truncated", "La liste des vulnérabilités est peut-être incomplète (limite de recherche atteinte)."),
    ("manifest.unreadable", "impossible de lire le fichier"),
    ("manifest.bad_json", "JSON non valide : {err}"),
    ("manifest.bad_toml", "TOML non valide : {err}"),
    ("dep.inherited", "héritée du projet parent"),
    ("dep.path_or_git", "chemin ou git"),
    ("vuln.reason.no_deps", "dépendances non analysées (--no-deps)"),
    ("vuln.reason.offline", "mode hors ligne : aucune recherche sur le réseau n'a été effectuée"),
    ("vuln.reason.failed", "la recherche sur OSV a échoué : {err}"),
    ("gate.reason.findings", "{n} problème(s) de niveau {severity} ou plus grave"),
    ("gate.reason.rating", "la note {rating} est {value} (limite : {limit} ou pire)"),
    ("gate.reason.new_findings", "{n} nouveau(x) problème(s) de niveau {severity} ou plus grave"),
    ("gate.reason.coverage", "la couverture des lignes est de {value} % (minimum : {limit} %)"),
    ("gate.reason.no_coverage", "aucun rapport de couverture trouvé (couverture minimale : {limit} %)"),
    ("gate.reason.duplication", "les lignes dupliquées représentent {value} % (limite : {limit} %)"),
    ("gate.reason.debt", "le taux de dette technique est de {value} % (limite : {limit} %)"),
    ("gate.reason.count", "{n} problème(s) de type {kind} (limite : {limit})"),
    ("gate.reason.total", "{n} problème(s) au total (limite : {limit})"),
    ("gate.reason.vulns", "{n} vulnérabilité(s) connue(s) de niveau {severity} ou plus grave dans les dépendances"),
    ("gate.reason.license", "{n} dépendance(s) sous une licence refusée par le projet"),
    ("config.bad_gate_type", "type de problème inconnu dans [gate] max_findings : \"{value}\" (utilisez suspicious, vuln, hotspot, bug, smell ou total)"),
    ("config.bad_vuln_severity", "gravité de vulnérabilité non valide : \"{value}\" (utilisez critical, high, moderate ou low)"),
    ("config.bad_percent", "pourcentage non valide dans [gate] {key} : {value} (utilisez un nombre de 0 à 100)"),
    ("baseline.invalid", "{file} n'est pas un rapport écrit par `molosk scan --format json`"),
    ("coverage.invalid", "{file} n'est pas un rapport de couverture que le scanner sait lire (LCOV, Cobertura, JaCoCo, Clover, OpenCover, profil de couverture Go ou JSON Istanbul)"),
    ("coverage.outside", "{file} : les rapports de couverture indiqués dans molosk.toml doivent se trouver dans le projet"),
    ("sbom.bad_format", "format de SBOM non valide : \"{value}\" (utilisez cyclonedx ou spdx)"),
    ("sbom.saved", "SBOM écrit dans {path} ({format}, {n} composants)"),
    ("text.coverage", "Couverture de tests : {lines} % des lignes ({covered} sur {total}){branches} · {source}"),
    ("text.coverage_branches", ", {rate} % des branches"),
    ("text.coverage_low", "Les moins couverts : {list}"),
    ("text.baseline", "Comparé à {file} : {new} nouveau(x), {known} déjà connu(s), {fixed} disparu(s)"),
    ("tag.new", "nouveau"),
    ("tag.optional", "facultative"),
    ("text.suppressed", "Écartés par le projet : {comment} par des commentaires dans le code, {config} par molosk.toml"),
    ("text.customization", "Règles modifiées par le projet : {disabled} désactivée(s), {enabled} facultative(s) activée(s), {custom} propre(s)"),
    ("text.expired", "Entrées [[ignore]] dont la date est passée, qui ne s'appliquent plus : {list}"),
    ("text.licenses", "Licences : indiquée pour {known} dépendance(s), absente pour {unknown}"),
    ("text.license_denied", "{name} {version} : la licence {license} est refusée par le projet"),
    ("text.license_not_allowed", "{name} {version} : la licence {license} ne fait pas partie de celles acceptées par le projet"),
    ("text.malicious", "PAQUETS MALVEILLANTS : {list}"),
    ("rules.languages_title", "Langages et types de fichiers lus par le scanner ({n})"),
    ("rules.count", "{n} règles"),
    ("rules.no_match", "aucune règle ne correspond à \"{selector}\""),
    ("rules.standards", "Référentiels : {list}"),
    ("rules.languages", "Langages : {list}"),
    ("verdict.none", "Aucune technique suspecte détectée."),
    ("verdict.some", "{n} signal(aux) suspect(s) ; le plus grave : {title}."),
    ("note.only_binaries", "Le projet ne contient que des binaires compilés : il n'y a aucun code source à lire."),
    ("note.skipped", "{n} fichier(s) trop volumineux ou au-delà de la limite ont été ignorés."),
    ("cap.net", "Accède au réseau"),
    ("cap.shell", "Exécute des commandes système"),
    ("cap.eval", "Exécute du code assemblé à l'exécution"),
    ("cap.dynload", "Charge des modules dont le nom est calculé"),
    ("cap.envall", "Lit toutes les variables d'environnement"),
    ("cap.secretfile", "Lit des fichiers d'identifiants"),
    ("cap.blob", "Contient de grands blocs de données encodées"),
    // ----- finding details -----
    ("detail.dup", "environ {n} lignes répétées"),
    ("detail.build_rs", "build.rs s'exécute lors de la compilation du projet"),
    ("detail.decodes_to", "se décode en {value}"),
    ("detail.url_pieces", "adresse assemblée à partir de morceaux"),
    ("detail.url_codes", "adresse écrite sous forme de codes de caractères"),
    ("detail.url_reversed", "adresse écrite à l'envers"),
    ("detail.minified", "{kb} KB sur {lines} ligne(s)"),
    ("detail.decisions", "{decisions} points de décision sur {lines} lignes"),
    ("detail.nesting", "{depth} niveaux d'imbrication"),
    ("detail.lines", "{lines} lignes"),
    ("detail.fn_lines", "{name} : {n} lignes de code (limite : {max})"),
    ("detail.fn_complexity", "{name} : {n} chemins dans la fonction (limite : {max})"),
    ("detail.fn_cognitive", "{name} : complexité cognitive {n} (limite : {max})"),
    ("detail.fn_nesting", "{name} : {n} niveaux d'imbrication (limite : {max})"),
    ("detail.fn_params", "{name} : {n} paramètres (limite : {max})"),
    ("detail.class_methods", "{name} : {n} méthodes (limite : {max})"),
    ("detail.class_lines", "{name} : {n} lignes de code (limite : {max})"),
    ("detail.cohesion", "{name} : {n} groupes de méthodes qui ne partagent aucun champ ({sizes} méthodes)"),
    ("detail.imports", "{n} imports (limite : {max})"),
    ("detail.same_as", "même corps que {name} (ligne {line})"),
    ("detail.cycle", "cycle d'importation : {path}"),
    ("detail.cycle_more", "cycle d'importation de {n} fichiers : {path}"),
    ("detail.layer", "importe {target}"),
    ("detail.layer_reason", "importe {target} : {reason}"),
    ("detail.flow", "{name} contient une donnée de la requête lue à la ligne {line}"),
    ("detail.flow_param", "{name} est rempli par le framework avec une donnée de la requête"),
    ("detail.flow_call", "{name} reçoit une donnée de la requête dans l'appel de la ligne {line}"),
    ("config.bad_layer", "une entrée [[architecture.forbid]] a besoin de `from` et de `to`"),
    ("config.bad_sanitizer", "nom invalide dans [flow] sanitizers : \"{value}\" (utilisez le nom d'une fonction, comme clean ou Acme.Security.Clean)"),
    ("config.bad_source", "expression invalide dans [flow] sources : \"{value}\" : {err}"),
    ("config.source.empty", "elle correspond à un texte vide, donc chaque ligne serait une donnée de la requête"),
    ("detail.flow_own", "donnée de la requête, telle que le projet la définit dans [flow] sources"),
    ("detail.long_lines", "{n} lignes de plus de 300 caractères"),
    ("detail.dense", "{decisions} décisions sur {lines} lignes, {depth} niveaux d'imbrication"),
    ("detail.fingerprint", "{n} types de données de la machine collectés dans un fichier ayant accès au réseau"),
    ("detail.uses", "utilise {what}"),
    ("detail.what.net", "le réseau"),
    ("detail.what.shell", "des commandes système"),
    ("detail.what.eval", "l'exécution dynamique"),
    ("detail.secret_files_net", "fichiers d'identifiants + réseau"),
    ("detail.env_net", "toutes les variables d'environnement + réseau"),
    ("detail.blob_eval", "bloc encodé + exécution dynamique"),
    ("detail.cmdclass", "setup.py remplace des étapes d'installation (cmdclass)"),
    ("detail.msbuild", "un fichier .targets/.props exécute des commandes pendant la compilation"),
    ("detail.nuget", "{file} s'exécute à l'installation du paquet NuGet"),
    ("detail.masked", "[masqué]"),
    // ----- severity of dependency vulnerabilities -----
    ("osv.sev.critical", "Critique"),
    ("osv.sev.high", "Élevée"),
    ("osv.sev.moderate", "Modérée"),
    ("osv.sev.low", "Faible"),
    ("osv.sev.unknown", "Inconnue"),
    // ----- texts shared by the reports -----
    ("tag.install", "installation"),
    ("tag.test", "test/exemple"),
    ("report.languages", "Langages (lignes) : {list}"),
    ("report.capabilities", "Capacités observées dans le code : {list}"),
    ("report.install_files", "Exécutés à l'installation ou à la compilation : {list}"),
    ("report.no_findings", "Aucun problème détecté."),
    ("report.vulns_not_checked", "Vulnérabilités non recherchées : {reason}"),
    ("col.stack", "Techno"),
    ("col.library", "Bibliothèque"),
    ("col.version", "Version"),
    ("col.use", "Usage"),
    ("col.status", "État"),
    ("col.origin", "Origine"),
    ("dep.local", "locale (chemin ou git)"),
    ("dep.clean", "aucune vulnérabilité connue"),
    ("dep.unpinned", "version non figée"),
    ("dep.unchecked", "non recherchée"),
    ("vuln.fixed_in", "corrigée dans la version {version}"),
    ("vuln.no_fix", "aucun correctif signalé"),
    // ----- text report -----
    ("text.header", "Molosk Scanner {version} · le chien de garde de vos bibliothèques"),
    ("text.project", "Projet :  "),
    ("text.folder", "Dossier : "),
    ("text.git", "Git :     "),
    ("text.date", "Date :    "),
    ("text.ratings_title", "NOTES (A est la meilleure, E la pire)"),
    ("text.metrics_title", "MÉTRIQUES"),
    ("text.metrics_size", "Fichiers analysés : {files} · Lignes : {lines} ({code_lines} de code) · Fonctions : {functions}"),
    ("text.metrics_quality", "Complexité : {complexity} ({per_function} par fonction) · Duplication : {duplication} % · Dette technique : {debt} min ({ratio} %)"),
    ("text.metrics_skipped", "Minifiés : {minified} · Binaires : {binaries} · Ignorés (taille/limite) : {skipped}"),
    ("text.findings_title", "PROBLÈMES DÉTECTÉS ({n})"),
    ("text.more_findings", "... et {n} de plus (utilisez --format json ou html pour tous les voir)"),
    ("text.deps_title", "DÉPENDANCES ({direct} directes, {transitive} transitives)"),
    ("text.no_manifests", "Aucun fichier de dépendances des technologies prises en charge n'a été trouvé."),
    ("text.manifest", "{path} ({n} déclarées)"),
    ("text.manifest_lock", "{path} ({n} déclarées, versions issues de {lock})"),
    ("text.vulns_known", "Vulnérabilités connues : {total} dans {deps} dépendance(s) · {queried} recherchées sur OSV"),
    ("text.private_count", "{n} bibliothèque(s) privée(s) : jamais recherchées en dehors de cette machine."),
    ("text.unpinned_count", "{n} sans version figée : les vulnérabilités ne peuvent pas être recherchées sans la version exacte (utilisez un fichier de verrouillage)."),
    ("text.dep_private", "privée (non recherchée)"),
    ("text.dep_vulns", "{n} vulnérabilité(s) ouverte(s), gravité maximale : {worst}"),
    ("text.transitive", " (transitive)"),
    ("text.more", "... et {n} de plus"),
    ("text.more_deps", "... et {n} de plus (utilisez --format json ou html pour toutes les voir)"),
    ("text.verdict_title", "VERDICT"),
    ("text.vulns_summary", "{n} vulnérabilité(s) connue(s) dans les dépendances ; la plus grave : {worst}."),
    ("text.gate_failed", "SEUIL DE QUALITÉ : ÉCHEC"),
    ("text.footer", "Analyse statique heuristique : des faux positifs sont possibles. Aucun code n'a quitté cette machine."),
    ("text.footer_shared", "Analyse statique heuristique : des faux positifs sont possibles. Seules les lignes autour de chaque problème vont à votre tableau de bord (--with-code)."),
    ("rules.title", "Catalogue de règles Molosk ({n} règles)"),
    ("rules.severities", "Niveaux de gravité"),
    ("rules.ratings", "Notes"),
    // ----- HTML report -----
    ("html.analyzed", "Analysé le {date} · {ms} ms · scanner {version}"),
    ("html.vulns_summary", "{n} vulnérabilité(s) connue(s) dans {deps} dépendance(s) ; la plus grave : {worst}."),
    ("html.gate_failed", "Seuil de qualité : échec"),
    ("html.ratings", "Notes"),
    ("html.metrics", "Métriques"),
    ("html.m.files", "Fichiers analysés"),
    ("html.m.code_lines", "Lignes de code"),
    ("html.m.functions", "Fonctions"),
    ("html.m.complexity", "Complexité"),
    ("html.m.per_function", "{value} par fonction"),
    ("html.m.duplication", "Duplication"),
    ("html.m.debt", "Dette technique"),
    ("html.m.minified", "Minifiés / binaires"),
    ("html.m.skipped", "Exclus de l'analyse"),
    ("html.findings", "Problèmes détectés ({n})"),
    ("html.all", "Tous ({n})"),
    ("html.deps_title", "Dépendances ({direct} directes, {transitive} transitives)"),
    ("html.vulns_known", "{total} vulnérabilité(s) connue(s) dans {deps} dépendance(s). {queried} recherchées sur OSV (écosystème, nom et version uniquement)."),
    ("html.files_read", "Fichiers lus :"),
    ("html.no_deps", "Aucune dépendance des technologies prises en charge n'a été trouvée."),
    ("html.dep_private", "privée"),
    ("html.dep_private_note", "non recherchée en dehors de cette machine"),
    ("html.transitive", "transitive"),
    ("html.footer", "Généré par Molosk Scanner {version} ({os} {arch}). Analyse statique heuristique : des faux positifs sont possibles. Ce rapport est local ; aucun code n'a quitté la machine qui a exécuté l'analyse."),
    ("html.footer_shared", "Généré par Molosk Scanner {version} ({os} {arch}). Analyse statique heuristique : des faux positifs sont possibles. Ce rapport est local. Seules les lignes autour de chaque problème ont été envoyées à votre tableau de bord (--with-code)."),
    ("html.findings_intro", "Chaque carte explique un problème : pourquoi il compte, comment le corriger et où il se trouve. Les plus graves viennent en premier."),
    ("html.why", "Pourquoi c'est important"),
    ("html.fix", "Comment corriger"),
    ("html.whole_file", "Concerne le fichier entier, pas une seule ligne."),
    ("html.more", "Afficher {n} de plus"),
    ("html.masked", "{mask} remplace une valeur masquée parce qu'elle ressemble à un secret."),
    // ----- SARIF -----
    ("sarif.help", "{why} {fix} Type : {kind}. Gravité : {severity}."),
    ("sarif.dep.short", "Dépendance présentant une vulnérabilité connue"),
    ("sarif.dep.full", "La version utilisée de cette bibliothèque présente une vulnérabilité publique répertoriée sur OSV."),
    ("sarif.dep.help", "Mettez la bibliothèque à jour vers la version corrigée indiquée dans le message."),
    ("sarif.dep.tag", "Dépendances"),
    ("sarif.fixed_in", "Corrigée dans la version {version}."),
    ("sarif.no_fix", "Aucune version corrigée signalée."),
    ("sarif.srcroot", "Racine du projet analysé"),
    ("cli.scan.banner", "Bannières du README : modèles séparés par des virgules, ou `all` (voir `molosk banner --list`). Avec --upload, elles viennent du rapport public du projet, qui est ouvert"),
    ("cli.scan.banner.value", "MODÈLES"),
    ("cli.scan.banner_local", "Garder les bannières comme fichiers SVG du projet et ne pas ouvrir le rapport public"),
    ("cli.scan.banner_dir", "Dossier des bannières (par défaut : .molosk/banners dans le dossier analysé)"),
    ("cli.scan.banner_dir.value", "DOSSIER"),
    ("cli.scan.banner_theme", "Thème des bannières : dark, light ou both"),
    ("cli.scan.banner_theme.value", "THÈME"),
    ("cli.scan.banner_no_date", "Ne pas indiquer la date de l'analyse sur les bannières"),
    ("cli.scan.summary", "Écrire le résumé Markdown, pour le résumé d'exécution du pipeline"),
    ("cli.scan.summary.value", "FICHIER"),
    ("cli.banner.about", "Écrire les bannières SVG à partir d'un rapport d'analyse JSON"),
    ("cli.banner.from", "Rapport écrit par `molosk scan --format json`"),
    ("cli.banner.from.value", "FICHIER"),
    ("cli.banner.model", "Modèles, séparés par des virgules, ou `all` (par défaut : all)"),
    ("cli.banner.model.value", "MODÈLES"),
    ("cli.banner.dir", "Dossier où écrire les SVG"),
    ("cli.banner.dir.value", "DOSSIER"),
    ("cli.banner.theme", "Thème : dark, light ou both"),
    ("cli.banner.theme.value", "THÈME"),
    ("cli.banner.no_date", "Ne pas indiquer la date de l'analyse sur les bannières"),
    ("cli.banner.summary", "Écrire aussi le résumé Markdown, pour le résumé d'exécution du pipeline"),
    ("cli.banner.summary.value", "FICHIER"),
    ("cli.banner.list", "Lister les modèles disponibles"),
    ("cli.readme.about", "Ajouter ou mettre à jour les bannières dans le README, entre les marqueurs Molosk"),
    ("cli.readme.path", "Dossier du projet"),
    ("cli.readme.file", "Fichier README, relatif au dossier du projet"),
    ("cli.readme.file.value", "FICHIER"),
    ("cli.readme.dir", "Dossier des bannières, relatif au dossier du projet"),
    ("cli.readme.dir.value", "DOSSIER"),
    ("cli.readme.scanned", "Dossier donné à `molosk scan`, relatif au dossier du projet, lorsque ce n'était pas le dossier du projet lui-même"),
    ("cli.readme.scanned.value", "DOSSIER"),
    ("cli.readme.local", "Utiliser les fichiers SVG du projet, sans aucune adresse du site"),
    ("cli.readme.model", "Modèles à afficher, séparés par des virgules (par défaut : ceux de la dernière analyse, ou ceux du dossier)"),
    ("cli.readme.model.value", "MODÈLES"),
    ("cli.readme.link", "Adresse ouverte au clic sur une bannière (par défaut : le rapport public du projet, lorsqu'il est publié)"),
    ("cli.readme.link.value", "URL"),
    ("cli.readme.check", "Ne rien écrire : quitter avec le code 1 si le README doit être modifié"),
    ("banner.about.hero", "large bandeau pour le haut du README, avec le chien, les notes et les totaux (1200×300)"),
    ("banner.about.summary", "carte de synthèse : les quatre notes, les vulnérabilités, les bibliothèques et le code (880×270)"),
    ("banner.about.grade", "badge compact avec la note globale, la pire des quatre notes (A à E)"),
    ("banner.about.ratings", "badge compact avec les quatre notes : suspicion, sécurité, fiabilité et maintenabilité"),
    ("banner.about.vulns", "badge compact avec les vulnérabilités connues des bibliothèques, par gravité"),
    ("banner.about.libs", "carte des bibliothèques : total, vulnérables, sans faille connue et non vérifiées (432×244)"),
    ("banner.about.code", "carte d'analyse du code : problèmes par gravité, notes, lignes et duplication (432×244)"),
    ("banner.alt.hero", "Molosk : vue d'ensemble du projet"),
    ("banner.alt.summary", "Molosk : synthèse de l'analyse"),
    ("banner.alt.grade", "Molosk : note globale"),
    ("banner.alt.ratings", "Molosk : notes de A à E"),
    ("banner.alt.vulns", "Molosk : vulnérabilités des bibliothèques"),
    ("banner.alt.libs", "Molosk : bibliothèques"),
    ("banner.alt.code", "Molosk : analyse du code"),
    ("banner.err.model", "modèle de bannière inconnu : {value}. Modèles : {models}, ou all"),
    ("banner.err.none", "aucun modèle de bannière indiqué. Modèles : {models}, ou all"),
    ("banner.err.theme", "thème de bannière inconnu : {value}. Utilisez dark, light ou both"),
    ("banner.err.schema", "le fichier n'est pas un rapport {schema}. Créez-le avec `molosk scan --format json`"),
    ("banner.err.from", "indiquez le rapport avec --from (écrit par `molosk scan --format json`), ou utilisez --list"),
    ("banner.err.json", "{path} n'est pas un JSON valide : {err}"),
    ("banner.written", "{n} bannière(s) dans {dir} ({changed} modifiée(s))"),
    ("banner.summary_written", "Résumé Markdown écrit dans {path}"),
    ("banner.site", "les bannières du README viennent de ce rapport, que toute personne ayant l'adresse peut ouvrir. Pour tout garder en local, utilisez --banner-local"),
    ("banner.site_off", "le rapport public de ce projet a été désactivé dans le tableau de bord : les bannières ont donc été écrites comme fichiers. Pour utiliser celles du site, activez-le là-bas"),
    ("banner.site_unsupported", "ce tableau de bord ne sert pas encore les bannières du README : elles ont donc été écrites comme fichiers"),
    ("banner.site_failed", "impossible d'ouvrir le rapport public pour les bannières du README : {err}"),
    ("banner.grade.label", "note globale"),
    ("banner.grade.a", "excellent"),
    ("banner.grade.b", "bon"),
    ("banner.grade.c", "à surveiller"),
    ("banner.grade.d", "faible"),
    ("banner.grade.e", "critique"),
    ("banner.vuln.critical", "critiques"),
    ("banner.vuln.high", "élevées"),
    ("banner.vuln.moderate", "modérées"),
    ("banner.vuln.low", "faibles"),
    ("banner.vulns.label", "Vulnérabilités"),
    ("banner.vulns.unchecked", "non vérifiées"),
    ("banner.vulns.none", "aucune"),
    ("banner.version", "scanner v{version}"),
    ("banner.summary.eyebrow", "Rapport Molosk Scanner"),
    ("banner.findings.one", "{n} problème"),
    ("banner.findings.other", "{n} problèmes"),
    ("banner.code.title", "Analyse du code"),
    ("banner.code.skipped", "code non analysé"),
    ("banner.code.inlines", "problèmes en {lines} lignes"),
    ("banner.code.finding", "problème dans le code"),
    ("banner.code.findings", "problèmes dans le code"),
    ("banner.code.foot", "{lines} lignes de code · {duplication} % dupliqué"),
    ("banner.libs.title", "Bibliothèques"),
    ("banner.libs.split", "directes : {direct} · transitives : {transitive}"),
    ("banner.libs.skipped", "bibliothèques ignorées"),
    ("banner.libs.total", "bibliothèques du projet"),
    ("banner.libs.affected", "vulnérables"),
    ("banner.libs.clean", "sans faille"),
    ("banner.libs.unchecked", "non vérifiées"),
    ("banner.libs.private.one", "{n} privée"),
    ("banner.libs.private.other", "{n} privées"),
    ("banner.short.suspicion", "Suspicion"),
    ("banner.short.security", "Sécurité"),
    ("banner.short.reliability", "Fiabilité"),
    ("banner.short.maintainability", "Maint."),
    ("banner.hero.eyebrow", "Gardé par Molosk"),
    ("banner.hero.line", "Code et bibliothèques analysés par Molosk Scanner, leur chien de garde."),
    ("banner.hero.vuln.one", "{n} vulnérabilité connue"),
    ("banner.hero.vuln.other", "{n} vulnérabilités connues"),
    ("banner.hero.lib.one", "{n} bibliothèque"),
    ("banner.hero.lib.other", "{n} bibliothèques"),
    ("banner.hero.finding.one", "{n} problème dans le code"),
    ("banner.hero.finding.other", "{n} problèmes dans le code"),
    ("banner.md.title", "Molosk · {project}"),
    ("banner.md.rating", "Critère"),
    ("banner.md.grade", "Note"),
    ("banner.md.findings", "Problèmes"),
    ("banner.md.code", "{findings} problèmes en {lines} lignes · {duplication} % de duplication"),
    ("banner.md.vulns", "{total} connues, dans {libs} bibliothèques"),
    ("banner.md.foot", "Généré par Molosk Scanner lors de cette exécution. Le code source n'a été envoyé nulle part."),
    ("banner.md.coverage_label", "Couverture de tests"),
    ("banner.md.coverage", "{lines} % des lignes"),
    ("banner.md.coverage_branches", "{lines} % des lignes, {branches} % des branches"),
    ("banner.md.baseline_label", "Comparé à la référence"),
    ("banner.md.baseline", "{new} nouveau(x), {known} déjà connu(s), {fixed} disparu(s)"),
    ("banner.md.gate_failed", "Seuil de qualité : échec"),
    ("readme.note", "Bloc généré par Molosk Scanner (molosk readme). Ne pas modifier à la main : il est réécrit à chaque exécution."),
    ("readme.err.outside", "le dossier des bannières ({dir}) doit se trouver dans le projet pour que le README puisse y renvoyer"),
    ("readme.err.markers", "les marqueurs Molosk du README sont incomplets ou répétés. Gardez une seule paire : <!-- molosk:start --> et <!-- molosk:end -->"),
    ("readme.err.link", "adresse non valide dans --link : {value}. Utilisez http:// ou https://"),
    ("readme.err.missing", "le modèle {model} n'a pas de bannière dans {dir}. Créez-la avec `molosk scan --banner {model}`"),
    ("readme.err.empty", "aucune bannière dans {dir}. Créez-les avec `molosk scan --banner all`"),
    ("readme.unchanged", "{path} : bannières déjà à jour, rien à écrire"),
    ("readme.kept", "{path} : aucune nouvelle du tableau de bord dans ce dossier, les bannières du site déjà présentes ont été conservées (utilisez --local pour afficher les fichiers)"),
    ("readme.outdated", "{path} : les bannières du README ne sont pas à jour"),
    ("readme.updated", "{path} : bloc Molosk mis à jour ({n} bannière(s))"),
    ("banner.vuln.critical.one", "critique"),
    ("banner.vuln.high.one", "élevée"),
    ("banner.vuln.moderate.one", "modérée"),
    ("banner.vuln.low.one", "faible"),
];
