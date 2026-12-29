//! English messages. Same keys and parameters as `pt_br.rs`.

const TEMPLATE: &str = r#"# Molosk Scanner configuration for this project.
# This file can be committed. The token NEVER goes here:
# use `molosk login` or the MOLOSK_TOKEN environment variable.

# Address of the Molosk dashboard this project reports to (only used with --upload).
# It is a check, not a destination: the token only goes to the server of
# `molosk login`, --server or MOLOSK_SERVER, and the upload is refused when
# that server is not the one written here.
# server = "https://molosk.example.com"

# Project name on the dashboard. Default: the folder name.
# project = "my-project"

# Output language: "en" (default), "pt-BR", "es", "de", "fr" or "zh-CN".
# The --lang option and the MOLOSK_LANG variable take priority over this key.
# lang = "en"

# Folders and files left out of the scan (.gitignore-style patterns).
# The project's .gitignore is already honored, and folders such as node_modules,
# target, vendor, dist, build and .venv are always ignored.
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# Private libraries (internal to your company). Names matching these
# patterns are NEVER looked up on OSV or any other external service, and
# are marked as "private" in the report. Accepts * and ?.
# To limit a pattern to one stack, use a prefix: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = [
    # "@my-company/*",
    # "nuget:MyCompany.*",
]

# Quality gate for CI: the command exits with code 1 when it fails.
[gate]
# Fails if there is a finding with this severity or worse: blocker, critical, major, minor.
# fail_on = "critical"
# Fails if any rating (suspicion, security, reliability, maintainability)
# is this or worse: A, B, C, D or E.
# fail_on_rating = "D"
# Fails if a dependency has a known vulnerability this severe or worse: critical, high, moderate or low.
# fail_on_vulnerability = "high"
# Lowest accepted line coverage, in percent. Needs a coverage report (see [coverage]).
# min_coverage = 80
# Highest accepted share of duplicated lines and highest technical debt ratio, in percent.
# max_duplication = 5
# max_debt_ratio = 10
# Highest accepted number of findings per type: suspicious, vuln, hotspot, bug, smell or total.
# max_findings = { vuln = 0, bug = 0 }
# With --baseline, the gate looks only at the findings that are new.
# new_code_only = true

# Which rules run. `molosk rules` lists them all, with ids, groups and tags.
[rules]
# "recommended" (default), "strict" (also the optional rules) or "security" (no code smells).
# profile = "recommended"
# Rules turned off and on. A selector is an id ("C003"), a prefix ("C0*"), "type:smell",
# "group:tests" or "tag:cwe-89". `enable` is applied after `disable`.
# disable = ["C003", "type:smell"]
# enable = ["C121"]
# Another severity for a rule: blocker, critical, major, minor or info.
# severity = { C003 = "info", "tag:cwe-89" = "blocker" }

# Findings left out of the report. Every key is optional: `rules` (selectors), `paths`,
# `pattern` (a regular expression tested on the line), `reason` and `expires` (YYYY-MM-DD).
# [[ignore]]
# rules = ["V002"]
# paths = ["tests/**", "**/*.fixture.json"]
# reason = "test data"
# expires = "2027-12-31"

# In the code, a comment silences a finding. What comes after the `:` is the reason.
#   // molosk-ignore V003: <reason>    this line
#   // molosk-ignore-next-line H002    the next line
#   // molosk-ignore-file C020         the whole file
#   // molosk-ignore-start C0*  ...  // molosk-ignore-end
[suppress]
# false: those comments are not honored.
# comments = true
# Other markers that silence the line they are on.
# markers = ["NOSONAR"]

# Limits of the measurements. The values below are the defaults.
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

# Rules of your own: one regular expression each. They run with the others and show up
# in `molosk rules`. Only `id`, `title` and `pattern` are required.
# [[rule]]
# id = "ACME001"
# title = "Direct use of the legacy client"
# description = "LegacyClient skips the retry policy."
# fix = "Use ResilientClient."
# type = "smell"
# severity = "major"
# languages = ["cs", "js"]
# pattern = 'new\s+LegacyClient\('
# not = 'ResilientClient'
# paths = ["src/**"]
# exclude = ["src/legacy/**"]
# type: smell (default), bug, vuln, hotspot or suspicious. severity: blocker, critical,
# major (default), minor or info. `not`: the line is left alone when it also matches it.
# Other keys: file_has, file_not, multiline, code_only, comments, secret, scope, max, debt, tags.

# Languages left out of the analysis. `molosk rules --languages` lists the known ones.
[languages]
# disable = ["sql", "html"]

# Test coverage reports (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go, Istanbul).
# The scanner reads them: it never runs the tests. Empty: the usual places are tried.
[coverage]
# reports = ["coverage/lcov.info"]

# Licenses of the dependencies, by SPDX id. `deny` fails the gate; with `allow`, every
# other license is reported.
[licenses]
# deny = ["AGPL-3.0-only", "GPL-3.0-only"]
# allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"]

# Request data of the project. `sources`: expressions that read it, on top of the ones the
# scanner knows. `sanitizers`: functions whose result is safe, or that check the value.
[flow]
# sources = ['ctx\.input\(', 'getParam\(']
# sanitizers = ["safeUrl", "Acme.Security.Clean"]

# Dependencies that must not exist between the parts of the project. `to` takes paths
# of files and names as written in an import (with *).
# [[architecture.forbid]]
# from = ["src/domain/**"]
# to = ["src/infrastructure/**", "Acme.Infrastructure*"]
# reason = "the domain does not know the infrastructure"
"#;

pub static MESSAGES: &[(&str, &str)] = &[
    // ----- command line -----
    ("cli.molosk.about", "Molosk Scanner: the watchdog for your code, from commit to deploy.\nScans code and dependencies on your machine. Never uploads source code.\nWithout --offline, dependency names and versions are looked up on OSV (api.osv.dev)."),
    ("cli.molosk.lang", "Output language: en (default), pt-BR, es, de, fr or zh-CN (or MOLOSK_LANG, molosk.toml)"),
    ("cli.molosk.lang.value", "LANGUAGE"),
    ("cli.usage", "Usage"),
    ("cli.commands", "Commands"),
    ("cli.options", "Options"),
    ("cli.arguments", "Arguments"),
    ("cli.help", "Show this help"),
    ("cli.version", "Show the version"),
    ("cli.scan.about", "Scan a folder: code, suspicious behavior and dependencies"),
    ("cli.scan.path", "Folder to scan"),
    ("cli.scan.format", "Report format"),
    ("cli.scan.output", "Write the report to this file instead of printing it"),
    ("cli.scan.output.value", "FILE"),
    ("cli.scan.fail_on", "Fail (exit code 1) if there is a finding with this severity or worse: blocker, critical, major, minor"),
    ("cli.scan.fail_on.value", "SEVERITY"),
    ("cli.scan.fail_on_rating", "Fail (exit code 1) if any rating is this or worse: A, B, C, D, E"),
    ("cli.scan.fail_on_rating.value", "RATING"),
    ("cli.scan.offline", "Make no network calls: no vulnerability lookup (which sends dependency names and versions to OSV) and no upload"),
    ("cli.scan.upload", "Send the results to the Molosk dashboard: metrics, project name, repository address, branch, commit and the dependency list with the path of each manifest (source code only with --with-code)"),
    ("cli.scan.with_locations", "With --upload: include rule, file and line of each finding (never the snippet)"),
    ("cli.scan.with_code", "With --upload: also send the lines of code around each finding, with secrets hidden, so that the dashboard can show and explain them (never whole files)"),
    ("cli.scan.no_wait", "With --upload: exit as soon as the results are delivered, without waiting for the platform to finish the analysis"),
    ("cli.scan.wait_timeout", "With --upload: how long to wait for the platform analysis, such as 90s, 45m or 2h (default: 30m)"),
    ("cli.scan.wait_timeout.value", "DURATION"),
    ("cli.scan.server", "Address of the Molosk dashboard (or MOLOSK_SERVER, `molosk login`; default https://app.molosk.com). The molosk.toml of the project cannot choose it"),
    ("cli.scan.token", "Personal scanner token (or MOLOSK_TOKEN, `molosk login`)"),
    ("cli.scan.project", "Project name in the report and on the dashboard (default: molosk.toml or the folder name)"),
    ("cli.scan.project.value", "NAME"),
    ("cli.scan.exclude", "Pattern of files left out of the scan, .gitignore style (repeatable)"),
    ("cli.scan.no_deps", "Do not read dependency files"),
    ("cli.scan.no_code", "Do not analyze the code (dependencies only)"),
    ("cli.scan.no_color", "Turn off colors in the text output"),
    ("cli.rules.about", "List the rule catalog"),
    ("cli.rules.format", "Output format"),
    ("cli.init.about", "Create a commented molosk.toml in the project folder"),
    ("cli.init.path", "Project folder"),
    ("cli.init.force", "Overwrite an existing molosk.toml"),
    ("cli.login.about", "Validate the token and store dashboard access in the user's configuration folder"),
    ("cli.login.server", "Address of the Molosk dashboard (or the MOLOSK_SERVER variable)"),
    ("cli.login.token", "Personal scanner token, mlk_... Prefer leaving it out: the token is then read from MOLOSK_TOKEN, from the standard input, or asked for without echo"),
    ("cli.logout.about", "Remove the stored access"),
    ("cli.version.about", "Show the version"),
    // ----- general messages -----
    ("label.error", "error"),
    ("label.warning", "warning"),
    ("lang.invalid", "unknown language: \"{value}\" in {source} (use en, pt-BR, es, de, fr or zh-CN)"),
    ("err.not_dir", "{path} is not a folder"),
    ("err.write", "could not write {path}: {err}"),
    ("err.read", "could not read {path}: {err}"),
    ("err.create_dir", "could not create {path}: {err}"),
    ("err.remove", "could not remove {path}: {err}"),
    ("logout.removed", "Access removed from this machine."),
    ("logout.none", "There was no stored access."),
    ("init.exists", "{path} already exists. Use --force to overwrite it."),
    ("init.created", "Created {path}. Adjust the exclusions, the private libraries and the quality gates."),
    ("init.template", TEMPLATE),
    ("login.bad_token", "unexpected token format. The scanner token starts with mlk_ and is 44 characters long."),
    ("login.connected", "Connected to {server} as {who}."),
    ("login.saved", "Access stored in {path} (outside the project)."),
    ("login.validate_failed", "could not validate the token at {server}: {err}"),
    ("config.invalid", "invalid {path}: {err}"),
    ("config.no_user_dir", "could not locate the user's configuration folder"),
    ("config.bad_server", "invalid server address: \"{url}\" (use https://host, with no user, query or fragment)"),
    ("config.bad_severity", "invalid severity: \"{value}\" (use blocker, critical, major or minor)"),
    ("config.bad_rating", "invalid rating: \"{value}\" (use A, B, C, D or E)"),
    ("config.bad_type", "invalid rule type: \"{value}\" (use smell, bug, vuln, hotspot or suspicious)"),
    ("config.bad_rule_severity", "invalid severity: \"{value}\" (use blocker, critical, major, minor or info)"),
    ("config.bad_profile", "invalid rule profile: \"{value}\" (use recommended, strict or security)"),
    ("config.unknown_rule", "\"{value}\" matches no rule (see `molosk rules`)"),
    ("config.bad_threshold", "the threshold \"{name}\" must be greater than zero"),
    ("config.bad_language", "unknown language: \"{value}\" (see `molosk rules --languages`)"),
    ("config.bad_pattern", "invalid expression: {err}"),
    ("config.bad_rule", "rule \"{id}\": {err}"),
    ("config.rule.duplicate", "this id is already used by another rule"),
    ("config.rule.bad_id", "the id must start with a letter and have 2 to 40 letters, digits, \".\", \"_\" or \"-\""),
    ("config.rule.bad_title", "the title is required (one line, up to 200 characters)"),
    ("config.rule.bad_scope", "invalid scope: \"{value}\" (use prod, tests or all)"),
    ("config.bad_ignore", "[[ignore]] entry {n}: {err}"),
    ("config.ignore.empty", "give at least one of `rules`, `paths` or `pattern`"),
    ("config.ignore.bad_date", "invalid date \"{value}\" (use YYYY-MM-DD)"),
    ("walk.not_found", "folder not found: {path} ({err})"),
    ("walk.bad_exclude", "invalid exclusion pattern \"{glob}\": {err}"),
    ("walk.bad_excludes", "invalid exclusion patterns: {err}"),
    ("http.network", "network failure: {err}"),
    ("http.not_json", "invalid response (not JSON)"),
    ("http.status", "the server answered {status}"),
    ("http.status_msg", "the server answered {status}: {msg}"),
    ("http.dashboard.401", "the scanner token is missing, invalid, expired or revoked. Create one in the dashboard and run `molosk login`, or set MOLOSK_TOKEN."),
    ("http.dashboard.403", "this account is blocked or disabled"),
    ("http.dashboard.413", "the upload is over the size limit"),
    ("http.dashboard.429", "too many requests, or the daily upload limit of the account was reached. Try again later."),
    ("http.dashboard.unavailable", "the dashboard is temporarily unavailable. Try again in a moment."),
    ("config.http_server", "the server address \"{url}\" uses http:// (no encryption): the token would travel in clear text. Use https://. http:// is accepted only for this machine (localhost, 127.0.0.1, [::1])."),
    ("http.redirect", "the server answered {status}, a redirect to {to}. The token is never sent along a redirect: give the final address in --server."),
    ("upload.project_server_untrusted", "the molosk.toml of this project points to {project}, but your token is for {trusted}. A project file is not allowed to choose where your token goes, so nothing was sent. If you trust {project}, name it yourself: run `molosk login --server {project}`, or pass --server {project} (or MOLOSK_SERVER) together with a token for that server."),
    ("upload.stored_token_other_server", "the token stored by `molosk login` is for {stored}, not for {server}, and it is only sent to the server it was stored for. Run `molosk login --server {server}`, or pass a token for that server in MOLOSK_TOKEN."),
    ("login.prompt", "Scanner token (mlk_...)"),
    ("login.read_failed", "could not read the token: {err}"),
    ("login.no_token", "no token given. Type it when asked, pass it on the standard input or set MOLOSK_TOKEN."),
    ("login.token_flag_warning", "a token passed with --token stays in the shell history and shows in the process list. Prefer `molosk login` without --token (it asks for the token without echo), the standard input or MOLOSK_TOKEN."),
    ("write.err.symlink", "refusing to write {path}: it is a symbolic link"),
    ("write.err.outside", "refusing to write {path}: it leads outside the project folder ({root})"),
    // ----- upload to the dashboard -----
    ("upload.need_server", "--upload needs the dashboard address: use --server, MOLOSK_SERVER or `molosk login`."),
    ("upload.need_token", "--upload needs a token: use `molosk login`, --token or MOLOSK_TOKEN."),
    ("upload.dropped_locations", "{n} finding location(s) were left out of the upload to fit the API limits."),
    ("upload.dropped_deps", "{n} dependency(ies) were left out of the upload (name outside the pattern accepted by the API or above the limit of 20,000)."),
    ("upload.sent", "results sent to the dashboard (scan {id})."),
    ("upload.code_sent", "{n} finding(s) went with their lines of code (--with-code). Values that look like secrets were hidden."),
    ("upload.code_dropped", "{n} finding(s) went without their lines of code to fit the API limits."),
    ("upload.code_refused", "If this dashboard does not accept lines of code yet, send the results without --with-code."),
    ("upload.registered", "registered"),
    ("upload.see", "see it at {url}"),
    ("upload.public", "public report: {url}"),
    ("upload.failed", "the upload to the dashboard failed: {err}"),
    ("upload.too_big", "the upload is {kb} KB, over the API limit of 2 MB. Send it without --with-locations."),
    ("upload.bad_whoami", "unexpected server response (no e-mail). Is this really the address of a Molosk dashboard?"),
    // ----- waiting for the platform -----
    ("wait.start", "waiting for the platform to finish the analysis (up to {limit}; use --no-wait to skip)"),
    ("wait.queued", "in the queue, position {position}"),
    ("wait.queued_plain", "in the queue"),
    ("wait.running", "analyzing the libraries: {pct}%"),
    ("wait.running_count", "analyzing the libraries: {pct}% ({current} of {total})"),
    ("wait.stalled", "the analysis engine is not answering"),
    ("wait.done", "platform analysis finished in {time}"),
    ("wait.reputation", "reputation {value}/100"),
    ("wait.risk.trusted", "trusted"),
    ("wait.risk.attention", "needs attention"),
    ("wait.risk.risk", "at risk"),
    ("wait.libraries", "libraries: {public} public, {private} private"),
    ("wait.vulnerable", "{n} with open vulnerabilities"),
    ("wait.unsupported", "this dashboard does not report the progress of the analysis: the scanner did not wait for it."),
    ("wait.failed", "the platform could not finish the analysis. The results were delivered: see the reason in the dashboard."),
    ("wait.canceled", "the analysis was canceled on the platform."),
    ("wait.gone", "the scan was deleted from the dashboard during the analysis."),
    ("wait.lost", "the results were delivered, but the progress of the analysis could not be read: {err}"),
    ("wait.timeout", "the platform did not finish the analysis in {limit}. The results were delivered and the analysis goes on in the dashboard. Use --wait-timeout to wait longer, or --no-wait not to wait."),
    ("wait.err.duration", "invalid duration in --wait-timeout: \"{value}\" (use 90s, 45m or 2h, from 1s to 24h)"),
    // ----- scan -----
    ("scan.saved", "report written to {path} · ratings: suspicion {suspicion}, security {security}, reliability {reliability}, maintainability {maintainability} · {findings} finding(s), {vulns} vulnerability(ies) in dependencies"),
    ("scan.gate_failed", "quality gate failed: {reasons}"),
    ("code.not_analyzed", "Code not analyzed (--no-code)."),
    ("warn.unreadable", "{n} file(s) could not be read (permission denied, antivirus or file in use) and were left out of the scan."),
    ("warn.manifests_limit", "{n} dependency files were left out (limit of {max})."),
    ("warn.osv_failed", "Could not look up vulnerabilities on OSV: {err}"),
    ("warn.truncated", "The vulnerability list may be incomplete (lookup limit reached)."),
    ("manifest.unreadable", "could not read the file"),
    ("manifest.bad_json", "invalid JSON: {err}"),
    ("manifest.bad_toml", "invalid TOML: {err}"),
    ("dep.inherited", "inherited from the parent project"),
    ("dep.path_or_git", "path or git"),
    ("vuln.reason.no_deps", "dependencies not analyzed (--no-deps)"),
    ("vuln.reason.offline", "offline mode: no network lookup was made"),
    ("vuln.reason.failed", "the OSV lookup failed: {err}"),
    ("gate.reason.findings", "{n} finding(s) with severity {severity} or worse"),
    ("gate.reason.rating", "{rating} rating is {value} (limit: {limit} or worse)"),
    ("gate.reason.new_findings", "{n} new finding(s) with severity {severity} or worse"),
    ("gate.reason.coverage", "line coverage is {value}% (minimum: {limit}%)"),
    ("gate.reason.no_coverage", "no coverage report was found (minimum coverage: {limit}%)"),
    ("gate.reason.duplication", "duplicated lines are {value}% (limit: {limit}%)"),
    ("gate.reason.debt", "technical debt ratio is {value}% (limit: {limit}%)"),
    ("gate.reason.count", "{n} finding(s) of type {kind} (limit: {limit})"),
    ("gate.reason.total", "{n} finding(s) in all (limit: {limit})"),
    ("gate.reason.vulns", "{n} known vulnerability(ies) with severity {severity} or worse in the dependencies"),
    ("gate.reason.license", "{n} dependency(ies) with a license the project refuses"),
    ("config.bad_gate_type", "unknown finding type in [gate] max_findings: \"{value}\" (use suspicious, vuln, hotspot, bug, smell or total)"),
    ("config.bad_vuln_severity", "invalid vulnerability severity: \"{value}\" (use critical, high, moderate or low)"),
    ("config.bad_percent", "invalid percentage in [gate] {key}: {value} (use a number from 0 to 100)"),
    ("baseline.invalid", "{file} is not a report written by `molosk scan --format json`"),
    ("coverage.invalid", "{file} is not a coverage report the scanner can read (LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go cover profile or Istanbul JSON)"),
    ("coverage.outside", "{file}: the coverage reports listed in molosk.toml must be inside the project"),
    ("sbom.bad_format", "invalid SBOM format: \"{value}\" (use cyclonedx or spdx)"),
    ("sbom.saved", "SBOM written to {path} ({format}, {n} components)"),
    ("text.coverage", "Test coverage: {lines}% of lines ({covered} of {total}){branches} · {source}"),
    ("text.coverage_branches", ", {rate}% of branches"),
    ("text.coverage_low", "Least covered: {list}"),
    ("text.baseline", "Compared with {file}: {new} new, {known} already known, {fixed} no longer found"),
    ("tag.new", "new"),
    ("tag.optional", "optional"),
    ("text.suppressed", "Left out by the project: {comment} by comments in the code, {config} by molosk.toml"),
    ("text.customization", "Rules changed by the project: {disabled} turned off, {enabled} optional turned on, {custom} of its own"),
    ("text.expired", "[[ignore]] entries past their date, no longer applied: {list}"),
    ("text.licenses", "Licenses: stated for {known} dependency(ies), not stated for {unknown}"),
    ("text.license_denied", "{name} {version}: license {license} is refused by the project"),
    ("text.license_not_allowed", "{name} {version}: license {license} is not among the ones the project accepts"),
    ("text.malicious", "MALICIOUS PACKAGES: {list}"),
    ("rules.languages_title", "Languages and file types the scanner reads ({n})"),
    ("rules.count", "{n} rules"),
    ("rules.no_match", "no rule matches \"{selector}\""),
    ("rules.standards", "Standards: {list}"),
    ("rules.languages", "Languages: {list}"),
    ("verdict.none", "No suspicious technique found."),
    ("verdict.some", "{n} suspicious signal(s); the most severe: {title}."),
    ("note.only_binaries", "The project ships only compiled binaries: there is no source code to read."),
    ("note.skipped", "{n} file(s) that are too large or beyond the limit were left out."),
    ("cap.net", "Accesses the network"),
    ("cap.shell", "Runs system commands"),
    ("cap.eval", "Runs code assembled at run time"),
    ("cap.dynload", "Loads modules by computed name"),
    ("cap.envall", "Reads all environment variables"),
    ("cap.secretfile", "Reads credential files"),
    ("cap.blob", "Carries large blocks of encoded data"),
    // ----- finding details -----
    ("detail.dup", "about {n} repeated lines"),
    ("detail.build_rs", "build.rs runs when the project is compiled"),
    ("detail.decodes_to", "decodes to {value}"),
    ("detail.url_pieces", "address assembled from pieces"),
    ("detail.url_codes", "address written as character codes"),
    ("detail.url_reversed", "address written backwards"),
    ("detail.minified", "{kb} KB in {lines} line(s)"),
    ("detail.decisions", "{decisions} decision points in {lines} lines"),
    ("detail.nesting", "{depth} nesting levels"),
    ("detail.lines", "{lines} lines"),
    ("detail.fn_lines", "{name}: {n} lines of code (limit: {max})"),
    ("detail.fn_complexity", "{name}: {n} paths through the function (limit: {max})"),
    ("detail.fn_cognitive", "{name}: cognitive complexity {n} (limit: {max})"),
    ("detail.fn_nesting", "{name}: {n} levels of nesting (limit: {max})"),
    ("detail.fn_params", "{name}: {n} parameters (limit: {max})"),
    ("detail.class_methods", "{name}: {n} methods (limit: {max})"),
    ("detail.class_lines", "{name}: {n} lines of code (limit: {max})"),
    ("detail.cohesion", "{name}: {n} groups of methods that share no field ({sizes} methods)"),
    ("detail.imports", "{n} imports (limit: {max})"),
    ("detail.same_as", "same body as {name} (line {line})"),
    ("detail.cycle", "import cycle: {path}"),
    ("detail.cycle_more", "import cycle of {n} files: {path}"),
    ("detail.layer", "imports {target}"),
    ("detail.layer_reason", "imports {target}: {reason}"),
    ("detail.flow", "{name} holds request data read on line {line}"),
    ("detail.flow_param", "{name} is filled by the framework with request data"),
    ("detail.flow_call", "{name} receives request data in the call on line {line}"),
    ("config.bad_layer", "an [[architecture.forbid]] entry needs `from` and `to`"),
    ("config.bad_sanitizer", "invalid name in [flow] sanitizers: \"{value}\" (use the name of a function, such as clean or Acme.Security.Clean)"),
    ("config.bad_source", "invalid expression in [flow] sources: \"{value}\": {err}"),
    ("config.source.empty", "it matches an empty text, so every line would be request data"),
    ("detail.flow_own", "request data, as the project defines it in [flow] sources"),
    ("detail.long_lines", "{n} lines longer than 300 characters"),
    ("detail.dense", "{decisions} decisions in {lines} lines, {depth} nesting levels"),
    ("detail.fingerprint", "{n} kinds of machine data collected in a file with network access"),
    ("detail.uses", "uses {what}"),
    ("detail.what.net", "network"),
    ("detail.what.shell", "system commands"),
    ("detail.what.eval", "dynamic execution"),
    ("detail.secret_files_net", "credential files + network"),
    ("detail.env_net", "all environment variables + network"),
    ("detail.blob_eval", "encoded block + dynamic execution"),
    ("detail.cmdclass", "setup.py replaces installation steps (cmdclass)"),
    ("detail.msbuild", ".targets/.props file runs commands during the build"),
    ("detail.nuget", "{file} runs when the NuGet package is installed"),
    ("detail.masked", "[hidden]"),
    // ----- severity of dependency vulnerabilities -----
    ("osv.sev.critical", "Critical"),
    ("osv.sev.high", "High"),
    ("osv.sev.moderate", "Moderate"),
    ("osv.sev.low", "Low"),
    ("osv.sev.unknown", "Unknown"),
    // ----- texts shared by the reports -----
    ("tag.install", "install"),
    ("tag.test", "test/example"),
    ("report.languages", "Languages (lines): {list}"),
    ("report.capabilities", "Capabilities seen in the code: {list}"),
    ("report.install_files", "Run at install or build time: {list}"),
    ("report.no_findings", "No findings."),
    ("report.vulns_not_checked", "Vulnerabilities not looked up: {reason}"),
    ("col.stack", "Stack"),
    ("col.library", "Library"),
    ("col.version", "Version"),
    ("col.use", "Use"),
    ("col.status", "Status"),
    ("col.origin", "Source"),
    ("dep.local", "local (path or git)"),
    ("dep.clean", "no known vulnerabilities"),
    ("dep.unpinned", "version not pinned"),
    ("dep.unchecked", "not looked up"),
    ("vuln.fixed_in", "fixed in {version}"),
    ("vuln.no_fix", "no fix reported"),
    // ----- text report -----
    ("text.header", "Molosk Scanner {version} · the watchdog for your code"),
    ("text.project", "Project:  "),
    ("text.folder", "Folder:   "),
    ("text.git", "Git:      "),
    ("text.date", "Date:     "),
    ("text.ratings_title", "RATINGS (A is the best, E the worst)"),
    ("text.metrics_title", "METRICS"),
    ("text.metrics_size", "Files analyzed: {files} · Lines: {lines} ({code_lines} of code) · Functions: {functions}"),
    ("text.metrics_quality", "Complexity: {complexity} ({per_function} per function) · Duplication: {duplication}% · Technical debt: {debt} min ({ratio}%)"),
    ("text.metrics_skipped", "Minified: {minified} · Binaries: {binaries} · Left out (size/limit): {skipped}"),
    ("text.findings_title", "FINDINGS ({n})"),
    ("text.more_findings", "... and {n} more (use --format json or html to see them all)"),
    ("text.deps_title", "DEPENDENCIES ({direct} direct, {transitive} transitive)"),
    ("text.no_manifests", "No dependency file of the supported stacks was found."),
    ("text.manifest", "{path} ({n} declared)"),
    ("text.manifest_lock", "{path} ({n} declared, versions from {lock})"),
    ("text.vulns_known", "Known vulnerabilities: {total} in {deps} dependency(ies) · {queried} looked up on OSV"),
    ("text.private_count", "{n} private library(ies): never looked up outside this machine."),
    ("text.unpinned_count", "{n} without a pinned version: vulnerabilities cannot be looked up without the exact version (use a lock file)."),
    ("text.dep_private", "private (not looked up)"),
    ("text.dep_vulns", "{n} open vulnerability(ies), worst: {worst}"),
    ("text.transitive", " (transitive)"),
    ("text.more", "... and {n} more"),
    ("text.more_deps", "... and {n} more (use --format json or html to see them all)"),
    ("text.verdict_title", "VERDICT"),
    ("text.vulns_summary", "{n} known vulnerability(ies) in dependencies; the most severe: {worst}."),
    ("text.gate_failed", "QUALITY GATE: FAILED"),
    ("text.footer", "Heuristic static analysis: false positives are possible. No code left this machine."),
    ("text.footer_shared", "Heuristic static analysis: false positives are possible. Only the lines around each finding go to your dashboard (--with-code)."),
    ("rules.title", "Molosk rule catalog ({n} rules)"),
    ("rules.severities", "Severities"),
    ("rules.ratings", "Ratings"),
    // ----- HTML report -----
    ("html.analyzed", "Scanned at {date} · {ms} ms · scanner {version}"),
    ("html.vulns_summary", "{n} known vulnerability(ies) in {deps} dependency(ies); the most severe: {worst}."),
    ("html.gate_failed", "Quality gate: failed"),
    ("html.ratings", "Ratings"),
    ("html.metrics", "Metrics"),
    ("html.m.files", "Files analyzed"),
    ("html.m.code_lines", "Lines of code"),
    ("html.m.functions", "Functions"),
    ("html.m.complexity", "Complexity"),
    ("html.m.per_function", "{value} per function"),
    ("html.m.duplication", "Duplication"),
    ("html.m.debt", "Technical debt"),
    ("html.m.minified", "Minified / binaries"),
    ("html.m.skipped", "Left out of the scan"),
    ("html.findings", "Findings ({n})"),
    ("html.all", "All ({n})"),
    ("html.deps_title", "Dependencies ({direct} direct, {transitive} transitive)"),
    ("html.vulns_known", "{total} known vulnerability(ies) in {deps} dependency(ies). {queried} looked up on OSV (ecosystem, name and version only)."),
    ("html.files_read", "Files read:"),
    ("html.no_deps", "No dependency of the supported stacks was found."),
    ("html.dep_private", "private"),
    ("html.dep_private_note", "not looked up outside this machine"),
    ("html.transitive", "transitive"),
    ("html.footer", "Generated by Molosk Scanner {version} ({os} {arch}). Heuristic static analysis: false positives are possible. This report is local; no code left the machine that ran the scan."),
    ("html.footer_shared", "Generated by Molosk Scanner {version} ({os} {arch}). Heuristic static analysis: false positives are possible. This report is local. Only the lines around each finding were sent to your dashboard (--with-code)."),
    ("html.findings_intro", "Each card explains one problem: why it matters, how to fix it, and where it is. The most serious ones come first."),
    ("html.why", "Why it matters"),
    ("html.fix", "How to fix it"),
    ("html.whole_file", "It is about the whole file, not about one line."),
    ("html.more", "Show {n} more"),
    ("html.masked", "{mask} marks a value hidden because it looks like a secret."),
    // ----- SARIF -----
    ("sarif.help", "{why} {fix} Type: {kind}. Severity: {severity}."),
    ("sarif.dep.short", "Dependency with a known vulnerability"),
    ("sarif.dep.full", "The version of this library in use has a public vulnerability recorded on OSV."),
    ("sarif.dep.help", "Update the library to the fixed version given in the message."),
    ("sarif.dep.tag", "Dependencies"),
    ("sarif.fixed_in", "Fixed in {version}."),
    ("sarif.no_fix", "No fixed version reported."),
    ("sarif.srcroot", "Root of the scanned project"),
    ("cli.scan.banner", "README banners: comma-separated models, or `all` (see `molosk banner --list`). With --upload they come from the project's public report, which is opened"),
    ("cli.scan.banner.value", "MODELS"),
    ("cli.scan.banner_local", "Keeps the banners as SVG files of the project and does not open the public report"),
    ("cli.scan.banner_dir", "Banner folder (default: .molosk/banners in the scanned folder)"),
    ("cli.scan.banner_dir.value", "DIR"),
    ("cli.scan.banner_theme", "Banner theme: dark, light or both"),
    ("cli.scan.banner_theme.value", "THEME"),
    ("cli.scan.banner_no_date", "Leaves the scan date out of the banners"),
    ("cli.scan.summary", "Writes the Markdown summary, for the pipeline run summary"),
    ("cli.scan.summary.value", "FILE"),
    ("cli.banner.about", "Writes the SVG banners from a JSON scan report"),
    ("cli.banner.from", "Report written by `molosk scan --format json`"),
    ("cli.banner.from.value", "FILE"),
    ("cli.banner.model", "Models, comma-separated, or `all` (default: all)"),
    ("cli.banner.model.value", "MODELS"),
    ("cli.banner.dir", "Folder to write the SVGs to"),
    ("cli.banner.dir.value", "DIR"),
    ("cli.banner.theme", "Theme: dark, light or both"),
    ("cli.banner.theme.value", "THEME"),
    ("cli.banner.no_date", "Leaves the scan date out of the banners"),
    ("cli.banner.summary", "Also writes the Markdown summary, for the pipeline run summary"),
    ("cli.banner.summary.value", "FILE"),
    ("cli.banner.list", "Lists the available models"),
    ("cli.readme.about", "Adds or updates the banners in the README, between the Molosk markers"),
    ("cli.readme.path", "Project folder"),
    ("cli.readme.file", "README file, relative to the project folder"),
    ("cli.readme.file.value", "FILE"),
    ("cli.readme.dir", "Banner folder, relative to the project folder"),
    ("cli.readme.dir.value", "DIR"),
    ("cli.readme.scanned", "Folder given to `molosk scan`, relative to the project folder, when it was not the project folder itself"),
    ("cli.readme.scanned.value", "DIR"),
    ("cli.readme.local", "Uses the SVG files of the project, with no address of the site"),
    ("cli.readme.model", "Models to show, comma-separated (default: the ones of the last scan, or the ones in the folder)"),
    ("cli.readme.model.value", "MODELS"),
    ("cli.readme.link", "Address opened when a banner is clicked (default: the project's public report, when published)"),
    ("cli.readme.link.value", "URL"),
    ("cli.readme.check", "Does not write: exits with code 1 if the README needs to change"),
    ("banner.about.hero", "wide strip for the top of the README, with the dog, the ratings and the totals (1200×300)"),
    ("banner.about.summary", "summary card: the four ratings, vulnerabilities, libraries and code (880×270)"),
    ("banner.about.grade", "compact badge with the overall grade, the worst of the four ratings (A to E)"),
    ("banner.about.ratings", "compact badge with the four ratings: suspicion, security, reliability and maintainability"),
    ("banner.about.vulns", "compact badge with the known vulnerabilities of the libraries, by severity"),
    ("banner.about.libs", "libraries card: total, vulnerable, no known flaw and not checked (432×244)"),
    ("banner.about.code", "code analysis card: findings by severity, ratings, lines and duplication (432×244)"),
    ("banner.alt.hero", "Molosk: project overview"),
    ("banner.alt.summary", "Molosk: scan summary"),
    ("banner.alt.grade", "Molosk: overall grade"),
    ("banner.alt.ratings", "Molosk: ratings from A to E"),
    ("banner.alt.vulns", "Molosk: library vulnerabilities"),
    ("banner.alt.libs", "Molosk: libraries"),
    ("banner.alt.code", "Molosk: code analysis"),
    ("banner.err.model", "unknown banner model: {value}. Models: {models}, or all"),
    ("banner.err.none", "no banner model given. Models: {models}, or all"),
    ("banner.err.theme", "unknown banner theme: {value}. Use dark, light or both"),
    ("banner.err.schema", "the file is not a {schema} report. Create it with `molosk scan --format json`"),
    ("banner.err.from", "give the report with --from (written by `molosk scan --format json`), or use --list"),
    ("banner.err.json", "{path} is not valid JSON: {err}"),
    ("banner.written", "{n} banner(s) in {dir} ({changed} changed)"),
    ("banner.summary_written", "Markdown summary written to {path}"),
    ("banner.site", "the README banners come from this report, which anyone with the address can open. To keep everything local, use --banner-local"),
    ("banner.site_off", "the public report of this project was turned off in the dashboard, so the banners were written as files. To use the ones from the site, turn it on there"),
    ("banner.site_unsupported", "this dashboard does not serve the README banners yet, so they were written as files"),
    ("banner.site_failed", "the public report for the README banners could not be opened: {err}"),
    ("banner.grade.label", "overall grade"),
    ("banner.grade.a", "excellent"),
    ("banner.grade.b", "good"),
    ("banner.grade.c", "needs attention"),
    ("banner.grade.d", "poor"),
    ("banner.grade.e", "critical"),
    ("banner.vuln.critical", "critical"),
    ("banner.vuln.high", "high"),
    ("banner.vuln.moderate", "moderate"),
    ("banner.vuln.low", "low"),
    ("banner.vulns.label", "Vulnerabilities"),
    ("banner.vulns.unchecked", "not checked"),
    ("banner.vulns.none", "none known"),
    ("banner.version", "scanner v{version}"),
    ("banner.summary.eyebrow", "Molosk Scanner report"),
    ("banner.findings.one", "{n} finding"),
    ("banner.findings.other", "{n} findings"),
    ("banner.code.title", "Code analysis"),
    ("banner.code.skipped", "code not analyzed"),
    ("banner.code.inlines", "findings in {lines} lines"),
    ("banner.code.finding", "finding in the code"),
    ("banner.code.findings", "findings in the code"),
    ("banner.code.foot", "{lines} lines of code · {duplication}% duplication"),
    ("banner.libs.title", "Libraries"),
    ("banner.libs.split", "direct: {direct} · transitive: {transitive}"),
    ("banner.libs.skipped", "libraries not analyzed"),
    ("banner.libs.total", "libraries in the project"),
    ("banner.libs.affected", "vulnerable"),
    ("banner.libs.clean", "no known flaw"),
    ("banner.libs.unchecked", "not checked"),
    ("banner.libs.private.one", "{n} private"),
    ("banner.libs.private.other", "{n} private"),
    ("banner.short.suspicion", "Suspicion"),
    ("banner.short.security", "Security"),
    ("banner.short.reliability", "Reliab."),
    ("banner.short.maintainability", "Maint."),
    ("banner.hero.eyebrow", "Guarded by Molosk"),
    ("banner.hero.line", "Code and libraries scanned by Molosk Scanner, the watchdog for your code."),
    ("banner.hero.vuln.one", "{n} known vulnerability"),
    ("banner.hero.vuln.other", "{n} known vulnerabilities"),
    ("banner.hero.lib.one", "{n} library"),
    ("banner.hero.lib.other", "{n} libraries"),
    ("banner.hero.finding.one", "{n} finding in the code"),
    ("banner.hero.finding.other", "{n} findings in the code"),
    ("banner.md.title", "Molosk · {project}"),
    ("banner.md.rating", "Rating"),
    ("banner.md.grade", "Grade"),
    ("banner.md.findings", "Findings"),
    ("banner.md.code", "{findings} findings in {lines} lines · {duplication}% duplication"),
    ("banner.md.vulns", "{total} known, in {libs} libraries"),
    ("banner.md.foot", "Generated by Molosk Scanner in this run. The source code was not sent anywhere."),
    ("banner.md.coverage_label", "Test coverage"),
    ("banner.md.coverage", "{lines}% of lines"),
    ("banner.md.coverage_branches", "{lines}% of lines, {branches}% of branches"),
    ("banner.md.baseline_label", "Compared with the baseline"),
    ("banner.md.baseline", "{new} new, {known} already known, {fixed} no longer found"),
    ("banner.md.gate_failed", "Quality gate: failed"),
    ("readme.note", "Block generated by Molosk Scanner (molosk readme). Do not edit by hand: it is rewritten on every run."),
    ("readme.err.outside", "the banner folder ({dir}) must be inside the project, so the README can point to it"),
    ("readme.err.markers", "the Molosk markers in the README are incomplete or repeated. Keep a single pair: <!-- molosk:start --> and <!-- molosk:end -->"),
    ("readme.err.link", "invalid address in --link: {value}. Use http:// or https://"),
    ("readme.err.missing", "model {model} has no banner in {dir}. Create it with `molosk scan --banner {model}`"),
    ("readme.err.empty", "no banner in {dir}. Create them with `molosk scan --banner all`"),
    ("readme.unchanged", "{path}: banners already up to date, nothing to write"),
    ("readme.kept", "{path}: no news from the dashboard in this folder, so the banners of the site already there were kept (use --local to show the files instead)"),
    ("readme.outdated", "{path}: the README banners are out of date"),
    ("readme.updated", "{path}: Molosk block updated ({n} banner(s))"),
    ("banner.vuln.critical.one", "critical"),
    ("banner.vuln.high.one", "high"),
    ("banner.vuln.moderate.one", "moderate"),
    ("banner.vuln.low.one", "low"),
];
