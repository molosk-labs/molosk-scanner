[← README](../README.md)

# Report formats

## `text`

The terminal report, in the chosen [language](cli.md#languages): ratings from A to E, metrics, findings grouped by type with `file:line`, the dependency table, and the verdict. Colored when the output is a terminal.

## `json`

Schema `molosk.report/1`. It is stable: new fields may appear, existing ones do not change name or type.

| Field | Content |
| --- | --- |
| `schema` | `"molosk.report/1"` |
| `project` | `{ name, repoUrl, branch, commit }` (the last three come from the `.git` folder, when present) |
| `root` | Scanned folder |
| `scanner` | `{ version, os, arch }` |
| `scannedAt`, `durationMs` | UTC date (ISO 8601) and duration |
| `codeAnalyzed`, `depsAnalyzed` | `false` with `--no-code` / `--no-deps` |
| `ratings` | `{ suspicion, security, reliability, maintainability }`, each from `"A"` to `"E"` |
| `metrics` | `files`, `lines`, `codeLines`, `functions`, `complexity`, `complexityPerFunction`, `duplication` (0 to 100), `languages`, `filesSeen`, `minified`, `binaries`, `skipped`, `debtMinutes`, `debtRatio`, `defectDensity` (bugs and vulnerabilities per 1,000 lines of code) |
| `counts` | `{ byType: { bug, vuln, hotspot, smell, suspeita }, bySeverity: { blocker, critical, major, minor, info } }` |
| `rules` | `[ { id, type, severity, count, files } ]`: occurrences and affected files per rule |
| `findings` | `[ { rule, type, severity, title, group, file, line, snippet, detail?, install?, test?, new? } ]`; `new` exists with `--baseline` |
| `capabilities` | What the code is able to do (network, system commands...) |
| `installFiles` | Files that run at install or build time |
| `verdict`, `note` | Text summary |
| `manifests` | `[ { path, count, lock, error } ]`: dependency files read |
| `dependencies` | `[ { eco, name, version, declared, scope, direct, manifest, locked, local, private, checked, license?, malicious?, vulns } ]` |
| `dependencies[].vulns` | `[ { id, cve, summary, severity, cvss, fixed, url } ]`; `severity` is `CRITICAL`, `HIGH`, `MODERATE`, `LOW`, or `UNKNOWN` |
| `vulnerabilities` | `{ checked, reason, source, queried, total, depsAffected, bySeverity, truncated, malicious }` |
| `gate` | `{ failed, reasons }`: result of the [quality gate](configuration.md#quality-gate), with one reason per condition that failed |
| `suppressed` | `[ { rule, file, line, by, reason? } ]`: findings left out by a comment in the code or by `molosk.toml`. Only when there are any |
| `customization` | `{ disabled, enabled, custom, suppressedByComment, suppressedByConfig, expired? }`: what the project changed in the rules. Only when it changed something |
| `coverage` | `{ format, sources, linesTotal, linesCovered, lineRate, branchesTotal, branchesCovered, branchRate, files, leastCovered }`. Only when a coverage report was read |
| `licenses` | `{ known, unknown, byLicense, denied, notAllowed }`. Only when a lock file states licenses or `[licenses]` is configured |
| `baseline` | `{ file, newFindings, known, fixed }`. Only with `--baseline` |

`snippet` exists only in local reports. For the secret rules (V001 and V002) the value is replaced with `…[hidden]` (`…[oculto]` in pt-BR) even in the local report.

Free-text fields follow the output language: `findings[].title`, `findings[].group`, `findings[].detail`, `findings[].snippet` for whole-file rules, `capabilities`, `verdict`, `note`, `manifests[].error`, `vulnerabilities.reason`, `gate.reasons`, and the notices inside `dependencies[].declared`. Everything else is the same in every language: to integrate with another tool, use those fields, not the text. The same holds for `molosk rules --format json`: `id`, `type`, `sev`, `langs`, and `scope` are fixed; `label`, `plural`, `about`, `group`, `title`, `why`, and `fix` follow the language.

## `sarif`

SARIF 2.1.0, for GitHub code scanning and other tools. Each finding becomes a result with rule, level (`error` for blocker and critical, `warning` for major, `note` for minor and info), file, and line. Known dependency vulnerabilities are reported as rule `D001`, pointing at the dependency file. SARIF carries no code snippets. Each rule lists the standards it maps to in `properties.tags`, with a CWE written as `external/cwe/cwe-89`, which is how GitHub code scanning reads it, and security rules carry a `security-severity`. Messages, descriptions, and rule `tags` follow the language; `ruleId`, `level`, `partialFingerprints`, and the `molosk/type` and `molosk/severity` properties do not.

## `html`

A single file with no external resources, with the same content as the text report and a filter by finding type. Each problem has its own card, the most serious first: why it matters, how to fix it, and every place where it is, with the line highlighted among the ones around it. Values that look like secrets are hidden here too.
