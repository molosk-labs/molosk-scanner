<div align="center">
  <img src="docs/assets/logo.svg" alt="Molosk Scanner logo" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>The watchdog for your libraries</strong></p>
  <p>Local analysis of code quality, suspicious behavior, forgotten secrets, and dependencies. Your source code never leaves the machine.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Build and release" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <img alt="Rust" src="https://img.shields.io/badge/Rust-1.85%2B-B7410E?logo=rust&logoColor=white">
    <img alt="Platforms" src="https://img.shields.io/badge/Binaries-Linux_x86__64_%7C_Linux_ARM64_%7C_Windows_x86__64-0F172A">
    <img alt="Docker" src="https://img.shields.io/badge/Docker-linux%2Famd64_%7C_linux%2Farm64-2496ED?logo=docker&logoColor=white">
    <img alt="Rules" src="https://img.shields.io/badge/Rules-84-5ED6FF">
    <img alt="Output" src="https://img.shields.io/badge/Output-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED">
    <img alt="Languages" src="https://img.shields.io/badge/CLI_language-en_%7C_pt--BR_%7C_es-2E9E5B">
  </p>

  <p><strong>English</strong> · <a href="README.pt-BR.md">Português (Brasil)</a></p>
</div>

## Molosk Scanner in action

One command scans a folder and prints the ratings, the findings with `file:line`, the dependencies with their known vulnerabilities, and a verdict.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Real output of molosk scan on the sample project in tests/fixtures/node-suspeito" width="90%" />
</p>

<sub>Real output of scanner v0.2.1 on the sample project in <a href="tests/fixtures/node-suspeito"><code>tests/fixtures/node-suspeito</code></a>, a deliberately flawed and harmless npm package. Rendered from the terminal capture by <a href="tools/term-svg.mjs"><code>tools/term-svg.mjs</code></a>; some findings are omitted where marked.</sub>

## Know what your code and its libraries really do

`molosk` is a single command-line binary, written in Rust, that analyzes a project **on your machine**. It plays the role of the SonarQube and Qodana scanners, with one more rule type: **suspicion**, the techniques used to hide malicious code inside packages.

The scanner **never uploads source code**. Two things do leave the machine, and both can be turned off: the ecosystem, name, and version of each dependency go to [OSV](https://osv.dev) for the vulnerability lookup (not with `--offline`, and never for libraries you mark as private), and, only if you ask for it with `--upload`, the scan results go to your Molosk dashboard: metrics and counts, the project name, the repository address, branch and commit, and the dependency list with the path of the file that declares each one. The exact list is in the [security model](#security-model).

### Key features

- **Suspicious-behavior rules** — 43 rules for obfuscation, dynamic execution, run-time downloads, hidden addresses, secret harvesting, install hooks, persistence, evasion, sabotage, and mining.
- **Code quality rules** — vulnerabilities, security hotspots, bugs, and code smells, in the SonarQube and Qodana vocabulary. 84 rules in total.
- **Four ratings from A to E** — suspicion, security, reliability, and maintainability.
- **Dependencies from 8 ecosystems** — npm, PyPI, crates.io, NuGet, Packagist, Go, Maven, and RubyGems, with known vulnerabilities looked up on [OSV](https://osv.dev).
- **Private libraries stay private** — dependencies matching your `private` patterns are never looked up outside the machine.
- **Quality gates for CI** — `--fail-on` and `--fail-on-rating` turn the result into an exit code.
- **Four report formats** — terminal text, JSON (`molosk.report/1`), SARIF 2.1.0, and a single-file HTML report.
- **README banners** — self-contained SVG banners with the result, kept up to date in your README by `molosk readme`.
- **Offline mode** — `--offline` makes no network calls at all.
- **Three languages** — English by default, Brazilian Portuguese, and Spanish.
- **One static binary** — no runtime, no OpenSSL, no C compiler needed to build.

## How it works

```mermaid
flowchart LR
    A[Project folder] --> B[molosk scan]
    B --> C[Code rules<br/>84 rules, line and file level]
    B --> D[Dependency files<br/>8 ecosystems]
    D -. ecosystem, name, version only .-> E[(OSV)]
    C --> F[Ratings A to E<br/>and findings]
    D --> F
    E -. known vulnerabilities .-> F
    F --> G[text · JSON · SARIF · HTML]
    F --> H[SVG banners<br/>and README block]
    F --> I{Quality gate}
    I --> J[Exit code for CI]
    F -. only with --upload:<br/>metrics, project and git data,<br/>dependency list .-> K[Molosk dashboard]
```

A scan has four steps:

1. **Walk** the folder, respecting `.gitignore`, the built-in skip list, and your `exclude` patterns.
2. **Analyze the code** with the scanner's own rule engine: line rules, whole-file rules, and combined rules that look at several signals in one file.
3. **Read the dependency files** and, unless `--offline` is set, ask OSV for the known vulnerabilities of each pinned version.
4. **Report**: ratings, metrics, findings, dependencies, and a verdict, in the format you choose. The quality gate decides the exit code.

Solid arrows stay on the machine. Dotted arrows are the only network calls, and what travels on each one is listed in the [security model](#security-model).

## Example use cases

| Use case | What Molosk Scanner provides |
| --- | --- |
| Reviewing a third-party package before adopting it | Suspicion rules for install hooks, obfuscation, hidden addresses, and secret harvesting. |
| Pull request checks | Quality gates by severity or rating, a Markdown run summary, and SARIF for code scanning. |
| Dependency hygiene | Known vulnerabilities per dependency, with severity and the version that fixes each one. |
| Air-gapped or regulated environments | `--offline` analysis with no network calls and no source code leaving the machine. |
| Project status at a glance | SVG banners with ratings and totals, updated in the README by the pipeline. |
| Team dashboards | Optional upload of the results (metrics, project and git data, dependency list) to a Molosk dashboard, never the code. |

## Quick start with Docker

### Prerequisites

- Docker Desktop or Docker Engine with Docker Compose
- Git
- Nothing else: the image is public at `ghcr.io/molosk-labs/molosk-scanner`, no sign-in required.

No ports are opened: the scanner is a one-shot command, not a service.

### Windows PowerShell

```powershell
git clone https://github.com/molosk-labs/molosk-scanner.git
Set-Location molosk-scanner

$env:MOLOSK_SCAN_PATH = 'C:\path\to\your\project'

docker compose -f compose.yaml -f compose.ghcr.yaml config
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

### Linux and macOS

```bash
git clone https://github.com/molosk-labs/molosk-scanner.git
cd molosk-scanner

export MOLOSK_SCAN_PATH=/path/to/your/project

docker compose -f compose.yaml -f compose.ghcr.yaml config
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

This pulls the prebuilt image, published for `linux/amd64` and `linux/arm64`, and scans the folder in `MOLOSK_SCAN_PATH`. Without that variable, it scans the checkout itself.

To pin a released version, set `MOLOSK_IMAGE_TAG` before running Compose. `MOLOSK_IMAGE` changes the image repository:

```powershell
$env:MOLOSK_IMAGE_TAG = '0.2.1'
docker compose -f compose.yaml -f compose.ghcr.yaml pull
docker compose -f compose.yaml -f compose.ghcr.yaml run --rm scanner
```

To build the image from the checked-out source instead, use:

```bash
docker compose build
docker compose run --rm scanner
```

Anything after the service name replaces the default `scan .` command:

```bash
docker compose run --rm scanner scan . --offline --fail-on critical
docker compose run --rm scanner rules
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOLOSK_SCAN_PATH` | `.` | Host folder mounted at `/src` and scanned. |
| `MOLOSK_MOUNT_MODE` | `ro` | Set to `rw` to let the scanner write reports, banners, or the README block into the folder. |
| `MOLOSK_USER` | `10001:10001` | User the container runs as. With `rw` on Linux, use your own `uid:gid`. |
| `MOLOSK_IMAGE`, `MOLOSK_IMAGE_TAG` | `ghcr.io/molosk-labs/molosk-scanner`, `latest` | Published image used with `compose.ghcr.yaml`. |
| `MOLOSK_LOCAL_IMAGE`, `MOLOSK_VERSION` | `molosk-scanner`, `dev` | Name and tag of the locally built image. `MOLOSK_VERSION` is also written into the binary. |
| `MOLOSK_LANG` | system language, then `en` | Output language: `en`, `pt-BR`, or `es`. |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | unset | Dashboard address and token. Only used with `--upload`. |

The container runs as a non-root user, with a read-only root filesystem, no added capabilities, and the scanned folder mounted read-only unless you change it.

> [!NOTE]
> Inside the container the scanned folder is always `/src`, so the default project name is `src`. Set the name with `--project my-app` or with `project = "my-app"` in `molosk.toml`.

### Without Compose

```bash
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner:0.2.1 scan . --project my-app
```

- To let the scanner write into the mounted folder on Linux, add `--user "$(id -u):$(id -g)"`.
- To upload metrics to the dashboard, add `-e MOLOSK_SERVER -e MOLOSK_TOKEN` and `--upload`. With no value on the command line, Docker passes the variables from your environment.

### Install without Docker

Linux (x86_64 and ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Both scripts ([`install.sh`](install.sh) and [`install.ps1`](install.ps1)) read `manifest.json` from the download address, download the archive for the platform, **check its SHA-256**, and only then install. Neither asks for `sudo` or administrator rights. If the hash does not match, or no binary has been published for the platform, the script stops with a message and installs nothing. The download only travels over `https://`, redirects included: a redirect to anything else is refused, and so is a download address that is not `https://` (plain `http://` is accepted only for `localhost`, which is how the installers are tested). `install.sh` is a single function called on its last line, so a download of the script that is cut short runs nothing.

| Platform | Prebuilt binary |
| --- | --- |
| Linux x86_64 | Yes, static (musl) |
| Linux ARM64 | Yes, static (musl) |
| Windows x86_64 | Yes |
| macOS (Intel and Apple Silicon) | Not published yet. Use Docker or build from source. |

| | `install.sh` | `install.ps1` |
| --- | --- | --- |
| Default destination | `/usr/local/bin` when it is writable (container, CI as root); otherwise `~/.local/bin` | `%LOCALAPPDATA%\Molosk\bin` |
| Change the destination | `MOLOSK_INSTALL_DIR` | `-InstallDir` or `MOLOSK_INSTALL_DIR` |
| PATH | Left untouched; warns when the folder is not on the PATH | Adds the folder to the user PATH (`-NoPath` or `MOLOSK_NO_PATH=1` to leave it untouched) |
| Change the source (`https://`) | `MOLOSK_DOWNLOAD_URL` | `-DownloadUrl` or `MOLOSK_DOWNLOAD_URL` |
| Message language | `MOLOSK_LANG`, then the system locale, then English | `MOLOSK_LANG`, then the Windows display language, then English |
| Requires | `curl` or `wget`; `sha256sum`, `shasum`, or `openssl`; `tar` | Windows PowerShell 5.1 or PowerShell 7 |

### Build from source

Stable Rust 1.85 or newer is all you need. No OpenSSL and no C compiler.

```sh
git clone https://github.com/molosk-labs/molosk-scanner.git
cd molosk-scanner
cargo build --release
# the binary is target/release/molosk (molosk.exe on Windows)
```

For a static Linux binary:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Network calls use `rustls`, with a cryptography provider chosen at build time:

| Feature | What it is | When to use it |
| --- | --- | --- |
| `tls-rustcrypto` (default) | Pure Rust (RustCrypto). Builds for any target without a C compiler. | Simple builds and cross-compilation. |
| `tls-ring` | The `ring` provider, the most widely used and audited in the ecosystem. Needs a C compiler. | When company policy requires an audited provider. |

```sh
cargo build --release --no-default-features --features tls-ring
```

The RustCrypto provider for `rustls` has not been independently audited yet. The network is only used to query OSV and, with `--upload`, to talk to your dashboard. With `--offline` no network code runs.

## Command reference

```sh
molosk scan                      # scans the current folder
molosk scan path/to/project      # scans another folder
molosk scan --offline            # no network calls at all
molosk scan --format html -o report.html
molosk scan --fail-on critical   # for CI: exit code 1 on a critical finding or worse
```

### Commands

| Command | Purpose |
| --- | --- |
| `molosk scan [PATH]` | Scan a folder: code, suspicious behavior, and dependencies. |
| `molosk rules` | List the 84 rules with type, severity, and explanation. `--format json` prints the same catalog as JSON. |
| `molosk init [PATH]` | Create a commented `molosk.toml`. `--force` overwrites an existing one. |
| `molosk login --server URL` | Ask for the token without echo (or read it from the standard input or from `MOLOSK_TOKEN`), validate it, and store dashboard access in the user's configuration folder. `--token TOKEN` still works, with a warning: an argument stays in the shell history and shows in the process list. |
| `molosk logout` | Remove the stored access. |
| `molosk banner --from report.json` | Write the SVG banners from a JSON scan report, without scanning again. |
| `molosk readme [PATH]` | Add or update the banners in the README, between the Molosk markers. |
| `molosk version` | Show the version, system, and architecture. |

### `scan` options

| Option | What it does |
| --- | --- |
| `--format text\|json\|sarif\|html` | Report format. Default: `text`. |
| `-o, --output FILE` | Write the report to the file instead of printing it. |
| `--fail-on SEVERITY` | Fail when there is a finding with this severity or worse: `blocker`, `critical`, `major`, `minor`. |
| `--fail-on-rating RATING` | Fail when any of the four ratings is this or worse: `A` to `E`. For example, `D` fails on D or E. |
| `--offline` | Make no network calls: no vulnerability lookup (which sends dependency names and versions to OSV) and no upload. Cannot be combined with `--upload`. |
| `--upload` | Send the results to the Molosk dashboard: metrics, project name, repository address, branch, commit, and the dependency list with the path of each manifest. Never the code. |
| `--with-locations` | With `--upload`: include rule, file, and line of each finding. Never the snippet. |
| `--server URL` | Dashboard address. Also: `MOLOSK_SERVER`, `molosk login`; default `https://app.molosk.com`. The project's `molosk.toml` cannot choose it (see [Dashboard access](#dashboard-access)). |
| `--token TOKEN` | Scanner token. Also: `MOLOSK_TOKEN`, `molosk login`. |
| `--project NAME` | Project name. Default: `molosk.toml` or the folder name. |
| `--exclude GLOB` | Leave files out of the scan, `.gitignore` style. Repeatable. |
| `--no-deps` | Do not read dependency files. |
| `--no-code` | Do not analyze the code, only the dependencies. |
| `--no-color` | Turn off colors in the text report. The `NO_COLOR` variable does the same. |
| `--banner MODELS` | Write SVG banners of the result: comma-separated models, or `all`. See [README banners](#readme-banners). |
| `--banner-dir DIR` | Banner folder. Default: `.molosk/banners` inside the scanned folder. |
| `--banner-theme THEME` | `dark` (default), `light`, or `both`. |
| `--banner-no-date` | Leave the scan date out of the banners. |
| `--summary FILE` | Write the Markdown summary, for the pipeline run summary. |
| `--lang LANGUAGE` | Output language: `en`, `pt-BR`, or `es`. Works on every command. See [Languages](#languages). |

### Languages

Output comes in English (`en`), Brazilian Portuguese (`pt-BR`), or Spanish (`es`). The language is chosen in this order:

1. the `--lang` option, on any command: `molosk scan --lang pt-BR`, `molosk --lang es rules`;
2. the `MOLOSK_LANG` environment variable;
3. the `lang` key in `molosk.toml` (for `scan`, the one in the scanned folder; for other commands, the one in the current folder);
4. the system language: `LC_ALL`, `LC_MESSAGES`, and `LANG`; on Windows, without those variables, the user's display language;
5. English.

Regional variants are accepted and map to the matching language: `pt`, `pt_BR`, `en-US`, `es-ES`, `es_MX.UTF-8`. An unknown language in `--lang`, `MOLOSK_LANG`, or `molosk.toml` is a usage error (exit code 2). A system language with no translation (`fr_FR`, `C`) falls back to English, with no error.

In CI, pin the language (`MOLOSK_LANG=en` or `--lang`) when a step reads the text of the output. Otherwise the machine's language applies.

> [!IMPORTANT]
> Up to v0.2.1 the final fallback was `pt-BR`. To keep Portuguese output where no language is configured and the system is not in Portuguese, set `MOLOSK_LANG=pt-BR` or `lang = "pt-BR"` in `molosk.toml`.

What changes with the language: the help, the progress, error and warning messages, the `text` and `html` reports (including the page's `lang` attribute), the SARIF texts (`message.text`, rule descriptions and `tags`), `molosk rules`, the template created by `molosk init`, the banner texts, and the labels of types, severities, and ratings. Numbers follow the language (`1,234.5` in en; `1.234,5` in pt-BR and es).

What does **not** change: exit codes, rule ids, field names and enumerated values (`suspeita`, `vuln`, `blocker`, `CRITICAL`, `prod`...), the `molosk.report/1` schema, and the `molosk.scan/1` upload, which is identical in every language.

A few texts produced by the argument parser (clap) stay in English in every language: invalid-argument errors, the `[OPTIONS]`/`<COMMAND>` markers of the usage line, and the `[default: ...]`, `[possible values: ...]`, and `[env: ...]` suffixes of the help. Messages that come from outside (operating system errors, dashboard responses, OSV vulnerability summaries) are shown as received.

### Which files are scanned

- The project's `.gitignore` is respected.
- These folders are never scanned: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `out`, `.venv`, `venv`, `__pycache__`, `coverage`, `.next`, `.nuxt`, `.gradle`, `.idea`, `.vs`, and other cache folders. `bin/`, `obj/`, and `packages/` are skipped when there is a .NET project next to them.
- Languages analyzed: JavaScript and TypeScript, Python, Rust, C#, shell, batch, PowerShell, and MSBuild files (`.targets`, `.props`), plus the install hooks in `package.json`.
- Code files larger than 3 MB are left out and counted as skipped.
- Prebuilt executables and native libraries inside the project raise rule S068.
- In test, example, documentation, CI, and script folders (`tests/`, `examples/`, `docs/`, `scripts/`, `.github/`...), suspicions weigh one level less, and bugs, hotspots, and code smells are not evaluated.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan completed. Quality gates passed or not configured. |
| 1 | Quality gate failed (`--fail-on`, `--fail-on-rating`, or `[gate]` in `molosk.toml`). For `molosk readme --check`: the README needs to change. |
| 2 | Usage or configuration error: invalid argument, invalid `molosk.toml`, unknown language, `--upload` without server or token. |
| 3 | Scan failure: folder not found, error writing the report. |
| 4 | Upload to the dashboard or token validation failed. The local report is still produced. |

When the gate fails and the upload also fails, the code is 1. A failed OSV lookup does not change the exit code: the report says the vulnerabilities were not looked up.

## Output formats

### `text`

The terminal report, in the chosen [language](#languages): ratings from A to E, metrics, findings grouped by type with `file:line`, the dependency table, and the verdict. Colored when the output is a terminal.

### `json`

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
| `metrics` | `files`, `lines`, `codeLines`, `functions`, `complexity`, `complexityPerFunction`, `duplication` (0 to 100), `languages`, `filesSeen`, `minified`, `binaries`, `skipped`, `debtMinutes`, `debtRatio` |
| `counts` | `{ byType: { bug, vuln, hotspot, smell, suspeita }, bySeverity: { blocker, critical, major, minor, info } }` |
| `rules` | `[ { id, type, severity, count, files } ]`: occurrences and affected files per rule |
| `findings` | `[ { rule, type, severity, title, group, file, line, snippet, detail?, install?, test? } ]` |
| `capabilities` | What the code is able to do (network, system commands...) |
| `installFiles` | Files that run at install or build time |
| `verdict`, `note` | Text summary |
| `manifests` | `[ { path, count, lock, error } ]`: dependency files read |
| `dependencies` | `[ { eco, name, version, declared, scope, direct, manifest, locked, local, private, checked, vulns } ]` |
| `dependencies[].vulns` | `[ { id, cve, summary, severity, cvss, fixed, url } ]`; `severity` is `CRITICAL`, `HIGH`, `MODERATE`, `LOW`, or `UNKNOWN` |
| `vulnerabilities` | `{ checked, reason, source, queried, total, depsAffected, bySeverity, truncated }` |
| `gate` | `{ failed, reasons }`: result of `--fail-on` and `--fail-on-rating` |

`snippet` exists only in local reports. For the secret rules (V001 and V002) the value is replaced with `…[hidden]` (`…[oculto]` in pt-BR) even in the local report.

Free-text fields follow the output language: `findings[].title`, `findings[].group`, `findings[].detail`, `findings[].snippet` for whole-file rules, `capabilities`, `verdict`, `note`, `manifests[].error`, `vulnerabilities.reason`, `gate.reasons`, and the notices inside `dependencies[].declared`. Everything else is the same in every language: to integrate with another tool, use those fields, not the text. The same holds for `molosk rules --format json`: `id`, `type`, `sev`, `langs`, and `scope` are fixed; `label`, `plural`, `about`, `group`, `title`, and `why` follow the language.

### `sarif`

SARIF 2.1.0, for GitHub code scanning and other tools. Each finding becomes a result with rule, level (`error` for blocker and critical, `warning` for major, `note` for minor and info), file, and line. Known dependency vulnerabilities are reported as rule `D001`, pointing at the dependency file. SARIF carries no code snippets. Messages, descriptions, and rule `tags` follow the language; `ruleId`, `level`, `partialFingerprints`, and the `molosk/type` and `molosk/severity` properties do not.

### `html`

A single file with no external resources, with the same content as the text report and a filter by finding type.

## README banners

The scanner draws SVG banners with the scan result and keeps a block with them in the project's README. Everything happens **on the machine or runner where the scan ran**. The banners carry only aggregate numbers, the project name, the date, and the scanner version. No file name, library name, or code snippet goes into them.

```sh
molosk scan --banner summary,vulns     # writes .molosk/banners/molosk-summary.svg and molosk-vulns.svg
molosk readme                          # creates or updates the block in README.md
```

The examples below were drawn by scanner v0.2.1 for the sample project in [`tests/fixtures/node-suspeito`](tests/fixtures/node-suspeito), with `--banner all --banner-theme both`. They follow your GitHub theme.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-hero-light.svg">
    <img src="docs/assets/banners/molosk-hero.svg" alt="hero banner: project name, the four ratings and the totals" width="100%">
  </picture>
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="summary banner: ratings, vulnerabilities, libraries and code findings" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="grade badge"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-ratings-light.svg"><img src="docs/assets/banners/molosk-ratings.svg" alt="ratings badge"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="vulnerabilities badge"></picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-libs-light.svg"><img src="docs/assets/banners/molosk-libs.svg" alt="libraries card" width="40%"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-code-light.svg"><img src="docs/assets/banners/molosk-code.svg" alt="code analysis card" width="40%"></picture>
</p>

### Models

The names are stable: they are used on the command line and in the file name, `molosk-<model>.svg`. `molosk banner --list` prints the list.

| Model | What it shows | Size |
| --- | --- | --- |
| `hero` | Wide strip for the top of the README: the dog, the project name, the four ratings, and the totals of vulnerabilities, libraries, and findings. | 1200×300 |
| `summary` | Summary card: the four ratings with the findings of each, vulnerabilities by severity, libraries (direct and transitive), and code findings. | 880×270 |
| `grade` | Compact badge with the overall grade, which is the worst of the four ratings (A to E). | height 34 |
| `ratings` | Compact badge with the four ratings: suspicion, security, reliability, and maintainability. | height 34 |
| `vulns` | Compact badge with the known vulnerabilities of the libraries: critical, high, moderate, and low. | height 34 |
| `libs` | Libraries card: total, vulnerable, no known flaw, not checked, direct, transitive, and private. | 432×244 |
| `code` | Code analysis card: findings by severity, the four ratings, lines of code, and duplication. | 432×244 |

- Only what the scanner measures is shown. The 0 to 100 reputation score is computed by the Molosk platform after an upload and does **not** appear in the banners.
- Without an OSV lookup (`--offline`), vulnerabilities appear as "not checked", never as zero. With `--no-code` or `--no-deps`, the part that was not analyzed is shown as not analyzed.
- **Theme.** `--banner-theme dark` (default) writes `molosk-<model>.svg`; `light` writes `molosk-<model>-light.svg`; `both` writes both, and the README block uses `<picture>` so GitHub shows the one matching the reader's theme.
- **Language.** The texts follow `--lang`.
- **Files.** Self-contained SVG: no external font, no script, no external CSS, no `foreignObject`. It renders as an image on GitHub and Azure Repos. A file with unchanged content is not rewritten.
- **Date.** The scan date (day, in UTC) appears on `hero` and `summary`. With it, the file changes once a day even when the result is the same; `--banner-no-date` removes the date, so the same result always produces the same file.

`molosk banner --from molosk.json` draws the same banners from a saved `molosk scan --format json` report, without scanning again (`--model`, `--dir`, `--theme`, `--no-date`, `--summary`).

### The README block

`molosk readme [PATH]` writes the banners between two markers:

```html
<!-- molosk:start -->
<!-- Block generated by Molosk Scanner (molosk readme). Do not edit by hand: it is rewritten on every run. -->
<p align="center"><img src=".molosk/banners/molosk-summary.svg" alt="Molosk: scan summary"></p>
<!-- molosk:end -->
```

- Without the markers, the block is created right after the README title, or at the top when there is no title. Without a README, one is created. To choose the place, put the two markers where you want them: from then on only what is between them changes.
- **The rest of the file is not touched**, and line endings (LF or CRLF) are preserved.
- **Idempotent:** when the block is already right, the file is not rewritten.
- Incomplete or repeated markers are an error (exit code 2); the scanner does not guess.

| Option | What it does |
| --- | --- |
| `--file FILE` | README to change, relative to the project folder. Default: `README.md`. |
| `--dir DIR` | Banner folder, relative to the project folder. Default: `.molosk/banners`. It must be inside the project. |
| `--model MODELS` | Which ones to show. Default: all the ones in the folder. |
| `--link URL` | Address opened when a banner is clicked, for example the project on the dashboard. |
| `--check` | Do not write: exit with code 1 when the README needs to change. |

Wide models (`hero`, `summary`) take one line each; badges sit side by side; cards (`libs`, `code`) go in two columns.

### Pipeline summary

`--summary FILE` writes a Markdown summary with ratings, findings by severity, libraries, and vulnerabilities. It is meant for the run summary: `$GITHUB_STEP_SUMMARY` on GitHub Actions and `##vso[task.uploadsummary]` on Azure Pipelines. The SVGs are not suited for that, because the run summary does not show images from the repository.

## CI examples

The Molosk dashboard builds these files from a form (platforms, upload, gates, banners, secret name) on its install page. The examples below run the scanner in English, the default; add `MOLOSK_LANG: pt-BR` or `es` to change it.

### GitHub Actions

```yaml
name: Molosk
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  molosk:
    runs-on: ubuntu-latest
    permissions:
      contents: write          # only to commit the banners and the README; without banners, use read
    steps:
      - uses: actions/checkout@v4
      - name: Install Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Scan
        run: molosk scan . --fail-on critical --banner summary,vulns --summary molosk-summary.md
      - name: Run summary
        if: ${{ !cancelled() }}
        run: cat molosk-summary.md >> "$GITHUB_STEP_SUMMARY"
      - name: Update the banners in the README
        # main branch only: never on a pull request (one from a fork has no write permission)
        if: ${{ !cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/main' }}
        run: |
          molosk readme .
          git add README.md .molosk/banners
          if git diff --cached --quiet; then echo "Banners unchanged."; exit 0; fi
          git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" commit -m "docs(readme): update Molosk banners [skip ci]"
          git push
      # optional: results on the Molosk dashboard (metrics, project and git data, dependency list; never the code)
      - name: Upload metrics to the dashboard
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

The banner commit carries `[skip ci]` and is made with the run's own token, which does not trigger another pipeline, so there is no loop. For SARIF in code scanning, add `--format sarif --output molosk.sarif`, the `security-events: write` permission, and the `github/codeql-action/upload-sarif@v3` step.

### Azure DevOps

```yaml
trigger:
  branches:
    include:
      - main

pr:
  branches:
    include:
      - main

pool:
  vmImage: ubuntu-latest

steps:
  - checkout: self

  - script: |
      curl -fsSL https://app.molosk.com/install.sh | MOLOSK_INSTALL_DIR="$(Agent.TempDirectory)/molosk" sh
      echo "##vso[task.prependpath]$(Agent.TempDirectory)/molosk"
    displayName: Install Molosk Scanner

  # MOLOSK_TOKEN is a secret pipeline variable; secrets are not available to pull requests from forks
  - script: molosk scan . --upload --fail-on critical --summary $(Agent.TempDirectory)/molosk-summary.md
    displayName: Scan and upload metrics
    condition: and(succeeded(), ne(variables['Build.Reason'], 'PullRequest'))
    env:
      MOLOSK_SERVER: https://app.molosk.com
      MOLOSK_TOKEN: $(MOLOSK_TOKEN)

  - script: molosk scan . --fail-on critical --summary $(Agent.TempDirectory)/molosk-summary.md
    displayName: Scan (pull request)
    condition: and(succeeded(), eq(variables['Build.Reason'], 'PullRequest'))

  - script: |
      if [ -f $(Agent.TempDirectory)/molosk-summary.md ]; then echo "##vso[task.uploadsummary]$(Agent.TempDirectory)/molosk-summary.md"; fi
    displayName: Run summary
    condition: succeededOrFailed()
```

### GitLab CI

```yaml
molosk:
  stage: test
  image: alpine:3
  before_script:
    - wget -qO- https://app.molosk.com/install.sh | sh
  script:
    - molosk scan --format html --output molosk.html --fail-on critical --fail-on-rating D
  after_script:
    - molosk scan --format json --output molosk.json || true
  artifacts:
    when: always
    paths: [molosk.html, molosk.json]
```

The Linux binary is static (musl): it runs on Alpine, Debian, Ubuntu, CentOS, and `scratch` images.

## Rules, severities, and ratings

`molosk rules` prints the full catalog. The types follow SonarQube and Qodana, plus Molosk's own type:

| Type | Equivalent to | What it is |
| --- | --- | --- |
| `suspeita` (43 rules) | Molosk's own | Suspicious behavior: techniques to hide or trigger malicious code, such as obfuscation, dynamic execution, run-time downloads, hidden addresses, secret harvesting, install hooks, persistence, evasion, sabotage, and mining. |
| `vuln` (7) | Vulnerability / Security | Code that can be exploited: hardcoded secrets, SQL and commands built by concatenation, TLS without validation, insecure deserialization. |
| `hotspot` (11) | Security Hotspot | Code that needs human review: unsanitized HTML, `http://`, weak cryptography, `unsafe`, XXE, ReDoS. |
| `bug` (10) | Bug / Probable bugs | Programming mistakes: comparison with NaN, assignment in a condition, swallowed errors, `unwrap` on I/O. |
| `smell` (13) | Code Smell | Maintenance: pending work, `var`, loose comparison, complexity, nesting, long files, duplication. |

The type id `suspeita` is a fixed machine value; its English label is "Suspicious behavior".

Severities: `blocker`, `critical`, `major`, `minor`, `info`.

Ratings from A to E:

- **Suspicion**, **Security**, and **Reliability**: the worst finding of type `suspeita`, `vuln`, and `bug`. A: none. B: minor. C: major. D: critical. E: blocker. Security hotspots do not affect the ratings.
- **Maintainability**: estimated time to fix the code smells divided by the cost of writing the code (30 s per line). A: up to 5%. B: up to 10%. C: up to 20%. D: up to 50%. E: above that.

Combined rules look at the whole file: S061 (install script with network, shell, or dynamic execution), S080 (reads secrets and accesses the network), S081 (large encoded block with `eval`), S052 (collects several kinds of machine data in a file with network access).

### Dependencies and vulnerabilities

| Stack | Files | Version resolved by a lock file |
| --- | --- | --- |
| npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` (includes transitive ones) |
| PyPI | `requirements*.txt`, `pyproject.toml` (PEP 621, groups, and Poetry) | no |
| crates.io | `Cargo.toml` | `Cargo.lock` (includes transitive ones) |
| NuGet | `.csproj`, `.fsproj`, `.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `packages.config` | no |
| Packagist | `composer.json` | no |
| Go | `go.mod` | `go.mod` itself pins the versions |
| Maven | `pom.xml` (with `${...}` properties) | no |
| RubyGems | `Gemfile` | no |

Without `--offline`, the scanner queries [OSV](https://osv.dev) and shows, per dependency, the vulnerabilities open in the version in use, with severity and the version that fixes each one. A lookup is only possible when the exact version is known, either declared as a fixed version or resolved by a lock file. The others appear as "version not pinned".

## Configuration

### `molosk.toml`

`molosk init` creates the commented file in the project. Fields:

```toml
server = "https://molosk.example.com"      # dashboard this project reports to: a check, not a destination (see below)
project = "my-project"                      # name on the dashboard; default: the folder name
lang = "en"                                 # output language: en, pt-BR or es; default: the system language

exclude = ["legacy/**", "**/*.generated.cs"]

# internal libraries: never looked up outside the machine. Accepts * and ?.
# optional stack prefix: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = ["@my-company/*", "nuget:MyCompany.*"]

[gate]
fail_on = "critical"       # blocker, critical, major or minor
fail_on_rating = "D"       # A to E
```

Command-line options take priority over the file. The file does not accept a token.

### Dashboard access

The token and the address it is sent to are chosen only by whoever runs the command. The scanned project may be somebody else's repository, so its `molosk.toml` **cannot redirect a token**:

| Token comes from | Address given by `--server` or `MOLOSK_SERVER` | No address given |
| --- | --- | --- |
| `--token` or `MOLOSK_TOKEN` | Sent to that address. | Sent to the address of `molosk login`, when there is one; otherwise to `https://app.molosk.com`. |
| `molosk login` (stored) | Sent only if it is the address of that login; otherwise refused. | Sent to the address of that login. |

- Precedence: flag, then environment variable, then what `molosk login` stored, then the default. `molosk.toml` is not in the list.
- The `server` key of `molosk.toml` is a check: when no address is given by flag or environment and the file names a different dashboard than the one above, the upload is **refused** (exit code 2) before anything is sent, with a message saying how to authorize it: `molosk login --server URL`, or `--server URL`/`MOLOSK_SERVER` together with a token for that server.
- `https://` only. `http://` is accepted just for the machine itself (`localhost`, `127.0.0.1`, `[::1]`), in `scan` and in `login`; addresses with a user (`user@host`), a query, or a fragment are refused.
- A request that carries the token never follows a redirect: the answer is reported as an error naming the new address.
- In CI, set both `MOLOSK_SERVER` and `MOLOSK_TOKEN`, as the generated workflows do.

`molosk login --server URL` asks for the token without echo. It also reads it from the standard input (`molosk login --server URL < token.txt`) or from `MOLOSK_TOKEN`. Avoid `--token`: the value stays in the shell history and shows in the process list.

`molosk login` validates the token at `GET /api/v1/whoami` and writes `config.toml` to:

- Linux: `$XDG_CONFIG_HOME/molosk` or `~/.config/molosk` (mode 600, also when the file already existed)
- macOS: `~/Library/Application Support/molosk` (mode 600)
- Windows: `%APPDATA%\molosk`

`MOLOSK_CONFIG_DIR` changes the folder. In CI, prefer the `MOLOSK_SERVER` and `MOLOSK_TOKEN` variables.

### Environment variables

| Variable | Use |
| --- | --- |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | Dashboard and token for `--upload` and `login`. |
| `MOLOSK_CONFIG_DIR` | User configuration folder. |
| `MOLOSK_LANG` | Output language: `en`, `pt-BR`, or `es`. Only `--lang` takes priority over it. |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | System language, used when there is no `--lang`, `MOLOSK_LANG`, or `lang` in `molosk.toml`. |
| `MOLOSK_OSV_URL` | Address of an OSV mirror (default `https://api.osv.dev`). |
| `NO_COLOR` | Turns colors off. `FORCE_COLOR` turns them on even outside a terminal. |
| `MOLOSK_TIMING` | With `1`, prints the time spent per rule at the end (diagnostics). |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy for network calls. |

### The download address

`MOLOSK_DOWNLOAD_URL` (default `https://app.molosk.com/download`) is a folder with `manifest.json` and the archives, published by the `molosk-web` project. Manifest format (`molosk.download/1`):

```json
{
  "schema": "molosk.download/1",
  "version": "0.2.1",
  "files": {
    "linux-x86_64": { "file": "molosk-v0.2.1-x86_64-unknown-linux-musl.tar.gz", "sha256": "…", "size": 3141592 },
    "windows-x86_64": { "file": "molosk-v0.2.1-x86_64-pc-windows-gnu.zip", "sha256": "…", "size": 2718281 }
  },
  "docker": { "image": "ghcr.io/molosk-labs/molosk-scanner", "tag": "0.2.1", "published": true }
}
```

Keys of `files`: `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`, `windows-x86_64`. A platform with no entry is a platform with no published binary. The `.tar.gz` and `.zip` archives hold a folder with `molosk` (or `molosk.exe`), the README, and the license. The sizes and hashes above are placeholders.

`install.ps1` is UTF-8 **without a BOM**: with a BOM, `irm | iex` cannot read the `param` block. Whoever serves the file must send `Content-Type: text/plain; charset=utf-8`. Run as a file saved on disk in Windows PowerShell 5.1, which reads BOM-less files as ANSI, it prints its messages in English instead of garbled accents.

## Architecture

| Component | Technology | Responsibility |
| --- | --- | --- |
| `src/main.rs` | Rust, clap | Command line, language selection, exit codes |
| `src/walk.rs`, `src/analyze.rs`, `src/engine.rs` | Rust, `ignore`, `regex`, `fancy-regex` | Folder walk, per-file analysis, duplication, combined rules, metrics, and ratings |
| `src/rules.rs`, `src/rules_data.rs` | Rust | Rule types, severities, ratings, and the generated rule catalog |
| `src/manifest.rs`, `src/osv.rs` | Rust, `ureq`, `rustls` | Dependency and lock files, vulnerability lookup |
| `src/report/` | Rust, `serde_json` | `text`, `json`, `sarif`, and `html` outputs |
| `src/banner.rs`, `src/readme.rs` | Rust | SVG banners, Markdown summary, and the README block |
| `src/upload.rs`, `src/config.rs` | Rust, `toml` | The `molosk.scan/1` payload, dashboard calls, `molosk.toml`, and user credentials |
| `src/i18n/` | Rust | Language selection, message tables, and rule catalog translations |
| `Dockerfile`, `compose.yaml` | Docker, Docker Compose | Multi-architecture image and one-shot scan of a mounted folder |

```text
molosk-scanner/
├── src/
│   ├── main.rs              # CLI, language selection, exit codes
│   ├── scan.rs              # one scan: walk, analyze, dependencies, report
│   ├── report/              # text, json, sarif, html
│   └── i18n/                # en, pt-BR, es
├── tests/
│   ├── cli.rs               # end-to-end tests that run the binary
│   └── fixtures/            # sample projects
├── tools/                   # rule catalog generator, terminal capture renderer
├── docs/assets/             # README images, generated by the scanner
├── install.sh, install.ps1  # one-line installers
├── Dockerfile
├── compose.yaml             # builds from the checkout
├── compose.ghcr.yaml        # uses the published image
├── Makefile
└── README.md
```

`src/rules_data.rs` is **generated** by `tools/gen-rules.mjs` from the official Molosk rule catalog. Do not edit it by hand:

```sh
node tools/gen-rules.mjs path/to/collector/rules.mjs > src/rules_data.rs
cargo test
```

The generator reports the rules that have no translation in `src/i18n/rules.en.json` and `rules.es.json`, and `cargo test` fails while any is missing.

## Verification and testing

Run the unit tests and the end-to-end tests, which run the binary against `tests/fixtures`:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

Scan the sample project without touching the network:

```bash
cargo run -- scan tests/fixtures/node-suspeito --offline
```

Check the Docker setup. The second command scans this repository inside the container:

```bash
docker compose config
docker compose build
docker compose run --rm scanner scan . --offline
```

Pull requests run the same clippy and test commands in GitHub Actions, then the scanner analyzes its own source with `--offline --fail-on blocker`.

Useful Make targets are also available:

```bash
make build
make test
make test-linux
make lint
make scan
make docker-build
make docker-scan
make docker-scan-published
```

### Privacy checks

`molosk scan --offline` opens no connection. The tests in [`tests/cli.rs`](tests/cli.rs) run the binary against a local server and assert exactly what is sent to OSV and to the dashboard, and that the upload payload is identical in every language.

### Changing texts

- **Messages**: each text has a key in `src/i18n/en.rs`, `pt_br.rs`, and `es.rs`, with parameters written as `{name}`. In code, `t!("key")` or `t!("key", name = value)`. The tests require the same keys and the same parameters in the three files. A key missing at run time falls back to the English text.
- **Rules**: the catalog source is in Portuguese (`rules_data.rs`, generated). The English and Spanish titles, descriptions, groups, types, severities, and ratings live in `src/i18n/rules.<language>.json`, indexed by rule id.
- **New language**: a variant in `Lang` (`src/i18n/mod.rs`), a message table, and a `rules.<language>.json`.

## Security model

The scanner is built so that the analysis itself is never a data leak.

1. **The code does not leave the machine.** The whole analysis runs locally, with the scanner's own engine. There is no mode that sends source code, snippets, or file contents.
2. **Without `--upload`, nothing goes to the Molosk dashboard.** The upload is optional and requested on each run.
3. **`--offline` makes no network calls.**
4. **What goes to OSV** (unless `--offline`): only the ecosystem, name, and version of the dependencies. Nothing about the project: no name, no path, no code, no dashboard token.
5. **Private libraries are never looked up.** Dependencies matching the `private` patterns in `molosk.toml` are not sent to OSV or to any other external service, and appear as "private" in the report. Local dependencies (path, git, workspace) are not looked up either.
6. **What goes to the dashboard with `--upload`**: the `molosk.scan/1` body, built field by field:
   - project: name, repository address (without user and password), branch, and commit;
   - scanner: version, system, and architecture;
   - ratings, metrics, counts by type and severity, counts by rule;
   - dependency list: ecosystem, name, version, use (`prod`/`dev`), direct or transitive, and the file that declares it;
   - `findings`: `null`. With `--with-locations`, the list of `{ rule, file, line }`.

   Never sent: code snippets, file contents, the local folder, vulnerability details. Private libraries are part of the uploaded dependency list, because the dashboard shows you your own; by the platform contract they stay only in the owner's document and never enter the public base.
7. **The token stays out of the project, and the project cannot move it.** `molosk login` writes the address and the token to the user's configuration folder. `molosk.toml` does not accept a token, and its `server` key cannot send your token anywhere: the token only goes to the address you gave yourself (see [Dashboard access](#dashboard-access)), over `https://`, and never along a redirect.
8. **Nothing is written through a symbolic link.** The scanned folder may carry links planted by somebody else. Whatever the scanner writes inside the project (the README, `.molosk/banners` and each SVG, `.molosk/public-report.json`, `molosk.toml`, and `--output`, `--summary`, or `--banner-dir` when they point into the project) is refused when the target is a symbolic link or when its real location is outside the project folder. A path that does not go through the project, such as `--summary "$RUNNER_TEMP/molosk.md"`, is your explicit choice and is written as given. The scan itself does not follow links either: a linked file or folder is not read.
9. **Names are plain text.** The project name goes into the README title, the Markdown summary, and the SVG banners as a single line, with control characters removed and Markdown and HTML neutralized.
10. **Secrets found are not copied.** For rules V001 and V002 the value is hidden even in the local report.
11. **The container runs unprivileged.** The image runs as a non-root user, and the Compose service mounts the scanned folder read-only, with a read-only root filesystem and no capabilities.

> [!IMPORTANT]
> The installers download only over `https://` and verify the SHA-256 of the archive against `manifest.json`, served from the same address. That protects against a corrupted download and against tampering on the network, not against a compromised download address. Review [`install.sh`](install.sh) or [`install.ps1`](install.ps1) before piping them into a shell when that matters to you.

## Limits

- **The analysis is static and heuristic**: regular expressions line by line and file-level measurements. There is no data-flow or type analysis. **False positives and false negatives happen.** Treat findings as points to review, not as proof.
- Files that describe the patterns themselves (rule catalogs, signature lists, security training material) trigger the rules they describe. Use `exclude` for them.
- Block comments are recognized in a simple, line-by-line way; multi-line texts (template strings, docstrings) are read as code.
- Complexity is the count of decision points per file, and functions are counted by keywords. The numbers are good for comparing versions of the same project, not for comparing with other tools.
- Duplication compares blocks of 8 identical lines (trimmed), across the whole project.
- Languages outside the list (Java, Go, PHP, Ruby, Kotlin, Swift, C/C++...) have no code rules yet; Maven, Go, Composer, and RubyGems dependencies are read.
- Without a lock file, only exactly declared versions are looked up on OSV. `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Gemfile.lock`, `composer.lock`, Gradle, Swift, and Dart are not read yet.
- Up to 20,000 code files and 400 dependency files per run; up to 600 vulnerabilities with details.
- On upload: a body of up to 2 MB, 20,000 dependencies, and 20,000 finding locations. Anything beyond that is left out, with a warning. Dependencies whose name is outside the pattern accepted by the API are also left out of the upload.
- The library reputation score (0 to 100) is computed by the Molosk platform after an upload. The local scanner shows known vulnerabilities, not reputation.
- The binary embeds the expressions that describe malware techniques. Some antivirus products on Windows may flag an unsigned binary as suspicious (a false positive). If that happens, ask your security team for an exception for the file, or sign the binary.
- There is no prebuilt macOS binary yet.

## Contributing

Bug reports and proposals are welcome. Before opening a pull request:

1. Keep the privacy guarantees: no code, snippet, or file content may leave the machine, and every network call must be covered by a test in `tests/cli.rs`.
2. Add a positive and a negative case for every new or changed rule, and its English and Spanish translations.
3. Keep the three message tables in sync; English is the default and the fallback.
4. Write commit messages as [Conventional Commits](https://www.conventionalcommits.org): the release version is computed from them. Enable the hook with `git config core.hooksPath .githooks`.
5. Run the verification commands above.

Use [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues) for questions, proposals, and bug reports.

## License

The license has not been chosen yet. Until one is published, all rights are reserved. See [LICENSE](LICENSE).
