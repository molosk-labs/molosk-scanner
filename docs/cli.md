[← README](../README.md)

# Command reference

```sh
molosk scan                      # scans the current folder
molosk scan path/to/project      # scans another folder
molosk scan --offline            # no network calls at all
molosk scan --format html -o report.html
molosk scan --fail-on critical   # for CI: exit code 1 on a critical finding or worse
```

## Commands

| Command | Purpose |
| --- | --- |
| `molosk scan [PATH]` | Scan a folder: code, suspicious behavior, and dependencies. |
| `molosk rules` | List the 84 rules with type, severity, and explanation. `--format json` prints the same catalog as JSON. |
| `molosk init [PATH]` | Create a commented `molosk.toml`. `--force` overwrites an existing one. |
| `molosk login --server URL` | Ask for the token without echo (or read it from the standard input or from `MOLOSK_TOKEN`), validate it, and store dashboard access in the user's configuration folder. `--token TOKEN` still works, with a warning: an argument stays in the shell history and shows in the process list. |
| `molosk logout` | Remove the stored access. |
| `molosk banner --from report.json` | Write the SVG banners from a JSON scan report, without scanning again. |
| `molosk readme [PATH]` | Add or update the banners in the README, between the Molosk markers. See [README banners](banners.md). |
| `molosk version` | Show the version, system, and architecture. |

## `scan` options

| Option | What it does |
| --- | --- |
| `--format text\|json\|sarif\|html` | Report format. Default: `text`. |
| `-o, --output FILE` | Write the report to the file instead of printing it. |
| `--fail-on SEVERITY` | Fail when there is a finding with this severity or worse: `blocker`, `critical`, `major`, `minor`. |
| `--fail-on-rating RATING` | Fail when any of the four ratings is this or worse: `A` to `E`. For example, `D` fails on D or E. |
| `--offline` | Make no network calls: no vulnerability lookup (which sends dependency names and versions to OSV) and no upload. Cannot be combined with `--upload`. |
| `--upload` | Send the results to the Molosk dashboard: metrics, project name, repository address, branch, commit, and the dependency list with the path of each manifest. No code. |
| `--with-locations` | With `--upload`: include rule, file, and line of each finding. No code. |
| `--with-code` | With `--upload`: also include the few lines of code around each finding, so that the dashboard can show and explain them. Values that look like secrets are hidden first. See [Lines of code in the upload](security.md#lines-of-code-in-the-upload). |
| `--no-wait` | With `--upload`: end right after the upload, without waiting for the platform analysis. See [Waiting for the platform](#waiting-for-the-platform). |
| `--wait-timeout DURATION` | With `--upload`: how long to wait for the platform analysis, from `1s` to `24h`: `90s`, `45m`, `2h`. A plain number is minutes. Default: `30m`. |
| `--server URL` | Dashboard address. Also: `MOLOSK_SERVER`, `molosk login`; default `https://app.molosk.com`. The project's `molosk.toml` cannot choose it (see [Dashboard access](configuration.md#dashboard-access)). |
| `--token TOKEN` | Scanner token. Also: `MOLOSK_TOKEN`, `molosk login`. |
| `--project NAME` | Project name. Default: `molosk.toml` or the folder name. |
| `--exclude GLOB` | Leave files out of the scan, `.gitignore` style. Repeatable. |
| `--no-deps` | Do not read dependency files. |
| `--no-code` | Do not analyze the code, only the dependencies. |
| `--no-color` | Turn off colors in the text report. The `NO_COLOR` variable does the same. |
| `--banner MODELS` | Banners for the README: comma-separated models, or `all`. With `--upload` they come from the project's public report, which is **opened**; otherwise they are SVG files. See [README banners](banners.md). |
| `--banner-local` | Keep the banners as SVG files of the project and do not open the public report. |
| `--banner-dir DIR` | Folder of the banners written as files. Default: `.molosk/banners` inside the scanned folder. |
| `--banner-theme THEME` | `dark` (default), `light`, or `both`. |
| `--banner-no-date` | Leave the scan date out of the banners. |
| `--summary FILE` | Write the Markdown summary, for the pipeline run summary. |
| `--lang LANGUAGE` | Output language: `en` (default), `pt-BR`, `es`, `de`, `fr`, or `zh-CN`. Works on every command. See [Languages](#languages). |

## Waiting for the platform

The local analysis ends on your machine. The reputation of the libraries is computed by [molosk.com](https://molosk.com/#how-it-works) after the upload, so `molosk scan --upload` **waits for it by default** and ends with a line like this one:

```text
molosk: platform analysis finished in 42 s · reputation 87/100 (needs attention) · libraries: 48 public, 2 private · 3 with open vulnerabilities
```

- The progress goes to the standard error: one line updated in place on a terminal, spaced lines in a pipeline log. The report on the standard output does not change.
- The scanner asks `GET /api/v1/scans/{id}` with the same token, every 1 to 5 seconds. The answer has only the situation and totals: no library name comes back.
- A short network failure is tolerated. After two minutes without an answer the scanner gives up.
- When the analysis fails, is canceled, or goes over `--wait-timeout`, the exit code is 4. The results were already delivered, and an analysis that is only late goes on in the dashboard.
- A dashboard that is older than this feature does not report the progress: the scanner warns and ends normally.
- `--no-wait` skips all of this and ends right after the upload.

## Languages

Everything comes in English unless you ask for another language: `en` (default), `pt-BR`, `es`, `de`, `fr`, or `zh-CN`. It is chosen in this order:

1. the `--lang` option, on any command: `molosk scan --lang de`, `molosk --lang es rules`;
2. the `MOLOSK_LANG` environment variable;
3. the `lang` key in `molosk.toml` (for `scan`, the one in the scanned folder; for other commands, the one in the current folder);
4. English.

The system language is **not** used, so the same command writes the same report and the same banners on every machine.

> [!IMPORTANT]
> Up to v0.3.0 the scanner followed the system language when none was configured. To keep that output, set `MOLOSK_LANG` or `lang` in `molosk.toml`.

Regional variants map to the matching language: `pt`, `pt_BR`, `en-US`, `es_MX.UTF-8`, `de-AT`, `fr-CA`. Every Chinese variant gives Simplified Chinese. An unknown language is a usage error (exit code 2).

What changes with the language: the help, the progress, error and warning messages, the `text` and `html` reports (including the page's `lang` attribute), the SARIF texts (`message.text`, rule descriptions and `tags`), `molosk rules`, the template created by `molosk init`, the banner texts, and the labels of types, severities, and ratings. Numbers and dates follow the language too.

What does **not** change: exit codes, rule ids, field names and enumerated values (`suspeita`, `vuln`, `blocker`, `CRITICAL`, `prod`...), the `molosk.report/1` schema, and the `molosk.scan/1` upload, which is identical in every language.

A few texts produced by the argument parser (clap) stay in English in every language: invalid-argument errors, the `[OPTIONS]`/`<COMMAND>` markers of the usage line, and the `[default: ...]`, `[possible values: ...]`, and `[env: ...]` suffixes of the help. Messages that come from outside (operating system errors, OSV vulnerability summaries) are shown as received.

## Which files are scanned

- The project's `.gitignore` is respected.
- These folders are never scanned: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `out`, `.venv`, `venv`, `__pycache__`, `coverage`, `.next`, `.nuxt`, `.gradle`, `.idea`, `.vs`, and other cache folders. `bin/`, `obj/`, and `packages/` are skipped when there is a .NET project next to them.
- Languages analyzed: JavaScript and TypeScript, Python, Rust, C#, shell, batch, PowerShell, and MSBuild files (`.targets`, `.props`), plus the install hooks in `package.json`.
- Code files larger than 3 MB are left out and counted as skipped.
- Prebuilt executables and native libraries inside the project raise rule S068.
- In test, example, documentation, CI, and script folders (`tests/`, `examples/`, `docs/`, `scripts/`, `.github/`...), suspicions weigh one level less, and bugs, hotspots, and code smells are not evaluated.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan completed. Quality gates passed or not configured. |
| 1 | Quality gate failed (`--fail-on`, `--fail-on-rating`, or `[gate]` in `molosk.toml`). For `molosk readme --check`: the README needs to change. |
| 2 | Usage or configuration error: invalid argument, invalid `molosk.toml`, unknown language, `--upload` without server or token. |
| 3 | Scan failure: folder not found, error writing the report. |
| 4 | Upload to the dashboard or token validation failed, or the platform did not finish the analysis: it failed, was canceled, or `--wait-timeout` ran out. The local report is still produced. |

When the gate fails and the upload also fails, the code is 1. A failed OSV lookup does not change the exit code: the report says the vulnerabilities were not looked up.
