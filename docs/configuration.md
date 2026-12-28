[← README](../README.md)

# Configuration

## `molosk.toml`

`molosk init` creates the commented file in the project, with every key below explained and turned off. Nothing in it is required: an empty file, or no file, gives the default behavior.

```toml
server = "https://molosk.example.com"      # dashboard this project reports to: a check, not a destination (see below)
project = "my-project"                      # name on the dashboard; default: the folder name
lang = "en"                                 # output language: en (default), pt-BR, es, de, fr or zh-CN

exclude = ["legacy/**", "**/*.generated.cs"]

# internal libraries: never looked up outside the machine. Accepts * and ?.
# optional stack prefix: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:, pub:, swift:, hex:
private = ["@my-company/*", "nuget:MyCompany.*"]

[gate]
fail_on = "critical"       # blocker, critical, major or minor
fail_on_rating = "D"       # A to E
```

Command-line options take priority over the file. The file does not accept a token. A key with a wrong value (an unknown rule, a bad date, an expression that does not compile) stops the scan with a usage error (exit code 2) that names the key: a typo never turns a check off silently.

| Section | What it controls |
| --- | --- |
| [`[rules]`](#choosing-the-rules) | Which rules run, and with which severity |
| [`[[ignore]]`, `[suppress]`](#leaving-findings-out) | Findings left out by rule, path, text, or a comment in the code |
| [`[thresholds]`](#limits-of-the-measurements) | Limits of size, complexity, nesting, and duplication |
| [`[[rule]]`](#rules-of-your-own) | Checks written by the project |
| [`[flow]`](#request-data-of-the-project) | Where the project reads request data, and the functions that make it safe |
| [`[languages]`](#languages) | Languages left out of the analysis |
| [`[gate]`](#quality-gate) | What makes the command fail in a pipeline |
| [`[coverage]`](#test-coverage) | Coverage reports to read |
| [`[licenses]`](#licenses) | Licenses the project accepts or refuses |
| [`[[architecture.forbid]]`](#dependencies-between-the-parts-of-the-project) | Dependencies that must not exist inside the project |

## Choosing the rules

```toml
[rules]
profile = "recommended"                 # recommended (default), strict, or security
disable = ["C003", "type:smell", "group:tests", "tag:misra"]
enable = ["C106", "C121"]
severity = { C003 = "info", "tag:cwe-89" = "blocker" }
```

- **`profile`**: `recommended` runs every rule except the optional ones; `strict` also runs the optional ones (the checks that depend on the taste of a team, or that are noisy in some kinds of project); `security` runs no code smells. `molosk rules` marks the optional rules.
- **`disable` and `enable`** take selectors, and `enable` is applied after `disable`, so `disable = ["type:smell"]` with `enable = ["C020"]` leaves one code smell on. The same selectors work in `[[ignore]]`, in `severity`, in the `--disable`, `--enable` options and in `molosk rules --select`:

  | Selector | Picks |
  | --- | --- |
  | `C003` | One rule, by id |
  | `C0*`, `H1??` | Ids, with `*` and `?` |
  | `type:smell` | A type: `suspicious`, `vuln`, `hotspot`, `bug`, `smell` |
  | `group:tests` | A group, by the name `molosk rules` shows (in English or in the language of the output; case is ignored) |
  | `tag:cwe-89` | A standard: `owasp`, `owasp-a03`, `cwe`, `cwe-89`, `cert`, `misra`, `pci-dss`, `stig`, `sonar-s2259`, `coverity-forward_null`... A standard may be named whole or down to the item: `tag:cwe` is every rule with a CWE, `tag:cwe-top25` the ones in the CWE Top 25 |

- **`severity`** changes the severity of what a selector picks: `blocker`, `critical`, `major`, `minor`, or `info`. The ratings follow the new severity.

A selector that picks nothing is an error.

## Leaving findings out

Three ways, from the widest to the narrowest. A finding left out does not count for the ratings, the debt, or the gate, and the report says how many were left out and why.

**A path** leaves whole files out of the scan: `exclude` at the top of the file, or `--exclude`.

**An `[[ignore]]` entry** leaves out the findings that match everything it says. Every key is optional, but at least one of `rules`, `paths`, and `pattern` is needed:

```toml
[[ignore]]
rules = ["V002", "tag:cwe-798"]        # selectors
paths = ["tests/**", "**/*.fixture.json"]
pattern = 'EXAMPLE_[A-Z_]+'            # a regular expression tested on the line of the finding
reason = "test data"
expires = "2027-12-31"                 # after this day the entry no longer applies, and the scan says so
```

**A comment in the code** leaves out one finding, next to the code it is about. What comes after the `:` is the reason, and it goes to the report:

```js
const q = "SELECT * FROM t WHERE id = " + id; // molosk-ignore V003: id is a number checked above

// molosk-ignore-next-line H002
fetch("http://localhost:9000/health");

// molosk-ignore-file C020            (anywhere in the file: the whole file)

// molosk-ignore-start C0*
...
// molosk-ignore-end
```

The comment takes the same selectors, separated by commas; with none, it covers every rule. It works with the comment style of every language (`//`, `#`, `--`, `/* */`, `<!-- -->`...).

```toml
[suppress]
comments = true            # false: comments in the code are not honored
markers = ["NOSONAR"]      # other words that silence the line they are on
```

`--no-suppress` runs one scan without the comments and the `[[ignore]]` entries, to see what is being left out.

## Limits of the measurements

The values below are the defaults.

```toml
[thresholds]
function_lines = 100          # C020: lines of code of a function
function_complexity = 20      # C021: decision points of a function
cognitive_complexity = 15     # C022: decisions weighted by nesting
parameters = 8                # C006
nesting = 4                   # C023: blocks inside blocks, in a function
class_methods = 35            # C024
class_lines = 1000            # C024
imports = 40                  # C025: a file that depends on too much
file_complexity = 250         # C010: decision points of a file
file_nesting = 6              # C011: blocks inside blocks, anywhere in the file
file_lines = 1500             # C012: lines of code of a file
line_length = 300             # C013: characters of a line...
long_lines = 3                # ...and how many such lines a file may have
duplicated_lines = 40         # C014: repeated lines a file may have
```

## Rules of your own

A `[[rule]]` is one regular expression with a name. It runs with the built-in rules, shows up in `molosk rules` and in every report, counts for the ratings by its type and severity, and can be turned off, ignored, and gated like any other. Only `id`, `title`, and `pattern` are required.

```toml
[[rule]]
id = "ACME001"
title = "Direct use of the legacy client"
description = "LegacyClient skips the retry policy."
fix = "Use ResilientClient."
type = "smell"
severity = "major"
languages = ["cs", "js"]
pattern = 'new\s+LegacyClient\('
not = 'ResilientClient'
paths = ["src/**"]
exclude = ["src/legacy/**"]
```

| Key | Meaning |
| --- | --- |
| `id` | Starts with a letter; 2 to 40 letters, digits, `.`, `_`, or `-`. It cannot repeat the id of another rule |
| `title` | One line, up to 200 characters |
| `description`, `fix` | Why it matters and how to fix it, shown in the reports |
| `type` | `smell` (default), `bug`, `vuln`, `hotspot`, or `suspicious` |
| `severity` | `blocker`, `critical`, `major` (default), `minor`, or `info` |
| `languages` | Codes or names from `molosk rules --languages`. Empty: every analyzed file |
| `paths`, `exclude` | Only these files; never these files (`.gitignore` style) |
| `pattern` | The expression that marks the finding, tested line by line |
| `not` | The line is left alone when it also matches this |
| `file_has`, `file_not` | The rule applies only to files that contain this; never to files that contain this |
| `multiline` | `true`: the expression runs over the whole file and may cross lines |
| `code_only` | `true`: the expression sees the code only, with comments and the contents of strings blanked. A word inside a string or a comment no longer matches |
| `comments` | `true`: comment lines are also checked (they are skipped by default) |
| `secret` | `true`: what the expression finds is a secret, and is hidden in every report |
| `scope` | `prod` (default: not in test, example, and script folders), `tests`, or `all` |
| `max` | Findings kept per file (default 20) |
| `debt` | Minutes to fix one finding, for the technical debt of a `smell` (default 10) |
| `tags` | Free labels, such as `cwe-89`, usable as `tag:` selectors |

The expressions use the syntax of the Rust [`regex`](https://docs.rs/regex/latest/regex/#syntax) crate, which runs in linear time. Look-around (`(?=`, `(?!`, `(?<=`, `(?<!`) and back-references (`\1`) are accepted too: such an expression runs on a backtracking engine with a step limit, and a line that goes over the limit counts as no match, so an expression cannot hang a scan. Use single quotes in TOML so that `\` is not an escape.

## Request data of the project

The rules about injection, redirects, paths, and requests follow request data through the variables of a function (see [How a finding is found](rules.md#how-a-finding-is-found)). The scanner knows the request objects of the common frameworks and the usual conversions and escapes. What is particular to the project is said here:

```toml
[flow]
sources = ['ctx\.input\(', 'getParam\(']
sanitizers = ["safeUrl", "Acme.Security.Clean"]
```

- **`sources`** are regular expressions that read request data, tested on the code with comments and the contents of strings blanked. A variable assigned from one of them is followed like any other request data, and so is the expression used right where the data must not arrive. End a call at its opening parenthesis: the arguments are taken with it.
- **`sanitizers`** are names of functions, with or without what comes before the last dot. What one of them gives back is safe (`const url = safeUrl(input)`), a value wrapped by one where it is used is safe, and a call for its effect alone (`onlyLocal(target);`) ends the trail of the values it receives.

The findings found this way say where the data came from. A rule that reads the request object in the same line it is used (`res.redirect(req.query.next)`) is not about flow, and is left out with a `molosk-ignore` comment when it does not apply.

## Languages

`molosk rules --languages` lists the languages and file types the scanner reads, with their codes.

```toml
[languages]
disable = ["sql", "html"]     # these files are counted, but no rule looks at them
```

## Quality gate

The command exits with code 1 when a condition fails, and the report lists every reason.

```toml
[gate]
fail_on = "critical"                 # a finding this severe or worse: blocker, critical, major, minor
fail_on_rating = "D"                 # any of the four ratings this bad or worse
fail_on_vulnerability = "high"       # a dependency with a known vulnerability: critical, high, moderate, low
min_coverage = 80                    # line coverage, in percent (needs a coverage report)
max_duplication = 5                  # duplicated lines, in percent
max_debt_ratio = 10                  # technical debt ratio, in percent
max_findings = { vuln = 0, bug = 0 } # per type: suspicious, vuln, hotspot, bug, smell, or total
new_code_only = true                 # with --baseline: only the findings that are new
```

**New code.** `molosk scan --format json -o base.json` on the main branch, then `molosk scan --baseline base.json` on a change, tells apart the findings that were already there from the new ones. A finding is the same when the rule, the file, and the text of the line are the same, so code that only moved is not new. With `new_code_only` (or `--new-code-only`) the gate looks only at the new ones: a project with old debt can still refuse new debt.

## Test coverage

The scanner reads coverage reports: it never runs the tests. Formats: LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go cover profiles, and Istanbul (`coverage-final.json`, `coverage-summary.json`).

```toml
[coverage]
reports = ["coverage/lcov.info"]     # empty: the usual places are tried
```

`--coverage FILE` does the same for one run, and `--no-coverage` reads none. The report shows line and branch coverage, and the files with the least coverage; `min_coverage` puts it in the gate. Coverage is never part of the upload.

## Licenses

```toml
[licenses]
deny = ["AGPL-3.0-only", "GPL-3.0-only"]            # fails the gate
allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"] # with this list, every other license is reported
```

Licenses are SPDX ids. They are known only where the lock file states them: `package-lock.json` and `composer.lock`. A dependency without a stated license is shown as unknown, never as accepted or refused.

`--sbom FILE` writes the list of dependencies as a software bill of materials, in CycloneDX 1.5 (default) or SPDX 2.3 (`--sbom-format spdx`), with versions, licenses, and known vulnerabilities.

## Dependencies between the parts of the project

```toml
[[architecture.forbid]]
from = ["src/domain/**"]
to = ["src/infrastructure/**", "Acme.Infrastructure*"]
reason = "the domain does not know the infrastructure"
```

A file under `from` that imports something under `to` is a finding of rule C107. `to` takes paths of files of the project and names as written in an import, with `*`. Imports that form a cycle between files are rule C100, with no configuration.

## Dashboard access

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

## Environment variables

| Variable | Use |
| --- | --- |
| `MOLOSK_SERVER`, `MOLOSK_TOKEN` | Dashboard and token for `--upload` and `login`. |
| `MOLOSK_CONFIG_DIR` | User configuration folder. |
| `MOLOSK_LANG` | Output language: `en` (default), `pt-BR`, `es`, `de`, `fr`, or `zh-CN`. Only `--lang` takes priority over it. |
| `MOLOSK_OSV_URL` | Address of an OSV mirror (default `https://api.osv.dev`). |
| `NO_COLOR` | Turns colors off. `FORCE_COLOR` turns them on even outside a terminal. |
| `MOLOSK_TIMING` | With `1`, prints the time spent per rule at the end (diagnostics). |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy for network calls. |
