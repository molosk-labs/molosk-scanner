<div align="center">
  <img src="docs/assets/logo.svg" alt="Molosk Scanner logo" width="112" />
  <h1>Molosk Scanner</h1>
  <p><strong>The watchdog for your code, from commit to deploy</strong></p>
  <p>Find suspicious code, forgotten secrets, bugs, and vulnerable dependencies from the command line.<br/>The analysis runs on your machine, and no code leaves it unless you ask.</p>

  <p>
    <a href="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml"><img alt="Build and release" src="https://github.com/molosk-labs/molosk-scanner/actions/workflows/release.yml/badge.svg?branch=main"></a>
    <a href="https://github.com/molosk-labs/molosk-scanner/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/molosk-labs/molosk-scanner?label=Release&color=2E9E5B"></a>
    <a href="docs/installation.md#docker"><img alt="Docker" src="https://img.shields.io/badge/Docker-amd64_%7C_arm64-2496ED?logo=docker&logoColor=white"></a>
    <a href="docs/rules.md"><img alt="Rules" src="https://img.shields.io/badge/Rules-303-5ED6FF"></a>
    <a href="docs/output.md"><img alt="Reports" src="https://img.shields.io/badge/Reports-text_%7C_JSON_%7C_SARIF_%7C_HTML-7C3AED"></a>
  </p>

  <p>
    <a href="https://molosk.com"><strong>molosk.com</strong></a> ·
    <a href="https://molosk.com/#how-it-works">How it works</a> ·
    <a href="https://app.molosk.com/sign-up">Create an account</a> ·
    <a href="#documentation">Documentation</a>
  </p>

  <p><strong>English</strong> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.es.md">Español</a> · <a href="README.de.md">Deutsch</a> · <a href="README.fr.md">Français</a> · <a href="README.zh-CN.md">简体中文</a></p>
</div>

Molosk Scanner is a single binary, written in Rust, that analyzes a project **on your own machine or CI runner**. It covers what code quality scanners usually do and adds one more rule type: **suspicion**, the techniques used to hide malicious code inside packages.

It works on its own, with no account. Connected to [molosk.com](https://molosk.com), it also gives you the reputation of every library, the history of each project, and a public report you can link from your README.

<p align="center">
  <img src="docs/assets/scan.svg" alt="Output of molosk scan on a sample project: ratings, findings, dependencies and verdict" width="92%" />
</p>

<sub>Real output for the sample project in <a href="tests/fixtures/suspicious-node"><code>tests/fixtures/suspicious-node</code></a>, a deliberately flawed and harmless npm package. Some findings are omitted where marked.</sub>

## Highlights

- **Suspicious behavior**: 43 rules for obfuscation, dynamic execution, run-time downloads, secret harvesting, install hooks, persistence, and mining.
- **Code quality**: vulnerabilities, security hotspots, bugs, and code smells. 303 rules in total, summed up in four ratings from A to E.
- **35 languages and file types**: JavaScript, TypeScript, Python, Rust, C#, Java, Kotlin, Go, PHP, Ruby, Swift, C, C++, and more, plus Dockerfiles, Kubernetes, Terraform, CloudFormation, and pipelines.
- **Yours to shape**: turn rules on and off, change severities and limits, leave findings out with a reason, and write rules of your own in `molosk.toml`. Rules map to OWASP, CWE, PCI DSS, CERT, and MISRA.
- **Dependencies from 11 ecosystems**: npm, PyPI, crates.io, NuGet, Packagist, Go, Maven, RubyGems, Pub, Swift, and Hex, with known vulnerabilities from [OSV](https://osv.dev), the version that fixes each one, licenses, and a software bill of materials.
- **Made for pipelines**: quality gates, stable exit codes, JSON, SARIF 2.1.0, a run summary, and a live banner for the README.
- **Private by design**: your files are never uploaded, the lines of a finding go only with `--with-code`, private libraries are never looked up outside, and `--offline` makes no network calls at all.
- **Six languages**: English by default, plus Brazilian Portuguese, Spanish, German, French, and Simplified Chinese.

## Quick start

**1. Install**

Linux (x86_64 and ARM64):

```sh
curl -fsSL https://app.molosk.com/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://app.molosk.com/install.ps1 | iex
```

Or use the public Docker image, with nothing to install:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/molosk-labs/molosk-scanner scan . --project my-app
```

The installers verify the SHA-256 of the download and never ask for administrator rights. Docker Compose, macOS, pinned versions, and building from source are covered in [Installation](docs/installation.md).

**2. Scan**

```sh
molosk scan                                # the current folder
molosk scan path/to/project --offline      # no network calls at all
molosk scan --format html -o report.html   # a single-file report
molosk scan --fail-on critical             # for CI: exit code 1 on a critical finding
```

**3. See the reputation of your libraries** (optional, needs an account): follow [Using it with molosk.com](#using-it-with-moloskcom).

## How it works

```mermaid
flowchart LR
    subgraph local["Your machine or CI runner"]
        A[Project] --> B[molosk scan]
        B --> C[Code rules]
        B --> D[Dependency files]
        C --> E[Ratings, findings<br/>and quality gate]
        D --> E
        E --> F[Report · banners<br/>· exit code]
    end
    D -. ecosystem, name, version .-> O[(OSV)]
    E -. only with --upload:<br/>metrics, no code by default .-> P
    subgraph molosk["molosk.com"]
        P[Reputation analysis] --> Q[Dashboard · history<br/>· public report]
    end
    Q -. result: score and totals .-> B
```

1. **Scan.** The scanner walks the folder, respecting `.gitignore`, and applies its own rules to the code.
2. **Look up.** It reads the dependency files and asks OSV about the known vulnerabilities of each pinned version.
3. **Report.** You get four ratings, the findings with `file:line`, and a verdict. The quality gate sets the exit code.
4. **Analyze on the platform**, only with `--upload`. Molosk computes the reputation of every library, and **the scanner waits for that analysis to finish** before it ends.

Everything up to step 3 happens locally. Dotted arrows are the only network traffic. There is a visual walkthrough at [molosk.com/#how-it-works](https://molosk.com/#how-it-works).

## Using it with molosk.com

| | Scanner alone | With a [molosk.com](https://molosk.com/#platform) account |
| --- | :---: | :---: |
| Ratings, findings, and quality gates | ✓ | ✓ |
| Known vulnerabilities of the dependencies | ✓ | ✓ |
| Reputation of each library, from 0 to 100, with the reasons | | ✓ |
| History of the project, upload after upload | | ✓ |
| 3D dependency map | | ✓ |
| Public report and live badge for the README | | ✓ |

### Step by step

1. **Create your account** at [app.molosk.com/sign-up](https://app.molosk.com/sign-up).
2. **Create a scanner token** in [Dashboard → Tokens](https://app.molosk.com/dashboard/tokens). It is shown only once.
3. **Connect the scanner.** The token is asked for without being shown, and stored outside the project:

   ```sh
   molosk login --server https://app.molosk.com
   ```

4. **Scan and upload**:

   ```sh
   molosk scan --upload
   ```

   ```text
   molosk: results sent to the dashboard (scan 66f0c0ffee0000000000abcd).
   molosk: waiting for the platform to finish the analysis (up to 30 min; use --no-wait to skip)
   molosk: platform analysis finished in 42 s · reputation 87/100 (needs attention) · libraries: 48 public, 2 private · 3 with open vulnerabilities
   ```

5. **Open the result** in your [dashboard](https://app.molosk.com/dashboard). To share it, add `--banner vulns`: the scan opens a public report of the project, and [the README banner](#readme-banners) links to it.

### Waiting for the analysis

By default `molosk scan --upload` ends only when the platform analysis is complete, so a pipeline that finishes green really has its result.

| Option | Effect |
| --- | --- |
| *(default)* | Waits up to 30 minutes. If the analysis fails, is canceled, or takes longer, the exit code is 4. |
| `--wait-timeout 2h` | Changes the limit: `90s`, `45m`, `2h`. |
| `--no-wait` | Ends right after the upload. The analysis goes on in the dashboard. |

What is uploaded, and what never is, is listed in [Privacy and security](#privacy-and-security).

## Continuous integration

A complete GitHub Actions job. Store the token as the `MOLOSK_TOKEN` secret:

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
    steps:
      - uses: actions/checkout@v4
      - name: Install Molosk Scanner
        run: curl -fsSL https://app.molosk.com/install.sh | sh
      - name: Scan
        run: molosk scan . --fail-on critical --summary "$GITHUB_STEP_SUMMARY"
      - name: Send the results to molosk.com and wait for the analysis
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

The [install page](https://app.molosk.com/dashboard/install) of the dashboard builds this file for you, with your choice of gates and banners. Azure DevOps, GitLab CI, SARIF, and automatic README updates are in [Continuous integration](docs/ci.md).

| Exit code | Meaning |
| :---: | --- |
| 0 | Scan complete, quality gates passed. |
| 1 | Quality gate failed. |
| 2 | Usage or configuration error. |
| 3 | The scan itself failed. |
| 4 | The upload failed, or the platform did not finish the analysis. |

## README banners

```sh
molosk scan --upload --banner summary,vulns   # sends the results and opens the public report
molosk readme                                 # adds or updates the banner in README.md
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-summary-light.svg">
    <img src="docs/assets/banners/molosk-summary.svg" alt="Summary banner: ratings, vulnerabilities, libraries and code findings" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-grade-light.svg"><img src="docs/assets/banners/molosk-grade.svg" alt="Overall grade badge"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/banners/molosk-vulns-light.svg"><img src="docs/assets/banners/molosk-vulns.svg" alt="Vulnerabilities badge"></picture>
</p>

The image comes from molosk.com, follows every new scan without a commit, and leads to the project's public report.

> [!IMPORTANT]
> This opens a page that anyone with the address can read: ratings, totals, and the known vulnerabilities of your public libraries. To keep everything local, add `--banner-local`: the banners become SVG files in your repository and **no report is opened**. You can also turn the report off in the dashboard at any time, and the scanner never turns it on again.

Both ways and the seven models are in [README banners](docs/banners.md).

## Privacy and security

| Destination | When | What is sent |
| --- | --- | --- |
| Nowhere | With `--offline` | Nothing. |
| [OSV](https://osv.dev) | Default | Ecosystem, name, and version of each public dependency. Never your private libraries. |
| [molosk.com](https://molosk.com/#privacy) | Only with `--upload` | Project name, repository address, branch and commit, ratings, metrics, counts, and the dependency list. |
| Anyone with the address | Only with `--upload --banner`, unless you add `--banner-local` | The [public report](docs/banners.md): project name, repository address, ratings, totals, and known vulnerabilities of public libraries. |
| Anybody | Never | Whole files and the local path of the project. |

- Your private libraries appear only in your own dashboard and never enter the public catalog.
- `--with-locations` adds the rule, file, and line of each finding to the upload. It is off by default.
- `--with-code` adds the few lines of code around each finding too, so the dashboard can show and explain them. It is off by default. Values that look like secrets are hidden before anything is sent, but no filter recognizes every secret. Only you see these lines: not the public report, not other users, not the administrators' screens.
- The token goes only to the address you chose, only over `https://`, and a scanned project cannot redirect it.

The full list, with the protections against hostile repositories, is in the [Security model](docs/security.md). See also the platform's [privacy policy](https://molosk.com/privacy) and [terms of use](https://molosk.com/terms).

## Languages

Everything is in English unless you ask otherwise, on every machine: the system language is not used.

```sh
molosk scan --lang de            # this run
export MOLOSK_LANG=fr            # this shell or pipeline
```

To set it for a project, write `lang = "zh-CN"` in `molosk.toml`. Values: `en`, `pt-BR`, `es`, `de`, `fr`, `zh-CN`. Rule ids, JSON fields, and exit codes are the same in every language.

## Documentation

| Guide | What is in it |
| --- | --- |
| [Installation](docs/installation.md) | Installers, Docker and Compose, supported platforms, building from source |
| [Command reference](docs/cli.md) | Commands, options, languages, files scanned, exit codes |
| [Configuration](docs/configuration.md) | `molosk.toml`: rules, ignores, limits, rules of your own, quality gate; private libraries, dashboard access, environment variables |
| [Continuous integration](docs/ci.md) | GitHub Actions, Azure DevOps, GitLab CI |
| [Report formats](docs/output.md) | Text, JSON schema, SARIF, HTML |
| [README banners](docs/banners.md) | Models, themes, the README block, the pipeline summary |
| [Rules and limits](docs/rules.md) | Rule types, severities, ratings, dependency files, known limits |
| [Security model](docs/security.md) | What leaves the machine and how the scanner protects itself |
| [Development](docs/development.md) | Architecture, tests, translations, pull requests |
| [molosk.com](https://molosk.com) | The platform: [features](https://molosk.com/#features), [scanner](https://molosk.com/#scanner), [how it works](https://molosk.com/#how-it-works) |

## Good to know

The analysis is static and heuristic, so false positives and false negatives happen: treat findings as points to review, not as proof. Code rules cover 35 languages and file types (`molosk rules --languages` lists them); JavaScript, TypeScript, Python, Rust, C#, and shell have been tested the longest. The other limits are listed in [Rules and limits](docs/rules.md#limits).

## Contributing

Bug reports and proposals are welcome in [GitHub Issues](https://github.com/molosk-labs/molosk-scanner/issues). Before a pull request, read [Development](docs/development.md#before-opening-a-pull-request).

## License

The license has not been chosen yet. Until one is published, all rights are reserved. See [LICENSE](LICENSE).
