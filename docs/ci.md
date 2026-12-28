[← README](../README.md)

# Continuous integration

The [install page](https://app.molosk.com/dashboard/install) of the Molosk dashboard builds these files from a form (platforms, upload, gates, banners, secret name). The examples below run the scanner in English, the default; set `MOLOSK_LANG` to change it.

With `--upload`, the step ends only when the [platform analysis](cli.md#waiting-for-the-platform) is complete. To keep the pipeline from waiting, use `--no-wait`; to change the 30-minute limit, use `--wait-timeout`.

## GitHub Actions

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
          git add README.md
          if [ -d .molosk/banners ]; then git add .molosk/banners; fi
          if git diff --cached --quiet; then echo "Banners unchanged."; exit 0; fi
          git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" commit -m "docs(readme): update Molosk banners [skip ci]"
          git push
      # optional: results on the Molosk dashboard (metrics, project and git data, dependency list; no code unless you add --with-code)
      - name: Upload metrics to the dashboard
        if: github.event_name == 'push'
        run: molosk scan . --upload
        env:
          MOLOSK_SERVER: https://app.molosk.com
          MOLOSK_TOKEN: ${{ secrets.MOLOSK_TOKEN }}
```

The banner commit carries `[skip ci]` and is made with the run's own token, which does not trigger another pipeline, so there is no loop. For SARIF in code scanning, add `--format sarif --output molosk.sarif`, the `security-events: write` permission, and the `github/codeql-action/upload-sarif@v3` step.

### Pull requests: only what is new

A project with old findings can still refuse new ones. Scan the target branch first, then compare:

```yaml
      - name: Baseline of the target branch
        if: github.event_name == 'pull_request'
        run: |
          git fetch --depth=1 origin "${{ github.base_ref }}"
          git worktree add ../molosk-base "origin/${{ github.base_ref }}"
          molosk scan ../molosk-base --offline --format json --output "$RUNNER_TEMP/base.json" || true
      - name: Scan the pull request
        if: github.event_name == 'pull_request'
        run: molosk scan . --baseline "$RUNNER_TEMP/base.json" --new-code-only --fail-on major --summary molosk-summary.md
```

Each finding is marked as new or already known, the summary says how many were fixed, and with `--new-code-only` the gate looks only at the new ones. A finding is the same when the rule, the file, and the text of the line are the same, so code that only moved is not new. The same works on any pipeline: the baseline is a JSON report, wherever it comes from.

### Policy in the repository

What blocks the pipeline can live in `molosk.toml`, reviewed like any other change, instead of in the command line of each pipeline: the [quality gate](configuration.md#quality-gate) (severity, ratings, vulnerable dependencies, coverage, duplication, debt, number of findings), the [licenses](configuration.md#licenses) the project refuses, the [rules](configuration.md#choosing-the-rules) that run, and the [dependencies it forbids](configuration.md#dependencies-between-the-parts-of-the-project) between its parts. The report lists what the project turned off and every finding it left out, with the reason given, so that exceptions can be audited.

To have coverage in the report and in the gate, run the tests with coverage before the scan: the scanner reads the report they leave (see [Test coverage](configuration.md#test-coverage)). To keep a software bill of materials with each build, add `--sbom sbom.cdx.json`.

## Azure DevOps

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

## GitLab CI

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
