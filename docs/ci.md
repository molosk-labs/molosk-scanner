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
