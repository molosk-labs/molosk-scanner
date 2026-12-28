[← README](../README.md)

# README banners

The scanner keeps a block with the scan result in the project's README. There are two ways, and the difference is where the images come from.

## From the site (default with an upload)

```sh
molosk scan --upload --banner vulns    # sends the results and opens the project's public report
molosk readme                          # creates or updates the block in README.md
```

```html
<p align="center">
  <a href="https://app.molosk.com/r/<id>"><img src="https://app.molosk.com/api/public/reports/<id>/badge.svg?model=vulns" alt="Molosk: library vulnerabilities"></a>
</p>
```

The image is served by Molosk and leads to the project's public report. It is always up to date: a new scan changes the image without a new commit in your repository.

> [!IMPORTANT]
> This **opens the public report of the project**: a page with no login, at an address that cannot be guessed, but that anyone who has it can read. It shows the project name, repository address, branch and commit, the ratings, the totals, and the known vulnerabilities of your **public** libraries. It never shows private library names, file names, lines, code, or who you are. A public README makes the address public too.

- You can turn the report off at any time on the project page of the [dashboard](https://app.molosk.com/dashboard). **The scanner never turns it on again**: from then on it writes the banners as files.
- The site draws `summary`, `grade`, `ratings`, and `vulns`. The other models (`hero`, `libs`, `code`) stay as files of the project, in the same block and with the same link.
- Without `--banner`, an upload never opens the report.

## Everything local (`--banner-local`)

```sh
molosk scan --upload --banner summary,vulns --banner-local   # writes .molosk/banners/molosk-summary.svg and molosk-vulns.svg
molosk readme                                                # the block points to those files
```

The banners are drawn **on the machine or runner where the scan ran** and saved in the repository. The README has no address of the site and **the public report is not opened**. The images change only when you commit the new files.

A scan without `--upload` always works this way: nothing was sent, so there is nothing on the site to show.

## Examples

The examples below were drawn by the scanner for the sample project in [`tests/fixtures/suspicious-node`](../tests/fixtures/suspicious-node), with `--banner all --banner-theme both`. They follow your GitHub theme.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-hero-light.svg">
    <img src="assets/banners/molosk-hero.svg" alt="hero banner: project name, the four ratings and the totals" width="100%">
  </picture>
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-summary-light.svg">
    <img src="assets/banners/molosk-summary.svg" alt="summary banner: ratings, vulnerabilities, libraries and code findings" width="80%">
  </picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-grade-light.svg"><img src="assets/banners/molosk-grade.svg" alt="grade badge"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-ratings-light.svg"><img src="assets/banners/molosk-ratings.svg" alt="ratings badge"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-vulns-light.svg"><img src="assets/banners/molosk-vulns.svg" alt="vulnerabilities badge"></picture>
</p>
<p align="center">
  <picture><source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-libs-light.svg"><img src="assets/banners/molosk-libs.svg" alt="libraries card" width="40%"></picture>
  <picture><source media="(prefers-color-scheme: light)" srcset="assets/banners/molosk-code-light.svg"><img src="assets/banners/molosk-code.svg" alt="code analysis card" width="40%"></picture>
</p>

## Models

These are the banners drawn by the scanner. The ones from the site have the same look and leave out the project name. The names are stable: they are used on the command line and in the file name, `molosk-<model>.svg`. `molosk banner --list` prints the list.

| Model | What it shows | Size |
| --- | --- | --- |
| `hero` | Wide strip for the top of the README: the dog, the project name, the four ratings, and the totals of vulnerabilities, libraries, and findings. | 1200×300 |
| `summary` | Summary card: the four ratings with the findings of each, vulnerabilities by severity, libraries (direct and transitive), and code findings. | 880×270 |
| `grade` | Compact badge with the overall grade, which is the worst of the four ratings (A to E). | height 34 |
| `ratings` | Compact badge with the four ratings: suspicion, security, reliability, and maintainability. | height 34 |
| `vulns` | Compact badge with the known vulnerabilities of the libraries: critical, high, moderate, and low. | height 34 |
| `libs` | Libraries card: total, vulnerable, no known flaw, not checked, direct, transitive, and private. | 432×244 |
| `code` | Code analysis card: findings by severity, the four ratings, lines of code, and duplication. | 432×244 |

- Only aggregate numbers go in: no file name, library name, or code snippet. Only what the scanner measures is shown. The 0 to 100 reputation score is computed by the Molosk platform after an upload and does **not** appear in the banners.
- Without an OSV lookup (`--offline`), vulnerabilities appear as "not checked", never as zero. With `--no-code` or `--no-deps`, the part that was not analyzed is shown as not analyzed.
- **Theme.** `--banner-theme dark` (default) writes `molosk-<model>.svg`; `light` writes `molosk-<model>-light.svg`; `both` writes both, and the README block uses `<picture>` so GitHub shows the one matching the reader's theme.
- **Language.** English, or the one chosen with `--lang`, `MOLOSK_LANG`, or `molosk.toml`. See [Languages](cli.md#languages).
- **Theme and language on the site.** The theme goes into the address (`&theme=light`). The images are in English; add `&lang=pt-BR` or `&lang=es` by hand outside the block if you need another language.
- **Files.** Self-contained SVG: no external font, no script, no external CSS, no `foreignObject`. It renders as an image on GitHub and Azure Repos. A file with unchanged content is not rewritten.
- **Date.** The scan date (day, in UTC) appears on `hero` and `summary`. With it, the file changes once a day even when the result is the same; `--banner-no-date` removes the date, so the same result always produces the same file.

`molosk banner --from molosk.json` draws the same banners from a saved `molosk scan --format json` report, without scanning again (`--model`, `--dir`, `--theme`, `--no-date`, `--summary`).

## The README block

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
| `--scanned DIR` | The folder given to `molosk scan`, when it was a subfolder of the project (`molosk scan api`, then `molosk readme . --scanned api`). |
| `--local` | Use the SVG files, even if the last scan opened the public report. |
| `--model MODELS` | Which ones to show. Default: the ones of the last scan, or all the ones in the folder. |
| `--link URL` | Address opened when a banner is clicked. Default: the public report, when the banners come from the site; no link with `--banner-local`. |
| `--check` | Do not write: exit with code 1 when the README needs to change. |

`molosk scan --upload` leaves the addresses of the report in `.molosk/public-report.json`, which is where `molosk readme` finds them. There is no need to commit this file. When it is missing (the upload failed, for example), a block that already shows the site is left as it is.

Wide models (`hero`, `summary`) take one line each; badges sit side by side; cards (`libs`, `code`) go in two columns.

## Pipeline summary

`--summary FILE` writes a Markdown summary with ratings, findings by severity, libraries, and vulnerabilities. It is meant for the run summary: `$GITHUB_STEP_SUMMARY` on GitHub Actions and `##vso[task.uploadsummary]` on Azure Pipelines. The SVGs are not suited for that, because the run summary does not show images from the repository.
