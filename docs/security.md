[← README](../README.md)

# Security model

The scanner is built so that the analysis itself is never a data leak.

1. **The code does not leave the machine.** The whole analysis runs locally, with the scanner's own engine. There is no mode that sends source code, snippets, or file contents.
2. **Without `--upload`, nothing goes to the Molosk dashboard.** The upload is optional and requested on each run.
3. **`--offline` makes no network calls.**
4. **What goes to OSV** (unless `--offline`): only the ecosystem, name, and version of the dependencies. Nothing about the project: no name, no path, no code, no dashboard token.
5. **Private libraries are never looked up.** Dependencies matching the `private` patterns in `molosk.toml` are not sent to OSV or to any other external service, and appear as "private" in the report. Local dependencies (path, git, workspace) are not looked up either.
6. **What comes back from the dashboard.** While it waits for the platform analysis, the scanner only reads the situation of its own upload and the totals. An answer cannot change files or send the token to another address.
7. **What goes to the dashboard with `--upload`**: the `molosk.scan/1` body, built field by field:
   - project: name, repository address (without user and password), branch, and commit;
   - scanner: version, system, and architecture;
   - ratings, metrics, counts by type and severity, counts by rule;
   - dependency list: ecosystem, name, version, use (`prod`/`dev`), direct or transitive, and the file that declares it;
   - `findings`: `null`. With `--with-locations`, the list of `{ rule, file, line }`.

   Never sent: code snippets, file contents, the local folder, vulnerability details. Private libraries are part of the uploaded dependency list, because the dashboard shows you your own; by the platform contract they stay only in the owner's document and never enter the public base.
8. **The token stays out of the project, and the project cannot move it.** `molosk login` writes the address and the token to the user's configuration folder. `molosk.toml` does not accept a token, and its `server` key cannot send your token anywhere: the token only goes to the address you gave yourself (see [Dashboard access](configuration.md#dashboard-access)), over `https://`, and never along a redirect.
9. **Nothing is written through a symbolic link.** The scanned folder may carry links planted by somebody else. Whatever the scanner writes inside the project (the README, `.molosk/banners` and each SVG, `.molosk/public-report.json`, `molosk.toml`, and `--output`, `--summary`, or `--banner-dir` when they point into the project) is refused when the target is a symbolic link or when its real location is outside the project folder. A path that does not go through the project, such as `--summary "$RUNNER_TEMP/molosk.md"`, is your explicit choice and is written as given. The scan itself does not follow links either: a linked file or folder is not read.
10. **Names are plain text.** The project name goes into the README title, the Markdown summary, and the SVG banners as a single line, with control characters removed and Markdown and HTML neutralized.
11. **Secrets found are not copied.** For rules V001 and V002 the value is hidden even in the local report.
12. **The container runs unprivileged.** The image runs as a non-root user, and the Compose service mounts the scanned folder read-only, with a read-only root filesystem and no capabilities.

> [!IMPORTANT]
> The installers download only over `https://` and verify the SHA-256 of the archive against `manifest.json`, served from the same address. That protects against a corrupted download and against tampering on the network, not against a compromised download address. Review [`install.sh`](../install.sh) or [`install.ps1`](../install.ps1) before piping them into a shell when that matters to you.
