[← README](../README.md)

# Rules, severities, and ratings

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

## Dependencies and vulnerabilities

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
