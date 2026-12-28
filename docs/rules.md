[← README](../README.md)

# Rules, severities, and ratings

`molosk rules` prints the catalog: 303 rules, each with its type, severity, what it means, how to fix it, the languages it looks at, and the standards it maps to. The types follow SonarQube and Qodana, plus Molosk's own type:

| Type | Equivalent to | What it is |
| --- | --- | --- |
| `suspeita` (43 rules) | Molosk's own | Suspicious behavior: techniques to hide or trigger malicious code, such as obfuscation, dynamic execution, run-time downloads, hidden addresses, secret harvesting, install hooks, persistence, evasion, sabotage, and mining. |
| `vuln` (25) | Vulnerability / Security | Code that can be exploited: hardcoded secrets; SQL, NoSQL, command, LDAP, XPath, XML, template, and header injection; request forgery; open redirects; TLS without validation; insecure deserialization. |
| `hotspot` (77) | Security Hotspot | Code that needs human review: unsanitized HTML, `http://`, weak cryptography and password hashing, cookies, CORS, CSRF, uploads, permissions, data in logs and error pages, containers, clusters, cloud resources, and pipelines. |
| `bug` (64) | Bug / Probable bugs | Programming mistakes: null dereferences, conditions that are always true, dead and unreachable code, loops that never end, results thrown away, leaks, use after release, locks, and lost updates. |
| `smell` (94) | Code Smell | Maintenance: size, complexity, nesting, duplication, names, unused code, dead stores, exception handling, performance habits, design, and tests. |

The type id `suspeita` is a fixed machine value; its English label is "Suspicious behavior".

16 of the rules are optional: they run only with the `strict` profile or when the project turns them on. See [Choosing the rules](configuration.md#choosing-the-rules), and [Rules of your own](configuration.md#rules-of-your-own) to add checks to the catalog.

## Languages

`molosk rules --languages` prints this list, and `molosk rules --language go` the rules of one language.

| Language or file type | Code | Rules |
| --- | --- | --- |
| JavaScript | `js` | 201 |
| Python | `py` | 197 |
| Rust | `rs` | 116 |
| C# | `cs` | 199 |
| Shell | `sh` | 74 |
| PowerShell | `ps` | 86 |
| MSBuild | `msbuild` | 21 |
| Java | `java` | 205 |
| Kotlin | `kt` | 175 |
| Scala | `scala` | 157 |
| Groovy | `groovy` | 168 |
| Go | `go` | 157 |
| PHP | `php` | 170 |
| Ruby | `rb` | 124 |
| Swift | `swift` | 116 |
| Objective-C | `objc` | 136 |
| C | `c` | 141 |
| C++ | `cpp` | 154 |
| Dart | `dart` | 133 |
| Lua | `lua` | 79 |
| Perl | `pl` | 81 |
| R | `r` | 78 |
| Elixir | `ex` | 82 |
| Visual Basic | `vb` | 86 |
| SQL | `sql` | 73 |
| HTML | `html` | 11 |
| Dockerfile | `docker` | 20 |
| Terraform | `tf` | 12 |
| Kubernetes | `k8s` | 25 |
| Docker Compose | `compose` | 17 |
| CloudFormation | `cfn` | 13 |
| GitHub Actions | `gha` | 15 |
| CI pipeline | `ci` | 10 |
| YAML | `yaml` | 12 |
| Config | `conf` | 13 |

A file is recognized by its name and extension, and a YAML or JSON file by what it holds: a Kubernetes manifest, a Compose file, a CloudFormation template, a workflow.

## How a finding is found

The scanner has no compiler and no type information. It reads each file in five ways, from the simplest to the widest:

1. **Expressions on a line.** Most rules are one or more regular expressions. A rule may look at the line as written, or at the *code view*: the same line with comments and the contents of strings blanked, position by position, so that a word inside a string or a comment is not taken for code.
2. **The shape of the code.** The scanner finds where functions, classes, loops, and branches start and end in every language it reads. That is what measures size, complexity, and nesting per function, and what finds unreachable code, unused variables and parameters, dead stores, resources that are not released, and locks that are not given back.
3. **Request data followed through variables.** Inside a function, a value that comes from the request (a parameter of a route handler, `req.body`, `$_GET`...) is followed through assignments, string building, and loops until it reaches a query, a command, a path, a redirect, or another place where it is dangerous. A conversion, an escape, or a check ends the trail. The trail goes one call away, into a function of the same file. A project can name its own sources of request data and its own sanitizers.
4. **The project as a whole.** Imports that form a cycle, dependencies the project forbids, duplicated blocks, and identical functions.
5. **Infrastructure files as structures.** Dockerfiles, Compose files, Kubernetes manifests, Terraform, CloudFormation, and pipelines are read as what they are (instructions, resources, keys), not as lines of text.

## Standards

Every rule that has an equivalent in a standard carries it as a tag. `molosk rules --tag owasp-a03` lists the rules of one item, `tag:` selectors turn them on and off in `molosk.toml`, and the SARIF and HTML reports show the tags next to each finding.

| Standard | Tag | Rules |
| --- | --- | --- |
| OWASP Top 10 (2021) | `owasp-a01` to `owasp-a10` | 77 |
| OWASP Mobile Top 10 | `owasp-m1` to `owasp-m10` | 13 |
| CWE | `cwe-89`, `cwe-476`... | 174 |
| CWE Top 25 | `cwe-top25` | 33 |
| PCI DSS 4.0 | `pci-6.2.4`... | 27 |
| DISA STIG (application security) | `stig-apsc-dv-002540`... | 7 |
| SEI CERT (C, C++, Java) | `cert-err33-c`... | 52 |
| MISRA C and C++ | `misra-c2012-17.7`... | 17 |
| AUTOSAR C++14 | `autosar-a15-3-4`... | 1 |
| ISO/IEC TS 17961 | `iso17961-syscall`... | 11 |
| SonarQube rule ids | `sonar-s2259`... | 153 |
| Coverity checkers | `coverity-forward_null`... | 62 |

The Sonar and Coverity tags name the rule or checker that looks for the same problem; they do not say the two tools find the same cases.

## Severities and ratings

Severities: `blocker`, `critical`, `major`, `minor`, `info`.

Ratings from A to E:

- **Suspicion**, **Security**, and **Reliability**: the worst finding of type `suspeita`, `vuln`, and `bug`. A: none. B: minor. C: major. D: critical. E: blocker. Security hotspots do not affect the ratings.
- **Maintainability**: estimated time to fix the code smells divided by the cost of writing the code (30 s per line). A: up to 5%. B: up to 10%. C: up to 20%. D: up to 50%. E: above that.

**Technical debt** is that estimated time: each code smell has a number of minutes, counted once per file where the rule is found. The four measures of a function (C020 length, C021 paths, C022 cognitive complexity, C023 nesting) are fixed by the same refactoring, so together they count once per file. The report shows the total, the ratio, and the defect density (bugs and vulnerabilities per 1,000 lines of code).

Combined rules look at the whole file: S061 (install script with network, shell, or dynamic execution), S080 (reads secrets and accesses the network), S081 (large encoded block with `eval`), S052 (collects several kinds of machine data in a file with network access).

## Dependencies and vulnerabilities

| Stack | Files | Lock file read |
| --- | --- | --- |
| npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| PyPI | `requirements*.txt`, `pyproject.toml` (PEP 621, groups, and Poetry), `Pipfile` | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` |
| crates.io | `Cargo.toml` | `Cargo.lock` |
| NuGet | `.csproj`, `.fsproj`, `.vbproj`, `Directory.Packages.props`, `Directory.Build.props`, `packages.config` | `packages.lock.json` |
| Packagist | `composer.json` | `composer.lock` |
| Go | `go.mod` | `go.mod` itself pins the versions |
| Maven | `pom.xml` (with `${...}` properties), `build.gradle`, `build.gradle.kts`, and the version catalog | `gradle.lockfile` |
| RubyGems | `Gemfile` | `Gemfile.lock` |
| Pub (Dart) | `pubspec.yaml` | `pubspec.lock` |
| Swift | `Package.swift` | `Package.resolved` |
| Hex (Elixir) | `mix.exs` | `mix.lock` |

A lock file gives the exact version of each direct dependency and adds the transitive ones. Build scripts (Gradle, `Package.swift`, `mix.exs`) are read as text and never run: a version computed by the script is not seen.

Without `--offline`, the scanner queries [OSV](https://osv.dev) and shows, per dependency, the vulnerabilities open in the version in use, with severity and the version that fixes each one. A lookup is only possible when the exact version is known, either declared as a fixed version or resolved by a lock file. The others appear as "version not pinned". A package that OSV lists as malicious (`MAL-` advisories) is shown apart, as critical.

Licenses, the license policy, and the software bill of materials (CycloneDX or SPDX) are described in [Licenses](configuration.md#licenses).

## Limits

- **The analysis is static and heuristic.** There is no compiler behind it: no types, no resolved names, no build. **False positives and false negatives happen.** Treat findings as points to review, not as proof, and use [`molosk-ignore`](configuration.md#leaving-findings-out) with a reason where a finding does not apply.
- **Flow analysis is local.** Request data is followed inside one function and one call away in the same file. It is not followed across files, through fields of objects, or through collections. It knows the request objects, conversions, and escapes of the common frameworks; the project names its own in [`[flow]`](configuration.md#request-data-of-the-project).
- **Null, bounds, overflow, leaks, and locks are found by their usual shapes**, not by proving a path: a value compared with null and then used, a resource opened and not closed in the same function, two locks taken in opposite orders in the same file. What depends on values known only at run time is not found.
- **Memory rules for C and C++** (use after free, double free, buffer sizes) see one function at a time. They do not replace a compiler's analyzer or a sanitizer.
- **Complexity is counted from keywords.** Cognitive complexity follows the published definition closely but not exactly. The numbers are good for comparing versions of the same project, not for comparing with other tools.
- **Import cycles** are found where an import names a file: JavaScript and TypeScript, Python, Java, Kotlin, Scala, Groovy, C, C++, Objective-C, Dart, PHP, and Ruby. Namespaces of C# and packages of Go do not name files, so there are no cycles to find there.
- **Coverage is read, not measured.** The scanner reads the report the tests left; it runs no test. Coverage of new code only is not computed.
- **Licenses** are known where the lock file states them: `package-lock.json` and `composer.lock`.
- **Standards are a mapping, not a certification.** A tag says which item of a standard a rule relates to. It does not say the project complies with it, and MISRA, AUTOSAR, CERT, and DISA STIG have many rules that need a compiler and are not in the catalog.
- Most rules for the languages added after the first six were validated on hand-written cases and on the code available where the scanner is developed. Expect more false positives there than in JavaScript, TypeScript, Python, Rust, C#, and shell, and please report them.
- Files that describe the patterns themselves (rule catalogs, signature lists, security training material) trigger the rules they describe. Use `exclude` for them.
- Duplication compares blocks of 8 identical lines (trimmed), across the whole project.
- Without a lock file, only exactly declared versions are looked up on OSV.
- Up to 20,000 code files and 400 dependency files per run; up to 600 vulnerabilities with details.
- On upload: a body of up to 2 MB, 20,000 dependencies, and 20,000 finding locations. Anything beyond that is left out, with a warning. Dependencies whose name is outside the pattern accepted by the API are also left out of the upload. Coverage, licenses, and what the project left out are never part of the upload.
- The library reputation score (0 to 100) is computed by the Molosk platform after an upload. The local scanner shows known vulnerabilities, not reputation.
- The binary embeds the expressions that describe malware techniques. Some antivirus products on Windows may flag an unsigned binary as suspicious (a false positive). If that happens, ask your security team for an exception for the file, or sign the binary.
- There is no prebuilt macOS binary yet.
