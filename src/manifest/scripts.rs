//! Manifests that are build scripts: Gradle (`build.gradle`, `build.gradle.kts`),
//! Swift (`Package.swift`) and Elixir (`mix.exs`).
//!
//! The scripts are never run. What is read is the text: the dependency
//! declarations written the usual way. Anything computed by the script
//! (a version built at run time, a list assembled by a function) is not seen,
//! and the dependency is left out or stays with no version.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;

use super::{apply_lock, lockfile, plain_version, short, Dep};
use crate::i18n::t;

// `\x7b` is `{`, written so that the braces of this file stay balanced line by line
re!(gradle_deps_block, r"\bdependencies\s*\x7b");
re!(gradle_stmt, r#"^\s*["']?([A-Za-z_]\w*)["']?\s*[(\s]\s*(.+)$"#);
re!(gradle_coord, r#"["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::([^"':@]*))?(?:[:@][^"']*)?["']"#);
re!(gradle_map, r#"\bgroup\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["'](?:\s*,\s*version\s*[:=]\s*["']([^"']*)["'])?"#);
re!(gradle_kotlin, r#"\bkotlin\(\s*["']([A-Za-z0-9-]+)["'](?:\s*,\s*["']([^"']+)["'])?\s*\)"#);
re!(gradle_catalog_ref, r"\blibs\.([A-Za-z][A-Za-z0-9_.]*)");
re!(gradle_var, r#"(?m)^[ \t]*(?:(?:def|val|var|const[ \t]+val|ext\.|extra\.|project\.ext\.)[ \t]*)?([A-Za-z_]\w*)(?:[ \t]*:[ \t]*String)?[ \t]*=[ \t]*["']([^"'$\s]+)["'][ \t;]*\r?$"#);
re!(gradle_var_extra, r#"(?:\b(?:val|var)\s+([A-Za-z_]\w*)\s+by\s+extra\(\s*|\b(?:extra|ext)\[\s*["']([A-Za-z_]\w*)["']\s*\]\s*=\s*|\bset\(\s*["']([A-Za-z_]\w*)["']\s*,\s*)["']([^"'$\s]+)["']"#);
re!(swift_package, r"\.package\s*\(((?:[^()]|\([^()]*\))*)\)");
re!(swift_arg, r#"\b(url|path|id)\s*:\s*"([^"]*)""#);
re!(swift_exact, r#"(?:\bexact\s*:\s*|\.exact\s*\(\s*)"v?(\d[^"]*)""#);
re!(swift_from, r#"\bfrom\s*:\s*"v?(\d[^"]*)""#);
re!(mix_deps_fn, r"(?m)^[ \t]*defp?[ \t]+deps\b");
re!(mix_end, r"(?m)^[ \t]*end\b");
re!(mix_deps_kw, r"\bdeps:\s*\[");
re!(mix_tuple, r#"\{\s*:([a-z_][A-Za-z0-9_]*)\s*(?:,\s*"([^"]*)")?([^{}]*)\}"#);
re!(mix_only, r"\bonly:\s*(\[[^\]]*\]|:\w+)");
re!(mix_hex, r#"\bhex:\s*:"?([A-Za-z0-9_]+)"?"#);
re!(mix_local, r"\b(?:path|git|github|in_umbrella):");
re!(mix_pin, r"^(?:==\s*)?(\d[\w.+-]*)$");

// ---------- shared by the readers of build scripts ----------

/// Removes `//` and `/* */` comments, leaving the strings alone.
fn strip_comments(text: &str, quotes: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == q || c == '\n' {
                quote = None;
            }
            continue;
        }
        if quotes.contains(&c) {
            quote = Some(c);
        } else if c == '/' && chars.peek() == Some(&'/') {
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = ' ';
            for next in chars.by_ref() {
                if prev == '*' && next == '/' {
                    break;
                }
                if next == '\n' {
                    out.push('\n');
                }
                prev = next;
            }
            out.push(' ');
            continue;
        }
        out.push(c);
    }
    out
}

/// Text up to the bracket that closes the one already open before `s` (brackets
/// inside strings do not count). Without the closing one, everything.
fn balanced<'a>(s: &'a str, open: char, close: char, quotes: &[char]) -> &'a str {
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q || c == '\n' {
                quote = None;
            }
        } else if quotes.contains(&c) {
            quote = Some(c);
        } else if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return s.get(..i).unwrap_or(s);
            }
        }
    }
    s
}

// ---------- Maven: Gradle build files ----------

/// Line that separates the `gradle.lockfile` from the version catalog inside the
/// `lock` text of a Gradle build file.
const GRADLE_CATALOG_MARK: &str = "\n#:molosk:version-catalog\n";

/// A Gradle build file has two neighbours worth reading: the `gradle.lockfile` and
/// the version catalog (`gradle/libs.versions.toml`). `parse_manifest` takes a single
/// `lock` text, so both travel in it, joined here.
pub fn gradle_lock_text(lockfile: Option<&str>, catalog: Option<&str>) -> String {
    match catalog {
        Some(c) => format!("{}{GRADLE_CATALOG_MARK}{c}", lockfile.unwrap_or("")),
        None => lockfile.unwrap_or("").to_string(),
    }
}

/// Version catalog: what `libs.<alias>` stands for in a build file.
#[derive(Default)]
struct Catalog {
    versions: HashMap<String, String>,
    /// alias -> (`group:artifact`, version)
    libraries: HashMap<String, (String, Option<String>)>,
    bundles: HashMap<String, Vec<String>>,
}

/// Aliases are written with `-`, `_` or `.` and used with dots: `libs.foo.bar`.
fn catalog_key(alias: &str) -> String {
    alias.replace(['-', '_'], ".")
}

fn catalog_section<'a>(doc: &'a toml::Table, name: &str) -> impl Iterator<Item = (&'a String, &'a toml::Value)> {
    doc.get(name).and_then(|t| t.as_table()).into_iter().flatten()
}

fn gradle_catalog(text: &str) -> Catalog {
    let mut cat = Catalog::default();
    let Ok(doc) = text.parse::<toml::Table>() else { return cat };
    // a version is a string or a rich one: `{ strictly = "1.2.3" }`
    let rich = |v: &toml::Value| -> Option<String> {
        v.as_str().map(str::to_string).or_else(|| ["strictly", "require", "prefer"].iter().find_map(|k| v.get(*k).and_then(|x| x.as_str()).map(str::to_string)))
    };
    for (alias, v) in catalog_section(&doc, "versions") {
        if let Some(v) = rich(v) {
            cat.versions.insert(catalog_key(alias), v);
        }
    }
    for (alias, v) in catalog_section(&doc, "libraries") {
        let entry = match v {
            // "group:artifact:version"
            toml::Value::String(s) => {
                let mut parts = s.splitn(3, ':');
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(g), Some(a), version) => Some((format!("{g}:{a}"), version.map(str::to_string))),
                    _ => None,
                }
            }
            // { module = "group:artifact", version.ref = "alias" }, or group + name
            toml::Value::Table(t) => {
                let field = |k: &str| t.get(k).and_then(|x| x.as_str());
                let module = field("module").map(str::to_string).or_else(|| Some(format!("{}:{}", field("group")?, field("name")?)));
                let version = t.get("version").and_then(|ver| match ver.get("ref").and_then(|r| r.as_str()) {
                    Some(r) => cat.versions.get(&catalog_key(r)).cloned(),
                    None => rich(ver),
                });
                module.map(|m| (m, version))
            }
            _ => None,
        };
        if let Some(e) = entry {
            cat.libraries.insert(catalog_key(alias), e);
        }
    }
    for (alias, v) in catalog_section(&doc, "bundles") {
        let libraries = v.as_array().into_iter().flatten().filter_map(|x| x.as_str()).map(catalog_key).collect();
        cat.bundles.insert(catalog_key(alias), libraries);
    }
    cat
}

/// Version written in a build file: as it is, or a variable (`$okhttpVersion`,
/// `${okhttpVersion}`, `${libs.versions.okhttp.get()}`) set in the same file or in the catalog.
fn gradle_version(raw: &str, vars: &HashMap<String, String>, catalog: &Catalog) -> Option<String> {
    let raw = raw.trim();
    let expr = raw.strip_prefix("${").and_then(|e| e.strip_suffix('}')).or_else(|| raw.strip_prefix('$'));
    let value = match expr {
        Some(e) => {
            let e = e.trim();
            match e.strip_prefix("libs.versions.") {
                Some(alias) => catalog.versions.get(&catalog_key(alias.strip_suffix(".get()").unwrap_or(alias)))?.clone(),
                // `rootProject.ext.okhttpVersion`: the last name is the variable
                None => vars.get(e.rsplit('.').next().unwrap_or(e))?.clone(),
            }
        }
        None => raw.to_string(),
    };
    plain_version().is_match(&value).then_some(value)
}

/// One statement of a `dependencies { }` block: `implementation 'g:a:v'`,
/// `api("g:a:v")`, `testImplementation group: 'g', name: 'a', version: 'v'`,
/// `implementation(kotlin("stdlib"))`, `implementation(libs.some.library)`.
fn gradle_statement(stmt: &str, vars: &HashMap<String, String>, catalog: &Catalog, out: &mut Vec<Dep>) {
    let Some(m) = gradle_stmt().captures(stmt) else { return };
    let (config, rest) = (&m[1], &m[2]);
    // testImplementation, androidTestImplementation, kaptTest...
    let dev = config.to_ascii_lowercase().contains("test");
    let mut push = |group: &str, artifact: &str, version: Option<&str>| {
        let declared = version.map(str::trim).filter(|v| !v.is_empty());
        out.push(Dep::new("maven", &format!("{group}:{artifact}"), declared.and_then(|v| gradle_version(v, vars, catalog)), declared.unwrap_or("*"), dev));
    };
    if let Some(c) = gradle_coord().captures(rest) {
        push(&c[1], &c[2], c.get(3).map(|v| v.as_str()));
    } else if let Some(c) = gradle_map().captures(rest) {
        push(&c[1], &c[2], c.get(3).map(|v| v.as_str()));
    } else if let Some(c) = gradle_kotlin().captures(rest) {
        // `kotlin("stdlib")` is short for org.jetbrains.kotlin:kotlin-stdlib
        push("org.jetbrains.kotlin", &format!("kotlin-{}", &c[1]), c.get(2).map(|v| v.as_str()));
    } else if let Some(c) = gradle_catalog_ref().captures(rest) {
        let alias = c[1].trim_end_matches('.');
        let alias = alias.strip_suffix(".get").unwrap_or(alias);
        if alias.starts_with("plugins.") || alias.starts_with("versions.") {
            return;
        }
        let declared = format!("libs.{alias}");
        let libraries = match alias.strip_prefix("bundles.").and_then(|b| catalog.bundles.get(&catalog_key(b))) {
            Some(bundle) => bundle.clone(),
            None => vec![catalog_key(alias)],
        };
        for lib in libraries {
            match catalog.libraries.get(&lib) {
                Some((module, version)) => out.push(Dep::new("maven", module, version.clone().filter(|v| plain_version().is_match(v)), &declared, dev)),
                // not in the catalog, or no catalog to read: listed as written, with no version
                None => out.push(Dep::new("maven", &format!("libs.{lib}"), None, &declared, dev)),
            }
        }
    }
}

pub(super) fn parse_gradle(text: &str, lock: Option<&str>, out: &mut Vec<Dep>) {
    let (locked, catalog) = match lock.map(|l| l.split_once(GRADLE_CATALOG_MARK)) {
        Some(Some((l, c))) => (Some(l), Some(c)),
        Some(None) => (lock, None),
        None => (None, None),
    };
    let catalog = catalog.map(gradle_catalog).unwrap_or_default();
    let quotes = ['"', '\''];
    let code = strip_comments(text, &quotes);
    // versions kept in variables of the build file itself
    let mut vars: HashMap<String, String> = HashMap::new();
    for m in gradle_var().captures_iter(&code) {
        vars.entry(m[1].to_string()).or_insert_with(|| m[2].to_string());
    }
    for m in gradle_var_extra().captures_iter(&code) {
        if let Some(name) = m.get(1).or_else(|| m.get(2)).or_else(|| m.get(3)) {
            vars.entry(name.as_str().to_string()).or_insert_with(|| m[4].to_string());
        }
    }
    let mut end = 0;
    for m in gradle_deps_block().find_iter(&code) {
        if m.start() < end {
            continue; // inside the block just read
        }
        let body = balanced(code.get(m.end()..).unwrap_or(""), '{', '}', &quotes);
        end = m.end() + body.len();
        let mut stmt = String::new();
        for line in body.split(['\n', ';']) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if !stmt.is_empty() {
                stmt.push(' ');
            }
            stmt.push_str(line);
            // a call or a map notation may go on in the next line
            if stmt.ends_with('(') || stmt.ends_with(',') {
                continue;
            }
            gradle_statement(&stmt, &vars, &catalog, out);
            stmt.clear();
        }
        if !stmt.is_empty() {
            gradle_statement(&stmt, &vars, &catalog, out);
        }
    }
    if let Some(l) = locked {
        apply_lock("maven", out, &lockfile::gradle_lockfile(l));
    }
}

// ---------- Swift: Package.swift ----------

/// Name of a Swift package: the address of its repository without the scheme, the
/// user and the `.git` ending (`github.com/apple/swift-nio`), which is how OSV
/// names them. `None` when the text is not the address of a repository.
pub(super) fn swift_name(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((_, rest)) => (true, rest),
        None => (false, url),
    };
    let rest = match rest.split_once('@') {
        Some((user, host)) if !user.contains('/') => host,
        _ => rest,
    };
    // `git@github.com:owner/repo.git`
    let rest = if scheme { rest.to_string() } else { rest.replacen(':', "/", 1) };
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix(".git").unwrap_or(rest).trim_end_matches('/');
    let host = rest.split('/').next().unwrap_or("");
    (rest.contains('/') && host.contains('.') && !host.starts_with('.') && !rest.contains(char::is_whitespace)).then(|| rest.to_string())
}

pub(super) fn parse_swift(text: &str, out: &mut Vec<Dep>) {
    let code = strip_comments(text, &['"']);
    for m in swift_package().captures_iter(&code) {
        let args = m.get(1).map_or("", |a| a.as_str());
        let Some(addr) = swift_arg().captures(args) else { continue };
        let (kind, value) = (&addr[1], &addr[2]);
        let name = match kind {
            "url" => swift_name(value),
            "id" => Some(value.to_string()), // package registry identity
            _ => None,
        };
        let Some(name) = name else {
            // a folder: `path:`, or an address that is not a repository
            let folder = value.trim_end_matches('/').rsplit('/').next().filter(|f| !f.is_empty()).unwrap_or(value);
            let mut d = Dep::new("swift", folder, None, &short(value, 60), false);
            d.local = true;
            out.push(d);
            continue;
        };
        // what follows the address is the requirement
        let after = addr.get(0).and_then(|a| args.get(a.end()..)).unwrap_or("");
        let req = after.trim_start_matches([',', ' ', '\t', '\r', '\n']).split_whitespace().collect::<Vec<_>>().join(" ");
        let req = req.trim_end_matches([',', ' ']);
        // `exact:` pins; `from:` (up to the next major or minor) starts at that version;
        // a branch, a revision or an explicit range have no version to look up
        let version = swift_exact().captures(req).or_else(|| swift_from().captures(req)).map(|c| c[1].to_string());
        let declared = if req.is_empty() { "*".to_string() } else { short(req, 60) };
        out.push(Dep::new("swift", &name, version, &declared, false));
    }
}

// ---------- Elixir: mix.exs ----------

/// Removes `#` comments, leaving the ones inside "strings" alone.
fn strip_hash_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let mut in_string = false;
        let mut cut = line.len();
        for (i, c) in line.char_indices() {
            match c {
                '"' => in_string = !in_string,
                '#' if !in_string => {
                    cut = i;
                    break;
                }
                _ => {}
            }
        }
        out.push_str(line.get(..cut).unwrap_or(line));
        out.push('\n');
    }
    out
}

pub(super) fn parse_mix(text: &str, out: &mut Vec<Dep>) {
    let code = strip_hash_comments(text);
    // the list of dependencies: what `deps/0` returns, or `deps: [...]` in the project
    let mut lists: Vec<&str> = Vec::new();
    for m in mix_deps_fn().find_iter(&code) {
        let rest = code.get(m.end()..).unwrap_or("");
        let body = rest.get(..mix_end().find(rest).map_or(rest.len(), |e| e.start())).unwrap_or(rest);
        if let Some(i) = body.find('[') {
            lists.push(balanced(rest.get(i + 1..).unwrap_or(""), '[', ']', &['"']));
        }
    }
    if lists.is_empty() {
        for m in mix_deps_kw().find_iter(&code) {
            lists.push(balanced(code.get(m.end()..).unwrap_or(""), '[', ']', &['"']));
        }
    }
    for list in lists {
        // {:name, "~> 1.0"}, {:name, "~> 1.0", only: :dev}, {:name, path: "../name"}
        for m in mix_tuple().captures_iter(list) {
            let options = m.get(3).map_or("", |x| x.as_str());
            // `hex: :package` when the package has another name on Hex
            let name = mix_hex().captures(options).map(|c| c[1].to_string()).unwrap_or_else(|| m[1].to_string());
            // `only: :dev`, `only: [:dev, :test]`: not part of what runs in production
            let dev = mix_only().captures(options).is_some_and(|c| !c[1].contains(":prod"));
            if mix_local().is_match(options) {
                let mut d = Dep::new("hex", &name, None, t!("dep.path_or_git"), dev);
                d.local = true;
                out.push(d);
                continue;
            }
            let spec = m.get(2).map_or("", |x| x.as_str().trim());
            let version = mix_pin().captures(spec).map(|c| c[1].to_string());
            out.push(Dep::new("hex", &name, version, if spec.is_empty() { "*" } else { spec }, dev));
        }
    }
}
