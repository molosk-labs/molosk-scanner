//! Lock file readers.
//!
//! Pure text parsers: each one lists the packages a lock file resolved. They are
//! tolerant on purpose: a malformed file, or one in a layout that is not known,
//! yields fewer packages (or none), never an error or a panic.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use super::npm_local;
use super::scripts::swift_name;

re!(npm_name, r"^(?:@[A-Za-z0-9~][\w.~-]*/)?[A-Za-z0-9~][\w.~-]*$");
re!(npm_version, r"^\d+\.\d+\.\d+[\w.+-]*$");
re!(gem_spec, r"^([A-Za-z0-9_.-]+) \(([^)\s]+)\)$");
// `\x7b` is `{`, written so that the braces of this file stay balanced line by line
re!(mix_locked, r#""[^"]+":\s*\x7b:hex,\s*:"?([A-Za-z0-9_]+)"?,\s*"([^"]+)""#);

/// One registry package resolved by a lock file.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Locked {
    pub name: String,
    pub version: String,
    pub dev: bool,
    /// License stated by the lock file (Composer).
    pub license: Option<String>,
}

/// What a lock file resolved.
#[derive(Debug, Default)]
pub(super) struct LockData {
    /// Registry packages, direct and transitive. Local ones (path, git, workspace) are left out.
    pub packages: Vec<Locked>,
    /// npm only: the version resolved for what the manifest declares, by dependency
    /// key (pnpm) or by `key@range` (yarn). Tells several versions of one package apart.
    pub pinned: HashMap<String, String>,
}

impl LockData {
    fn push(&mut self, name: &str, version: &str, dev: bool) {
        self.packages.push(Locked { name: name.to_string(), version: version.to_string(), dev, license: None });
    }
}

fn starts_with_digit(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn json(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    for q in ['"', '\''] {
        if let Some(inner) = s.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return inner;
        }
    }
    s
}

// ---------- YAML, as far as lock files and pubspec.yaml need it ----------

/// One `key: value` line: indentation, key and value (both without quotes).
/// List items, comments and anything else give `None`.
fn yaml_line(line: &str) -> Option<(usize, &str, &str)> {
    let body = line.trim_start_matches([' ', '\t']);
    let indent = line.len() - body.len();
    let body = body.trim_end();
    if body.is_empty() || body.starts_with(['#', '-']) {
        return None;
    }
    let (key, rest) = match body.chars().next() {
        // a quoted key may hold `:` (`'@babel/core@7.20.0':`)
        Some(q @ ('"' | '\'')) => {
            let inner = body.get(1..)?;
            let end = inner.find(q)?;
            (inner.get(..end)?, inner.get(end + 1..)?.trim_start().strip_prefix(':')?)
        }
        // otherwise the key ends at the first ": ", or at the ":" that closes the line
        _ => match body.find(": ") {
            Some(i) => (body.get(..i)?, body.get(i + 1..)?),
            None => (body.strip_suffix(':')?, ""),
        },
    };
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    let mut value = rest.trim();
    if !value.starts_with(['"', '\'']) {
        if let Some(i) = value.find(" #") {
            value = value.get(..i)?.trim_end();
        }
    }
    Some((indent, key, unquote(value)))
}

/// Calls `f(path, key, value)` for each `key: value` line, where `path` holds the
/// keys of the blocks around it, found by the indentation.
pub(super) fn yaml_walk<'a>(text: &'a str, mut f: impl FnMut(&[&'a str], &'a str, &'a str)) {
    let mut indents: Vec<usize> = Vec::new();
    let mut path: Vec<&'a str> = Vec::new();
    for line in text.lines() {
        let Some((indent, key, value)) = yaml_line(line) else { continue };
        while indents.last().is_some_and(|i| *i >= indent) {
            indents.pop();
            path.pop();
        }
        f(&path, key, value);
        indents.push(indent);
        path.push(key);
    }
}

// ---------- npm: yarn.lock and pnpm-lock.yaml ----------

/// `yarn.lock` or `pnpm-lock.yaml`, told apart by the content
/// (`package-lock.json` is JSON and is read by the manifest reader itself).
pub(super) fn npm_text_lock(text: &str) -> LockData {
    if text.lines().take(64).any(|l| l.starts_with("lockfileVersion:")) {
        pnpm_lock(text)
    } else {
        yarn_lock(text)
    }
}

#[derive(Default)]
struct YarnEntry {
    /// `name@range` of everything this entry answers for.
    descriptors: Vec<String>,
    field_indent: usize,
    version: String,
    /// Berry: `name@protocol:version` of what was resolved.
    resolution: String,
    /// Berry: `soft` for workspaces, links and portals.
    link_type: String,
}

/// Splits `name@range`; the `@` that opens a scope does not count.
fn split_descriptor(d: &str) -> Option<(&str, &str)> {
    let at = d.char_indices().skip(1).find(|&(_, c)| c == '@')?.0;
    Some((d.get(..at)?, d.get(at + 1..)?))
}

/// Range that does not come from the registry.
fn yarn_local(range: &str) -> bool {
    npm_local().is_match(range) || ["portal:", "patch:", "exec:"].iter().any(|p| range.starts_with(p))
}

fn yarn_flush(entry: Option<YarnEntry>, data: &mut LockData) {
    let Some(e) = entry else { return };
    if !npm_version().is_match(&e.version) {
        return;
    }
    let Some((key, range)) = e.descriptors.first().and_then(|d| split_descriptor(d)) else { return };
    let plain = range.strip_prefix("npm:").unwrap_or(range);
    // the package behind the entry: Berry names it in `resolution`; on classic
    // it is the key itself, or the target of an `npm:` alias
    let (name, registry) = if e.resolution.is_empty() {
        match split_descriptor(plain) {
            Some((target, r)) if range.starts_with("npm:") => (target, !yarn_local(r)),
            _ => (key, !yarn_local(plain)),
        }
    } else {
        match split_descriptor(&e.resolution) {
            Some((n, r)) => (n, r.starts_with("npm:")),
            None => return,
        }
    };
    if !registry || e.link_type == "soft" || !npm_name().is_match(name) {
        return;
    }
    for d in &e.descriptors {
        if let Some((k, r)) = split_descriptor(d) {
            data.pinned.insert(format!("{k}@{}", r.strip_prefix("npm:").unwrap_or(r)), e.version.clone());
        }
    }
    data.push(name, &e.version, false);
}

/// `yarn.lock`, classic (v1) and Berry (v2 and later). Both are a list of entries
/// at the left margin (`"name@range", "name@other-range":`) with indented fields.
fn yarn_lock(text: &str) -> LockData {
    let mut data = LockData::default();
    let mut cur: Option<YarnEntry> = None;
    for line in text.lines() {
        let body = line.trim_start_matches([' ', '\t']);
        let indent = line.len() - body.len();
        let body = body.trim_end();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        if indent == 0 {
            yarn_flush(cur.take(), &mut data);
            let head = body.strip_suffix(':').unwrap_or(body);
            if head != "__metadata" {
                let descriptors = head.replace('"', "").split(',').map(|d| d.trim().to_string()).filter(|d| !d.is_empty()).collect();
                cur = Some(YarnEntry { descriptors, ..Default::default() });
            }
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        if e.field_indent == 0 {
            e.field_indent = indent;
        }
        if indent != e.field_indent {
            continue; // deeper lines list what the package itself depends on
        }
        // classic: `version "1.2.3"`; Berry: `version: 1.2.3`
        let Some((field, value)) = body.split_once([' ', ':']) else { continue };
        let value = unquote(value.trim_start_matches([':', ' ']));
        match field {
            "version" => e.version = value.to_string(),
            "resolution" => e.resolution = value.to_string(),
            "linkType" => e.link_type = value.to_string(),
            _ => {}
        }
    }
    yarn_flush(cur.take(), &mut data);
    data
}

/// Key of a `packages` entry: `name@version` on lock v6 and v9 (v6 with a leading
/// `/`), `/name/version` on v5. A peer suffix may follow: `(react@18.2.0)`, `_react@18.2.0`.
fn pnpm_package(key: &str) -> Option<(&str, &str)> {
    let key = key.strip_prefix('/').unwrap_or(key);
    let key = key.split('(').next().unwrap_or(key);
    let at = key.rfind('@').filter(|&i| i > 0).and_then(|i| Some((key.get(..i)?, key.get(i + 1..)?)));
    let slash = key.rsplit_once('/');
    [at, slash].into_iter().flatten().find_map(|(name, version)| {
        let version = version.split('_').next().unwrap_or(version);
        (npm_name().is_match(name) && npm_version().is_match(version)).then_some((name, version))
    })
}

/// Version an importer resolved: `4.18.2`, with a peer suffix, or the package an
/// alias points to (`/lodash@4.17.21`). Links to other workspace projects give `None`.
fn pnpm_version(value: &str) -> Option<String> {
    let v = value.split('(').next().unwrap_or(value);
    if starts_with_digit(v) {
        let v = v.split('_').next().unwrap_or(v);
        return npm_version().is_match(v).then(|| v.to_string());
    }
    pnpm_package(v).map(|(_, version)| version.to_string())
}

/// `pnpm-lock.yaml`, lock v5, v6 and v9.
fn pnpm_lock(text: &str) -> LockData {
    const SECTIONS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];
    let mut data = LockData::default();
    // index of the package the lines being read belong to
    let mut current: Option<usize> = None;
    yaml_walk(text, |path, key, value| match path {
        // what the project declares: at the top (single project) or under `importers` → `.`
        // v5: `express: 4.18.2`
        [s] | ["importers", ".", s] if SECTIONS.contains(s) && !value.is_empty() => {
            if let Some(v) = pnpm_version(value) {
                data.pinned.insert(key.to_string(), v);
            }
        }
        // v6 and v9: `express:` with `specifier:` and `version:` below
        [s, name] | ["importers", ".", s, name] if SECTIONS.contains(s) && key == "version" => {
            if let Some(v) = pnpm_version(value) {
                data.pinned.insert(name.to_string(), v);
            }
        }
        ["packages"] => {
            current = pnpm_package(key).map(|(name, version)| {
                data.push(name, version, false);
                data.packages.len() - 1
            });
        }
        // v5 and v6 say which packages only development needs; v9 does not
        ["packages", _] if key == "dev" && value == "true" => {
            if let Some(p) = current.and_then(|i| data.packages.get_mut(i)) {
                p.dev = true;
            }
        }
        _ => {}
    });
    data
}

// ---------- PyPI ----------

/// `poetry.lock`, `uv.lock` and `pdm.lock` (TOML with one `[[package]]` per
/// resolved package) and `Pipfile.lock` (JSON).
pub(super) fn python_lock(text: &str) -> LockData {
    if let Some(j) = json(text) {
        return pipfile_lock(&j);
    }
    let mut data = LockData::default();
    let Ok(doc) = text.parse::<toml::Table>() else { return data };
    for p in doc.get("package").and_then(|p| p.as_array()).into_iter().flatten() {
        let (Some(name), Some(version)) = (p.get("name").and_then(|v| v.as_str()), p.get("version").and_then(|v| v.as_str())) else { continue };
        let local = match p.get("source").and_then(|s| s.as_table()) {
            // Poetry names the kind of source; `legacy` is another package index
            Some(s) if s.contains_key("type") => s.get("type").and_then(|t| t.as_str()) != Some("legacy"),
            // uv: `{ registry = "..." }`, or where else the package came from (the project itself included)
            Some(s) => !s.contains_key("registry"),
            // PDM keeps the origin next to the name
            None => ["path", "git", "url", "hg", "svn", "bzr"].iter().any(|k| p.get(*k).is_some()),
        };
        if local || !starts_with_digit(version) {
            continue;
        }
        // Poetry 1.x: `category`; Poetry 2 and PDM: `groups`
        let groups: Vec<&str> = p.get("groups").and_then(|g| g.as_array()).into_iter().flatten().filter_map(|g| g.as_str()).collect();
        let dev = p.get("category").and_then(|c| c.as_str()) == Some("dev") || (!groups.is_empty() && !groups.iter().any(|g| matches!(*g, "main" | "default")));
        data.push(name, version, dev);
    }
    data
}

fn pipfile_lock(j: &Value) -> LockData {
    let mut data = LockData::default();
    for (section, dev) in [("default", false), ("develop", true)] {
        for (name, entry) in j.get(section).and_then(Value::as_object).into_iter().flatten() {
            if ["git", "path", "file", "hg", "svn"].iter().any(|k| entry.get(*k).is_some()) {
                continue;
            }
            let Some(version) = entry.get("version").and_then(Value::as_str).and_then(|v| v.strip_prefix("==")) else { continue };
            if starts_with_digit(version) {
                data.push(name, version, dev);
            }
        }
    }
    data
}

// ---------- Packagist ----------

/// `composer.lock`: `packages` (production) and `packages-dev`.
pub(super) fn composer_lock(text: &str) -> LockData {
    let mut data = LockData::default();
    let Some(j) = json(text) else { return data };
    for (section, dev) in [("packages", false), ("packages-dev", true)] {
        for p in j.get(section).and_then(Value::as_array).into_iter().flatten() {
            let (Some(name), Some(version)) = (p.get("name").and_then(Value::as_str), p.get("version").and_then(Value::as_str)) else { continue };
            if p.get("dist").and_then(|d| d.get("type")).and_then(Value::as_str) == Some("path") {
                continue; // a folder of the project
            }
            // tags come as `v6.4.0`; branches (`dev-main`) have no version to look up
            let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
            if name.contains('/') && starts_with_digit(version) {
                data.push(name, version, dev);
                // `"license": ["MIT"]`: more than one means the user may choose
                let list: Vec<&str> = p.get("license").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::trim).filter(|l| !l.is_empty()).take(6).collect();
                if let (false, Some(last)) = (list.is_empty(), data.packages.last_mut()) {
                    last.license = Some(list.join(" OR ").chars().take(120).collect());
                }
            }
        }
    }
    data
}

// ---------- RubyGems ----------

/// `Gemfile.lock`: the `specs:` of the `GEM` section. With 4 spaces, a resolved
/// gem; with 6, what that gem asks for. `GIT` and `PATH` sections are local sources.
pub(super) fn gemfile_lock(text: &str) -> LockData {
    let mut data = LockData::default();
    let mut in_gem = false;
    for line in text.lines() {
        let body = line.trim_start_matches(' ');
        let indent = line.len() - body.len();
        let body = body.trim_end();
        if body.is_empty() {
            continue;
        }
        if indent == 0 {
            in_gem = body == "GEM";
            continue;
        }
        if !in_gem || indent != 4 {
            continue;
        }
        let Some(m) = gem_spec().captures(body) else { continue };
        // a platform may follow the version: `1.16.2-x86_64-linux`
        let version = m[2].split('-').next().unwrap_or("");
        if starts_with_digit(version) {
            data.push(&m[1], version, false);
        }
    }
    data
}

// ---------- NuGet ----------

/// `packages.lock.json`: per target framework, `Direct` and `Transitive` entries
/// with the `resolved` version. `Project` entries are other projects of the solution.
pub(super) fn nuget_lock(text: &str) -> LockData {
    let mut data = LockData::default();
    let Some(j) = json(text) else { return data };
    for framework in j.get("dependencies").and_then(Value::as_object).into_iter().flat_map(|m| m.values()) {
        for (name, entry) in framework.as_object().into_iter().flatten() {
            if entry.get("type").and_then(Value::as_str) == Some("Project") {
                continue;
            }
            let Some(version) = entry.get("resolved").and_then(Value::as_str) else { continue };
            if starts_with_digit(version) {
                data.push(name, version, false);
            }
        }
    }
    data
}

// ---------- Gradle ----------

/// `gradle.lockfile`: one `group:artifact:version=configurations` per line.
pub(super) fn gradle_lockfile(text: &str) -> LockData {
    let mut data = LockData::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((coords, configs)) = line.split_once('=') else { continue };
        let mut parts = coords.split(':');
        let (Some(group), Some(artifact), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { continue };
        if group.is_empty() || artifact.is_empty() || !starts_with_digit(version) {
            continue;
        }
        // only test configurations use it
        let dev = !configs.trim().is_empty() && configs.split(',').all(|c| c.to_ascii_lowercase().contains("test"));
        data.push(&format!("{group}:{artifact}"), version, dev);
    }
    data
}

// ---------- Dart ----------

/// `pubspec.lock`: packages from a package repository (`source: hosted`).
/// The SDK's own packages, paths and git have no version to look up.
pub(super) fn pubspec_lock(text: &str) -> LockData {
    #[derive(Default)]
    struct Entry<'a> {
        name: &'a str,
        kind: &'a str,
        source: &'a str,
        version: &'a str,
    }
    let mut entries: Vec<Entry> = Vec::new();
    yaml_walk(text, |path, key, value| match path {
        ["packages"] => entries.push(Entry { name: key, ..Default::default() }),
        ["packages", _] => {
            if let Some(e) = entries.last_mut() {
                match key {
                    "dependency" => e.kind = value,
                    "source" => e.source = value,
                    "version" => e.version = value,
                    _ => {}
                }
            }
        }
        _ => {}
    });
    let mut data = LockData::default();
    for e in entries {
        if e.source == "hosted" && starts_with_digit(e.version) {
            data.push(e.name, e.version, e.kind == "direct dev");
        }
    }
    data
}

// ---------- Swift ----------

/// `Package.resolved`, v1 (`object.pins`, `repositoryURL`) and v2/v3 (`pins`, `location`).
pub(super) fn swift_resolved(text: &str) -> LockData {
    let mut data = LockData::default();
    let Some(j) = json(text) else { return data };
    let pins = j.get("pins").or_else(|| j.get("object").and_then(|o| o.get("pins"))).and_then(Value::as_array);
    for p in pins.into_iter().flatten() {
        // local checkouts and registry identities have no repository address to look up
        if p.get("kind").and_then(Value::as_str).is_some_and(|k| k != "remoteSourceControl") {
            continue;
        }
        let url = p.get("location").or_else(|| p.get("repositoryURL")).and_then(Value::as_str);
        // pins to a branch or a revision have no version
        let version = p.get("state").and_then(|s| s.get("version")).and_then(Value::as_str);
        let (Some(name), Some(version)) = (url.and_then(swift_name), version) else { continue };
        let version = version.strip_prefix('v').unwrap_or(version);
        if starts_with_digit(version) {
            data.push(&name, version, false);
        }
    }
    data
}

// ---------- Elixir ----------

/// `mix.lock`: `"app": {:hex, :package, "version", ...}`. Git entries are local sources.
pub(super) fn mix_lock(text: &str) -> LockData {
    let mut data = LockData::default();
    for m in mix_locked().captures_iter(text) {
        if starts_with_digit(&m[2]) {
            data.push(&m[1], &m[2], false);
        }
    }
    data
}
