//! Reads dependency files (manifests) and lock files.
//!
//! Supported stacks: npm (package.json + package-lock.json, yarn.lock or
//! pnpm-lock.yaml), PyPI (requirements*.txt, pyproject.toml and Pipfile +
//! poetry.lock, uv.lock, pdm.lock or Pipfile.lock), crates.io (Cargo.toml +
//! Cargo.lock), NuGet (.csproj/.fsproj/.vbproj/.props/packages.config +
//! packages.lock.json), Packagist (composer.json + composer.lock), Go (go.mod),
//! Maven (pom.xml, and build.gradle/build.gradle.kts + gradle.lockfile and the
//! version catalog), RubyGems (Gemfile + Gemfile.lock), Dart (pubspec.yaml +
//! pubspec.lock), Swift (Package.swift + Package.resolved) and Elixir (mix.exs +
//! mix.lock).
//!
//! The lock file readers live in `lockfile.rs`. Everything here is a text parser:
//! nothing is executed and nothing touches the network.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::i18n::t;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static CELL: OnceLock<Regex> = OnceLock::new();
            CELL.get_or_init(|| Regex::new($pat).expect("invalid internal expression"))
        }
    };
}

mod lockfile;
mod scripts;

use lockfile::{LockData, Locked};
pub use scripts::gradle_lock_text;
use scripts::{parse_gradle, parse_mix, parse_swift};

re!(supported, r"(?i)(^|/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile|Cargo\.toml|packages\.config|Directory\.(Packages|Build)\.props|[^/]+\.(csproj|fsproj|vbproj)|go\.mod|pom\.xml|build\.gradle(\.kts)?|Gemfile|composer\.json|pubspec\.yaml|Package\.swift|mix\.exs)$");
re!(req_line, r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$");
re!(req_pin, r"^==\s*([\w.]+)");
re!(semver3, r"\d+\.\d+\.\d+");
re!(semver3_tail, r"\d+\.\d+\.\d+[\w.-]*");
re!(npm_alias, r"^npm:(.+)@([^@]+)$");
re!(npm_local, r"^(file:|link:|workspace:|git|https?:|github:|\.|/)");
re!(go_req, r"^([\w.~/-]+)\s+v([\w.+-]+)");
re!(go_block, r"^require\s*\($");
re!(pom_prop, r"<([\w.-]+)>([^<]+)</([\w.-]+)>");
re!(pom_dep, r"(?s)<dependency>(.*?)</dependency>");
re!(plain_version, r"^\d[\w.-]*$");
re!(gem_line, r#"(?m)^\s*gem\s+['"]([\w.-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?([^\n]*)"#);
re!(gem_local, r"\b(?:path|git|github):");
re!(gem_pin, r"^\s*=?\s*(\d[\w.]*)$");
re!(nuget_ref, r#"(?i)<(?:PackageReference|PackageVersion)\s+(?:Include|Update)="([^"]+)"(?:[^>]*?\sVersion="([^"]+)")?"#);
re!(nuget_pkg, r#"(?i)<package\s+id="([^"]+)"\s+version="([^"]+)""#);
re!(py_header, r"^\[([^\]]+)\]$");
re!(py_list, r"^([\w-]+)\s*=\s*\[(.*)$");
re!(py_quoted, r#"["']([^"']+)["']"#);
re!(poetry_kv, r#"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$"#);
re!(pub_flow_version, r#"\bversion:\s*["']?([^,"'}]+)"#);
re!(pub_pin, r"^\^?(\d+\.\d+\.\d+[\w.+-]*)$");

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Dep {
    pub eco: &'static str,
    pub name: String,
    /// Exact version (declared or resolved by the lock file). `None` = not pinned.
    pub version: Option<String>,
    /// Text declared in the manifest.
    pub declared: String,
    pub dev: bool,
    /// Local dependency (path, git, workspace): does not come from a registry.
    pub local: bool,
    /// Version came from the lock file.
    pub locked: bool,
    /// Declared in the manifest (true) or only resolved by the lock file (false).
    pub direct: bool,
    pub manifest: String,
    /// License the lock file states for the package (npm, Composer). `None` = not stated.
    pub license: Option<String>,
}

impl Dep {
    fn new(eco: &'static str, name: &str, version: Option<String>, declared: &str, dev: bool) -> Dep {
        Dep { eco, name: name.to_string(), version, declared: declared.to_string(), dev, local: false, locked: false, direct: true, manifest: String::new(), license: None }
    }
}

pub fn is_manifest(path: &str) -> bool {
    supported().is_match(path)
}

/// Ecosystem name on OSV.
pub fn osv_ecosystem(eco: &str) -> Option<&'static str> {
    Some(match eco {
        "npm" => "npm",
        "pypi" => "PyPI",
        "nuget" => "NuGet",
        "cargo" => "crates.io",
        "go" => "Go",
        "maven" => "Maven",
        "gem" => "RubyGems",
        "php" => "Packagist",
        "pub" => "Pub",
        "swift" => "SwiftURL",
        "hex" => "Hex",
        _ => return None,
    })
}

pub fn eco_label(eco: &str) -> &'static str {
    match eco {
        "npm" => "npm",
        "pypi" => "PyPI",
        "nuget" => "NuGet",
        "cargo" => "crates.io",
        "go" => "Go",
        "maven" => "Maven",
        "gem" => "RubyGems",
        "php" => "Packagist",
        "pub" => "Pub",
        "swift" => "Swift",
        "hex" => "Hex",
        _ => "?",
    }
}

/// Name normalized for comparison, the way each registry does it.
pub fn norm_name(eco: &str, name: &str) -> String {
    match eco {
        "pypi" => {
            let mut out = String::with_capacity(name.len());
            let mut sep = false;
            for c in name.to_lowercase().chars() {
                if matches!(c, '-' | '_' | '.') {
                    sep = true;
                } else {
                    if sep {
                        out.push('-');
                        sep = false;
                    }
                    out.push(c);
                }
            }
            if sep {
                out.push('-');
            }
            out
        }
        // a Swift package is named by the address of its repository
        "nuget" | "php" | "swift" => name.to_lowercase(),
        _ => name.to_string(),
    }
}

fn base_lower(file: &str) -> String {
    file.rsplit(['/', '\\']).next().unwrap_or(file).to_lowercase()
}

fn pep508(line: &str, dev: bool, out: &mut Vec<Dep>) {
    let Some(m) = req_line().captures(line.trim()) else { return };
    let spec = m[2].split([';', '\\', '#']).next().unwrap_or("").trim();
    let version = req_pin().captures(spec).map(|c| c[1].to_string());
    let mut d = Dep::new("pypi", &m[1], version, if spec.is_empty() { "*" } else { spec }, dev);
    if spec.starts_with('@') {
        d.local = true;
    }
    out.push(d);
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Reads a dependency file. `lock` is the content of the neighboring lock
/// file (package-lock.json, yarn.lock, Cargo.lock, poetry.lock...), to use the
/// version actually installed. With the lock file, the transitive dependencies
/// are returned too (`direct: false`). A lock file that cannot be understood is
/// the same as none: the versions stay as declared.
pub fn parse_manifest(file: &str, text: &str, lock: Option<&str>) -> Result<Vec<Dep>, String> {
    let base = base_lower(file);
    let mut out: Vec<Dep> = Vec::new();
    if base == "composer.json" {
        let j: Value = serde_json::from_str(text).map_err(|e| t!("manifest.bad_json", err = e))?;
        for (key, dev) in [("require", false), ("require-dev", true)] {
            let Some(deps) = j.get(key).and_then(Value::as_object) else { continue };
            for (name, range) in deps {
                if !name.contains('/') {
                    continue; // php and extensions
                }
                let range = range.as_str().map(str::to_string).unwrap_or_else(|| range.to_string());
                out.push(Dep::new("php", name, semver3().find(&range).map(|m| m.as_str().to_string()), &range, dev));
            }
        }
    } else if base == "go.mod" {
        let mut block = false;
        for line in text.lines() {
            let t = line.trim();
            if go_block().is_match(t) {
                block = true;
                continue;
            }
            if block && t == ")" {
                block = false;
                continue;
            }
            let target = if block { t } else { t.strip_prefix("require ").unwrap_or_default() };
            if let Some(m) = go_req().captures(target) {
                let version = m[2].split('+').next().unwrap_or("").to_string();
                let mut d = Dep::new("go", &m[1], Some(version), &format!("v{}", &m[2]), false);
                d.direct = !t.contains("// indirect");
                out.push(d);
            }
        }
    } else if base == "pom.xml" {
        let mut props: HashMap<String, String> = HashMap::new();
        for m in pom_prop().captures_iter(text) {
            if m[1] == m[3] {
                props.insert(m[1].to_string(), m[2].trim().to_string());
            }
        }
        for m in pom_dep().captures_iter(text) {
            let body = &m[1];
            let tag = |k: &str| -> Option<String> {
                let open = format!("<{k}>");
                let close = format!("</{k}>");
                let a = body.find(&open)? + open.len();
                let b = body[a..].find(&close)? + a;
                let v = body[a..b].trim();
                (!v.is_empty() && !v.contains('<')).then(|| v.to_string())
            };
            let (Some(g), Some(a)) = (tag("groupId"), tag("artifactId")) else { continue };
            if g.contains("${") {
                continue;
            }
            let declared = tag("version");
            let mut v = declared.clone().unwrap_or_default();
            if let Some(key) = v.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
                v = props.get(key).cloned().unwrap_or_default();
            }
            let version = plain_version().is_match(&v).then_some(v);
            out.push(Dep::new(
                "maven",
                &format!("{g}:{a}"),
                version,
                declared.as_deref().unwrap_or(t!("dep.inherited")),
                tag("scope").as_deref() == Some("test"),
            ));
        }
    } else if base == "gemfile" {
        for m in gem_line().captures_iter(text) {
            let rest = m.get(3).map(|x| x.as_str()).unwrap_or("");
            if gem_local().is_match(rest) {
                let mut d = Dep::new("gem", &m[1], None, &short(rest.trim(), 60), false);
                d.local = true;
                out.push(d);
                continue;
            }
            let spec = m.get(2).map(|x| x.as_str());
            let version = spec.and_then(|s| gem_pin().captures(s)).map(|c| c[1].to_string());
            out.push(Dep::new("gem", &m[1], version, spec.unwrap_or("*"), false));
        }
    } else if base == "build.gradle" || base == "build.gradle.kts" {
        parse_gradle(text, lock, &mut out);
    } else if base == "pubspec.yaml" {
        parse_pubspec(text, &mut out);
    } else if base == "package.swift" {
        parse_swift(text, &mut out);
    } else if base == "mix.exs" {
        parse_mix(text, &mut out);
    } else if base == "pipfile" {
        parse_pipfile(text, &mut out)?;
    } else if base.ends_with(".json") {
        parse_package_json(text, lock, &mut out)?;
    } else if base == "pyproject.toml" {
        parse_pyproject(text, &mut out);
    } else if base.ends_with(".toml") {
        parse_cargo(text, lock, &mut out)?;
    } else if base.ends_with(".csproj") || base.ends_with(".fsproj") || base.ends_with(".vbproj") || base.ends_with(".props") || base == "packages.config" {
        for m in nuget_ref().captures_iter(text) {
            let declared = m.get(2).map(|x| x.as_str());
            let version = declared.filter(|v| plain_version().is_match(v)).map(str::to_string);
            out.push(Dep::new("nuget", &m[1], version, declared.unwrap_or("*"), false));
        }
        for m in nuget_pkg().captures_iter(text) {
            out.push(Dep::new("nuget", &m[1], Some(m[2].to_string()), &m[2], false));
        }
    } else {
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
                continue;
            }
            pep508(t, false, &mut out);
        }
    }
    // the lock file pins the direct dependencies and adds the transitive ones
    // (package.json, Cargo.toml and the Gradle files apply theirs above)
    if let Some(l) = lock {
        let resolved = match base.as_str() {
            "pyproject.toml" | "pipfile" => Some(("pypi", lockfile::python_lock(l))),
            "composer.json" => Some(("php", lockfile::composer_lock(l))),
            "gemfile" => Some(("gem", lockfile::gemfile_lock(l))),
            "pubspec.yaml" => Some(("pub", lockfile::pubspec_lock(l))),
            "package.swift" => Some(("swift", lockfile::swift_resolved(l))),
            "mix.exs" => Some(("hex", lockfile::mix_lock(l))),
            b if b.ends_with(".csproj") || b.ends_with(".fsproj") || b.ends_with(".vbproj") => Some(("nuget", lockfile::nuget_lock(l))),
            _ => None,
        };
        if let Some((eco, data)) = resolved {
            apply_lock(eco, &mut out, &data);
        }
    }
    for d in &mut out {
        d.manifest = file.to_string();
    }
    Ok(out)
}

/// The license of an entry of `package-lock.json`: a SPDX expression, or the old
/// `{ "type": "MIT" }` and `"licenses": [{ "type": "MIT" }]` forms.
fn npm_license(entry: &Value) -> Option<String> {
    let one = |v: &Value| v.as_str().or_else(|| v.get("type").and_then(Value::as_str)).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if let Some(l) = entry.get("license").and_then(one) {
        return Some(short(&l, 120));
    }
    let list: Vec<String> = entry.get("licenses").and_then(Value::as_array)?.iter().filter_map(one).collect();
    (!list.is_empty()).then(|| short(&list.join(" OR "), 120))
}

fn parse_package_json(text: &str, lock: Option<&str>, out: &mut Vec<Dep>) -> Result<(), String> {
    let j: Value = serde_json::from_str(text).map_err(|e| t!("manifest.bad_json", err = e))?;
    let lock_json: Option<Value> = lock.and_then(|l| serde_json::from_str(l).ok());
    let lock_pkgs = lock_json.as_ref().and_then(|l| l.get("packages")).and_then(Value::as_object);
    let lock_v1 = lock_json.as_ref().and_then(|l| l.get("dependencies")).and_then(Value::as_object);
    // yarn.lock and pnpm-lock.yaml are not JSON
    let lock_text: Option<LockData> = match (&lock_json, lock) {
        (None, Some(l)) => Some(lockfile::npm_text_lock(l)),
        _ => None,
    };
    let mut text_by_name: HashMap<&str, Vec<&Locked>> = HashMap::new();
    for p in lock_text.iter().flat_map(|t| &t.packages) {
        text_by_name.entry(p.name.as_str()).or_default().push(p);
    }
    let locked_version = |key: &str| -> Option<String> {
        let v = lock_pkgs
            .and_then(|p| p.get(&format!("node_modules/{key}")))
            .or_else(|| lock_v1.and_then(|d| d.get(key)))
            .and_then(|e| e.get("version"))
            .and_then(Value::as_str)?;
        // in lock v1, git/file dependencies carry an address in place of the version
        v.chars().next().filter(char::is_ascii_digit).map(|_| v.to_string())
    };
    let locked_license = |key: &str| lock_pkgs.and_then(|p| p.get(&format!("node_modules/{key}"))).and_then(npm_license);
    // yarn ties `key@range` to a version and pnpm the key alone; failing that, the name decides
    let text_version = |key: &str, name: &str, raw: &str, range: &str| -> Option<String> {
        let t = lock_text.as_ref()?;
        let spec = raw.strip_prefix("npm:").unwrap_or(raw);
        t.pinned
            .get(&format!("{key}@{spec}"))
            .or_else(|| t.pinned.get(key))
            .cloned()
            .or_else(|| text_by_name.get(name).and_then(|c| pick_locked(c, range)).map(|p| p.version.clone()))
    };
    let mut direct: HashSet<(String, Option<String>)> = HashSet::new();
    for (section, dev) in [("dependencies", false), ("optionalDependencies", false), ("devDependencies", true)] {
        let Some(deps) = j.get(section).and_then(Value::as_object) else { continue };
        for (key, raw) in deps {
            let raw_s = raw.as_str().map(str::to_string).unwrap_or_else(|| raw.to_string());
            let mut name = key.clone();
            let mut range = raw_s.clone();
            if let Some(a) = npm_alias().captures(&raw_s) {
                name = a[1].to_string();
                range = a[2].to_string();
            }
            if npm_local().is_match(&range) {
                let mut d = Dep::new("npm", &name, None, &raw_s, dev);
                d.local = true;
                out.push(d);
                continue;
            }
            let locked = locked_version(key).or_else(|| text_version(key, &name, &raw_s, &range));
            let version = locked.clone().or_else(|| semver3_tail().find(&range).map(|m| m.as_str().to_string()));
            let mut d = Dep::new("npm", &name, version.clone(), &raw_s, dev);
            d.locked = locked.is_some();
            d.license = locked_license(key);
            direct.insert((name, version));
            out.push(d);
        }
    }
    // transitive dependencies resolved by the lock file
    if let Some(pkgs) = lock_pkgs {
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for (path, entry) in pkgs {
            let Some(pos) = path.rfind("node_modules/") else { continue };
            if entry.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(version) = entry.get("version").and_then(Value::as_str) else { continue };
            let name = entry.get("name").and_then(Value::as_str).unwrap_or(&path[pos + "node_modules/".len()..]).to_string();
            if direct.contains(&(name.clone(), Some(version.to_string()))) || !seen.insert((name.clone(), version.to_string())) {
                continue;
            }
            let dev = entry.get("dev").and_then(Value::as_bool) == Some(true);
            let mut d = Dep::new("npm", &name, Some(version.to_string()), version, dev);
            d.locked = true;
            d.direct = false;
            d.license = npm_license(entry);
            out.push(d);
        }
    }
    if let Some(t) = &lock_text {
        let direct: HashSet<(String, String)> = direct.into_iter().filter_map(|(name, version)| Some((name, version?))).collect();
        push_transitive("npm", out, t, &direct);
    }
    Ok(())
}

fn parse_pyproject(text: &str, out: &mut Vec<Dep>) {
    // [project] dependencies = [...], optional extras and dependency groups
    let mut section = String::new();
    let mut open: Option<bool> = None; // inside a list: true if it is a development/optional one
    for line in text.lines() {
        let t = line.trim();
        let mut rest = t;
        if open.is_none() {
            if let Some(h) = py_header().captures(t) {
                section = h[1].trim().to_string();
                continue;
            }
            // Poetry: name = "version" or name = { version = "..." }
            let poetry_main = section == "tool.poetry.dependencies";
            let poetry_dev = section == "tool.poetry.dev-dependencies" || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"));
            if poetry_main || poetry_dev {
                if let Some(m) = poetry_kv().captures(t) {
                    if m[1].eq_ignore_ascii_case("python") {
                        continue;
                    }
                    let value = m[2].trim();
                    let local = value.contains("path") && value.contains('{') || value.contains("git =") || value.contains("url =");
                    let spec = py_quoted().captures(value).map(|c| c[1].to_string()).unwrap_or_else(|| value.to_string());
                    let pinned = spec.strip_prefix("==").unwrap_or(&spec).trim();
                    let version = (!local && plain_version().is_match(pinned) && pinned.matches('.').count() >= 1).then(|| pinned.to_string());
                    let mut d = Dep::new("pypi", &m[1], version, &short(&spec, 60), poetry_dev);
                    d.local = local;
                    out.push(d);
                }
                continue;
            }
            let Some(m) = py_list().captures(t) else { continue };
            let main = section == "project" && &m[1] == "dependencies";
            if !main && section != "project.optional-dependencies" && section != "dependency-groups" {
                continue;
            }
            open = Some(!main);
            rest = m.get(2).map(|x| x.as_str()).unwrap_or("");
        }
        let dev = open.unwrap_or(false);
        for q in py_quoted().captures_iter(rest) {
            pep508(&q[1], dev, out);
        }
        if rest.contains(']') {
            open = None;
        }
    }
}

struct LockPkg {
    name: String,
    version: String,
    registry: bool,
}

fn cargo_lock_packages(lock: &str) -> Vec<LockPkg> {
    let Ok(v) = lock.parse::<toml::Table>() else { return Vec::new() };
    v.get("package")
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    Some(LockPkg {
                        name: p.get("name")?.as_str()?.to_string(),
                        version: p.get("version")?.as_str()?.to_string(),
                        registry: p.get("source").and_then(|s| s.as_str()).is_some_and(|s| s.starts_with("registry+") || s.starts_with("sparse+")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_cargo(text: &str, lock: Option<&str>, out: &mut Vec<Dep>) -> Result<(), String> {
    let doc: toml::Table = text.parse().map_err(|e| t!("manifest.bad_toml", err = e))?;
    let locked = lock.map(cargo_lock_packages).unwrap_or_default();
    let mut by_name: BTreeMap<&str, Vec<&LockPkg>> = BTreeMap::new();
    for p in &locked {
        by_name.entry(p.name.as_str()).or_default().push(p);
    }
    let mut direct: HashSet<(String, String)> = HashSet::new();

    let mut section = |table: Option<&toml::Value>, dev: bool, out: &mut Vec<Dep>| {
        let Some(table) = table.and_then(|t| t.as_table()) else { return };
        for (key, value) in table {
            let (name, req, local, inherited) = match value {
                toml::Value::String(s) => (key.clone(), s.clone(), false, false),
                toml::Value::Table(t) => (
                    t.get("package").and_then(|p| p.as_str()).unwrap_or(key).to_string(),
                    t.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    t.contains_key("path") || t.contains_key("git"),
                    t.get("workspace").and_then(|w| w.as_bool()) == Some(true),
                ),
                _ => continue,
            };
            if inherited {
                continue; // declared in [workspace.dependencies] of the root manifest
            }
            if local {
                let mut d = Dep::new("cargo", &name, None, t!("dep.path_or_git"), dev);
                d.local = true;
                out.push(d);
                continue;
            }
            let mut version = semver3().find(&req).map(|m| m.as_str().to_string());
            let mut was_locked = false;
            if let Some(cands) = by_name.get(name.as_str()) {
                let registry: Vec<&&LockPkg> = cands.iter().filter(|p| p.registry).collect();
                let lead: String = req.trim_start_matches(['^', '~', '=', '>', '<', ' ']).chars().take_while(|c| c.is_ascii_digit()).collect();
                let pick = if registry.len() == 1 {
                    registry.first().copied()
                } else {
                    registry.iter().find(|p| !lead.is_empty() && p.version.split('.').next() == Some(lead.as_str())).copied().or(registry.first().copied())
                };
                if let Some(p) = pick {
                    version = Some(p.version.clone());
                    was_locked = true;
                }
            }
            if let Some(v) = &version {
                direct.insert((name.clone(), v.clone()));
            }
            let mut d = Dep::new("cargo", &name, version, &short(&req, 60), dev);
            d.locked = was_locked;
            out.push(d);
        }
    };

    section(doc.get("dependencies"), false, out);
    section(doc.get("dev-dependencies"), true, out);
    section(doc.get("build-dependencies"), false, out);
    section(doc.get("workspace").and_then(|w| w.get("dependencies")), false, out);
    if let Some(targets) = doc.get("target").and_then(|t| t.as_table()) {
        for t in targets.values() {
            section(t.get("dependencies"), false, out);
            section(t.get("dev-dependencies"), true, out);
            section(t.get("build-dependencies"), false, out);
        }
    }
    // transitive dependencies resolved by the lock file (registry packages only)
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for p in locked.iter().filter(|p| p.registry) {
        let key = (p.name.clone(), p.version.clone());
        if direct.contains(&key) || !seen.insert(key) {
            continue;
        }
        let mut d = Dep::new("cargo", &p.name, Some(p.version.clone()), &p.version, false);
        d.locked = true;
        d.direct = false;
        out.push(d);
    }
    Ok(())
}

// ---------- lock files ----------

/// Among the versions a lock file holds for one package: the only one, the one
/// declared, or the one in the major version the declared requirement starts at.
fn pick_locked<'a>(candidates: &[&'a Locked], declared: &str) -> Option<&'a Locked> {
    if candidates.len() > 1 {
        let wanted = declared.trim_start_matches(['^', '~', '=', '>', '<', ' ', 'v']);
        let lead: String = wanted.chars().take_while(|c| c.is_ascii_digit()).collect();
        let hit = candidates
            .iter()
            .find(|p| p.version == wanted)
            .or_else(|| candidates.iter().find(|p| !lead.is_empty() && p.version.split('.').next() == Some(lead.as_str())));
        if let Some(p) = hit {
            return Some(p);
        }
    }
    candidates.first().copied()
}

/// Appends what the lock file resolved beyond the direct dependencies (`direct: false`).
/// `direct` holds the (normalized name, version) pairs the manifest already gave.
fn push_transitive(eco: &'static str, out: &mut Vec<Dep>, lock: &LockData, direct: &HashSet<(String, String)>) {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for p in &lock.packages {
        let key = (norm_name(eco, &p.name), p.version.clone());
        if direct.contains(&key) || !seen.insert(key) {
            continue;
        }
        let mut d = Dep::new(eco, &p.name, Some(p.version.clone()), &p.version, p.dev);
        d.locked = true;
        d.direct = false;
        d.license = p.license.clone();
        out.push(d);
    }
}

/// Applies a lock file to what the manifest declares: the direct dependencies get
/// the exact version, and the other resolved packages come in as transitive ones.
fn apply_lock(eco: &'static str, out: &mut Vec<Dep>, lock: &LockData) {
    let mut by_name: HashMap<String, Vec<&Locked>> = HashMap::new();
    for p in &lock.packages {
        by_name.entry(norm_name(eco, &p.name)).or_default().push(p);
    }
    let mut direct: HashSet<(String, String)> = HashSet::new();
    for d in out.iter_mut().filter(|d| d.eco == eco && !d.local) {
        let name = norm_name(eco, &d.name);
        if let Some(p) = by_name.get(&name).and_then(|c| pick_locked(c, &d.declared)) {
            d.version = Some(p.version.clone());
            d.locked = true;
            d.license = p.license.clone();
        }
        if let Some(v) = &d.version {
            direct.insert((name, v.clone()));
        }
    }
    push_transitive(eco, out, lock, &direct);
}

// ---------- PyPI: Pipfile ----------

fn parse_pipfile(text: &str, out: &mut Vec<Dep>) -> Result<(), String> {
    let doc: toml::Table = text.parse().map_err(|e| t!("manifest.bad_toml", err = e))?;
    for (section, dev) in [("packages", false), ("dev-packages", true)] {
        let Some(table) = doc.get(section).and_then(|t| t.as_table()) else { continue };
        for (name, value) in table {
            let (spec, local) = match value {
                toml::Value::String(s) => (s.clone(), false),
                toml::Value::Table(t) => (
                    t.get("version").and_then(|v| v.as_str()).unwrap_or("*").to_string(),
                    ["path", "git", "file", "hg", "svn", "bzr"].iter().any(|k| t.contains_key(*k)),
                ),
                _ => continue,
            };
            if local {
                let mut d = Dep::new("pypi", name, None, t!("dep.path_or_git"), dev);
                d.local = true;
                out.push(d);
                continue;
            }
            out.push(Dep::new("pypi", name, req_pin().captures(&spec).map(|c| c[1].to_string()), &short(&spec, 60), dev));
        }
    }
    Ok(())
}

// ---------- Dart: pubspec.yaml ----------

fn parse_pubspec(text: &str, out: &mut Vec<Dep>) {
    struct Entry<'a> {
        name: &'a str,
        dev: bool,
        spec: &'a str,
        local: bool,
        sdk: bool,
    }
    let section = |s: &str| matches!(s, "dependencies" | "dev_dependencies");
    let mut entries: Vec<Entry> = Vec::new();
    lockfile::yaml_walk(text, |path, key, value| match path {
        // `name: ^1.2.0`, `name: { path: ../x }`, or `name:` with the details below
        [s] if section(s) => {
            let flow = value.starts_with('{');
            let spec = if flow { pub_flow_version().captures(value).and_then(|c| c.get(1)).map_or("", |m| m.as_str().trim()) } else { value };
            entries.push(Entry { name: key, dev: *s == "dev_dependencies", spec, local: flow && (value.contains("path:") || value.contains("git:")), sdk: flow && value.contains("sdk:") });
        }
        [s, _] if section(s) => {
            if let Some(e) = entries.last_mut() {
                match key {
                    "version" => e.spec = value,
                    "path" | "git" => e.local = true,
                    "sdk" => e.sdk = true,
                    _ => {}
                }
            }
        }
        _ => {}
    });
    for e in entries {
        if e.sdk {
            continue; // comes with the SDK (flutter, flutter_test)
        }
        if e.local {
            let mut d = Dep::new("pub", e.name, None, t!("dep.path_or_git"), e.dev);
            d.local = true;
            out.push(d);
            continue;
        }
        // an exact version, or the one a caret requirement starts at
        let version = pub_pin().captures(e.spec).map(|c| c[1].to_string());
        out.push(Dep::new("pub", e.name, version, if e.spec.is_empty() { "*" } else { e.spec }, e.dev));
    }
}

/// One entry per (stack, name, version), preserving the reading order.
pub fn dedupe(deps: Vec<Dep>) -> Vec<Dep> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Dep> = Vec::new();
    for d in deps {
        let key = format!("{}:{}@{}|{}", d.eco, norm_name(d.eco, &d.name), d.version.as_deref().unwrap_or(""), d.local);
        match index.get(&key) {
            Some(&i) => {
                let u = &mut out[i];
                u.dev = u.dev && d.dev;
                u.locked = u.locked || d.locked;
                if u.license.is_none() {
                    u.license = d.license;
                }
                if d.direct && !u.direct {
                    u.direct = true;
                    u.manifest = d.manifest;
                    u.declared = d.declared;
                }
            }
            None => {
                index.insert(key, out.len());
                out.push(d);
            }
        }
    }
    out
}

/// Simple pattern with `*` (any sequence) and `?` (one character), case-insensitive.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Does the dependency match any private library pattern?
/// The pattern may carry the stack prefix: `npm:@acme/*`, `nuget:Acme.*`.
pub fn is_private(patterns: &[String], eco: &str, name: &str) -> bool {
    patterns.iter().any(|p| {
        let p = p.trim();
        if let Some((prefix, rest)) = p.split_once(':') {
            if osv_ecosystem(prefix).is_some() {
                return prefix == eco && wildcard_match(rest, name);
            }
        }
        wildcard_match(p, name)
    })
}

// in src/tests because of the size of the samples: lock files of every stack
#[cfg(test)]
#[path = "tests/manifest.rs"]
mod lock_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(deps: &'a [Dep], name: &str) -> &'a Dep {
        deps.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("dependency {name} not found"))
    }

    #[test]
    fn package_json_with_lock() {
        let manifest = r#"{ "dependencies": { "express": "^4.18.0", "alias": "npm:lodash@^4.17.0", "local": "file:../local" },
            "devDependencies": { "jest": "29.7.0" } }"#;
        let lock = r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "x" },
            "node_modules/express": { "version": "4.18.2" },
            "node_modules/jest": { "version": "29.7.0", "dev": true },
            "node_modules/body-parser": { "version": "1.20.1" },
            "node_modules/express/node_modules/debug": { "version": "2.6.9" },
            "node_modules/linked": { "link": true, "resolved": "packages/linked" } } }"#;
        let deps = parse_manifest("package.json", manifest, Some(lock)).unwrap();
        let e = find(&deps, "express");
        assert_eq!(e.version.as_deref(), Some("4.18.2"));
        assert!(e.locked && e.direct && !e.dev);
        assert_eq!(find(&deps, "lodash").version.as_deref(), Some("4.17.0"));
        assert!(find(&deps, "local").local);
        assert!(find(&deps, "jest").dev);
        let b = find(&deps, "body-parser");
        assert!(!b.direct && b.locked);
        assert_eq!(find(&deps, "debug").version.as_deref(), Some("2.6.9"));
        assert!(!deps.iter().any(|d| d.name == "linked"));
        assert!(deps.iter().all(|d| d.manifest == "package.json"));
    }

    #[test]
    fn package_json_without_lock_uses_declared() {
        let deps = parse_manifest("web/package.json", r#"{ "dependencies": { "a": "~1.2.3", "b": "*" } }"#, None).unwrap();
        assert_eq!(find(&deps, "a").version.as_deref(), Some("1.2.3"));
        assert_eq!(find(&deps, "b").version, None);
        assert!(!find(&deps, "a").locked);
    }

    #[test]
    fn invalid_json_is_an_error() {
        assert!(parse_manifest("package.json", "{ not json", None).is_err());
    }

    #[test]
    fn requirements_txt() {
        let text = "# comment\nrequests==2.31.0\nflask[async]>=2.0 ; python_version > '3.8'\n-r other.txt\nDjango\n";
        let deps = parse_manifest("requirements-dev.txt", text, None).unwrap();
        assert_eq!(deps.len(), 3);
        assert_eq!(find(&deps, "requests").version.as_deref(), Some("2.31.0"));
        assert_eq!(find(&deps, "flask").version, None);
        assert_eq!(find(&deps, "flask").declared, ">=2.0");
        assert_eq!(find(&deps, "Django").declared, "*");
        assert!(deps.iter().all(|d| d.eco == "pypi"));
    }

    #[test]
    fn pyproject_pep621_and_poetry() {
        let text = r#"
[project]
name = "x"
dependencies = [
  "httpx==0.27.0",
  "rich>=13",
]
[project.optional-dependencies]
test = ["pytest==8.0.0"]
[tool.poetry.dependencies]
python = "^3.11"
pydantic = "2.6.1"
[tool.poetry.group.dev.dependencies]
black = { version = "24.2.0" }
"#;
        let deps = parse_manifest("pyproject.toml", text, None).unwrap();
        assert_eq!(find(&deps, "httpx").version.as_deref(), Some("0.27.0"));
        assert!(!find(&deps, "httpx").dev);
        assert_eq!(find(&deps, "rich").version, None);
        assert!(find(&deps, "pytest").dev);
        assert_eq!(find(&deps, "pydantic").version.as_deref(), Some("2.6.1"));
        assert!(find(&deps, "black").dev);
        assert_eq!(find(&deps, "black").version.as_deref(), Some("24.2.0"));
        assert!(!deps.iter().any(|d| d.name == "python"));
    }

    #[test]
    fn cargo_toml_with_lock() {
        let manifest = r#"
[package]
name = "demo"
version = "0.1.0"
[dependencies]
serde = { version = "1", features = ["derive"] }
regex = "1.10.2"
local-crate = { path = "../local" }
shared = { workspace = true }
renamed = { package = "real-name", version = "0.3" }
[dev-dependencies]
tempfile = "3"
[target.'cfg(windows)'.dependencies]
winapi = "0.3.9"
"#;
        let lock = r#"
version = 3
[[package]]
name = "demo"
version = "0.1.0"
[[package]]
name = "serde"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "regex"
version = "1.10.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "memchr"
version = "2.7.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "gitdep"
version = "0.1.0"
source = "git+https://example.com/x"
"#;
        let deps = parse_manifest("Cargo.toml", manifest, Some(lock)).unwrap();
        assert_eq!(find(&deps, "serde").version.as_deref(), Some("1.0.197"));
        assert!(find(&deps, "serde").locked);
        assert_eq!(find(&deps, "regex").version.as_deref(), Some("1.10.4"));
        assert!(find(&deps, "local-crate").local);
        assert!(!deps.iter().any(|d| d.name == "shared"));
        assert_eq!(find(&deps, "real-name").version, None);
        assert!(find(&deps, "tempfile").dev);
        assert_eq!(find(&deps, "winapi").version.as_deref(), Some("0.3.9"));
        let m = find(&deps, "memchr");
        assert!(!m.direct && m.version.as_deref() == Some("2.7.1"));
        assert!(!deps.iter().any(|d| d.name == "gitdep" || d.name == "demo"));
    }

    #[test]
    fn cargo_toml_without_lock() {
        let deps = parse_manifest("Cargo.toml", "[dependencies]\na = \"1\"\nb = \"0.4.2\"\n", None).unwrap();
        assert_eq!(find(&deps, "a").version, None);
        assert_eq!(find(&deps, "b").version.as_deref(), Some("0.4.2"));
    }

    #[test]
    fn csproj_props_and_packages_config() {
        let csproj = r#"<Project><ItemGroup>
            <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
            <PackageReference Include="Serilog" Version="[3.0,4.0)" />
            <PackageReference Include="Central" />
        </ItemGroup></Project>"#;
        let deps = parse_manifest("src/App/App.csproj", csproj, None).unwrap();
        assert_eq!(find(&deps, "Newtonsoft.Json").version.as_deref(), Some("13.0.3"));
        assert_eq!(find(&deps, "Serilog").version, None);
        assert_eq!(find(&deps, "Central").declared, "*");
        let props = r#"<Project><ItemGroup><PackageVersion Include="MongoDB.Driver" Version="2.24.0" /></ItemGroup></Project>"#;
        let deps = parse_manifest("Directory.Packages.props", props, None).unwrap();
        assert_eq!(find(&deps, "MongoDB.Driver").version.as_deref(), Some("2.24.0"));
        let cfg = r#"<packages><package id="NUnit" version="3.13.3" targetFramework="net48" /></packages>"#;
        let deps = parse_manifest("packages.config", cfg, None).unwrap();
        assert_eq!(find(&deps, "NUnit").version.as_deref(), Some("3.13.3"));
        assert!(deps.iter().all(|d| d.eco == "nuget"));
    }

    #[test]
    fn composer_json() {
        let text = r#"{ "require": { "php": ">=8.1", "ext-json": "*", "monolog/monolog": "^3.5.0" }, "require-dev": { "phpunit/phpunit": "^10" } }"#;
        let deps = parse_manifest("composer.json", text, None).unwrap();
        assert_eq!(deps.len(), 2);
        assert_eq!(find(&deps, "monolog/monolog").version.as_deref(), Some("3.5.0"));
        assert!(find(&deps, "phpunit/phpunit").dev);
        assert_eq!(find(&deps, "phpunit/phpunit").version, None);
    }

    #[test]
    fn go_mod() {
        let text = "module example.com/x\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n\nrequire (\n\tgolang.org/x/text v0.14.0\n\tgithub.com/a/b v1.2.3+incompatible // indirect\n)\n";
        let deps = parse_manifest("go.mod", text, None).unwrap();
        assert_eq!(find(&deps, "github.com/pkg/errors").version.as_deref(), Some("0.9.1"));
        assert_eq!(find(&deps, "golang.org/x/text").declared, "v0.14.0");
        let b = find(&deps, "github.com/a/b");
        assert_eq!(b.version.as_deref(), Some("1.2.3"));
        assert!(!b.direct);
    }

    #[test]
    fn pom_xml() {
        // this test asserts the pt-BR texts
        crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
        let text = r#"<project><properties><jackson.version>2.15.2</jackson.version></properties><dependencies>
            <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>
            <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
            <dependency><groupId>org.x</groupId><artifactId>inherited</artifactId></dependency>
            <dependency><groupId>${project.groupId}</groupId><artifactId>self</artifactId></dependency>
        </dependencies></project>"#;
        let deps = parse_manifest("pom.xml", text, None).unwrap();
        assert_eq!(deps.len(), 3);
        assert_eq!(find(&deps, "com.fasterxml.jackson.core:jackson-databind").version.as_deref(), Some("2.15.2"));
        assert!(find(&deps, "junit:junit").dev);
        assert_eq!(find(&deps, "org.x:inherited").declared, "herdada do projeto pai");
    }

    #[test]
    fn gemfile() {
        let text = "source 'https://rubygems.org'\ngem 'rails', '7.1.3'\ngem \"puma\", \"~> 6.4\"\ngem 'mine', path: '../mine'\ngem 'rake'\n";
        let deps = parse_manifest("Gemfile", text, None).unwrap();
        assert_eq!(find(&deps, "rails").version.as_deref(), Some("7.1.3"));
        assert_eq!(find(&deps, "puma").version, None);
        assert!(find(&deps, "mine").local);
        assert_eq!(find(&deps, "rake").declared, "*");
    }

    #[test]
    fn manifest_detection() {
        for p in ["package.json", "a/b/requirements-dev.txt", "pyproject.toml", "x/Cargo.toml", "src/App.csproj", "Directory.Packages.props", "go.mod", "pom.xml", "Gemfile", "composer.json", "packages.config"] {
            assert!(is_manifest(p), "{p}");
        }
        for p in ["Pipfile", "api/Pipfile", "build.gradle", "app/build.gradle.kts", "pubspec.yaml", "Package.swift", "apps/web/mix.exs"] {
            assert!(is_manifest(p), "{p}");
        }
        for p in ["package-lock.json", "Cargo.lock", "tsconfig.json", "readme.txt", "src/main.rs"] {
            assert!(!is_manifest(p), "{p}");
        }
        // lock files and what only supports a manifest are read next to it, never on their own
        for p in [
            "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "composer.lock", "Gemfile.lock", "packages.lock.json",
            "gradle.lockfile", "gradle/libs.versions.toml", "settings.gradle", "settings.gradle.kts", "pubspec.lock", "Package.resolved", "mix.lock", "MyPipfile",
        ] {
            assert!(!is_manifest(p), "{p}");
        }
    }

    #[test]
    fn dedupe_merges_same_package() {
        let mut a = Dep::new("pypi", "My_Pkg", Some("1.0.0".into()), "==1.0.0", true);
        a.manifest = "a.txt".into();
        a.direct = false;
        let mut b = Dep::new("pypi", "my-pkg", Some("1.0.0".into()), "==1.0.0", false);
        b.manifest = "b.txt".into();
        let out = dedupe(vec![a, b]);
        assert_eq!(out.len(), 1);
        assert!(!out[0].dev && out[0].direct);
        assert_eq!(out[0].manifest, "b.txt");
    }

    #[test]
    fn private_patterns() {
        let pats = vec!["@acme/*".to_string(), "nuget:Acme.*".to_string(), "interno-?".to_string()];
        assert!(is_private(&pats, "npm", "@acme/core"));
        assert!(is_private(&pats, "nuget", "acme.Billing"));
        assert!(!is_private(&pats, "npm", "Acme.Billing"));
        assert!(is_private(&pats, "pypi", "interno-x"));
        assert!(!is_private(&pats, "npm", "express"));
        assert!(!is_private(&[], "npm", "express"));
    }
}
