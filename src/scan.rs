//! Runs a scan: walks the folder, analyzes the code, reads the
//! dependencies and (if allowed) looks up known vulnerabilities.

use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::engine::{self, CodeReport, Counts, Inputs, Metrics, Ratings};
use crate::i18n::t;
use crate::manifest::{self, Dep};
use crate::osv;
use crate::report::{DepEntry, GateResult, ManifestInfo, Project, Report, ScannerInfo, VulnSummary, REPORT_SCHEMA};
use crate::util;
use crate::walk;

const MAX_MANIFESTS: usize = 400;

pub struct Options {
    pub root: PathBuf,
    pub project: Option<String>,
    pub excludes: Vec<String>,
    pub private: Vec<String>,
    pub offline: bool,
    pub no_deps: bool,
    pub no_code: bool,
    pub osv_url: String,
    /// What the project changes in the analysis (rules, severities, ignores, thresholds, its own rules).
    pub profile: crate::profile::Profile,
}

fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Reads a lock file of the project. Like the walk, it follows no links: a lock
/// file that is a link (or sits in a linked folder) could point outside the project.
fn read_lock(root: &Path, rel: &str) -> Option<String> {
    let mut path = root.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        let kind = std::fs::symlink_metadata(&path).ok()?.file_type();
        if kind.is_symlink() || kind.is_file() != parts.peek().is_none() {
            return None;
        }
    }
    walk::read_text(&path)
}

/// Looks for `name` in `dir` and then in each folder above it, up to the root.
fn find_upwards(root: &Path, dir: &str, name: &str) -> Option<(String, String)> {
    let mut d = dir.to_string();
    loop {
        let rel = join_rel(&d, name);
        if let Some(text) = read_lock(root, &rel) {
            return Some((rel, text));
        }
        if d.is_empty() {
            return None;
        }
        d = d.rfind('/').map(|i| d[..i].to_string()).unwrap_or_default();
    }
}

/// Gradle: the `gradle.lockfile` next to the build file and the version catalog
/// (`gradle/libs.versions.toml`), which sits at the root of the build. Both go to
/// the manifest reader in one text; the path shown is the lock file's, or the
/// catalog's when there is no lock file.
fn gradle_lock(root: &Path, dir: &str) -> Option<(String, String)> {
    let lock_rel = join_rel(dir, "gradle.lockfile");
    let lock = read_lock(root, &lock_rel);
    let catalog = find_upwards(root, dir, "gradle/libs.versions.toml");
    if lock.is_none() && catalog.is_none() {
        return None;
    }
    let text = manifest::gradle_lock_text(lock.as_deref(), catalog.as_ref().map(|(_, text)| text.as_str()));
    let rel = if lock.is_some() { lock_rel } else { catalog.map(|(rel, _)| rel).unwrap_or(lock_rel) };
    Some((rel, text))
}

/// The lock file of a manifest: path (relative to the root) and content.
fn find_lock(root: &Path, manifest_rel: &str) -> Option<(String, String)> {
    let base = manifest_rel.rsplit('/').next().unwrap_or(manifest_rel).to_ascii_lowercase();
    let dir = manifest_rel.rfind('/').map(|i| &manifest_rel[..i]).unwrap_or("");
    let names: &[&str] = match base.as_str() {
        // the lock file sits at the workspace root: search from the manifest's folder upwards
        "cargo.toml" => return find_upwards(root, dir, "Cargo.lock"),
        "build.gradle" | "build.gradle.kts" => return gradle_lock(root, dir),
        // the others sit next to the manifest; the first one found is used
        "package.json" => &["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"],
        "pyproject.toml" => &["poetry.lock", "uv.lock", "pdm.lock"],
        "pipfile" => &["Pipfile.lock"],
        "composer.json" => &["composer.lock"],
        "gemfile" => &["Gemfile.lock"],
        "pubspec.yaml" => &["pubspec.lock"],
        "package.swift" => &["Package.resolved"],
        "mix.exs" => &["mix.lock"],
        b if b.ends_with(".csproj") || b.ends_with(".fsproj") || b.ends_with(".vbproj") => &["packages.lock.json"],
        _ => &[],
    };
    names.iter().find_map(|name| {
        let rel = join_rel(dir, name);
        read_lock(root, &rel).map(|text| (rel, text))
    })
}

fn empty_code() -> CodeReport {
    CodeReport {
        ratings: Ratings { suspicion: 'A', security: 'A', reliability: 'A', maintainability: 'A' },
        metrics: Metrics::default(),
        counts: {
            let mut c = Counts::default();
            for t in crate::rules::TYPE_ORDER {
                c.by_type.insert(t, 0);
            }
            for s in crate::rules::SEV_ORDER {
                c.by_severity.insert(s, 0);
            }
            c
        },
        rules: Vec::new(),
        findings: Vec::new(),
        capabilities: Vec::new(),
        install_files: Vec::new(),
        verdict: t!("code.not_analyzed").into(),
        worst_suspicion: None,
        note: None,
        suppressed: Vec::new(),
        customization: None,
    }
}

/// Runs the scan. Returns the report and the warnings to show to the user.
pub fn run(opts: &Options) -> Result<(Report, Vec<String>), String> {
    let started = Instant::now();
    let scanned_at = util::iso_now();
    let mut warnings = Vec::new();
    let tree = walk::walk(&opts.root, &opts.excludes)?;
    let root = tree.root.clone();

    let git = util::git_info(&root);
    let name = opts
        .project
        .as_deref()
        // the name ends up in reports, banners and the README: one line, no control characters
        .map(util::clean_name)
        .filter(|n| !n.is_empty())
        .or_else(|| root.file_name().map(|n| util::clean_name(&n.to_string_lossy())).filter(|n| !n.is_empty()))
        .unwrap_or_else(|| "projeto".into());

    // ---------- code ----------
    let code = if opts.no_code {
        empty_code()
    } else {
        let unreadable = std::sync::atomic::AtomicU64::new(0);
        let load = |rel: &str| match walk::read_source(&root, rel) {
            Ok(text) => text,
            Err(_) => {
                unreadable.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            }
        };
        let report = engine::analyze(Inputs {
            sources: tree.sources.clone(),
            load: &load,
            binaries: tree.binaries,
            all_paths: tree.all_paths,
            files_seen: tree.files_seen,
            skipped: tree.skipped,
            profile: &opts.profile,
        });
        crate::analyze::timing::report();
        let n = unreadable.into_inner();
        if n > 0 {
            warnings.push(t!("warn.unreadable", n = n));
        }
        report
    };

    // ---------- dependencies ----------
    let mut manifests: Vec<ManifestInfo> = Vec::new();
    let mut declared: Vec<Dep> = Vec::new();
    if !opts.no_deps {
        let mut paths = tree.manifests.clone();
        paths.sort_by(|a, b| a.split('/').count().cmp(&b.split('/').count()).then_with(|| a.cmp(b)));
        if paths.len() > MAX_MANIFESTS {
            warnings.push(t!("warn.manifests_limit", n = paths.len() - MAX_MANIFESTS, max = MAX_MANIFESTS));
            paths.truncate(MAX_MANIFESTS);
        }
        for rel in paths {
            let Some(text) = walk::read_text(&root.join(&rel)) else {
                manifests.push(ManifestInfo { path: rel, count: 0, lock: None, error: Some(t!("manifest.unreadable").into()) });
                continue;
            };
            let lock = find_lock(&root, &rel);
            match manifest::parse_manifest(&rel, &text, lock.as_ref().map(|(_, t)| t.as_str())) {
                Ok(deps) => {
                    manifests.push(ManifestInfo { path: rel, count: deps.iter().filter(|d| d.direct).count(), lock: lock.map(|(p, _)| p), error: None });
                    declared.extend(deps);
                }
                Err(e) => manifests.push(ManifestInfo { path: rel, count: 0, lock: None, error: Some(e) }),
            }
        }
    }
    let mut deps: Vec<DepEntry> = manifest::dedupe(declared)
        .into_iter()
        .map(|d| DepEntry {
            private: !d.local && manifest::is_private(&opts.private, d.eco, &d.name),
            eco: d.eco,
            name: d.name,
            version: d.version,
            declared: d.declared,
            scope: if d.dev { "dev" } else { "prod" },
            direct: d.direct,
            manifest: d.manifest,
            locked: d.locked,
            local: d.local,
            checked: false,
            license: d.license,
            malicious: false,
            vulns: Vec::new(),
        })
        .collect();

    // ---------- known vulnerabilities ----------
    let mut vs = VulnSummary::default();
    if opts.no_deps {
        vs.reason = Some(t!("vuln.reason.no_deps").into());
    } else if opts.offline {
        vs.reason = Some(t!("vuln.reason.offline").into());
    } else {
        // only ecosystem, name and version of public dependencies leave the machine
        let mut index = Vec::new();
        let mut queries = Vec::new();
        for (i, d) in deps.iter().enumerate() {
            if d.private || d.local || manifest::osv_ecosystem(d.eco).is_none() {
                continue;
            }
            if let Some(v) = &d.version {
                index.push(i);
                queries.push(osv::Query { eco: d.eco, name: d.name.clone(), version: v.clone() });
            }
        }
        vs.queried = queries.len();
        match osv::check(&opts.osv_url, &queries) {
            Ok(outcome) => {
                vs.checked = true;
                vs.source = Some("OSV (osv.dev)".into());
                vs.truncated = outcome.truncated;
                for &i in &index {
                    deps[i].checked = true;
                }
                for (qi, list) in outcome.by_query {
                    deps[index[qi]].vulns = list;
                }
            }
            Err(e) => {
                vs.reason = Some(t!("vuln.reason.failed", err = e));
                warnings.push(t!("warn.osv_failed", err = e));
            }
        }
    }
    for d in &mut deps {
        if d.vulns.is_empty() {
            continue;
        }
        // OSV lists the packages reported as malicious under ids that start with `MAL-`
        d.malicious = d.vulns.iter().any(|v| v.id.starts_with("MAL-"));
        vs.malicious += usize::from(d.malicious);
        vs.deps_affected += 1;
        vs.total += d.vulns.len();
        for v in &d.vulns {
            *vs.by_severity.entry(v.severity.clone()).or_insert(0) += 1;
        }
    }
    if vs.truncated {
        warnings.push(t!("warn.truncated").into());
    }

    // the rules of the findings, with the ones the project wrote: what the reports explain
    let rule_info = crate::report::rule_info(&code.findings, &opts.profile.rules().collect::<Vec<_>>());

    let report = Report {
        code_shared: false,
        schema: REPORT_SCHEMA,
        project: Project { name, repo_url: git.repo_url, branch: git.branch, commit: git.commit },
        root: display_path(&root),
        scanner: ScannerInfo::current(),
        scanned_at,
        duration_ms: started.elapsed().as_millis() as u64,
        code_analyzed: !opts.no_code,
        deps_analyzed: !opts.no_deps,
        ratings: code.ratings,
        metrics: code.metrics,
        counts: code.counts,
        rules: code.rules,
        findings: code.findings,
        capabilities: code.capabilities,
        install_files: code.install_files,
        verdict: code.verdict,
        note: code.note,
        manifests,
        dependencies: deps,
        vulnerabilities: vs,
        gate: GateResult::default(),
        suppressed: code.suppressed,
        customization: code.customization,
        coverage: None,
        licenses: None,
        baseline: None,
        rule_info,
    };
    Ok((report, warnings))
}
