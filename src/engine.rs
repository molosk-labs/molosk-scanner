//! Combines the per-file analysis into a code report: counts, metrics,
//! cross-file duplication, combined rules and the A to E ratings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde::Serialize;

use crate::analyze::{self, effective_sev, Extra, FileResult, RawFinding};
use crate::architecture::{self, FileImports};
use crate::excerpt::Excerpt;
use crate::i18n::t;
use crate::lang;
use crate::profile::{By, Profile};
use crate::rules::{self, grade, maintainability_grade, sev_rank, type_rank};

/// Limit of code files analyzed in one run.
pub const MAX_FILES: usize = 20_000;
/// Limit of S068 (binary) findings listed.
const MAX_BINARY_FINDINGS: usize = 20;
const MAX_DUP_WINDOWS: usize = 400_000;
/// Suppressed findings listed in the report. The total is always counted.
pub const MAX_SUPPRESSED: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: &'static str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub severity: &'static str,
    pub title: &'static str,
    pub group: &'static str,
    pub file: String,
    pub line: u32,
    /// Snippet of the line. Only exists in the local reports; never uploaded.
    pub snippet: String,
    /// The line and a few around it, with secrets hidden: for the HTML report and `--with-code`.
    #[serde(skip)]
    pub code: Option<Excerpt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub install: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
    /// The finding was not in the baseline (`--baseline`). `None` without a baseline.
    #[serde(rename = "new", skip_serializing_if = "Option::is_none")]
    pub is_new: Option<bool>,
}

/// The measures of one function that the same refactoring fixes (see the technical debt).
const FUNCTION_SHAPE: [&str; 4] = ["C020", "C021", "C022", "C023"];

/// A finding left out of the report by the project: a `molosk-ignore` comment in the
/// code or an `[[ignore]]` entry of `molosk.toml`.
#[derive(Debug, Clone, Serialize)]
pub struct SuppressedFinding {
    pub rule: &'static str,
    pub file: String,
    pub line: u32,
    /// `comment` or `config`.
    pub by: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What the project changed in the analysis.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Customization {
    /// Built-in rules turned off.
    pub disabled: Vec<&'static str>,
    /// Opt-in rules turned on.
    pub enabled: Vec<&'static str>,
    /// Rules written by the project.
    pub custom: Vec<&'static str>,
    /// Findings left out by a comment in the code.
    pub suppressed_by_comment: u64,
    /// Findings left out by `molosk.toml`.
    pub suppressed_by_config: u64,
    /// `[[ignore]]` entries that are past their date and no longer apply.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub expired: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleStat {
    pub id: &'static str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub severity: &'static str,
    pub count: u64,
    pub files: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metrics {
    /// Code files analyzed.
    pub files: u64,
    /// Total lines of the analyzed files.
    pub lines: u64,
    /// Non-empty lines.
    pub code_lines: u64,
    pub functions: u64,
    pub complexity: u64,
    pub complexity_per_function: f64,
    /// Percentage of duplicated lines (0-100).
    pub duplication: f64,
    pub languages: BTreeMap<String, u64>,
    // --- local reports only ---
    pub files_seen: u64,
    pub minified: u64,
    pub binaries: u64,
    pub skipped: u64,
    pub debt_minutes: u64,
    pub debt_ratio: f64,
    /// Bugs and vulnerabilities per thousand lines of code.
    pub defect_density: f64,
    /// Findings the project left out with a comment in the code or in `molosk.toml`.
    #[serde(skip_serializing_if = "is_zero")]
    pub suppressed: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct Ratings {
    pub suspicion: char,
    pub security: char,
    pub reliability: char,
    pub maintainability: char,
}

impl Ratings {
    pub fn all(&self) -> [(&'static str, char); 4] {
        [
            ("suspicion", self.suspicion),
            ("security", self.security),
            ("reliability", self.reliability),
            ("maintainability", self.maintainability),
        ]
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    #[serde(rename = "byType")]
    pub by_type: BTreeMap<&'static str, u64>,
    #[serde(rename = "bySeverity")]
    pub by_severity: BTreeMap<&'static str, u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeReport {
    pub ratings: Ratings,
    pub metrics: Metrics,
    pub counts: Counts,
    pub rules: Vec<RuleStat>,
    pub findings: Vec<Finding>,
    pub capabilities: Vec<&'static str>,
    pub install_files: Vec<String>,
    pub verdict: String,
    pub worst_suspicion: Option<&'static str>,
    pub note: Option<String>,
    /// Findings the project left out (at most `MAX_SUPPRESSED` are listed).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedFinding>,
    /// What the project changed in the analysis; `None` when it changed nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customization: Option<Customization>,
}

pub struct Binary {
    pub file: String,
    pub size: u64,
}

/// Analysis input: relative paths (with "/") and how to read each one.
pub struct Inputs<'a> {
    /// Code files to analyze.
    pub sources: Vec<String>,
    /// Reads the content of a file. `None` = skipped (too large, binary, error).
    pub load: &'a (dyn Fn(&str) -> Option<String> + Sync),
    pub binaries: Vec<Binary>,
    /// Every path seen (to find a Cargo.toml next to a build.rs).
    pub all_paths: HashSet<String>,
    pub files_seen: u64,
    pub skipped: u64,
    /// What the project changed in the analysis.
    pub profile: &'a Profile,
}

/// A `.dockerignore` that applies to this Dockerfile: its own (`Dockerfile.dockerignore`), one in
/// its folder, or one at the root of the project, where the build usually runs from.
fn has_dockerignore(dockerfile: &str, all_paths: &HashSet<String>) -> bool {
    all_paths.contains(&format!("{dockerfile}.dockerignore")) || all_paths.contains(&join(dir_of(dockerfile), ".dockerignore")) || all_paths.contains(".dockerignore")
}

fn cap_label(cap: &str) -> Option<&'static str> {
    Some(match cap {
        "net" => t!("cap.net"),
        "shell" => t!("cap.shell"),
        "eval" => t!("cap.eval"),
        "dynload" => t!("cap.dynload"),
        "envall" => t!("cap.envall"),
        "secretfile" => t!("cap.secretfile"),
        "blob" => t!("cap.blob"),
        _ => return None,
    })
}

fn dir_of(file: &str) -> &str {
    file.rfind('/').map(|i| &file[..i]).unwrap_or("")
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Files that run at install or build time, known before reading the package.json files.
fn initial_install_files(inp: &Inputs) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for f in &inp.sources {
        let base = analyze::base_of(f);
        let depth = f.split('/').count();
        if base == "setup.py" && depth <= 2 {
            set.insert(f.clone());
        }
        if base == "build.rs" && inp.all_paths.contains(&join(dir_of(f), "Cargo.toml")) {
            set.insert(f.clone());
        }
        let ext = analyze::ext_of(f);
        if ext == "targets" || ext == "props" || matches!(base.as_str(), "install.ps1" | "init.ps1" | "uninstall.ps1") {
            set.insert(f.clone());
        }
    }
    set
}

/// Kinds of file told apart by what is inside: any of them may turn up where the first is found.
const SAME_NAME: [(&str, &[&str]); 3] = [("yaml", &["gha", "compose", "ci", "cfn", "k8s"]), ("c", &["cpp", "objc"]), ("objc", &[])];

/// Compiles the expressions these files can ask for, on every core. An expression is compiled
/// the first time a file needs it; left to the workers that happens one at a time, since they
/// all go through the rules in the same order, and it is most of the time of a small scan.
fn warm(files: &[String], profile: &Profile, threads: usize) {
    let mut ids: Vec<&'static str> = files.iter().filter_map(|f| lang::detect(f)).map(|l| l.id).collect();
    ids.sort_unstable();
    ids.dedup();
    for (first, others) in SAME_NAME {
        if ids.contains(&first) {
            ids.extend(others);
        }
    }
    let langs: Vec<&lang::Lang> = lang::LANGS.iter().filter(|l| ids.contains(&l.id) && !profile.skip_langs.contains(&l.id)).collect();
    let wanted = |p: &&rules::Pattern| langs.iter().any(|l| lang::covers(p.langs, l) && !p.except.contains(&l.id));
    let patterns: Vec<&rules::Pattern> = profile.rules().filter(|r| profile.enabled(r.index) || r.def.cap.is_some()).flat_map(|r| r.patterns.iter()).filter(wanted).collect();
    let next = AtomicUsize::new(0);
    let clock = analyze::timing::start();
    std::thread::scope(|s| {
        for _ in 0..threads.min(patterns.len()) {
            s.spawn(|| {
                while let Some(p) = patterns.get(next.fetch_add(1, Ordering::Relaxed)) {
                    p.compile();
                }
            });
        }
    });
    if let Some(clock) = clock.filter(|_| !patterns.is_empty()) {
        eprintln!("molosk: {} expressions of the rules prepared in {} ms", patterns.len(), clock.elapsed().as_millis());
    }
}

fn run_parallel(files: &[String], install: &BTreeSet<String>, load: &(dyn Fn(&str) -> Option<String> + Sync), profile: &Profile) -> Vec<FileResult> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 12);
    warm(files, profile, threads);
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, FileResult)>> = Mutex::new(Vec::with_capacity(files.len()));
    // compile the rules before spawning the threads
    let _ = rules::compiled();
    // tests pin the language per thread: the workers inherit it from the caller
    #[cfg(test)]
    let lang = crate::i18n::current();
    std::thread::scope(|s| {
        for _ in 0..threads.min(files.len().max(1)) {
            s.spawn(|| {
                #[cfg(test)]
                crate::i18n::set_for_test(lang);
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(f) = files.get(i) else { break };
                    let Some(text) = load(f) else { continue };
                    if let Some(r) = analyze::analyze_file(f, &text, install.contains(f), profile) {
                        out.lock().unwrap_or_else(|e| e.into_inner()).push((i, r));
                    }
                }
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

pub fn analyze(inp: Inputs) -> CodeReport {
    let profile = inp.profile;
    let total = profile.total();
    let mut sources = inp.sources.clone();
    sources.sort();
    sources.dedup();
    let mut skipped = inp.skipped;
    if sources.len() > MAX_FILES {
        skipped += (sources.len() - MAX_FILES) as u64;
        sources.truncate(MAX_FILES);
    }

    // 1st pass: package.json (to learn which files run at install time); 2nd: the rest
    let mut install = initial_install_files(&inp);
    let (manifests, rest): (Vec<String>, Vec<String>) = sources.iter().cloned().partition(|f| analyze::base_of(f) == "package.json");
    let mut results = run_parallel(&manifests, &install, inp.load, profile);
    for r in &results {
        for f in &r.install_files {
            install.insert(f.clone());
        }
    }
    results.extend(run_parallel(&rest, &install, inp.load, profile));

    let mut m = Metrics { files_seen: inp.files_seen, skipped, binaries: inp.binaries.len() as u64, ..Default::default() };
    let mut raw: Vec<(String, RawFinding)> = Vec::new();
    let mut hits = vec![0u64; total];
    let mut hit_files = vec![0u64; total];
    let mut suppressed: Vec<SuppressedFinding> = Vec::new();
    let (mut by_comment, mut by_config) = (0u64, 0u64);
    // lines of the programming languages: the technical debt ratio is measured against them
    let mut debt_lines = 0u64;
    let mut caps: BTreeSet<&'static str> = BTreeSet::new();
    let mut dup_seen: HashSet<u64> = HashSet::new();
    let (mut dup_lines, mut dup_base) = (0u64, 0u64);
    let mut analyzed: HashSet<String> = HashSet::new();
    let mut modules: Vec<FileImports> = Vec::new();
    let h107 = rules::by_id("H107").index;

    for mut r in results {
        m.files += 1;
        m.lines += r.total_lines;
        m.code_lines += r.code_lines;
        m.complexity += r.decisions;
        m.functions += r.functions;
        if r.minified {
            m.minified += 1;
        }
        if r.measured {
            debt_lines += r.code_lines;
        }
        for s in &r.suppressed {
            match s.by {
                By::Comment => by_comment += 1,
                By::Config => by_config += 1,
            }
            if suppressed.len() < MAX_SUPPRESSED {
                suppressed.push(SuppressedFinding {
                    rule: profile.rule(s.rule).def.id,
                    file: r.file.clone(),
                    line: s.line,
                    by: if s.by == By::Comment { "comment" } else { "config" },
                    reason: s.reason.clone(),
                });
            }
        }
        *m.languages.entry(r.language.to_string()).or_insert(0) += r.code_lines;
        // `COPY . .` copies what a `.dockerignore` does not leave out: with one, there is a list to trust
        if r.findings.iter().any(|f| f.rule == h107) && has_dockerignore(&r.file, &inp.all_paths) {
            r.findings.retain(|f| f.rule != h107);
            r.hits.retain(|(idx, _)| *idx != h107);
        }
        for (idx, n) in &r.hits {
            hits[*idx] += u64::from(*n);
            hit_files[*idx] += 1;
        }
        caps.extend(r.caps.iter().copied());
        // duplication
        let mut dup = 0u64;
        for h in &r.dup_windows {
            if dup_seen.len() >= MAX_DUP_WINDOWS {
                break;
            }
            if !dup_seen.insert(*h) {
                dup += 4;
            }
        }
        dup_lines += dup;
        dup_base += r.dup_base;
        if dup >= u64::from(profile.thresholds.duplicated_lines) && profile.on("C014") && profile.ignored(rules::by_id("C014"), &r.file, "").is_none() {
            raw.push((
                r.file.clone(),
                RawFinding {
                    rule: rules::by_id("C014").index,
                    line: 1,
                    snippet: t!("detail.dup", n = dup),
                    code: None,
                    extra: Extra { install: install.contains(&r.file), test: r.is_test, ..Default::default() },
                },
            ));
        }
        for f in r.findings {
            raw.push((r.file.clone(), f));
        }
        if !r.imports.is_empty() {
            modules.push(FileImports { file: r.file.clone(), lang: r.lang, imports: r.imports });
        } else if r.measured {
            // a file that imports nothing can still be imported
            modules.push(FileImports { file: r.file.clone(), lang: r.lang, imports: Vec::new() });
        }
        analyzed.insert(r.file);
    }

    // ----- how the files depend on each other -----
    modules.sort_by(|a, b| a.file.cmp(&b.file));
    let c100 = rules::by_id("C100");
    if profile.on("C100") {
        let edges = architecture::edges(&modules);
        for cycle in architecture::cycles(&modules, &edges) {
            let file = &modules[cycle.file].file;
            if profile.ignored(c100, file, "").is_some() {
                continue;
            }
            let path = architecture::describe(&modules, &cycle);
            let detail = if cycle.size + 1 > cycle.path.len() { t!("detail.cycle_more", n = cycle.size, path = path) } else { t!("detail.cycle", path = path) };
            raw.push((file.clone(), RawFinding { rule: c100.index, line: cycle.line, snippet: detail, code: None, extra: Extra { test: analyze::is_test_path(file), ..Default::default() } }));
        }
    }
    let c107 = rules::by_id("C107");
    if profile.on("C107") && !profile.layers.is_empty() {
        let mut per_file: HashMap<usize, u32> = HashMap::new();
        for v in architecture::forbidden(&modules, &profile.layers) {
            let file = &modules[v.file].file;
            let shown = per_file.entry(v.file).or_insert(0);
            if *shown >= c107.def.max || profile.ignored(c107, file, &v.target).is_some() {
                continue;
            }
            *shown += 1;
            let detail = match &profile.layers[v.layer].reason {
                Some(reason) => t!("detail.layer_reason", target = v.target, reason = reason),
                None => t!("detail.layer", target = v.target),
            };
            raw.push((file.clone(), RawFinding { rule: c107.index, line: v.line, snippet: detail, code: None, extra: Extra { test: analyze::is_test_path(file), ..Default::default() } }));
        }
    }

    // prebuilt binaries inside the project
    let s068 = rules::by_id("S068");
    let binaries = inp.binaries.iter().filter(|b| profile.on("S068") && profile.ignored(s068, &b.file, "").is_none());
    for b in binaries.take(MAX_BINARY_FINDINGS) {
        raw.push((
            b.file.clone(),
            RawFinding {
                rule: rules::by_id("S068").index,
                line: 1,
                snippet: format!("{} KB", b.size / 1024),
                code: None,
                extra: Extra { test: analyze::is_test_path(&b.file), ..Default::default() },
            },
        ));
    }
    // a build.rs that uses the network, a shell or dynamic execution runs at compile time
    let s061 = rules::by_id("S061").index;
    let build_scripts: Vec<String> = raw
        .iter()
        .filter(|(f, r)| r.rule == s061 && analyze::base_of(f) == "build.rs" && profile.on("S060") && profile.ignored(rules::by_id("S060"), f, "").is_none())
        .map(|(f, _)| f.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for f in build_scripts {
        raw.push((
            f,
            RawFinding {
                rule: rules::by_id("S060").index,
                line: 1,
                snippet: t!("detail.build_rs").into(),
                code: None,
                extra: Extra::default(),
            },
        ));
    }

    let mut findings: Vec<Finding> = raw
        .into_iter()
        .map(|(file, f)| {
            let rule = profile.rule(f.rule);
            let severity = effective_sev(rule, profile.base_severity(rule), &file, &f.extra);
            Finding {
                rule: rule.def.id,
                kind: rule.def.kind,
                severity,
                title: rules::title(rule.def),
                group: rules::group_label(rule.def.group),
                is_new: None,
                file,
                line: f.line,
                snippet: f.snippet,
                code: f.code,
                detail: f.extra.detail,
                install: f.extra.install,
                test: f.extra.test,
            }
        })
        .collect();

    // count by type and severity (each stored finding counts once)
    let mut counts = Counts::default();
    for t in rules::TYPE_ORDER {
        counts.by_type.insert(t, 0);
    }
    for s in rules::SEV_ORDER {
        counts.by_severity.insert(s, 0);
    }
    let index_of: std::collections::HashMap<&'static str, usize> = profile.rules().map(|r| (r.def.id, r.index)).collect();
    let mut found = vec![0u64; total];
    let mut found_files: Vec<BTreeSet<&str>> = vec![BTreeSet::new(); total];
    for f in &findings {
        *counts.by_type.entry(f.kind).or_insert(0) += 1;
        *counts.by_severity.entry(f.severity).or_insert(0) += 1;
        let idx = index_of[f.rule];
        found[idx] += 1;
        found_files[idx].insert(f.file.as_str());
    }

    // remediation effort: line rules count once per affected file
    let mut debt = 0u64;
    // a function that is long, has many paths, is hard to follow and nests deeply is fixed by
    // one refactoring: the four measures count once for each file, not four times
    let mut reshaped: HashSet<&str> = HashSet::new();
    let mut reshape_minutes = 0u64;
    for r in profile.rules().filter(|r| r.def.kind == "smell") {
        if FUNCTION_SHAPE.contains(&r.def.id) {
            if !found_files[r.index].is_empty() {
                reshape_minutes = reshape_minutes.max(u64::from(r.def.min));
                reshaped.extend(found_files[r.index].iter().copied());
            }
            continue;
        }
        // the rules of the platform catalog that are about the whole file count per finding (one
        // per file); every other rule counts once for each file it is found in
        let n = if r.patterns.is_empty() && r.index < rules::RULES.len() { found[r.index] } else { hit_files[r.index].max(found_files[r.index].len() as u64) };
        debt += u64::from(r.def.min) * n;
    }
    debt += reshape_minutes * reshaped.len() as u64;
    // 30 s per line, as in Sonar: the cost of writing the code
    let ratio = debt as f64 / (debt_lines as f64 * 0.5).max(1.0);
    let worst = |kind: &str, skip_info: bool| -> Option<&'static str> {
        findings
            .iter()
            .filter(|f| f.kind == kind && !(skip_info && f.severity == "info"))
            .map(|f| f.severity)
            .max_by_key(|s| sev_rank(s))
    };
    let ratings = Ratings {
        suspicion: grade(worst("suspeita", false)),
        security: grade(worst("vuln", false)),
        reliability: grade(worst("bug", false)),
        maintainability: maintainability_grade(ratio),
    };
    let worst_suspicion = worst("suspeita", true);

    let rule_stats: Vec<RuleStat> = profile
        .rules()
        .filter(|r| profile.enabled(r.index) && (hits[r.index] > 0 || found[r.index] > 0))
        .map(|r| RuleStat {
            id: r.def.id,
            kind: r.def.kind,
            severity: profile.base_severity(r),
            count: hits[r.index].max(found[r.index]),
            files: hit_files[r.index].max(found_files[r.index].len() as u64),
        })
        .collect();
    drop(found_files);

    findings.sort_by(|a, b| {
        let rank = |f: &Finding| u32::from(sev_rank(f.severity)) * 10 + u32::from(type_rank(f.kind));
        rank(b).cmp(&rank(a)).then_with(|| a.file.cmp(&b.file)).then_with(|| a.line.cmp(&b.line)).then_with(|| a.rule.cmp(b.rule))
    });

    let suspicious: Vec<&Finding> = findings.iter().filter(|f| f.kind == "suspeita" && f.severity != "info").collect();
    let verdict = match suspicious.first() {
        None => t!("verdict.none").to_string(),
        Some(first) => t!("verdict.some", n = suspicious.len(), title = crate::i18n::inline(first.title)),
    };

    let round1 = |v: f64| (v * 10.0).round() / 10.0;
    m.complexity_per_function = round1(m.complexity as f64 / m.functions.max(1) as f64 + 1.0);
    m.duplication = if dup_base > 0 { round1(dup_lines as f64 / dup_base as f64 * 100.0).min(100.0) } else { 0.0 };
    m.debt_minutes = debt;
    m.debt_ratio = round1(ratio * 100.0);
    let defects = findings.iter().filter(|f| f.kind == "bug" || f.kind == "vuln").count() as f64;
    m.defect_density = if debt_lines > 0 { (defects / (debt_lines as f64 / 1000.0) * 100.0).round() / 100.0 } else { 0.0 };
    m.suppressed = by_comment + by_config;
    let builtin = rules::compiled();
    let customization = (profile.customized || m.suppressed > 0 || !profile.expired.is_empty()).then(|| Customization {
        disabled: builtin.iter().filter(|r| !r.opt_in && !profile.enabled(r.index)).map(|r| r.def.id).collect(),
        enabled: builtin.iter().filter(|r| r.opt_in && profile.enabled(r.index)).map(|r| r.def.id).collect(),
        custom: profile.custom.iter().map(|r| r.def.id).collect(),
        suppressed_by_comment: by_comment,
        suppressed_by_config: by_config,
        expired: profile.expired.clone(),
    });

    let note = if m.files == 0 && m.binaries > 0 {
        Some(t!("note.only_binaries").to_string())
    } else if m.skipped > 0 {
        Some(t!("note.skipped", n = m.skipped))
    } else {
        None
    };

    CodeReport {
        ratings,
        metrics: m,
        counts,
        rules: rule_stats,
        findings,
        capabilities: caps.iter().filter_map(|c| cap_label(c)).collect(),
        install_files: install.into_iter().filter(|f| analyzed.contains(f)).collect(),
        verdict,
        worst_suspicion,
        note,
        suppressed,
        customization,
    }
}

/// Analyzes a set of in-memory files (used by the tests).
#[cfg(test)]
pub fn analyze_texts(files: &[(&str, &str)]) -> CodeReport {
    analyze_with(files, &Profile::default())
}

/// The same, with what a project changed in the analysis.
#[cfg(test)]
pub fn analyze_with(files: &[(&str, &str)], profile: &Profile) -> CodeReport {
    let map: std::collections::HashMap<String, String> = files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let load = |f: &str| map.get(f).cloned();
    analyze(Inputs {
        sources: files.iter().filter(|(k, _)| analyze::is_source(k)).map(|(k, _)| k.to_string()).collect(),
        load: &load,
        binaries: Vec::new(),
        all_paths: files.iter().map(|(k, _)| k.to_string()).collect(),
        files_seen: files.len() as u64,
        skipped: 0,
        profile,
    })
}
