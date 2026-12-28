//! Around the findings: the comparison with an earlier report (what is new), the license
//! policy of the project, the test coverage it measured and the limits of the quality gate.
//!
//! Everything here works on what is already on the machine: an earlier report, the lock
//! files, a coverage report left by the project's own test run. Nothing is looked up.

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::config::{self, Gate, LicensesConfig};
use crate::coverage::{self, Coverage, FileCoverage};
use crate::engine::Finding;
use crate::i18n::t;
use crate::manifest::wildcard_match;
use crate::report::DepEntry;

// ---------- baseline: what is new ----------

/// Result of comparing the scan with an earlier report (`--baseline`).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Baseline {
    /// The report the scan was compared with.
    pub file: String,
    /// Findings that were not in it.
    pub new_findings: u64,
    /// Findings that were already there.
    pub known: u64,
    /// Findings of the earlier report that are gone.
    pub fixed: u64,
}

/// What makes two findings the same one: rule, file and the text of the line. The line number
/// is left out on purpose, so that code moved up or down by an unrelated change stays known.
fn identity(rule: &str, file: &str, snippet: &str, line: u64) -> String {
    let text = snippet.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        format!("{rule}\u{1}{file}\u{1}#{line}")
    } else {
        format!("{rule}\u{1}{file}\u{1}{text}")
    }
}

/// Marks each finding as new or already known. `text` is a report written earlier by
/// `molosk scan --format json`; `name` is how the file is shown.
pub fn compare(findings: &mut [Finding], name: &str, text: &str) -> Result<Baseline, String> {
    let report: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| t!("baseline.invalid", file = name))?;
    let Some(list) = report.get("findings").and_then(Value::as_array) else {
        return Err(t!("baseline.invalid", file = name));
    };
    let mut earlier: HashMap<String, u64> = HashMap::new();
    for f in list {
        let (Some(rule), Some(file)) = (f.get("rule").and_then(Value::as_str), f.get("file").and_then(Value::as_str)) else { continue };
        let snippet = f.get("snippet").and_then(Value::as_str).unwrap_or("");
        let line = f.get("line").and_then(Value::as_u64).unwrap_or(0);
        *earlier.entry(identity(rule, file, snippet, line)).or_insert(0) += 1;
    }
    let mut out = Baseline { file: name.to_string(), ..Baseline::default() };
    for f in findings.iter_mut() {
        let known = match earlier.get_mut(&identity(f.rule, &f.file, &f.snippet, u64::from(f.line))) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        };
        f.is_new = Some(!known);
        if known {
            out.known += 1;
        } else {
            out.new_findings += 1;
        }
    }
    out.fixed = earlier.values().sum();
    Ok(out)
}

// ---------- licenses ----------

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LicenseIssue {
    pub eco: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub license: String,
    /// "prod" | "dev"
    pub scope: &'static str,
}

/// Licenses of the dependencies, as far as the lock files state them, against the policy of
/// the project (`[licenses]` in `molosk.toml`).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Licenses {
    /// Registry dependencies whose lock file states a license.
    pub known: usize,
    /// Registry dependencies with no license in the lock file.
    pub unknown: usize,
    pub by_license: BTreeMap<String, usize>,
    /// With a license the project refuses (`deny`).
    pub denied: Vec<LicenseIssue>,
    /// With a license outside the ones the project accepts (`allow`).
    pub not_allowed: Vec<LicenseIssue>,
}

/// Limit of the alternatives one license expression is opened into.
const MAX_ALTERNATIVES: usize = 32;

/// Reads a SPDX expression into its alternatives: `(MIT OR Apache-2.0) AND BSD-3-Clause` gives
/// `[MIT, BSD-3-Clause]` and `[Apache-2.0, BSD-3-Clause]`. `None`: not an expression.
fn alternatives(expr: &str) -> Option<Vec<Vec<String>>> {
    let spaced = expr.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut pos = 0;
    let out = or_expr(&tokens, &mut pos, 0)?;
    (pos == tokens.len() && !out.is_empty()).then_some(out)
}

fn is_word(token: &str, word: &str) -> bool {
    token.eq_ignore_ascii_case(word)
}

fn or_expr(tokens: &[&str], pos: &mut usize, depth: usize) -> Option<Vec<Vec<String>>> {
    let mut out = and_expr(tokens, pos, depth)?;
    while tokens.get(*pos).is_some_and(|t| is_word(t, "OR")) {
        *pos += 1;
        out.extend(and_expr(tokens, pos, depth)?);
        if out.len() > MAX_ALTERNATIVES {
            return None;
        }
    }
    Some(out)
}

fn and_expr(tokens: &[&str], pos: &mut usize, depth: usize) -> Option<Vec<Vec<String>>> {
    let mut out = factor(tokens, pos, depth)?;
    while tokens.get(*pos).is_some_and(|t| is_word(t, "AND")) {
        *pos += 1;
        let right = factor(tokens, pos, depth)?;
        let mut product = Vec::new();
        for a in &out {
            for b in &right {
                product.push(a.iter().chain(b.iter()).cloned().collect::<Vec<String>>());
            }
        }
        if product.len() > MAX_ALTERNATIVES {
            return None;
        }
        out = product;
    }
    Some(out)
}

fn factor(tokens: &[&str], pos: &mut usize, depth: usize) -> Option<Vec<Vec<String>>> {
    let token = *tokens.get(*pos)?;
    if token == "(" {
        if depth > 8 {
            return None;
        }
        *pos += 1;
        let inner = or_expr(tokens, pos, depth + 1)?;
        if tokens.get(*pos) != Some(&")") {
            return None;
        }
        *pos += 1;
        return Some(inner);
    }
    if token == ")" || ["AND", "OR", "WITH"].iter().any(|w| is_word(token, w)) {
        return None;
    }
    *pos += 1;
    let mut id = token.to_string();
    // `GPL-2.0-only WITH Classpath-exception-2.0` is one license: the exception changes its terms
    if tokens.get(*pos).is_some_and(|t| is_word(t, "WITH")) {
        let exception = tokens.get(*pos + 1).filter(|t| !["(", ")"].contains(*t))?;
        id = format!("{id} WITH {exception}");
        *pos += 2;
    }
    Some(vec![vec![id]])
}

fn listed(patterns: &[String], id: &str) -> bool {
    patterns.iter().any(|p| wildcard_match(p.trim(), id))
}

/// A license is refused when every alternative it offers has a refused id; it is accepted when
/// at least one alternative has only accepted ids. Text that is not a SPDX expression ("SEE
/// LICENSE IN LICENSE.txt") is compared as a whole.
fn judge(license: &str, cfg: &LicensesConfig) -> (bool, bool) {
    let options = alternatives(license).unwrap_or_else(|| vec![vec![license.trim().to_string()]]);
    let denied = !cfg.deny.is_empty() && options.iter().all(|ids| ids.iter().any(|id| listed(&cfg.deny, id)));
    let accepted = cfg.allow.is_empty() || options.iter().any(|ids| ids.iter().all(|id| listed(&cfg.allow, id) && !listed(&cfg.deny, id)));
    (denied, accepted)
}

/// `None` when there is nothing to say: no lock file states a license and the project has no policy.
pub fn licenses(deps: &[DepEntry], cfg: &LicensesConfig) -> Option<Licenses> {
    let mut out = Licenses::default();
    for d in deps.iter().filter(|d| !d.local) {
        let Some(license) = d.license.as_deref().map(str::trim).filter(|l| !l.is_empty()) else {
            out.unknown += 1;
            continue;
        };
        out.known += 1;
        *out.by_license.entry(license.to_string()).or_insert(0) += 1;
        let (denied, accepted) = judge(license, cfg);
        let issue = || LicenseIssue { eco: d.eco, name: d.name.clone(), version: d.version.clone(), license: license.to_string(), scope: d.scope };
        if denied {
            out.denied.push(issue());
        } else if !accepted {
            out.not_allowed.push(issue());
        }
    }
    let has_policy = !cfg.deny.is_empty() || !cfg.allow.is_empty();
    (out.known > 0 || (has_policy && out.unknown > 0)).then_some(out)
}

// ---------- test coverage ----------

/// Largest coverage report that is read.
const MAX_COVERAGE_BYTES: u64 = 96 * 1024 * 1024;

/// What a coverage report says, for the reports of the scan.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageSummary {
    pub format: &'static str,
    pub sources: Vec<String>,
    pub lines_total: u64,
    pub lines_covered: u64,
    /// 0 to 100. `None`: the report counts no line.
    pub line_rate: Option<f64>,
    pub branches_total: u64,
    pub branches_covered: u64,
    pub branch_rate: Option<f64>,
    /// Files the report lists.
    pub files: usize,
    /// The files with the most lines no test runs, at most 10.
    pub least_covered: Vec<FileCoverage>,
}

pub fn summarize(c: &Coverage) -> CoverageSummary {
    let mut least: Vec<&FileCoverage> = c.files.iter().filter(|f| f.lines_total > f.lines_covered).collect();
    least.sort_by(|a, b| (b.lines_total - b.lines_covered).cmp(&(a.lines_total - a.lines_covered)).then_with(|| a.file.cmp(&b.file)));
    CoverageSummary {
        format: c.format,
        sources: c.sources.clone(),
        lines_total: c.lines_total,
        lines_covered: c.lines_covered,
        line_rate: c.line_rate(),
        branches_total: c.branches_total,
        branches_covered: c.branches_covered,
        branch_rate: c.branch_rate(),
        files: c.files.len(),
        least_covered: least.into_iter().take(10).cloned().collect(),
    }
}

fn read_report(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_COVERAGE_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned())
}

fn shown(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Reads the coverage reports of the project.
///
/// `asked` are the files of `--coverage`, relative to the current folder; `configured` the ones
/// of `[coverage] reports`, relative to the project and never outside it. A report that was
/// named and cannot be read is an error. With neither, the usual places of the project are
/// tried, and what is found there that is not a coverage report is silently left alone.
pub fn load_coverage(root: &Path, asked: &[PathBuf], configured: &[String]) -> Result<Option<Coverage>, String> {
    let mut named: Vec<(PathBuf, String)> = asked.iter().map(|p| (p.clone(), shown(p))).collect();
    if named.is_empty() {
        for rel in configured {
            let inside = Path::new(rel).components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
            if !inside || rel.trim().is_empty() {
                return Err(t!("coverage.outside", file = rel));
            }
            named.push((root.join(rel), rel.replace('\\', "/")));
        }
    }
    let mut reports = Vec::new();
    if !named.is_empty() {
        for (path, name) in named {
            let text = read_report(&path).ok_or_else(|| t!("coverage.invalid", file = name))?;
            reports.push(coverage::parse(&name, &text).map_err(|_| t!("coverage.invalid", file = name))?);
        }
    } else {
        for rel in coverage::discover(root) {
            if let Some(report) = read_report(&root.join(&rel)).and_then(|text| coverage::parse(&rel, &text).ok()) {
                reports.push(report);
            }
        }
    }
    Ok(coverage::merge(reports))
}

// ---------- quality gate ----------

/// The limits of the quality gate, from `molosk.toml` and the command line, already checked.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub fail_on: Option<&'static str>,
    pub fail_on_rating: Option<char>,
    /// CRITICAL | HIGH | MODERATE | LOW
    pub fail_on_vulnerability: Option<&'static str>,
    pub min_coverage: Option<f64>,
    pub max_duplication: Option<f64>,
    pub max_debt_ratio: Option<f64>,
    /// Finding type (or `total`) to the highest accepted count.
    pub max_findings: Vec<(&'static str, u64)>,
    /// Counts and severities look only at what is new compared with the baseline.
    pub new_code_only: bool,
}

pub fn vuln_severity(value: &str) -> Result<&'static str, String> {
    match value.trim().to_lowercase().as_str() {
        "critical" => Ok("CRITICAL"),
        "high" => Ok("HIGH"),
        "moderate" | "medium" => Ok("MODERATE"),
        "low" => Ok("LOW"),
        other => Err(t!("config.bad_vuln_severity", value = other)),
    }
}

fn finding_type(value: &str) -> Result<&'static str, String> {
    match value.trim().to_lowercase().as_str() {
        "suspeita" | "suspicious" | "suspicion" => Ok("suspeita"),
        "vuln" | "vulnerability" => Ok("vuln"),
        "hotspot" => Ok("hotspot"),
        "bug" => Ok("bug"),
        "smell" => Ok("smell"),
        "total" | "all" => Ok("total"),
        other => Err(t!("config.bad_gate_type", value = other)),
    }
}

fn percent(key: &str, value: Option<f64>) -> Result<Option<f64>, String> {
    match value {
        Some(v) if !(0.0..=100.0).contains(&v) => Err(t!("config.bad_percent", key = key, value = v)),
        other => Ok(other),
    }
}

impl Policy {
    /// The command line wins over the file of the project.
    pub fn build(gate: &Gate, fail_on: Option<&str>, fail_on_rating: Option<&str>, fail_on_vulnerability: Option<&str>, new_code_only: bool) -> Result<Policy, String> {
        let mut max_findings = Vec::new();
        for (kind, limit) in &gate.max_findings {
            max_findings.push((finding_type(kind)?, *limit));
        }
        Ok(Policy {
            fail_on: fail_on.or(gate.fail_on.as_deref()).map(config::parse_severity).transpose()?,
            fail_on_rating: fail_on_rating.or(gate.fail_on_rating.as_deref()).map(config::parse_rating).transpose()?,
            fail_on_vulnerability: fail_on_vulnerability.or(gate.fail_on_vulnerability.as_deref()).map(vuln_severity).transpose()?,
            min_coverage: percent("min_coverage", gate.min_coverage)?,
            max_duplication: percent("max_duplication", gate.max_duplication)?,
            max_debt_ratio: percent("max_debt_ratio", gate.max_debt_ratio)?,
            max_findings,
            new_code_only: new_code_only || gate.new_code_only.unwrap_or(false),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(name: &str, license: Option<&str>) -> DepEntry {
        DepEntry {
            eco: "npm",
            name: name.into(),
            version: Some("1.0.0".into()),
            declared: "1.0.0".into(),
            scope: "prod",
            direct: true,
            manifest: "package.json".into(),
            locked: true,
            local: false,
            private: false,
            checked: false,
            license: license.map(str::to_string),
            malicious: false,
            vulns: Vec::new(),
        }
    }

    fn policy(deny: &[&str], allow: &[&str]) -> LicensesConfig {
        LicensesConfig { deny: deny.iter().map(|s| s.to_string()).collect(), allow: allow.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn license_expressions_open_into_alternatives() {
        assert_eq!(alternatives("MIT"), Some(vec![vec!["MIT".to_string()]]));
        assert_eq!(alternatives("(MIT OR Apache-2.0)").map(|a| a.len()), Some(2));
        let both = alternatives("(MIT OR Apache-2.0) AND BSD-3-Clause").unwrap();
        assert_eq!(both, vec![vec!["MIT".to_string(), "BSD-3-Clause".to_string()], vec!["Apache-2.0".to_string(), "BSD-3-Clause".to_string()]]);
        assert_eq!(alternatives("GPL-2.0-only WITH Classpath-exception-2.0"), Some(vec![vec!["GPL-2.0-only WITH Classpath-exception-2.0".to_string()]]));
        // not expressions: compared as a whole
        for odd in ["SEE LICENSE IN LICENSE.txt", "Apache 2.0", "MIT OR", "(MIT", "MIT)", "", "AND", "WITH x", "MIT WITH"] {
            assert_eq!(alternatives(odd), None, "{odd}");
        }
        assert_eq!(alternatives(&"(".repeat(40)), None);
        assert_eq!(alternatives(&vec!["A"; 80].join(" OR ")), None);
    }

    #[test]
    fn a_refused_license_counts_only_when_there_is_no_way_around_it() {
        let deps = [dep("a", Some("GPL-3.0-only")), dep("b", Some("(MIT OR GPL-3.0-only)")), dep("c", Some("MIT AND GPL-3.0-or-later")), dep("d", Some("MIT")), dep("e", None)];
        let out = licenses(&deps, &policy(&["GPL-3.0*", "AGPL-*"], &[])).unwrap();
        assert_eq!(out.denied.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["a", "c"]);
        assert!(out.not_allowed.is_empty());
        assert_eq!((out.known, out.unknown), (4, 1));
        assert_eq!(out.by_license.get("MIT"), Some(&1));
        // the exception makes it another license: only a pattern that reaches it refuses it
        let with = [dep("x", Some("GPL-2.0-only WITH Classpath-exception-2.0"))];
        assert!(licenses(&with, &policy(&["GPL-2.0-only"], &[])).unwrap().denied.is_empty());
        assert_eq!(licenses(&with, &policy(&["GPL-2.0*"], &[])).unwrap().denied.len(), 1);
    }

    #[test]
    fn licenses_outside_the_accepted_list_are_reported() {
        let deps = [dep("a", Some("MIT")), dep("b", Some("ISC OR WTFPL")), dep("c", Some("WTFPL")), dep("d", Some("mit AND Apache-2.0")), dep("e", Some("SEE LICENSE IN LICENSE.txt"))];
        let out = licenses(&deps, &policy(&[], &["MIT", "ISC", "Apache-2.0"])).unwrap();
        assert_eq!(out.not_allowed.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["c", "e"]);
        assert!(out.denied.is_empty());
        // nothing known and no policy: nothing to say
        assert!(licenses(&[dep("a", None)], &policy(&[], &[])).is_none());
        assert_eq!(licenses(&[dep("a", None)], &policy(&["GPL-*"], &[])).map(|l| l.unknown), Some(1));
        // a local dependency is the project's own code
        let mut local = dep("mine", Some("GPL-3.0-only"));
        local.local = true;
        assert!(licenses(&[local], &policy(&["GPL-*"], &[])).is_none());
    }

    fn finding(rule: &'static str, file: &str, line: u32, snippet: &str) -> Finding {
        Finding {
            rule,
            kind: "bug",
            severity: "major",
            title: "",
            group: "",
            file: file.into(),
            line,
            snippet: snippet.into(),
            code: None,
            detail: None,
            install: false,
            test: false,
            is_new: None,
            tags: &[],
        }
    }

    #[test]
    fn a_baseline_tells_new_findings_from_known_ones() {
        let earlier = r#"{"findings":[
            {"rule":"B001","file":"a.js","line":10,"snippet":"if (x = 1) {"},
            {"rule":"B001","file":"a.js","line":40,"snippet":"if (x = 1) {"},
            {"rule":"C010","file":"big.js","line":1,"snippet":""},
            {"rule":"V001","file":"gone.js","line":3,"snippet":"key = 'abc'"},
            {"file":"no-rule.js"}, 7
        ]}"#;
        let mut now = vec![
            finding("B001", "a.js", 12, "  if (x = 1)   {"), // moved two lines down: the same finding
            finding("B001", "a.js", 44, "if (x = 1) {"),
            finding("B001", "a.js", 80, "if (x = 1) {"), // a third one: new
            finding("C010", "big.js", 1, ""),
            finding("C010", "other.js", 1, ""),
        ];
        let out = compare(&mut now, "old.json", earlier).unwrap();
        assert_eq!(now.iter().map(|f| f.is_new).collect::<Vec<_>>(), [Some(false), Some(false), Some(true), Some(false), Some(true)]);
        assert_eq!((out.new_findings, out.known, out.fixed), (2, 3, 1));
        assert_eq!(out.file, "old.json");
        for bad in ["", "not json", "[]", "{\"findings\": 3}", "{}"] {
            assert!(compare(&mut now, "x.json", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_gate_policy_is_checked() {
        let mut gate = Gate::default();
        gate.max_findings.insert("bug".into(), 0);
        gate.max_findings.insert("Suspicious".into(), 0);
        gate.max_findings.insert("total".into(), 50);
        gate.min_coverage = Some(80.0);
        gate.fail_on_vulnerability = Some("high".into());
        gate.fail_on = Some("major".into());
        let p = Policy::build(&gate, Some("critical"), None, None, false).unwrap();
        assert_eq!(p.fail_on, Some("critical"));
        assert_eq!(p.fail_on_vulnerability, Some("HIGH"));
        assert_eq!(p.min_coverage, Some(80.0));
        assert!(p.max_findings.contains(&("suspeita", 0)) && p.max_findings.contains(&("total", 50)) && p.max_findings.contains(&("bug", 0)));
        assert!(!p.new_code_only);
        assert!(Policy::build(&gate, None, None, Some("moderate"), true).is_ok_and(|p| p.fail_on_vulnerability == Some("MODERATE") && p.new_code_only));

        gate.max_findings.insert("warnings".into(), 1);
        assert!(Policy::build(&gate, None, None, None, false).is_err());
        gate.max_findings.remove("warnings");
        gate.min_coverage = Some(120.0);
        assert!(Policy::build(&gate, None, None, None, false).is_err());
        gate.min_coverage = None;
        assert!(Policy::build(&gate, None, None, Some("terrible"), false).is_err());
        gate.max_debt_ratio = Some(-1.0);
        assert!(Policy::build(&gate, None, None, None, false).is_err());
    }

    #[test]
    fn coverage_reports_are_read_from_where_the_project_says() {
        let dir = std::env::temp_dir().join(format!("molosk-cov-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("coverage")).unwrap();
        let lcov = "TN:\nSF:src/a.js\nDA:1,1\nDA:2,0\nDA:3,1\nDA:4,1\nLF:4\nLH:3\nend_of_record\n";
        std::fs::write(dir.join("coverage/lcov.info"), lcov).unwrap();
        std::fs::write(dir.join("notes.txt"), "not a report").unwrap();

        // found in the usual place
        let found = load_coverage(&dir, &[], &[]).unwrap().expect("lcov found");
        assert_eq!((found.lines_total, found.lines_covered), (4, 3));
        let summary = summarize(&found);
        assert_eq!(summary.line_rate, Some(75.0));
        assert_eq!(summary.least_covered.len(), 1);

        // named by the project, inside it
        assert!(load_coverage(&dir, &[], &["coverage/lcov.info".to_string()]).unwrap().is_some());
        for outside in ["../x.info", "/etc/passwd", "C:\\x.info", ""] {
            assert!(load_coverage(&dir, &[], &[outside.to_string()]).is_err(), "{outside}");
        }
        // a named file that is not a report, or is not there, is an error
        assert!(load_coverage(&dir, &[], &["notes.txt".to_string()]).is_err());
        assert!(load_coverage(&dir, &[dir.join("missing.xml")], &[]).is_err());
        assert!(load_coverage(&dir, &[dir.join("coverage/lcov.info")], &["notes.txt".to_string()]).unwrap().is_some());
        // nothing to find: no coverage, no error
        let empty = dir.join("coverage-none");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(load_coverage(&empty, &[], &[]).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
