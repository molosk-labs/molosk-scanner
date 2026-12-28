//! Local report model and the output formats.

pub mod html;
pub mod sarif;
pub mod text;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::engine::{Counts, Customization, Finding, Metrics, Ratings, RuleStat, SuppressedFinding};
use crate::governance::{Baseline, CoverageSummary, Licenses, Policy};
use crate::i18n::t;
use crate::osv::Vuln;

pub const REPORT_SCHEMA: &str = "molosk.report/1";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub name: String,
    pub repo_url: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannerInfo {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
}

impl ScannerInfo {
    pub fn current() -> ScannerInfo {
        ScannerInfo { version: env!("CARGO_PKG_VERSION"), os: std::env::consts::OS, arch: std::env::consts::ARCH }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DepEntry {
    pub eco: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub declared: String,
    /// "prod" | "dev"
    pub scope: &'static str,
    pub direct: bool,
    pub manifest: String,
    pub locked: bool,
    /// Local dependency (path, git, workspace).
    pub local: bool,
    /// Matches a `private` pattern in molosk.toml: never looked up outside the machine.
    pub private: bool,
    /// Was looked up on OSV in this run.
    pub checked: bool,
    /// License the lock file states for the package (npm, Composer); never looked up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Reported as a malicious package (an OSV advisory whose id starts with `MAL-`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub malicious: bool,
    pub vulns: Vec<Vuln>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestInfo {
    pub path: String,
    pub count: usize,
    pub lock: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnSummary {
    /// The OSV lookup was performed.
    pub checked: bool,
    /// Reason it was not looked up (offline mode, network error...).
    pub reason: Option<String>,
    pub source: Option<String>,
    pub queried: usize,
    pub total: usize,
    pub deps_affected: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub truncated: bool,
    /// Dependencies reported as malicious packages.
    pub malicious: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GateResult {
    pub failed: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// The lines of code of the findings go to the dashboard in this run (`--with-code`).
    #[serde(skip)]
    pub code_shared: bool,
    pub schema: &'static str,
    pub project: Project,
    /// Scanned folder (local report only).
    pub root: String,
    pub scanner: ScannerInfo,
    pub scanned_at: String,
    pub duration_ms: u64,
    pub code_analyzed: bool,
    pub deps_analyzed: bool,
    pub ratings: Ratings,
    pub metrics: Metrics,
    pub counts: Counts,
    pub rules: Vec<RuleStat>,
    pub findings: Vec<Finding>,
    pub capabilities: Vec<&'static str>,
    pub install_files: Vec<String>,
    pub verdict: String,
    pub note: Option<String>,
    pub manifests: Vec<ManifestInfo>,
    pub dependencies: Vec<DepEntry>,
    pub vulnerabilities: VulnSummary,
    pub gate: GateResult,
    /// Findings the project left out: `molosk-ignore` comments and `[[ignore]]` entries.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedFinding>,
    /// What the project changed in the analysis; left out when it changed nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customization: Option<Customization>,
    /// Test coverage, read from a report of the project's own test run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageSummary>,
    /// Licenses of the dependencies and the policy of the project.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licenses: Option<Licenses>,
    /// Comparison with an earlier report (`--baseline`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Baseline>,
    /// The rules of the findings, with the ones written by the project: for the reports.
    #[serde(skip)]
    pub rule_info: Vec<RuleInfo>,
}

/// What the reports say about a rule.
#[derive(Debug, Clone)]
pub struct RuleInfo {
    pub def: &'static crate::rules::RuleDef,
    pub fix: &'static str,
    /// Standards the rule maps to (`cwe-89`, `owasp-a03`...).
    pub tags: Vec<&'static str>,
}

/// The rules of the findings, looked up among `rules` (the built-in ones and the project's own).
pub fn rule_info(findings: &[Finding], rules: &[&crate::rules::Rule]) -> Vec<RuleInfo> {
    let mut out: Vec<RuleInfo> = Vec::new();
    for f in findings {
        if out.iter().any(|r| r.def.id == f.rule) {
            continue;
        }
        if let Some(r) = rules.iter().find(|r| r.def.id == f.rule) {
            out.push(RuleInfo { def: r.def, fix: crate::rules::rule_fix(r), tags: r.tags.clone() });
        }
    }
    out
}

impl Report {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    pub fn rule(&self, id: &str) -> Option<&RuleInfo> {
        self.rule_info.iter().find(|r| r.def.id == id)
    }

    pub fn worst_dep_vuln(&self) -> Option<&str> {
        self.dependencies.iter().flat_map(|d| d.vulns.iter()).map(|v| v.severity.as_str()).max_by_key(|s| crate::osv::sev_rank(s))
    }
}

/// Evaluates the quality gate: what `molosk.toml` and the command line set as limits.
pub fn evaluate_gate(report: &Report, policy: &Policy) -> GateResult {
    use crate::i18n::{decimal, inline};
    let mut g = GateResult::default();
    // with a baseline, the counts may look only at what is new
    let only_new = policy.new_code_only && report.baseline.is_some();
    let counted = |f: &&Finding| !only_new || f.is_new != Some(false);
    if let Some(sev) = policy.fail_on {
        let min = crate::rules::sev_rank(sev);
        let n = report.findings.iter().filter(counted).filter(|f| crate::rules::sev_rank(f.severity) >= min).count();
        if n > 0 {
            let key = if only_new { "gate.reason.new_findings" } else { "gate.reason.findings" };
            g.reasons.push(t!(key, n = n, severity = inline(crate::rules::sev_label(sev))));
        }
    }
    if let Some(limit) = policy.fail_on_rating {
        for (id, value) in report.ratings.all() {
            if value >= limit {
                let label = inline(crate::rules::rating_label(id));
                g.reasons.push(t!("gate.reason.rating", rating = label, value = value, limit = limit));
            }
        }
    }
    for (kind, limit) in &policy.max_findings {
        let n = report.findings.iter().filter(counted).filter(|f| *kind == "total" || f.kind == *kind).count() as u64;
        if n > *limit && *kind == "total" {
            g.reasons.push(t!("gate.reason.total", n = n, limit = limit));
        } else if n > *limit {
            g.reasons.push(t!("gate.reason.count", n = n, kind = inline(crate::rules::type_label(kind)), limit = limit));
        }
    }
    if report.code_analyzed {
        if let Some(limit) = policy.max_duplication.filter(|l| report.metrics.duplication > *l) {
            g.reasons.push(t!("gate.reason.duplication", value = decimal(report.metrics.duplication), limit = decimal(limit)));
        }
        if let Some(limit) = policy.max_debt_ratio.filter(|l| report.metrics.debt_ratio > *l) {
            g.reasons.push(t!("gate.reason.debt", value = decimal(report.metrics.debt_ratio), limit = decimal(limit)));
        }
    }
    if let Some(limit) = policy.min_coverage {
        match report.coverage.as_ref().and_then(|c| c.line_rate) {
            Some(rate) if rate < limit => g.reasons.push(t!("gate.reason.coverage", value = decimal(rate), limit = decimal(limit))),
            Some(_) => {}
            None => g.reasons.push(t!("gate.reason.no_coverage", limit = decimal(limit))),
        }
    }
    if let Some(sev) = policy.fail_on_vulnerability {
        let min = crate::osv::sev_rank(sev);
        let n = report.dependencies.iter().flat_map(|d| d.vulns.iter()).filter(|v| crate::osv::sev_rank(&v.severity) >= min).count();
        if n > 0 {
            g.reasons.push(t!("gate.reason.vulns", n = n, severity = inline(crate::osv::sev_label(sev))));
        }
    }
    if let Some(n) = report.licenses.as_ref().map(|l| l.denied.len()).filter(|n| *n > 0) {
        g.reasons.push(t!("gate.reason.license", n = n));
    }
    g.failed = !g.reasons.is_empty();
    g
}
