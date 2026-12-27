//! Local report model and the output formats.

pub mod html;
pub mod sarif;
pub mod text;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::engine::{Counts, Finding, Metrics, Ratings, RuleStat};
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
}

impl Report {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    pub fn worst_dep_vuln(&self) -> Option<&str> {
        self.dependencies.iter().flat_map(|d| d.vulns.iter()).map(|v| v.severity.as_str()).max_by_key(|s| crate::osv::sev_rank(s))
    }
}

/// Evaluates the quality gates (`--fail-on`, `--fail-on-rating`).
pub fn evaluate_gate(report: &Report, fail_on: Option<&str>, fail_on_rating: Option<char>) -> GateResult {
    let mut g = GateResult::default();
    if let Some(sev) = fail_on {
        let min = crate::rules::sev_rank(sev);
        let n = report.findings.iter().filter(|f| crate::rules::sev_rank(f.severity) >= min).count();
        if n > 0 {
            g.reasons.push(t!("gate.reason.findings", n = n, severity = crate::i18n::inline(crate::rules::sev_label(sev))));
        }
    }
    if let Some(limit) = fail_on_rating {
        for (id, value) in report.ratings.all() {
            if value >= limit {
                let label = crate::i18n::inline(crate::rules::rating_label(id));
                g.reasons.push(t!("gate.reason.rating", rating = label, value = value, limit = limit));
            }
        }
    }
    g.failed = !g.reasons.is_empty();
    g
}
