//! Optional upload of the metrics to the Molosk dashboard (`--upload`).
//!
//! The body follows the `molosk.scan/1` schema of the platform contract. It is
//! built field by field, from a closed list: source code, snippets
//! and file contents have no way to get in here.

use serde::Serialize;
use serde_json::Value;

use crate::engine::{Counts, Ratings, RuleStat};
use crate::http;
use crate::i18n::t;
use crate::report::{Project, Report, ScannerInfo};

pub const SCAN_SCHEMA: &str = "molosk.scan/1";
/// Body limit accepted by the API (2 MB), with some slack.
const MAX_BODY: usize = 1_900_000;
/// Item limits of the API's ingest validation.
const MAX_FINDINGS: usize = 20_000;
const MAX_DEPENDENCIES: usize = 20_000;

/// Text accepted by the API: a single line (no control characters) and up to `max`
/// UTF-16 units, which is how the API counts the length.
fn fits(s: &str, max: usize) -> bool {
    !s.chars().any(char::is_control) && s.encode_utf16().count() <= max
}

fn opt_fits(s: &Option<String>, max: usize) -> Option<String> {
    s.as_ref().filter(|v| fits(v, max)).cloned()
}

/// Project name as the API accepts it: no control characters, up to 200 units.
fn project_name(name: &str) -> String {
    let clean: String = name.chars().filter(|c| !c.is_control()).collect();
    let mut out = String::new();
    let mut units = 0;
    for c in clean.trim().chars() {
        units += c.len_utf16();
        if units > 200 {
            break;
        }
        out.push(c);
    }
    if out.is_empty() {
        out.push_str("projeto");
    }
    out
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadMetrics {
    pub files: u64,
    pub lines: u64,
    pub code_lines: u64,
    pub functions: u64,
    pub complexity: u64,
    pub complexity_per_function: f64,
    pub duplication: f64,
    pub languages: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Serialize)]
pub struct PayloadFinding {
    pub rule: &'static str,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Serialize)]
pub struct PayloadDep {
    pub eco: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub scope: &'static str,
    pub direct: bool,
    pub manifest: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Payload {
    pub schema: &'static str,
    pub project: Project,
    pub scanner: ScannerInfo,
    pub scanned_at: String,
    pub duration_ms: u64,
    pub ratings: Ratings,
    pub metrics: PayloadMetrics,
    pub counts: Counts,
    pub rules: Vec<RuleStat>,
    /// Rule, file and line. Only with `--with-locations`; never the code snippet.
    pub findings: Option<Vec<PayloadFinding>>,
    pub dependencies: Vec<PayloadDep>,
}

/// Builds the `molosk.scan/1` body. Also returns how many locations were left
/// out to fit the API limit.
pub fn build_payload(r: &Report, with_locations: bool) -> (Payload, usize) {
    let mut payload = Payload {
        schema: SCAN_SCHEMA,
        project: Project {
            name: project_name(&r.project.name),
            repo_url: r.project.repo_url.as_ref().filter(|v| fits(v, 500) && !v.chars().any(char::is_whitespace)).cloned(),
            branch: opt_fits(&r.project.branch, 200),
            commit: opt_fits(&r.project.commit, 80),
        },
        scanner: r.scanner.clone(),
        scanned_at: r.scanned_at.clone(),
        duration_ms: r.duration_ms,
        ratings: r.ratings.clone(),
        metrics: PayloadMetrics {
            files: r.metrics.files,
            lines: r.metrics.lines,
            code_lines: r.metrics.code_lines,
            functions: r.metrics.functions,
            complexity: r.metrics.complexity,
            complexity_per_function: r.metrics.complexity_per_function,
            duplication: r.metrics.duplication,
            languages: r.metrics.languages.clone(),
        },
        counts: r.counts.clone(),
        rules: r.rules.clone(),
        findings: with_locations
            .then(|| {
            r.findings
                .iter()
                .filter(|f| !f.file.is_empty() && fits(&f.file, 400))
                .take(MAX_FINDINGS)
                .map(|f| PayloadFinding { rule: f.rule, file: f.file.clone(), line: f.line })
                .collect()
        }),
        dependencies: r
            .dependencies
            .iter()
            .filter(|d| !d.local)
            // the API rejects the whole upload over one non-conforming name: those are left out
            .filter(|d| !d.name.is_empty() && fits(&d.name, 300) && !d.name.chars().any(char::is_whitespace) && fits(&d.manifest, 400))
            .take(MAX_DEPENDENCIES)
            .map(|d| PayloadDep {
                eco: d.eco,
                name: d.name.clone(),
                version: opt_fits(&d.version, 100),
                scope: if d.scope == "dev" { "dev" } else { "prod" },
                direct: d.direct,
                manifest: d.manifest.clone(),
            })
            .collect(),
    };
    let mut dropped = r.findings.len() - payload.findings.as_ref().map_or(r.findings.len(), Vec::len);
    // does it fit the API's 2 MB limit? drop locations (least severe first; the list is already sorted)
    while payload.findings.as_ref().is_some_and(|f| !f.is_empty()) && body_len(&payload) > MAX_BODY {
        if let Some(f) = payload.findings.as_mut() {
            let keep = f.len() * 3 / 4;
            dropped += f.len() - keep;
            f.truncate(keep);
        }
    }
    (payload, dropped)
}

/// How many dependencies of the report did not go into the upload (besides local ones, which never do).
pub fn dropped_dependencies(r: &Report, p: &Payload) -> usize {
    r.dependencies.iter().filter(|d| !d.local).count() - p.dependencies.len()
}

fn body_len(p: &Payload) -> usize {
    serde_json::to_vec(p).map(|v| v.len()).unwrap_or(0)
}

#[derive(Debug)]
pub struct Ingested {
    pub id: String,
    pub url: Option<String>,
    /// Address of the project's public report. Only present when the owner published it in the dashboard.
    pub public_url: Option<String>,
}

/// `POST /api/v1/ingest` with the personal scanner token.
pub fn send(server: &str, token: &str, payload: &Payload) -> Result<Ingested, String> {
    let body = serde_json::to_value(payload).map_err(|e| e.to_string())?;
    let size = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(0);
    if size > 2 * 1024 * 1024 {
        return Err(t!("upload.too_big", kb = size / 1024));
    }
    let resp = http::post_json(&http::agent(), &format!("{server}/api/v1/ingest"), Some(token), &body)?;
    let id = resp.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let url = resp.get("url").and_then(Value::as_str).map(|u| {
        if u.starts_with("http://") || u.starts_with("https://") {
            u.to_string()
        } else {
            format!("{server}{}{u}", if u.starts_with('/') { "" } else { "/" })
        }
    });
    // an absolute http(s) address or nothing: it ends up as a link in the README
    let public_url = resp.get("publicUrl").and_then(Value::as_str).filter(|u| crate::readme::is_link(u)).map(str::to_string);
    Ok(Ingested { id, url, public_url })
}

#[derive(Debug)]
pub struct Identity {
    pub email: String,
    pub name: String,
}

/// `GET /api/v1/whoami`: validates the token and returns its owner.
pub fn whoami(server: &str, token: &str) -> Result<Identity, String> {
    let resp = http::get_json(&http::agent(), &format!("{server}/api/v1/whoami"), Some(token))?;
    let field = |k: &str| resp.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let id = Identity { email: field("email"), name: field("name") };
    if id.email.is_empty() {
        return Err(t!("upload.bad_whoami").into());
    }
    Ok(id)
}

/// Personal token format: `mlk_` + 40 base62 characters.
pub fn token_looks_valid(token: &str) -> bool {
    token.strip_prefix("mlk_").is_some_and(|rest| rest.len() == 40 && rest.chars().all(|c| c.is_ascii_alphanumeric()))
}
