//! Optional upload of the metrics to the Molosk dashboard (`--upload`).
//!
//! The body follows the `molosk.scan/1` schema of the platform contract. It is
//! built field by field, from a closed list. The only code that can get in here is the
//! excerpt of each finding (see `excerpt.rs`: a few lines, with secrets hidden), and
//! only when whoever runs the scan asks for it with `--with-code`.

use serde::Serialize;
use serde_json::Value;

use crate::engine::{Counts, Ratings, RuleStat};
use crate::excerpt::Excerpt;
use crate::http;
use crate::i18n::t;
use crate::readme::{self, Site};
use crate::report::{Project, Report, ScannerInfo};

pub const SCAN_SCHEMA: &str = "molosk.scan/1";
/// Body limit accepted by the API (2 MB), with some slack.
const MAX_BODY: usize = 1_900_000;
/// Item limits of the API's ingest validation.
const MAX_FINDINGS: usize = 20_000;
const MAX_DEPENDENCIES: usize = 20_000;
/// Findings that go with their lines of code, starting with the most severe.
const MAX_EXCERPTS: usize = 1_000;

/// What the upload says about each finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// Only the totals by rule.
    Totals,
    /// Rule, file and line (`--with-locations`).
    Locations,
    /// The above and the lines of code around the finding (`--with-code`).
    Code,
}

/// The body of the upload and what was left out of it to fit the API limits.
pub struct Built {
    pub payload: Payload,
    pub dropped_locations: usize,
    pub excerpts: usize,
    pub dropped_excerpts: usize,
}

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
        out.push_str("project");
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
    /// Only with `--with-code`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Excerpt>,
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
    /// Only with `--with-locations` or `--with-code`.
    pub findings: Option<Vec<PayloadFinding>>,
    pub dependencies: Vec<PayloadDep>,
}

/// Builds the `molosk.scan/1` body.
pub fn build_payload(r: &Report, detail: Detail) -> Built {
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
        findings: (detail != Detail::Totals).then(|| {
            r.findings
                .iter()
                .filter(|f| !f.file.is_empty() && fits(&f.file, 400))
                .take(MAX_FINDINGS)
                .enumerate()
                .map(|(i, f)| PayloadFinding {
                    rule: f.rule,
                    file: f.file.clone(),
                    line: f.line,
                    code: f.code.clone().filter(|_| detail == Detail::Code && i < MAX_EXCERPTS),
                })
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
    // does it fit the API's 2 MB limit? drop the lines of code of the least severe findings first
    let mut with_code = MAX_EXCERPTS;
    while with_code > 0 && excerpts(&payload) > 0 && body_len(&payload) > MAX_BODY {
        with_code = with_code * 3 / 4;
        payload.findings.iter_mut().flatten().skip(with_code).for_each(|f| f.code = None);
    }
    // then the locations (least severe first; the list is already sorted)
    while payload.findings.as_ref().is_some_and(|f| !f.is_empty()) && body_len(&payload) > MAX_BODY {
        if let Some(f) = payload.findings.as_mut() {
            let keep = f.len() * 3 / 4;
            dropped += f.len() - keep;
            f.truncate(keep);
        }
    }
    let sent = excerpts(&payload);
    let had = if detail == Detail::Code { r.findings.iter().filter(|f| f.code.is_some()).count() } else { 0 };
    Built { payload, dropped_locations: dropped, excerpts: sent, dropped_excerpts: had - sent }
}

fn excerpts(p: &Payload) -> usize {
    p.findings.iter().flatten().filter(|f| f.code.is_some()).count()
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
    /// The project's public report. Only present when it is already published.
    pub site: Option<Site>,
}

/// `POST /api/v1/ingest` with the personal scanner token.
pub fn send(server: &str, token: &str, payload: &Payload) -> Result<Ingested, String> {
    let body = serde_json::to_value(payload).map_err(|e| e.to_string())?;
    let size = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(0);
    if size > 2 * 1024 * 1024 {
        return Err(t!("upload.too_big", kb = size / 1024));
    }
    let resp = http::try_post_json(&http::agent(), &format!("{server}/api/v1/ingest"), Some(token), &body).map_err(|f| match f.status {
        // an older dashboard refuses any upload that has code
        Some(400) if excerpts(payload) > 0 => format!("{} {}", f.message, t!("upload.code_refused")),
        _ => f.message,
    })?;
    let id = resp.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let url = resp.get("url").and_then(Value::as_str).map(|u| {
        if u.starts_with("http://") || u.starts_with("https://") {
            u.to_string()
        } else {
            format!("{server}{}{u}", if u.starts_with('/') { "" } else { "/" })
        }
    });
    Ok(Ingested { id, url, site: site(&resp, "publicUrl") })
}

/// The addresses of the public report in an answer. Absolute http(s) addresses or nothing: they end up in the README.
fn site(resp: &Value, url_field: &str) -> Option<Site> {
    let link = |k: &str| resp.get(k).and_then(Value::as_str).filter(|u| readme::is_link(u)).map(str::to_string);
    Some(Site { url: link(url_field)?, badge: link("badgeUrl"), drawn: readme::models_in(&resp["badges"]) })
}

/// The answer to a request to open the public report.
#[derive(Debug)]
pub enum Opened {
    Public(Site),
    /// The owner turned the report off in the dashboard: only the owner turns it on again.
    TurnedOff,
    /// A dashboard from before this request existed.
    Unsupported,
}

/// `POST /api/v1/public-report`: opens the public report of a project just uploaded, if it is not open yet.
pub fn open_report(server: &str, token: &str, project: &str) -> Result<Opened, String> {
    let body = serde_json::json!({ "project": project });
    match http::try_post_json(&http::agent(), &format!("{server}/api/v1/public-report"), Some(token), &body) {
        Ok(resp) if resp["published"] == false => Ok(Opened::TurnedOff),
        Ok(resp) => Ok(site(&resp, "url").filter(|s| s.badge.is_some()).map_or(Opened::Unsupported, Opened::Public)),
        Err(f) if matches!(f.status, Some(404 | 405)) => Ok(Opened::Unsupported),
        Err(f) => Err(f.message),
    }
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
