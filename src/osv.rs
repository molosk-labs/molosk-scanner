//! Consulta de vulnerabilidades conhecidas no OSV (https://osv.dev).
//!
//! Só saem daqui: ecossistema, nome e versão de dependências públicas.
//! Dependências privadas e locais nunca são consultadas.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde::Serialize;
use serde_json::{json, Value};

use crate::http;
use crate::i18n::t;
use crate::manifest::{norm_name, osv_ecosystem};
use crate::util::cmp_versions;

pub const DEFAULT_URL: &str = "https://api.osv.dev";
const BATCH: usize = 500;
/// Limite de vulnerabilidades com detalhes buscados numa execução.
const MAX_DETAILS: usize = 600;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Vuln {
    pub id: String,
    pub cve: Option<String>,
    pub summary: String,
    /// CRITICAL | HIGH | MODERATE | LOW | UNKNOWN
    pub severity: String,
    pub cvss: Option<f64>,
    /// Primeira versão corrigida a partir da versão em uso, quando o OSV informa.
    pub fixed: Option<String>,
    pub url: String,
}

pub struct Query {
    pub eco: &'static str,
    pub name: String,
    pub version: String,
}

pub fn sev_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MODERATE" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

pub fn sev_label(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" => t!("osv.sev.critical"),
        "HIGH" => t!("osv.sev.high"),
        "MODERATE" => t!("osv.sev.moderate"),
        "LOW" => t!("osv.sev.low"),
        _ => t!("osv.sev.unknown"),
    }
}

/// Nota base do CVSS v3 a partir do vetor.
pub fn cvss3(vector: &str) -> Option<f64> {
    let m: HashMap<&str, &str> = vector.split('/').skip(1).filter_map(|p| p.split_once(':')).collect();
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let changed = m.get("S") == Some(&"C");
    let pr = match *m.get("PR")? {
        "N" => 0.85,
        "L" => {
            if changed {
                0.68
            } else {
                0.62
            }
        }
        "H" => {
            if changed {
                0.5
            } else {
                0.27
            }
        }
        _ => return None,
    };
    let cia = |k: &str| match m.get(k) {
        Some(&"H") => 0.56,
        Some(&"L") => 0.22,
        _ => 0.0,
    };
    let iss = 1.0 - (1.0 - cia("C")) * (1.0 - cia("I")) * (1.0 - cia("A"));
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let expl = 8.22 * av * ac * pr * ui;
    let raw = if changed { (1.08 * (impact + expl)).min(10.0) } else { (impact + expl).min(10.0) };
    Some((raw * 10.0 - 1e-9).ceil() / 10.0)
}

fn sev_from_score(s: f64) -> &'static str {
    if s >= 9.0 {
        "CRITICAL"
    } else if s >= 7.0 {
        "HIGH"
    } else if s >= 4.0 {
        "MODERATE"
    } else if s > 0.0 {
        "LOW"
    } else {
        "UNKNOWN"
    }
}

/// Converte um registro do OSV no resumo mostrado ao usuário.
pub fn normalize(raw: &Value, eco: &str, name: &str, version: &str) -> Vuln {
    let id = raw.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let ecosystem = osv_ecosystem(eco).unwrap_or("");
    let want = norm_name(eco, name);
    let mut containing: Option<String> = None;
    let mut later: Vec<String> = Vec::new();
    for a in raw.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let pkg = a.get("package");
        let same = pkg.and_then(|p| p.get("ecosystem")).and_then(Value::as_str).is_some_and(|e| e == ecosystem || e.starts_with(&format!("{ecosystem}:")))
            && pkg.and_then(|p| p.get("name")).and_then(Value::as_str).is_some_and(|n| norm_name(eco, n) == want);
        if !same {
            continue;
        }
        for r in a.get("ranges").and_then(Value::as_array).into_iter().flatten() {
            if r.get("type").and_then(Value::as_str) == Some("GIT") {
                continue;
            }
            let mut intro: Option<String> = None;
            for ev in r.get("events").and_then(Value::as_array).into_iter().flatten() {
                if let Some(i) = ev.get("introduced").and_then(Value::as_str) {
                    intro = Some(i.to_string());
                } else if let Some(f) = ev.get("fixed").and_then(Value::as_str) {
                    let lo = intro.take().unwrap_or_else(|| "0".into());
                    let above_lo = lo == "0" || cmp_versions(version, &lo) != std::cmp::Ordering::Less;
                    if cmp_versions(version, f) == std::cmp::Ordering::Less {
                        if above_lo && containing.is_none() {
                            containing = Some(f.to_string());
                        }
                        later.push(f.to_string());
                    }
                } else if ev.get("last_affected").is_some() {
                    intro = None;
                }
            }
        }
    }
    later.sort_by(|a, b| cmp_versions(a, b));
    let fixed = containing.or_else(|| later.into_iter().next());

    let sevs = raw.get("severity").and_then(Value::as_array);
    let v3 = sevs.and_then(|s| s.iter().find(|x| x.get("type").and_then(Value::as_str) == Some("CVSS_V3")));
    let cvss = v3.and_then(|x| x.get("score")).and_then(Value::as_str).and_then(cvss3);
    let ds = raw
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_uppercase();
    let mut severity = match ds.as_str() {
        "CRITICAL" | "HIGH" | "MODERATE" | "LOW" => ds.clone(),
        "MEDIUM" => "MODERATE".to_string(),
        _ => cvss.map(sev_from_score).unwrap_or("UNKNOWN").to_string(),
    };
    if id.starts_with("MAL-") {
        severity = "CRITICAL".into();
    }
    let aliases: Vec<&str> = raw.get("aliases").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    let cve = aliases
        .iter()
        .find(|a| a.starts_with("CVE-"))
        .map(|s| s.to_string())
        .or_else(|| id.starts_with("CVE-").then(|| id.clone()));
    let text = raw
        .get("summary")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| raw.get("details").and_then(Value::as_str))
        .unwrap_or("");
    let summary: String = text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(220).collect();
    Vuln { url: format!("https://osv.dev/vulnerability/{id}"), id, cve, summary, severity, cvss, fixed }
}

#[derive(Debug, Default)]
pub struct Outcome {
    /// Índice da consulta → vulnerabilidades abertas.
    pub by_query: BTreeMap<usize, Vec<Vuln>>,
    pub truncated: bool,
}

/// Consulta o OSV em lote e busca os detalhes de cada vulnerabilidade encontrada.
pub fn check(base_url: &str, queries: &[Query]) -> Result<Outcome, String> {
    let mut out = Outcome::default();
    if queries.is_empty() {
        return Ok(out);
    }
    let agent = http::agent();
    let base = base_url.trim_end_matches('/');
    let mut ids_by_query: Vec<Vec<String>> = Vec::with_capacity(queries.len());
    for chunk in queries.chunks(BATCH) {
        let body = json!({
            "queries": chunk.iter().map(|q| json!({
                "package": { "name": q.name, "ecosystem": osv_ecosystem(q.eco).unwrap_or("") },
                "version": q.version,
            })).collect::<Vec<_>>()
        });
        let resp = http::post_json(&agent, &format!("{base}/v1/querybatch"), None, &body)?;
        let results = resp.get("results").and_then(Value::as_array).cloned().unwrap_or_default();
        for i in 0..chunk.len() {
            let r = results.get(i);
            if r.and_then(|r| r.get("next_page_token")).is_some() {
                out.truncated = true;
            }
            ids_by_query.push(
                r.and_then(|r| r.get("vulns"))
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                    .collect(),
            );
        }
    }

    let mut unique: Vec<String> = ids_by_query.iter().flatten().cloned().collect();
    unique.sort();
    unique.dedup();
    if unique.len() > MAX_DETAILS {
        unique.truncate(MAX_DETAILS);
        out.truncated = true;
    }
    let details: Mutex<HashMap<String, Value>> = Mutex::new(HashMap::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..unique.len().min(8) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(id) = unique.get(i) else { break };
                let got = http::get_json(&agent, &format!("{base}/v1/vulns/{id}"), None).ok();
                if let Some(v) = got {
                    details.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), v);
                }
            });
        }
    });
    let details = details.into_inner().unwrap_or_else(|e| e.into_inner());

    for (i, ids) in ids_by_query.iter().enumerate() {
        if ids.is_empty() {
            continue;
        }
        let q = &queries[i];
        let mut list: Vec<Vuln> = ids
            .iter()
            .map(|id| match details.get(id) {
                Some(raw) => normalize(raw, q.eco, &q.name, &q.version),
                None => Vuln {
                    id: id.clone(),
                    cve: id.starts_with("CVE-").then(|| id.clone()),
                    summary: String::new(),
                    severity: if id.starts_with("MAL-") { "CRITICAL".into() } else { "UNKNOWN".into() },
                    cvss: None,
                    fixed: None,
                    url: format!("https://osv.dev/vulnerability/{id}"),
                },
            })
            .collect();
        list.sort_by(|a, b| sev_rank(&b.severity).cmp(&sev_rank(&a.severity)).then_with(|| a.id.cmp(&b.id)));
        out.by_query.insert(i, list);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_scores() {
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3("lixo"), None);
    }

    #[test]
    fn normalize_picks_fixed_version_of_the_range_in_use() {
        let raw = json!({
            "id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": ["CVE-2024-0001"],
            "summary": "  Falha   de exemplo ",
            "database_specific": { "severity": "MEDIUM" },
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": [
                { "package": { "ecosystem": "npm", "name": "outro" }, "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "9.9.9" }] }] },
                { "package": { "ecosystem": "npm", "name": "demo" }, "ranges": [
                    { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.2.5" }, { "introduced": "2.0.0" }, { "fixed": "2.3.1" }] },
                    { "type": "GIT", "events": [{ "introduced": "0" }, { "fixed": "abcdef" }] }
                ] }
            ]
        });
        let v = normalize(&raw, "npm", "demo", "2.1.0");
        assert_eq!(v.fixed.as_deref(), Some("2.3.1"));
        assert_eq!(v.cve.as_deref(), Some("CVE-2024-0001"));
        assert_eq!(v.severity, "MODERATE");
        assert_eq!(v.cvss, Some(9.8));
        assert_eq!(v.summary, "Falha de exemplo");
        assert_eq!(normalize(&raw, "npm", "demo", "1.0.0").fixed.as_deref(), Some("1.2.5"));
    }

    #[test]
    fn malicious_packages_are_critical() {
        let v = normalize(&json!({ "id": "MAL-2024-1", "details": "pacote malicioso" }), "npm", "x", "1.0.0");
        assert_eq!(v.severity, "CRITICAL");
        assert_eq!(v.fixed, None);
        assert_eq!(v.summary, "pacote malicioso");
    }
}
