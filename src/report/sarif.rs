//! SARIF 2.1.0 output, accepted by GitHub code scanning and other tools.

use serde_json::{json, Value};

use crate::i18n::t;
use crate::report::Report;
use crate::rules::{self, group_label, sev_label, type_label};

/// Extra rule for known vulnerabilities in dependencies.
pub const DEP_RULE: &str = "D001";

fn level(sev: &str) -> &'static str {
    match sev {
        "blocker" | "critical" => "error",
        "major" => "warning",
        _ => "note",
    }
}

/// 0 to 10 scale used by GitHub to rank security alerts.
fn security_severity(sev: &str) -> &'static str {
    match sev {
        "blocker" => "9.5",
        "critical" => "8.0",
        "major" => "5.5",
        "minor" => "3.0",
        _ => "1.0",
    }
}

fn vuln_level(sev: &str) -> (&'static str, &'static str) {
    match sev {
        "CRITICAL" => ("error", "9.5"),
        "HIGH" => ("error", "8.0"),
        "MODERATE" => ("warning", "5.5"),
        "LOW" => ("note", "3.0"),
        _ => ("warning", "5.0"),
    }
}

fn uri(path: &str) -> String {
    // relative path with "/" and reserved characters escaped
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn render(r: &Report) -> Value {
    // the rules of the findings: built in, or written by the project in molosk.toml
    let mut rule_defs: Vec<Value> = r
        .rule_info
        .iter()
        .map(|info| {
            let d = info.def;
            let security = matches!(d.kind, "suspeita" | "vuln" | "hotspot");
            // the standards the rule maps to (`external/cwe/cwe-89` is how GitHub reads a CWE)
            let mut tags: Vec<String> = if security { vec!["security".into()] } else { Vec::new() };
            tags.extend([type_label(d.kind).to_string(), group_label(d.group).to_string()]);
            for tag in &info.tags {
                tags.push(if tag.starts_with("cwe-") { format!("external/cwe/{tag}") } else { tag.to_string() });
            }
            let mut props = json!({
                "tags": tags,
                "molosk/type": d.kind,
                "molosk/severity": d.sev,
                "problem.severity": match level(d.sev) { "error" => "error", "warning" => "warning", _ => "recommendation" },
            });
            if security {
                props["security-severity"] = json!(security_severity(d.sev));
            }
            json!({
                "id": d.id,
                "name": d.id,
                "shortDescription": { "text": rules::title(d) },
                "fullDescription": { "text": rules::why(d) },
                "help": { "text": t!("sarif.help", why = rules::why(d), fix = info.fix, kind = type_label(d.kind), severity = sev_label(d.sev)) },
                "defaultConfiguration": { "level": level(d.sev) },
                "properties": props,
            })
        })
        .collect();
    let mut index_of: std::collections::HashMap<&str, usize> = r.rule_info.iter().enumerate().map(|(i, info)| (info.def.id, i)).collect();

    let mut results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let mut text = f.title.to_string();
            if let Some(d) = &f.detail {
                text.push_str(&format!(" ({d})"));
            }
            let mut result = json!({
                "ruleId": f.rule,
                "level": level(f.severity),
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri(&f.file), "uriBaseId": "%SRCROOT%" },
                        "region": { "startLine": f.line.max(1) }
                    }
                }],
                "partialFingerprints": { "molosk/v1": format!("{}:{}:{}", f.rule, f.file, f.line) },
                "properties": { "molosk/type": f.kind, "molosk/severity": f.severity }
            });
            if let Some(i) = index_of.get(f.rule) {
                result["ruleIndex"] = json!(i);
            }
            // with a baseline: what is new and what was already there
            if let Some(new) = f.is_new {
                result["baselineState"] = json!(if new { "new" } else { "unchanged" });
            }
            result
        })
        .collect();

    // known vulnerabilities in dependencies, pointing at the manifest
    let has_dep_vulns = r.dependencies.iter().any(|d| !d.vulns.is_empty());
    if has_dep_vulns {
        index_of.insert(DEP_RULE, rule_defs.len());
        rule_defs.push(json!({
            "id": DEP_RULE,
            "name": DEP_RULE,
            "shortDescription": { "text": t!("sarif.dep.short") },
            "fullDescription": { "text": t!("sarif.dep.full") },
            "help": { "text": t!("sarif.dep.help") },
            "defaultConfiguration": { "level": "warning" },
            "properties": { "tags": ["security", t!("sarif.dep.tag")], "security-severity": "7.0" },
        }));
        for d in &r.dependencies {
            for v in &d.vulns {
                let (lvl, score) = vuln_level(&v.severity);
                let fix = v.fixed.as_deref().map(|f| t!("sarif.fixed_in", version = f)).unwrap_or_else(|| t!("sarif.no_fix").into());
                let id = v.cve.as_deref().unwrap_or(&v.id);
                results.push(json!({
                        "ruleId": DEP_RULE,
                        "ruleIndex": index_of[DEP_RULE],
                        "level": lvl,
                        "message": { "text": format!("{} {}@{}: {} ({}). {} {}", d.eco, d.name, d.version.as_deref().unwrap_or("?"), id, crate::osv::sev_label(&v.severity), fix, v.summary) },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": uri(&d.manifest), "uriBaseId": "%SRCROOT%" },
                                "region": { "startLine": 1 }
                            }
                        }],
                        "partialFingerprints": { "molosk/v1": format!("{}:{}:{}@{}:{}", DEP_RULE, d.eco, d.name, d.version.as_deref().unwrap_or(""), v.id) },
                        "properties": { "security-severity": score, "molosk/vuln": v.id, "molosk/url": v.url }
                    }));
            }
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Molosk Scanner",
                    "semanticVersion": r.scanner.version,
                    "version": r.scanner.version,
                    "rules": rule_defs,
                }
            },
            "columnKind": "utf16CodeUnits",
            "originalUriBaseIds": { "%SRCROOT%": { "description": { "text": t!("sarif.srcroot") } } },
            "invocations": [{ "executionSuccessful": true, "endTimeUtc": r.scanned_at }],
            "results": results,
        }]
    })
}

