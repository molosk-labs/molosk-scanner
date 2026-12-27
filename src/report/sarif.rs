//! Saída SARIF 2.1.0, aceita pelo GitHub code scanning e por outras ferramentas.

use serde_json::{json, Value};

use crate::report::Report;
use crate::rules::{self, sev_label, type_def};

/// Regra extra para vulnerabilidades conhecidas em dependências.
pub const DEP_RULE: &str = "D001";

fn level(sev: &str) -> &'static str {
    match sev {
        "blocker" | "critical" => "error",
        "major" => "warning",
        _ => "note",
    }
}

/// Escala de 0 a 10 usada pelo GitHub para ordenar alertas de segurança.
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
    // caminho relativo com "/" e caracteres reservados escapados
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
    let used: Vec<&'static rules::RuleDef> = rules::RULES.iter().filter(|d| r.findings.iter().any(|f| f.rule == d.id)).collect();
    let mut rule_defs: Vec<Value> = used
        .iter()
        .map(|d| {
            let security = matches!(d.kind, "suspeita" | "vuln" | "hotspot");
            let mut props = json!({
                "tags": [type_def(d.kind).label, d.group],
                "molosk/type": d.kind,
                "molosk/severity": d.sev,
                "problem.severity": match level(d.sev) { "error" => "error", "warning" => "warning", _ => "recommendation" },
            });
            if security {
                props["tags"] = json!(["security", type_def(d.kind).label, d.group]);
                props["security-severity"] = json!(security_severity(d.sev));
            }
            json!({
                "id": d.id,
                "name": d.id,
                "shortDescription": { "text": d.title },
                "fullDescription": { "text": d.why },
                "help": { "text": format!("{} Tipo: {}. Gravidade: {}.", d.why, type_def(d.kind).label, sev_label(d.sev)) },
                "defaultConfiguration": { "level": level(d.sev) },
                "properties": props,
            })
        })
        .collect();
    let mut index_of: std::collections::HashMap<&str, usize> = used.iter().enumerate().map(|(i, d)| (d.id, i)).collect();

    let mut results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let mut text = f.title.to_string();
            if let Some(d) = &f.detail {
                text.push_str(&format!(" ({d})"));
            }
            json!({
                "ruleId": f.rule,
                "ruleIndex": index_of.get(f.rule).copied().unwrap_or(0),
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
            })
        })
        .collect();

    // vulnerabilidades conhecidas em dependências, apontando para o manifesto
    let has_dep_vulns = r.dependencies.iter().any(|d| !d.vulns.is_empty());
    if has_dep_vulns {
        index_of.insert(DEP_RULE, rule_defs.len());
        rule_defs.push(json!({
            "id": DEP_RULE,
            "name": DEP_RULE,
            "shortDescription": { "text": "Dependência com vulnerabilidade conhecida" },
            "fullDescription": { "text": "A versão em uso desta biblioteca tem uma vulnerabilidade pública registrada no OSV." },
            "help": { "text": "Atualize a biblioteca para a versão corrigida indicada na mensagem." },
            "defaultConfiguration": { "level": "warning" },
            "properties": { "tags": ["security", "Dependências"], "security-severity": "7.0" },
        }));
        for d in &r.dependencies {
            for v in &d.vulns {
                let (lvl, score) = vuln_level(&v.severity);
                let fix = v.fixed.as_deref().map(|f| format!("Corrigida em {f}.")).unwrap_or_else(|| "Sem versão corrigida informada.".into());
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
            "originalUriBaseIds": { "%SRCROOT%": { "description": { "text": "Raiz do projeto analisado" } } },
            "invocations": [{ "executionSuccessful": true, "endTimeUtc": r.scanned_at }],
            "results": results,
        }]
    })
}

