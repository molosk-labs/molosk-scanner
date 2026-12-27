//! Envio opcional das métricas ao painel Molosk (`--upload`).
//!
//! O corpo segue o esquema `molosk.scan/1` do contrato da plataforma. Ele é
//! montado campo a campo, a partir de uma lista fechada: código-fonte, trechos
//! e conteúdo de arquivos não têm como entrar aqui.

use serde::Serialize;
use serde_json::Value;

use crate::engine::{Counts, Ratings, RuleStat};
use crate::http;
use crate::report::{Project, Report, ScannerInfo};

pub const SCAN_SCHEMA: &str = "molosk.scan/1";
/// Limite de corpo aceito pela API (2 MB), com folga.
const MAX_BODY: usize = 1_900_000;
/// Limites de itens da validação do ingest na API.
const MAX_FINDINGS: usize = 20_000;
const MAX_DEPENDENCIES: usize = 20_000;

/// Texto aceito pela API: uma linha só (sem caracteres de controle) e até `max`
/// unidades UTF-16, que é como a API conta o tamanho.
fn fits(s: &str, max: usize) -> bool {
    !s.chars().any(char::is_control) && s.encode_utf16().count() <= max
}

fn opt_fits(s: &Option<String>, max: usize) -> Option<String> {
    s.as_ref().filter(|v| fits(v, max)).cloned()
}

/// Nome do projeto como a API aceita: sem caracteres de controle, até 200 unidades.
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
    /// Regra, arquivo e linha. Só com `--with-locations`; nunca o trecho de código.
    pub findings: Option<Vec<PayloadFinding>>,
    pub dependencies: Vec<PayloadDep>,
}

/// Monta o corpo `molosk.scan/1`. Devolve também quantas localizações ficaram
/// de fora para caber no limite da API.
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
            // a API recusa o envio inteiro por um nome fora do padrão: esses ficam de fora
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
    // cabe no limite de 2 MB da API? corta localizações (as menos graves primeiro; a lista já vem ordenada)
    while payload.findings.as_ref().is_some_and(|f| !f.is_empty()) && body_len(&payload) > MAX_BODY {
        if let Some(f) = payload.findings.as_mut() {
            let keep = f.len() * 3 / 4;
            dropped += f.len() - keep;
            f.truncate(keep);
        }
    }
    (payload, dropped)
}

/// Quantas dependências do relatório não entraram no envio (fora as locais, que nunca entram).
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
}

/// `POST /api/v1/ingest` com o token pessoal do scanner.
pub fn send(server: &str, token: &str, payload: &Payload) -> Result<Ingested, String> {
    let body = serde_json::to_value(payload).map_err(|e| e.to_string())?;
    let size = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(0);
    if size > 2 * 1024 * 1024 {
        return Err(format!("o envio tem {} KB e passa do limite de 2 MB da API. Envie sem --with-locations.", size / 1024));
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
    Ok(Ingested { id, url })
}

#[derive(Debug)]
pub struct Identity {
    pub email: String,
    pub name: String,
}

/// `GET /api/v1/whoami`: valida o token e devolve o dono.
pub fn whoami(server: &str, token: &str) -> Result<Identity, String> {
    let resp = http::get_json(&http::agent(), &format!("{server}/api/v1/whoami"), Some(token))?;
    let field = |k: &str| resp.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let id = Identity { email: field("email"), name: field("name") };
    if id.email.is_empty() {
        return Err("resposta inesperada do servidor (sem e-mail). O endereço é mesmo de um painel Molosk?".into());
    }
    Ok(id)
}

/// Formato do token pessoal: `mlk_` + 40 caracteres base62.
pub fn token_looks_valid(token: &str) -> bool {
    token.strip_prefix("mlk_").is_some_and(|rest| rest.len() == 40 && rest.chars().all(|c| c.is_ascii_alphanumeric()))
}
