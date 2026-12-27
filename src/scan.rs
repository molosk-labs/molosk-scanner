//! Execução de uma análise: percorre a pasta, analisa o código, lê as
//! dependências e (se permitido) consulta as vulnerabilidades conhecidas.

use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::engine::{self, CodeReport, Counts, Inputs, Metrics, Ratings};
use crate::manifest::{self, Dep};
use crate::osv;
use crate::report::{DepEntry, GateResult, ManifestInfo, Project, Report, ScannerInfo, VulnSummary, REPORT_SCHEMA};
use crate::util;
use crate::walk;

const MAX_MANIFESTS: usize = 400;

pub struct Options {
    pub root: PathBuf,
    pub project: Option<String>,
    pub excludes: Vec<String>,
    pub private: Vec<String>,
    pub offline: bool,
    pub no_deps: bool,
    pub no_code: bool,
    pub osv_url: String,
}

fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn find_lock(root: &Path, manifest_rel: &str) -> Option<(String, String)> {
    let base = manifest_rel.rsplit('/').next().unwrap_or(manifest_rel);
    let dir = manifest_rel.rfind('/').map(|i| &manifest_rel[..i]).unwrap_or("");
    let join = |d: &str, n: &str| if d.is_empty() { n.to_string() } else { format!("{d}/{n}") };
    if base.eq_ignore_ascii_case("package.json") {
        for name in ["package-lock.json", "npm-shrinkwrap.json"] {
            let rel = join(dir, name);
            if let Some(text) = walk::read_text(&root.join(&rel)) {
                return Some((rel, text));
            }
        }
        return None;
    }
    if base.eq_ignore_ascii_case("Cargo.toml") {
        // a trava fica na raiz do workspace: procura da pasta do manifesto para cima
        let mut d = dir.to_string();
        loop {
            let rel = join(&d, "Cargo.lock");
            if let Some(text) = walk::read_text(&root.join(&rel)) {
                return Some((rel, text));
            }
            if d.is_empty() {
                return None;
            }
            d = d.rfind('/').map(|i| d[..i].to_string()).unwrap_or_default();
        }
    }
    None
}

fn empty_code() -> CodeReport {
    CodeReport {
        ratings: Ratings { suspicion: 'A', security: 'A', reliability: 'A', maintainability: 'A' },
        metrics: Metrics::default(),
        counts: {
            let mut c = Counts::default();
            for t in crate::rules::TYPE_ORDER {
                c.by_type.insert(t, 0);
            }
            for s in crate::rules::SEV_ORDER {
                c.by_severity.insert(s, 0);
            }
            c
        },
        rules: Vec::new(),
        findings: Vec::new(),
        capabilities: Vec::new(),
        install_files: Vec::new(),
        verdict: "Código não analisado (--no-code).".into(),
        worst_suspicion: None,
        note: None,
    }
}

/// Roda a análise. Devolve o relatório e os avisos para mostrar ao usuário.
pub fn run(opts: &Options) -> Result<(Report, Vec<String>), String> {
    let started = Instant::now();
    let scanned_at = util::iso_now();
    let mut warnings = Vec::new();
    let tree = walk::walk(&opts.root, &opts.excludes)?;
    let root = tree.root.clone();

    let git = util::git_info(&root);
    let name = opts
        .project
        .clone()
        .filter(|n| !n.trim().is_empty())
        .or_else(|| root.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| "projeto".into());

    // ---------- código ----------
    let code = if opts.no_code {
        empty_code()
    } else {
        let unreadable = std::sync::atomic::AtomicU64::new(0);
        let load = |rel: &str| match walk::read_source(&root, rel) {
            Ok(text) => text,
            Err(_) => {
                unreadable.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            }
        };
        let report = engine::analyze(Inputs {
            sources: tree.sources.clone(),
            load: &load,
            binaries: tree.binaries,
            all_paths: tree.all_paths,
            files_seen: tree.files_seen,
            skipped: tree.skipped,
        });
        crate::analyze::timing::report();
        let n = unreadable.into_inner();
        if n > 0 {
            warnings.push(format!("{n} arquivo(s) não puderam ser lidos (permissão negada, antivírus ou arquivo em uso) e ficaram fora da análise."));
        }
        report
    };

    // ---------- dependências ----------
    let mut manifests: Vec<ManifestInfo> = Vec::new();
    let mut declared: Vec<Dep> = Vec::new();
    if !opts.no_deps {
        let mut paths = tree.manifests.clone();
        paths.sort_by(|a, b| a.split('/').count().cmp(&b.split('/').count()).then_with(|| a.cmp(b)));
        if paths.len() > MAX_MANIFESTS {
            warnings.push(format!("{} arquivos de dependências ficaram de fora (limite de {MAX_MANIFESTS}).", paths.len() - MAX_MANIFESTS));
            paths.truncate(MAX_MANIFESTS);
        }
        for rel in paths {
            let Some(text) = walk::read_text(&root.join(&rel)) else {
                manifests.push(ManifestInfo { path: rel, count: 0, lock: None, error: Some("não foi possível ler o arquivo".into()) });
                continue;
            };
            let lock = find_lock(&root, &rel);
            match manifest::parse_manifest(&rel, &text, lock.as_ref().map(|(_, t)| t.as_str())) {
                Ok(deps) => {
                    manifests.push(ManifestInfo { path: rel, count: deps.iter().filter(|d| d.direct).count(), lock: lock.map(|(p, _)| p), error: None });
                    declared.extend(deps);
                }
                Err(e) => manifests.push(ManifestInfo { path: rel, count: 0, lock: None, error: Some(e) }),
            }
        }
    }
    let mut deps: Vec<DepEntry> = manifest::dedupe(declared)
        .into_iter()
        .map(|d| DepEntry {
            private: !d.local && manifest::is_private(&opts.private, d.eco, &d.name),
            eco: d.eco,
            name: d.name,
            version: d.version,
            declared: d.declared,
            scope: if d.dev { "dev" } else { "prod" },
            direct: d.direct,
            manifest: d.manifest,
            locked: d.locked,
            local: d.local,
            checked: false,
            vulns: Vec::new(),
        })
        .collect();

    // ---------- vulnerabilidades conhecidas ----------
    let mut vs = VulnSummary::default();
    if opts.no_deps {
        vs.reason = Some("dependências não analisadas (--no-deps)".into());
    } else if opts.offline {
        vs.reason = Some("modo offline: nenhuma consulta de rede foi feita".into());
    } else {
        // só ecossistema, nome e versão de dependências públicas saem da máquina
        let mut index = Vec::new();
        let mut queries = Vec::new();
        for (i, d) in deps.iter().enumerate() {
            if d.private || d.local || manifest::osv_ecosystem(d.eco).is_none() {
                continue;
            }
            if let Some(v) = &d.version {
                index.push(i);
                queries.push(osv::Query { eco: d.eco, name: d.name.clone(), version: v.clone() });
            }
        }
        vs.queried = queries.len();
        match osv::check(&opts.osv_url, &queries) {
            Ok(outcome) => {
                vs.checked = true;
                vs.source = Some("OSV (osv.dev)".into());
                vs.truncated = outcome.truncated;
                for &i in &index {
                    deps[i].checked = true;
                }
                for (qi, list) in outcome.by_query {
                    deps[index[qi]].vulns = list;
                }
            }
            Err(e) => {
                vs.reason = Some(format!("a consulta ao OSV falhou: {e}"));
                warnings.push(format!("Não foi possível consultar vulnerabilidades no OSV: {e}"));
            }
        }
    }
    for d in &deps {
        if d.vulns.is_empty() {
            continue;
        }
        vs.deps_affected += 1;
        vs.total += d.vulns.len();
        for v in &d.vulns {
            *vs.by_severity.entry(v.severity.clone()).or_insert(0) += 1;
        }
    }
    if vs.truncated {
        warnings.push("A lista de vulnerabilidades pode estar incompleta (limite de consulta atingido).".into());
    }

    let report = Report {
        schema: REPORT_SCHEMA,
        project: Project { name, repo_url: git.repo_url, branch: git.branch, commit: git.commit },
        root: display_path(&root),
        scanner: ScannerInfo::current(),
        scanned_at,
        duration_ms: started.elapsed().as_millis() as u64,
        code_analyzed: !opts.no_code,
        deps_analyzed: !opts.no_deps,
        ratings: code.ratings,
        metrics: code.metrics,
        counts: code.counts,
        rules: code.rules,
        findings: code.findings,
        capabilities: code.capabilities,
        install_files: code.install_files,
        verdict: code.verdict,
        note: code.note,
        manifests,
        dependencies: deps,
        vulnerabilities: vs,
        gate: GateResult::default(),
    };
    Ok((report, warnings))
}
