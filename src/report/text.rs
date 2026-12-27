//! Relatório de terminal, em português. Colorido quando a saída é um terminal.

use std::fmt::Write;

use crate::manifest::eco_label;
use crate::osv;
use crate::report::Report;
use crate::rules::{self, sev_label, type_def, RATINGS, TYPE_ORDER};

/// Máximo de achados listados por tipo no relatório de texto.
const MAX_PER_TYPE: usize = 40;
const MAX_DEP_ROWS: usize = 60;

pub struct Style {
    pub color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn rating(&self, r: char) -> String {
        let code = match r {
            'A' => "1;32",
            'B' => "32",
            'C' => "1;33",
            'D' => "1;31",
            _ => "1;97;41",
        };
        self.paint(code, &format!(" {r} "))
    }
    fn sev(&self, sev: &str) -> String {
        let code = match sev {
            "blocker" => "1;97;41",
            "critical" => "1;31",
            "major" => "33",
            "minor" => "36",
            _ => "2",
        };
        self.paint(code, &format!("{:<11}", sev_label(sev)))
    }
    fn vuln_sev(&self, sev: &str) -> String {
        let code = match sev {
            "CRITICAL" => "1;31",
            "HIGH" => "31",
            "MODERATE" => "33",
            "LOW" => "36",
            _ => "2",
        };
        self.paint(code, osv::sev_label(sev))
    }
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn decimal(v: f64) -> String {
    format!("{v:.1}").replace('.', ",")
}

pub fn render(r: &Report, st: &Style) -> String {
    let mut o = String::new();
    let rule = "─".repeat(72);
    let _ = writeln!(o, "{}", st.bold(&format!("Molosk Scanner {} · o cão de guarda das suas bibliotecas", r.scanner.version)));
    let _ = writeln!(o, "{}", st.dim(&rule));
    let _ = writeln!(o, "Projeto:  {}", st.bold(&r.project.name));
    let _ = writeln!(o, "Pasta:    {}", r.root);
    if let Some(b) = &r.project.branch {
        let commit = r.project.commit.as_deref().map(|c| format!(" @ {}", &c[..c.len().min(10)])).unwrap_or_default();
        let _ = writeln!(o, "Git:      {b}{commit}");
    }
    let _ = writeln!(o, "Data:     {} · {} ms", r.scanned_at, thousands(r.duration_ms));

    if r.code_analyzed {
        // ----- notas -----
        let _ = writeln!(o, "\n{}", st.bold("NOTAS (A é a melhor, E a pior)"));
        for (id, value) in r.ratings.all() {
            let label = RATINGS.iter().find(|x| x.id == id).map(|x| x.label).unwrap_or(id);
            let _ = writeln!(o, "  {} {}", st.rating(value), label);
        }

        // ----- métricas -----
        let m = &r.metrics;
        let _ = writeln!(o, "\n{}", st.bold("MÉTRICAS"));
        let _ = writeln!(
            o,
            "  Arquivos analisados: {} · Linhas: {} ({} de código) · Funções: {}",
            thousands(m.files),
            thousands(m.lines),
            thousands(m.code_lines),
            thousands(m.functions)
        );
        let _ = writeln!(
            o,
            "  Complexidade: {} ({} por função) · Duplicação: {}% · Dívida técnica: {} min ({}%)",
            thousands(m.complexity),
            decimal(m.complexity_per_function),
            decimal(m.duplication),
            thousands(m.debt_minutes),
            decimal(m.debt_ratio)
        );
        if !m.languages.is_empty() {
            let mut langs: Vec<(&String, &u64)> = m.languages.iter().collect();
            langs.sort_by(|a, b| b.1.cmp(a.1));
            let list: Vec<String> = langs.iter().map(|(k, v)| format!("{k} {}", thousands(**v))).collect();
            let _ = writeln!(o, "  Linguagens (linhas): {}", list.join(" · "));
        }
        if m.minified + m.binaries + m.skipped > 0 {
            let _ = writeln!(o, "  Minificados: {} · Binários: {} · Fora da análise (tamanho/limite): {}", m.minified, m.binaries, m.skipped);
        }
        if !r.capabilities.is_empty() {
            let _ = writeln!(o, "  Capacidades vistas no código: {}", r.capabilities.join("; "));
        }
        if !r.install_files.is_empty() {
            let _ = writeln!(o, "  Rodam na instalação ou no build: {}", r.install_files.join(", "));
        }

        // ----- achados -----
        let total = r.findings.len();
        let _ = writeln!(o, "\n{}", st.bold(&format!("ACHADOS ({total})")));
        if total == 0 {
            let _ = writeln!(o, "  Nenhum achado.");
        }
        for kind in TYPE_ORDER {
            let list: Vec<_> = r.findings.iter().filter(|f| f.kind == kind).collect();
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(o, "\n  {} ({})", st.bold(type_def(kind).plural), list.len());
            for f in list.iter().take(MAX_PER_TYPE) {
                let mut tags = String::new();
                if f.install {
                    tags.push_str(" [instalação]");
                }
                if f.test {
                    tags.push_str(" [teste/exemplo]");
                }
                let _ = writeln!(o, "    {} {} {}{}", st.sev(f.severity), st.bold(f.rule), f.title, st.dim(&tags));
                let _ = writeln!(o, "    {:<11} {}", "", st.paint("4", &format!("{}:{}", f.file, f.line)));
                let extra = match (&f.detail, f.snippet.is_empty()) {
                    (Some(d), _) => d.clone(),
                    (None, false) => f.snippet.clone(),
                    _ => String::new(),
                };
                if !extra.is_empty() {
                    let short: String = extra.chars().take(120).collect();
                    let _ = writeln!(o, "    {:<11} {}", "", st.dim(&short));
                }
            }
            if list.len() > MAX_PER_TYPE {
                let _ = writeln!(o, "    {}", st.dim(&format!("... e mais {} (use --format json ou html para ver todos)", list.len() - MAX_PER_TYPE)));
            }
        }
    } else {
        let _ = writeln!(o, "\n{}", st.dim("Código não analisado (--no-code)."));
    }

    // ----- dependências -----
    if r.deps_analyzed {
        let deps = &r.dependencies;
        let direct = deps.iter().filter(|d| d.direct).count();
        let _ = writeln!(o, "\n{}", st.bold(&format!("DEPENDÊNCIAS ({} diretas, {} transitivas)", direct, deps.len() - direct)));
        if r.manifests.is_empty() {
            let _ = writeln!(o, "  Nenhum arquivo de dependências dos stacks cobertos foi encontrado.");
        }
        for m in &r.manifests {
            match (&m.error, &m.lock) {
                (Some(e), _) => {
                    let _ = writeln!(o, "  {} {}: {e}", st.paint("33", "!"), m.path);
                }
                (None, Some(l)) => {
                    let _ = writeln!(o, "  {} ({} declaradas, versões de {l})", m.path, m.count);
                }
                (None, None) => {
                    let _ = writeln!(o, "  {} ({} declaradas)", m.path, m.count);
                }
            }
        }
        let v = &r.vulnerabilities;
        if v.checked {
            let _ = writeln!(o, "  Vulnerabilidades conhecidas: {} em {} dependência(s) · {} consultadas no OSV", v.total, v.deps_affected, v.queried);
        } else if let Some(reason) = &v.reason {
            let _ = writeln!(o, "  {}", st.paint("33", &format!("Vulnerabilidades não consultadas: {reason}")));
        }
        let private = deps.iter().filter(|d| d.private).count();
        let unpinned = deps.iter().filter(|d| d.version.is_none() && !d.local).count();
        if private > 0 {
            let _ = writeln!(o, "  {private} biblioteca(s) privada(s): nunca consultadas fora desta máquina.");
        }
        if unpinned > 0 {
            let _ = writeln!(o, "  {unpinned} sem versão fixada: não dá para consultar falhas sem a versão exata (use um arquivo de trava).");
        }

        // linhas: primeiro as que têm falhas, depois as diretas
        let mut rows: Vec<_> = deps.iter().filter(|d| d.direct || !d.vulns.is_empty()).collect();
        rows.sort_by(|a, b| {
            let worst = |d: &crate::report::DepEntry| d.vulns.iter().map(|v| osv::sev_rank(&v.severity)).max().map(|x| x + 1).unwrap_or(0);
            worst(b).cmp(&worst(a)).then_with(|| b.direct.cmp(&a.direct)).then_with(|| a.eco.cmp(b.eco)).then_with(|| a.name.cmp(&b.name))
        });
        if !rows.is_empty() {
            let _ = writeln!(o, "\n  {:<10} {:<38} {:<16} {:<5} Situação", "Stack", "Biblioteca", "Versão", "Uso");
        }
        for d in rows.iter().take(MAX_DEP_ROWS) {
            let name: String = if d.name.chars().count() > 38 { d.name.chars().take(37).chain(['…']).collect() } else { d.name.clone() };
            let version: String = d.version.clone().unwrap_or_else(|| "?".into()).chars().take(16).collect();
            let status = if d.local {
                st.dim("local (caminho ou git)")
            } else if d.private {
                st.paint("35", "privada (não consultada)")
            } else if !d.vulns.is_empty() {
                let worst = d.vulns.iter().map(|v| v.severity.as_str()).max_by_key(|s| osv::sev_rank(s)).unwrap_or("UNKNOWN");
                format!("{} falha(s) aberta(s), pior: {}", d.vulns.len(), st.vuln_sev(worst))
            } else if d.checked {
                st.paint("32", "sem falhas conhecidas")
            } else if d.version.is_none() {
                st.dim("versão não fixada")
            } else {
                st.dim("não consultada")
            };
            let scope = if d.scope == "dev" { "dev" } else { "prod" };
            let trans = if d.direct { "" } else { " (transitiva)" };
            let _ = writeln!(o, "  {:<10} {:<38} {:<16} {:<5} {}{}", eco_label(d.eco), name, version, scope, status, st.dim(trans));
            for v in d.vulns.iter().take(5) {
                let id = v.cve.as_deref().unwrap_or(&v.id);
                let fix = v.fixed.as_deref().map(|f| format!("corrigida em {f}")).unwrap_or_else(|| "sem correção informada".into());
                let _ = writeln!(o, "  {:<10}   {} {} · {} · {}", "", st.vuln_sev(&v.severity), id, fix, st.dim(&v.summary.chars().take(70).collect::<String>()));
            }
            if d.vulns.len() > 5 {
                let _ = writeln!(o, "  {:<10}   {}", "", st.dim(&format!("... e mais {}", d.vulns.len() - 5)));
            }
        }
        if rows.len() > MAX_DEP_ROWS {
            let _ = writeln!(o, "  {}", st.dim(&format!("... e mais {} (use --format json ou html para ver todas)", rows.len() - MAX_DEP_ROWS)));
        }
    }

    // ----- veredito -----
    let _ = writeln!(o, "\n{}", st.bold("VEREDITO"));
    let _ = writeln!(o, "  {}", r.verdict);
    if let Some(n) = &r.note {
        let _ = writeln!(o, "  {n}");
    }
    if r.vulnerabilities.total > 0 {
        let worst = r.worst_dep_vuln().unwrap_or("UNKNOWN");
        let _ = writeln!(
            o,
            "  {} vulnerabilidade(s) conhecida(s) em dependências; a mais grave: {}.",
            r.vulnerabilities.total,
            osv::sev_label(worst).to_lowercase()
        );
    }
    if r.gate.failed {
        let _ = writeln!(o, "  {}", st.paint("1;31", "PORTÃO DE QUALIDADE: REPROVADO"));
        for reason in &r.gate.reasons {
            let _ = writeln!(o, "    - {reason}");
        }
    }
    let _ = writeln!(o, "{}", st.dim(&rule));
    let _ = writeln!(o, "{}", st.dim("Análise estática por heurísticas: pode haver falsos positivos. Nenhum código saiu desta máquina."));
    o
}

/// Lista o catálogo de regras (`molosk rules`).
pub fn render_rules(st: &Style) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}", st.bold(&format!("Catálogo de regras do Molosk ({} regras)", rules::RULES.len())));
    for kind in TYPE_ORDER {
        let t = type_def(kind);
        let list: Vec<_> = rules::RULES.iter().filter(|r| r.kind == kind).collect();
        let _ = writeln!(o, "\n{} ({})", st.bold(t.plural), list.len());
        let _ = writeln!(o, "{}", st.dim(t.about));
        for r in list {
            let _ = writeln!(o, "  {} {} {} {}", st.bold(r.id), st.sev(r.sev), r.title, st.dim(&format!("[{}]", r.group)));
            let _ = writeln!(o, "       {}", st.dim(r.why));
        }
    }
    let _ = writeln!(o, "\n{}", st.bold("Gravidades"));
    for s in rules::SEVERITIES {
        let _ = writeln!(o, "  {:<9} {} (Qodana: {})", s.id, s.label, s.qodana);
    }
    let _ = writeln!(o, "\n{}", st.bold("Notas"));
    for r in RATINGS {
        let _ = writeln!(o, "  {:<17} {}", r.label, r.about);
    }
    o
}
