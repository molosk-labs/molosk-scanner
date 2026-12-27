//! Relatório HTML num único arquivo, sem recursos externos.

use std::fmt::Write;

use crate::manifest::eco_label;
use crate::osv;
use crate::report::Report;
use crate::rules::{sev_label, type_def, RATINGS, TYPE_ORDER};
use crate::util::html_escape as e;

const CSS: &str = r#"
:root{--bg:#0f1318;--card:#171d25;--line:#263040;--text:#e6ebf2;--dim:#93a1b5;--a:#2fbf71;--b:#8bc34a;--c:#f2b632;--d:#f0803c;--e:#e5484d;--link:#7ab7ff}
@media (prefers-color-scheme:light){:root{--bg:#f5f7fa;--card:#fff;--line:#dde3ec;--text:#18202b;--dim:#5b6878;--link:#0b62c4}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.sub{color:var(--dim);margin:0 0 18px}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(200px,1fr))}
.rating{display:flex;align-items:center;gap:12px}.badge{width:44px;height:44px;border-radius:10px;display:grid;place-items:center;font-weight:700;font-size:22px;color:#fff;flex:none}
.rA{background:var(--a)}.rB{background:var(--b)}.rC{background:var(--c);color:#1b1b1b}.rD{background:var(--d)}.rE{background:var(--e)}
.small{color:var(--dim);font-size:12px}.num{font-size:20px;font-weight:600}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
.snip{color:var(--dim);word-break:break-all;display:block;margin-top:2px}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.s-blocker,.v-CRITICAL{background:var(--e);color:#fff}.s-critical,.v-HIGH{background:var(--d);color:#fff}.s-major,.v-MODERATE{background:var(--c);color:#1b1b1b}
.s-minor,.v-LOW{background:#3b82c4;color:#fff}.s-info,.v-UNKNOWN{background:var(--line);color:var(--text)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:0 6px;font-size:11px;color:var(--dim);margin-left:6px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 10px}.filters button{background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:999px;padding:4px 12px;cursor:pointer;font:inherit}
.filters button.on{border-color:var(--link);color:var(--link)}
.ok{color:var(--a)}.warn{color:var(--c)}.bad{color:var(--e)}a{color:var(--link)}
.verdict{border-left:4px solid var(--link)}.fail{border-left-color:var(--e)}footer{margin-top:28px;color:var(--dim);font-size:12px}
.scroll{overflow-x:auto}
"#;

const JS: &str = r#"
document.querySelectorAll('.filters button').forEach(function(b){b.addEventListener('click',function(){
var t=b.getAttribute('data-t');document.querySelectorAll('.filters button').forEach(function(x){x.classList.toggle('on',x===b)});
document.querySelectorAll('#findings tbody tr').forEach(function(r){r.style.display=(t==='all'||r.getAttribute('data-t')===t)?'':'none'})})});
"#;

fn fmt_n(n: u64) -> String {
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

fn dec(v: f64) -> String {
    format!("{v:.1}").replace('.', ",")
}

pub fn render(r: &Report) -> String {
    let mut o = String::with_capacity(64 * 1024);
    let _ = write!(
        o,
        "<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Molosk · {}</title><style>{CSS}</style></head><body><main>",
        e(&r.project.name)
    );
    let _ = write!(o, "<h1>Molosk · {}</h1>", e(&r.project.name));
    let mut sub = format!("Analisado em {} · {} ms · scanner {}", e(&r.scanned_at), fmt_n(r.duration_ms), e(r.scanner.version));
    if let Some(b) = &r.project.branch {
        let _ = write!(sub, " · {}", e(b));
    }
    if let Some(c) = &r.project.commit {
        let _ = write!(sub, " @ <span class=\"mono\">{}</span>", e(&c[..c.len().min(10)]));
    }
    let _ = write!(o, "<p class=\"sub\">{sub}<br>{}</p>", e(&r.root));

    // veredito
    let _ = write!(o, "<div class=\"card verdict{}\"><strong>{}</strong>", if r.gate.failed { " fail" } else { "" }, e(&r.verdict));
    if let Some(n) = &r.note {
        let _ = write!(o, "<br><span class=\"small\">{}</span>", e(n));
    }
    if r.vulnerabilities.total > 0 {
        let worst = r.worst_dep_vuln().unwrap_or("UNKNOWN");
        let _ = write!(
            o,
            "<br>{} vulnerabilidade(s) conhecida(s) em {} dependência(s); a mais grave: {}.",
            r.vulnerabilities.total,
            r.vulnerabilities.deps_affected,
            e(&osv::sev_label(worst).to_lowercase())
        );
    }
    if r.gate.failed {
        let _ = write!(o, "<br><span class=\"bad\"><strong>Portão de qualidade: reprovado</strong></span><ul>");
        for reason in &r.gate.reasons {
            let _ = write!(o, "<li>{}</li>", e(reason));
        }
        let _ = write!(o, "</ul>");
    }
    let _ = write!(o, "</div>");

    if r.code_analyzed {
        // notas
        let _ = write!(o, "<h2>Notas</h2><div class=\"grid\">");
        for (id, value) in r.ratings.all() {
            let def = RATINGS.iter().find(|x| x.id == id);
            let _ = write!(
                o,
                "<div class=\"card rating\"><div class=\"badge r{value}\">{value}</div><div><strong>{}</strong><div class=\"small\">{}</div></div></div>",
                e(def.map(|d| d.label).unwrap_or(id)),
                e(def.map(|d| d.about).unwrap_or(""))
            );
        }
        let _ = write!(o, "</div>");

        // métricas
        let m = &r.metrics;
        let _ = write!(o, "<h2>Métricas</h2><div class=\"grid\">");
        let cards: [(&str, String); 8] = [
            ("Arquivos analisados", fmt_n(m.files)),
            ("Linhas de código", fmt_n(m.code_lines)),
            ("Funções", fmt_n(m.functions)),
            ("Complexidade", format!("{} <span class=\"small\">({} por função)</span>", fmt_n(m.complexity), dec(m.complexity_per_function))),
            ("Duplicação", format!("{}%", dec(m.duplication))),
            ("Dívida técnica", format!("{} min <span class=\"small\">({}%)</span>", fmt_n(m.debt_minutes), dec(m.debt_ratio))),
            ("Minificados / binários", format!("{} / {}", m.minified, m.binaries)),
            ("Fora da análise", fmt_n(m.skipped)),
        ];
        for (label, value) in cards {
            let _ = write!(o, "<div class=\"card\"><div class=\"small\">{label}</div><div class=\"num\">{value}</div></div>");
        }
        let _ = write!(o, "</div>");
        if !m.languages.is_empty() {
            let mut langs: Vec<_> = m.languages.iter().collect();
            langs.sort_by(|a, b| b.1.cmp(a.1));
            let list: Vec<String> = langs.iter().map(|(k, v)| format!("{} {}", e(k), fmt_n(**v))).collect();
            let _ = write!(o, "<p class=\"small\">Linguagens (linhas): {}</p>", list.join(" · "));
        }
        if !r.capabilities.is_empty() {
            let _ = write!(o, "<p class=\"small\">Capacidades vistas no código: {}</p>", e(&r.capabilities.join("; ")));
        }
        if !r.install_files.is_empty() {
            let _ = write!(o, "<p class=\"small\">Rodam na instalação ou no build: <span class=\"mono\">{}</span></p>", e(&r.install_files.join(", ")));
        }

        // achados
        let _ = write!(o, "<h2>Achados ({})</h2>", r.findings.len());
        if r.findings.is_empty() {
            let _ = write!(o, "<div class=\"card ok\">Nenhum achado.</div>");
        } else {
            let _ = write!(o, "<div class=\"filters\"><button class=\"on\" data-t=\"all\">Todos ({})</button>", r.findings.len());
            for kind in TYPE_ORDER {
                let n = r.findings.iter().filter(|f| f.kind == kind).count();
                if n > 0 {
                    let _ = write!(o, "<button data-t=\"{kind}\">{} ({n})</button>", e(type_def(kind).plural));
                }
            }
            let _ = write!(
                o,
                "</div><div class=\"card scroll\"><table id=\"findings\"><thead><tr><th>Gravidade</th><th>Regra</th><th>Achado</th><th>Local</th></tr></thead><tbody>"
            );
            for f in &r.findings {
                let mut tags = String::new();
                if f.install {
                    tags.push_str("<span class=\"tag\">instalação</span>");
                }
                if f.test {
                    tags.push_str("<span class=\"tag\">teste/exemplo</span>");
                }
                let extra = f.detail.clone().unwrap_or_default();
                let _ = write!(
                    o,
                    "<tr data-t=\"{}\"><td><span class=\"sev s-{}\">{}</span></td><td class=\"mono\">{}</td><td>{}{}<div class=\"small\">{} · {}{}</div></td>\
                     <td><span class=\"mono\">{}:{}</span><code class=\"snip\">{}</code></td></tr>",
                    f.kind,
                    f.severity,
                    e(sev_label(f.severity)),
                    f.rule,
                    e(f.title),
                    tags,
                    e(type_def(f.kind).label),
                    e(f.group),
                    if extra.is_empty() { String::new() } else { format!(" · {}", e(&extra)) },
                    e(&f.file),
                    f.line,
                    e(&f.snippet)
                );
            }
            let _ = write!(o, "</tbody></table></div>");
        }
    }

    // dependências
    if r.deps_analyzed {
        let direct = r.dependencies.iter().filter(|d| d.direct).count();
        let _ = write!(o, "<h2>Dependências ({} diretas, {} transitivas)</h2>", direct, r.dependencies.len() - direct);
        let v = &r.vulnerabilities;
        if v.checked {
            let _ = write!(
                o,
                "<p class=\"small\">{} vulnerabilidade(s) conhecida(s) em {} dependência(s). {} consultadas no OSV (só ecossistema, nome e versão).</p>",
                v.total, v.deps_affected, v.queried
            );
        } else if let Some(reason) = &v.reason {
            let _ = write!(o, "<p class=\"warn\">Vulnerabilidades não consultadas: {}</p>", e(reason));
        }
        if !r.manifests.is_empty() {
            let _ = write!(o, "<p class=\"small\">Arquivos lidos: ");
            let list: Vec<String> = r
                .manifests
                .iter()
                .map(|m| match (&m.error, &m.lock) {
                    (Some(err), _) => format!("<span class=\"mono warn\">{}</span> ({})", e(&m.path), e(err)),
                    (None, Some(l)) => format!("<span class=\"mono\">{}</span> ({} + {})", e(&m.path), m.count, e(l)),
                    (None, None) => format!("<span class=\"mono\">{}</span> ({})", e(&m.path), m.count),
                })
                .collect();
            let _ = write!(o, "{}</p>", list.join(" · "));
        }
        if r.dependencies.is_empty() {
            let _ = write!(o, "<div class=\"card\">Nenhuma dependência dos stacks cobertos encontrada.</div>");
        } else {
            let mut rows: Vec<_> = r.dependencies.iter().collect();
            rows.sort_by(|a, b| {
                let worst = |d: &crate::report::DepEntry| d.vulns.iter().map(|v| osv::sev_rank(&v.severity)).max().map(|x| x + 1).unwrap_or(0);
                worst(b).cmp(&worst(a)).then_with(|| b.direct.cmp(&a.direct)).then_with(|| a.eco.cmp(b.eco)).then_with(|| a.name.cmp(&b.name))
            });
            let _ = write!(
                o,
                "<div class=\"card scroll\"><table><thead><tr><th>Stack</th><th>Biblioteca</th><th>Versão</th><th>Uso</th><th>Situação</th><th>Origem</th></tr></thead><tbody>"
            );
            for d in rows {
                let status = if d.local {
                    "<span class=\"small\">local (caminho ou git)</span>".to_string()
                } else if d.private {
                    "<span class=\"tag\">privada</span> <span class=\"small\">não consultada fora desta máquina</span>".to_string()
                } else if !d.vulns.is_empty() {
                    let mut s = String::new();
                    for v in &d.vulns {
                        let id = v.cve.as_deref().unwrap_or(&v.id);
                        let fix = v.fixed.as_deref().map(|f| format!("corrigida em {}", e(f))).unwrap_or_else(|| "sem correção informada".into());
                        let _ = write!(
                            s,
                            "<div><span class=\"sev v-{}\">{}</span> <a href=\"{}\" rel=\"noopener noreferrer\">{}</a> · {}<div class=\"small\">{}</div></div>",
                            e(&v.severity),
                            osv::sev_label(&v.severity),
                            e(&v.url),
                            e(id),
                            fix,
                            e(&v.summary)
                        );
                    }
                    s
                } else if d.checked {
                    "<span class=\"ok\">sem falhas conhecidas</span>".to_string()
                } else if d.version.is_none() {
                    "<span class=\"small\">versão não fixada</span>".to_string()
                } else {
                    "<span class=\"small\">não consultada</span>".to_string()
                };
                let _ = write!(
                    o,
                    "<tr><td>{}</td><td class=\"mono\">{}{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono small\">{}</td></tr>",
                    eco_label(d.eco),
                    e(&d.name),
                    if d.direct { "" } else { "<span class=\"tag\">transitiva</span>" },
                    e(d.version.as_deref().unwrap_or("?")),
                    d.scope,
                    status,
                    e(&d.manifest)
                );
            }
            let _ = write!(o, "</tbody></table></div>");
        }
    }

    let _ = writeln!(
        o,
        "<footer>Gerado pelo Molosk Scanner {} ({} {}). Análise estática por heurísticas: pode haver falsos positivos. \
         Este relatório é local; nenhum código saiu da máquina que rodou a análise.</footer></main><script>{JS}</script></body></html>",
        e(r.scanner.version),
        r.scanner.os,
        r.scanner.arch
    );
    o
}
