//! HTML report in a single file, with no external resources.

use std::fmt::Write;

use crate::engine::Finding;
use crate::excerpt::MASK;
use crate::i18n::{self, decimal as dec, t, thousands as fmt_n};
use crate::manifest::eco_label;
use crate::osv;
use crate::report::{Report, RuleInfo};
use crate::rules::{self, sev_label, TYPE_ORDER};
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
.find{padding:0;margin-top:12px;overflow:hidden;border-left:4px solid var(--line)}.find.f-blocker{border-left-color:var(--e)}.find.f-critical{border-left-color:var(--d)}.find.f-major{border-left-color:var(--c)}.find.f-minor{border-left-color:#3b82c4}
.find header{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;padding:14px 16px 0}.find h3{font-size:15px;margin:0}
.explain{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;padding:12px 16px}.explain>div{background:var(--bg);border-radius:8px;padding:10px 12px}
.explain b{display:block;font-size:12px;color:var(--dim);margin-bottom:2px}.explain .fix{box-shadow:inset 3px 0 var(--a)}.explain .fix b{color:var(--a)}
.occ{padding:0 16px 14px}.occ>.mono{word-break:break-all}.find details{padding:0 0 4px}.find summary{cursor:pointer;color:var(--link);padding:0 16px 12px}
.code{margin:6px 0 0;padding:6px 0;background:var(--bg);border:1px solid var(--line);border-radius:8px;overflow-x:auto;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;line-height:1.6}
.code div{display:flex;min-width:max-content;padding-right:12px}.code div::before{content:attr(data-n);flex:none;width:52px;padding-right:12px;text-align:right;color:var(--dim);user-select:none}
.code span{white-space:pre}.code .hit{background:color-mix(in srgb,var(--c) 18%,transparent);box-shadow:inset 3px 0 var(--c)}.code .hit::before{color:var(--text);font-weight:700}
"#;

const JS: &str = r#"
document.querySelectorAll('.filters button').forEach(function(b){b.addEventListener('click',function(){
var t=b.getAttribute('data-t');document.querySelectorAll('.filters button').forEach(function(x){x.classList.toggle('on',x===b)});
document.querySelectorAll('#findings>.find').forEach(function(r){r.style.display=(t==='all'||r.getAttribute('data-t')===t)?'':'none'})})});
"#;

/// License and malicious-package lines listed in the report.
const MAX_ISSUES: usize = 25;

/// The test coverage of the project, when a report of it was read.
fn coverage(o: &mut String, r: &Report) {
    let Some(c) = &r.coverage else { return };
    let Some(lines) = c.line_rate else { return };
    let branches = c.branch_rate.map(|rate| t!("text.coverage_branches", rate = dec(rate))).unwrap_or_default();
    let text = t!("text.coverage", lines = dec(lines), covered = fmt_n(c.lines_covered), total = fmt_n(c.lines_total), branches = branches, source = c.sources.join(", "));
    let _ = write!(o, "<p class=\"small\">{}", e(&text));
    let low: Vec<String> = c.least_covered.iter().take(5).map(|f| format!("{} ({}/{})", f.file, f.lines_covered, f.lines_total)).collect();
    if !low.is_empty() {
        let _ = write!(o, "<br>{}", e(&t!("text.coverage_low", list = low.join(", "))));
    }
    let _ = write!(o, "</p>");
}

/// Places shown right away in each card; the others open with a click.
const PLACES: usize = 3;

/// One rule: what it is, why it matters, how to fix it and every place where it was found.
fn finding_card(o: &mut String, list: &[&Finding], info: Option<&RuleInfo>) {
    let f = list[0];
    let _ = write!(
        o,
        "<article class=\"card find f-{sev}\" data-t=\"{kind}\"><header><span class=\"sev s-{sev}\">{}</span><h3>{}</h3><span class=\"small\"><span class=\"mono\">{}</span> · {} · {} · {}×</span></header>",
        e(sev_label(f.severity)),
        e(f.title),
        f.rule,
        e(rules::type_label(f.kind)),
        e(f.group),
        fmt_n(list.len() as u64),
        sev = f.severity,
        kind = f.kind,
    );
    if let Some(info) = info {
        let _ = write!(
            o,
            "<div class=\"explain\"><div><b>{}</b>{}</div><div class=\"fix\"><b>{}</b>{}</div></div>",
            e(t!("html.why")),
            e(rules::why(info.def)),
            e(t!("html.fix")),
            e(info.fix)
        );
        // the standards the rule maps to
        if !info.tags.is_empty() {
            let _ = write!(o, "<div class=\"small\">");
            for tag in &info.tags {
                let _ = write!(o, "<span class=\"tag\">{}</span>", e(tag));
            }
            let _ = write!(o, "</div>");
        }
    }
    for f in list.iter().take(PLACES) {
        finding_place(o, f);
    }
    if list.len() > PLACES {
        let _ = write!(o, "<details><summary>{}</summary>", e(&t!("html.more", n = list.len() - PLACES)));
        for f in &list[PLACES..] {
            finding_place(o, f);
        }
        let _ = write!(o, "</details>");
    }
    let _ = write!(o, "</article>");
}

fn finding_place(o: &mut String, f: &Finding) {
    let _ = write!(o, "<div class=\"occ\"><span class=\"mono\">{}", e(&f.file));
    if f.code.is_some() {
        let _ = write!(o, ":{}", f.line);
    }
    let _ = write!(o, "</span>");
    for (on, tag) in [(f.install, "tag.install"), (f.test, "tag.test"), (f.is_new == Some(true), "tag.new")] {
        if on {
            let _ = write!(o, "<span class=\"tag\">{}</span>", e(t!(tag)));
        }
    }
    if let Some(d) = &f.detail {
        let _ = write!(o, "<div class=\"small\">{}</div>", e(d));
    }
    match &f.code {
        Some(c) => {
            let _ = write!(o, "<div class=\"code\">");
            for (n, line) in (c.start..).zip(&c.lines) {
                let _ = write!(o, "<div data-n=\"{n}\"{}><span>{}</span></div>", if n == f.line { " class=\"hit\"" } else { "" }, e(line));
            }
            let _ = write!(o, "</div>");
        }
        None => {
            let _ = write!(o, "<div class=\"small\">{} · {}</div>", e(&f.snippet), e(t!("html.whole_file")));
        }
    }
    let _ = write!(o, "</div>");
}

pub fn render(r: &Report) -> String {
    let mut o = String::with_capacity(64 * 1024);
    let _ = write!(
        o,
        "<!DOCTYPE html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Molosk · {}</title><style>{CSS}</style></head><body><main>",
        i18n::current().code(),
        e(&r.project.name)
    );
    let _ = write!(o, "<h1>Molosk · {}</h1>", e(&r.project.name));
    let mut sub = t!("html.analyzed", date = e(&r.scanned_at), ms = fmt_n(r.duration_ms), version = e(r.scanner.version));
    if let Some(b) = &r.project.branch {
        let _ = write!(sub, " · {}", e(b));
    }
    if let Some(c) = &r.project.commit {
        let _ = write!(sub, " @ <span class=\"mono\">{}</span>", e(&c[..c.len().min(10)]));
    }
    let _ = write!(o, "<p class=\"sub\">{sub}<br>{}</p>", e(&r.root));

    // verdict
    let _ = write!(o, "<div class=\"card verdict{}\"><strong>{}</strong>", if r.gate.failed { " fail" } else { "" }, e(&r.verdict));
    if let Some(n) = &r.note {
        let _ = write!(o, "<br><span class=\"small\">{}</span>", e(n));
    }
    if r.vulnerabilities.total > 0 {
        let worst = r.worst_dep_vuln().unwrap_or("UNKNOWN");
        let text = t!("html.vulns_summary", n = r.vulnerabilities.total, deps = r.vulnerabilities.deps_affected, worst = i18n::inline(osv::sev_label(worst)));
        let _ = write!(o, "<br>{}", e(&text));
    }
    if r.gate.failed {
        let _ = write!(o, "<br><span class=\"bad\"><strong>{}</strong></span><ul>", e(t!("html.gate_failed")));
        for reason in &r.gate.reasons {
            let _ = write!(o, "<li>{}</li>", e(reason));
        }
        let _ = write!(o, "</ul>");
    }
    let _ = write!(o, "</div>");

    if r.code_analyzed {
        // ratings
        let _ = write!(o, "<h2>{}</h2><div class=\"grid\">", e(t!("html.ratings")));
        for (id, value) in r.ratings.all() {
            let _ = write!(
                o,
                "<div class=\"card rating\"><div class=\"badge r{value}\">{value}</div><div><strong>{}</strong><div class=\"small\">{}</div></div></div>",
                e(rules::rating_label(id)),
                e(rules::rating_about(id))
            );
        }
        let _ = write!(o, "</div>");

        // metrics
        let m = &r.metrics;
        let _ = write!(o, "<h2>{}</h2><div class=\"grid\">", e(t!("html.metrics")));
        let cards: [(&str, String); 8] = [
            (t!("html.m.files"), fmt_n(m.files)),
            (t!("html.m.code_lines"), fmt_n(m.code_lines)),
            (t!("html.m.functions"), fmt_n(m.functions)),
            (
                t!("html.m.complexity"),
                format!("{} <span class=\"small\">({})</span>", fmt_n(m.complexity), e(&t!("html.m.per_function", value = dec(m.complexity_per_function)))),
            ),
            (t!("html.m.duplication"), format!("{}%", dec(m.duplication))),
            (t!("html.m.debt"), format!("{} min <span class=\"small\">({}%)</span>", fmt_n(m.debt_minutes), dec(m.debt_ratio))),
            (t!("html.m.minified"), format!("{} / {}", m.minified, m.binaries)),
            (t!("html.m.skipped"), fmt_n(m.skipped)),
        ];
        for (label, value) in cards {
            let _ = write!(o, "<div class=\"card\"><div class=\"small\">{}</div><div class=\"num\">{value}</div></div>", e(label));
        }
        let _ = write!(o, "</div>");
        if !m.languages.is_empty() {
            let mut langs: Vec<_> = m.languages.iter().collect();
            langs.sort_by(|a, b| b.1.cmp(a.1));
            let list: Vec<String> = langs.iter().map(|(k, v)| format!("{} {}", e(k), fmt_n(**v))).collect();
            let _ = write!(o, "<p class=\"small\">{}</p>", t!("report.languages", list = list.join(" · ")));
        }
        if !r.capabilities.is_empty() {
            let _ = write!(o, "<p class=\"small\">{}</p>", e(&t!("report.capabilities", list = r.capabilities.join("; "))));
        }
        if !r.install_files.is_empty() {
            let files = format!("<span class=\"mono\">{}</span>", e(&r.install_files.join(", ")));
            let _ = write!(o, "<p class=\"small\">{}</p>", t!("report.install_files", list = files));
        }
        coverage(&mut o, r);
        // what is new, and what the project changed in the analysis
        if let Some(b) = &r.baseline {
            let _ = write!(o, "<p class=\"small\">{}</p>", e(&t!("text.baseline", file = b.file, new = b.new_findings, known = b.known, fixed = b.fixed)));
        }
        if let Some(c) = &r.customization {
            let _ = write!(o, "<p class=\"small\">{}", e(&t!("text.customization", disabled = c.disabled.len(), enabled = c.enabled.len(), custom = c.custom.len())));
            if c.suppressed_by_comment + c.suppressed_by_config > 0 {
                let _ = write!(o, "<br>{}", e(&t!("text.suppressed", comment = c.suppressed_by_comment, config = c.suppressed_by_config)));
            }
            let _ = write!(o, "</p>");
            if !c.expired.is_empty() {
                let _ = write!(o, "<p class=\"warn\">{}</p>", e(&t!("text.expired", list = c.expired.join(", "))));
            }
        }

        // findings
        let _ = write!(o, "<h2>{}</h2>", e(&t!("html.findings", n = r.findings.len())));
        if r.findings.is_empty() {
            let _ = write!(o, "<div class=\"card ok\">{}</div>", e(t!("report.no_findings")));
        } else {
            let _ = write!(o, "<div class=\"filters\"><button class=\"on\" data-t=\"all\">{}</button>", e(&t!("html.all", n = r.findings.len())));
            for kind in TYPE_ORDER {
                let n = r.findings.iter().filter(|f| f.kind == kind).count();
                if n > 0 {
                    let _ = write!(o, "<button data-t=\"{kind}\">{} ({n})</button>", e(rules::type_plural(kind)));
                }
            }
            let _ = write!(o, "</div><p class=\"small\">{}</p><div id=\"findings\">", e(t!("html.findings_intro")));
            // one card per rule: the explanation once, then every place. The list is already sorted by severity
            let mut by_rule: Vec<(&str, Vec<&Finding>)> = Vec::new();
            for f in &r.findings {
                match by_rule.iter_mut().find(|(id, _)| *id == f.rule) {
                    Some((_, list)) => list.push(f),
                    None => by_rule.push((f.rule, vec![f])),
                }
            }
            for (_, list) in &by_rule {
                finding_card(&mut o, list, r.rule(list[0].rule));
            }
            let _ = write!(o, "</div>");
            if r.findings.iter().any(|f| f.code.as_ref().is_some_and(|c| c.lines.iter().any(|l| l.contains(MASK)))) {
                let _ = write!(o, "<p class=\"small\">{}</p>", e(&t!("html.masked", mask = MASK)));
            }
        }
    }

    if !r.code_analyzed {
        coverage(&mut o, r);
    }

    // dependencies
    if r.deps_analyzed {
        let direct = r.dependencies.iter().filter(|d| d.direct).count();
        let _ = write!(o, "<h2>{}</h2>", e(&t!("html.deps_title", direct = direct, transitive = r.dependencies.len() - direct)));
        let v = &r.vulnerabilities;
        if v.checked {
            let text = t!("html.vulns_known", total = v.total, deps = v.deps_affected, queried = v.queried);
            let _ = write!(o, "<p class=\"small\">{}</p>", e(&text));
        } else if let Some(reason) = &v.reason {
            let _ = write!(o, "<p class=\"warn\">{}</p>", e(&t!("report.vulns_not_checked", reason = reason)));
        }
        let malicious: Vec<String> = r.dependencies.iter().filter(|d| d.malicious).take(MAX_ISSUES).map(|d| format!("{} {}", d.name, d.version.as_deref().unwrap_or("?"))).collect();
        if !malicious.is_empty() {
            let _ = write!(o, "<p class=\"bad\"><strong>{}</strong></p>", e(&t!("text.malicious", list = malicious.join(", "))));
        }
        if let Some(l) = &r.licenses {
            let _ = write!(o, "<p class=\"small\">{}", e(&t!("text.licenses", known = l.known, unknown = l.unknown)));
            for i in l.denied.iter().take(MAX_ISSUES) {
                let _ = write!(o, "<br><span class=\"bad\">{}</span>", e(&t!("text.license_denied", name = i.name, version = i.version.as_deref().unwrap_or("?"), license = i.license)));
            }
            for i in l.not_allowed.iter().take(MAX_ISSUES) {
                let _ = write!(o, "<br><span class=\"warn\">{}</span>", e(&t!("text.license_not_allowed", name = i.name, version = i.version.as_deref().unwrap_or("?"), license = i.license)));
            }
            let _ = write!(o, "</p>");
        }
        if !r.manifests.is_empty() {
            let _ = write!(o, "<p class=\"small\">{} ", e(t!("html.files_read")));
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
            let _ = write!(o, "<div class=\"card\">{}</div>", e(t!("html.no_deps")));
        } else {
            let mut rows: Vec<_> = r.dependencies.iter().collect();
            rows.sort_by(|a, b| {
                let worst = |d: &crate::report::DepEntry| d.vulns.iter().map(|v| osv::sev_rank(&v.severity)).max().map(|x| x + 1).unwrap_or(0);
                worst(b).cmp(&worst(a)).then_with(|| b.direct.cmp(&a.direct)).then_with(|| a.eco.cmp(b.eco)).then_with(|| a.name.cmp(&b.name))
            });
            let _ = write!(o, "<div class=\"card scroll\"><table><thead><tr>");
            for col in ["col.stack", "col.library", "col.version", "col.use", "col.status", "col.origin"] {
                let _ = write!(o, "<th>{}</th>", e(t!(col)));
            }
            let _ = write!(o, "</tr></thead><tbody>");
            for d in rows {
                let status = if d.local {
                    format!("<span class=\"small\">{}</span>", e(t!("dep.local")))
                } else if d.private {
                    format!("<span class=\"tag\">{}</span> <span class=\"small\">{}</span>", e(t!("html.dep_private")), e(t!("html.dep_private_note")))
                } else if !d.vulns.is_empty() {
                    let mut s = String::new();
                    for v in &d.vulns {
                        let id = v.cve.as_deref().unwrap_or(&v.id);
                        let fix = v.fixed.as_deref().map(|f| e(&t!("vuln.fixed_in", version = f))).unwrap_or_else(|| e(t!("vuln.no_fix")));
                        let _ = write!(
                            s,
                            "<div><span class=\"sev v-{}\">{}</span> <a href=\"{}\" rel=\"noopener noreferrer\">{}</a> · {}<div class=\"small\">{}</div></div>",
                            e(&v.severity),
                            e(osv::sev_label(&v.severity)),
                            e(&v.url),
                            e(id),
                            fix,
                            e(&v.summary)
                        );
                    }
                    s
                } else if d.checked {
                    format!("<span class=\"ok\">{}</span>", e(t!("dep.clean")))
                } else if d.version.is_none() {
                    format!("<span class=\"small\">{}</span>", e(t!("dep.unpinned")))
                } else {
                    format!("<span class=\"small\">{}</span>", e(t!("dep.unchecked")))
                };
                let _ = write!(
                    o,
                    "<tr><td>{}</td><td class=\"mono\">{}{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono small\">{}</td></tr>",
                    eco_label(d.eco),
                    e(&d.name),
                    if d.direct { String::new() } else { format!("<span class=\"tag\">{}</span>", e(t!("html.transitive"))) },
                    e(d.version.as_deref().unwrap_or("?")),
                    d.scope,
                    status,
                    e(&d.manifest)
                );
            }
            let _ = write!(o, "</tbody></table></div>");
        }
    }

    let footer = if r.code_shared {
        t!("html.footer_shared", version = r.scanner.version, os = r.scanner.os, arch = r.scanner.arch)
    } else {
        t!("html.footer", version = r.scanner.version, os = r.scanner.os, arch = r.scanner.arch)
    };
    let _ = writeln!(o, "<footer>{}</footer></main><script>{JS}</script></body></html>", e(&footer));
    o
}
