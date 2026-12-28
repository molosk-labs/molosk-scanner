//! Terminal report, in the output language. Colored when the output is a terminal.

use std::fmt::Write;

use crate::i18n::{self, decimal, t, thousands};
use crate::manifest::eco_label;
use crate::osv;
use crate::report::Report;
use crate::rules::{self, sev_label, TYPE_ORDER};
use crate::util::pad;

/// Maximum number of findings listed per type in the text report.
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
        self.paint(code, &pad(sev_label(sev), 11))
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

/// License and malicious-package lines listed in the text report.
const MAX_ISSUES: usize = 10;

/// The test coverage of the project, when a report of it was read.
fn coverage_line(r: &Report) -> Option<String> {
    let c = r.coverage.as_ref()?;
    let lines = c.line_rate?;
    let branches = c.branch_rate.map(|rate| t!("text.coverage_branches", rate = decimal(rate))).unwrap_or_default();
    let mut line = t!("text.coverage", lines = decimal(lines), covered = thousands(c.lines_covered), total = thousands(c.lines_total), branches = branches, source = c.sources.join(", "));
    let low: Vec<String> = c.least_covered.iter().take(3).map(|f| format!("{} ({}/{})", f.file, f.lines_covered, f.lines_total)).collect();
    if !low.is_empty() {
        line.push_str(&format!("\n  {}", t!("text.coverage_low", list = low.join(", "))));
    }
    Some(line)
}

pub fn render(r: &Report, st: &Style) -> String {
    let mut o = String::new();
    let rule = "─".repeat(72);
    let _ = writeln!(o, "{}", st.bold(&t!("text.header", version = r.scanner.version)));
    let _ = writeln!(o, "{}", st.dim(&rule));
    let _ = writeln!(o, "{}{}", t!("text.project"), st.bold(&r.project.name));
    let _ = writeln!(o, "{}{}", t!("text.folder"), r.root);
    if let Some(b) = &r.project.branch {
        let commit = r.project.commit.as_deref().map(|c| format!(" @ {}", &c[..c.len().min(10)])).unwrap_or_default();
        let _ = writeln!(o, "{}{b}{commit}", t!("text.git"));
    }
    let _ = writeln!(o, "{}{} · {} ms", t!("text.date"), r.scanned_at, thousands(r.duration_ms));

    if r.code_analyzed {
        // ----- ratings -----
        let _ = writeln!(o, "\n{}", st.bold(t!("text.ratings_title")));
        for (id, value) in r.ratings.all() {
            let _ = writeln!(o, "  {} {}", st.rating(value), rules::rating_label(id));
        }

        // ----- metrics -----
        let m = &r.metrics;
        let _ = writeln!(o, "\n{}", st.bold(t!("text.metrics_title")));
        let _ = writeln!(
            o,
            "  {}",
            t!("text.metrics_size", files = thousands(m.files), lines = thousands(m.lines), code_lines = thousands(m.code_lines), functions = thousands(m.functions))
        );
        let _ = writeln!(
            o,
            "  {}",
            t!(
                "text.metrics_quality",
                complexity = thousands(m.complexity),
                per_function = decimal(m.complexity_per_function),
                duplication = decimal(m.duplication),
                debt = thousands(m.debt_minutes),
                ratio = decimal(m.debt_ratio)
            )
        );
        if !m.languages.is_empty() {
            let mut langs: Vec<(&String, &u64)> = m.languages.iter().collect();
            langs.sort_by(|a, b| b.1.cmp(a.1));
            let list: Vec<String> = langs.iter().map(|(k, v)| format!("{k} {}", thousands(**v))).collect();
            let _ = writeln!(o, "  {}", t!("report.languages", list = list.join(" · ")));
        }
        if m.minified + m.binaries + m.skipped > 0 {
            let _ = writeln!(o, "  {}", t!("text.metrics_skipped", minified = m.minified, binaries = m.binaries, skipped = m.skipped));
        }
        if let Some(line) = coverage_line(r) {
            let _ = writeln!(o, "  {line}");
        }
        if !r.capabilities.is_empty() {
            let _ = writeln!(o, "  {}", t!("report.capabilities", list = r.capabilities.join("; ")));
        }
        if !r.install_files.is_empty() {
            let _ = writeln!(o, "  {}", t!("report.install_files", list = r.install_files.join(", ")));
        }

        // ----- findings -----
        let total = r.findings.len();
        let _ = writeln!(o, "\n{}", st.bold(&t!("text.findings_title", n = total)));
        if total == 0 {
            let _ = writeln!(o, "  {}", t!("report.no_findings"));
        }
        for kind in TYPE_ORDER {
            let list: Vec<_> = r.findings.iter().filter(|f| f.kind == kind).collect();
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(o, "\n  {} ({})", st.bold(rules::type_plural(kind)), list.len());
            for f in list.iter().take(MAX_PER_TYPE) {
                let mut tags = String::new();
                if f.install {
                    tags.push_str(&format!(" [{}]", t!("tag.install")));
                }
                if f.test {
                    tags.push_str(&format!(" [{}]", t!("tag.test")));
                }
                if f.is_new == Some(true) {
                    tags.push_str(&format!(" [{}]", t!("tag.new")));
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
                let _ = writeln!(o, "    {}", st.dim(&t!("text.more_findings", n = list.len() - MAX_PER_TYPE)));
            }
        }
        // ----- what the project changed and what is new -----
        if let Some(b) = &r.baseline {
            let _ = writeln!(o, "\n  {}", t!("text.baseline", file = b.file, new = b.new_findings, known = b.known, fixed = b.fixed));
        }
        if let Some(c) = &r.customization {
            let _ = writeln!(o, "\n  {}", st.dim(&t!("text.customization", disabled = c.disabled.len(), enabled = c.enabled.len(), custom = c.custom.len())));
            if c.suppressed_by_comment + c.suppressed_by_config > 0 {
                let _ = writeln!(o, "  {}", st.dim(&t!("text.suppressed", comment = c.suppressed_by_comment, config = c.suppressed_by_config)));
            }
            if !c.expired.is_empty() {
                let _ = writeln!(o, "  {}", st.paint("33", &t!("text.expired", list = c.expired.join(", "))));
            }
        }
    } else {
        let _ = writeln!(o, "\n{}", st.dim(t!("code.not_analyzed")));
        if let Some(line) = coverage_line(r) {
            let _ = writeln!(o, "  {line}");
        }
    }

    // ----- dependencies -----
    if r.deps_analyzed {
        let deps = &r.dependencies;
        let direct = deps.iter().filter(|d| d.direct).count();
        let _ = writeln!(o, "\n{}", st.bold(&t!("text.deps_title", direct = direct, transitive = deps.len() - direct)));
        if r.manifests.is_empty() {
            let _ = writeln!(o, "  {}", t!("text.no_manifests"));
        }
        for m in &r.manifests {
            match (&m.error, &m.lock) {
                (Some(e), _) => {
                    let _ = writeln!(o, "  {} {}: {e}", st.paint("33", "!"), m.path);
                }
                (None, Some(l)) => {
                    let _ = writeln!(o, "  {}", t!("text.manifest_lock", path = m.path, n = m.count, lock = l));
                }
                (None, None) => {
                    let _ = writeln!(o, "  {}", t!("text.manifest", path = m.path, n = m.count));
                }
            }
        }
        let v = &r.vulnerabilities;
        if v.checked {
            let _ = writeln!(o, "  {}", t!("text.vulns_known", total = v.total, deps = v.deps_affected, queried = v.queried));
        } else if let Some(reason) = &v.reason {
            let _ = writeln!(o, "  {}", st.paint("33", &t!("report.vulns_not_checked", reason = reason)));
        }
        let private = deps.iter().filter(|d| d.private).count();
        let unpinned = deps.iter().filter(|d| d.version.is_none() && !d.local).count();
        if private > 0 {
            let _ = writeln!(o, "  {}", t!("text.private_count", n = private));
        }
        if unpinned > 0 {
            let _ = writeln!(o, "  {}", t!("text.unpinned_count", n = unpinned));
        }
        let malicious: Vec<String> = deps.iter().filter(|d| d.malicious).take(MAX_ISSUES).map(|d| format!("{} {}", d.name, d.version.as_deref().unwrap_or("?"))).collect();
        if !malicious.is_empty() {
            let _ = writeln!(o, "  {}", st.paint("1;31", &t!("text.malicious", list = malicious.join(", "))));
        }
        if let Some(l) = &r.licenses {
            let _ = writeln!(o, "  {}", t!("text.licenses", known = l.known, unknown = l.unknown));
            for i in l.denied.iter().take(MAX_ISSUES) {
                let _ = writeln!(o, "    {} {}", st.paint("31", "✗"), t!("text.license_denied", name = i.name, version = i.version.as_deref().unwrap_or("?"), license = i.license));
            }
            for i in l.not_allowed.iter().take(MAX_ISSUES) {
                let _ = writeln!(o, "    {} {}", st.paint("33", "!"), t!("text.license_not_allowed", name = i.name, version = i.version.as_deref().unwrap_or("?"), license = i.license));
            }
            let more = l.denied.len().saturating_sub(MAX_ISSUES) + l.not_allowed.len().saturating_sub(MAX_ISSUES);
            if more > 0 {
                let _ = writeln!(o, "    {}", st.dim(&t!("text.more_findings", n = more)));
            }
        }

        // rows: first the ones with vulnerabilities, then the direct ones
        let mut rows: Vec<_> = deps.iter().filter(|d| d.direct || !d.vulns.is_empty()).collect();
        rows.sort_by(|a, b| {
            let worst = |d: &crate::report::DepEntry| d.vulns.iter().map(|v| osv::sev_rank(&v.severity)).max().map(|x| x + 1).unwrap_or(0);
            worst(b).cmp(&worst(a)).then_with(|| b.direct.cmp(&a.direct)).then_with(|| a.eco.cmp(b.eco)).then_with(|| a.name.cmp(&b.name))
        });
        if !rows.is_empty() {
            let _ = writeln!(o, "\n  {} {} {} {} {}", pad(t!("col.stack"), 10), pad(t!("col.library"), 38), pad(t!("col.version"), 16), pad(t!("col.use"), 5), t!("col.status"));
        }
        for d in rows.iter().take(MAX_DEP_ROWS) {
            let name: String = if d.name.chars().count() > 38 { d.name.chars().take(37).chain(['…']).collect() } else { d.name.clone() };
            let version: String = d.version.clone().unwrap_or_else(|| "?".into()).chars().take(16).collect();
            let status = if d.local {
                st.dim(t!("dep.local"))
            } else if d.private {
                st.paint("35", t!("text.dep_private"))
            } else if !d.vulns.is_empty() {
                let worst = d.vulns.iter().map(|v| v.severity.as_str()).max_by_key(|s| osv::sev_rank(s)).unwrap_or("UNKNOWN");
                t!("text.dep_vulns", n = d.vulns.len(), worst = st.vuln_sev(worst))
            } else if d.checked {
                st.paint("32", t!("dep.clean"))
            } else if d.version.is_none() {
                st.dim(t!("dep.unpinned"))
            } else {
                st.dim(t!("dep.unchecked"))
            };
            let scope = if d.scope == "dev" { "dev" } else { "prod" };
            let trans = if d.direct { "" } else { t!("text.transitive") };
            let _ = writeln!(o, "  {:<10} {:<38} {:<16} {:<5} {}{}", eco_label(d.eco), name, version, scope, status, st.dim(trans));
            for v in d.vulns.iter().take(5) {
                let id = v.cve.as_deref().unwrap_or(&v.id);
                let fix = v.fixed.as_deref().map(|f| t!("vuln.fixed_in", version = f)).unwrap_or_else(|| t!("vuln.no_fix").into());
                let _ = writeln!(o, "  {:<10}   {} {} · {} · {}", "", st.vuln_sev(&v.severity), id, fix, st.dim(&v.summary.chars().take(70).collect::<String>()));
            }
            if d.vulns.len() > 5 {
                let _ = writeln!(o, "  {:<10}   {}", "", st.dim(&t!("text.more", n = d.vulns.len() - 5)));
            }
        }
        if rows.len() > MAX_DEP_ROWS {
            let _ = writeln!(o, "  {}", st.dim(&t!("text.more_deps", n = rows.len() - MAX_DEP_ROWS)));
        }
    }

    // ----- verdict -----
    let _ = writeln!(o, "\n{}", st.bold(t!("text.verdict_title")));
    let _ = writeln!(o, "  {}", r.verdict);
    if let Some(n) = &r.note {
        let _ = writeln!(o, "  {n}");
    }
    if r.vulnerabilities.total > 0 {
        let worst = r.worst_dep_vuln().unwrap_or("UNKNOWN");
        let _ = writeln!(o, "  {}", t!("text.vulns_summary", n = r.vulnerabilities.total, worst = i18n::inline(osv::sev_label(worst))));
    }
    if r.gate.failed {
        let _ = writeln!(o, "  {}", st.paint("1;31", t!("text.gate_failed")));
        for reason in &r.gate.reasons {
            let _ = writeln!(o, "    - {reason}");
        }
    }
    let _ = writeln!(o, "{}", st.dim(&rule));
    let _ = writeln!(o, "{}", st.dim(if r.code_shared { t!("text.footer_shared") } else { t!("text.footer") }));
    o
}

/// Lists the rule catalog (`molosk rules`), whole or the part a filter picked.
pub fn render_rules(st: &Style, list: &[&rules::Rule]) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}", st.bold(&t!("rules.title", n = list.len())));
    for kind in TYPE_ORDER {
        let of_kind: Vec<_> = list.iter().filter(|r| r.def.kind == kind).collect();
        if of_kind.is_empty() {
            continue;
        }
        let _ = writeln!(o, "\n{} ({})", st.bold(rules::type_plural(kind)), of_kind.len());
        let _ = writeln!(o, "{}", st.dim(rules::type_about(kind)));
        for r in of_kind {
            let d = r.def;
            let optional = if r.opt_in { format!(" [{}]", t!("tag.optional")) } else { String::new() };
            let _ = writeln!(o, "  {} {} {} {}", st.bold(d.id), st.sev(d.sev), rules::title(d), st.dim(&format!("[{}]{optional}", rules::group_label(d.group))));
            let _ = writeln!(o, "       {}", st.dim(rules::why(d)));
            let _ = writeln!(o, "       → {}", rules::rule_fix(r));
            let langs = r.langs();
            if !langs.is_empty() && !langs.contains(&"*") {
                let _ = writeln!(o, "       {}", st.dim(&t!("rules.languages", list = langs.join(", "))));
            }
            if !r.tags.is_empty() {
                let _ = writeln!(o, "       {}", st.dim(&t!("rules.standards", list = r.tags.join(", "))));
            }
        }
    }
    let _ = writeln!(o, "\n{}", st.bold(t!("rules.severities")));
    for s in rules::SEVERITIES {
        let _ = writeln!(o, "  {:<9} {} (Qodana: {})", s.id, sev_label(s.id), s.qodana);
    }
    let _ = writeln!(o, "\n{}", st.bold(t!("rules.ratings")));
    for r in rules::RATINGS {
        let _ = writeln!(o, "  {} {}", pad(rules::rating_label(r.id), 17), rules::rating_about(r.id));
    }
    o
}

/// Lists the languages and file types the scanner reads (`molosk rules --languages`).
pub fn render_languages(st: &Style) -> String {
    let mut o = String::new();
    let counts = crate::lang::rule_counts();
    let _ = writeln!(o, "{}", st.bold(&t!("rules.languages_title", n = counts.len())));
    for (lang, n) in counts {
        let _ = writeln!(o, "  {} {} {}", pad(lang.name, 16), pad(lang.id, 9), st.dim(&t!("rules.count", n = n)));
    }
    o
}
