//! Molosk banners: SVG images with the aggregate numbers of a scan,
//! for the project README, and the Markdown summary for the pipeline.
//!
//! Everything is built on the machine, from the `molosk.report/1` report. The
//! banners carry only counts, ratings, the project name, the date and the
//! scanner version: no code snippet, file name or library name.
//!
//! The SVGs are self-contained: no external font, no script, no external CSS and
//! no `foreignObject`, so they render as `<img>` on GitHub and Azure Repos.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::i18n::{self, t};
use crate::rules;
use crate::util::html_escape as esc;

/// Default banner folder, inside the project.
pub const DEFAULT_DIR: &str = ".molosk/banners";

/// Banner models. The names are stable: they are part of the command line
/// and of the file names (`molosk-<model>.svg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    Hero,
    Summary,
    Grade,
    Ratings,
    Vulns,
    Libs,
    Code,
}

pub const MODELS: [Model; 7] = [Model::Hero, Model::Summary, Model::Grade, Model::Ratings, Model::Vulns, Model::Libs, Model::Code];

impl Model {
    pub fn name(self) -> &'static str {
        match self {
            Model::Hero => "hero",
            Model::Summary => "summary",
            Model::Grade => "grade",
            Model::Ratings => "ratings",
            Model::Vulns => "vulns",
            Model::Libs => "libs",
            Model::Code => "code",
        }
    }

    pub fn parse(name: &str) -> Option<Model> {
        MODELS.iter().copied().find(|m| m.name() == name.trim().to_ascii_lowercase())
    }

    /// One line about the model, for `molosk banner --list`.
    pub fn about(self) -> &'static str {
        match self {
            Model::Hero => t!("banner.about.hero"),
            Model::Summary => t!("banner.about.summary"),
            Model::Grade => t!("banner.about.grade"),
            Model::Ratings => t!("banner.about.ratings"),
            Model::Vulns => t!("banner.about.vulns"),
            Model::Libs => t!("banner.about.libs"),
            Model::Code => t!("banner.about.code"),
        }
    }

    /// Alternative text of the image in the README.
    pub fn alt(self) -> &'static str {
        match self {
            Model::Hero => t!("banner.alt.hero"),
            Model::Summary => t!("banner.alt.summary"),
            Model::Grade => t!("banner.alt.grade"),
            Model::Ratings => t!("banner.alt.ratings"),
            Model::Vulns => t!("banner.alt.vulns"),
            Model::Libs => t!("banner.alt.libs"),
            Model::Code => t!("banner.alt.code"),
        }
    }

    /// README row the model goes into: 0 = wide, 1 = badge, 2 = card.
    pub fn row(self) -> u8 {
        match self {
            Model::Hero | Model::Summary => 0,
            Model::Grade | Model::Ratings | Model::Vulns => 1,
            Model::Libs | Model::Code => 2,
        }
    }
}

/// Parses a list of models: `summary,vulns`, `all`. No repeats, in canonical order.
pub fn parse_models(values: &[String]) -> Result<Vec<Model>, String> {
    let mut picked = Vec::new();
    for raw in values.iter().flat_map(|v| v.split(',')) {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("all") {
            return Ok(MODELS.to_vec());
        }
        match Model::parse(name) {
            Some(m) => picked.push(m),
            None => return Err(t!("banner.err.model", value = name, models = model_names())),
        }
    }
    if picked.is_empty() {
        return Err(t!("banner.err.none", models = model_names()));
    }
    Ok(MODELS.iter().copied().filter(|m| picked.contains(m)).collect())
}

pub fn model_names() -> String {
    MODELS.iter().map(|m| m.name()).collect::<Vec<_>>().join(", ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Dark,
    Light,
    Both,
}

impl Theme {
    pub fn parse(v: &str) -> Result<Theme, String> {
        match v.trim().to_ascii_lowercase().as_str() {
            "dark" => Ok(Theme::Dark),
            "light" => Ok(Theme::Light),
            "both" => Ok(Theme::Both),
            other => Err(t!("banner.err.theme", value = other)),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
            Theme::Both => "both",
        }
    }
}

/// File name of a model. The dark theme is the default and has no suffix.
pub fn file_name(model: Model, light: bool) -> String {
    format!("molosk-{}{}.svg", model.name(), if light { "-light" } else { "" })
}

// ---------- data ----------

/// The numbers the banners show, taken from the `molosk.report/1` report.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Data {
    pub project: String,
    pub version: String,
    /// `YYYY-MM-DD` (UTC). Empty when the date was left out.
    pub date: String,
    pub code_analyzed: bool,
    pub deps_analyzed: bool,
    /// Suspicion, security, reliability and maintainability.
    pub ratings: [char; 4],
    /// Code findings by severity: blocker, critical, major, minor, info.
    pub severities: [u64; 5],
    /// Code findings by type: suspeita, vuln, hotspot, bug, smell.
    pub types: [u64; 5],
    pub code_lines: u64,
    pub duplication: f64,
    pub libs: u64,
    pub libs_direct: u64,
    pub libs_private: u64,
    /// Libraries looked up on OSV.
    pub libs_checked: u64,
    /// Libraries with at least one known vulnerability.
    pub libs_affected: u64,
    pub vulns_checked: bool,
    pub vulns: u64,
    /// Vulnerabilities by severity: CRITICAL, HIGH, MODERATE, LOW.
    pub vuln_severities: [u64; 4],
    /// Why the quality gate failed. Empty: it passed, or none is set.
    pub gate_reasons: Vec<String>,
    pub gate_failed: bool,
    /// With a baseline: findings that are new, already known and no longer found.
    pub baseline: Option<(u64, u64, u64)>,
    /// Line coverage in percent, when a coverage report was read.
    pub coverage: Option<f64>,
    /// Branch coverage in percent, when the report counts branches.
    pub branch_coverage: Option<f64>,
}

pub const RATING_IDS: [&str; 4] = ["suspicion", "security", "reliability", "maintainability"];
const VULN_SEVS: [&str; 4] = ["CRITICAL", "HIGH", "MODERATE", "LOW"];

impl Data {
    /// Reads a `molosk.report/1` report. Whatever is missing counts as zero.
    pub fn from_report(report: &Value, with_date: bool) -> Result<Data, String> {
        if report["schema"].as_str() != Some(crate::report::REPORT_SCHEMA) {
            return Err(t!("banner.err.schema", schema = crate::report::REPORT_SCHEMA));
        }
        let n = |v: &Value| v.as_u64().unwrap_or(0);
        let grade = |id: &str| report["ratings"][id].as_str().and_then(|s| s.chars().next()).filter(|c| ('A'..='E').contains(c)).unwrap_or('A');
        let deps = report["dependencies"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let count = |f: &dyn Fn(&Value) -> bool| deps.iter().filter(|d| f(d)).count() as u64;
        let mut d = Data {
            // the report may have been written by anything: the name is cleaned again here
            project: crate::util::clean_name(report["project"]["name"].as_str().unwrap_or("")),
            version: report["scanner"]["version"].as_str().unwrap_or("").to_string(),
            date: if with_date { report["scannedAt"].as_str().unwrap_or("").chars().take(10).collect() } else { String::new() },
            code_analyzed: report["codeAnalyzed"].as_bool().unwrap_or(true),
            deps_analyzed: report["depsAnalyzed"].as_bool().unwrap_or(true),
            ratings: [grade("suspicion"), grade("security"), grade("reliability"), grade("maintainability")],
            code_lines: n(&report["metrics"]["codeLines"]),
            duplication: report["metrics"]["duplication"].as_f64().unwrap_or(0.0),
            libs: deps.len() as u64,
            libs_direct: count(&|x| x["direct"].as_bool().unwrap_or(false)),
            libs_private: count(&|x| x["private"].as_bool().unwrap_or(false)),
            libs_checked: count(&|x| x["checked"].as_bool().unwrap_or(false)),
            libs_affected: count(&|x| x["vulns"].as_array().is_some_and(|v| !v.is_empty())),
            vulns_checked: report["vulnerabilities"]["checked"].as_bool().unwrap_or(false),
            vulns: n(&report["vulnerabilities"]["total"]),
            ..Data::default()
        };
        for (i, sev) in rules::SEV_ORDER.iter().enumerate() {
            d.severities[i] = n(&report["counts"]["bySeverity"][*sev]);
        }
        for (i, kind) in rules::TYPE_ORDER.iter().enumerate() {
            d.types[i] = n(&report["counts"]["byType"][*kind]);
        }
        for (i, sev) in VULN_SEVS.iter().enumerate() {
            d.vuln_severities[i] = n(&report["vulnerabilities"]["bySeverity"][*sev]);
        }
        d.gate_failed = report["gate"]["failed"].as_bool().unwrap_or(false);
        // the report may have been written by anything: the reasons are shown as plain text
        d.gate_reasons = report["gate"]["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str).take(20).map(|r| crate::util::md_text(&r.chars().take(300).collect::<String>())).filter(|r| !r.is_empty()).collect();
        let base = &report["baseline"];
        if base.is_object() {
            d.baseline = Some((n(&base["newFindings"]), n(&base["known"]), n(&base["fixed"])));
        }
        let rate = |key: &str| report["coverage"][key].as_f64().filter(|r| (0.0..=100.0).contains(r));
        d.coverage = rate("lineRate");
        d.branch_coverage = rate("branchRate");
        Ok(d)
    }

    /// The worst of the four ratings.
    pub fn worst(&self) -> char {
        self.ratings.iter().copied().max().unwrap_or('A')
    }

    pub fn findings(&self) -> u64 {
        self.severities.iter().sum()
    }

    /// Findings that affect each rating: suspeita, vuln, bug and smell.
    fn rating_count(&self, i: usize) -> u64 {
        [self.types[0], self.types[1], self.types[3], self.types[4]][i]
    }
}

// ---------- colors ----------

struct Pal {
    bg0: &'static str,
    bg1: &'static str,
    panel: &'static str,
    line: &'static str,
    text: &'static str,
    text2: &'static str,
    muted: &'static str,
    accent: &'static str,
    /// Text over the rating and severity colors.
    ink: &'static str,
    track: &'static str,
    dog1: &'static str,
    dog2: &'static str,
    dog4: &'static str,
    dog_line: &'static str,
    /// A, B, C, D, E.
    grades: [&'static str; 5],
    gray: &'static str,
    glow: &'static str,
}

const DARK: Pal = Pal {
    bg0: "#0d1526",
    bg1: "#060a14",
    panel: "#111c33",
    line: "#243352",
    text: "#e8eefc",
    text2: "#c9d4ec",
    muted: "#93a2c0",
    accent: "#5ed6ff",
    ink: "#081226",
    track: "#1a2742",
    dog1: "#5ed6ff",
    dog2: "#2b8fc4",
    dog4: "#eaf7ff",
    dog_line: "#081226",
    grades: ["#3ddc97", "#a3e05a", "#ffb547", "#ff8a4c", "#ff4d6a"],
    gray: "#5b6b8c",
    glow: "#5ed6ff",
};

const LIGHT: Pal = Pal {
    bg0: "#ffffff",
    bg1: "#eef3fb",
    panel: "#ffffff",
    line: "#cfd9ea",
    text: "#152033",
    text2: "#33425c",
    muted: "#5b6b85",
    accent: "#0b6bcb",
    ink: "#ffffff",
    track: "#e1e8f3",
    dog1: "#3b82f6",
    dog2: "#1d4ed8",
    dog4: "#ffffff",
    dog_line: "#0f172a",
    grades: ["#12996a", "#5c9a1c", "#c97a00", "#d9601a", "#d92d4f"],
    gray: "#9aa8be",
    glow: "#3b82f6",
};

impl Pal {
    fn grade(&self, g: char) -> &'static str {
        self.grades[(g as usize).saturating_sub('A' as usize).min(4)]
    }
    /// Colors of the vulnerability severities: critical, high, moderate, low.
    fn vuln(&self, i: usize) -> &'static str {
        [self.grades[4], self.grades[3], self.grades[2], self.accent][i.min(3)]
    }
    /// Colors of the finding severities: blocker, critical, major, minor, info.
    fn sev(&self, i: usize) -> &'static str {
        [self.grades[4], self.grades[3], self.grades[2], self.accent, self.gray][i.min(4)]
    }
}

// ---------- drawing pieces ----------

const FONT: &str = "'Segoe UI','Helvetica Neue',Helvetica,Arial,'PingFang SC','Microsoft YaHei','Noto Sans CJK SC','Noto Sans SC',sans-serif";

/// Approximate width of a text, in pixels. There is no way to measure the font of
/// whoever views the image: the estimate is generous, so the text fits in any of them.
fn text_width(s: &str, size: f64, bold: bool) -> f64 {
    let units: f64 = s
        .chars()
        .map(|c| match c {
            'i' | 'l' | 'j' | '.' | ',' | ':' | ';' | '\'' | '|' | '!' | 'í' | 'I' => 0.28,
            ' ' | 't' | 'f' | 'r' | '(' | ')' | '-' | '·' | '/' => 0.36,
            'm' | 'w' | 'M' | 'W' | '%' | '@' => 0.9,
            '0'..='9' => 0.58,
            c if c.is_uppercase() => 0.7,
            // Chinese characters are as wide as the font size
            c if crate::util::char_width(c) == 2 => 1.0,
            _ => 0.56,
        })
        .sum();
    units * size * if bold { 1.06 } else { 1.0 }
}

/// Truncates a long text, with an ellipsis.
fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn num(v: f64) -> String {
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-0" { "0".into() } else { s.into() }
}

struct Svg {
    out: String,
}

impl Svg {
    fn new(p: &Pal, w: f64, h: f64, label: &str) -> Svg {
        let mut out = String::with_capacity(8 * 1024);
        let _ = write!(
            out,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{label}" font-family="{FONT}"><title>{label}</title><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{b0}"/><stop offset="1" stop-color="{b1}"/></linearGradient><radialGradient id="glow" cx="0.5" cy="0.5" r="0.5"><stop offset="0" stop-color="{glow}" stop-opacity="0.34"/><stop offset="1" stop-color="{glow}" stop-opacity="0"/></radialGradient></defs>"#,
            w = num(w),
            h = num(h),
            label = esc(label),
            b0 = p.bg0,
            b1 = p.bg1,
            glow = p.glow,
        );
        Svg { out }
    }

    fn finish(mut self) -> String {
        self.out.push_str("</svg>\n");
        self.out
    }

    fn frame(&mut self, p: &Pal, w: f64, h: f64, r: f64) {
        let _ = write!(self.out, r#"<rect x="0.5" y="0.5" width="{}" height="{}" rx="{}" fill="url(#bg)" stroke="{}"/>"#, num(w - 1.0), num(h - 1.0), num(r), p.line);
    }

    #[allow(clippy::too_many_arguments)]
    fn rect(&mut self, x: f64, y: f64, w: f64, h: f64, r: f64, fill: &str, stroke: Option<&str>) {
        let _ = write!(self.out, r#"<rect x="{}" y="{}" width="{}" height="{}" rx="{}" fill="{}""#, num(x), num(y), num(w.max(0.0)), num(h), num(r), fill);
        if let Some(s) = stroke {
            let _ = write!(self.out, r#" stroke="{s}""#);
        }
        self.out.push_str("/>");
    }

    #[allow(clippy::too_many_arguments)]
    fn text(&mut self, x: f64, y: f64, size: f64, weight: u16, fill: &str, anchor: &str, s: &str) {
        let _ = write!(self.out, r#"<text x="{}" y="{}" font-size="{}" font-weight="{}" fill="{}""#, num(x), num(y), num(size), weight, fill);
        if anchor != "start" {
            let _ = write!(self.out, r#" text-anchor="{anchor}""#);
        }
        let _ = write!(self.out, ">{}</text>", esc(s));
    }

    /// Uppercase text with letter spacing: the small section titles.
    fn label(&mut self, x: f64, y: f64, size: f64, fill: &str, s: &str) {
        let _ = write!(self.out, r#"<text x="{}" y="{}" font-size="{}" font-weight="700" letter-spacing="1.2" fill="{}">{}</text>"#, num(x), num(y), num(size), fill, esc(&s.to_uppercase()));
    }

    fn circle(&mut self, cx: f64, cy: f64, r: f64, fill: &str) {
        let _ = write!(self.out, r#"<circle cx="{}" cy="{}" r="{}" fill="{}"/>"#, num(cx), num(cy), num(r), fill);
    }

    /// Colored square with the rating (A to E).
    fn grade_chip(&mut self, p: &Pal, x: f64, y: f64, size: f64, g: char) {
        self.rect(x, y, size, size, size * 0.26, p.grade(g), None);
        self.text(x + size / 2.0, y + size * 0.72, size * 0.62, 800, p.ink, "middle", &g.to_string());
    }

    /// The brand's geometric watchdog: fierce, facing forward, no tongue.
    fn dog(&mut self, p: &Pal, x: f64, y: f64, size: f64) {
        let _ = write!(
            self.out,
            r##"<g transform="translate({x} {y}) scale({s})" stroke="{l}" stroke-width="5" stroke-linejoin="round" stroke-linecap="round"><path d="M60 72 L42 16 L90 52 Z" fill="{d2}"/><path d="M60 60 L50 30 L76 50 Z" fill="{d4}" stroke="none"/><path d="M140 72 L158 16 L110 52 Z" fill="{d1}"/><path d="M140 60 L150 30 L124 50 Z" fill="{d4}" stroke="none"/><path d="M72 150 L100 166 L128 150 L130 164 L100 184 L70 164 Z" fill="{d2}"/><path d="M100 44 L142 58 L154 104 L132 148 L100 166 L68 148 L46 104 L58 58 Z" fill="{d1}"/><path d="M100 44 L58 58 L46 104 L68 148 L100 166 Z" fill="{d2}" stroke="none"/><path d="M100 46 L112 76 L100 100 L88 76 Z" fill="{d4}" stroke="none"/><path d="M100 96 L130 120 L124 146 L100 160 L76 146 L70 120 Z" fill="{d4}" stroke-width="4"/><path d="M86 116 L114 116 L100 132 Z" fill="{l}" stroke-width="3"/><path d="M100 132 V142 M84 150 L100 142 L116 150" fill="none" stroke-width="4"/><path d="M62 93 L93 101 L88 111 L67 109 Z" fill="#fff" stroke-width="4"/><circle cx="79" cy="104" r="5" fill="{l}" stroke="none"/><path d="M138 93 L107 101 L112 111 L133 109 Z" fill="#fff" stroke-width="4"/><circle cx="121" cy="104" r="5" fill="{l}" stroke="none"/><path d="M54 78 L96 97" fill="none" stroke-width="9"/><path d="M146 78 L104 97" fill="none" stroke-width="9"/><path d="M100 170 L107 174 V180 L100 185 L93 180 V174 Z" fill="{d4}" stroke-width="3"/><path d="M100 44 L142 58 L154 104 L132 148 L100 166 L68 148 L46 104 L58 58 Z" fill="none"/></g>"##,
            x = num(x),
            y = num(y),
            s = num(size / 200.0),
            l = p.dog_line,
            d1 = p.dog1,
            d2 = p.dog2,
            d4 = p.dog4,
        );
    }

    /// Bar split into proportional parts. With no total, only the track remains.
    fn stacked(&mut self, p: &Pal, x: f64, y: f64, w: f64, h: f64, parts: &[(u64, &str)]) {
        self.rect(x, y, w, h, h / 2.0, p.track, None);
        let total: u64 = parts.iter().map(|(n, _)| n).sum();
        if total == 0 {
            return;
        }
        // each part present gets at least a few pixels, so it does not vanish
        let min = 6.0_f64.min(w / parts.len() as f64);
        let present = parts.iter().filter(|(n, _)| *n > 0).count() as f64;
        let free = w - min * present;
        let id = format!("clip{}", self.out.len());
        let _ = write!(self.out, r#"<clipPath id="{id}"><rect x="{}" y="{}" width="{}" height="{}" rx="{}"/></clipPath><g clip-path="url(#{id})">"#, num(x), num(y), num(w), num(h), num(h / 2.0));
        let mut at = x;
        for (n, color) in parts.iter().filter(|(n, _)| *n > 0) {
            let part = min + free * (*n as f64 / total as f64);
            let _ = write!(self.out, r#"<rect x="{}" y="{}" width="{}" height="{}" fill="{}"/>"#, num(at), num(y), num(part + 0.5), num(h), color);
            at += part;
        }
        self.out.push_str("</g>");
    }
}

fn title_for(model: Model, d: &Data) -> String {
    format!("{} · {}", model.alt(), d.project)
}

// ---------- badges ----------

enum Piece {
    Text(String, &'static str, u16),
    Chip(char),
    Dot(&'static str),
    Gap(f64),
}

const BADGE_H: f64 = 34.0;

/// Compact badge: the brand on the left (dog + "Molosk") and the pieces on the right.
fn badge(p: &Pal, title: &str, pieces: &[Piece]) -> String {
    let brand_w = 10.0 + 24.0 + 6.0 + text_width("Molosk", 13.0, true) + 12.0;
    let piece_w = |piece: &Piece| match piece {
        Piece::Text(s, _, w) => text_width(s, 12.5, *w >= 600),
        Piece::Chip(_) => 22.0,
        Piece::Dot(_) => 9.0,
        Piece::Gap(w) => *w,
    };
    let body_w: f64 = pieces.iter().map(piece_w).sum::<f64>() + 24.0;
    let w = (brand_w + body_w).ceil();
    let mut s = Svg::new(p, w, BADGE_H, title);
    s.frame(p, w, BADGE_H, 9.0);
    // brand strip, with the left corners rounded
    let _ = write!(s.out, r#"<path d="M9.5 1 H{bw} V{bh} H9.5 A8.5 8.5 0 0 1 1 {by} V9.5 A8.5 8.5 0 0 1 9.5 1 Z" fill="{fill}"/><path d="M{bw} 1 V{bh}" stroke="{line}"/>"#, bw = num(brand_w), bh = num(BADGE_H - 1.0), by = num(BADGE_H - 9.5), fill = p.panel, line = p.line);
    s.dog(p, 9.0, 5.0, 24.0);
    s.text(40.0, 22.0, 13.0, 700, p.text, "start", "Molosk");
    let mut x = brand_w + 12.0;
    for piece in pieces {
        match piece {
            Piece::Text(text, color, weight) => s.text(x, 21.5, 12.5, *weight, color, "start", text),
            Piece::Chip(g) => s.grade_chip(p, x, 6.0, 22.0, *g),
            Piece::Dot(color) => s.circle(x + 4.5, 17.0, 4.5, color),
            Piece::Gap(_) => {}
        }
        x += piece_w(piece);
    }
    s.finish()
}

fn grade_badge(p: &Pal, d: &Data) -> String {
    let g = d.worst();
    badge(
        p,
        &title_for(Model::Grade, d),
        &[Piece::Text(t!("banner.grade.label").to_string(), p.text2, 400), Piece::Gap(9.0), Piece::Chip(g), Piece::Gap(9.0), Piece::Text(t!(grade_word(g)).to_string(), p.grade(g), 700)],
    )
}

fn grade_word(g: char) -> &'static str {
    match g {
        'A' => "banner.grade.a",
        'B' => "banner.grade.b",
        'C' => "banner.grade.c",
        'D' => "banner.grade.d",
        _ => "banner.grade.e",
    }
}

fn ratings_badge(p: &Pal, d: &Data) -> String {
    let mut pieces = Vec::new();
    for (i, id) in RATING_IDS.iter().enumerate() {
        if i > 0 {
            pieces.push(Piece::Gap(14.0));
        }
        pieces.push(Piece::Text(rules::rating_label(id).to_string(), p.text2, 400));
        pieces.push(Piece::Gap(7.0));
        pieces.push(Piece::Chip(d.ratings[i]));
    }
    badge(p, &title_for(Model::Ratings, d), &pieces)
}

/// Vulnerability severity label, singular when the count is 1.
fn vuln_label(i: usize, n: u64) -> &'static str {
    let key = ["banner.vuln.critical", "banner.vuln.high", "banner.vuln.moderate", "banner.vuln.low"][i.min(3)];
    if n == 1 {
        t!(&format!("{key}.one"))
    } else {
        t!(key)
    }
}

fn vulns_badge(p: &Pal, d: &Data) -> String {
    let mut pieces = vec![Piece::Text(t!("banner.vulns.label").to_string(), p.text2, 400), Piece::Gap(12.0)];
    if !d.vulns_checked {
        pieces.push(Piece::Dot(p.gray));
        pieces.push(Piece::Gap(6.0));
        pieces.push(Piece::Text(t!("banner.vulns.unchecked").to_string(), p.muted, 600));
    } else if d.vulns == 0 {
        pieces.push(Piece::Dot(p.grades[0]));
        pieces.push(Piece::Gap(6.0));
        pieces.push(Piece::Text(t!("banner.vulns.none").to_string(), p.grades[0], 700));
    } else {
        for (i, &n) in d.vuln_severities.iter().enumerate() {
            if i > 0 {
                pieces.push(Piece::Gap(12.0));
            }
            pieces.push(Piece::Dot(if n > 0 { p.vuln(i) } else { p.gray }));
            pieces.push(Piece::Gap(5.0));
            pieces.push(Piece::Text(i18n::thousands(n), if n > 0 { p.text } else { p.muted }, 700));
            pieces.push(Piece::Gap(4.0));
            pieces.push(Piece::Text(vuln_label(i, n).to_string(), p.muted, 400));
        }
    }
    badge(p, &title_for(Model::Vulns, d), &pieces)
}

// ---------- cards ----------

/// Footer of the wide cards: scan date and scanner version.
fn stamp(d: &Data) -> String {
    let version = t!("banner.version", version = d.version);
    if d.date.is_empty() {
        version
    } else {
        format!("{} · {}", i18n::date(&d.date), version)
    }
}

fn count_text(key_one: &str, key_other: &str, n: u64) -> String {
    i18n::fmt(if n == 1 { key_one } else { key_other }, &[("n", &i18n::thousands(n) as &dyn std::fmt::Display)])
}

/// Circuit traces, very faint, in the corner of the card.
fn circuits(s: &mut Svg, p: &Pal, x: f64, y: f64, scale: f64) {
    let _ = write!(
        s.out,
        r#"<g transform="translate({} {}) scale({})" fill="none" stroke="{}" stroke-opacity="0.16" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M0 20 H60 L80 40 H150"/><path d="M30 70 H90 L110 50 H190"/><path d="M0 110 H50 L70 90 H130 L150 110 H200"/><path d="M60 150 H120 L140 130 H190"/><circle cx="150" cy="40" r="3.5"/><circle cx="190" cy="50" r="3.5"/><circle cx="200" cy="110" r="3.5"/><circle cx="190" cy="130" r="3.5"/><circle cx="30" cy="70" r="3.5"/><circle cx="60" cy="150" r="3.5"/></g>"#,
        num(x),
        num(y),
        num(scale),
        p.accent
    );
}

fn summary_card(p: &Pal, d: &Data) -> String {
    let (w, h) = (880.0, 270.0);
    let mut s = Svg::new(p, w, h, &title_for(Model::Summary, d));
    s.frame(p, w, h, 18.0);
    circuits(&mut s, p, 742.0, 50.0, 0.52);
    s.circle(60.0, 54.0, 70.0, "url(#glow)");
    s.dog(p, 26.0, 20.0, 68.0);
    s.label(108.0, 40.0, 11.0, p.accent, t!("banner.summary.eyebrow"));
    s.text(108.0, 68.0, 24.0, 700, p.text, "start", &clip(&d.project, 38));
    s.text(w - 28.0, 44.0, 12.5, 400, p.muted, "end", &stamp(d));

    // the four ratings
    let (tile_w, gap, top) = (197.0, 12.0, 100.0);
    for (i, id) in RATING_IDS.iter().enumerate() {
        let x = 28.0 + i as f64 * (tile_w + gap);
        s.rect(x, top, tile_w, 72.0, 13.0, p.panel, Some(p.line));
        if d.code_analyzed {
            s.grade_chip(p, x + 12.0, top + 12.0, 48.0, d.ratings[i]);
        } else {
            s.rect(x + 12.0, top + 12.0, 48.0, 48.0, 12.5, p.track, None);
            s.text(x + 36.0, top + 44.0, 24.0, 700, p.muted, "middle", "–");
        }
        s.text(x + 72.0, top + 32.0, 13.5, 700, p.text, "start", rules::rating_label(id));
        let sub = if d.code_analyzed { count_text("banner.findings.one", "banner.findings.other", d.rating_count(i)) } else { t!("banner.code.skipped").to_string() };
        s.text(x + 72.0, top + 52.0, 12.0, 400, p.muted, "start", &sub);
    }

    // bottom row: vulnerabilities, libraries, code
    let base = 198.0;
    let _ = write!(s.out, r#"<path d="M398 {a} V{b} M632 {a} V{b}" stroke="{}"/>"#, p.line, a = num(base), b = num(base + 50.0));
    s.label(28.0, base + 8.0, 10.5, p.muted, t!("banner.vulns.label"));
    if !d.deps_analyzed || !d.vulns_checked {
        s.text(28.0, base + 42.0, 26.0, 700, p.muted, "start", "–");
        s.text(52.0, base + 40.0, 12.5, 400, p.muted, "start", t!("banner.vulns.unchecked"));
    } else {
        let total = i18n::thousands(d.vulns);
        s.text(28.0, base + 42.0, 28.0, 800, if d.vulns > 0 { p.grades[4] } else { p.grades[0] }, "start", &total);
        let mut x = 28.0 + text_width(&total, 28.0, true) + 14.0;
        if d.vulns == 0 {
            s.text(x, base + 40.0, 12.5, 400, p.text2, "start", t!("banner.vulns.none"));
        } else {
            for (i, &count) in d.vuln_severities.iter().enumerate() {
                let n = i18n::thousands(count);
                s.circle(x + 4.5, base + 35.5, 4.5, if count > 0 { p.vuln(i) } else { p.gray });
                s.text(x + 13.0, base + 40.0, 12.5, 700, p.text, "start", &n);
                let after = x + 13.0 + text_width(&n, 12.5, true) + 4.0;
                let label = vuln_label(i, count);
                s.text(after, base + 40.0, 12.0, 400, p.muted, "start", label);
                x = after + text_width(label, 12.0, false) + 11.0;
            }
        }
    }
    s.label(420.0, base + 8.0, 10.5, p.muted, t!("banner.libs.title"));
    if d.deps_analyzed {
        let total = i18n::thousands(d.libs);
        s.text(420.0, base + 42.0, 28.0, 800, p.text, "start", &total);
        s.text(420.0 + text_width(&total, 28.0, true) + 12.0, base + 40.0, 12.5, 400, p.text2, "start", &t!("banner.libs.split", direct = i18n::thousands(d.libs_direct), transitive = i18n::thousands(d.libs - d.libs_direct.min(d.libs))));
    } else {
        s.text(420.0, base + 42.0, 26.0, 700, p.muted, "start", "–");
        s.text(444.0, base + 40.0, 12.5, 400, p.muted, "start", t!("banner.libs.skipped"));
    }
    s.label(654.0, base + 8.0, 10.5, p.muted, t!("banner.code.title"));
    if d.code_analyzed {
        let total = i18n::thousands(d.findings());
        s.text(654.0, base + 42.0, 28.0, 800, p.text, "start", &total);
        s.text(654.0 + text_width(&total, 28.0, true) + 12.0, base + 40.0, 12.5, 400, p.text2, "start", &t!("banner.code.inlines", lines = i18n::thousands(d.code_lines)));
    } else {
        s.text(654.0, base + 42.0, 26.0, 700, p.muted, "start", "–");
        s.text(678.0, base + 40.0, 12.5, 400, p.muted, "start", t!("banner.code.skipped"));
    }
    s.finish()
}

const CARD_W: f64 = 432.0;
const CARD_H: f64 = 244.0;

fn card_head(s: &mut Svg, p: &Pal, d: &Data, title: &str) {
    s.frame(p, CARD_W, CARD_H, 16.0);
    circuits(s, p, 300.0, -6.0, 0.62);
    s.dog(p, 20.0, 16.0, 34.0);
    s.text(62.0, 32.0, 15.5, 700, p.text, "start", title);
    s.text(62.0, 49.0, 11.5, 400, p.muted, "start", &clip(&d.project, 44));
}

/// Legend column: dot, number and label.
fn legend(s: &mut Svg, p: &Pal, x: f64, y: f64, color: &str, n: u64, label: &str) {
    s.circle(x + 5.0, y - 5.0, 5.0, color);
    s.text(x + 16.0, y, 15.0, 700, p.text, "start", &i18n::thousands(n));
    s.text(x, y + 18.0, 11.0, 400, p.muted, "start", label);
}

fn libs_card(p: &Pal, d: &Data) -> String {
    let mut s = Svg::new(p, CARD_W, CARD_H, &title_for(Model::Libs, d));
    card_head(&mut s, p, d, t!("banner.libs.title"));
    if !d.deps_analyzed {
        s.text(24.0, 130.0, 14.0, 400, p.muted, "start", t!("banner.libs.skipped"));
        return s.finish();
    }
    let total = i18n::thousands(d.libs);
    s.text(24.0, 110.0, 40.0, 800, p.text, "start", &total);
    s.text(24.0 + text_width(&total, 40.0, true) + 12.0, 108.0, 13.0, 400, p.text2, "start", t!("banner.libs.total"));
    let clean = d.libs_checked.saturating_sub(d.libs_affected);
    let unchecked = d.libs.saturating_sub(d.libs_checked);
    s.stacked(p, 24.0, 128.0, CARD_W - 48.0, 12.0, &[(d.libs_affected, p.grades[4]), (clean, p.grades[0]), (unchecked, p.gray)]);
    legend(&mut s, p, 24.0, 170.0, p.grades[4], d.libs_affected, t!("banner.libs.affected"));
    legend(&mut s, p, 158.0, 170.0, p.grades[0], clean, t!("banner.libs.clean"));
    legend(&mut s, p, 292.0, 170.0, p.gray, unchecked, t!("banner.libs.unchecked"));
    let _ = write!(s.out, r#"<path d="M24 202 H{}" stroke="{}"/>"#, num(CARD_W - 24.0), p.line);
    let mut foot = t!("banner.libs.split", direct = i18n::thousands(d.libs_direct), transitive = i18n::thousands(d.libs - d.libs_direct.min(d.libs)));
    if d.libs_private > 0 {
        let _ = write!(foot, " · {}", count_text("banner.libs.private.one", "banner.libs.private.other", d.libs_private));
    }
    s.text(24.0, 224.0, 12.0, 400, p.muted, "start", &foot);
    s.finish()
}

fn code_card(p: &Pal, d: &Data) -> String {
    let mut s = Svg::new(p, CARD_W, CARD_H, &title_for(Model::Code, d));
    card_head(&mut s, p, d, t!("banner.code.title"));
    if !d.code_analyzed {
        s.text(24.0, 130.0, 14.0, 400, p.muted, "start", t!("banner.code.skipped"));
        return s.finish();
    }
    let total = i18n::thousands(d.findings());
    s.text(24.0, 110.0, 40.0, 800, p.text, "start", &total);
    // the full text, or only the word "findings" when a long number leaves no room before the ratings
    let label_x = 24.0 + text_width(&total, 40.0, true) + 12.0;
    let label = if d.findings() == 1 { t!("banner.code.finding") } else { t!("banner.code.findings") };
    let label = if label_x + text_width(label, 13.0, false) > 226.0 { i18n::inline(t!("banner.md.findings")) } else { label.to_string() };
    s.text(label_x, 108.0, 13.0, 400, p.text2, "start", &label);
    // the four ratings, on the right
    for (i, id) in RATING_IDS.iter().enumerate() {
        let x = 228.0 + i as f64 * 47.0;
        s.grade_chip(p, x + 6.0, 70.0, 26.0, d.ratings[i]);
        s.text(x + 19.0, 112.0, 9.5, 400, p.muted, "middle", t!(&format!("banner.short.{id}")));
    }
    let parts: Vec<(u64, &str)> = (0..5).map(|i| (d.severities[i], p.sev(i))).collect();
    s.stacked(p, 24.0, 128.0, CARD_W - 48.0, 12.0, &parts);
    for (i, sev) in rules::SEV_ORDER.iter().enumerate() {
        legend(&mut s, p, 24.0 + i as f64 * 78.0, 170.0, p.sev(i), d.severities[i], rules::sev_label(sev));
    }
    let _ = write!(s.out, r#"<path d="M24 202 H{}" stroke="{}"/>"#, num(CARD_W - 24.0), p.line);
    s.text(24.0, 224.0, 12.0, 400, p.muted, "start", &t!("banner.code.foot", lines = i18n::thousands(d.code_lines), duplication = i18n::decimal(d.duplication)));
    s.finish()
}

fn hero(p: &Pal, d: &Data) -> String {
    let (w, h) = (1200.0, 300.0);
    let mut s = Svg::new(p, w, h, &title_for(Model::Hero, d));
    s.frame(p, w, h, 22.0);
    circuits(&mut s, p, 640.0, 20.0, 1.25);
    s.circle(1010.0, 150.0, 190.0, "url(#glow)");
    s.dog(p, 880.0, 22.0, 256.0);
    let _ = write!(s.out, r#"<rect x="56" y="52" width="34" height="4" rx="2" fill="{}"/>"#, p.accent);
    s.label(100.0, 59.0, 12.5, p.accent, t!("banner.hero.eyebrow"));
    s.text(56.0, 116.0, 46.0, 800, p.text, "start", &clip(&d.project, 30));
    s.text(56.0, 148.0, 16.0, 400, p.text2, "start", t!("banner.hero.line"));

    // ratings
    let mut x = 56.0;
    for (i, id) in RATING_IDS.iter().enumerate() {
        let label = rules::rating_label(id);
        let pill = 10.0 + 28.0 + 9.0 + text_width(label, 13.5, true) + 16.0;
        s.rect(x, 176.0, pill, 44.0, 12.0, p.panel, Some(p.line));
        if d.code_analyzed {
            s.grade_chip(p, x + 8.0, 184.0, 28.0, d.ratings[i]);
        } else {
            s.rect(x + 8.0, 184.0, 28.0, 28.0, 7.0, p.track, None);
        }
        s.text(x + 46.0, 203.0, 13.5, 600, p.text, "start", label);
        x += pill + 10.0;
    }
    // numbers
    let mut facts: Vec<(String, &str)> = Vec::new();
    if d.deps_analyzed {
        if d.vulns_checked {
            facts.push((count_text("banner.hero.vuln.one", "banner.hero.vuln.other", d.vulns), if d.vulns > 0 { p.grades[4] } else { p.grades[0] }));
        }
        facts.push((count_text("banner.hero.lib.one", "banner.hero.lib.other", d.libs), p.accent));
    }
    if d.code_analyzed {
        facts.push((count_text("banner.hero.finding.one", "banner.hero.finding.other", d.findings()), p.grade(d.worst())));
    }
    let mut x = 56.0;
    for (text, color) in &facts {
        s.circle(x + 5.0, 249.0, 5.0, color);
        s.text(x + 17.0, 254.0, 14.0, 600, p.text2, "start", text);
        x += 17.0 + text_width(text, 14.0, true) + 22.0;
    }
    s.text(56.0, 280.0, 11.5, 400, p.muted, "start", &stamp(d));
    s.finish()
}

/// Draws a model. `light` picks the light theme.
pub fn render(model: Model, d: &Data, light: bool) -> String {
    let p = if light { &LIGHT } else { &DARK };
    match model {
        Model::Hero => hero(p, d),
        Model::Summary => summary_card(p, d),
        Model::Grade => grade_badge(p, d),
        Model::Ratings => ratings_badge(p, d),
        Model::Vulns => vulns_badge(p, d),
        Model::Libs => libs_card(p, d),
        Model::Code => code_card(p, d),
    }
}

/// Writes the requested models to `dir`. A file that already has the same content
/// is not rewritten. Returns the files written and how many changed.
/// `root` is the project folder: nothing is written through a symbolic link or to a
/// place that really is outside it (see `util::guard_write`).
pub fn write_all(root: &Path, dir: &Path, models: &[Model], theme: Theme, d: &Data) -> Result<(Vec<PathBuf>, usize), String> {
    crate::util::guard_write(root, dir)?;
    std::fs::create_dir_all(dir).map_err(|e| t!("err.write", path = dir.display(), err = e))?;
    let mut files = Vec::new();
    let mut changed = 0;
    for &model in models {
        for light in [false, true] {
            if (light && theme == Theme::Dark) || (!light && theme == Theme::Light) {
                continue;
            }
            let path = dir.join(file_name(model, light));
            let svg = render(model, d, light);
            crate::util::guard_write(root, &path)?;
            if std::fs::read_to_string(&path).ok().as_deref() != Some(svg.as_str()) {
                std::fs::write(&path, svg.as_bytes()).map_err(|e| t!("err.write", path = path.display(), err = e))?;
                changed += 1;
            }
            files.push(path);
        }
    }
    Ok((files, changed))
}

// ---------- Markdown summary, for the pipeline ----------

/// Scan summary in Markdown: it is what shows up in the run summary of
/// GitHub Actions (`$GITHUB_STEP_SUMMARY`) and Azure Pipelines (`task.uploadsummary`).
pub fn summary_markdown(d: &Data) -> String {
    let mut out = String::new();
    let dot = |g: char| match g {
        'A' | 'B' => "🟢",
        'C' => "🟡",
        'D' => "🟠",
        _ => "🔴",
    };
    let _ = writeln!(out, "## {}\n", t!("banner.md.title", project = crate::util::md_text(&d.project)));
    if d.code_analyzed {
        let _ = writeln!(out, "| {} | {} | {} |", t!("banner.md.rating"), t!("banner.md.grade"), t!("banner.md.findings"));
        let _ = writeln!(out, "| --- | :---: | ---: |");
        for (i, id) in RATING_IDS.iter().enumerate() {
            let _ = writeln!(out, "| {} | {} **{}** | {} |", rules::rating_label(id), dot(d.ratings[i]), d.ratings[i], i18n::thousands(d.rating_count(i)));
        }
        out.push('\n');
        let _ = writeln!(out, "**{}:** {}", t!("banner.code.title"), t!("banner.md.code", findings = i18n::thousands(d.findings()), lines = i18n::thousands(d.code_lines), duplication = i18n::decimal(d.duplication)));
        out.push('\n');
        let _ = writeln!(out, "| {} |", rules::SEV_ORDER.iter().map(|s| rules::sev_label(s).to_string()).collect::<Vec<_>>().join(" | "));
        let _ = writeln!(out, "| {} |", ["---:"; 5].join(" | "));
        let _ = writeln!(out, "| {} |", d.severities.iter().map(|n| i18n::thousands(*n)).collect::<Vec<_>>().join(" | "));
        out.push('\n');
    } else {
        let _ = writeln!(out, "**{}:** {}\n", t!("banner.code.title"), t!("banner.code.skipped"));
    }
    if d.deps_analyzed {
        let _ = writeln!(out, "**{}:** {} ({})", t!("banner.libs.title"), i18n::thousands(d.libs), t!("banner.libs.split", direct = i18n::thousands(d.libs_direct), transitive = i18n::thousands(d.libs - d.libs_direct.min(d.libs))));
        out.push('\n');
        if d.vulns_checked {
            let _ = writeln!(out, "**{}:** {}", t!("banner.vulns.label"), t!("banner.md.vulns", total = i18n::thousands(d.vulns), libs = i18n::thousands(d.libs_affected)));
            out.push('\n');
            let _ = writeln!(out, "| {} |", (0..4).map(|i| vuln_label(i, 2).to_string()).collect::<Vec<_>>().join(" | "));
            let _ = writeln!(out, "| {} |", ["---:"; 4].join(" | "));
            let _ = writeln!(out, "| {} |", d.vuln_severities.iter().map(|n| i18n::thousands(*n)).collect::<Vec<_>>().join(" | "));
        } else {
            let _ = writeln!(out, "**{}:** {}", t!("banner.vulns.label"), t!("banner.vulns.unchecked"));
        }
        out.push('\n');
    } else {
        let _ = writeln!(out, "**{}:** {}\n", t!("banner.libs.title"), t!("banner.libs.skipped"));
    }
    if let Some(rate) = d.coverage {
        let text = match d.branch_coverage {
            Some(branches) => t!("banner.md.coverage_branches", lines = i18n::decimal(rate), branches = i18n::decimal(branches)),
            None => t!("banner.md.coverage", lines = i18n::decimal(rate)),
        };
        let _ = writeln!(out, "**{}:** {text}\n", t!("banner.md.coverage_label"));
    }
    if let Some((new, known, fixed)) = d.baseline {
        let _ = writeln!(out, "**{}:** {}\n", t!("banner.md.baseline_label"), t!("banner.md.baseline", new = i18n::thousands(new), known = i18n::thousands(known), fixed = i18n::thousands(fixed)));
    }
    if d.gate_failed {
        let _ = writeln!(out, "**🔴 {}**\n", t!("banner.md.gate_failed"));
        for reason in &d.gate_reasons {
            let _ = writeln!(out, "- {reason}");
        }
        out.push('\n');
    }
    let _ = writeln!(out, "<sub>{} · {}</sub>", t!("banner.md.foot"), stamp(d));
    out
}
