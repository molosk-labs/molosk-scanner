//! Molosk rule catalog and the compiled version used by the analyzer.
//!
//! The definitions (ids, titles, descriptions, types and severities) live in
//! `rules_data.rs`, generated from the official Molosk catalog.

use std::sync::OnceLock;

use serde::Serialize;

pub use crate::rules_data::{RATINGS, RULES, SEVERITIES, TYPES};

#[derive(Debug, Serialize)]
pub struct TypeDef {
    pub id: &'static str,
    pub label: &'static str,
    pub plural: &'static str,
    pub about: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SeverityDef {
    pub id: &'static str,
    pub label: &'static str,
    pub qodana: &'static str,
    pub rank: u8,
}

#[derive(Debug, Serialize)]
pub struct RatingDef {
    pub id: &'static str,
    pub label: &'static str,
    pub about: &'static str,
}

#[derive(Debug)]
pub struct RuleDef {
    pub id: &'static str,
    /// bug | vuln | hotspot | smell | suspeita
    pub kind: &'static str,
    /// blocker | critical | major | minor | info
    pub sev: &'static str,
    pub group: &'static str,
    pub title: &'static str,
    pub why: &'static str,
    pub langs: &'static [&'static str],
    /// Optional restriction by file extension.
    pub ext: &'static [&'static str],
    /// Expression tested line by line.
    pub re: Option<&'static str>,
    /// If it matches on the same line, the finding is discarded.
    pub not: Option<&'static str>,
    /// File capability flagged by the rule (used by the combined rules).
    pub cap: Option<&'static str>,
    /// Special check implemented in code.
    pub func: Option<&'static str>,
    /// Maximum number of findings kept per file.
    pub max: u32,
    /// Remediation cost in minutes (maintainability rating).
    pub min: u32,
    pub keep_comments: bool,
    /// Whole-file rule.
    pub file: bool,
    /// Combined rule (depends on others).
    pub combo: bool,
}

pub const SEV_ORDER: [&str; 5] = ["blocker", "critical", "major", "minor", "info"];
pub const TYPE_ORDER: [&str; 5] = ["suspeita", "vuln", "hotspot", "bug", "smell"];

pub fn sev_rank(sev: &str) -> u8 {
    match sev {
        "blocker" => 5,
        "critical" => 4,
        "major" => 3,
        "minor" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// Catalog labels and texts in the output language (those in `RULES`, `TYPES`,
/// `SEVERITIES` and `RATINGS` are always the source ones, in pt-BR).
pub use crate::i18n::rules::{group as group_label, rating_about, rating_label, fix, sev_label, title, type_about, type_label, type_plural, why};

pub fn type_rank(kind: &str) -> u8 {
    match kind {
        "suspeita" => 5,
        "vuln" => 4,
        "hotspot" => 3,
        "bug" => 2,
        "smell" => 1,
        _ => 0,
    }
}

/// A to E rating from the worst severity found.
pub fn grade(worst: Option<&str>) -> char {
    match worst {
        Some("blocker") => 'E',
        Some("critical") => 'D',
        Some("major") => 'C',
        Some("minor") => 'B',
        _ => 'A',
    }
}

/// Maintainability rating from the debt / cost-of-writing-the-code ratio.
pub fn maintainability_grade(ratio: f64) -> char {
    if ratio <= 0.05 {
        'A'
    } else if ratio <= 0.1 {
        'B'
    } else if ratio <= 0.2 {
        'C'
    } else if ratio <= 0.5 {
        'D'
    } else {
        'E'
    }
}

/// Compiled expression. Those using neither lookaround nor backreferences go
/// to the `regex` crate (linear time); the rest go to `fancy-regex`.
pub enum Matcher {
    Plain(regex::Regex),
    /// `pre` is the same expression without the lookarounds: it matches everything the
    /// full expression matches (and more), in linear time. Used as a fast filter.
    Fancy { pre: Option<regex::Regex>, re: fancy_regex::Regex },
}

/// ASCII word boundary, in the form each engine accepts.
const PLAIN_WB: &str = r"(?-u:\b)";
const FANCY_WB: &str = r"(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))";

impl Matcher {
    pub fn new(pattern: &str) -> Matcher {
        let fancy = ["(?=", "(?!", "(?<=", "(?<!", r"\1"].iter().any(|m| pattern.contains(m));
        if fancy {
            let plain = pattern;
            let pattern = pattern.replace(PLAIN_WB, FANCY_WB);
            let re = fancy_regex::RegexBuilder::new(&pattern)
                .backtrack_limit(200_000)
                .delegate_size_limit(64 * 1024 * 1024)
                .delegate_dfa_size_limit(16 * 1024 * 1024)
                .build()
                .unwrap_or_else(|e| panic!("invalid expression in the rule catalog: {e}\n{pattern}"));
            let pre = regex::RegexBuilder::new(&strip_lookarounds(plain)).size_limit(64 * 1024 * 1024).dfa_size_limit(16 * 1024 * 1024).build().ok();
            Matcher::Fancy { pre, re }
        } else {
            let re = regex::RegexBuilder::new(pattern)
                .size_limit(64 * 1024 * 1024)
                .dfa_size_limit(16 * 1024 * 1024)
                .build()
                .unwrap_or_else(|e| panic!("invalid expression in the rule catalog: {e}\n{pattern}"));
            Matcher::Plain(re)
        }
    }

    /// First match: (start, end) in bytes.
    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        match self {
            Matcher::Plain(re) => re.find(text).map(|m| (m.start(), m.end())),
            Matcher::Fancy { pre, re } => {
                if pre.as_ref().is_some_and(|p| !p.is_match(text)) {
                    return None;
                }
                re.find(text).ok().flatten().map(|m| (m.start(), m.end()))
            }
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Matcher::Plain(re) => re.is_match(text),
            Matcher::Fancy { pre, re } => !pre.as_ref().is_some_and(|p| !p.is_match(text)) && re.is_match(text).unwrap_or(false),
        }
    }
}

/// Strips the lookarounds (and replaces backreferences with `.*`) from an expression.
/// The result accepts a superset of what the original expression accepts.
pub fn strip_lookarounds(pattern: &str) -> String {
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && i + 1 < b.len() {
            if !in_class && b[i + 1].is_ascii_digit() && b[i + 1] != b'0' {
                out.push_str("(?:.*)");
            } else {
                out.push_str(&pattern[i..i + 2]);
            }
            i += 2;
            continue;
        }
        if in_class {
            in_class = c != b']';
        } else if c == b'[' {
            in_class = true;
        } else if ["(?=", "(?!", "(?<=", "(?<!"].iter().any(|m| pattern[i..].starts_with(m)) {
            // skip to the parenthesis that closes the group
            let (mut depth, mut cls, mut j) = (0usize, false, i);
            while j < b.len() {
                match b[j] {
                    b'\\' => j += 1,
                    b']' if cls => cls = false,
                    b'[' if !cls => cls = true,
                    b'(' if !cls => depth += 1,
                    b')' if !cls => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        // copy the whole character (it may be more than one byte)
        let len = pattern[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&pattern[i..i + len]);
        i += len;
    }
    out
}

/// Rule with its expressions already compiled.
pub struct Rule {
    pub def: &'static RuleDef,
    pub index: usize,
    pub re: Option<Matcher>,
    pub not: Option<Matcher>,
}

impl Rule {
    /// First match on the line, already accounting for the `not` exception.
    /// Returns (start, end) in bytes.
    pub fn find(&self, line: &str) -> Option<(usize, usize)> {
        let hit = self.re.as_ref()?.find(line)?;
        if self.not.as_ref().is_some_and(|not| not.is_match(line)) {
            return None;
        }
        Some(hit)
    }
}

pub fn compiled() -> &'static [Rule] {
    static CELL: OnceLock<Vec<Rule>> = OnceLock::new();
    CELL.get_or_init(|| {
        RULES
            .iter()
            .enumerate()
            .map(|(index, def)| Rule { def, index, re: def.re.map(Matcher::new), not: def.not.map(Matcher::new) })
            .collect()
    })
}

pub fn by_id(id: &str) -> &'static Rule {
    compiled().iter().find(|r| r.def.id == id).unwrap_or_else(|| panic!("unknown rule: {id}"))
}

/// Public catalog, same as the one returned by `GET /api/code/rules` on the platform.
pub fn catalog_json() -> serde_json::Value {
    use serde_json::{json, Map, Value};
    // ids, types, severities and scopes are fixed; labels, titles and descriptions follow the language
    let mut types = Map::new();
    for t in TYPES {
        types.insert(t.id.into(), json!({ "label": type_label(t.id), "plural": type_plural(t.id), "about": type_about(t.id) }));
    }
    let mut sevs = Map::new();
    for s in SEVERITIES {
        sevs.insert(s.id.into(), json!({ "label": sev_label(s.id), "qodana": s.qodana, "rank": s.rank }));
    }
    let mut ratings = Map::new();
    for r in RATINGS {
        ratings.insert(r.id.into(), json!({ "label": rating_label(r.id), "about": rating_about(r.id) }));
    }
    let rules: Vec<Value> = RULES
        .iter()
        .map(|r| json!({ "id": r.id, "type": r.kind, "sev": r.sev, "group": group_label(r.group), "title": title(r), "why": why(r), "fix": fix(r), "langs": r.langs, "scope": if r.combo { "combo" } else if r.file { "file" } else { "line" } }))
        .collect();
    json!({ "types": types, "severities": sevs, "ratings": ratings, "rules": rules })
}
