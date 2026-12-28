//! Molosk rule catalog and the compiled version used by the analyzer.
//!
//! The definitions (ids, titles, descriptions, types and severities) of the platform's
//! rules live in `rules_data.rs`, generated from the official Molosk catalog. The rules
//! that only the scanner has, and the extra expressions that take the platform's rules to
//! more languages, live in `rules_extra.rs`.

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
        Matcher::try_new(pattern).unwrap_or_else(|e| panic!("invalid expression in the rule catalog: {e}\n{pattern}"))
    }

    pub fn try_new(pattern: &str) -> Result<Matcher, String> {
        let fancy = ["(?=", "(?!", "(?<=", "(?<!", r"\1"].iter().any(|m| pattern.contains(m));
        if fancy {
            let plain = pattern;
            let pattern = pattern.replace(PLAIN_WB, FANCY_WB);
            let re = fancy_regex::RegexBuilder::new(&pattern)
                .backtrack_limit(200_000)
                .delegate_size_limit(64 * 1024 * 1024)
                .delegate_dfa_size_limit(16 * 1024 * 1024)
                .build()
                .map_err(|e| e.to_string())?;
            let pre = regex::RegexBuilder::new(&strip_lookarounds(plain)).size_limit(64 * 1024 * 1024).dfa_size_limit(16 * 1024 * 1024).build().ok();
            Ok(Matcher::Fancy { pre, re })
        } else {
            let re = regex::RegexBuilder::new(pattern)
                .size_limit(64 * 1024 * 1024)
                .dfa_size_limit(16 * 1024 * 1024)
                .build()
                .map_err(|e| e.to_string())?;
            Ok(Matcher::Plain(re))
        }
    }

    /// First match at or after `from`: (start, end) in bytes.
    pub fn find_at(&self, text: &str, from: usize) -> Option<(usize, usize)> {
        if from > text.len() {
            return None;
        }
        match self {
            Matcher::Plain(re) => re.find_at(text, from).map(|m| (m.start(), m.end())),
            Matcher::Fancy { re, .. } => re.find_from_pos(text, from).ok().flatten().map(|m| (m.start(), m.end())),
        }
    }

    /// First match: (start, end) in bytes.
    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        match self {
            Matcher::Plain(re) => re.find(text).map(|m| (m.start(), m.end())),
            Matcher::Fancy { pre, re } => {
                // the filter starts no later than the full expression: the search starts there
                let from = match pre {
                    Some(p) => p.find(text)?.start(),
                    None => 0,
                };
                re.find_from_pos(text, from).ok().flatten().map(|m| (m.start(), m.end()))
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

/// Where each capturing group of an expression opens and closes, in the order they are numbered.
fn capture_groups(pattern: &str) -> Vec<(usize, usize)> {
    let b = pattern.as_bytes();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    // per open parenthesis: the group it numbers, when it captures
    let mut open: Vec<Option<usize>> = Vec::new();
    let (mut in_class, mut i) = (false, 0);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b']' if in_class => in_class = false,
            b'[' if !in_class => in_class = true,
            b'(' if !in_class => {
                let rest = &pattern[i + 1..];
                let named = (rest.starts_with("?P<") || rest.starts_with("?<")) && !rest.starts_with("?<=") && !rest.starts_with("?<!");
                if !rest.starts_with('?') || named {
                    groups.push((i, usize::MAX));
                    open.push(Some(groups.len() - 1));
                } else {
                    open.push(None);
                }
            }
            b')' if !in_class => {
                if let Some(Some(g)) = open.pop() {
                    groups[g].1 = i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    groups
}

/// What stands for the backreference `\n` at byte `at` in the fast filter: the expression of the
/// group it repeats, when anything the group can capture also matches there. Otherwise `.*`.
fn repeated_group(pattern: &str, groups: &[(usize, usize)], n: usize, at: usize) -> String {
    const ANYTHING: &str = "(?:.*)";
    // a flag set in the middle of the expression may hold for the group and not for its repetition
    let bare = pattern.replace(PLAIN_WB, "");
    let flags_inside = bare.match_indices("(?").any(|(i, m)| {
        let rest = &bare[i + m.len()..];
        let letters = rest.bytes().take_while(|c| c.is_ascii_alphabetic() || *c == b'-').count();
        letters > 0 && matches!(rest.as_bytes().get(letters), Some(b':' | b')')) && !(i == 0 && rest.as_bytes()[letters] == b')')
    });
    let Some(&(open, close)) = n.checked_sub(1).and_then(|g| groups.get(g)) else { return ANYTHING.into() };
    if flags_inside || close == usize::MAX || close >= at {
        return ANYTHING.into();
    }
    let inner = &pattern[open + 1..close];
    let inner = match inner.strip_prefix("?P<").or_else(|| inner.strip_prefix("?<")) {
        Some(named) => named.split_once('>').map_or("", |(_, rest)| rest),
        None => inner,
    };
    // what depends on the place it is found, and not only on the text, does not carry over
    let b = inner.as_bytes();
    let (mut in_class, mut i) = (false, 0);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if matches!(b.get(i + 1), Some(b'b' | b'B' | b'A' | b'z' | b'Z' | b'G' | b'K' | b'1'..=b'9')) && !in_class {
                    return ANYTHING.into();
                }
                i += 1;
            }
            b']' if in_class => in_class = false,
            b'[' if !in_class => in_class = true,
            b'^' | b'$' if !in_class => return ANYTHING.into(),
            b'(' if !in_class && inner[i + 1..].starts_with('?') && !inner[i + 1..].starts_with("?:") => return ANYTHING.into(),
            _ => {}
        }
        i += 1;
    }
    if inner.is_empty() {
        return ANYTHING.into();
    }
    format!("(?:{inner})")
}

/// Strips the lookarounds from an expression, and writes each backreference as the expression
/// of the group it repeats (or `.*`). The result accepts a superset of what the original
/// expression accepts, and starts no later.
pub fn strip_lookarounds(pattern: &str) -> String {
    let b = pattern.as_bytes();
    let groups = capture_groups(pattern);
    let mut out = String::with_capacity(pattern.len());
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && i + 1 < b.len() {
            if !in_class && b[i + 1].is_ascii_digit() && b[i + 1] != b'0' {
                out.push_str(&repeated_group(pattern, &groups, usize::from(b[i + 1] - b'0'), i));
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

/// Which text an expression looks at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    /// The line as written.
    Raw,
    /// The line with comments and string contents blanked (`lang::mask`).
    Code,
}

/// Where a rule applies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    /// Readable production code: not tests, examples or minified files.
    Prod,
    /// Only test files.
    Tests,
    /// Everywhere.
    Any,
}

/// Request data, as the most used web frameworks expose it. `{{SRC}}` in an expression
/// stands for it: a rule written as `sink(...{{SRC}}` finds input used right at the sink.
const SRC: &str = r"(?:\breq(?:uest)?\.(?:query|params|body|headers|cookies|args|form|values|json|data|GET|POST|files|getParameter\(|getHeader\(|getQueryString\(|Query\b|Form\b|Headers\b|Cookies\b|QueryString\b|Params\b|URL\.Query\(\)|FormValue\(|PostFormValue\()|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\bparams\[|\bctx\.(?:query|params|request\.body)|\bc\.(?:Query|Param|PostForm|DefaultQuery|FormValue|QueryParam)\(|\br\.(?:URL\.Query\(\)|FormValue\(|PostFormValue\(|Header\.Get\()|\bRequest\.(?:Query|Form|Headers|Cookies|QueryString|Params)\b|\bRequest\[|\bHttpContext\.Request\.|\bgetParameter\()";

/// Request data, as an expression of its own: used to follow it through the variables of a function.
pub fn request_data() -> &'static regex::Regex {
    static CELL: OnceLock<regex::Regex> = OnceLock::new();
    CELL.get_or_init(|| regex::Regex::new(SRC).expect("valid expression"))
}

fn expand(pattern: &str) -> std::borrow::Cow<'_, str> {
    if pattern.contains("{{SRC}}") {
        std::borrow::Cow::Owned(pattern.replace("{{SRC}}", SRC))
    } else {
        std::borrow::Cow::Borrowed(pattern)
    }
}

/// One expression of a rule, for a set of languages.
pub struct Pattern {
    pub langs: &'static [&'static str],
    /// Languages the expression is not tried on, even when `langs` covers them.
    pub except: &'static [&'static str],
    /// Optional restriction by file extension.
    pub ext: &'static [&'static str],
    pub source: &'static str,
    pub not_source: Option<&'static str>,
    /// The file must contain this somewhere for the expression to apply.
    pub file_has_source: Option<&'static str>,
    /// The expression does not apply to a file that contains this.
    pub file_not_source: Option<&'static str>,
    pub view: View,
    /// The expression runs over the whole file, not line by line.
    pub multi: bool,
    pub(crate) re: OnceLock<Matcher>,
    pub(crate) not: OnceLock<Option<Matcher>>,
    pub(crate) file_has: OnceLock<Option<Matcher>>,
    pub(crate) file_not: OnceLock<Option<Matcher>>,
    /// The expression can be tried once over the whole file before going line by line.
    pub(crate) prefilter: OnceLock<bool>,
}

impl Pattern {
    pub fn new(langs: &'static [&'static str], source: &'static str) -> Pattern {
        Pattern {
            langs,
            except: &[],
            ext: &[],
            source,
            not_source: None,
            file_has_source: None,
            file_not_source: None,
            view: View::Raw,
            multi: false,
            re: OnceLock::new(),
            not: OnceLock::new(),
            file_has: OnceLock::new(),
            file_not: OnceLock::new(),
            prefilter: OnceLock::new(),
        }
    }

    /// `false` only when the expression certainly matches no line of `text`. An expression
    /// without anchors and without lookaround that matches a line also matches the whole
    /// text, so one pass over the file spares a try on every line.
    pub fn may_match(&self, text: &str) -> bool {
        let plain = *self.prefilter.get_or_init(|| {
            let source = expand(self.source).replace("[^", "[").replace("\\$", "").replace("\\^", "");
            matches!(self.matcher(), Matcher::Plain(_)) && !source.contains('^') && !source.contains('$') && !source.contains("\\A") && !source.contains("\\z")
        });
        !plain || self.matcher().is_match(text)
    }

    pub fn matcher(&self) -> &Matcher {
        self.re.get_or_init(|| Matcher::new(&expand(self.source)))
    }

    /// Compiles what every file of the language asks for: the conditions on the file, and
    /// the expression itself when it has no condition to wait for.
    pub fn compile(&self) {
        self.file_ok("");
        if self.file_has_source.is_none() {
            self.matcher();
            self.not_matcher();
        }
    }

    pub fn not_matcher(&self) -> Option<&Matcher> {
        self.not.get_or_init(|| self.not_source.map(|p| Matcher::new(&expand(p)))).as_ref()
    }

    /// Compiles every expression now and reports the first invalid one. Used for the
    /// rules written by the user: the built-in ones are checked by the tests.
    pub fn check(&self) -> Result<(), String> {
        let _ = self.re.set(Matcher::try_new(&expand(self.source))?);
        let opt = |p: Option<&'static str>| p.map(|p| Matcher::try_new(&expand(p))).transpose();
        let _ = self.not.set(opt(self.not_source)?);
        let _ = self.file_has.set(opt(self.file_has_source)?);
        let _ = self.file_not.set(opt(self.file_not_source)?);
        Ok(())
    }

    /// First match on the line, already accounting for the `not` exception.
    /// Returns (start, end) in bytes.
    pub fn find(&self, line: &str) -> Option<(usize, usize)> {
        let hit = self.matcher().find(line)?;
        if self.not_matcher().is_some_and(|not| not.is_match(line)) {
            return None;
        }
        Some(hit)
    }

    /// Is the file one this expression applies to (`file_has` / `file_not`)?
    pub fn file_ok(&self, text: &str) -> bool {
        let has = self.file_has.get_or_init(|| self.file_has_source.map(|p| Matcher::new(&expand(p))));
        if has.as_ref().is_some_and(|m| !m.is_match(text)) {
            return false;
        }
        let not = self.file_not.get_or_init(|| self.file_not_source.map(|p| Matcher::new(&expand(p))));
        !not.as_ref().is_some_and(|m| m.is_match(text))
    }
}

/// Rule ready to be applied.
pub struct Rule {
    pub def: &'static RuleDef,
    pub index: usize,
    pub patterns: Vec<Pattern>,
    pub scope: Scope,
    /// Off unless the project turns it on (`[rules] enable`, or the `strict` profile).
    pub opt_in: bool,
    /// Standards the rule maps to: `cwe-89`, `owasp-a03`, `cert-str31-c`...
    pub tags: Vec<&'static str>,
    /// What the expression finds is a secret: it is hidden in every report.
    pub secret: bool,
    /// Written by the user in `molosk.toml`.
    pub custom: bool,
    /// How to fix it, for the rules written by the user.
    pub custom_fix: Option<&'static str>,
}

impl Rule {
    /// First match of the rule's main expression on the line, already accounting for
    /// the `not` exception. Returns (start, end) in bytes.
    pub fn find(&self, line: &str) -> Option<(usize, usize)> {
        self.patterns.first()?.find(line)
    }

    /// Every language the rule looks at.
    pub fn langs(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self.def.langs.to_vec();
        for p in &self.patterns {
            for l in p.langs {
                if !out.contains(l) {
                    out.push(l);
                }
            }
        }
        out
    }

    /// Does the rule look at files of this language?
    pub fn covers(&self, lang: &crate::lang::Lang) -> bool {
        if self.patterns.is_empty() {
            return crate::lang::covers(self.def.langs, lang);
        }
        self.patterns.iter().any(|p| crate::lang::covers(p.langs, lang) && !p.except.contains(&lang.id))
    }

    /// Does the rule carry this tag? A standard may be named whole (`misra`, `cwe`) or
    /// down to the item (`misra-c2012-17.7`, `cwe-89`).
    pub fn has_tag(&self, tag: &str) -> bool {
        let tag = tag.trim().to_ascii_lowercase();
        !tag.is_empty() && self.tags.iter().any(|t| *t == tag || t.strip_prefix(tag.as_str()).is_some_and(|rest| rest.starts_with('-')))
    }
}

/// CWE ids of the "CWE Top 25 Most Dangerous Software Weaknesses" list (2023).
const CWE_TOP_25: [u32; 25] = [787, 79, 89, 416, 78, 20, 125, 22, 352, 434, 862, 476, 287, 190, 502, 77, 119, 798, 918, 306, 362, 269, 94, 863, 276];

fn with_derived(tags: &[&'static str], patterns: &[Pattern]) -> Vec<&'static str> {
    let mut out = tags.to_vec();
    // the rules that follow request data to where it is used (`flow.rs`)
    if patterns.iter().any(|p| p.source.contains("{{SRC}}")) && !out.contains(&"coverity-tainted_data") {
        out.push("coverity-tainted_data");
    }
    let top = tags.iter().filter_map(|t| t.strip_prefix("cwe-")).filter_map(|n| n.parse::<u32>().ok()).any(|n| CWE_TOP_25.contains(&n));
    if top && !out.contains(&"cwe-top25") {
        out.push("cwe-top25");
    }
    out
}

fn default_scope(kind: &str, id: &str) -> Scope {
    // bugs, smells and hotspots: only in readable production code
    if kind == "suspeita" || id == "V001" {
        Scope::Any
    } else {
        Scope::Prod
    }
}

/// The definitions of the built-in rules: the generated catalog and the scanner's own.
pub fn defs() -> &'static [RuleDef] {
    static CELL: OnceLock<&'static [RuleDef]> = OnceLock::new();
    CELL.get_or_init(|| {
        let own = crate::rules_extra::rules().iter().map(|x| RuleDef {
            id: x.id,
            kind: x.kind,
            sev: x.sev,
            group: x.group,
            title: "",
            why: "",
            langs: x.langs,
            ext: &[],
            re: x.re,
            not: x.not,
            cap: x.cap,
            func: x.func,
            max: x.max,
            min: x.min,
            keep_comments: x.keep_comments,
            file: x.file,
            combo: false,
        });
        let all: Vec<RuleDef> = own.collect();
        Box::leak(all.into_boxed_slice())
    })
}

pub fn compiled() -> &'static [Rule] {
    static CELL: OnceLock<Vec<Rule>> = OnceLock::new();
    CELL.get_or_init(|| {
        use crate::rules_extra::{self, TAGS, WIDEN};
        let own = rules_extra::rules();
        let variants = |id: &str| -> Vec<Pattern> {
            rules_extra::variants()
                .iter()
                .filter(|v| v.rule == id)
                .map(|v| Pattern { not_source: v.not, view: v.view, multi: v.multi, file_has_source: v.file_has, file_not_source: v.file_not, ..Pattern::new(v.langs, v.re) })
                .collect()
        };
        let mut out: Vec<Rule> = Vec::with_capacity(RULES.len() + own.len());
        for def in RULES {
            // a few rules of the platform also look at configuration and infrastructure files
            let langs: &'static [&'static str] = match WIDEN.iter().find(|(id, _)| *id == def.id) {
                Some((_, more)) => Box::leak([def.langs, more].concat().into_boxed_slice()),
                None => def.langs,
            };
            let mut patterns: Vec<Pattern> = def.re.map(|re| Pattern { ext: def.ext, not_source: def.not, except: rules_extra::not_in(def.id), ..Pattern::new(langs, re) }).into_iter().collect();
            patterns.extend(variants(def.id));
            let tags = TAGS.iter().find(|(id, _)| *id == def.id).map_or(&[][..], |(_, t)| *t);
            let secret = def.id == "V001" || def.id == "V002";
            let tags = with_derived(tags, &patterns);
            out.push(Rule { def, index: out.len(), patterns, scope: default_scope(def.kind, def.id), opt_in: false, tags, secret, custom: false, custom_fix: None });
        }
        for (def, x) in defs().iter().zip(own) {
            let mut patterns: Vec<Pattern> = x
                .re
                .map(|re| Pattern { not_source: x.not, view: x.view, multi: x.multi, file_has_source: x.file_has, file_not_source: x.file_not, ..Pattern::new(x.langs, re) })
                .into_iter()
                .collect();
            patterns.extend(variants(x.id));
            let tags = with_derived(x.tags, &patterns);
            out.push(Rule { def, index: out.len(), patterns, scope: x.scope, opt_in: x.opt_in, tags, secret: x.secret, custom: false, custom_fix: None });
        }
        out
    })
}

pub fn find_id(id: &str) -> Option<&'static Rule> {
    compiled().iter().find(|r| r.def.id == id)
}

pub fn by_id(id: &str) -> &'static Rule {
    find_id(id).unwrap_or_else(|| panic!("unknown rule: {id}"))
}

/// Does a selector of `molosk.toml` pick this rule? A selector is a rule id (`C003`),
/// an id with `*` (`I*`), `type:smell`, `group:tests`, `tag:owasp-a03`, or `*`.
pub fn selects(selector: &str, rule: &Rule) -> bool {
    let s = selector.trim();
    if s == "*" {
        return true;
    }
    if let Some(kind) = s.strip_prefix("type:") {
        let kind = kind.trim();
        return rule.def.kind.eq_ignore_ascii_case(kind) || (kind.eq_ignore_ascii_case("suspicious") && rule.def.kind == "suspeita");
    }
    if let Some(group) = s.strip_prefix("group:") {
        let group = group.trim();
        return rule.def.group.eq_ignore_ascii_case(group) || crate::i18n::rules::group_in(crate::i18n::Lang::En, rule.def.group).eq_ignore_ascii_case(group) || group_label(rule.def.group).eq_ignore_ascii_case(group);
    }
    if let Some(tag) = s.strip_prefix("tag:") {
        return rule.has_tag(tag.trim());
    }
    match s.split_once('*') {
        Some((head, tail)) if !tail.contains('*') => {
            let id = rule.def.id;
            id.len() >= head.len() + tail.len() && id[..head.len()].eq_ignore_ascii_case(head) && id[id.len() - tail.len()..].eq_ignore_ascii_case(tail)
        }
        Some(_) => false,
        None => rule.def.id.eq_ignore_ascii_case(s),
    }
}

fn scope_name(r: &Rule) -> &'static str {
    let d = r.def;
    if d.combo {
        "combo"
    } else if d.file {
        "file"
    } else if r.patterns.is_empty() && d.func.is_some() {
        "structure"
    } else {
        "line"
    }
}

/// The catalog as JSON: the shape `GET /api/code/rules` returns on the platform, plus the
/// languages and standards that only the scanner knows.
pub fn catalog_of<'a>(list: impl IntoIterator<Item = &'a Rule>) -> serde_json::Value {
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
    let rules: Vec<Value> = list
        .into_iter()
        .map(|r| {
            let d = r.def;
            let mut v = json!({ "id": d.id, "type": d.kind, "sev": d.sev, "group": group_label(d.group), "title": title(d), "why": why(d), "fix": rule_fix(r), "langs": r.langs(), "scope": scope_name(r) });
            if !r.tags.is_empty() {
                v["tags"] = json!(r.tags);
            }
            if r.opt_in {
                v["optIn"] = json!(true);
            }
            if r.scope == Scope::Tests {
                v["tests"] = json!(true);
            }
            if r.custom {
                v["custom"] = json!(true);
            }
            v
        })
        .collect();
    json!({ "types": types, "severities": sevs, "ratings": ratings, "rules": rules })
}

/// How to fix a finding of this rule, in the output language.
pub fn rule_fix(r: &Rule) -> &'static str {
    r.custom_fix.unwrap_or_else(|| fix(r.def))
}
