//! Import of test coverage reports.
//!
//! The scanner never runs tests. It only reads a coverage report that the project's own test
//! run left on disk and adds the numbers up: nothing is executed, nothing leaves the machine.
//!
//! Formats: LCOV, Cobertura, JaCoCo, Clover and OpenCover (XML), the Go cover profile and
//! Istanbul JSON (`coverage-final.json`, `coverage-summary.json`). The format comes from the
//! content, never from the file name. The XML ones are read with a small tolerant tag scanner:
//! a report that is cut in the middle or badly formed gives what could be read, never a panic.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

/// Limit of entries in `Coverage::files`.
pub const MAX_FILES: usize = 5_000;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FileCoverage {
    pub file: String,
    pub lines_total: u64,
    pub lines_covered: u64,
    pub branches_total: u64,
    pub branches_covered: u64,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    /// "lcov" | "cobertura" | "jacoco" | "clover" | "opencover" | "go" | "istanbul" | "mixed"
    pub format: &'static str,
    /// Report file(s) it came from, relative paths with "/".
    pub sources: Vec<String>,
    pub lines_total: u64,
    pub lines_covered: u64,
    pub branches_total: u64,
    pub branches_covered: u64,
    /// Per file, sorted by path; at most MAX_FILES entries (the totals still count every file).
    pub files: Vec<FileCoverage>,
}

impl Coverage {
    /// Percentage 0-100 with one decimal; None when the report has no lines.
    pub fn line_rate(&self) -> Option<f64> {
        rate(self.lines_covered, self.lines_total)
    }

    /// Percentage 0-100 with one decimal; None when the report has no branches.
    pub fn branch_rate(&self) -> Option<f64> {
        rate(self.branches_covered, self.branches_total)
    }
}

/// 0.0 and 100.0 only come out when they are exact: 9,999 lines out of 10,000 are 99.9, not a
/// rounded-up 100.
fn rate(covered: u64, total: u64) -> Option<f64> {
    if total == 0 {
        return None;
    }
    let covered = covered.min(total);
    if covered == total {
        return Some(100.0);
    }
    if covered == 0 {
        return Some(0.0);
    }
    let tenths = (covered as f64 / total as f64 * 1000.0).round().clamp(1.0, 999.0);
    Some(tenths / 10.0)
}

// ---------- numbers ----------

/// Lines and branches of one file (or of a whole report) while it is being read.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Nums {
    lines: u64,
    lines_hit: u64,
    branches: u64,
    branches_hit: u64,
}

impl Nums {
    fn of(f: &FileCoverage) -> Nums {
        Nums { lines: f.lines_total, lines_hit: f.lines_covered, branches: f.branches_total, branches_hit: f.branches_covered }
    }

    fn add(&mut self, o: Nums) {
        self.lines = self.lines.saturating_add(o.lines);
        self.lines_hit = self.lines_hit.saturating_add(o.lines_hit);
        self.branches = self.branches.saturating_add(o.branches);
        self.branches_hit = self.branches_hit.saturating_add(o.branches_hit);
    }

    /// What is left after taking `o` away.
    fn minus(self, o: Nums) -> Nums {
        Nums {
            lines: self.lines.saturating_sub(o.lines),
            lines_hit: self.lines_hit.saturating_sub(o.lines_hit),
            branches: self.branches.saturating_sub(o.branches),
            branches_hit: self.branches_hit.saturating_sub(o.branches_hit),
        }
    }

    /// A report cannot cover more than it has.
    fn clamped(self) -> Nums {
        Nums { lines_hit: self.lines_hit.min(self.lines), branches_hit: self.branches_hit.min(self.branches), ..self }
    }

    fn is_empty(self) -> bool {
        self.lines == 0 && self.branches == 0
    }

    fn into_file(self, file: String) -> FileCoverage {
        FileCoverage { file, lines_total: self.lines, lines_covered: self.lines_hit, branches_total: self.branches, branches_covered: self.branches_hit }
    }
}

/// Numbers per file, sorted by path.
type Files = BTreeMap<String, Nums>;

/// What a parser hands back: the files and, when the report has one, its own total line (only
/// used when the report lists no countable file).
type Parsed = (Files, Option<Nums>);

/// A hit counter as the tools write it: an integer, now and then a float or a number too large
/// for 64 bits. A negative one (gcov does that on overflow) counts as "not run".
fn count(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    let f = s.parse::<f64>().ok()?;
    // the cast saturates at the ends of u64
    f.is_finite().then_some(f.max(0.0) as u64)
}

/// How many of the lines (or branches) of a map were run.
fn trues<'a>(values: impl Iterator<Item = &'a bool>) -> u64 {
    values.filter(|v| **v).count() as u64
}

/// A line number.
fn int(s: &str) -> Option<u64> {
    s.trim().parse().ok()
}

/// A path as a report writes it: `\` becomes `/` and a leading `./` goes away. An absolute path
/// stays absolute.
fn norm_path(p: &str) -> String {
    let p = p.trim().replace('\\', "/");
    let mut s = p.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_string()
}

fn is_absolute(p: &str) -> bool {
    p.starts_with('/') || matches!(p.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn assemble(format: &'static str, sources: Vec<String>, files: Files, extra: Nums) -> Coverage {
    let mut total = extra;
    let mut list = Vec::with_capacity(files.len().min(MAX_FILES));
    for (file, n) in files {
        let n = n.clamped();
        total.add(n);
        if list.len() < MAX_FILES {
            list.push(n.into_file(file));
        }
    }
    Coverage {
        format,
        sources,
        lines_total: total.lines,
        lines_covered: total.lines_hit,
        branches_total: total.branches,
        branches_covered: total.branches_hit,
        files: list,
    }
}

// ---------- detection ----------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Format {
    Lcov,
    Cobertura,
    Jacoco,
    Clover,
    OpenCover,
    Go,
    Istanbul,
}

impl Format {
    fn id(self) -> &'static str {
        match self {
            Format::Lcov => "lcov",
            Format::Cobertura => "cobertura",
            Format::Jacoco => "jacoco",
            Format::Clover => "clover",
            Format::OpenCover => "opencover",
            Format::Go => "go",
            Format::Istanbul => "istanbul",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Format::Lcov => "LCOV",
            Format::Cobertura => "Cobertura",
            Format::Jacoco => "JaCoCo",
            Format::Clover => "Clover",
            Format::OpenCover => "OpenCover",
            Format::Go => "Go cover",
            Format::Istanbul => "Istanbul",
        }
    }
}

fn detect(text: &str) -> Option<Format> {
    if text.starts_with('{') {
        return Some(Format::Istanbul);
    }
    if text.starts_with('<') {
        return detect_xml(text);
    }
    if text.lines().next().is_some_and(|l| l.starts_with("mode:")) {
        return Some(Format::Go);
    }
    text.lines().any(|l| l.trim_start().starts_with("SF:")).then_some(Format::Lcov)
}

/// The root element tells the format; Cobertura and Clover share `<coverage>` and are told
/// apart by its attributes or, failing that, by the first elements inside it.
fn detect_xml(text: &str) -> Option<Format> {
    let mut tags = Tags::new(text).filter(|t| !t.close);
    let root = tags.next()?;
    match root.name {
        "report" => Some(Format::Jacoco),
        "CoverageSession" => Some(Format::OpenCover),
        "coverage" => {
            if root.attr("clover").is_some() {
                return Some(Format::Clover);
            }
            if root.attr("line-rate").is_some() || root.attr("lines-valid").is_some() {
                return Some(Format::Cobertura);
            }
            tags.take(20).find_map(|t| match t.name {
                "project" | "testproject" => Some(Format::Clover),
                "sources" | "packages" | "package" | "class" => Some(Format::Cobertura),
                _ => None,
            })
        }
        _ => None,
    }
}

/// Detects the format from the content (not from the file name) and parses it. `name` is only
/// used in error messages and in `sources`.
pub fn parse(name: &str, text: &str) -> Result<Coverage, String> {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    if text.is_empty() {
        return Err(format!("{name}: the coverage report is empty"));
    }
    let Some(format) = detect(text) else {
        return Err(format!(
            "{name}: not a coverage report the scanner can read (it reads LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go cover profiles and Istanbul JSON)"
        ));
    };
    let (files, summary) = match format {
        Format::Lcov => (parse_lcov(text), None),
        Format::Go => (parse_go(text), None),
        Format::Cobertura => parse_cobertura(text),
        Format::Jacoco => parse_jacoco(text),
        Format::Clover => parse_clover(text),
        Format::OpenCover => parse_opencover(text),
        Format::Istanbul => parse_istanbul(text).map_err(|e| format!("{name}: {e}"))?,
    };
    let listed = files.len();
    let mut cov = assemble(format.id(), vec![norm_path(name)], files, Nums::default());
    if cov.lines_total == 0 && cov.branches_total == 0 {
        match summary.map(Nums::clamped).filter(|s| !s.is_empty()) {
            // a report with totals only, no countable file
            Some(s) => {
                cov.lines_total = s.lines;
                cov.lines_covered = s.lines_hit;
                cov.branches_total = s.branches;
                cov.branches_covered = s.branches_hit;
            }
            None if listed == 0 => return Err(format!("{name}: no coverage data in this {} report", format.label())),
            None => {}
        }
    }
    Ok(cov)
}

// ---------- LCOV ----------

/// One `SF:` record. The same file may come in several records (one per test name).
#[derive(Default)]
struct LcovRecord<'a> {
    /// line -> was run
    lines: HashMap<u64, bool>,
    /// "line,block,branch" -> was taken
    branches: HashMap<&'a str, bool>,
    /// LF, LH, BRF, BRH
    summary: Nums,
}

impl<'a> LcovRecord<'a> {
    fn absorb(&mut self, other: LcovRecord<'a>) {
        for (line, hit) in other.lines {
            *self.lines.entry(line).or_default() |= hit;
        }
        for (branch, hit) in other.branches {
            *self.branches.entry(branch).or_default() |= hit;
        }
        let (a, b) = (&mut self.summary, other.summary);
        a.lines = a.lines.max(b.lines);
        a.lines_hit = a.lines_hit.max(b.lines_hit);
        a.branches = a.branches.max(b.branches);
        a.branches_hit = a.branches_hit.max(b.branches_hit);
    }

    /// The DA and BRDA lines are counted; LF, LH, BRF and BRH win when they say more (a report
    /// may carry only those).
    fn nums(&self) -> Nums {
        Nums {
            lines: self.summary.lines.max(self.lines.len() as u64),
            lines_hit: self.summary.lines_hit.max(trues(self.lines.values())),
            branches: self.summary.branches.max(self.branches.len() as u64),
            branches_hit: self.summary.branches_hit.max(trues(self.branches.values())),
        }
    }
}

fn parse_lcov(text: &str) -> Files {
    fn flush<'a>(records: &mut BTreeMap<String, LcovRecord<'a>>, current: Option<(String, LcovRecord<'a>)>) {
        if let Some((path, record)) = current {
            if !path.is_empty() {
                records.entry(path).or_default().absorb(record);
            }
        }
    }

    let mut records: BTreeMap<String, LcovRecord> = BTreeMap::new();
    let mut current: Option<(String, LcovRecord)> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("SF:") {
            flush(&mut records, current.take());
            current = Some((norm_path(path), LcovRecord::default()));
            continue;
        }
        if line == "end_of_record" {
            flush(&mut records, current.take());
            continue;
        }
        let Some((_, record)) = current.as_mut() else { continue };
        let Some((key, value)) = line.split_once(':') else { continue };
        match key {
            // DA:<line>,<hits>[,<checksum>]
            "DA" => {
                let mut parts = value.split(',');
                if let (Some(line), Some(hits)) = (parts.next().and_then(int), parts.next().and_then(count)) {
                    *record.lines.entry(line).or_default() |= hits > 0;
                }
            }
            // BRDA:<line>,<block>,<branch>,<taken>  (taken is "-" when the line never ran)
            "BRDA" => {
                if let Some((branch, taken)) = value.rsplit_once(',') {
                    *record.branches.entry(branch).or_default() |= count(taken).is_some_and(|n| n > 0);
                }
            }
            "LF" => record.summary.lines = count(value).unwrap_or(0),
            "LH" => record.summary.lines_hit = count(value).unwrap_or(0),
            "BRF" => record.summary.branches = count(value).unwrap_or(0),
            "BRH" => record.summary.branches_hit = count(value).unwrap_or(0),
            _ => {}
        }
    }
    flush(&mut records, current.take());
    records.into_iter().map(|(path, record)| (path, record.nums())).collect()
}

// ---------- Go cover profile ----------

/// `path/file.go:12.34,15.2 3 1` = block, number of statements, count. The statement is the unit.
/// A block may repeat (one line per test binary): it is covered when any of them ran it.
fn parse_go(text: &str) -> Files {
    let mut blocks: HashMap<(&str, &str), (u64, bool)> = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("mode:") {
            continue;
        }
        let mut parts = line.rsplitn(3, char::is_whitespace);
        let (Some(hits), Some(statements), Some(place)) = (parts.next().and_then(count), parts.next().and_then(int), parts.next()) else { continue };
        // the path may have ':' of its own (a drive letter): the block comes after the last one
        let Some((file, block)) = place.trim_end().rsplit_once(':') else { continue };
        if file.is_empty() {
            continue;
        }
        let entry = blocks.entry((file, block)).or_insert((statements, false));
        entry.0 = entry.0.max(statements);
        entry.1 |= hits > 0;
    }
    let mut files = Files::new();
    for ((file, _), (statements, covered)) in blocks {
        let n = files.entry(norm_path(file)).or_default();
        n.lines = n.lines.saturating_add(statements);
        if covered {
            n.lines_hit = n.lines_hit.saturating_add(statements);
        }
    }
    files
}

// ---------- XML scanner ----------

/// One tag of the document. Text between tags is never needed by the formats read here.
#[derive(Debug, Clone, Copy)]
struct Tag<'a> {
    /// Element name, without the namespace prefix.
    name: &'a str,
    /// Raw text of the attributes.
    attrs: &'a str,
    /// `</name>`
    close: bool,
    /// `<name ... />`
    empty: bool,
}

impl<'a> Tag<'a> {
    fn attr(&self, key: &str) -> Option<Cow<'a, str>> {
        Attrs { rest: self.attrs }.find(|(name, _)| *name == key).map(|(_, value)| unescape(value))
    }

    /// A counter attribute; 0 when it is missing or not a number.
    fn count(&self, key: &str) -> u64 {
        self.attr(key).and_then(|v| count(&v)).unwrap_or(0)
    }

    fn int(&self, key: &str) -> Option<u64> {
        self.attr(key).and_then(|v| int(&v))
    }
}

/// Tolerant scanner: yields the opening and closing tags in order and skips comments, CDATA,
/// processing instructions and the DOCTYPE. It does not check that the document is well formed.
struct Tags<'a> {
    rest: &'a str,
}

impl<'a> Tags<'a> {
    fn new(text: &'a str) -> Tags<'a> {
        Tags { rest: text }
    }
}

/// What comes after `marker`, or nothing when the document ends before it.
fn after<'a>(text: &'a str, marker: &str) -> &'a str {
    text.split_once(marker).map(|(_, rest)| rest).unwrap_or("")
}

/// Skips `<!DOCTYPE ...>`, with or without an internal subset between `[` and `]`.
fn after_declaration(text: &str) -> &str {
    let Some((head, rest)) = text.split_once('>') else { return "" };
    if head.contains('[') {
        after(after(text, "]"), ">")
    } else {
        rest
    }
}

/// Where the tag ends, counting from just after its `<`: `Ok` with the position of the `>`
/// (one inside a quoted attribute does not count), `Err` with the position of a `<` that shows
/// up first (the first one was loose text, not a tag). None when the document ends before.
fn tag_end(text: &str) -> Option<Result<usize, usize>> {
    let mut quote = 0u8;
    for (i, b) in text.bytes().enumerate() {
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = b,
            b'>' => return Some(Ok(i)),
            b'<' => return Some(Err(i)),
            _ => {}
        }
    }
    None
}

impl<'a> Iterator for Tags<'a> {
    type Item = Tag<'a>;

    fn next(&mut self) -> Option<Tag<'a>> {
        loop {
            let (_, text) = self.rest.split_once('<')?;
            if let Some(comment) = text.strip_prefix("!--") {
                self.rest = after(comment, "-->");
                continue;
            }
            if let Some(cdata) = text.strip_prefix("![CDATA[") {
                self.rest = after(cdata, "]]>");
                continue;
            }
            if let Some(instruction) = text.strip_prefix('?') {
                self.rest = after(instruction, "?>");
                continue;
            }
            if let Some(declaration) = text.strip_prefix('!') {
                self.rest = after_declaration(declaration);
                continue;
            }
            let end = match tag_end(text) {
                Some(Ok(end)) => end,
                Some(Err(stray)) => {
                    self.rest = text.get(stray..).unwrap_or("");
                    continue;
                }
                None => {
                    // cut in the middle of a tag
                    self.rest = "";
                    return None;
                }
            };
            let body = text.get(..end).unwrap_or("");
            self.rest = text.get(end + 1..).unwrap_or("");
            let (close, body) = match body.strip_prefix('/') {
                Some(b) => (true, b),
                None => (false, body),
            };
            let body = body.trim();
            let (empty, body) = match body.strip_suffix('/') {
                Some(b) => (true, b),
                None => (false, body),
            };
            let (name, attrs) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
            let name = name.rsplit(':').next().unwrap_or(name);
            if !name.is_empty() {
                return Some(Tag { name, attrs, close, empty });
            }
        }
    }
}

/// The attributes of a tag as (name, raw value). An attribute cut in the middle ends the list.
struct Attrs<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Attrs<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<(&'a str, &'a str)> {
        loop {
            let (name, text) = self.rest.split_once('=')?;
            let text = text.trim_start();
            // the name is the last word before the '='
            let name = name.split_whitespace().next_back().unwrap_or("");
            let mut chars = text.chars();
            let value = match chars.next() {
                Some(quote @ ('"' | '\'')) => match chars.as_str().split_once(quote) {
                    Some((value, rest)) => {
                        self.rest = rest;
                        value
                    }
                    None => {
                        self.rest = "";
                        return None;
                    }
                },
                // not XML, but a value with no quotes is read up to the next space
                Some(_) => {
                    let (value, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
                    self.rest = rest;
                    value
                }
                None => {
                    self.rest = "";
                    return None;
                }
            };
            if !name.is_empty() {
                return Some((name, value));
            }
        }
    }
}

/// Longest entity name looked for after a `&` (`#x10FFFF` has 8 characters).
const MAX_ENTITY: usize = 10;

/// Decodes the predefined entities and the numeric ones. Whatever is not an entity stays as it is.
fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some((head, tail)) = rest.split_once('&') {
        out.push_str(head);
        let end = tail.bytes().take(MAX_ENTITY + 1).position(|b| b == b';');
        let decoded = end.and_then(|end| Some((entity(tail.get(..end)?)?, tail.get(end + 1..)?)));
        match decoded {
            Some((c, following)) => {
                out.push(c);
                rest = following;
            }
            None => {
                out.push('&');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

/// Levels of nesting that are followed by name. A coverage report has about ten; past this the
/// elements are only counted, so that a document made to nest forever costs nothing more.
const MAX_OPEN: usize = 64;

/// The elements that are open at a point of the document, innermost last. A closing tag that
/// matches nothing is ignored; one that skips levels closes them all.
#[derive(Default)]
struct Open<'a> {
    names: Vec<&'a str>,
    /// Open elements past MAX_OPEN.
    deeper: usize,
}

impl<'a> Open<'a> {
    /// Name of the element the next tag sits directly in ("" at the top or past MAX_OPEN).
    fn parent(&self) -> &'a str {
        if self.deeper > 0 {
            return "";
        }
        self.names.last().copied().unwrap_or("")
    }

    fn inside(&self, name: &str) -> bool {
        self.names.contains(&name)
    }

    fn enter(&mut self, tag: &Tag<'a>) {
        if tag.close || tag.empty {
            return;
        }
        if self.names.len() < MAX_OPEN {
            self.names.push(tag.name);
        } else {
            self.deeper += 1;
        }
    }

    fn leave(&mut self, name: &str) {
        if self.deeper > 0 {
            self.deeper -= 1;
        } else if let Some(at) = self.names.iter().rposition(|n| *n == name) {
            self.names.truncate(at);
        }
    }
}

// ---------- Cobertura ----------

/// One `<line>` of a file: was it run, how many conditions it has and how many were taken.
#[derive(Default, Clone, Copy)]
struct CoberturaLine {
    hit: bool,
    conditions: u64,
    conditions_hit: u64,
}

/// `50% (1/2)` -> (2, 1)
fn conditions(text: &str) -> Option<(u64, u64)> {
    let (_, inner) = text.split_once('(')?;
    let (covered, rest) = inner.split_once('/')?;
    let total = rest.split(')').next()?;
    Some((int(total)?, int(covered)?))
}

/// Counted from the `<line>` elements. A file may come in several `<class>` elements, and a line
/// is listed again inside each `<method>`: a line counts once per file.
fn parse_cobertura(text: &str) -> Parsed {
    let mut files: BTreeMap<String, HashMap<u64, CoberturaLine>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut summary: Option<Nums> = None;
    let mut root = true;
    for tag in Tags::new(text) {
        if root && !tag.close {
            root = false;
            if tag.attr("lines-valid").is_some() {
                summary = Some(Nums {
                    lines: tag.count("lines-valid"),
                    lines_hit: tag.count("lines-covered"),
                    branches: tag.count("branches-valid"),
                    branches_hit: tag.count("branches-covered"),
                });
            }
        }
        match tag.name {
            "class" => {
                current = None;
                if !tag.close && !tag.empty {
                    current = tag.attr("filename").map(|f| norm_path(&f)).filter(|f| !f.is_empty());
                }
                if let Some(file) = &current {
                    files.entry(file.clone()).or_default();
                }
            }
            "line" if !tag.close => {
                let Some(file) = current.as_ref() else { continue };
                let Some(lines) = files.get_mut(file) else { continue };
                let Some(number) = tag.int("number") else { continue };
                let line = lines.entry(number).or_default();
                line.hit |= tag.count("hits") > 0;
                if let Some((total, covered)) = tag.attr("condition-coverage").and_then(|c| conditions(&c)) {
                    line.conditions = line.conditions.max(total);
                    line.conditions_hit = line.conditions_hit.max(covered);
                }
            }
            _ => {}
        }
    }
    let files = files
        .into_iter()
        .map(|(file, lines)| {
            let mut n = Nums { lines: lines.len() as u64, ..Nums::default() };
            for line in lines.values() {
                n.lines_hit += u64::from(line.hit);
                n.branches = n.branches.saturating_add(line.conditions);
                n.branches_hit = n.branches_hit.saturating_add(line.conditions_hit.min(line.conditions));
            }
            (file, n)
        })
        .collect();
    (files, summary)
}

// ---------- JaCoCo ----------

/// One `<sourcefile>`: its own counters and, as a fallback, what its `<line>` rows add up to.
#[derive(Default)]
struct JacocoSource {
    path: String,
    line: Option<(u64, u64)>,
    branch: Option<(u64, u64)>,
    rows: Nums,
}

impl JacocoSource {
    fn nums(&self) -> Nums {
        let (lines, lines_hit) = self.line.unwrap_or((self.rows.lines, self.rows.lines_hit));
        let (branches, branches_hit) = self.branch.unwrap_or((self.rows.branches, self.rows.branches_hit));
        Nums { lines, lines_hit, branches, branches_hit }
    }
}

/// Per file, the LINE and BRANCH counters of each `<sourcefile>` (the path is the package plus
/// the file name). The counters of classes, methods, packages and groups repeat the same lines
/// and are not added. The counters of the report itself are only the fallback.
fn parse_jacoco(text: &str) -> Parsed {
    fn flush(files: &mut Files, source: Option<JacocoSource>) {
        if let Some(source) = source.filter(|s| !s.path.is_empty()) {
            // the same package and file in two groups (modules) are two files with one name
            let n = source.nums();
            files.entry(source.path).or_default().add(n);
        }
    }

    let mut files = Files::new();
    let mut open = Open::default();
    let mut package = String::new();
    let mut source: Option<JacocoSource> = None;
    let mut report = Nums::default();
    for tag in Tags::new(text) {
        if tag.close {
            match tag.name {
                "sourcefile" => flush(&mut files, source.take()),
                "package" => package.clear(),
                _ => {}
            }
            open.leave(tag.name);
            continue;
        }
        let parent = open.parent();
        match tag.name {
            "package" => {
                package = tag.attr("name").map(|n| norm_path(&n)).unwrap_or_default();
                if tag.empty {
                    package.clear();
                }
            }
            "sourcefile" => {
                flush(&mut files, source.take());
                let name = tag.attr("name").map(|n| norm_path(&n)).unwrap_or_default();
                if !name.is_empty() {
                    let path = if package.is_empty() { name } else { format!("{}/{name}", package.trim_end_matches('/')) };
                    source = Some(JacocoSource { path, ..JacocoSource::default() });
                }
                if tag.empty {
                    flush(&mut files, source.take());
                }
            }
            "counter" => {
                let (missed, covered) = (tag.count("missed"), tag.count("covered"));
                let pair = (missed.saturating_add(covered), covered);
                let kind = tag.attr("type").unwrap_or_default();
                match (parent, &*kind, source.as_mut()) {
                    ("sourcefile", "LINE", Some(s)) => s.line = Some(pair),
                    ("sourcefile", "BRANCH", Some(s)) => s.branch = Some(pair),
                    ("report", "LINE", _) => (report.lines, report.lines_hit) = pair,
                    ("report", "BRANCH", _) => (report.branches, report.branches_hit) = pair,
                    _ => {}
                }
            }
            // <line nr="3" mi="0" ci="2" mb="1" cb="1"/>: missed and covered instructions and branches
            "line" if parent == "sourcefile" => {
                if let Some(s) = source.as_mut() {
                    let (covered, missed) = (tag.count("cb"), tag.count("mb"));
                    s.rows.add(Nums { lines: 1, lines_hit: u64::from(tag.count("ci") > 0), branches: covered.saturating_add(missed), branches_hit: covered });
                }
            }
            _ => {}
        }
        open.enter(&tag);
    }
    flush(&mut files, source.take());
    (files, (!report.is_empty()).then_some(report))
}

// ---------- Clover ----------

/// One `<file>`: its `<metrics>` and, as a fallback, what its `<line>` rows add up to.
#[derive(Default)]
struct CloverFile {
    path: String,
    metrics: Option<Nums>,
    rows: Nums,
}

fn clover_metrics(tag: &Tag) -> Nums {
    Nums {
        lines: tag.count("statements"),
        lines_hit: tag.count("coveredstatements"),
        branches: tag.count("conditionals"),
        branches_hit: tag.count("coveredconditionals"),
    }
}

/// Per file, the `<metrics>` that sits directly in `<file>` (PHPUnit also writes one per class
/// inside the file): statements are the unit. The `<testproject>` part, which is the coverage of
/// the test code itself, is left out. The metrics of `<project>` are only the fallback.
fn parse_clover(text: &str) -> Parsed {
    fn flush(files: &mut Files, file: Option<CloverFile>) {
        if let Some(file) = file.filter(|f| !f.path.is_empty()) {
            files.entry(file.path).or_default().add(file.metrics.unwrap_or(file.rows));
        }
    }

    let mut files = Files::new();
    let mut open = Open::default();
    let mut file: Option<CloverFile> = None;
    let mut project: Option<Nums> = None;
    for tag in Tags::new(text) {
        if tag.close {
            if tag.name == "file" {
                flush(&mut files, file.take());
            }
            open.leave(tag.name);
            continue;
        }
        let parent = open.parent();
        match tag.name {
            "file" => {
                flush(&mut files, file.take());
                if !open.inside("testproject") {
                    // OpenClover: name="A.java" path="/src/A.java"; PHPUnit: only name, with the whole path
                    let path = tag.attr("path").filter(|p| !p.trim().is_empty()).or_else(|| tag.attr("name")).map(|p| norm_path(&p)).unwrap_or_default();
                    file = Some(CloverFile { path, ..CloverFile::default() });
                }
                if tag.empty {
                    flush(&mut files, file.take());
                }
            }
            "metrics" => match (parent, file.as_mut()) {
                ("file", Some(f)) => f.metrics = Some(clover_metrics(&tag)),
                ("project", _) if project.is_none() => project = Some(clover_metrics(&tag)),
                _ => {}
            },
            // <line num="3" count="2" type="stmt"/>, <line num="4" type="cond" truecount="1" falsecount="0"/>
            "line" => {
                if let Some(f) = file.as_mut() {
                    match &*tag.attr("type").unwrap_or_default() {
                        "stmt" => f.rows.add(Nums { lines: 1, lines_hit: u64::from(tag.count("count") > 0), ..Nums::default() }),
                        "cond" => {
                            let taken = u64::from(tag.count("truecount") > 0) + u64::from(tag.count("falsecount") > 0);
                            f.rows.add(Nums { branches: 2, branches_hit: taken, ..Nums::default() });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        open.enter(&tag);
    }
    flush(&mut files, file.take());
    (files, project)
}

// ---------- OpenCover ----------

/// OpenCover marks compiler-generated code with this line number (0xFEEFEE).
const HIDDEN_LINE: u64 = 0x00FE_EFEE;

#[derive(Default)]
struct OpenCoverFile {
    /// start line -> was visited
    lines: HashMap<u64, bool>,
    /// (start line, path, offset, end offset) -> was visited
    branches: HashMap<[u64; 4], bool>,
}

/// Per file, the lines that have a sequence point (covered when any of its points was visited)
/// and the branch points. The points refer to the file by `fileid` or, in older reports, by the
/// `<FileRef>` of their method. The `<Summary>` of the session is only the fallback.
fn parse_opencover(text: &str) -> Parsed {
    let mut files: BTreeMap<String, OpenCoverFile> = BTreeMap::new();
    let mut paths: HashMap<String, String> = HashMap::new();
    let mut open = Open::default();
    let mut method_file: Option<String> = None;
    let mut session: Option<Nums> = None;
    for tag in Tags::new(text) {
        if tag.close {
            if tag.name == "Method" {
                method_file = None;
            }
            open.leave(tag.name);
            continue;
        }
        match tag.name {
            "File" => {
                if let (Some(uid), Some(path)) = (tag.attr("uid"), tag.attr("fullPath")) {
                    let path = norm_path(&path);
                    if !path.is_empty() {
                        files.entry(path.clone()).or_default();
                        paths.insert(uid.into_owned(), path);
                    }
                }
            }
            "Method" => method_file = None,
            "FileRef" => method_file = tag.attr("uid").map(Cow::into_owned),
            "Summary" if session.is_none() && open.parent() == "CoverageSession" => {
                session = Some(Nums {
                    lines: tag.count("numSequencePoints"),
                    lines_hit: tag.count("visitedSequencePoints"),
                    branches: tag.count("numBranchPoints"),
                    branches_hit: tag.count("visitedBranchPoints"),
                });
            }
            "SequencePoint" | "BranchPoint" => {
                let Some(uid) = tag.attr("fileid").or(method_file.as_deref().map(Cow::Borrowed)) else { continue };
                let Some(path) = paths.get(&*uid) else { continue };
                let Some(file) = files.get_mut(path) else { continue };
                let Some(line) = tag.int("sl").filter(|l| *l != HIDDEN_LINE) else { continue };
                let visited = tag.count("vc") > 0;
                if tag.name == "SequencePoint" {
                    *file.lines.entry(line).or_default() |= visited;
                } else {
                    let at = |key: &str| tag.int(key).unwrap_or(0);
                    *file.branches.entry([line, at("path"), at("offset"), at("offsetend")]).or_default() |= visited;
                }
            }
            _ => {}
        }
        open.enter(&tag);
    }
    let files = files
        .into_iter()
        .map(|(path, f)| {
            let n = Nums { lines: f.lines.len() as u64, lines_hit: trues(f.lines.values()), branches: f.branches.len() as u64, branches_hit: trues(f.branches.values()) };
            (path, n)
        })
        .collect();
    (files, session)
}

// ---------- Istanbul JSON ----------

fn json_count(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f.max(0.0) as u64))
}

/// An entry of `coverage-summary.json`: `{"lines": {"total": 10, "covered": 8, ...}, "branches": {...}}`.
fn istanbul_summary(entry: &Value) -> Option<Nums> {
    let pair = |key: &str| -> Option<(u64, u64)> {
        let v = entry.get(key)?;
        Some((json_count(v.get("total")?)?, v.get("covered").and_then(json_count).unwrap_or(0)))
    };
    let (lines, lines_hit) = pair("lines")?;
    let (branches, branches_hit) = pair("branches").unwrap_or((0, 0));
    Some(Nums { lines, lines_hit, branches, branches_hit })
}

/// An entry of `coverage-final.json`. Lines the way Istanbul itself counts them: a line is the
/// start line of a statement and is covered when any statement that starts on it ran. A
/// statement with no position in `statementMap` counts on its own.
fn istanbul_final(entry: &Value) -> Option<Nums> {
    let statements = entry.get("s")?.as_object()?;
    let positions = entry.get("statementMap").and_then(Value::as_object);
    let mut lines: HashMap<u64, bool> = HashMap::new();
    let mut n = Nums::default();
    for (id, hits) in statements {
        let hit = json_count(hits).is_some_and(|h| h > 0);
        let line = positions.and_then(|p| p.get(id)).and_then(|s| s.get("start")).and_then(|s| s.get("line")).and_then(json_count);
        match line {
            Some(line) => *lines.entry(line).or_default() |= hit,
            None => n.add(Nums { lines: 1, lines_hit: u64::from(hit), ..Nums::default() }),
        }
    }
    n.add(Nums { lines: lines.len() as u64, lines_hit: trues(lines.values()), ..Nums::default() });
    // "b": {"0": [1, 0]}: one counter per way out of each branch
    for ways in entry.get("b").and_then(Value::as_object).into_iter().flat_map(|b| b.values()).filter_map(Value::as_array) {
        let taken = ways.iter().filter(|w| json_count(w).is_some_and(|h| h > 0)).count();
        n.add(Nums { branches: ways.len() as u64, branches_hit: taken as u64, ..Nums::default() });
    }
    Some(n)
}

fn parse_istanbul(text: &str) -> Result<Parsed, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON ({e})"))?;
    let mut files = Files::new();
    let mut total = None;
    let mut known = false;
    for (key, entry) in root.as_object().into_iter().flatten() {
        if let Some(n) = istanbul_summary(entry) {
            known = true;
            if key.as_str() == "total" {
                total = Some(n);
            } else {
                files.insert(norm_path(key), n);
            }
        } else if let Some(n) = istanbul_final(entry) {
            known = true;
            files.insert(norm_path(key), n);
        }
    }
    if !known {
        return Err("this JSON is not an Istanbul coverage report (coverage-final.json or coverage-summary.json)".into());
    }
    files.remove("");
    Ok((files, total))
}

// ---------- merge ----------

/// How many folders of an absolute path may be part of the relative path it is matched with.
const MAX_TAIL: usize = 32;

/// One reporter writes a file with its absolute path and another relative to the project (Jest
/// leaves `lcov.info` with relative paths next to `clover.xml` and `coverage-final.json` with
/// absolute ones). Maps an absolute path to the relative path that is its longest tail, when
/// there is no doubt: one absolute path only for that relative one, and no report with both.
fn aliases(list: &[Coverage]) -> HashMap<&str, &str> {
    let reports: Vec<HashSet<&str>> = list.iter().map(|c| c.files.iter().map(|f| f.file.as_str()).collect()).collect();
    let relative: HashSet<&str> = reports.iter().flatten().copied().filter(|p| !is_absolute(p)).collect();
    let absolute: HashSet<&str> = reports.iter().flatten().copied().filter(|p| is_absolute(p)).collect();
    if relative.is_empty() || absolute.is_empty() {
        return HashMap::new();
    }
    // relative path -> the absolute paths that end with it
    let mut claims: HashMap<&str, Vec<&str>> = HashMap::new();
    for path in absolute {
        // the longest tail first; only the last MAX_TAIL folders are tried
        let cuts: Vec<usize> = path.rmatch_indices('/').take(MAX_TAIL).map(|(i, _)| i).collect();
        let tail = cuts.iter().rev().filter_map(|i| path.get(i + 1..)).find(|tail| relative.contains(tail));
        if let Some(tail) = tail {
            claims.entry(tail).or_default().push(path);
        }
    }
    claims
        .into_iter()
        .filter_map(|(tail, paths)| match paths.as_slice() {
            [one] if !reports.iter().any(|r| r.contains(one) && r.contains(&tail)) => Some((*one, tail)),
            _ => None,
        })
        .collect()
}

/// Adds up several reports. A file that is in more than one report counts once: its lines come
/// from the report that covers the most of them (the total and the covered from the same report,
/// so the pair stays coherent when two tools count differently), and the same for its branches.
/// The files a report counts but does not list (those past MAX_FILES) cannot be matched with
/// anything: they are added as they are.
pub fn merge(list: Vec<Coverage>) -> Option<Coverage> {
    if list.len() < 2 {
        return list.into_iter().next();
    }
    let first = list.first()?.format;
    let format = if list.iter().all(|c| c.format == first) { first } else { "mixed" };
    let mut sources: Vec<String> = Vec::new();
    for source in list.iter().flat_map(|c| &c.sources) {
        if !sources.contains(source) {
            sources.push(source.clone());
        }
    }
    let alias = aliases(&list);
    let mut files = Files::new();
    let mut extra = Nums::default();
    for report in &list {
        let mut listed = Nums::default();
        for f in &report.files {
            let n = Nums::of(f).clamped();
            listed.add(n);
            let path = alias.get(f.file.as_str()).copied().unwrap_or(f.file.as_str());
            let best = files.entry(path.to_string()).or_default();
            if (n.lines_hit, n.lines) > (best.lines_hit, best.lines) {
                (best.lines, best.lines_hit) = (n.lines, n.lines_hit);
            }
            if (n.branches_hit, n.branches) > (best.branches_hit, best.branches) {
                (best.branches, best.branches_hit) = (n.branches, n.branches_hit);
            }
        }
        // what the report counts beyond the files it lists (those past MAX_FILES, or totals only)
        let whole = Nums { lines: report.lines_total, lines_hit: report.lines_covered, branches: report.branches_total, branches_hit: report.branches_covered };
        extra.add(whole.minus(listed).clamped());
    }
    Some(assemble(format, sources, files, extra))
}

// ---------- discovery ----------

/// File names the coverage tools use by default.
const REPORT_NAMES: [&str; 15] = [
    "lcov.info",
    "coverage.xml",
    "cobertura.xml",
    "cobertura-coverage.xml",
    "coverage.cobertura.xml",
    "jacoco.xml",
    "jacocoTestReport.xml",
    "clover.xml",
    "opencover.xml",
    "coverage.opencover.xml",
    "coverage.out",
    "cover.out",
    "c.out",
    "coverage-final.json",
    "coverage-summary.json",
];

/// Folders that never hold the project's own report.
const SKIP_DIRS: [&str; 3] = ["node_modules", ".git", "vendor"];

/// How many folders below the root are looked into (`a/b/c/lcov.info` is found).
const MAX_DEPTH: usize = 3;

/// Report folders of the build tools. One that starts within MAX_DEPTH is followed to its end
/// even when that is deeper (`build/reports/jacoco/test`). `*` is any one folder.
const REPORT_CHAINS: [&[&str]; 4] = [&["target", "site", "jacoco"], &["target", "site", "jacoco-aggregate"], &["build", "reports", "jacoco", "*"], &["TestResults", "*"]];

const MAX_FOUND: usize = 20;

/// Folders opened at most, so that a very wide tree does not turn this into a full walk.
const MAX_DIRS: usize = 2_000;

/// Is this folder (given as its path below the root) part of a known report folder that starts
/// within MAX_DEPTH?
fn on_report_chain(folders: &[String]) -> bool {
    REPORT_CHAINS.iter().any(|chain| {
        (2..=chain.len().min(folders.len())).any(|taken| {
            let start = folders.len() - taken;
            start < MAX_DEPTH && folders.iter().skip(start).zip(chain.iter()).all(|(have, want)| *want == "*" || have.eq_ignore_ascii_case(want))
        })
    })
}

/// Well-known report locations under `root`, without walking the whole tree: the report file
/// names in the root and in the folders up to MAX_DEPTH levels below it (`coverage/`,
/// `htmlcov/`, `target/site/jacoco/`, `TestResults/<run>/`, a package of a monorepo...), plus
/// the deeper end of the report folders of the build tools (`build/reports/jacoco/test/`).
/// `node_modules`, `.git` and `vendor` are skipped and links are not followed.
/// Returns relative paths with "/", sorted, at most 20 (the ones closest to the root).
pub fn discover(root: &Path) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut level: Vec<(PathBuf, Vec<String>)> = vec![(root.to_path_buf(), Vec::new())];
    let mut opened = 0;
    'walk: while !level.is_empty() {
        let mut next = Vec::new();
        for (dir, folders) in level {
            if opened >= MAX_DIRS {
                break 'walk;
            }
            opened += 1;
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            // (name, is a folder); a link is neither
            let mut names: Vec<(String, bool)> = entries
                .flatten()
                .filter_map(|e| {
                    let kind = e.file_type().ok()?;
                    let name = e.file_name().into_string().ok()?;
                    (kind.is_file() || kind.is_dir()).then_some((name, kind.is_dir()))
                })
                .collect();
            names.sort();
            for (name, is_dir) in names {
                if !is_dir {
                    if REPORT_NAMES.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                        found.push(folders.iter().map(String::as_str).chain([name.as_str()]).collect::<Vec<_>>().join("/"));
                        if found.len() >= MAX_FOUND {
                            break 'walk;
                        }
                    }
                    continue;
                }
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                let path = dir.join(&name);
                let mut below = folders.clone();
                below.push(name);
                if below.len() <= MAX_DEPTH || on_report_chain(&below) {
                    next.push((path, below));
                }
            }
        }
        level = next;
    }
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file<'a>(cov: &'a Coverage, path: &str) -> &'a FileCoverage {
        cov.files.iter().find(|f| f.file == path).unwrap_or_else(|| panic!("{path} is not in {:?}", cov.files))
    }

    fn nums(f: &FileCoverage) -> (u64, u64, u64, u64) {
        (f.lines_total, f.lines_covered, f.branches_total, f.branches_covered)
    }

    fn totals(c: &Coverage) -> (u64, u64, u64, u64) {
        (c.lines_total, c.lines_covered, c.branches_total, c.branches_covered)
    }

    const LCOV: &str = "TN:\nSF:src/app.js\nFN:1,main\nFNDA:1,main\nFNF:1\nFNH:1\nDA:1,1\nDA:2,1\nDA:3,0\nDA:5,4\nLF:4\nLH:3\nBRDA:2,0,0,1\nBRDA:2,0,1,0\nBRF:2\nBRH:1\nend_of_record\nTN:\nSF:.\\src\\util\\math.js\nDA:1,2,abc123\nDA:2,0\nBRDA:1,0,0,-\nBRDA:1,0,1,-\nend_of_record\n";

    const COBERTURA: &str = r#"<?xml version="1.0" ?>
<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">
<coverage version="7.4.0" timestamp="1700000000000" lines-valid="6" lines-covered="4" line-rate="0.6667" branches-valid="2" branches-covered="1" branch-rate="0.5" complexity="0">
  <!-- Generated by coverage.py: https://coverage.readthedocs.io -->
  <sources>
    <source>/home/dev/proj</source>
  </sources>
  <packages>
    <package name="app" line-rate="0.6667" branch-rate="0.5" complexity="0">
      <classes>
        <class name="main.py" filename="app/main.py" complexity="0" line-rate="0.75" branch-rate="0.5">
          <methods>
            <method name="run" signature="(a &gt; b)">
              <lines>
                <line number="1" hits="3"/>
              </lines>
            </method>
          </methods>
          <lines>
            <line number="1" hits="3"/>
            <line number="2" hits="1" branch="true" condition-coverage="50% (1/2)" missing-branches="exit"/>
            <line number="4" hits="0"/>
          </lines>
        </class>
        <class name="main.py/Inner" filename="app/main.py" complexity="0" line-rate="1" branch-rate="0">
          <methods/>
          <lines>
            <line number="4" hits="2"/>
            <line number="9" hits="1"/>
          </lines>
        </class>
        <class name="util.py" filename="app\util.py" complexity="0" line-rate="0" branch-rate="0">
          <methods/>
          <lines>
            <line number="1" hits="0"/>
            <line number="2" hits="0"/>
          </lines>
        </class>
      </classes>
    </package>
  </packages>
</coverage>
"#;

    const JACOCO: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">
<report name="demo">
  <sessioninfo id="host-1a2b" start="1700000000000" dump="1700000001000"/>
  <package name="com/x">
    <class name="com/x/A" sourcefilename="A.java">
      <method name="&lt;init&gt;" desc="()V" line="3">
        <counter type="INSTRUCTION" missed="0" covered="3"/>
        <counter type="LINE" missed="0" covered="1"/>
      </method>
      <counter type="LINE" missed="3" covered="7"/>
      <counter type="BRANCH" missed="1" covered="3"/>
    </class>
    <sourcefile name="A.java">
      <line nr="3" mi="0" ci="3" mb="0" cb="0"/>
      <line nr="5" mi="4" ci="0" mb="1" cb="3"/>
      <counter type="INSTRUCTION" missed="12" covered="30"/>
      <counter type="BRANCH" missed="1" covered="3"/>
      <counter type="LINE" missed="3" covered="7"/>
    </sourcefile>
    <sourcefile name="B.java">
      <counter type="LINE" missed="5" covered="0"/>
    </sourcefile>
    <counter type="LINE" missed="8" covered="7"/>
    <counter type="BRANCH" missed="1" covered="3"/>
  </package>
  <counter type="LINE" missed="8" covered="7"/>
  <counter type="BRANCH" missed="1" covered="3"/>
</report>
"#;

    const CLOVER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<coverage generated="1700000000000" clover="3.2.0">
  <project timestamp="1700000000000" name="All files">
    <metrics statements="14" coveredstatements="9" conditionals="6" coveredconditionals="3" methods="4" coveredmethods="3" elements="24" coveredelements="15" complexity="0" loc="14" ncloc="14" packages="1" files="2" classes="2"/>
    <package name="src">
      <metrics statements="14" coveredstatements="9" conditionals="6" coveredconditionals="3" methods="4" coveredmethods="3"/>
      <file name="a.js" path="C:\proj\src\a.js">
        <metrics statements="10" coveredstatements="8" conditionals="4" coveredconditionals="2" methods="3" coveredmethods="2"/>
        <line num="1" count="1" type="stmt"/>
        <line num="2" count="0" type="cond" truecount="1" falsecount="0"/>
      </file>
      <file name="b.js" path="C:\proj\src\b.js">
        <metrics statements="4" coveredstatements="1" conditionals="2" coveredconditionals="1" methods="1" coveredmethods="1"/>
      </file>
    </package>
  </project>
  <testproject timestamp="1700000000000" name="tests">
    <metrics statements="50" coveredstatements="50" conditionals="0" coveredconditionals="0"/>
    <package name="test">
      <file name="a.test.js" path="C:\proj\test\a.test.js">
        <metrics statements="50" coveredstatements="50" conditionals="0" coveredconditionals="0"/>
      </file>
    </package>
  </testproject>
</coverage>
"#;

    /// PHPUnit: no `clover` attribute, the path in `name`, and metrics of each class before those of the file.
    const CLOVER_PHPUNIT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<coverage generated="1700000000">
  <project timestamp="1700000000">
    <file name="/app/src/Billing.php">
      <class name="App\Billing" namespace="global">
        <metrics complexity="3" methods="2" coveredmethods="1" conditionals="0" coveredconditionals="0" statements="5" coveredstatements="3" elements="7" coveredelements="4"/>
      </class>
      <line num="10" type="method" name="total" visibility="public" complexity="1" crap="1" count="2"/>
      <line num="12" type="stmt" count="2"/>
      <line num="13" type="stmt" count="0"/>
      <metrics loc="40" ncloc="30" classes="1" methods="2" coveredmethods="1" conditionals="0" coveredconditionals="0" statements="6" coveredstatements="4" elements="8" coveredelements="5"/>
    </file>
    <file name="/app/src/Plain.php">
      <line num="3" type="stmt" count="1"/>
      <line num="4" type="stmt" count="0"/>
      <line num="5" type="stmt" count="1"/>
    </file>
    <metrics files="2" loc="50" ncloc="38" classes="1" methods="2" coveredmethods="1" conditionals="0" coveredconditionals="0" statements="9" coveredstatements="6" elements="11" coveredelements="7"/>
  </project>
</coverage>
"#;

    /// coverlet's `opencover` output.
    const OPENCOVER: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<CoverageSession>
  <Summary numSequencePoints="5" visitedSequencePoints="3" numBranchPoints="2" visitedBranchPoints="1" sequenceCoverage="60" branchCoverage="50" maxCyclomaticComplexity="2" minCyclomaticComplexity="1" visitedClasses="1" numClasses="1" visitedMethods="1" numMethods="2" />
  <Modules>
    <Module hash="A1B2C3D4-0000-0000-0000-000000000000">
      <ModulePath>App.dll</ModulePath>
      <ModuleTime>2026-01-01T00:00:00</ModuleTime>
      <ModuleName>App</ModuleName>
      <Files>
        <File uid="1" fullPath="C:\src\App\Calc.cs" />
        <File uid="2" fullPath="C:\src\App\Text.cs" />
      </Files>
      <Classes>
        <Class>
          <Summary numSequencePoints="5" visitedSequencePoints="3" numBranchPoints="2" visitedBranchPoints="1" />
          <FullName>App.Calc</FullName>
          <Methods>
            <Method visited="true" cyclomaticComplexity="2" nPathComplexity="2" sequenceCoverage="100" branchCoverage="50" isConstructor="false" isStatic="false" isGetter="false" isSetter="false">
              <Summary numSequencePoints="3" visitedSequencePoints="3" numBranchPoints="2" visitedBranchPoints="1" />
              <MetadataToken>100663297</MetadataToken>
              <Name>System.Int32 App.Calc::Max(System.Int32,System.Int32)</Name>
              <FileRef uid="1" />
              <SequencePoints>
                <SequencePoint vc="2" uspid="12" ordinal="0" sl="12" sc="1" el="12" ec="2" bec="2" bev="1" fileid="1" />
                <SequencePoint vc="2" uspid="13" ordinal="1" sl="13" sc="1" el="13" ec="2" bec="0" bev="0" fileid="1" />
                <SequencePoint vc="0" uspid="12" ordinal="2" sl="12" sc="9" el="12" ec="20" bec="0" bev="0" fileid="1" />
                <SequencePoint vc="1" uspid="15" ordinal="3" sl="15" sc="1" el="15" ec="2" bec="0" bev="0" />
              </SequencePoints>
              <BranchPoints>
                <BranchPoint vc="2" uspid="12" ordinal="0" path="0" offset="5" offsetend="7" sl="12" fileid="1" />
                <BranchPoint vc="0" uspid="12" ordinal="1" path="1" offset="5" offsetend="11" sl="12" fileid="1" />
              </BranchPoints>
              <MethodPoint vc="2" uspid="12" p8:type="SequencePoint" ordinal="0" offset="0" sc="1" sl="12" el="12" ec="2" bec="2" bev="1" fileid="1" xmlns:p8="xsi" />
            </Method>
            <Method visited="false" cyclomaticComplexity="1" nPathComplexity="1" sequenceCoverage="0" branchCoverage="0" isConstructor="false" isStatic="true" isGetter="false" isSetter="false">
              <Summary numSequencePoints="2" visitedSequencePoints="0" numBranchPoints="0" visitedBranchPoints="0" />
              <Name>System.String App.Text::Trim(System.String)</Name>
              <FileRef uid="2" />
              <SequencePoints>
                <SequencePoint vc="0" uspid="20" ordinal="0" sl="20" sc="1" el="20" ec="2" bec="0" bev="0" fileid="2" />
                <SequencePoint vc="0" uspid="21" ordinal="1" sl="21" sc="1" el="21" ec="2" bec="0" bev="0" fileid="2" />
                <SequencePoint vc="0" uspid="22" ordinal="2" sl="16707566" sc="1" el="16707566" ec="2" bec="0" bev="0" fileid="2" />
              </SequencePoints>
              <BranchPoints />
              <MethodPoint vc="0" uspid="20" ordinal="0" offset="0" sl="20" fileid="2" />
            </Method>
          </Methods>
        </Class>
      </Classes>
    </Module>
  </Modules>
</CoverageSession>
"#;

    const GO: &str = "mode: count\ngithub.com/acme/app/pkg/a.go:12.34,15.2 3 1\ngithub.com/acme/app/pkg/a.go:17.2,19.16 2 0\ngithub.com/acme/app/pkg/b.go:5.13,7.2 1 0\ngithub.com/acme/app/pkg/b.go:9.20,11.2 4 7\nmode: count\ngithub.com/acme/app/pkg/a.go:12.34,15.2 3 0\ngithub.com/acme/app/pkg/a.go:17.2,19.16 2 5\n";

    const ISTANBUL_SUMMARY: &str = r#"{"total": {"lines":{"total":30,"covered":21,"skipped":0,"pct":70},"statements":{"total":34,"covered":24,"skipped":0,"pct":70.58},"functions":{"total":6,"covered":5,"skipped":0,"pct":83.33},"branches":{"total":8,"covered":4,"skipped":0,"pct":50}}
,"/home/dev/proj/src/a.js": {"lines":{"total":20,"covered":18,"skipped":0,"pct":90},"functions":{"total":4,"covered":4,"skipped":0,"pct":100},"statements":{"total":22,"covered":20,"skipped":0,"pct":90.9},"branches":{"total":8,"covered":4,"skipped":0,"pct":50}}
,"/home/dev/proj/src/b.js": {"lines":{"total":10,"covered":3,"skipped":0,"pct":30},"functions":{"total":2,"covered":1,"skipped":0,"pct":50},"statements":{"total":12,"covered":4,"skipped":0,"pct":33.33},"branches":{"total":0,"covered":0,"skipped":0,"pct":"Unknown"}}
}"#;

    const ISTANBUL_FINAL: &str = r#"{
  "/home/dev/proj/src/a.js": {
    "path": "/home/dev/proj/src/a.js",
    "statementMap": {
      "0": {"start": {"line": 1, "column": 0}, "end": {"line": 1, "column": 30}},
      "1": {"start": {"line": 3, "column": 2}, "end": {"line": 3, "column": 12}},
      "2": {"start": {"line": 3, "column": 14}, "end": {"line": 3, "column": 24}},
      "3": {"start": {"line": 5, "column": 2}, "end": {"line": 7, "column": 3}}
    },
    "fnMap": {"0": {"name": "f", "decl": {"start": {"line": 2, "column": 9}, "end": {"line": 2, "column": 10}}, "loc": {"start": {"line": 2, "column": 14}, "end": {"line": 8, "column": 1}}, "line": 2}},
    "branchMap": {"0": {"loc": {"start": {"line": 5, "column": 2}, "end": {"line": 7, "column": 3}}, "type": "if", "locations": [{"start": {"line": 5, "column": 2}, "end": {"line": 7, "column": 3}}, {"start": {}, "end": {}}], "line": 5}},
    "s": {"0": 1, "1": 0, "2": 4, "3": 0},
    "f": {"0": 1},
    "b": {"0": [0, 1]},
    "_coverageSchema": "1a1c01bbd47fc00a2c39e90264f33305004495a9",
    "hash": "a1b2c3"
  },
  "C:\\proj\\src\\b.js": {
    "path": "C:\\proj\\src\\b.js",
    "statementMap": {"0": {"start": {"line": 1, "column": 0}, "end": {"line": 1, "column": 9}}, "1": {"start": {"line": 2, "column": 0}, "end": {"line": 2, "column": 9}}},
    "fnMap": {},
    "branchMap": {},
    "s": {"0": 0, "1": 0},
    "f": {},
    "b": {}
  }
}"#;

    #[test]
    fn rates_have_one_decimal_and_do_not_round_up_to_100() {
        let cov = |covered, total| Coverage { lines_total: total, lines_covered: covered, branches_total: total, branches_covered: covered, ..Default::default() };
        assert_eq!(cov(0, 0).line_rate(), None);
        assert_eq!(cov(0, 0).branch_rate(), None);
        assert_eq!(cov(2, 3).line_rate(), Some(66.7));
        assert_eq!(cov(1, 3).branch_rate(), Some(33.3));
        assert_eq!(cov(10, 10).line_rate(), Some(100.0));
        assert_eq!(cov(0, 10).line_rate(), Some(0.0));
        assert_eq!(cov(9_999, 10_000).line_rate(), Some(99.9));
        assert_eq!(cov(1, 10_000).line_rate(), Some(0.1));
        // more covered than there is (a broken report) is still 100
        assert_eq!(cov(12, 10).line_rate(), Some(100.0));
    }

    #[test]
    fn lcov() {
        let cov = parse("coverage\\lcov.info", LCOV).unwrap();
        assert_eq!(cov.format, "lcov");
        assert_eq!(cov.sources, ["coverage/lcov.info"]);
        assert_eq!(cov.files.iter().map(|f| f.file.as_str()).collect::<Vec<_>>(), ["src/app.js", "src/util/math.js"]);
        assert_eq!(nums(file(&cov, "src/app.js")), (4, 3, 2, 1));
        // no LF/LH/BRF/BRH: counted from the DA and BRDA lines
        assert_eq!(nums(file(&cov, "src/util/math.js")), (2, 1, 2, 0));
        assert_eq!(totals(&cov), (6, 4, 4, 1));
        assert_eq!(cov.line_rate(), Some(66.7));
        assert_eq!(cov.branch_rate(), Some(25.0));
    }

    #[test]
    fn lcov_same_file_in_two_records_counts_once() {
        let text = "TN:unit\nSF:src/a.c\nDA:1,1\nDA:2,0\nDA:3,0\nLF:3\nLH:1\nend_of_record\nTN:integration\nSF:src/a.c\nDA:1,0\nDA:2,5\nDA:3,0\nLF:3\nLH:1\nend_of_record\n";
        let cov = parse("lcov.info", text).unwrap();
        assert_eq!(cov.files.len(), 1);
        assert_eq!(totals(&cov), (3, 2, 0, 0));
        // totals only, bad lines in the middle, a record that never ends
        let cov = parse("lcov.info", "SF:a.c\nLF:10\nLH:4\nBRF:2\nBRH:2\nend_of_record\nDA:9,9\nSF:b.c\nDA:x,1\nDA:1\nDA:2,-3\nDA:3,1e3\nBRDA:broken\n").unwrap();
        assert_eq!(nums(file(&cov, "a.c")), (10, 4, 2, 2));
        assert_eq!(nums(file(&cov, "b.c")), (2, 1, 0, 0));
    }

    #[test]
    fn cobertura() {
        let cov = parse("coverage.xml", COBERTURA).unwrap();
        assert_eq!(cov.format, "cobertura");
        // two <class> for the same file, and the line of the <method> listed again: once each
        assert_eq!(nums(file(&cov, "app/main.py")), (4, 4, 2, 1));
        assert_eq!(nums(file(&cov, "app/util.py")), (2, 0, 0, 0));
        assert_eq!(cov.files.len(), 2);
        assert_eq!(totals(&cov), (6, 4, 2, 1));
        assert_eq!(cov.line_rate(), Some(66.7));
        assert_eq!(cov.branch_rate(), Some(50.0));
    }

    #[test]
    fn cobertura_with_totals_only_uses_the_root_attributes() {
        let text = r#"<coverage line-rate="0.5" lines-valid="40" lines-covered="20" branches-valid="10" branches-covered="4"><packages/></coverage>"#;
        let cov = parse("cobertura.xml", text).unwrap();
        assert_eq!((cov.format, cov.files.len()), ("cobertura", 0));
        assert_eq!(totals(&cov), (40, 20, 10, 4));
        // no attribute to tell it from Clover: the first elements do
        let text = r#"<coverage><packages><package><classes><class filename="a.py"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>"#;
        let cov = parse("coverage.xml", text).unwrap();
        assert_eq!((cov.format, totals(&cov)), ("cobertura", (1, 1, 0, 0)));
    }

    #[test]
    fn jacoco() {
        let cov = parse("target/site/jacoco/jacoco.xml", JACOCO).unwrap();
        assert_eq!(cov.format, "jacoco");
        // the counters of the <sourcefile>, not those of the class, the method or the package
        assert_eq!(nums(file(&cov, "com/x/A.java")), (10, 7, 4, 3));
        assert_eq!(nums(file(&cov, "com/x/B.java")), (5, 0, 0, 0));
        assert_eq!(totals(&cov), (15, 7, 4, 3));
        assert_eq!(cov.line_rate(), Some(46.7));
    }

    #[test]
    fn jacoco_fallbacks() {
        // a <sourcefile> with no counters: its <line> rows
        let text = r#"<report name="x"><package name="p"><sourcefile name="A.kt"><line nr="1" mi="0" ci="2" mb="0" cb="2"/><line nr="2" mi="3" ci="0" mb="2" cb="0"/></sourcefile></package></report>"#;
        let cov = parse("jacoco.xml", text).unwrap();
        assert_eq!(nums(file(&cov, "p/A.kt")), (2, 1, 4, 2));
        // no <sourcefile> at all: the counters of the report
        let text = r#"<report name="x"><package name="p"><class name="p/A"><counter type="LINE" missed="1" covered="1"/></class><counter type="LINE" missed="1" covered="1"/></package><counter type="LINE" missed="6" covered="4"/><counter type="BRANCH" missed="2" covered="0"/></report>"#;
        let cov = parse("jacoco.xml", text).unwrap();
        assert_eq!((cov.files.len(), totals(&cov)), (0, (10, 4, 2, 0)));
    }

    #[test]
    fn clover() {
        let cov = parse("coverage/clover.xml", CLOVER).unwrap();
        assert_eq!(cov.format, "clover");
        assert_eq!(nums(file(&cov, "C:/proj/src/a.js")), (10, 8, 4, 2));
        assert_eq!(nums(file(&cov, "C:/proj/src/b.js")), (4, 1, 2, 1));
        assert_eq!(cov.files.len(), 2, "the test project is not part of the coverage");
        assert_eq!(totals(&cov), (14, 9, 6, 3));
    }

    #[test]
    fn clover_from_phpunit() {
        let cov = parse("clover.xml", CLOVER_PHPUNIT).unwrap();
        assert_eq!(cov.format, "clover");
        // the metrics of the file, not those of the class inside it
        assert_eq!(nums(file(&cov, "/app/src/Billing.php")), (6, 4, 0, 0));
        // a file with no metrics: its statement lines
        assert_eq!(nums(file(&cov, "/app/src/Plain.php")), (3, 2, 0, 0));
        assert_eq!(totals(&cov), (9, 6, 0, 0));
    }

    #[test]
    fn opencover() {
        let cov = parse("coverage.opencover.xml", OPENCOVER).unwrap();
        assert_eq!(cov.format, "opencover");
        // line 12 has two points and counts once; the point with no fileid follows the FileRef
        assert_eq!(nums(file(&cov, "C:/src/App/Calc.cs")), (3, 3, 2, 1));
        // the hidden line (0xFEEFEE) and the MethodPoint are not lines
        assert_eq!(nums(file(&cov, "C:/src/App/Text.cs")), (2, 0, 0, 0));
        assert_eq!(totals(&cov), (5, 3, 2, 1));
        assert_eq!(cov.line_rate(), Some(60.0));
    }

    #[test]
    fn go_cover_profile() {
        let cov = parse("coverage.out", GO).unwrap();
        assert_eq!(cov.format, "go");
        // the profile repeats the blocks of a.go: each one counts once, covered if any run hit it
        assert_eq!(nums(file(&cov, "github.com/acme/app/pkg/a.go")), (5, 5, 0, 0));
        assert_eq!(nums(file(&cov, "github.com/acme/app/pkg/b.go")), (5, 4, 0, 0));
        assert_eq!(totals(&cov), (10, 9, 0, 0));
        assert_eq!(cov.branch_rate(), None);
        // a path with a drive letter, and lines that are not blocks
        let cov = parse("c.out", "mode: set\nC:\\work\\x.go:1.1,2.2 2 1\nnot a block\nx.go:1.1,2.2 two 1\n").unwrap();
        assert_eq!(cov.files, [FileCoverage { file: "C:/work/x.go".into(), lines_total: 2, lines_covered: 2, ..Default::default() }]);
    }

    #[test]
    fn istanbul_summary() {
        let cov = parse("coverage/coverage-summary.json", ISTANBUL_SUMMARY).unwrap();
        assert_eq!(cov.format, "istanbul");
        assert_eq!(nums(file(&cov, "/home/dev/proj/src/a.js")), (20, 18, 8, 4));
        assert_eq!(nums(file(&cov, "/home/dev/proj/src/b.js")), (10, 3, 0, 0));
        assert_eq!(cov.files.len(), 2, "\"total\" is not a file");
        assert_eq!(totals(&cov), (30, 21, 8, 4));
        // only the total
        let cov = parse("coverage-summary.json", r#"{"total": {"lines": {"total": 8, "covered": 2}}}"#).unwrap();
        assert_eq!((cov.files.len(), totals(&cov)), (0, (8, 2, 0, 0)));
    }

    #[test]
    fn istanbul_final() {
        let cov = parse("coverage/coverage-final.json", ISTANBUL_FINAL).unwrap();
        assert_eq!(cov.format, "istanbul");
        // 4 statements on 3 lines; line 3 is covered by its second statement
        assert_eq!(nums(file(&cov, "/home/dev/proj/src/a.js")), (3, 2, 2, 1));
        assert_eq!(nums(file(&cov, "C:/proj/src/b.js")), (2, 0, 0, 0));
        assert_eq!(totals(&cov), (5, 2, 2, 1));
        // no statementMap: the statements themselves
        let cov = parse("coverage-final.json", r#"{"a.js": {"s": {"0": 1, "1": 0, "2": "x"}, "b": {"0": [1, 1, 0], "1": 7}}}"#).unwrap();
        assert_eq!(totals(&cov), (3, 1, 3, 2));
    }

    #[test]
    fn what_is_not_a_coverage_report_is_an_error_in_plain_english() {
        let err = |name: &str, text: &str| parse(name, text).unwrap_err();
        assert_eq!(err("lcov.info", " \n"), "lcov.info: the coverage report is empty");
        assert!(err("notes.txt", "just some text\n").starts_with("notes.txt: not a coverage report the scanner can read"));
        assert!(err("pom.xml", "<project><modelVersion>4.0.0</modelVersion></project>").contains("not a coverage report"));
        assert!(err("x.json", "[1, 2]").contains("not a coverage report"));
        assert!(err("x.json", "{\"a\": ").starts_with("x.json: invalid JSON"));
        assert!(err("package.json", r#"{"name": "demo", "version": "1.0.0"}"#).contains("not an Istanbul coverage report"));
        assert_eq!(err("c.out", "mode: set\n"), "c.out: no coverage data in this Go cover report");
        assert_eq!(err("jacoco.xml", "<report name=\"x\"/>"), "jacoco.xml: no coverage data in this JaCoCo report");
        assert_eq!(err("coverage.xml", "<coverage line-rate=\"0\"></coverage>"), "coverage.xml: no coverage data in this Cobertura report");
        // a UTF-8 mark at the start does not hide the format
        assert_eq!(parse("lcov.info", "\u{feff}SF:a.c\nDA:1,1\nend_of_record\n").unwrap().format, "lcov");
    }

    #[test]
    fn a_report_cut_anywhere_never_panics() {
        for sample in [LCOV, COBERTURA, JACOCO, CLOVER, CLOVER_PHPUNIT, OPENCOVER, GO, ISTANBUL_SUMMARY, ISTANBUL_FINAL] {
            for end in (0..sample.len()).filter(|i| sample.is_char_boundary(*i)) {
                let _ = parse("cut", &sample[..end]);
            }
        }
        // loose text, quotes that never close, entities that are not, tags inside tags
        for text in [
            "<coverage line-rate='1'><class filename=\"a.py><line number=\"1\" hits=\"1\"/></class></coverage>",
            "<coverage line-rate=1 ><class filename=a.py ><line number=1 hits=2 /></class></coverage>",
            "<report><package name=\"a&b;&#xZZ;&#99999999999;&\"><sourcefile name=\"é.java\"><counter type=\"LINE\" missed=\"-1\" covered=\"1e400\"/></sourcefile></package></report>",
            "<coverage clover=\"1\"><project>a < b <file name=\"x\"><metrics statements=\"99999999999999999999999999\" coveredstatements=\"1\"/><<</file></project>",
            "<CoverageSession><File uid=\"1\" fullPath=\"a.cs\"/><SequencePoint vc=\"1\" sl=\"1\" fileid=\"1\"/><BranchPoint sl=\"1\" fileid=\"9\"/><!-- never closed",
            "<coverage><![CDATA[ <class filename=\"no.py\"> ]]><!DOCTYPE x [ <!ENTITY a \"b\"> ]><packages><class filename=\"yes.py\"><line number=\"1\" hits=\"1\"/>",
            "<<<>>></ >< /><a/b/></>",
            "mode: set\n:1.1,2.2 1 1\na.go: 1 1\n   \n1 1\n",
            "{\"total\": {\"lines\": {\"total\": -5, \"covered\": 1e99}}, \"a\": {\"s\": [1, 2], \"b\": 3}, \"b\": {\"s\": {\"0\": null}, \"statementMap\": {\"0\": {\"start\": {\"line\": \"x\"}}}}}",
        ] {
            let _ = parse("broken", text);
        }
        // the entities of an attribute are decoded, and what is not an entity stays
        let cov = parse("coverage.xml", "<coverage line-rate=\"1\"><class filename=\"a&amp;b/&#99;&#x2e;py &unknown; &\"><line number=\"1\" hits=\"1\"/></class></coverage>").unwrap();
        assert_eq!(cov.files[0].file, "a&b/c.py &unknown; &");
        // a DOCTYPE with an internal subset is skipped whole
        let cov = parse("jacoco.xml", "<!DOCTYPE report [ <!ELEMENT report (package*)> ]>\n<report name=\"x\"><counter type=\"LINE\" missed=\"1\" covered=\"3\"/></report>").unwrap();
        assert_eq!((cov.format, cov.lines_total, cov.lines_covered), ("jacoco", 4, 3));
        // huge numbers saturate instead of overflowing
        let cov = parse("lcov.info", "SF:a\nLF:18446744073709551615\nLH:5\nend_of_record\nSF:b\nLF:99999999999999999999999\nLH:99999999999999999999999\nend_of_record\n").unwrap();
        assert_eq!((cov.lines_total, cov.lines_covered), (u64::MAX, u64::MAX));
    }

    #[test]
    fn a_document_made_to_be_slow_is_read_in_one_pass() {
        // nesting that never closes, then closing tags that match nothing
        let n = 300_000;
        let deep = format!("<report>{}{}<counter type=\"LINE\" missed=\"1\" covered=\"1\"/>", "<a>".repeat(n), "</b>".repeat(n));
        assert!(parse("jacoco.xml", &deep).is_err(), "the counter is not directly in <report>");
        // the levels past the limit are still closed one by one: what follows is read normally
        let nested = format!("<report><group>{}{}</group><counter type=\"LINE\" missed=\"1\" covered=\"1\"/></report>", "<a>".repeat(200), "</a>".repeat(200));
        assert_eq!(parse("jacoco.xml", &nested).unwrap().lines_total, 2);
        // loose '<' and '&' by the thousand
        let loose = format!("<coverage line-rate=\"1\"><class filename=\"{}a.py\">{}<line number=\"1\" hits=\"1\"/></class></coverage>", "&".repeat(n), "<".repeat(n));
        let cov = parse("coverage.xml", &loose).unwrap();
        assert_eq!((cov.lines_total, cov.files[0].file.len()), (1, n + 4));
        // declarations with no end
        let _ = parse("coverage.xml", &format!("<coverage line-rate=\"1\">{}", "<!x ".repeat(n)));
        let _ = parse("coverage.xml", &format!("<coverage line-rate=\"1\">{}", "<!x [".repeat(n)));
    }

    #[test]
    fn files_are_sorted_and_capped_but_the_totals_count_them_all() {
        let mut text = String::new();
        for i in (0..MAX_FILES + 10).rev() {
            text.push_str(&format!("SF:src/f{i:05}.c\nDA:1,1\nDA:2,0\nend_of_record\n"));
        }
        let cov = parse("lcov.info", &text).unwrap();
        assert_eq!(cov.files.len(), MAX_FILES);
        assert_eq!(cov.files[0].file, "src/f00000.c");
        assert!(cov.files.windows(2).all(|w| w[0].file < w[1].file));
        let all = (MAX_FILES + 10) as u64;
        assert_eq!(totals(&cov), (2 * all, all, 0, 0));

        // merged with a report of the same files: nothing is counted twice, the files past the cap included
        let merged = merge(vec![cov.clone(), cov.clone()]).unwrap();
        assert_eq!(merged.files.len(), MAX_FILES);
        assert_eq!((merged.lines_total, merged.lines_covered), (2 * all + 20, all + 10), "the 10 files past the cap of each report cannot be matched");
    }

    fn report(format: &'static str, source: &str, files: &[(&str, u64, u64, u64, u64)]) -> Coverage {
        let files: Files = files.iter().map(|(f, lt, lc, bt, bc)| (f.to_string(), Nums { lines: *lt, lines_hit: *lc, branches: *bt, branches_hit: *bc })).collect();
        assemble(format, vec![source.to_string()], files, Nums::default())
    }

    #[test]
    fn merge_takes_the_best_of_each_file_and_does_not_count_twice() {
        assert_eq!(merge(vec![]), None);
        let unit = report("lcov", "unit/lcov.info", &[("src/a.js", 10, 4, 2, 1), ("src/b.js", 5, 5, 0, 0)]);
        assert_eq!(merge(vec![unit.clone()]), Some(unit.clone()));

        let e2e = report("lcov", "e2e/lcov.info", &[("src/a.js", 10, 7, 2, 0), ("src/c.js", 8, 0, 4, 0)]);
        let merged = merge(vec![unit.clone(), e2e.clone()]).unwrap();
        assert_eq!(merged.format, "lcov");
        assert_eq!(merged.sources, ["unit/lcov.info", "e2e/lcov.info"]);
        assert_eq!(nums(file(&merged, "src/a.js")), (10, 7, 2, 1));
        assert_eq!(nums(file(&merged, "src/b.js")), (5, 5, 0, 0));
        assert_eq!(nums(file(&merged, "src/c.js")), (8, 0, 4, 0));
        assert_eq!(totals(&merged), (23, 12, 6, 1));
        // the order of the reports does not change the numbers
        let other = merge(vec![e2e, unit.clone()]).unwrap();
        assert_eq!((totals(&other), &other.files), (totals(&merged), &merged.files));

        // two tools that count differently: total and covered come from the same report
        let clover = report("clover", "coverage/clover.xml", &[("src/a.js", 14, 6, 0, 0)]);
        let merged = merge(vec![unit.clone(), clover, unit.clone()]).unwrap();
        assert_eq!(merged.format, "mixed");
        assert_eq!(merged.sources, ["unit/lcov.info", "coverage/clover.xml"]);
        assert_eq!(nums(file(&merged, "src/a.js")), (14, 6, 2, 1));

        // a report with totals only adds to the files of the other
        let summary = Coverage { format: "cobertura", sources: vec!["api/coverage.xml".into()], lines_total: 100, lines_covered: 50, ..Default::default() };
        let merged = merge(vec![unit, summary]).unwrap();
        assert_eq!((totals(&merged), merged.files.len()), ((115, 59, 2, 1), 2));
    }

    #[test]
    fn merge_matches_an_absolute_path_with_its_relative_one() {
        // what Jest leaves in coverage/: relative paths in lcov.info, absolute ones in the others
        let lcov = report("lcov", "coverage/lcov.info", &[("src/a.js", 10, 8, 2, 1), ("src/b.js", 4, 0, 0, 0), ("index.js", 1, 1, 0, 0)]);
        let json = report("istanbul", "coverage/coverage-final.json", &[("C:/proj/src/a.js", 10, 8, 2, 1), ("C:/proj/src/b.js", 4, 0, 0, 0), ("C:/proj/index.js", 1, 1, 0, 0)]);
        let merged = merge(vec![lcov.clone(), json]).unwrap();
        assert_eq!(merged.files.iter().map(|f| f.file.as_str()).collect::<Vec<_>>(), ["index.js", "src/a.js", "src/b.js"]);
        assert_eq!(totals(&merged), totals(&lcov));

        // two absolute paths end with the same relative one: no telling which is it, nothing is joined
        let two = report("clover", "clover.xml", &[("/w/api/index.js", 3, 3, 0, 0), ("/w/web/index.js", 5, 0, 0, 0), ("/w/web/src/a.js", 10, 9, 0, 0)]);
        let merged = merge(vec![lcov.clone(), two]).unwrap();
        assert_eq!(merged.files.iter().map(|f| f.file.as_str()).collect::<Vec<_>>(), ["/w/api/index.js", "/w/web/index.js", "index.js", "src/a.js", "src/b.js"]);
        assert_eq!(nums(file(&merged, "src/a.js")), (10, 9, 2, 1));

        // one report with both spellings: they are two files
        let both = report("lcov", "x/lcov.info", &[("/w/src/b.js", 4, 4, 0, 0), ("src/b.js", 4, 1, 0, 0)]);
        let merged = merge(vec![lcov, both]).unwrap();
        assert_eq!(nums(file(&merged, "/w/src/b.js")), (4, 4, 0, 0));
        assert_eq!(nums(file(&merged, "src/b.js")), (4, 1, 0, 0));
    }

    #[test]
    fn discover_finds_the_usual_places_and_skips_the_rest() {
        let root = std::env::temp_dir().join(format!("molosk-coverage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let touch = |path: &str| {
            let full = root.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, "x").unwrap();
        };
        for path in [
            "coverage.out",
            "notes.txt",
            "coverage/lcov.info",
            "coverage/coverage-final.json",
            "coverage/lcov-report/index.html",
            "htmlcov/coverage.xml",
            "target/site/jacoco/jacoco.xml",
            "build/reports/jacoco/test/jacocoTestReport.xml",
            "tests/App.Tests/TestResults/0a1b/coverage.cobertura.xml",
            "packages/web/coverage/clover.xml",
            "a/b/c/cover.out",
            // too deep, and not a report folder of a build tool
            "a/b/c/d/lcov.info",
            "a/b/c/coverage/lcov.info",
            "tests/App.Tests/TestResults/0a1b/In/coverage.cobertura.xml",
            // never the project's own
            "node_modules/pkg/coverage/lcov.info",
            "vendor/lib/coverage.xml",
            ".git/c.out",
        ] {
            touch(path);
        }
        let found = discover(&root);
        assert_eq!(
            found,
            [
                "a/b/c/cover.out",
                "build/reports/jacoco/test/jacocoTestReport.xml",
                "coverage.out",
                "coverage/coverage-final.json",
                "coverage/lcov.info",
                "htmlcov/coverage.xml",
                "packages/web/coverage/clover.xml",
                "target/site/jacoco/jacoco.xml",
                "tests/App.Tests/TestResults/0a1b/coverage.cobertura.xml",
            ]
        );

        // at most 20, the ones closest to the root first
        for i in 0..25 {
            touch(&format!("mod{i:02}/coverage/lcov.info"));
        }
        let found = discover(&root);
        assert_eq!(found.len(), MAX_FOUND);
        assert!(found.windows(2).all(|w| w[0] < w[1]));
        assert!(found.contains(&"coverage.out".to_string()) && found.contains(&"coverage/lcov.info".to_string()) && found.contains(&"mod00/coverage/lcov.info".to_string()));
        assert!(!found.iter().any(|f| f.starts_with("a/b/c/") || f.starts_with("build/reports/")));

        std::fs::remove_dir_all(&root).unwrap();
        assert!(discover(&root).is_empty(), "a folder that does not exist has no reports");
    }
}
