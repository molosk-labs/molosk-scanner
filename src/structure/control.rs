//! Checks about the flow of a function: branches, loops, dead and unreachable code.
//!
//! Nothing here follows values. Every check reads the blocks of the file and the text of
//! their lines, and only speaks when that text leaves no doubt: a finding that is missed
//! costs less than one that is wrong.
//!
//! A line gets one finding. What another rule reports is left to that rule: a size or an
//! unsigned number below zero (B080), a comparison with `true` (C064), the same value on
//! both sides (B030, C096), `c ? a : a` (C096), the `if` that returns `true` or `false`
//! (C065), and the line where a function nests too deeply (C023).

// `rx!` compiles its expression once and keeps it: inside a loop it costs a lookup, not a compilation.
#![allow(clippy::regex_creation_in_loops)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;

use regex::Regex;

use crate::analyze::Hit;
use crate::lang::Blocks;

use super::parse;
use super::{Func, Kind, Tree};

/// Languages where a branch or a loop may come without braces.
const BRACELESS: &[&str] = &["c", "cpp", "objc", "cs", "java", "js", "php", "dart"];
/// Languages whose `switch` is written with `case x:` labels.
const LABELS: &[&str] = &["js", "java", "cs", "c", "cpp", "objc", "php", "dart", "groovy", "go", "swift"];
/// Languages where a case runs into the next one unless something stops it.
const FALLS: &[&str] = &["js", "java", "c", "cpp", "objc", "php", "groovy"];
/// Languages where every statement ends with `;`.
const SEMICOLON: &[&str] = &["c", "cpp", "objc", "cs", "java", "php", "dart", "rs"];
/// Languages with `condition ? a : b`.
const TERNARY: &[&str] = &["js", "cs", "java", "c", "cpp", "objc", "php", "dart", "swift", "groovy"];
/// Languages where two functions may have the same name and different parameters.
const OVERLOADS: &[&str] = &["java", "cs", "cpp", "kt", "swift", "groovy"];

pub fn check(tree: &Tree, hits: &mut Vec<Hit>) {
    // not here: languages whose blocks are only approximated, or whose statements may end
    // with a condition (`return x if y`)
    if matches!(tree.ctx.lang.id, "rb" | "lua" | "ex" | "pl" | "r" | "tf") {
        return;
    }
    let flow = Flow::new(tree);
    let on = |id: &str| tree.ctx.profile.on(id);
    let before = hits.len();
    if on("B025") {
        flow.stuck_loops(hits);
    }
    if on("B026") {
        flow.endless_recursion(hits);
    }
    if on("B027") {
        flow.unreachable(hits);
    }
    if on("B028") {
        flow.settled_conditions(hits);
    }
    if on("B031") {
        flow.repeated_conditions(hits);
    }
    if on("B032") {
        flow.repeated_cases(hits);
    }
    if on("B033") {
        flow.fall_through(hits);
    }
    if on("B042") {
        flow.misleading_indentation(hits);
    }
    if on("B043") {
        flow.wrong_else(hits);
    }
    if on("C027") {
        flow.empty_blocks(hits);
    }
    if on("C028") {
        flow.identical_branches(hits);
    }
    if on("C040") {
        flow.no_default(hits);
    }
    if on("C066") {
        flow.collapsible(hits);
    }
    if on("C068") {
        flow.no_braces(hits);
    }
    if on("C084") {
        flow.literal_conditions(hits);
    }
    if on("C085") {
        flow.single_case(hits);
    }
    if on("C086") {
        flow.pointless_jumps(hits);
    }
    if on("C087") {
        flow.single_pass_loops(hits);
    }
    let mut found = hits.split_off(before);
    // a condition that another rule reports is left to that rule: one finding for a line
    let asked: HashSet<u32> = found.iter().filter(|h| ABOUT_THE_CONDITION.contains(&h.rule)).map(|h| h.line).collect();
    if !asked.is_empty() {
        let claimed: HashSet<u32> = (0..tree.blocks.len())
            .filter(|b| matches!(tree.blocks[*b].kind, Kind::If | Kind::ElseIf | Kind::Loop))
            .map(|b| (b, flow.start(b) as u32 + 1))
            .filter(|(b, line)| asked.contains(line) && flow.test(*b).is_some_and(|test| flow.elsewhere(*b, &test)))
            .map(|(_, line)| line)
            .collect();
        found.retain(|h| !(ABOUT_THE_CONDITION.contains(&h.rule) && claimed.contains(&h.line)));
    }
    // a line the checks before these already point at (a function too long, nesting too
    // deep) keeps that finding; only a bug is told beside it
    let taken: HashSet<u32> = hits.iter().map(|h| h.line).collect();
    found.retain(|h| h.rule.starts_with('B') || !taken.contains(&h.line));
    // and among these checks, the one that says the most about the line
    found.sort_by_key(|h| (h.line, WEIGHT.iter().position(|r| *r == h.rule).unwrap_or(WEIGHT.len())));
    found.dedup_by_key(|h| h.line);
    hits.append(&mut found);
}

/// The checks whose finding is about the condition of a branch or of a loop.
const ABOUT_THE_CONDITION: &[&str] = &["B025", "B028", "B031", "C027", "C028", "C066"];

/// When two of these checks point at the same line, the first of this list is the one reported.
const WEIGHT: &[&str] = &["B026", "B025", "B027", "B031", "B032", "B028", "B033", "B043", "B042", "C084", "C028", "C087", "C085", "C027", "C066", "C086", "C040", "C068"];

// ---------- text ----------

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// The text without the blank space that changes nothing: `a  ==b` and `a == b` are the
/// same. What is inside quotes stays as written.
fn tight(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut gap, mut quote) = (false, '\0');
    for c in s.chars() {
        if quote != '\0' {
            out.push(c);
            if c == quote {
                quote = '\0';
            }
            continue;
        }
        if c.is_whitespace() {
            gap = true;
            continue;
        }
        if gap && word(c) && out.chars().next_back().is_some_and(word) {
            out.push(' ');
        }
        gap = false;
        if matches!(c, '"' | '\'' | '`') {
            quote = c;
        }
        out.push(c);
    }
    out
}

/// Every bracket closes, and none closes before it opens.
fn balanced(s: &str) -> bool {
    let mut depth = [0i32; 3];
    for b in s.bytes() {
        let (kind, step) = match b {
            b'(' => (0, 1),
            b')' => (0, -1),
            b'[' => (1, 1),
            b']' => (1, -1),
            b'{' => (2, 1),
            b'}' => (2, -1),
            _ => continue,
        };
        depth[kind] += step;
        if depth[kind] < 0 {
            return false;
        }
    }
    depth == [0, 0, 0]
}

/// Index of the bracket that closes the one `s` starts with.
fn group_end(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

/// `s` without the parentheses around the whole of it.
fn unwrap(s: &str) -> &str {
    let mut s = s.trim();
    while s.starts_with('(') && group_end(s) == Some(s.len() - 1) {
        s = s[1..s.len() - 1].trim();
    }
    s
}

/// The pieces of `s` between the separators that are outside every bracket and quote.
fn split_top<'s>(s: &'s str, seps: &[&str]) -> Vec<&'s str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let (mut depth, mut quote, mut start, mut i) = (0i32, 0u8, 0usize, 0usize);
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = b,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                if let Some(sep) = seps.iter().find(|sep| bytes[i..].starts_with(sep.as_bytes())) {
                    out.push(&s[start..i]);
                    i += sep.len();
                    start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

/// No call, no assignment and nothing that waits: reading it twice gives the same answer.
fn pure(s: &str) -> bool {
    !s.contains('(') && !rx!(r"\+\+|--|:=|<-|\bawait\b|\byield\b|(?:^|[^=!<>])=(?:[^=>]|$)").is_match(s)
}

/// Calls that take something away, or try something again, each time they run: the same
/// call twice is not the same question twice.
fn consumes(s: &str) -> bool {
    rx!(r"(?i)\b(?:next|read|pop|shift|take|poll|accept|consume|match|try|rand|random|advance|eat|expect|scan|getc|getchar|getline|recv|receive|dequeue|fetch|input|prompt|confirm|peek|add|remove|delete|offer|insert|put|push|send|write|acquire|lock|connect|open|wait|compare|swap|exchange|retry|attempt|inc|dec|update|set|exec|run|move|skip|step|parse)\w*\(").is_match(s)
        || rx!(r"\+\+|--|:=|<-|\bawait\b|\byield\b|(?:^|[^=!<>])=(?:[^=>]|$)").is_match(s)
}

/// A value written in the code.
#[derive(PartialEq)]
enum Lit {
    Num(f64),
    Text(String),
    Bool(bool),
}

impl Lit {
    fn of(s: &str) -> Option<Lit> {
        if rx!(r"^-?\d+(?:\.\d+)?$").is_match(s) {
            return s.parse().ok().map(Lit::Num);
        }
        match s {
            "true" | "True" => return Some(Lit::Bool(true)),
            "false" | "False" => return Some(Lit::Bool(false)),
            _ => {}
        }
        let b = s.as_bytes();
        if b.len() < 2 || !matches!(b[0], b'"' | b'\'') || b[b.len() - 1] != b[0] {
            return None;
        }
        let inner = &s[1..s.len() - 1];
        // a string with a value written into it is not a fixed text
        (!inner.contains([b[0] as char, '$', '{', '\\', '%', '#'])).then(|| Lit::Text(inner.to_string()))
    }

    /// Two values that can never be equal.
    fn differs(&self, other: &Lit) -> bool {
        match (self, other) {
            (Lit::Num(a), Lit::Num(b)) => a != b,
            (Lit::Text(a), Lit::Text(b)) => a != b,
            (Lit::Bool(a), Lit::Bool(b)) => a != b,
            _ => false,
        }
    }
}

/// `x == 1` (or `x != 1` when `equal` is false): what is compared, and with which value.
/// `lang` matters where `==` converts before it compares: in JavaScript `0 == ""` and
/// `0 == "0"` are both true, in PHP any text may equal a number.
fn compared<'s>(s: &'s str, equal: bool, lang: &str) -> Option<(&'s str, Lit)> {
    let c = rx!(r"^([^=!<>]+?)(===|!==|==|!=)([^=!<>]+)$").captures(s)?;
    if c[2].starts_with('=') != equal {
        return None;
    }
    let (left, right) = (c.get(1)?.as_str(), c.get(3)?.as_str());
    let (left, value) = match (Lit::of(left), Lit::of(right)) {
        (None, Some(v)) => (left, v),
        (Some(v), None) => (right, v),
        _ => return None,
    };
    if let (2, Lit::Text(text)) = (c[2].len(), &value) {
        let converts = match lang {
            "php" => true,
            "js" => !text.starts_with(|c: char| c.is_alphabetic()),
            _ => false,
        };
        if converts {
            return None;
        }
    }
    Some((left, value))
}

/// One says the contrary of the other: `a` and `!a`, `a == b` and `a != b`.
fn opposite(a: &str, b: &str) -> bool {
    let not = |s: &str| -> Option<String> {
        let rest = s.strip_prefix('!')?;
        let whole = rest.starts_with('(') && group_end(rest) == Some(rest.len() - 1);
        (whole || rx!(r"^[\w$.\[\]]+$").is_match(rest)).then(|| unwrap(rest).to_string())
    };
    if not(a).as_deref() == Some(unwrap(b)) || not(b).as_deref() == Some(unwrap(a)) {
        return true;
    }
    let Some(c) = rx!(r"^([^=!<>&|?]+)(===|!==|==|!=)([^=!<>&|?]+)$").captures(a) else { return false };
    let flipped = match &c[2] {
        "===" => "!==",
        "!==" => "===",
        "==" => "!=",
        _ => "==",
    };
    format!("{}{}{}", &c[1], flipped, &c[3]) == b
}

/// Two of the parts cannot hold together; with `any`, one of two always holds.
fn clash(parts: &[&str], any: bool, lang: &str) -> bool {
    let mut fixed: Vec<(&str, Lit)> = Vec::new();
    for (i, a) in parts.iter().enumerate() {
        if !pure(a) {
            continue;
        }
        if parts[i + 1..].iter().any(|b| pure(b) && opposite(a, b)) {
            return true;
        }
        if let Some((left, value)) = compared(a, !any, lang) {
            if fixed.iter().any(|(l, v)| *l == left && v.differs(&value)) {
                return true;
            }
            fixed.push((left, value));
        }
    }
    false
}

/// A condition that is a value written in the code: `true`, `0`, `1 == 1`. C084 reports it.
fn constant(test: &str) -> bool {
    rx!(r"^!?\(?(?:true|false|True|False|TRUE|FALSE|0|1)\)?$|^\d+(?:===|!==|==|!=|<=|>=|<|>)\d+$").is_match(test)
}

/// The condition can only be true, or only be false, whatever the values.
fn settled(test: &str, lang: &str) -> bool {
    if test.contains('?') {
        return false;
    }
    let ors: Vec<&str> = split_top(test, &["||"]).into_iter().map(unwrap).collect();
    let mut singles: Vec<&str> = Vec::new();
    for part in &ors {
        let ands: Vec<&str> = split_top(part, &["&&"]).into_iter().map(unwrap).collect();
        if ands.len() == 1 {
            singles.push(ands[0]);
        }
        // one of the alternatives can never be true: `a && !a`, `x == 1 && x == 2`
        if clash(&ands, false, lang) {
            return true;
        }
    }
    // the alternatives cover everything: `a || !a`, `x != 1 || x != 2`
    ors.len() > 1 && singles.len() == ors.len() && clash(&singles, true, lang)
}

/// What a name is to the loop that waits for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Compared with another value: `i < n`.
    Number,
    /// Asked by itself: `while (!done)`. It may be an object, that a call it is given to can change.
    Flag,
    /// A collection whose size is the limit: `i < items.length`.
    Collection,
}

/// What a plain condition depends on: `i < n`, `!done`, `i < items.length`. `None` when
/// the condition is anything more than that.
fn watched(test: &str) -> Option<Vec<(String, Role)>> {
    if let Some(c) = rx!(r"^!?(\$?[A-Za-z_]\w*)$").captures(test) {
        let name = &c[1];
        let fixed = rx!(r"^(?:true|false|null|nil|None|True|False|NULL|nullptr|undefined|YES|NO|this|self)$").is_match(name) || !name.chars().any(|c| c.is_lowercase());
        return (!fixed).then(|| vec![(name.to_string(), Role::Flag)]);
    }
    let c = rx!(r"^([^=!<>]+)(?:===|!==|==|!=|<=|>=|<|>)([^=!<>]+)$").captures(test)?;
    // `i < i` has one answer, and it is not this rule that says so
    if c[1] == c[2] {
        return None;
    }
    let mut out = Vec::new();
    for o in [&c[1], &c[2]] {
        if rx!(r"^-?\d[\w.]*$").is_match(o) || rx!(r"^(?:true|false|null|nil|None|True|False|NULL|nullptr|undefined|YES|NO)$").is_match(o) {
            continue;
        }
        if let Some(size) = rx!(r"^(?:len|count)\((\$?[A-Za-z_]\w*)\)$|^(\$?[A-Za-z_]\w*)\.(?:length|Length|size|Count|count|len)(?:\(\))?$").captures(o) {
            let root = size.get(1).or(size.get(2))?.as_str();
            if matches!(root, "this" | "self") {
                return None;
            }
            out.push((root.to_string(), Role::Collection));
            continue;
        }
        if !rx!(r"^\$?[A-Za-z_]\w*$").is_match(o) || matches!(o, "this" | "self") {
            return None;
        }
        // written in capitals: a constant or a macro
        if o.len() > 1 && !o.chars().any(|c| c.is_lowercase()) {
            continue;
        }
        out.push((o.to_string(), Role::Number));
    }
    // a size is a limit for a counter: `queue.length > 0` is how a queue is emptied, by whoever holds it
    let sizes = out.iter().filter(|(_, role)| *role == Role::Collection).count();
    (!out.is_empty() && (sizes == 0 || out.len() == 2 && sizes == 1)).then_some(out)
}

/// Words that take the program out of a loop.
fn leaves(body: &str) -> bool {
    rx!(r"\b(?:break|return|throw|raise|goto|exit|Exit|_exit|panic|die|abort|yield|longjmp|quit|exitProcess|fatalError|terminate|assert\w*|fatal\w*|Fatal\w*)\b").is_match(body)
}

/// A line that starts a branch or a loop with its condition complete: the keyword, and
/// what comes after the condition.
fn control_head(line: &str) -> Option<(&'static str, &str)> {
    let t = line.strip_prefix('}').map_or(line, str::trim_start);
    let (word, rest) = if let Some(m) = rx!(r"^else\s+if\b").find(t) {
        ("else if", &t[m.end()..])
    } else {
        let c = rx!(r"^(if|foreach|for|while|else)\b").captures(t)?;
        let word = match &c[1] {
            "if" => "if",
            "for" | "foreach" => "for",
            "while" => "while",
            _ => "else",
        };
        (word, &t[c[0].len()..])
    };
    let rest = rest.trim_start();
    if word == "else" {
        return Some((word, rest));
    }
    if !rest.starts_with('(') {
        return None;
    }
    let end = group_end(rest)?;
    Some((word, rest[end + 1..].trim()))
}

/// What a line of a `switch` starts with.
enum Label {
    No,
    /// `case x ->`, `case x =>`: each case is one expression, nothing runs into the next.
    Arrow,
    /// Columns of the value, and where the label ends.
    Case(Range<usize>, usize),
    Default(usize),
}

fn label(s: &str) -> Label {
    if let Some(c) = rx!(r"^default\s*(:|->|=>)").captures(s) {
        let end = c[0].len();
        return match &c[1] {
            ":" if !s[end..].starts_with(':') => Label::Default(end),
            ":" => Label::No,
            _ => Label::Arrow,
        };
    }
    if !rx!(r"^case\b").is_match(s) {
        return Label::No;
    }
    let bytes = s.as_bytes();
    let (mut depth, mut i) = (0i32, 4usize);
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return Label::No;
                }
            }
            b'-' | b'=' if depth == 0 && bytes.get(i + 1) == Some(&b'>') => return Label::Arrow,
            b';' if depth == 0 => return Label::No,
            b':' if depth == 0 => {
                // `Color::Red`, `x := <-ch`
                if matches!(bytes.get(i + 1), Some(b':' | b'=')) {
                    i += 2;
                    continue;
                }
                return Label::Case(4..i, i + 1);
            }
            _ => {}
        }
        i += 1;
    }
    Label::No
}

/// A statement that always leaves the place it is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Jump {
    Return,
    Throw,
    Break,
    Continue,
    Goto,
    Exit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Loop {
    /// `while (condition)`.
    While,
    /// `for (start; condition; step)`.
    Counted,
    /// Over the items of something.
    Each,
    Forever,
    /// The condition comes after the body.
    DoWhile,
}

/// One case of a `switch`, with every label that leads to it.
struct Section {
    /// Line and value of each label; `default` has no value.
    labels: Vec<(usize, String)>,
    /// Its statements: line and columns.
    body: Vec<(usize, Range<usize>)>,
}

struct Flow<'t, 'a> {
    tree: &'t Tree<'a>,
    lang: &'static str,
    /// The language closes its blocks by indentation.
    indent: bool,
    /// Per block: the next block with the same parent.
    next: Vec<Option<usize>>,
    /// Per line: a function or a class starts there.
    decl: Vec<bool>,
    /// `if` / `else if` / `else` blocks that belong together, in the order of the code.
    chains: Vec<Vec<usize>>,
    /// Per block: its chain, and its place in it.
    member: Vec<Option<(usize, usize)>>,
}

impl<'t, 'a> Flow<'t, 'a> {
    fn new(tree: &'t Tree<'a>) -> Self {
        let n = tree.blocks.len();
        // blocks come in the order they open: the one before, with the same parent, is the last seen
        let mut next = vec![None; n];
        let mut last_child: Vec<Option<usize>> = vec![None; n];
        let mut last_root: Option<usize> = None;
        for (i, b) in tree.blocks.iter().enumerate() {
            let slot = match b.parent {
                Some(p) => &mut last_child[p],
                None => &mut last_root,
            };
            if let Some(prev) = slot.replace(i) {
                next[prev] = Some(i);
            }
        }
        let mut decl = vec![false; tree.ctx.code.len()];
        for b in &tree.blocks {
            if matches!(b.kind, Kind::Func | Kind::Class | Kind::Namespace) {
                for slot in decl.iter_mut().take(b.open + 1).skip(b.head) {
                    *slot = true;
                }
            }
        }
        let mut flow = Flow { tree, lang: tree.ctx.lang.id, indent: tree.ctx.lang.blocks == Blocks::Indent, next, decl, chains: Vec::new(), member: vec![None; n] };
        for first in 0..n {
            // `if #[cfg(...)]` inside `cfg_if!` chooses what is compiled, it is not a branch of the program
            if tree.blocks[first].kind != Kind::If || tree.blocks[first].header.contains("#[") {
                continue;
            }
            let mut chain = vec![first];
            let mut last = first;
            while let Some(b) = flow.next[last] {
                let kind = tree.blocks[b].kind;
                if !matches!(kind, Kind::ElseIf | Kind::Else) || !flow.attached(last, b) {
                    break;
                }
                chain.push(b);
                last = b;
                if kind == Kind::Else {
                    break;
                }
            }
            for (place, b) in chain.iter().enumerate() {
                flow.member[*b] = Some((flow.chains.len(), place));
            }
            flow.chains.push(chain);
        }
        flow
    }

    fn raw(&self, i: usize) -> &'a str {
        self.tree.ctx.lines.get(i).copied().unwrap_or("")
    }

    /// The blank space a line starts with.
    fn lead(&self, i: usize) -> &'a str {
        let line = self.tree.code(i);
        &line[..line.len() - line.trim_start().len()]
    }

    fn hit(&self, rule: &'static str, line: usize) -> Hit {
        Hit::new(rule, line, self.lead(line).len())
    }

    /// Where a branch or a loop starts: its header may come after the `case x:` it belongs to.
    fn start(&self, b: usize) -> usize {
        let blk = &self.tree.blocks[b];
        if !blk.kind.is_control() {
            return blk.head;
        }
        (blk.head..blk.open)
            .find(|i| {
                let t = self.tree.code(*i).trim();
                !t.is_empty() && !t.starts_with('#') && !rx!(r"^(?:case\b.*|default\s*):$").is_match(t)
            })
            .unwrap_or(blk.open.max(blk.head))
    }

    /// Are the braces of the block the body of the statement its header starts with?
    /// In `if (x) return {};` and in `if (x is { } y)` they are something else.
    fn real(&self, b: usize) -> bool {
        if self.indent {
            return true;
        }
        let blk = &self.tree.blocks[b];
        // inside a macro of the preprocessor the code is text: nothing there is a statement yet
        if (blk.head..=blk.open).any(|i| self.in_macro(i)) {
            return false;
        }
        let h = blk.header.trim();
        let h = h.strip_prefix('}').map_or(h, str::trim_start);
        if h.matches('(').count() != h.matches(')').count() {
            return false;
        }
        // what comes after the `}` continues or ends a statement, it is not the rest of an expression
        let tail = self.tree.code(blk.close).get(blk.close_col.saturating_add(1)..).unwrap_or("").trim();
        if !tail.is_empty() && !rx!(r"^(?:[;})\],]|(?:else|elseif|elif|catch|finally|while|until)\b)").is_match(tail) {
            return false;
        }
        match blk.kind {
            Kind::Else | Kind::Try | Kind::Finally => rx!(r"^(?:else|try|finally)$").is_match(h) || (h.starts_with("try") && h.ends_with(')')),
            Kind::If | Kind::ElseIf | Kind::Loop if !matches!(self.lang, "go" | "rs" | "swift") => {
                // the keyword, the condition in parentheses, and nothing else
                rx!(r"^(?:do|loop|forever)$").is_match(h) || h.find('(').is_some_and(|at| group_end(&h[at..]) == Some(h.len() - at - 1))
            }
            _ => true,
        }
    }

    /// Is the line part of a `#define`, or another line of the preprocessor?
    fn in_macro(&self, i: usize) -> bool {
        matches!(self.lang, "c" | "cpp" | "objc") && (self.tree.code(i).trim_start().starts_with('#') || (i > 0 && self.raw(i - 1).trim_end().ends_with('\\')))
    }

    /// Is there a comment between the braces of an empty block?
    fn commented(&self, b: usize) -> bool {
        // text where the code has none is a comment: `{ /* nothing to do */ }`
        let blank = |i: usize, r: &Range<usize>| self.tree.code(i).get(r.clone()).is_some_and(|t| t.trim().is_empty());
        if self.tree.has_comment(b) || self.tree.body(b).any(|(i, r)| blank(i, &r) && self.raw(i).get(r).is_some_and(|t| !t.trim().is_empty())) {
            return true;
        }
        // where indentation makes the block, a comment written after `pass`, further in
        // than the header, still belongs to it
        if !self.indent {
            return false;
        }
        let blk = &self.tree.blocks[b];
        let width = |i: usize| self.raw(i).len() - self.raw(i).trim_start().len();
        (blk.close + 1..self.tree.ctx.code.len())
            .take_while(|j| self.tree.code(*j).trim().is_empty())
            .any(|j| self.tree.ctx.comment_only.get(j).copied().unwrap_or(false) && width(j) > width(blk.head))
    }

    /// Does the line hold a piece of a string that started on another line?
    fn inside_string(&self, i: usize) -> bool {
        self.tree.code(i).trim().is_empty() && !self.raw(i).trim().is_empty() && !self.tree.ctx.comment_only.get(i).copied().unwrap_or(false)
    }

    /// The next line with code. `None` at the end of the file, and when a string runs over
    /// the lines in between.
    fn after(&self, i: usize) -> Option<usize> {
        for j in i + 1..self.tree.ctx.code.len() {
            if !self.tree.code(j).trim().is_empty() {
                return Some(j);
            }
            if self.inside_string(j) {
                return None;
            }
        }
        None
    }

    /// The line with code before this one, with the same care as `after`.
    fn before(&self, i: usize) -> Option<usize> {
        for j in (0..i.min(self.tree.ctx.code.len())).rev() {
            if !self.tree.code(j).trim().is_empty() {
                return Some(j);
            }
            if self.inside_string(j) {
                return None;
            }
        }
        None
    }

    /// Line `i` of the code with the contents of its strings and regular expressions back:
    /// two lines that differ only inside a string look the same once blanked, and are not
    /// the same code.
    fn text(&self, i: usize) -> Cow<'a, str> {
        let (code, raw) = (self.tree.code(i), self.raw(i));
        if code.len() != raw.len() || code == raw {
            return Cow::Borrowed(code);
        }
        let (c, r) = (code.as_bytes(), raw.as_bytes());
        let Some(first) = c.iter().position(|b| !b.is_ascii_whitespace()) else {
            return Cow::Borrowed(if self.inside_string(i) { raw } else { code });
        };
        let mut out = c.to_vec();
        let mut from = 0;
        // the line starts inside a string: everything up to the quote that closes it
        if matches!(c[first], b'"' | b'\'' | b'`') && c.iter().filter(|b| **b == c[first]).count() % 2 == 1 && r[..first].iter().any(|b| !b.is_ascii_whitespace()) {
            out[..first].copy_from_slice(&r[..first]);
            from = first + 1;
        }
        let (mut quote, mut k) = (0u8, from);
        while k < c.len() {
            if quote != 0 {
                if c[k] == quote {
                    quote = 0;
                } else {
                    out[k] = r[k];
                }
            } else if matches!(c[k], b'"' | b'\'' | b'`') {
                quote = c[k];
            } else if c[k] == b'/' {
                // `/[a-z]+/`: between two `/` the code is blank and the file is not
                let end = c[k + 1..].iter().position(|b| *b == b'/').map(|j| k + 1 + j);
                if let Some(end) = end.filter(|end| c[k + 1..*end].iter().all(|b| *b == b' ') && c[k + 1..*end] != r[k + 1..*end]) {
                    out[k + 1..end].copy_from_slice(&r[k + 1..end]);
                    k = end;
                }
            }
            k += 1;
        }
        String::from_utf8(out).map_or(Cow::Borrowed(code), Cow::Owned)
    }

    /// The code between two positions (line, column), in one line.
    fn span(&self, from: (usize, usize), to: (usize, usize)) -> String {
        let mut out = String::new();
        if to.0 < from.0 || to.0 - from.0 > 60 {
            return out;
        }
        for i in from.0..=to.0 {
            let line = self.tree.code(i);
            let a = if i == from.0 { from.1.min(line.len()) } else { 0 };
            let b = if i == to.0 { to.1.min(line.len()) } else { line.len() };
            if a < b {
                out.push_str(line.get(a..b).unwrap_or(""));
            }
            out.push(' ');
        }
        out
    }

    /// The condition of a block as written, strings included, without the blank space
    /// that changes nothing.
    fn cond(&self, b: usize) -> Option<String> {
        let blk = &self.tree.blocks[b];
        let want: Vec<u8> = blk.cond.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
        if want.is_empty() {
            return None;
        }
        if !blk.cond.contains(['"', '\'', '`', '/']) {
            return Some(tight(&blk.cond));
        }
        // where the condition is in the header: the same characters, blank space aside
        let (mut masked, mut full): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
        for i in blk.head..=blk.open {
            let (code, text) = (self.tree.code(i), self.text(i));
            let end = if i == blk.open && !self.indent { blk.open_col.saturating_sub(1).min(code.len()) } else { code.len() };
            if text.len() != code.len() {
                return None;
            }
            masked.extend_from_slice(&code.as_bytes()[..end]);
            full.extend_from_slice(&text.as_bytes()[..end]);
            masked.push(b' ');
            full.push(b' ');
        }
        let at: Vec<usize> = (0..masked.len()).filter(|k| !masked[*k].is_ascii_whitespace()).collect();
        if at.len() < want.len() {
            return None;
        }
        let found = |k: &usize| at[*k..*k + want.len()].iter().zip(&want).all(|(p, w)| masked[*p] == *w);
        let mut starts = 0..=at.len() - want.len();
        // with braces the condition is what comes right before the `{`; by indentation, right after the keyword
        let k = if self.indent { starts.find(found) } else { starts.rev().find(found) }?;
        Some(tight(&String::from_utf8_lossy(&full[at[k]..=at[k + want.len() - 1]])))
    }

    /// `and`, `or` and `not` written as `&&`, `||` and `!`.
    fn logic(&self, s: &str) -> String {
        if self.lang != "py" {
            return s.to_string();
        }
        let s = rx!(r"\band\b").replace_all(s, "&&");
        let s = rx!(r"\bor\b").replace_all(&s, "||");
        let s = rx!(r"\bnot\b\s*").replace_all(&s, "!");
        tight(&s)
    }

    /// What a branch or a loop asks before running: the condition, without what only prepares it.
    fn test(&self, b: usize) -> Option<String> {
        let blk = &self.tree.blocks[b];
        if rx!(r"^(?:guard|unless|until)\b").is_match(blk.header.trim()) || blk.header.contains("#[") {
            return None;
        }
        let cond = self.cond(b)?;
        let parts = split_top(&cond, &[";"]);
        let test = match blk.kind {
            // `if x := f(); x > 0`
            Kind::If | Kind::ElseIf => parts.last().copied(),
            Kind::Loop => match self.loop_kind(b) {
                Loop::While => Some(cond.as_str()),
                Loop::Counted => parts.get(1).copied(),
                _ => None,
            },
            _ => None,
        }?;
        let test = self.logic(test.trim());
        (!test.is_empty()).then_some(test)
    }

    fn loop_kind(&self, b: usize) -> Loop {
        let blk = &self.tree.blocks[b];
        let word = rx!(r"\b(?:while|foreach|for|loop|do|repeat|until|forever)\b").find(&blk.header).map_or("", |m| m.as_str());
        let cond = tight(&blk.cond);
        match word {
            "do" | "repeat" => Loop::DoWhile,
            "loop" | "forever" => Loop::Forever,
            "while" | "until" => {
                if cond.is_empty() || rx!(r"^\(?(?:true|True|TRUE|YES|1)\)?$").is_match(&cond) {
                    Loop::Forever
                } else if rx!(r"^(?:let|var|case)\b").is_match(&cond) {
                    Loop::Each
                } else {
                    Loop::While
                }
            }
            "for" => {
                let parts = split_top(&cond, &[";"]);
                if cond.is_empty() {
                    Loop::Forever
                } else if parts.len() == 3 {
                    if parts[1].trim().is_empty() {
                        Loop::Forever
                    } else {
                        Loop::Counted
                    }
                } else if self.lang == "go" && !rx!(r"\brange\b|:=|<-").is_match(&cond) {
                    Loop::While
                } else {
                    Loop::Each
                }
            }
            _ => Loop::Each,
        }
    }

    /// Does `next` continue the `if` that `prev` belongs to, with nothing in between?
    fn attached(&self, prev: usize, next: usize) -> bool {
        let (p, n) = (&self.tree.blocks[prev], &self.tree.blocks[next]);
        if self.indent {
            return self.after(p.close) == Some(n.head) && self.lead(n.head) == self.lead(p.head);
        }
        let between = tight(&self.span((p.close, p.close_col.saturating_add(1)), (n.open, n.open_col.saturating_sub(1))));
        if n.kind == Kind::Else {
            return between == "else";
        }
        let Some(rest) = ["else if", "elseif", "elif", "elsif"].iter().find_map(|w| between.strip_prefix(w)) else { return false };
        // where braces are optional, a branch without them could hide between the two
        matches!(self.lang, "go" | "rs" | "swift") || (rest.starts_with('(') && group_end(rest) == Some(rest.len() - 1))
    }

    /// Is `inner` the first thing in the body of `outer`?
    fn opens_with(&self, outer: usize, inner: usize) -> bool {
        let (o, i) = (&self.tree.blocks[outer], &self.tree.blocks[inner]);
        if self.indent {
            return o.open != i.head && self.after(o.open) == Some(i.head);
        }
        tight(&self.span((o.open, o.open_col), (i.open, i.open_col.saturating_sub(1)))) == tight(&i.header)
    }

    /// Is `inner` the last thing in the body of `outer`?
    fn closes_with(&self, outer: usize, inner: usize) -> bool {
        let (o, i) = (&self.tree.blocks[outer], &self.tree.blocks[inner]);
        if self.indent {
            return o.close == i.close;
        }
        self.span((i.close, i.close_col.saturating_add(1)), (o.close, o.close_col)).trim().is_empty()
    }

    /// Is there an `else` after the block, with or without braces?
    fn has_else(&self, b: usize) -> bool {
        let blk = &self.tree.blocks[b];
        let starts = |t: &str| rx!(r"^(?:else|elif|elseif|elsif)\b").is_match(t.trim());
        if self.indent {
            return self.after(blk.close).is_some_and(|n| self.lead(n) == self.lead(blk.head) && starts(self.tree.code(n)));
        }
        let tail = self.tree.code(blk.close).get(blk.close_col.saturating_add(1)..).unwrap_or("").trim();
        if tail.is_empty() {
            self.after(blk.close).is_some_and(|n| starts(self.tree.code(n)))
        } else {
            starts(tail)
        }
    }

    /// The lines of a `switch` that are not inside a block of one of its cases.
    fn switch_lines(&self, sw: usize) -> Vec<(usize, &'a str)> {
        let open = self.tree.blocks[sw].open;
        self.tree.body_code(sw).filter(|(i, _)| *i == open || self.tree.block_at(*i) == Some(sw)).collect()
    }

    /// Is the block a `switch` statement (and not `x switch { ... }`, `select`, `match`)?
    fn switch_statement(&self, b: usize) -> bool {
        let blk = &self.tree.blocks[b];
        if blk.kind != Kind::Switch || !LABELS.contains(&self.lang) || !rx!(r"^(?:[A-Za-z_]\w*\s*:\s*)?switch\b").is_match(blk.header.trim()) {
            return false;
        }
        // cases that a macro writes, or that `#if` leaves out, are not there to be read
        !self.in_macro(blk.open) && !self.switch_lines(b).iter().any(|(_, l)| l.trim_start().starts_with('#'))
    }

    /// The cases of a `switch` written with labels. `None` when it is written another way.
    fn sections(&self, sw: usize) -> Option<Vec<Section>> {
        let tree = self.tree;
        let open = tree.blocks[sw].open;
        let mut out: Vec<Section> = Vec::new();
        // brackets open in the lines of the switch: `default:` inside `f({ default: 1 })` is not a label
        let mut depth = 0i32;
        for (i, range) in tree.body(sw) {
            let code = tree.code(i);
            let bytes = code.as_bytes();
            let end = range.end.min(bytes.len());
            let direct = i == open || tree.block_at(i) == Some(sw);
            // `fresh`: a statement may start here
            let (mut at, mut from, mut fresh) = (range.start, range.start, true);
            while at < end {
                let b = bytes[at];
                if direct && fresh && depth == 0 && matches!(b, b'c' | b'd') {
                    let (value, len) = match label(code.get(at..end)?) {
                        Label::Arrow => return None,
                        Label::No => (None, 0),
                        Label::Default(len) => (Some(String::new()), len),
                        Label::Case(v, len) => (Some(tight(self.text(i).get(at + v.start..at + v.end)?)), len),
                    };
                    if let Some(value) = value {
                        // what comes before the label on its line belongs to the case before
                        if let Some(s) = out.last_mut().filter(|_| !code[from..at].trim().is_empty()) {
                            s.body.push((i, from..at));
                        }
                        // labels one after the other lead to the same statements
                        match out.last_mut() {
                            Some(s) if self.bare(&s.body).is_empty() => s.labels.push((i, value)),
                            _ => out.push(Section { labels: vec![(i, value)], body: Vec::new() }),
                        }
                        at += len.max(1);
                        from = at.min(end);
                        continue;
                    }
                }
                match b {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    _ => {}
                }
                if !b.is_ascii_whitespace() {
                    fresh = matches!(b, b';' | b'{' | b'}');
                }
                at += 1;
            }
            if let Some(s) = out.last_mut().filter(|_| code.get(from..end).is_some_and(|r| !r.trim().is_empty())) {
                s.body.push((i, from..end));
            }
        }
        Some(out)
    }

    /// The statements of a case in one text, without the braces and the `;` that say nothing.
    fn bare(&self, body: &[(usize, Range<usize>)]) -> String {
        let mut out = String::new();
        for (i, r) in body {
            out.push_str(self.tree.code(*i).get(r.clone()).unwrap_or(""));
            out.push('\n');
        }
        let text: String = out.chars().filter(|c| !matches!(c, '{' | '}' | ';')).collect();
        text.trim().to_string()
    }

    /// The code of some lines as it is compared: strings included, blank space aside.
    /// Also how many lines of it do something.
    fn key(&self, body: impl Iterator<Item = (usize, Range<usize>)>) -> (String, usize) {
        let (mut out, mut lines) = (String::new(), 0);
        for (i, r) in body {
            let text = self.text(i);
            let t = tight(text.get(r).unwrap_or(""));
            if t.is_empty() {
                continue;
            }
            if !matches!(t.as_str(), "break;" | "break" | "{" | "}" | "pass") {
                lines += 1;
            }
            out.push_str(&t);
            out.push('\n');
        }
        (out, lines)
    }

    // ---------- statements ----------

    fn jump(&self, i: usize) -> Option<Jump> {
        let t = self.tree.code(i).trim();
        if let Some(c) = rx!(r"^(return|throw|rethrow|raise|break|continue|goto|yield\s+break)\b").captures(t) {
            return match &c[1] {
                "return" => Some(Jump::Return),
                "throw" | "rethrow" => (self.lang != "py").then_some(Jump::Throw),
                "raise" => (self.lang == "py").then_some(Jump::Throw),
                "break" => Some(Jump::Break),
                "continue" => Some(Jump::Continue),
                "goto" => matches!(self.lang, "c" | "cpp" | "objc" | "cs" | "go" | "php").then_some(Jump::Goto),
                _ => (self.lang == "cs").then_some(Jump::Return),
            };
        }
        let exits = match self.lang {
            "py" => rx!(r"^(?:sys\.exit|os\._exit|exit|quit)\s*\("),
            "js" => rx!(r"^process\.exit\s*\("),
            "go" => rx!(r"^(?:os\.Exit|panic|log\.Fatal\w*)\s*\("),
            "java" | "scala" | "groovy" => rx!(r"^System\.exit\s*\("),
            "kt" => rx!(r"^(?:System\.exit|exitProcess)\s*\("),
            "cs" => rx!(r"^Environment\.Exit\s*\("),
            "c" | "cpp" | "objc" => rx!(r"^(?:exit|abort|_exit|_Exit)\s*\("),
            "php" => rx!(r"^(?:exit|die)\b"),
            "swift" => rx!(r"^fatalError\s*\("),
            "ps" => rx!(r"^exit\b"),
            _ => return None,
        };
        exits.is_match(t).then_some(Jump::Exit)
    }

    /// Does the statement that starts on line `i` end there?
    fn complete(&self, i: usize) -> bool {
        let t = self.tree.code(i).trim();
        if !balanced(t) || ['"', '\'', '`'].iter().any(|q| t.matches(*q).count() % 2 == 1) {
            return false;
        }
        // a text with values in it that goes on in the next line: `${a ? `
        let raw = self.raw(i);
        if t.contains('`') && raw.matches('{').count() != raw.matches('}').count() {
            return false;
        }
        if t.ends_with(';') {
            return true;
        }
        if SEMICOLON.contains(&self.lang) || rx!(r"(?:[,+\-*/%&|^=<>!?:.\\(\[{]|\b(?:and|or|not|in|is|else|if|as))$").is_match(t) {
            return false;
        }
        if self.indent {
            return true;
        }
        // without a `;`, the next line may still carry the statement on
        match self.after(i) {
            Some(n) => !rx!(r"^(?:[.?:,+\-*/%&|^=<>(\[`]|(?:as|in|is|instanceof|else|and|or)\b)").is_match(self.tree.code(n).trim()),
            None => true,
        }
    }

    /// Is the statement on line `i` of block `b` one of its own, and not the body of an
    /// `if` without braces or the rest of an expression?
    fn standalone(&self, i: usize, b: usize) -> bool {
        if self.indent {
            return true;
        }
        let Some(p) = self.before(i).filter(|p| *p >= self.tree.blocks[b].open) else { return false };
        let t = self.tree.code(p).trim();
        if t.ends_with([';', '{', '}']) {
            return true;
        }
        if t.ends_with(':') {
            if rx!(r"^(?:case\b.*|default\s*):$").is_match(t) {
                return true;
            }
            // a label, and not the middle of `a ? b : c` written over three lines
            return rx!(r"^[A-Za-z_]\w*\s*:$").is_match(t) && self.before(p).is_some_and(|q| self.tree.code(q).trim().ends_with([';', '{', '}', ':']));
        }
        match self.lang {
            // braces are mandatory, and the words that jump only start a statement
            "go" | "swift" | "ps" => true,
            "js" | "kt" | "scala" | "groovy" => {
                if rx!(r"(?:[,+\-*/%&|^=<>!?:.\\(\[]|\belse|\bdo)$").is_match(t) || (t.ends_with(')') && self.ends_condition(p)) {
                    return false;
                }
                // the body of an `if` without braces is written further in than the `if`
                self.lead(p).len() >= self.lead(i).len()
            }
            _ => false,
        }
    }

    /// Does line `p` end with the `)` of the condition of an `if` or a loop, written on one
    /// line or over several? What comes next is then its body.
    fn ends_condition(&self, p: usize) -> bool {
        let mut depth = 0i32;
        for q in (p.saturating_sub(30)..=p).rev() {
            let code = self.tree.code(q);
            for (k, b) in code.bytes().enumerate().rev() {
                match b {
                    b')' => depth += 1,
                    b'(' => depth -= 1,
                    _ => continue,
                }
                if depth == 0 {
                    return rx!(r"(?:^|[^\w$.])(?:if|for|while|with|foreach|await)$").is_match(code[..k].trim_end());
                }
            }
        }
        // where it opens is out of sight: better to take it as one
        true
    }

    /// The last statement written directly in a block, when it has a line of its own.
    fn last_line(&self, b: usize) -> Option<usize> {
        let blk = &self.tree.blocks[b];
        let last = if self.indent {
            if blk.open == blk.close {
                return None;
            }
            blk.close
        } else {
            if !self.tree.code(blk.close).get(..blk.close_col.min(self.tree.code(blk.close).len()))?.trim().is_empty() {
                return None;
            }
            self.before(blk.close).filter(|l| *l > blk.open)?
        };
        (self.tree.block_at(last) == Some(b)).then_some(last)
    }

    /// A line that declares something: it is not code that runs when the program gets there.
    fn declares(&self, t: &str) -> bool {
        match self.lang {
            "cs" => rx!(r"^(?:(?:static|async|unsafe|private|public|internal|protected)\s+)*[\w<>\[\],.?()]+\s+\w+\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?:=>.*|where\b.*)?$").is_match(t),
            "rs" => rx!(r"^(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*(?:fn|struct|enum|impl|const|static|use|type|mod|trait|macro_rules!|extern)\b").is_match(t),
            "js" => rx!(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|enum|declare|abstract)\b").is_match(t),
            "py" => rx!(r"^(?:async\s+)?(?:def|class)\b").is_match(t),
            "php" => rx!(r"^(?:function|class|interface|trait)\b").is_match(t),
            "go" => rx!(r"^(?:type|const|func)\b").is_match(t),
            _ => rx!(r"^(?:fun|func|def|class|struct|enum|interface|typedef|using|namespace|template|static|private|public|protected|internal)\b").is_match(t),
        }
    }

    // ---------- B027: unreachable code ----------

    /// A statement right after one that always leaves the block.
    fn unreachable(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for i in 0..tree.ctx.code.len() {
            let Some(b) = tree.block_at(i) else { continue };
            if matches!(tree.blocks[b].kind, Kind::Class | Kind::Namespace) {
                continue;
            }
            let Some(jump) = self.jump(i) else { continue };
            if !self.complete(i) || !self.standalone(i, b) {
                continue;
            }
            // in Swift the line after a bare `return` is the value it returns
            if self.lang == "swift" && tree.code(i).trim() == "return" {
                continue;
            }
            let Some(n) = self.after(i) else { continue };
            if tree.block_at(n) != Some(b) || self.decl[n] || (self.indent && self.lead(n) != self.lead(i)) {
                continue;
            }
            let t = tree.code(n).trim();
            // the end of the block, another case, a label something jumps to, the rest of an expression
            let other = rx!(
                r"^(?:[}\])]|(?:case|default|else|elif|elseif|catch|finally|except|end|when|otherwise|endif|endwhile|endfor|endforeach|endswitch)\b|[#@]|[A-Za-z_$][\w$]*\s*:(?:[^:=]|$)|[.?:,+\-*/%&|^=<>]|<\?|\?>|break\s*;?$)"
            );
            if other.is_match(t) || self.declares(t) {
                continue;
            }
            // a name on a line of its own, with no `;`, can only be a macro: it writes a
            // `#pragma`, or the end of a block (`_Py_COMP_DIAG_POP`)
            if matches!(self.lang, "c" | "cpp" | "objc") && rx!(r"^[A-Za-z_]\w*(?:\([^()]*\))?$").is_match(t) {
                continue;
            }
            // `exit(1); return 1;` keeps a compiler quiet
            if matches!(jump, Jump::Exit | Jump::Throw) && rx!(r"^return\b").is_match(t) {
                continue;
            }
            hits.push(self.hit("B027", n));
        }
    }

    // ---------- B025: loops that never end ----------

    /// A loop whose condition nothing inside it can change, or whose counter runs away from its limit.
    fn stuck_loops(&self, hits: &mut Vec<Hit>) {
        if self.lang == "ps" {
            return;
        }
        for (b, blk) in self.tree.blocks.iter().enumerate() {
            if blk.kind != Kind::Loop || !self.real(b) {
                continue;
            }
            let stuck = match self.loop_kind(b) {
                Loop::Counted => self.wrong_way(b) || self.never_changes(b),
                Loop::While => self.never_changes(b),
                _ => false,
            };
            if stuck {
                hits.push(self.hit("B025", self.start(b)));
            }
        }
    }

    /// `for (i = 0; i < n; i--)`: the step takes the counter away from the limit.
    fn wrong_way(&self, b: usize) -> bool {
        let blk = &self.tree.blocks[b];
        let parts: Vec<String> = split_top(&blk.cond, &[";"]).iter().map(|p| tight(p)).collect();
        let [init, test, step] = parts.as_slice() else { return false };
        let first = |c: &regex::Captures| (1..c.len()).find_map(|k| c.get(k)).map_or(String::new(), |m| m.as_str().to_string());
        let (var, up) = if let Some(c) = rx!(r"^(?:\+\+(\$?[A-Za-z_]\w*)|(\$?[A-Za-z_]\w*)\+\+|(\$?[A-Za-z_]\w*)\+=\d+)$").captures(step) {
            (first(&c), true)
        } else if let Some(c) = rx!(r"^(?:--(\$?[A-Za-z_]\w*)|(\$?[A-Za-z_]\w*)--|(\$?[A-Za-z_]\w*)-=\d+)$").captures(step) {
            (first(&c), false)
        } else if let Some(c) = rx!(r"^(\$?[A-Za-z_]\w*)=(\$?[A-Za-z_]\w*)([+-])\d+$").captures(step) {
            if c[1] != c[2] {
                return false;
            }
            (c[1].to_string(), &c[3] == "+")
        } else {
            return false;
        };
        // the side of the limit the counter has to stay on
        let below = if let Some(c) = rx!(r"^(\$?[A-Za-z_]\w*)(<=?|>=?)([^&|?<>=!]+)$").captures(test).filter(|c| c[1] == var) {
            c[2].starts_with('<')
        } else if let Some(c) = rx!(r"^([^&|?<>=!]+)(<=?|>=?)(\$?[A-Za-z_]\w*)$").captures(test).filter(|c| c[3] == var) {
            c[2].starts_with('>')
        } else {
            return false;
        };
        if below == up {
            return false;
        }
        if below {
            // going down under a limit is, with an unsigned counter, a known way to stop at zero:
            // only a counter that starts at a number is certainly wrong
            let start = Regex::new(&format!(r"(?:^|[^\w$]){}:?=(\d+)$", regex::escape(&var))).ok().and_then(|re| re.captures(init).map(|c| c[1].to_string()));
            let unsigned = matches!(self.lang, "c" | "cpp" | "objc" | "cs" | "go" | "kt" | "swift");
            match start {
                Some(s) if s == "0" || !unsigned => {}
                _ => return false,
            }
        }
        let body = self.tree.body_text(b);
        !leaves(&body) && Uses::of(&var, self.lang).is_some_and(|u| !u.assigned.is_match(&body))
    }

    /// `while (i < n) { total += a[i]; }`: the names the condition reads belong to the
    /// function alone, and nothing in the loop writes to them.
    fn never_changes(&self, b: usize) -> bool {
        let tree = self.tree;
        let blk = &tree.blocks[b];
        let Some(f) = tree.func_of(b).filter(|f| tree.blocks[*f].kind == Kind::Func) else { return false };
        let parts: Vec<String> = split_top(&blk.cond, &[";"]).iter().map(|p| tight(p)).collect();
        let (test, step) = match parts.as_slice() {
            [test] => (test.as_str(), ""),
            [_, test, step] => (test.as_str(), step.as_str()),
            _ => return false,
        };
        let Some(names) = watched(&self.logic(test)) else { return false };
        let body = tree.body_text(b);
        if leaves(&body) || (self.lang == "rs" && body.contains('?')) {
            return false;
        }
        let inside = format!("{step}\n{body}");
        names.iter().all(|(name, role)| Uses::of(name, self.lang).is_some_and(|uses| !uses.changed(&inside, *role) && self.own(name, &uses, f, b, *role)))
    }

    /// Is the name a variable of this function alone: a parameter by value or a local
    /// declared before the loop, that nothing written elsewhere can reach?
    fn own(&self, name: &str, uses: &Uses, f: usize, b: usize, role: Role) -> bool {
        let flag = role == Role::Flag;
        let tree = self.tree;
        let (func, lp) = (&tree.blocks[f], &tree.blocks[b]);
        let whole = tree.body_text(f);
        if uses.shared.is_match(&whole) || (self.lang == "cpp" && rx!(r"\[\s*[&=]").is_match(&whole)) {
            return false;
        }
        for l in func.open..=func.close.min(tree.ctx.code.len().saturating_sub(1)) {
            if l >= lp.head && l <= lp.close {
                continue;
            }
            let code = tree.code(l);
            if uses.address.is_match(code) {
                return false;
            }
            // (the line of the header names the parameters: it is not a use)
            if l == func.open {
                continue;
            }
            // a collection is changed by whoever holds it, without a word written to its name:
            // once it has another name, or somebody was given it, the loop cannot tell
            if role == Role::Collection && l < lp.head && (uses.aliased.is_match(code) || uses.passed.is_match(code)) {
                return false;
            }
            let reached = if role == Role::Collection { uses.named.is_match(code) } else { uses.assigned.is_match(code) };
            if !reached {
                continue;
            }
            // written inside a function declared in this one: it may run while the loop does
            let direct = tree.block_at(l).is_none_or(|at| tree.ancestors(at).take_while(|a| *a != f).all(|a| tree.blocks[a].kind.is_control()));
            let arrow = matches!(self.lang, "java" | "kt" | "swift" | "scala" | "rs") && code.contains("->");
            if !direct || arrow || rx!(r"=>|\blambda\b|\bfunction\b|\bfunc\b|\bdelegate\b|\bfn\b|\^\s*[({]|\|[^|]*\|").is_match(code) {
                return false;
            }
        }
        let bare = name.trim_start_matches('$');
        let n = regex::escape(bare);
        if parse::params(self.lang, &func.header, &func.name).iter().any(|p| p == bare) {
            // a flag is a parameter that says it is a boolean; anything else may be an object somebody else holds
            if flag && !Regex::new(&format!(r"\b(?:bool|boolean|Boolean|Bool|BOOL|_Bool)\s+\$?{n}(?:[^\w$]|$)|[^\w$]\$?{n}\s*:?\s*(?:bool|boolean|Boolean|Bool)\b")).is_ok_and(|re| re.is_match(&func.header)) {
                return false;
            }
            // by reference: what it names lives outside the function
            return Regex::new(&format!(r"(?:&|\bref\b|\bout\b|\binout\b)\s*(?:[\w.<>\[\]]+\s+)?\$?{n}(?:[^\w$]|$)|[^\w$]{n}\s*:\s*inout\b")).is_ok_and(|re| !re.is_match(&func.header));
        }
        let before: Vec<&str> = (func.open..=lp.open).map(|l| tree.code(l)).collect();
        let before = before.join("\n");
        // a flag starts as a value written in the code: `done = false`
        if flag && !Regex::new(&format!(r"(?:^|[^\w$.])\$?{n}\s*(?::[^=\n;]+)?:?=\s*(?:true|false|True|False|TRUE|FALSE|YES|NO|None|null|nil|NULL|nullptr|undefined|-?\d+)\s*(?:[;,)\n]|$)")).is_ok_and(|re| re.is_match(&before)) {
            return false;
        }
        self.declared(name, &before)
    }

    /// Is the name declared in this text as a local variable?
    fn declared(&self, name: &str, text: &str) -> bool {
        let n = regex::escape(name);
        let pattern = match self.lang {
            "js" => format!(r"\b(?:let|var|const)\s+(?:[^;=]*,\s*)?{n}(?:[^\w$]|$)"),
            "py" => format!(r"(?m)^\s*(?:[\w\s,.\[\]*]*,\s*)?{n}\s*(?:,[\w\s,.\[\]*]*)?(?::[^=\n]+)?=(?:[^=]|$)|\bfor\b[^:\n]*[^\w.]{n}\b[^:\n]*\bin\b|\bas\s+{n}\b"),
            "go" => format!(r"(?m)(?:^|[\s,;({{]){n}\s*(?:,[\w\s,]*)?:=|\bvar\s+(?:[\w\s,]*,\s*)?{n}\b"),
            "rs" => format!(r"\blet\s+(?:mut\s+)?{n}\b|\bfor\s+(?:mut\s+)?{n}\b"),
            "kt" | "scala" => format!(r"\b(?:val|var)\s+{n}\b"),
            "swift" => format!(r"\b(?:let|var)\s+{n}\b"),
            // every variable of a PHP function is its own, unless it says `global` or `static`
            "php" => return true,
            _ => {
                // `Type name`, `final Type name = ...`, `int i = 0, j = 0`
                let kind = r"(?:[A-Za-z_][\w.:]*(?:<[^;(){}=]*>)?(?:\[\s*\])*\??\s+)+";
                let one = r"[*&]*\s*[A-Za-z_]\w*\s*(?:=[^;(){},]*|\[[^\]]*\])?";
                format!(r"(?m)(?:^|[;{{}}(])\s*({kind})(?:{one},\s*)*[*&]*\s*{n}\s*(?:=[^=]|[;,:)\[])")
            }
        };
        let Ok(re) = Regex::new(&pattern) else { return false };
        if matches!(self.lang, "js" | "py" | "go" | "rs" | "kt" | "scala" | "swift") {
            return re.is_match(text);
        }
        // `return x;` and `else x = 1;` are not declarations
        let found = re.captures_iter(text).any(|c| {
            !c[1].split_whitespace().any(|w| matches!(w, "return" | "else" | "new" | "throw" | "case" | "goto" | "delete" | "typeof" | "sizeof" | "await" | "yield" | "in" | "is" | "as" | "not" | "and" | "or" | "out" | "ref" | "do"))
        });
        found
    }

    // ---------- B026: recursion that never ends ----------

    /// A function that calls itself on every path, and an accessor that reads or writes itself.
    fn endless_recursion(&self, hits: &mut Vec<Hit>) {
        if matches!(self.lang, "scala" | "objc" | "ps") {
            return;
        }
        for f in &self.tree.funcs {
            if f.name.is_empty() {
                continue;
            }
            if self.accessor_loops(f) || self.calls_itself(f) {
                hits.push(self.hit("B026", f.start));
            }
        }
        match self.lang {
            "cs" => self.csharp_accessors(hits),
            "kt" => self.kotlin_accessors(hits),
            _ => {}
        }
    }

    /// The only statement of a block, without its `;`.
    fn only_statement(&self, b: usize) -> Option<String> {
        let mut lines = self.tree.body_code(b).map(|(_, l)| l.trim()).filter(|l| !l.is_empty());
        let one = lines.next()?;
        if lines.next().is_some() {
            return None;
        }
        Some(tight(one.trim_end_matches(';')))
    }

    /// `get { return Size; }` inside the property `Size`; `set size(v) { this.size = v; }`.
    fn accessor_loops(&self, f: &Func) -> bool {
        let tree = self.tree;
        let blk = &tree.blocks[f.block];
        let Some(body) = self.only_statement(f.block) else { return false };
        match self.lang {
            "cs" if matches!(f.name.as_str(), "get" | "set" | "init") => {
                let Some(p) = blk.parent else { return false };
                let header = tree.blocks[p].header.trim();
                if header.contains('(') {
                    return false;
                }
                let Some(prop) = rx!(r"([A-Za-z_]\w*)$").captures(header).map(|c| c[1].to_string()) else { return false };
                if f.name == "get" {
                    body == format!("return {prop}") || body == format!("return this.{prop}")
                } else {
                    body == format!("{prop}=value") || body == format!("this.{prop}=value")
                }
            }
            "js" => {
                let Some(c) = rx!(r"^(?:(?:public|private|protected|static|override)\s+)*(get|set)\s+([\w$]+)\s*\(").captures(blk.header.trim()) else { return false };
                if &c[1] == "get" {
                    body == format!("return this.{}", &c[2])
                } else {
                    f.params.first().is_some_and(|v| body == format!("this.{}={}", &c[2], v))
                }
            }
            "py" => {
                let Some(above) = self.before(f.start).map(|l| tight(tree.code(l))) else { return false };
                if rx!(r"^@(?:[\w.]+\.)?(?:cached_)?property$").is_match(&above) {
                    body == format!("return self.{}", f.name)
                } else if above == format!("@{}.setter", f.name) {
                    f.params.get(1).is_some_and(|v| body == format!("self.{}={}", f.name, v))
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// C# accessors written as one expression: `int Size => Size;`, `get => Size;`, `set => Size = value;`.
    fn csharp_accessors(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for i in 0..tree.ctx.code.len() {
            let Some(b) = tree.block_at(i) else { continue };
            let t = tight(tree.code(i));
            let found = match tree.blocks[b].kind {
                Kind::Class => rx!(r"^((?:[\w<>\[\],.?]+ )+)(\w+)=>(?:this\.)?(\w+);$")
                    .captures(&t)
                    .is_some_and(|c| c[2] == c[3] && !c[1].split(' ').any(|w| matches!(w, "return" | "await" | "yield" | "throw" | "new" | "case" | "else" | "var" | "in" | "is" | "as" | "out" | "ref"))),
                Kind::Other => {
                    let header = tree.blocks[b].header.trim();
                    let prop = rx!(r"([A-Za-z_]\w*)$").captures(header).map(|c| c[1].to_string()).filter(|_| !header.contains('('));
                    prop.is_some_and(|p| {
                        let own = rx!(r"^(?:(?:private|protected|internal) )?(get|set|init)=>(?:this\.)?(\w+)(=value)?;$").captures(&t);
                        own.is_some_and(|c| c[2] == p && (&c[1] == "get") == c.get(3).is_none())
                    })
                }
                _ => false,
            };
            if found {
                hits.push(self.hit("B026", i));
            }
        }
    }

    /// Kotlin: `get() = size` under `val size`; the stored value is `field`.
    fn kotlin_accessors(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        // the property an accessor on line `i` belongs to
        let property = |i: usize| -> Option<String> {
            let mut at = i;
            for _ in 0..3 {
                at = self.before(at)?;
                let t = tree.code(at).trim();
                if let Some(c) = rx!(r"\b(?:val|var)\s+(?:[\w<>?,\s]+\.)?(\w+)\s*(?:[:=]|$)").captures(t) {
                    return Some(c[1].to_string());
                }
                if !rx!(r"^(?:(?:private|protected|internal)\s+)?(?:get|set)\b|^\}").is_match(t) {
                    return None;
                }
            }
            None
        };
        for i in 0..tree.ctx.code.len() {
            let t = tight(tree.code(i));
            let found = if let Some(c) = rx!(r"^get\(\)=(?:this\.)?(\w+)$").captures(&t) {
                property(i).is_some_and(|p| p == c[1])
            } else if let Some(c) = rx!(r"^set\((\w+)\)\{(?:this\.)?(\w+)=(\w+)\}$").captures(&t) {
                c[1] == c[3] && property(i).is_some_and(|p| p == c[2])
            } else {
                false
            };
            if found {
                hits.push(self.hit("B026", i));
            }
        }
        for (b, blk) in tree.blocks.iter().enumerate() {
            let header = tight(&blk.header);
            let Some(body) = self.only_statement(b) else { continue };
            let found = if header == "get()" {
                property(blk.head).is_some_and(|p| body == format!("return {p}") || body == format!("return this.{p}"))
            } else if let Some(c) = rx!(r"^set\((\w+)\)$").captures(&header) {
                property(blk.head).is_some_and(|p| body == format!("{p}={}", &c[1]) || body == format!("this.{p}={}", &c[1]))
            } else {
                false
            };
            if found {
                hits.push(self.hit("B026", blk.head));
            }
        }
    }

    /// A function with no branch at all, that calls itself where it is sure to get.
    fn calls_itself(&self, f: &Func) -> bool {
        let tree = self.tree;
        let blk = &tree.blocks[f.block];
        let lang = self.lang;
        if !tree.children[f.block].is_empty() || f.params.contains(&f.name) {
            return false;
        }
        if lang == "cs" && matches!(f.name.as_str(), "get" | "set" | "init" | "add" | "remove") {
            return false;
        }
        // `void IList.Clear()`, `fun String.clear()`: the call inside may be to another function of that name
        if blk.header.contains(&format!(".{}", f.name)) || rx!(r"\b(?:async|tailrec|suspend|abstract|external|extern|declare)\b").is_match(&blk.header) {
            return false;
        }
        let body = tree.body_text(f.block);
        // (the cheap question first: most functions never write their own name)
        if !body.contains(f.name.as_str()) {
            return false;
        }
        // anything that decides, waits or hands the call to someone else
        let branches = rx!(
            r"\b(?:if|else|unless|guard|switch|match|when|case|while|for|foreach|loop|do|until|repeat|try|catch|except|finally|and|or|assert\w*|require\w*|check\w*|precondition\w*|yield|await|go|defer|lambda|delegate|spawn\w*|launch\w*|schedule\w*|setTimeout|setInterval|setImmediate|nextTick|requestAnimationFrame|queueMicrotask|invokeLater|dispatch\w*|post\w*|Invoke|BeginInvoke|then|subscribe|bind|partial|lazy)\b|\?|&&|\|\||=>"
        );
        if branches.is_match(&body) || (matches!(lang, "java" | "kt" | "swift" | "rs") && body.contains("->")) || (lang == "rs" && rx!(r"\|[^|\n]*\|").is_match(&body)) {
            return false;
        }
        // the name is given to something else inside the function: `use std::fs::rename;`, `const close = require(...)`
        let n = regex::escape(&f.name);
        if Regex::new(&format!(r"\b(?:use|import|from|let|const|var|val|auto|using)\b[^;\n]*[^\w$]{n}(?:[^\w$(]|$)|(?:^|[^\w$.]){n}\s*:?=[^=]")).is_ok_and(|re| re.is_match(&body)) {
            return false;
        }
        // a function declared inside a method is a name of its own: `this.name()` is another function
        let class = f.class.filter(|c| blk.parent == Some(*c)).map(|c| &tree.blocks[c]);
        let constructor = class.is_some_and(|c| c.name == f.name);
        // how the function is called from inside itself
        let prefix: String = match (lang, class.is_some()) {
            ("js", true) => r"this\.".into(),
            ("js", false) if !rx!(r"\bfunction\b|=>$").is_match(blk.header.trim()) => r"this\.".into(),
            ("py", true) => r"(?:self|cls)\.".into(),
            ("php", true) => r"(?:\$this->|self::|static::)".into(),
            ("rs", true) => {
                // `impl Trait for Type`: `self.name()` may be the method the type itself has
                if class.is_some_and(|c| rx!(r"\bfor\b").is_match(&c.header)) {
                    return false;
                }
                r"(?:self\.|Self::)".into()
            }
            ("go", _) => match rx!(r"^func\s*\(\s*(\w+)\s+[^)]*\)").captures(blk.header.trim()) {
                Some(c) => format!(r"{}\.", regex::escape(&c[1])),
                None if rx!(r"^func\s*\(").is_match(blk.header.trim()) => return false,
                None => String::new(),
            },
            ("swift", true) => r"(?:self\.)?".into(),
            ("java" | "cs" | "kt" | "dart" | "groovy" | "cpp", true) => r"(?:this\.|this->)?".into(),
            _ => String::new(),
        };
        let Ok(call) = Regex::new(&format!(r"(?:^|[^\w$.>:@])(new\s+)?{prefix}{}\s*\(", regex::escape(&f.name))) else { return false };
        let params: Vec<&String> = f.params.iter().filter(|p| !matches!(p.as_str(), "self" | "cls") || !matches!(lang, "py" | "rs")).collect();
        let mut gone = false;
        for (i, code) in tree.body_code(f.block) {
            if i != blk.open && tree.block_at(i) != Some(f.block) {
                continue;
            }
            if gone {
                return false;
            }
            for c in call.captures_iter(code) {
                // `new Name(...)` is this function only when the function is the constructor
                if c.get(1).is_some() != constructor {
                    continue;
                }
                let Some(open) = c.get(0).map(|m| m.end() - 1) else { continue };
                let Some(end) = group_end(&code[open..]) else { return false };
                let inner = &code[open + 1..open + end];
                let args: Vec<String> = if inner.trim().is_empty() { Vec::new() } else { split_top(inner, &[","]).iter().map(|a| tight(a)).collect() };
                if args.len() != params.len() {
                    continue;
                }
                // where a name may have several functions, the same arguments make it this one
                let same = |(a, p): (&String, &&String)| rx!(r"^(?:\w+:|ref |out |in )?(\w+)$").captures(a).is_some_and(|c| c[1] == ***p);
                if OVERLOADS.contains(&lang) && !args.iter().zip(&params).all(same) {
                    continue;
                }
                return true;
            }
            // nothing after a statement that leaves is sure to run
            gone = rx!(r"\b(?:return|throw|raise|panic|exit|Exit|die|abort|fatal\w*|Fatal\w*)\b").is_match(code);
        }
        false
    }

    // ---------- B028, B031, B032, C084: conditions ----------

    /// A condition with one possible answer: it contradicts itself, or it repeats what
    /// the branch it is in has just asked.
    fn settled_conditions(&self, hits: &mut Vec<Hit>) {
        for (b, blk) in self.tree.blocks.iter().enumerate() {
            if !matches!(blk.kind, Kind::If | Kind::ElseIf | Kind::Loop) || !self.real(b) {
                continue;
            }
            let Some(test) = self.test(b) else { continue };
            // a constant is C084's
            if constant(&test) {
                continue;
            }
            if settled(&test, self.lang) || self.asked_above(b, &test) {
                hits.push(self.hit("B028", self.start(b)));
            }
        }
    }

    /// Does the condition hold what another rule reports? A size or an unsigned number
    /// compared with zero (B080), a comparison with `true` or `false` (C064), the same
    /// value on both sides of an operator (C096, B030), `!!x`, `!(a == b)` (C096).
    fn elsewhere(&self, b: usize, test: &str) -> bool {
        let parts: Vec<&str> = split_top(test, &["&&", "||"]).into_iter().map(unwrap).collect();
        let plain = rx!(r"^[A-Za-z_$][\w$.]*$");
        if parts.windows(2).any(|w| w[0] == w[1] && plain.is_match(w[0])) {
            return true;
        }
        let twice = |part: &&str| rx!(r"^([^=!<>]+)(===|==|<=|>=|<|>)([^=!<>]+)$").captures(part).is_some_and(|c| c[1] == c[3] && plain.is_match(&c[1]) && (c[1].contains('.') || !c[2].starts_with('=')));
        if parts.iter().any(twice) {
            return true;
        }
        if matches!(self.lang, "js" | "c" | "cpp" | "php" | "objc") && test.starts_with("!!") {
            return true;
        }
        if matches!(self.lang, "js" | "java" | "c" | "php" | "dart" | "kt" | "go" | "groovy") && rx!(r#"(?:^|[(&|])!\([\w.$\[\]]+(?:===?|!==?)(?:[\w.$\[\]-]+|"[^"]*"|'[^']*')\)"#).is_match(test) {
            return true;
        }
        if rx!(r"(?:\.(?:length|Length|size|Count|count|len)(?:\(\))?|\b(?:len|cap|count|strlen|sizeof|abs|fabs|Abs)\((?:[^()]|\([^()]*\))*\))(?:<|>=)0(?:[^\w.]|$)").is_match(test) {
            return true;
        }
        if matches!(self.lang, "java" | "c" | "cpp" | "go" | "scala" | "rs" | "py" | "objc") && rx!(r"[!=]=(?:true|false|True|False|YES)\b|\b(?:true|false|True|False|YES)[!=]=").is_match(test) {
            return true;
        }
        // `n < 0`, where `n` is declared as a number that has no sign
        let zero = rx!(r"(?:^|[^\w$.\])])([A-Za-z_]\w*)(?:<|>=)0(?:[^\w.]|$)");
        if !zero.is_match(test) {
            return false;
        }
        let Some(f) = self.tree.func_of(b) else { return false };
        let text = format!("{}\n{}", self.tree.blocks[f].header, self.tree.body_text(f));
        zero.captures_iter(test).any(|c| {
            let n = regex::escape(&c[1]);
            let unsigned = format!(
                r"\b{n}\s*:\s*(?:u8|u16|u32|u64|u128|usize|UInt\w*|ULong|UShort|UByte)\b|\b(?:unsigned(?:\s+(?:int|long|short|char))*|size_t|uint\w*|ulong|ushort|UInt\w*|NSUInteger|DWORD)\s+{n}\b|\b{n}\s+uint\w*\b|\b{n}\s*:=\s*uint\w*\("
            );
            Regex::new(&unsigned).is_ok_and(|re| re.is_match(&text))
        })
    }

    /// `if (a) { if (a) {`: the first thing a branch does is ask again what decided it.
    fn asked_above(&self, b: usize, test: &str) -> bool {
        let blk = &self.tree.blocks[b];
        let Some(p) = blk.parent else { return false };
        if blk.kind != Kind::If || !pure(test) || !matches!(self.tree.blocks[p].kind, Kind::If | Kind::ElseIf | Kind::Else) || !self.opens_with(p, b) {
            return false;
        }
        let Some((chain, place)) = self.member[p] else { return false };
        // the conditions of the branches before were false, the one of this branch was true:
        // the same question, or its contrary, has one answer
        self.chains[chain][..=place].iter().any(|m| self.test(*m).is_some_and(|other| pure(&other) && (other == test || opposite(&other, test))))
    }

    /// The same condition twice in one `if` / `else if` chain: the second never runs.
    fn repeated_conditions(&self, hits: &mut Vec<Hit>) {
        for chain in &self.chains {
            let mut seen: Vec<String> = Vec::new();
            for b in chain {
                let Some(test) = self.test(*b) else { continue };
                if consumes(&test) {
                    continue;
                }
                if seen.contains(&test) {
                    hits.push(self.hit("B031", self.start(*b)));
                } else {
                    seen.push(test);
                }
            }
        }
    }

    /// The same value in two cases of one `switch`: the second never runs.
    fn repeated_cases(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for (b, blk) in tree.blocks.iter().enumerate() {
            if blk.kind != Kind::Switch {
                continue;
            }
            let mut values: Vec<(usize, String)> = Vec::new();
            if self.lang == "py" {
                for c in &tree.children[b] {
                    let child = &tree.blocks[*c];
                    if rx!(r"^case\b").is_match(child.header.trim()) {
                        values.extend(self.cond(*c).map(|v| (child.head, v)));
                    }
                }
            } else if matches!(self.lang, "js" | "php" | "groovy") && self.switch_statement(b) {
                let Some(sections) = self.sections(b) else { continue };
                values.extend(sections.into_iter().flat_map(|s| s.labels));
            }
            let mut seen: Vec<&str> = Vec::new();
            for (line, value) in &values {
                if value.is_empty() || value == "_" || consumes(value) {
                    continue;
                }
                if seen.contains(&value.as_str()) {
                    hits.push(self.hit("B032", *line));
                } else {
                    seen.push(value);
                }
            }
        }
    }

    /// `if (true)`, `if (0)`, `if (1 == 1)`: a condition that is a value.
    fn literal_conditions(&self, hits: &mut Vec<Hit>) {
        for (b, blk) in self.tree.blocks.iter().enumerate() {
            if !matches!(blk.kind, Kind::If | Kind::ElseIf) || !self.real(b) {
                continue;
            }
            let Some(test) = self.test(b) else { continue };
            if constant(&test) {
                hits.push(self.hit("C084", self.start(b)));
            }
        }
    }

    // ---------- B033, C040, C085: switch ----------

    /// A case with statements that runs into the next one, with nothing that says it is meant.
    fn fall_through(&self, hits: &mut Vec<Hit>) {
        if !FALLS.contains(&self.lang) {
            return;
        }
        for b in 0..self.tree.blocks.len() {
            if !self.switch_statement(b) {
                continue;
            }
            let Some(sections) = self.sections(b) else { continue };
            for pair in sections.windows(2) {
                let (section, next) = (&pair[0], &pair[1]);
                let code = self.bare(&section.body);
                let (Some(first), Some(last), Some(until)) = (section.labels.first(), section.labels.last(), next.labels.first()) else { continue };
                // any statement that may leave the case, wherever it is in it, is taken as doing so
                let stops = rx!(
                    r"(?i)\b(?:break|return|throw|continue|goto|yield|exit\w*|die|abort\w*|fatal\w*|panic\w*|unreachable\w*|assert_?never|fail\w*|terminate\w*|usage|bail\w*|croak|not_?reached|longjmp|exhaustive\w*|never)\b|fall_?through"
                );
                if code.is_empty() || stops.is_match(&code) {
                    continue;
                }
                // `if (x)` right before the next label: the label is inside the `if`, and the case is not over
                let hanging = section.body.last().and_then(|(i, r)| self.tree.code(*i).get(r.clone())).is_some_and(|t| matches!(control_head(t.trim()), Some((_, ""))));
                if hanging {
                    continue;
                }
                let meant = rx!(r"(?i)falls?[\s_-]*thr(?:ough|u)|no[\s_-]?break|intentional|fall[\s_-]*into|drop[\s_-]*through|pass[\s_-]*through");
                if (first.0..=until.0).any(|l| meant.is_match(self.raw(l))) {
                    continue;
                }
                hits.push(self.hit("B033", last.0));
            }
        }
    }

    /// How many values the cases of a switch name, and whether it has a `default`.
    /// `None` when it is not written with labels.
    fn cases(&self, sw: usize) -> Option<(usize, bool)> {
        let sections = self.sections(sw)?;
        let (mut cases, mut default) = (0, false);
        for (_, value) in sections.iter().flat_map(|s| &s.labels) {
            if value.is_empty() {
                default = true;
            } else {
                cases += split_top(value, &[","]).len();
            }
        }
        Some((cases, default))
    }

    /// A `switch` with no `default`.
    fn no_default(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for (b, blk) in tree.blocks.iter().enumerate() {
            if blk.kind != Kind::Switch {
                continue;
            }
            let missing = if self.lang == "py" {
                let cases: Vec<String> = tree.children[b].iter().filter(|c| rx!(r"^case\b").is_match(tree.blocks[**c].header.trim())).map(|c| tight(&tree.blocks[*c].cond)).collect();
                // `case _:` and `case other:` take everything
                !cases.is_empty() && !cases.iter().any(|c| rx!(r"^[a-z_]\w*$").is_match(c))
            } else {
                // the compiler asks for every case in Swift
                self.lang != "swift" && self.switch_statement(b) && self.cases(b).is_some_and(|(n, default)| n > 0 && !default)
            };
            if missing {
                hits.push(self.hit("C040", self.start(b)));
            }
        }
    }

    /// A `switch` with one `case`: an `if` says the same with less.
    fn single_case(&self, hits: &mut Vec<Hit>) {
        for (b, blk) in self.tree.blocks.iter().enumerate() {
            if self.switch_statement(b) && !blk.header.contains(".(type)") && self.cases(b).is_some_and(|(n, _)| n == 1) {
                hits.push(self.hit("C085", self.start(b)));
            }
        }
    }

    // ---------- C027, C028, C066: branches ----------

    /// An empty branch or loop, with no comment that says why.
    fn empty_blocks(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for (b, blk) in tree.blocks.iter().enumerate() {
            let empty = match blk.kind {
                Kind::If | Kind::ElseIf | Kind::Else | Kind::Try | Kind::Finally => true,
                // `select {}` waits for ever, on purpose; `match never {}` is how Rust says a value cannot exist
                Kind::Switch => self.lang != "rs" && !rx!(r"^select\b").is_match(blk.header.trim()),
                // a loop whose header does the work needs no body: `while (it.next()) {}`, `for (p = s; *p; p++) {}`
                Kind::Loop => match self.loop_kind(b) {
                    Loop::While => pure(&blk.cond),
                    // `for _ in rest {}`, `for x in generator: pass`: it runs an iterator to its end, on purpose
                    _ => false,
                },
                _ => false,
            };
            if !empty || !self.real(b) || self.commented(b) {
                continue;
            }
            let nothing = if self.indent {
                // `if a: pass` followed by `elif` says "nothing for this case" in so many words
                let alone = match blk.kind {
                    Kind::If | Kind::ElseIf => !self.has_else(b),
                    _ => true,
                };
                let mut lines = tree.body_code(b).map(|(_, l)| l.trim()).filter(|l| !l.is_empty()).peekable();
                alone && lines.peek().is_some() && lines.all(|l| matches!(l, "pass" | "..."))
            } else {
                tree.is_empty(b)
            };
            if nothing {
                hits.push(self.hit("C027", self.start(b)));
            }
        }
    }

    /// Branches that do the same whatever the condition: `if` / `else`, the cases of a
    /// `switch`, the two sides of `? :` when they are more than a plain value.
    fn identical_branches(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        // (what the branch does, how many lines of it, where it starts)
        let report = |branches: &[(String, usize, usize)], complete: bool, head: usize, hits: &mut Vec<Hit>| {
            if branches.len() < 2 || branches.iter().any(|b| b.0.is_empty()) {
                return;
            }
            if complete && branches.iter().all(|b| b.0 == branches[0].0) {
                // whatever the condition, the same code runs
                hits.push(self.hit("C028", head));
                return;
            }
            // one line the same in two branches is often on purpose; more is a copy
            let twice = branches.iter().enumerate().find(|(i, b)| b.1 >= 2 && branches[..*i].iter().any(|a| a.0 == b.0));
            if let Some((_, b)) = twice {
                hits.push(self.hit("C028", b.2));
            }
        };
        for chain in &self.chains {
            let branches: Vec<(String, usize, usize)> = chain
                .iter()
                .map(|b| {
                    let (key, lines) = self.key(tree.body(*b));
                    (key, lines, self.start(*b))
                })
                .collect();
            let complete = chain.last().is_some_and(|b| tree.blocks[*b].kind == Kind::Else) && !self.has_else(chain[chain.len() - 1]);
            // `if (a) return true; else return true;` is the `if` that returns a boolean: C065 has it
            if branches.len() == 2 && branches.iter().all(|b| rx!(r"^(?:return )?(?:true|false|True|False);?\n$").is_match(&b.0)) {
                continue;
            }
            report(&branches, complete, self.start(chain[0]), hits);
        }
        for (b, blk) in tree.blocks.iter().enumerate() {
            if !self.switch_statement(b) {
                continue;
            }
            let Some(sections) = self.sections(b) else { continue };
            let default = sections.iter().any(|s| s.labels.iter().any(|l| l.1.is_empty()));
            let branches: Vec<(String, usize, usize)> = sections
                .iter()
                .filter(|s| !self.bare(&s.body).is_empty())
                .map(|s| {
                    let (key, lines) = self.key(s.body.iter().cloned());
                    (key, lines, s.labels.first().map_or(blk.head, |l| l.0))
                })
                .collect();
            // a case with no statements of its own runs into the next: it is not a branch that differs
            report(&branches, default && branches.len() == sections.len(), self.start(b), hits);
        }
        if TERNARY.contains(&self.lang) {
            for i in 0..tree.ctx.code.len() {
                if tree.code(i).contains('?') && self.same_sides(i) {
                    hits.push(self.hit("C028", i));
                }
            }
        } else if self.lang == "py" {
            for i in 0..tree.ctx.code.len() {
                if !tree.code(i).contains(" else ") {
                    continue;
                }
                let t = tight(&self.text(i));
                let same = rx!(r"^(?:return |[\w.\[\]]+=)?(.+) if (.+) else (.+)$").captures(&t).is_some_and(|c| c[1] == c[3] && !c[1].contains(" if ") && !c[2].contains(" else ") && balanced(&c[1]));
                if same {
                    hits.push(self.hit("C028", i));
                }
            }
        }
    }

    /// `c ? x : x` on line `i`.
    fn same_sides(&self, i: usize) -> bool {
        let code = self.tree.code(i);
        let bytes = code.as_bytes();
        let text = self.text(i);
        for q in 0..bytes.len() {
            if bytes[q] != b'?' {
                continue;
            }
            // `a?.b`, `a ?? b`, `a ?: b`, `x?: T`, `int? x`, `List<?>`, `?int`
            let next = bytes.get(q + 1).copied().unwrap_or(b' ');
            let prev = code[..q].trim_end().bytes().next_back().unwrap_or(b' ');
            if matches!(next, b'.' | b'?' | b':' | b'[' | b')' | b',' | b'>' | b';' | b'=' | b'-') || !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b')' | b']' | b'"' | b'\'' | b'}' | b'$')) {
                continue;
            }
            // the `:` that answers this `?`
            let (mut depth, mut inner, mut colon) = (0i32, 0u32, None);
            let mut k = q + 1;
            while k < bytes.len() {
                match bytes[k] {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    b'?' if depth == 0 && !matches!(bytes.get(k + 1), Some(b'.' | b'?' | b':' | b'[')) => inner += 1,
                    b':' if depth == 0 && bytes.get(k + 1) != Some(&b':') && bytes[k - 1] != b':' && bytes[k - 1] != b'?' => {
                        if inner == 0 {
                            colon = Some(k);
                            break;
                        }
                        inner -= 1;
                    }
                    b';' if depth == 0 => break,
                    _ => {}
                }
                if depth < 0 {
                    break;
                }
                k += 1;
            }
            let Some(colon) = colon else { continue };
            // where the expression ends: a `;`, a `,`, or the bracket it is in
            let (mut depth, mut end) = (0i32, None);
            for (k, b) in bytes.iter().enumerate().skip(colon + 1) {
                match b {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    b';' | b',' if depth == 0 => end = Some(k),
                    _ => {}
                }
                if depth < 0 {
                    end = Some(k);
                }
                if end.is_some() {
                    break;
                }
            }
            let Some(end) = end else { continue };
            let (Some(yes), Some(no)) = (text.get(q + 1..colon), text.get(colon + 1..end)) else { continue };
            let (yes, no) = (tight(yes), tight(no));
            // (with a plain value on each side it is an expression that does nothing: C096 says so)
            if !yes.is_empty() && yes == no && !rx!(r"^[\w.$]+$").is_match(&yes) {
                return true;
            }
        }
        false
    }

    /// `if (a) { if (b) { ... } }` with nothing else inside: one `if` with both conditions.
    fn collapsible(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for (o, outer) in tree.blocks.iter().enumerate() {
            let [i] = tree.children[o][..] else { continue };
            let inner = &tree.blocks[i];
            if !matches!(outer.kind, Kind::If | Kind::ElseIf) || inner.kind != Kind::If {
                continue;
            }
            // `if let`, `if x := f(); x`, `guard`: the two cannot simply be joined
            let plain = |h: &str, c: &str| rx!(r"^(?:\}\s*)?(?:else\s+)?(?:if|elif|elseif)\b").is_match(h.trim()) && !c.contains(';') && !rx!(r"\b(?:let|var|case|val)\b|:=").is_match(c);
            if !plain(&outer.header, &outer.cond) || !plain(&inner.header, &inner.cond) {
                continue;
            }
            if self.real(o) && self.real(i) && self.opens_with(o, i) && self.closes_with(o, i) && !self.has_else(o) && !self.has_else(i) {
                hits.push(self.hit("C066", self.start(i)));
            }
        }
    }

    // ---------- B042, B043, C068: branches without braces ----------

    /// Two statements indented under an `if` without braces: only the first belongs to it.
    fn misleading_indentation(&self, hits: &mut Vec<Hit>) {
        if !BRACELESS.contains(&self.lang) {
            return;
        }
        let tree = self.tree;
        for a in 0..tree.ctx.code.len() {
            let head = tree.code(a).trim();
            if head.ends_with('\\') || !matches!(control_head(head), Some((_, ""))) {
                continue;
            }
            let Some(b) = self.after(a) else { continue };
            let first = tree.code(b).trim();
            let (la, lb) = (self.lead(a), self.lead(b));
            if first.starts_with('{') || !first.ends_with(';') || !balanced(first) || lb.len() <= la.len() || !lb.starts_with(la) {
                continue;
            }
            let Some(c) = self.after(b) else { continue };
            let second = tree.code(c).trim();
            if self.lead(c) != lb || tree.block_at(b) != tree.block_at(c) {
                continue;
            }
            if rx!(r"^(?:[{}\])]|(?:else|case|default)\b|[#@]|[A-Za-z_$][\w$]*\s*:(?:[^:=]|$)|[.?:,+\-*/%&|^=<>])").is_match(second) {
                continue;
            }
            hits.push(self.hit("B042", c));
        }
    }

    /// An `else` lined up with one `if` that belongs to another, written inside it without braces.
    fn wrong_else(&self, hits: &mut Vec<Hit>) {
        if !BRACELESS.contains(&self.lang) {
            return;
        }
        let tree = self.tree;
        let line = |i: usize| tree.code(i).trim();
        for e in 0..tree.ctx.code.len() {
            if !rx!(r"^else\b").is_match(line(e)) {
                continue;
            }
            let Some(p) = self.before(e) else { continue };
            // the `if` the compiler gives the `else` to: on one line with its statement, or on two
            let inner = match control_head(line(p)) {
                Some(("if", rest)) if !line(p).starts_with('}') && rest.ends_with(';') && !rest.starts_with('{') && !rx!(r"\belse\b").is_match(rest) => p,
                Some(_) => continue,
                None => {
                    if !line(p).ends_with(';') || line(p).starts_with('}') {
                        continue;
                    }
                    let Some(q) = self.before(p) else { continue };
                    if !matches!(control_head(line(q)), Some(("if", ""))) || line(q).starts_with('}') || self.lead(p).len() <= self.lead(q).len() {
                        continue;
                    }
                    q
                }
            };
            let (le, li) = (self.lead(e), self.lead(inner));
            if li.len() <= le.len() || !li.starts_with(le) {
                continue;
            }
            // the `if` the indentation gives it to
            let Some(outer) = self.before(inner) else { continue };
            if matches!(control_head(line(outer)), Some(("if" | "else if", ""))) && self.lead(outer) == le {
                hits.push(self.hit("B043", e));
            }
        }
    }

    /// `if (x) return;`: a branch or a loop without braces.
    fn no_braces(&self, hits: &mut Vec<Hit>) {
        if !BRACELESS.contains(&self.lang) {
            return;
        }
        let tree = self.tree;
        for i in 0..tree.ctx.code.len() {
            let t = tree.code(i).trim();
            if t.ends_with('\\') || t.starts_with('#') {
                continue;
            }
            let Some((_, rest)) = control_head(t) else { continue };
            // `} while (x);`, `for (...);`, `if (x):`
            if rest.starts_with('{') || rest == ";" || rest.starts_with(':') {
                continue;
            }
            if rest.is_empty() && self.after(i).is_none_or(|n| tree.code(n).trim().starts_with('{')) {
                continue;
            }
            hits.push(self.hit("C068", i));
        }
    }

    // ---------- C086, C087: jumps ----------

    /// `continue` as the last statement of a loop, `return` as the last of a function: nothing changes without them.
    fn pointless_jumps(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for (b, blk) in tree.blocks.iter().enumerate() {
            let word = match blk.kind {
                Kind::Loop => "continue",
                Kind::Func if self.returns_nothing(b) => "return",
                _ => continue,
            };
            let Some(l) = self.last_line(b) else { continue };
            if tree.code(l).trim().trim_end_matches(';').trim_end() != word || !self.standalone(l, b) {
                continue;
            }
            // a function that is nothing but `return` is an empty function, which is another matter
            if blk.kind == Kind::Func && self.before(l).is_none_or(|p| p <= blk.open) {
                continue;
            }
            hits.push(self.hit("C086", l));
        }
    }

    /// May the function end with a plain `return` that could be left out?
    fn returns_nothing(&self, b: usize) -> bool {
        let blk = &self.tree.blocks[b];
        match self.lang {
            // a function with named results must end with `return`
            "go" => {
                let header = blk.header.trim();
                rx!(r"^func\s*(?:\([^)]*\)\s*)?\w*\s*(?:\[[^\]]*\])?\s*\(").find(header).is_some_and(|m| group_end(&header[m.end() - 1..]) == Some(header.len() - m.end()))
            }
            // `return` alone at the end of a function that returns values elsewhere says "and here, nothing"
            _ => !self.tree.own_code(b).iter().any(|(_, l)| rx!(r"\breturn[ \t]+[^\s;]").is_match(l)),
        }
    }

    /// A loop whose body always ends by leaving it: it never runs twice.
    fn single_pass_loops(&self, hits: &mut Vec<Hit>) {
        let tree = self.tree;
        for (b, blk) in tree.blocks.iter().enumerate() {
            // going over the items of something and returning the first is a common way to get it
            if blk.kind != Kind::Loop || !self.real(b) || !matches!(self.loop_kind(b), Loop::While | Loop::Counted) {
                continue;
            }
            let Some(l) = self.last_line(b) else { continue };
            if !matches!(self.jump(l), Some(Jump::Break | Jump::Return | Jump::Throw)) || !self.complete(l) || !self.standalone(l, b) {
                continue;
            }
            if rx!(r"\b(?:continue|goto)\b").is_match(&tree.body_text(b)) {
                continue;
            }
            hits.push(self.hit("C087", self.start(b)));
        }
    }
}

/// The ways a name may be used that matter to a loop that waits for it to change.
struct Uses {
    /// Written to: `x = 1`, `x += 1`, `x++`, `a, x = f()`, `for x in ...`, `read(&x)`.
    assigned: Regex,
    /// Its address taken, or handed over by reference.
    address: Regex,
    /// Used in a way that may change what it holds: a member of it, an item of it.
    touched: Regex,
    /// Declared as shared with other code: `static`, `volatile`, `global`.
    shared: Regex,
    /// Given to a call.
    passed: Regex,
    /// Changed as a collection: a method called on it, an item or a member of it written, another name given to it.
    mutated: Regex,
    /// Given another name, or handed back: `rest = items`, `return items`.
    aliased: Regex,
    /// Written anywhere.
    named: Regex,
    /// In this language a call may change a variable passed to it.
    by_reference: bool,
}

impl Uses {
    fn of(name: &str, lang: &str) -> Option<Uses> {
        let n = regex::escape(name);
        // not a member of something else, and the whole name
        let (b, e) = (r"(?:^|[^\w$.>])", r"(?:[^\w$]|$)");
        let address = if lang == "rs" { format!(r"&\s*mut\s+{n}{e}") } else { format!(r"(?:^|[(,={{;!|+\-*/<>?:\[])\s*&\s*{n}{e}|\b(?:ref|out|inout)\s+{n}{e}") };
        let assigned = [
            format!(r"(?:\+\+|--)\s*{n}{e}"),
            format!(r"{b}{n}\s*(?:\+\+|--)"),
            format!(r"{b}{n}\s*(?:<<|>>>?|\*\*|//|\?\?|&&|\|\||[-+*/%&|^:])?=(?:[^=]|$)"),
            // `a, x = f()`, `x, err := f()`, `[a, x] = pair`
            format!(r"{b}{n}\s*,[\w\s$,.\[\]*&]*:?=(?:[^=]|$)"),
            format!(r"(?m)^[\s\w$,.\[\]*&]*,\s*{n}\s*:?=(?:[^=]|$)"),
            format!(r"(?:^|[\s;(=,])[\[{{](?:[\w\s$,.*&:]*[\s,])?{n}\s*(?:[,:][\w\s$,.*&:]*)?[\]}}]\s*\)?\s*=(?:[^=]|$)"),
            // `for x in items`, `for (auto x : items)`, `with open(f) as x`, `cin >> x`
            format!(r"\b(?:for|foreach)\b[^;{{\n]*[^\w$.]{n}(?:[^\w$][^;{{\n]*)?\b(?:in|of)\b"),
            format!(r"\bfor\s*\([^;(){{\n]*[^\w$.]{n}\s*:"),
            format!(r"\bas\s+{n}{e}"),
            format!(r">>\s*{n}{e}"),
            address.clone(),
        ]
        .join("|");
        let touched = format!(r"{b}{n}\s*(?:\.|->|\?\.|::|\[)|\[\s*{n}\s+\w");
        let shared = format!(r"\b(?:static|volatile|extern|global|nonlocal|_Atomic|atomic\w*|Atomic\w*|thread_local|__thread|lateinit)\b[^;\n]*[^\w$]{n}{e}");
        // C and C++ (macros, references) and PHP (parameters by reference) do not say so where the call is
        let passed = format!(r"[(,]\s*(?:\*\s*|\.\.\.\s*)?{n}\s*[,)]");
        let item = r"(?:\s*(?:\.|->)\s*[\w$]+|\s*\[[^\]\n]*\])+";
        // `rest = items`: from here on it has two names
        let aliased = format!(r"(?:[=:]|\breturn|\byield)\s*{n}\s*(?:[;,)\]}}\n]|$)");
        let mutated = [
            format!(r"{b}{n}\s*(?:\.|->|\?\.|::)\s*[\w$]+\s*\("),
            format!(r"{b}{n}{item}\s*(?:<<|>>>?|\*\*|//|[-+*/%&|^])?=(?:[^=]|$)"),
            format!(r"{b}{n}{item}\s*(?:\+\+|--)"),
            format!(r"(?:\+\+|--)\s*{n}\s*[.\[]"),
            format!(r"<-\s*{n}{e}"),
            format!(r"\b(?:del|delete|unset)\b[\s(]*{n}{e}"),
            aliased.clone(),
        ]
        .join("|");
        let named = format!(r"{b}{n}{e}");
        Some(Uses {
            assigned: Regex::new(&assigned).ok()?,
            address: Regex::new(&address).ok()?,
            touched: Regex::new(&touched).ok()?,
            shared: Regex::new(&shared).ok()?,
            passed: Regex::new(&passed).ok()?,
            mutated: Regex::new(&mutated).ok()?,
            aliased: Regex::new(&aliased).ok()?,
            named: Regex::new(&named).ok()?,
            by_reference: matches!(lang, "c" | "cpp" | "objc" | "php"),
        })
    }

    /// May this code change what the loop waits for?
    fn changed(&self, code: &str, role: Role) -> bool {
        if self.assigned.is_match(code) {
            return true;
        }
        match role {
            Role::Number => self.touched.is_match(code) || (self.by_reference && self.passed.is_match(code)),
            // it may be an object, that any call it is given to can change
            Role::Flag => self.touched.is_match(code) || self.passed.is_match(code),
            // reading its items changes nothing
            Role::Collection => self.mutated.is_match(code) || self.passed.is_match(code),
        }
    }
}
