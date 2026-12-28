//! Checks about values: null, unused and overwritten variables, numbers and arguments.
//!
//! Nothing here follows a value through the program. Each check looks for a form that is
//! wrong by the way it is written, inside one function or one file, and says nothing when
//! the text leaves room for doubt: a wrong finding costs more than a missed one.

// `rx!` compiles each expression once, wherever it is written
#![allow(clippy::regex_creation_in_loops)]

use std::collections::{HashMap, HashSet};

use crate::analyze::Hit;
use crate::lang::Blocks;

use super::{Func, Kind, Tree};

/// Languages these checks know how to read.
const LANGS: &[&str] = &["js", "py", "rs", "cs", "java", "kt", "scala", "groovy", "go", "php", "swift", "objc", "c", "cpp", "dart"];

/// Words that are never the name of a variable or of a type.
const KEYWORDS: &[&str] = &[
    "return", "throw", "throws", "else", "new", "goto", "case", "default", "delete", "await", "yield", "typeof", "sizeof", "in", "is", "as", "out", "ref", "using", "break", "continue", "do", "if",
    "elif", "while", "for", "foreach", "switch", "import", "package", "namespace", "typedef", "extern", "select", "from", "where", "group", "orderby", "join", "let", "into", "on", "equals", "by",
    "ascending", "descending", "not", "and", "or", "assert", "co_return", "co_await", "co_yield", "print", "echo", "function", "class", "friend", "template", "operator", "public", "private",
    "protected", "internal", "instanceof", "when", "lock", "fixed", "checked", "unchecked", "unsafe", "try", "catch", "except", "finally", "this", "base", "super", "self", "null", "true", "false",
    "None", "True", "False", "nil", "pass", "raise", "with", "lambda", "del", "global", "nonlocal", "async", "def", "match", "export", "declare", "abstract", "override", "virtual", "implicit",
];

/// Names given to a value that is not meant to be used.
const UNUSED_NAMES: &[&str] = &["unused", "ignored", "ignore", "dummy", "discard", "self", "cls", "this", "args", "kwargs"];

pub fn check(tree: &Tree, hits: &mut Vec<Hit>) {
    let lang = tree.ctx.lang.id;
    if !LANGS.contains(&lang) || tree.ctx.code.is_empty() {
        return;
    }
    let src = Src::new(tree);
    let before = hits.len();
    null_dereference(&src, hits);
    check_after_use(&src, hits);
    unchecked_allocation(&src, hits);
    uninitialized(&src, hits);
    by_line(&src, hits);
    loops_past_the_end(&src, hits);
    swapped_arguments(&src, hits);
    overwritten(&src, hits);
    use_after_delete(&src, hits);
    in_functions(&src, hits);
    unused_functions(&src, hits);
    unused_imports(&src, hits);
    unused_fields(&src, hits);
    // a function inside another is read twice: on its own, and as a part of the one around it
    let mut seen = HashSet::new();
    for hit in hits.split_off(before) {
        if seen.insert((hit.rule, hit.line, hit.detail.clone())) {
            hits.push(hit);
        }
    }
}

// ---------- the text of the file, prepared once ----------

struct Src<'t, 'a> {
    tree: &'t Tree<'a>,
    lang: &'static str,
    /// The names written on each line, strings included; a line that is only a comment has none.
    words: Vec<Vec<&'a str>>,
    /// How many times each name is written in the file.
    count: HashMap<&'a str, u32>,
    /// How many of those are followed by `(`.
    calls: HashMap<&'a str, u32>,
    /// Parentheses and brackets still open at the start of each line, counted from the block the line is in.
    depth: Vec<i32>,
    /// The blocks that are inside no other, in order.
    roots: Vec<usize>,
    /// A JavaScript file with imports or exports: what it does not export, nobody else sees.
    module: bool,
    /// A C file that includes code (not only headers): what it defines may be used there.
    includes_code: bool,
}

/// How a function uses one name.
#[derive(Default, Clone, Copy)]
struct Use {
    count: u32,
    /// Last line where it is written.
    last: usize,
    /// Written inside a function, a lambda or a class of the function: it may be read later.
    inner: bool,
}

/// A local variable being declared.
struct Decl<'a> {
    name: &'a str,
    col: usize,
    /// What is assigned to it, if anything.
    init: Option<&'a str>,
    /// The type or the keyword in front of the name; empty where the language has none.
    ty: &'a str,
}

fn is_part(c: char, dollar: bool) -> bool {
    c.is_alphanumeric() || c == '_' || (dollar && c == '$')
}

/// The names in a piece of text, with where each one starts. Numbers are not names.
fn names(text: &str, dollar: bool) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut push = |from: usize, to: usize| {
        let word = &text[from..to];
        if !word.starts_with(|c: char| c.is_numeric()) {
            out.push((from, word));
        }
    };
    for (i, c) in text.char_indices() {
        match (is_part(c, dollar), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                push(s, i);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        push(s, text.len());
    }
    out
}

/// Where `what` (a name or a path of names) is written as a value of its own:
/// not a part of a longer name, and not a member of something else.
fn occurrences<'s>(text: &'s str, what: &'s str) -> impl Iterator<Item = usize> + 's {
    text.match_indices(what).filter_map(move |(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + what.len()..].chars().next();
        (!what.is_empty() && !before.is_some_and(|c| is_part(c, true) || c == '.' || c == '>') && !after.is_some_and(|c| is_part(c, true))).then_some(i)
    })
}

fn has_word(text: &str, word: &str) -> bool {
    word_count(text, word, false) > 0
}

/// How many times a name is written in a text, comments and strings included.
fn word_count(text: &str, name: &str, dollar: bool) -> usize {
    if name.is_empty() {
        return 0;
    }
    text.match_indices(name).filter(|(i, _)| !text[..*i].chars().next_back().is_some_and(|c| is_part(c, dollar)) && !text[i + name.len()..].chars().next().is_some_and(|c| is_part(c, dollar))).count()
}

fn leading_word(s: &str) -> &str {
    let s = s.trim_start();
    let end = s.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(s.len());
    &s[..end]
}

fn trailing_word(s: &str) -> &str {
    let s = s.trim_end();
    let start = s.char_indices().rev().take_while(|(_, c)| c.is_alphanumeric() || *c == '_').last().map_or(s.len(), |(i, _)| i);
    &s[start..]
}

/// The first name of a path: `user` in `user.name`, `row` in `$row->owner`.
fn root_of(path: &str) -> &str {
    let p = path.trim_start_matches('$');
    let end = p.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$')).unwrap_or(p.len());
    &p[..end]
}

/// Languages where every statement ends with `;`.
fn semis(lang: &str) -> bool {
    matches!(lang, "cs" | "java" | "c" | "cpp" | "objc" | "dart" | "php" | "rs")
}

/// Does the text define a function to run later?
fn has_lambda(lang: &str, s: &str) -> bool {
    s.contains("=>")
        || (matches!(lang, "java" | "kt" | "swift" | "scala" | "groovy" | "rs") && s.contains("->"))
        || rx!(r"\b(?:function|lambda|delegate|func|fn|fun)\b").is_match(s)
        || (matches!(lang, "kt" | "swift" | "groovy" | "scala") && s.contains('{'))
        || (lang == "rs" && s.contains('|'))
        || (matches!(lang, "cpp" | "objc") && (s.contains("[&") || s.contains("[=") || s.contains("[this") || s.contains("[]") || s.contains("^{") || s.contains("^(")))
}

/// A value that only says "nothing yet": assigning it and then assigning again is a habit, not a mistake.
fn trivial(init: &str) -> bool {
    let v = init.trim().trim_end_matches(';').trim();
    v.is_empty()
        || matches!(
            v,
            "null" | "None" | "nil" | "nullptr" | "NULL" | "undefined" | "false" | "true" | "False" | "True" | "[]" | "{}" | "()" | "default" | "String.Empty" | "string.Empty" | "list()" | "dict()" | "set()"
        )
        // a constant in capitals says "no value" too: `state = YY_NONE`
        || rx!(r#"^(?:-?[\d.]+\w*|"\s*"|'\s*'|new\s+[\w.<>,\s\[\]]+\(\s*\)|default\([^()]*\)|[\w.]+\.(?:Empty|empty|MinValue|MaxValue|Zero|None)(?:<[^<>]*>)?(?:\(\))?|(?:[\w.]+\.)?[A-Z][A-Z0-9_]+)$"#).is_match(v)
}

impl<'t, 'a> Src<'t, 'a> {
    fn new(tree: &'t Tree<'a>) -> Self {
        let ctx = tree.ctx;
        let lang = ctx.lang.id;
        let n = ctx.code.len();
        let mut words = Vec::with_capacity(n);
        let mut count: HashMap<&'a str, u32> = HashMap::new();
        let mut calls: HashMap<&'a str, u32> = HashMap::new();
        for i in 0..n {
            let raw: &'a str = ctx.lines.get(i).copied().unwrap_or("");
            let mut line = Vec::new();
            if !ctx.comment_only.get(i).copied().unwrap_or(false) {
                for (at, name) in names(raw, lang == "js") {
                    line.push(name);
                    *count.entry(name).or_insert(0) += 1;
                    if raw[at + name.len()..].trim_start().starts_with('(') {
                        *calls.entry(name).or_insert(0) += 1;
                    }
                }
            }
            words.push(line);
        }
        // parentheses open at the start of each line; a block starts counting again
        let mut depth = vec![0i32; n];
        let mut open = 0i32;
        if ctx.lang.blocks == Blocks::Indent {
            for (i, slot) in depth.iter_mut().enumerate() {
                *slot = open;
                for b in tree.code(i).bytes() {
                    match b {
                        b'(' | b'[' | b'{' => open += 1,
                        b')' | b']' | b'}' => open = (open - 1).max(0),
                        _ => {}
                    }
                }
            }
        } else {
            let opens: HashSet<(usize, usize)> = tree.blocks.iter().map(|b| (b.open, b.open_col)).collect();
            let mut stack: Vec<Option<i32>> = Vec::new();
            for (i, slot) in depth.iter_mut().enumerate() {
                *slot = open;
                for (c, b) in tree.code(i).bytes().enumerate() {
                    match b {
                        b'(' | b'[' => open += 1,
                        b')' | b']' => open = (open - 1).max(0),
                        b'{' if opens.contains(&(i, c + 1)) => {
                            stack.push(Some(open));
                            open = 0;
                        }
                        b'{' => {
                            stack.push(None);
                            open += 1;
                        }
                        b'}' => match stack.pop() {
                            Some(Some(saved)) => open = saved,
                            Some(None) => open = (open - 1).max(0),
                            None => {}
                        },
                        _ => {}
                    }
                }
            }
        }
        let roots = tree.blocks.iter().enumerate().filter(|(_, b)| b.parent.is_none()).map(|(i, _)| i).collect();
        let module = lang == "js" && ctx.code.iter().any(|c| rx!(r"^\s*(?:import|export)\b|\bmodule\.exports\b|\brequire\s*\(").is_match(c));
        let includes_code = matches!(lang, "c" | "cpp" | "objc")
            && ctx.lines.iter().any(|l| rx!(r#"^\s*#\s*(?:include|import)\s*"[^"]*""#).find(l).is_some_and(|m| !rx!(r#"\.(?:h|hh|hpp|hxx|H)"$"#).is_match(m.as_str())));
        Src { tree, lang, words, count, calls, depth, roots, module, includes_code }
    }

    fn code(&self, i: usize) -> &'a str {
        self.tree.code(i)
    }

    fn raw(&self, i: usize) -> &'a str {
        self.tree.ctx.lines.get(i).copied().unwrap_or("")
    }

    fn lines(&self) -> usize {
        self.tree.ctx.code.len().min(self.words.len())
    }

    fn counted(&self, name: &str) -> u32 {
        self.count.get(name).copied().unwrap_or(0)
    }

    fn mentions(&self, i: usize, name: &str) -> bool {
        self.words.get(i).is_some_and(|w| w.contains(&name))
    }

    /// The last line with code before `i`.
    fn prev_code(&self, i: usize) -> Option<usize> {
        (i.saturating_sub(60)..i).rev().find(|j| !self.code(*j).trim().is_empty())
    }

    /// The first line with code after `i`.
    fn next_code(&self, i: usize) -> Option<usize> {
        (i + 1..self.lines().min(i + 60)).find(|j| !self.code(*j).trim().is_empty())
    }

    /// Is the block a list of statements? (A class, a namespace and a literal are not.)
    fn holds_statements(&self, block: usize) -> bool {
        let b = &self.tree.blocks[block];
        match b.kind {
            Kind::Class | Kind::Namespace => false,
            Kind::Other => self.lang == "py" || b.header.is_empty(),
            _ => true,
        }
    }

    /// The function (named or not) a line is in.
    fn func_at(&self, i: usize) -> Option<usize> {
        self.tree.block_at(i).and_then(|b| self.tree.func_of(b))
    }

    /// Does a statement start on line `i`, one that runs whenever the block runs?
    fn starts_stmt(&self, i: usize) -> bool {
        let t = self.code(i).trim();
        if t.is_empty() || self.depth.get(i).copied().unwrap_or(1) != 0 {
            return false;
        }
        if let Some(b) = self.tree.block_at(i) {
            if !self.holds_statements(b) {
                return false;
            }
        }
        if t.starts_with(['.', '?', ':', '+', '-', '*', '/', '&', '|', ')', ']', '}', ',', '=', '<', '>', '%', '^', '#', '@']) {
            return false;
        }
        let Some(p) = self.prev_code(i) else { return true };
        let prev = self.code(p).trim();
        if prev.starts_with('#') && matches!(self.lang, "c" | "cpp" | "objc" | "cs") {
            return true;
        }
        let last = prev.chars().next_back().unwrap_or(';');
        if semis(self.lang) {
            return matches!(last, ';' | '{' | '}' | ':');
        }
        if matches!(last, ',' | '(' | '[' | '=' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '?' | '.' | '<' | '\\' | '^' | '!' | '~') || prev.ends_with("=>") || prev.ends_with("->") {
            return false;
        }
        // `if (c)` and `else` without braces: the next line is theirs
        let head = prev.trim_start_matches('}').trim_start();
        let word = leading_word(head);
        if matches!(head, "else" | "do") || (last == ')' && matches!(word, "if" | "for" | "while" | "foreach" | "else" | "catch" | "switch" | "when" | "with")) {
            return false;
        }
        true
    }

    /// Does the statement that starts on line `i` also end on it?
    fn complete(&self, i: usize) -> bool {
        let t = self.code(i).trim_end();
        let last = t.chars().next_back();
        if semis(self.lang) {
            return last == Some(';');
        }
        if self.depth.get(i + 1).copied().unwrap_or(0) != self.depth.get(i).copied().unwrap_or(0) {
            return false;
        }
        if matches!(last, None | Some(',' | '(' | '[' | '{' | '=' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '?' | '.' | '<' | '\\' | ':' | '^' | '!')) || t.ends_with("=>") || t.ends_with("->") {
            return false;
        }
        // the next line may go on: `.then(...)`, `+ more`
        !self.next_code(i).is_some_and(|n| self.code(n).trim_start().starts_with(['.', '?', ':', '+', '*', '/', '&', '|', '%', '^', ')', ']']))
    }

    /// The local variable declared by the statement that starts on line `i`.
    fn declared(&self, i: usize) -> Option<Decl<'a>> {
        let code = self.code(i);
        let found = |re: &regex::Regex| -> Option<Decl<'a>> {
            let c = re.captures(code)?;
            let name = c.get(1)?;
            Some(Decl { name: name.as_str(), col: name.start(), init: c.get(2).map(|m| m.as_str().trim()), ty: "" })
        };
        let d = match self.lang {
            "js" => found(rx!(r"^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+?)?\s*(?:=([^=>].*)?|;\s*|)$")),
            "py" => found(rx!(r"^\s*([A-Za-z_]\w*)\s*(?::[^=]+?)?\s*=([^=].*)$")),
            "php" => found(rx!(r"^\s*\$([A-Za-z_]\w*)\s*=([^=>].*)$")),
            "kt" | "scala" => found(rx!(r"^\s*(?:(?:private|lateinit|final|lazy|protected|internal)\s+)*(?:val|var)\s+([A-Za-z_]\w*)\s*(?::[^=]+?)?\s*(?:=([^=].*))?$")),
            "swift" => found(rx!(r"^\s*(?:let|var)\s+([A-Za-z_]\w*)\s*(?::[^=]+?)?\s*(?:=([^=].*))?$")),
            "go" => found(rx!(r"^\s*([A-Za-z_]\w*)\s*:=(.*)$")).or_else(|| found(rx!(r"^\s*var\s+([A-Za-z_]\w*)\b[^=,]*?(?:=([^=].*))?$"))),
            "rs" => found(rx!(r"^\s*let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+?)?\s*(?:=([^=].*))?$")),
            "groovy" => found(rx!(r"^\s*def\s+([A-Za-z_]\w*)\s*(?:=([^=~].*))?$")).or_else(|| type_first(code)),
            "cs" | "java" | "c" | "cpp" | "objc" | "dart" => type_first(code),
            _ => None,
        }?;
        (!KEYWORDS.contains(&d.name)).then_some(d)
    }

    /// How the function uses each name it writes, header included.
    fn uses(&self, f: &Func) -> HashMap<&'a str, Use> {
        let tree = self.tree;
        let end = f.end.min(self.lines().saturating_sub(1));
        let mut inner = vec![false; (end + 1).saturating_sub(f.start)];
        for b in tree.descendants(f.block) {
            let block = &tree.blocks[b];
            if matches!(block.kind, Kind::Func | Kind::Lambda | Kind::Class) {
                for i in block.head.max(f.start)..=block.close.min(end) {
                    inner[i - f.start] = true;
                }
            }
        }
        let mut out: HashMap<&'a str, Use> = HashMap::new();
        for i in f.start..=end {
            let words = &self.words[i];
            if words.is_empty() {
                continue;
            }
            let closure = inner[i - f.start] || (i > f.body && has_lambda(self.lang, self.code(i)));
            for w in words {
                let u = out.entry(*w).or_default();
                u.count += 1;
                u.last = i;
                u.inner |= closure;
            }
        }
        out
    }

    /// Is something written right above the function (an attribute, an annotation, a decorator)
    /// that may make a framework call it?
    fn attributed(&self, f: &Func) -> bool {
        let header = self.tree.blocks[f.block].header.as_str();
        if header.starts_with(['[', '@']) || header.starts_with("#[") {
            return true;
        }
        f.start > 0 && {
            let above = self.raw(f.start - 1).trim();
            above.starts_with('@') || above.starts_with("#[") || (above.starts_with('[') && above.ends_with(']'))
        }
    }

    /// Can nothing outside this file call the function?
    fn private(&self, f: &Func) -> bool {
        let tree = self.tree;
        let block = &tree.blocks[f.block];
        let header = block.header.as_str();
        let before = header.find(f.name.as_str()).map_or(header, |i| &header[..i]);
        let word = |w: &str| has_word(before, w);
        let class = f.class.map_or("", |c| tree.blocks[c].header.as_str());
        let top = block.parent.is_none_or(|p| tree.blocks[p].kind == Kind::Namespace);
        match self.lang {
            "cs" => word("private") && !has_word(class, "partial") && !["partial", "extern", "override", "abstract", "virtual"].iter().any(|w| word(w)),
            "java" | "groovy" => word("private") && !word("native"),
            "kt" | "scala" => word("private"),
            "swift" => word("private") || word("fileprivate"),
            "php" => word("private") && !has_word(class, "trait"),
            "dart" => f.name.starts_with('_') && !self.count.contains_key("part"),
            "js" => {
                if f.class.is_some() {
                    word("private") || before.trim_end().ends_with('#')
                } else {
                    // a function written inside an expression is a value, not a declaration;
                    // in `var a = function b() {}` the name the others use is `a`
                    let bound = rx!(r"^(?:const|let|var)\s+([A-Za-z_$][\w$]*)").captures(header).and_then(|c| c.get(1)).map(|m| m.as_str());
                    top && !header.starts_with("export") && rx!(r"^(?:async\s+)?function\b|^(?:const|let|var)\s").is_match(header) && self.module && self.starts_stmt(f.start) && bound.is_none_or(|b| b == f.name)
                }
            }
            "py" => f.class.is_some() && f.name.starts_with("__") && !f.name.ends_with("__"),
            "c" | "cpp" | "objc" => top && word("static") && !self.is_header() && !self.includes_code,
            _ => false,
        }
    }

    fn is_header(&self) -> bool {
        let file = self.tree.ctx.file.to_ascii_lowercase();
        [".h", ".hpp", ".hh", ".hxx", ".inl", ".inc", ".ipp", ".tpp"].iter().any(|e| file.ends_with(e))
    }

    /// The blocks next to a block, itself included, in order.
    fn siblings(&self, block: usize) -> &[usize] {
        match self.tree.blocks[block].parent {
            Some(p) => &self.tree.children[p],
            None => &self.roots,
        }
    }
}

/// `Type name = value;` and its cousins, where the type comes first.
fn type_first(code: &str) -> Option<Decl<'_>> {
    let line = code.trim_end();
    let body = line.strip_suffix(';').unwrap_or(line);
    let bytes = body.as_bytes();
    let mut eq = None;
    for (k, b) in bytes.iter().enumerate() {
        match b {
            b'=' => {
                let next = bytes.get(k + 1).copied();
                let prev = if k > 0 { bytes[k - 1] } else { b' ' };
                if matches!(next, Some(b'=' | b'>')) || matches!(prev, b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'=' | b'?' | b':' | b'~') {
                    return None;
                }
                eq = Some(k);
                break;
            }
            b'(' | b'{' | b'"' | b'\'' | b';' => return None,
            _ => {}
        }
    }
    let (left, init) = match eq {
        Some(k) => (&body[..k], Some(body[k + 1..].trim())),
        None if line.ends_with(';') => (body, None),
        None => return None,
    };
    // `int a[10]`: the size is not part of the name
    let mut left = left.trim_end();
    if left.ends_with(']') {
        let open = left.rfind('[')?;
        if left[..open].ends_with(|c: char| c.is_alphanumeric() || c == '_') && !left[open + 1..left.len() - 1].trim().is_empty() {
            left = left[..open].trim_end();
        }
    }
    let m = rx!(r"([A-Za-z_]\w*)$").find(left)?;
    let ty = left[..m.start()].trim();
    if !ty.starts_with(|c: char| c.is_alphabetic() || c == '_') || !ty.chars().all(|c| c.is_alphanumeric() || " \t_.<>,[]?*&:".contains(c)) || ty.ends_with(['.', ',', ':', '<', '[']) {
        return None;
    }
    // `int a, b`: more than one variable
    let mut angle = 0i32;
    for c in ty.chars() {
        match c {
            '<' | '[' => angle += 1,
            '>' | ']' => angle -= 1,
            ',' if angle <= 0 => return None,
            _ => {}
        }
    }
    if names(ty, false).iter().any(|(_, w)| KEYWORDS.contains(w)) {
        return None;
    }
    Some(Decl { name: m.as_str(), col: m.start(), init, ty })
}

// ---------- null ----------

/// What the code does with a value at one place.
#[derive(PartialEq, Clone, Copy)]
enum What {
    /// Reaches inside it: `x.y`, `x->y`, `x[i]`, `*x`, `x()`.
    Deref,
    /// Reaches inside it only if there is something there: `x?.y`.
    Safe,
    /// Compares it.
    Compare,
    /// Gives it another value, or hands it to something that may.
    Other,
}

fn what(lang: &str, before: &str, after: &str) -> What {
    let before = before.trim_end();
    let after = after.trim_start();
    // `def x(...)`, `for x in`, `as x`: the name is given a value here
    if matches!(trailing_word(before), "def" | "class" | "function" | "func" | "fn" | "fun" | "for" | "as" | "import" | "global" | "nonlocal" | "del" | "lambda" | "var" | "let" | "const" | "val") {
        return What::Other;
    }
    // `Type x[]`: a declaration
    if after.strip_prefix('[').is_some_and(|r| r.trim_start().starts_with(']')) {
        return What::Other;
    }
    if let Some(op) = before.chars().next_back().filter(|c| matches!(c, '&' | '*')) {
        let prior = before[..before.len() - 1].trim_end().chars().next_back();
        if !prior.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | ')' | ']')) && matches!(lang, "c" | "cpp" | "objc" | "go") {
            return if op == '*' { What::Deref } else { What::Other };
        }
    }
    if before.ends_with("++") || before.ends_with("--") {
        return What::Other;
    }
    if after.starts_with("?.") || after.starts_with("?[") || after.starts_with("!!") || after.starts_with("?->") || after.starts_with("??") || after.starts_with("?:") {
        return What::Safe;
    }
    if after.starts_with("==") || after.starts_with("!=") || rx!(r"^(?:is|in|instanceof|as)\b").is_match(after) {
        return What::Compare;
    }
    if after.starts_with("->") {
        return if matches!(lang, "c" | "cpp" | "objc" | "php") { What::Deref } else { What::Other };
    }
    if after.starts_with('.') && !after.starts_with("..") {
        return match lang {
            "c" | "cpp" | "objc" | "php" => What::Other,
            // a method may be called on a nil pointer; a field may not be read
            "go" if rx!(r"^\.\s*\w+\s*\(").is_match(after) => What::Other,
            "cs" if rx!(r"^\.\s*(?:HasValue|GetValueOrDefault)\b").is_match(after) => What::Other,
            _ => What::Deref,
        };
    }
    if after.starts_with('[') {
        return if matches!(lang, "js" | "cs" | "py" | "c" | "cpp" | "objc" | "java" | "groovy" | "scala") { What::Deref } else { What::Other };
    }
    if after.starts_with('(') && matches!(lang, "js" | "cs" | "py" | "go") {
        return What::Deref;
    }
    What::Other
}

/// Does the code at `at` run whenever the line starts to run?
fn certain(lang: &str, text: &str, at: usize) -> bool {
    let at = at.min(text.len());
    let (before, after) = (&text[..at], &text[at..]);
    if before.contains("&&") || before.contains("||") || before.contains('?') || has_lambda(lang, before) {
        return false;
    }
    let t = before.trim_start().trim_start_matches('}').trim_start();
    let word = leading_word(t);
    if lang == "py" {
        if rx!(r"\b(?:and|or|else|lambda)\b").is_match(before) || rx!(r"\b(?:if|for)\b").is_match(after) {
            return false;
        }
        if matches!(word, "if" | "elif" | "while" | "for" | "with" | "try" | "except" | "else" | "finally" | "def" | "class" | "case") {
            // `if c: x.y` has its body on the line
            return !t.contains(':');
        }
        return !rx!(r"\b(?:if|for)\b").is_match(before);
    }
    match word {
        "else" | "case" | "default" | "do" | "try" | "finally" => false,
        "if" | "while" | "for" | "foreach" | "switch" | "catch" | "when" | "using" | "lock" | "synchronized" => {
            let rest = t[word.len()..].trim_start();
            if rest.starts_with('(') {
                // still inside the parentheses of the header; after them comes a body that may not run
                let mut open = 0i32;
                for b in rest.bytes() {
                    match b {
                        b'(' => open += 1,
                        b')' => {
                            open -= 1;
                            if open == 0 {
                                return false;
                            }
                        }
                        _ => {}
                    }
                }
                open > 0
            } else {
                !before.contains('{')
            }
        }
        _ => true,
    }
}

enum Seen {
    Nothing,
    Deref(usize),
    Stop,
}

/// What a piece of code does first with a value that is known to be null.
fn first_use(lang: &str, text: &str, path: &str) -> Seen {
    let mut found = occurrences(text, path).peekable();
    if found.peek().is_none() {
        return Seen::Nothing;
    }
    if rx!(r"\b(?:sizeof|typeof|nameof|decltype|alignof|offsetof)\b").is_match(text) {
        return Seen::Stop;
    }
    for at in found {
        match what(lang, &text[..at], &text[at + path.len()..]) {
            What::Safe | What::Compare => continue,
            What::Deref => return if certain(lang, text, at) { Seen::Deref(at) } else { Seen::Stop },
            What::Other => return Seen::Stop,
        }
    }
    Seen::Nothing
}

/// `path == null`, in the ways each language writes it: (path, operator).
fn null_cmp(lang: &str) -> &'static regex::Regex {
    match lang {
        "php" => rx!(r"(\$\w+(?:->\w+)*)\s*(===?|!==?)\s*(?i:null)\b"),
        "c" | "cpp" | "objc" => rx!(r"([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*)\s*(==|!=)\s*(?:NULL|nullptr|nil)\b"),
        "py" => rx!(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(==|!=|\bis\s+not\b|\bis\b)\s*None\b"),
        "cs" => rx!(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(==|!=|\bis\s+not\b|\bis\b)\s*null\b"),
        "go" => rx!(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(==|!=)\s*nil\b"),
        _ => rx!(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(===?|!==?)\s*(?:null|undefined)\b"),
    }
}

fn strip_parens(expr: &str) -> &str {
    let mut e = expr.trim();
    while e.starts_with('(') && e.ends_with(')') {
        let mut depth = 0i32;
        let closes_at_end = e.bytes().enumerate().all(|(i, b)| {
            match b {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            depth > 0 || i == e.len() - 1
        });
        if !closes_at_end {
            break;
        }
        e = e[1..e.len() - 1].trim();
    }
    e
}

/// The value an expression tests against null, when that is all it does: (path, true when null).
fn null_test(lang: &str, expr: &str) -> Option<(String, bool)> {
    let e = strip_parens(expr);
    if let Some(c) = null_cmp(lang).captures(e) {
        let all = c.get(0)?;
        if all.start() == 0 && all.end() == e.len() {
            let op = &c[2];
            return Some((c[1].to_string(), !(op.starts_with('!') || op.contains("not"))));
        }
    }
    match lang {
        "c" | "cpp" => {
            let path = rx!(r"^(!?)\s*([A-Za-z_]\w*(?:->[A-Za-z_]\w*)*)$").captures(e)?;
            Some((path[2].to_string(), &path[1] == "!"))
        }
        "php" => {
            let c = rx!(r"^(!?)\s*is_null\(\s*(\$\w+(?:->\w+)*)\s*\)$").captures(e)?;
            Some((c[2].to_string(), &c[1] != "!"))
        }
        _ => None,
    }
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Join {
    One,
    And,
    Or,
    Mixed,
}

/// The parts of a condition, and the operator that joins them at the top level.
fn split_cond<'s>(lang: &str, cond: &'s str) -> (Vec<&'s str>, Join) {
    let bytes = cond.as_bytes();
    let mut parts = Vec::new();
    let (mut depth, mut start, mut join) = (0i32, 0usize, Join::One);
    let mut i = 0;
    let boundary = |k: usize| !bytes.get(k).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    while i < bytes.len() {
        let mut found: Option<(Join, usize)> = None;
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'&' if depth == 0 && bytes.get(i + 1) == Some(&b'&') => found = Some((Join::And, 2)),
            b'|' if depth == 0 && bytes.get(i + 1) == Some(&b'|') => found = Some((Join::Or, 2)),
            b'a' if lang == "py" && depth == 0 && cond[i..].starts_with("and") && (i == 0 || boundary(i - 1)) && boundary(i + 3) => found = Some((Join::And, 3)),
            b'o' if lang == "py" && depth == 0 && cond[i..].starts_with("or") && (i == 0 || boundary(i - 1)) && boundary(i + 2) => found = Some((Join::Or, 2)),
            _ => {}
        }
        if let Some((j, len)) = found {
            parts.push(&cond[start..i]);
            start = i + len;
            join = if join == Join::One || join == j { j } else { Join::Mixed };
            i += len;
        } else {
            i += 1;
        }
    }
    parts.push(&cond[start.min(cond.len())..]);
    (parts, join)
}

/// The values a condition says are null: in its own branch (`when_true`) or in the `else`.
fn null_paths(lang: &str, cond: &str, when_true: bool) -> Vec<String> {
    // `if x := f(); x == nil`
    let cond = if lang == "go" { cond.rsplit(';').next().unwrap_or(cond) } else { cond };
    let (parts, join) = split_cond(lang, cond);
    let fits = if when_true { matches!(join, Join::One | Join::And) } else { matches!(join, Join::One | Join::Or) };
    if !fits {
        return Vec::new();
    }
    parts.iter().filter_map(|p| null_test(lang, p)).filter(|(_, null)| *null == when_true).map(|(path, _)| path).take(3).collect()
}

const NULL_LANGS: &[&str] = &["js", "py", "cs", "java", "go", "php", "c", "cpp", "groovy", "scala"];

/// B020: a value is used where the code itself says it is null.
fn null_dereference(src: &Src, hits: &mut Vec<Hit>) {
    if !NULL_LANGS.contains(&src.lang) {
        return;
    }
    let tree = src.tree;
    let lang = src.lang;
    for (b, block) in tree.blocks.iter().enumerate() {
        let paths = match block.kind {
            Kind::If | Kind::ElseIf => null_paths(lang, &block.cond, true),
            Kind::Else => branch_before(src, b).map_or(Vec::new(), |prev| null_paths(lang, &tree.blocks[prev].cond, false)),
            _ => continue,
        };
        for path in paths {
            deref_in_branch(src, b, &path, hits);
        }
    }
    let assigned_null = rx!(r"^\s*((?:[A-Za-z_][\w<>\[\],.?]*\s+)*)\**\s*(\$?[A-Za-z_$][\w$]*(?:(?:\.|->)[A-Za-z_$][\w$]*)*)\s*(?::\s*[^=;]+?)?\s*:?=\s*(?:null|None|nil|nullptr|NULL|undefined)\s*;?\s*$");
    for i in 0..src.lines() {
        let code = src.code(i);
        // null, NULL, nullptr, None, nil, undefined
        if !(code.contains("ull") || code.contains("ULL") || code.contains("None") || code.contains("nil") || code.contains("undefined")) {
            continue;
        }
        // `x == null && x.y`, `x != null || x.y`
        for c in null_cmp(lang).captures_iter(code) {
            let (Some(all), Some(path), Some(op)) = (c.get(0), c.get(1), c.get(2)) else { continue };
            if code[..all.start()].chars().next_back().is_some_and(|ch| is_part(ch, true) || matches!(ch, '.' | '>' | ')' | ']')) {
                continue;
            }
            let null = !(op.as_str().starts_with('!') || op.as_str().contains("not"));
            let rest = code[all.end()..].trim_start();
            let (and, tail) = if let Some(t) = rest.strip_prefix("&&") {
                (true, t)
            } else if let Some(t) = rest.strip_prefix("||") {
                (false, t)
            } else if let Some(t) = rest.strip_prefix("and ").filter(|_| lang == "py") {
                (true, t)
            } else if let Some(t) = rest.strip_prefix("or ").filter(|_| lang == "py") {
                (false, t)
            } else {
                continue;
            };
            if and != null {
                continue;
            }
            let tail = tail.trim_start();
            let tail = tail.strip_prefix("not ").unwrap_or(tail).trim_start_matches(['!', '(', ' ']);
            let Some(after) = tail.strip_prefix(path.as_str()) else { continue };
            if after.chars().next().is_some_and(|ch| is_part(ch, true)) {
                continue;
            }
            if what(lang, "", after) == What::Deref {
                let at = code.len() - tail.len();
                hits.push(Hit::with("B020", i, at, path.as_str().to_string()));
                break;
            }
        }
        // `x = null;` and, right after, `x.y`
        if !code.contains('=') {
            continue;
        }
        let Some(c) = assigned_null.captures(code) else { continue };
        let not_a_type = ["return", "else", "case", "default", "yield", "await", "throw", "if", "while", "for", "do", "private", "public", "protected", "internal", "static"];
        if names(&c[1], false).iter().any(|(_, w)| not_a_type.contains(w)) || !src.starts_stmt(i) || (lang != "py" && src.func_at(i).is_none()) {
            continue;
        }
        let Some(j) = src.next_code(i).filter(|j| tree.block_at(*j) == tree.block_at(i) && src.starts_stmt(*j)) else { continue };
        if let Seen::Deref(at) = first_use(lang, src.code(j), &c[2]) {
            // `this.x = null; this.start().x.y`: the call may give it a value
            if !(src.code(j)[..at].contains(')') && c[2].trim_start_matches('$') != root_of(&c[2])) {
                hits.push(Hit::with("B020", j, at, c[2].to_string()));
            }
        }
    }
}

/// The `if` (or `else if`) an `else` belongs to.
fn branch_before(src: &Src, block: usize) -> Option<usize> {
    let tree = src.tree;
    let siblings = src.siblings(block);
    let pos = siblings.iter().position(|b| *b == block)?;
    let prev = *siblings.get(pos.checked_sub(1)?)?;
    let (p, e) = (&tree.blocks[prev], &tree.blocks[block]);
    (matches!(p.kind, Kind::If | Kind::ElseIf) && p.close <= e.head && (p.close + 1..e.head).all(|i| tree.code(i).trim().is_empty())).then_some(prev)
}

/// Looks for the first thing a branch does with a value that is null in it.
fn deref_in_branch(src: &Src, block: usize, path: &str, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let b = &tree.blocks[block];
    let root = root_of(path);
    let mut called = false;
    for (i, range) in tree.body(block) {
        let direct = i == b.open || tree.block_at(i) == Some(block);
        let Some(text) = tree.code(i).get(range.clone()) else { continue };
        if !direct {
            // a block inside the branch may give it a value: what comes after is not certain
            if src.mentions(i, root) {
                return;
            }
            called |= calls_something(text);
            continue;
        }
        match first_use(src.lang, text, path) {
            Seen::Nothing => called |= calls_something(text),
            Seen::Deref(at) => {
                // a call that ran before may have given it a value, unless nothing else can reach it
                if (called || text[..at].contains(')')) && !is_local(src, block, path) {
                    return;
                }
                hits.push(Hit::with("B020", i, range.start + at, path.to_string()));
                return;
            }
            Seen::Stop => return,
        }
    }
}

/// Does the text call a function?
fn calls_something(text: &str) -> bool {
    rx!(r"[\w$\])]\s*\(").find_iter(text).any(|m| !matches!(trailing_word(&text[..m.end() - 1]), "if" | "while" | "for" | "foreach" | "switch" | "catch" | "return" | "elif" | "and" | "or" | "not" | "in" | "throw" | "raise" | "assert"))
}

/// Is the value a variable of the function around the block, one that no other function can change?
fn is_local(src: &Src, block: usize, path: &str) -> bool {
    let tree = src.tree;
    let root = root_of(path);
    // a member (`this.x`, `a.b`) can be given a value by anyone who holds its owner
    if path.trim_start_matches('$') != root {
        return false;
    }
    let Some(f) = tree.ancestors(block).find(|b| tree.blocks[*b].kind == Kind::Func).and_then(|fb| tree.funcs.iter().find(|f| f.block == fb)) else { return false };
    if f.end >= src.lines() || f.end < f.start {
        return false;
    }
    let uses = src.uses(f);
    if uses.contains_key("global") || uses.contains_key("nonlocal") || uses.get(root).is_none_or(|u| u.inner) {
        return false;
    }
    f.params.iter().any(|p| p == root) || (f.body..=f.end).any(|i| src.mentions(i, root) && src.declared(i).is_some_and(|d| d.name == root))
}

/// B021: a value is tested against null after it was already used, with nothing in between.
fn check_after_use(src: &Src, hits: &mut Vec<Hit>) {
    if !NULL_LANGS.contains(&src.lang) {
        return;
    }
    let tree = src.tree;
    for block in tree.blocks.iter().filter(|b| b.kind == Kind::If) {
        let Some(parent) = block.parent else { continue };
        if tree.func_of(parent).is_none() || !src.holds_statements(parent) {
            continue;
        }
        let mut tried: Vec<&str> = Vec::new();
        for c in null_cmp(src.lang).captures_iter(&block.cond) {
            let (Some(all), Some(path)) = (c.get(0), c.get(1)) else { continue };
            if block.cond[..all.start()].chars().next_back().is_some_and(|ch| is_part(ch, true) || matches!(ch, '.' | '>' | ')' | ']')) || tried.contains(&path.as_str()) || tried.len() >= 2 {
                continue;
            }
            tried.push(path.as_str());
            if used_before(src, parent, block.head, path.as_str()) {
                // the header may start on the line of a label; the finding goes where the value is tested
                let line = (block.head..=block.open).find(|i| occurrences(tree.code(*i), path.as_str()).next().is_some()).unwrap_or(block.head);
                let col = occurrences(tree.code(line), path.as_str()).next().unwrap_or(0);
                hits.push(Hit::with("B021", line, col, path.as_str().to_string()));
                break;
            }
        }
    }
}

/// Going up from the test: is the first thing found a plain use of the value?
fn used_before(src: &Src, parent: usize, head: usize, path: &str) -> bool {
    let tree = src.tree;
    let first = tree.blocks[parent].open + 1;
    let root = root_of(path);
    for j in (first.max(head.saturating_sub(40))..head).rev() {
        let code = tree.code(j);
        if code.trim().is_empty() {
            continue;
        }
        if tree.block_at(j) != Some(parent) {
            if src.mentions(j, root) {
                return false;
            }
            continue;
        }
        // a label or a jump: what is above does not run right before the test
        if matches!(leading_word(code.trim_start().trim_start_matches('}')), "case" | "default" | "break" | "continue" | "return" | "throw" | "raise" | "goto" | "else" | "elif" | "except" | "finally" | "catch") || rx!(r"^\s*[A-Za-z_]\w*\s*:\s*$").is_match(code) {
            return false;
        }
        // the statement that declares it gives it its value
        if src.declared(j).is_some_and(|d| d.name == path.trim_start_matches('$')) {
            return false;
        }
        if occurrences(code, path).next().is_none() {
            // the value may change through its owner: `user = load()` before `user.name == null`
            if root != path.trim_start_matches('$') && occurrences(code, root).any(|at| what(src.lang, &code[..at], &code[at + root.len()..]) == What::Other) {
                return false;
            }
            continue;
        }
        let t = code.trim_end();
        if t.ends_with('{') || (src.lang == "py" && t.ends_with(':')) || !src.starts_stmt(j) || !src.complete(j) {
            return false;
        }
        // a statement that tests the value itself guards its own use
        if occurrences(code, path).any(|at| what(src.lang, &code[..at], &code[at + path.len()..]) == What::Compare) {
            return false;
        }
        return matches!(first_use(src.lang, code, path), Seen::Deref(_));
    }
    false
}

/// B022: the result of an allocation is used before anything tests it.
fn unchecked_allocation(src: &Src, hits: &mut Vec<Hit>) {
    if !matches!(src.lang, "c" | "cpp" | "objc") {
        return;
    }
    let tree = src.tree;
    let alloc = rx!(r"^\s*(?:[A-Za-z_][\w \t]*?[ \t*]+)?([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*)\s*=\s*(?:\([^()]*\)\s*)?(?:malloc|calloc|realloc|strdup|strndup|fopen)\s*\(");
    let guard = rx!(r"\b(?:if|while|for|assert|return|goto|switch)\b|[?!]|==|&&|\|\||\b[A-Z][A-Z_0-9]{2,}\s*\(");
    let sink = rx!(r"\b(?:memcpy|memmove|memset|strcpy|strncpy|strcat|strncat|sprintf|snprintf|strlen|fread|fwrite|fgets|fputs|fprintf|fscanf|fgetc|fputc|getc|putc|fseek|ftell|rewind|fclose|fflush)\s*\(");
    for i in 0..src.lines() {
        let code = tree.code(i);
        if !(code.contains("alloc") || code.contains("strdup") || code.contains("strndup") || code.contains("fopen")) {
            continue;
        }
        let Some(c) = alloc.captures(code) else { continue };
        if guard.is_match(code) {
            continue;
        }
        let Some(func) = src.func_at(i) else { continue };
        let path = &c[1];
        let end = tree.blocks[func].close.min(i + 60).min(src.lines().saturating_sub(1));
        for j in i + 1..=end {
            let line = tree.code(j);
            let Some(at) = occurrences(line, path).next() else { continue };
            if guard.is_match(line) {
                break;
            }
            let after = line[at + path.len()..].trim_start();
            if after.starts_with("->") || after.starts_with('[') || what(src.lang, &line[..at], "") == What::Deref || sink.is_match(line) {
                hits.push(Hit::with("B022", j, at, path.to_string()));
            }
            break;
        }
    }
}

/// B034: a local is read before anything gave it a value.
fn uninitialized(src: &Src, hits: &mut Vec<Hit>) {
    if !matches!(src.lang, "c" | "cpp" | "objc") {
        return;
    }
    const SCALAR: &[&str] = &[
        "int", "char", "short", "long", "float", "double", "bool", "_Bool", "size_t", "ssize_t", "ptrdiff_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "uintptr_t", "intptr_t", "off_t", "pid_t", "time_t", "BOOL", "NSInteger", "NSUInteger", "CGFloat", "DWORD", "WORD", "BYTE", "unsigned", "signed", "const", "register",
    ];
    const NOT_LOCAL: &[&str] = &["static", "extern", "typedef", "thread_local", "friend", "class", "volatile", "constexpr"];
    let tree = src.tree;
    for i in 0..src.lines() {
        let t = tree.code(i).trim();
        if !t.ends_with(';') || t.contains(['=', '(', '[', ',', '<', ':', '.', '{', '}']) || !src.starts_stmt(i) {
            continue;
        }
        let Some(block) = tree.block_at(i) else { continue };
        if tree.func_of(block).is_none() {
            continue;
        }
        let body = t.trim_end_matches(';').trim_end();
        let Some(m) = rx!(r"([A-Za-z_]\w*)$").find(body) else { continue };
        let (name, ty) = (m.as_str(), body[..m.start()].trim_end());
        let words: Vec<&str> = ty.split(|c: char| c.is_whitespace() || c == '*').filter(|w| !w.is_empty()).collect();
        if words.is_empty() || !ty.chars().all(|c| c.is_alphanumeric() || " \t_*".contains(c)) || words.iter().any(|w| KEYWORDS.contains(w) || NOT_LOCAL.contains(w)) {
            continue;
        }
        // a struct or an object is filled by whoever receives it; a number and a pointer hold garbage
        let pointer = ty.ends_with('*') && src.lang != "objc";
        if !(pointer || words.iter().all(|w| SCALAR.contains(w))) {
            continue;
        }
        let end = tree.blocks[block].close.min(i + 200).min(src.lines().saturating_sub(1));
        for j in i + 1..=end {
            let line = tree.code(j);
            if rx!(r"\bgoto\b|^\s*[A-Za-z_]\w*\s*:\s*$").is_match(line) {
                break;
            }
            let Some(at) = occurrences(line, name).next() else { continue };
            // inside a branch or a loop it may or may not run
            if tree.block_at(j) == Some(block) && reads_first(line, at, name) {
                hits.push(Hit::with("B034", j, at, name.to_string()));
            }
            break;
        }
    }
}

/// Is the first thing the line does with the variable to read it?
fn reads_first(line: &str, at: usize, name: &str) -> bool {
    if rx!(r"\b(?:sizeof|typeof|__typeof__|decltype|alignof|_Alignof|offsetof)\b").is_match(line) {
        return false;
    }
    let before = line[..at].trim_end();
    let after = line[at + name.len()..].trim_start();
    let unary = |op: char| before.ends_with(op) && !before[..before.len() - 1].trim_end().chars().next_back().is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | ')' | ']'));
    // `&x`: someone else writes it; `cin >> x` too
    if unary('&') || before.ends_with(">>") {
        return false;
    }
    if unary('*') || before.ends_with("++") || before.ends_with("--") || after.starts_with("++") || after.starts_with("--") || rx!(r"^(?:[-+*/%&|^]|<<|>>)=").is_match(after) {
        return true;
    }
    if after.starts_with('=') && !after.starts_with("==") {
        // `x = x + 1` reads it; `x = 1` gives it a value
        return occurrences(after[1..].split(';').next().unwrap_or(""), name).next().is_some();
    }
    // an argument may be an output: a macro, a reference
    let mut depth = 0i32;
    for (k, b) in line[..at].bytes().enumerate().rev() {
        match b {
            b')' => depth += 1,
            b'(' if depth > 0 => depth -= 1,
            b'(' => {
                let word = trailing_word(&line[..k]);
                if !word.is_empty() {
                    return matches!(word, "if" | "while" | "for" | "switch" | "return");
                }
            }
            _ => {}
        }
    }
    true
}

// ---------- line by line ----------

/// The `)` that closes the `(` at `open`.
fn close_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, b) in text.bytes().enumerate().skip(open) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Is what ends at `at` the whole left side of a comparison, and not the end of a sum?
fn whole_operand(text: &str, at: usize) -> bool {
    let mut depth = 0i32;
    for b in text[..at.min(text.len())].bytes().rev() {
        match b {
            b')' | b']' => depth += 1,
            b'(' | b'[' if depth > 0 => depth -= 1,
            b'(' | b'[' | b',' | b';' | b'{' | b'?' | b':' | b'&' | b'|' | b'=' | b'!' | b'<' | b'>' => return true,
            b'+' | b'-' | b'*' | b'/' | b'%' if depth == 0 => return false,
            _ => {}
        }
    }
    true
}

/// Is there a number with a fraction right after `at`? (`< 0.5` is not `< 0`.)
fn goes_on(text: &str, at: usize) -> bool {
    text[at.min(text.len())..].starts_with(|c: char| c == '.' || c.is_alphanumeric() || c == '_')
}

/// The value of a sum or product of whole numbers, as written.
fn literal_value(expr: &str) -> Option<(i128, usize, bool)> {
    // (value, how many numbers, whether one of them is too big to be an int already)
    fn sum(tokens: &[&str], pos: &mut usize, n: &mut usize, big: &mut bool) -> Option<i128> {
        let mut v = product(tokens, pos, n, big)?;
        while tokens.get(*pos) == Some(&"+") {
            *pos += 1;
            v = v.checked_add(product(tokens, pos, n, big)?)?;
        }
        Some(v)
    }
    fn product(tokens: &[&str], pos: &mut usize, n: &mut usize, big: &mut bool) -> Option<i128> {
        let mut v = atom(tokens, pos, n, big)?;
        while tokens.get(*pos) == Some(&"*") {
            *pos += 1;
            v = v.checked_mul(atom(tokens, pos, n, big)?)?;
        }
        Some(v)
    }
    fn atom(tokens: &[&str], pos: &mut usize, n: &mut usize, big: &mut bool) -> Option<i128> {
        let t = *tokens.get(*pos)?;
        *pos += 1;
        if t == "(" {
            let v = sum(tokens, pos, n, big)?;
            if tokens.get(*pos) != Some(&")") {
                return None;
            }
            *pos += 1;
            return Some(v);
        }
        let v: i128 = t.replace('_', "").parse().ok()?;
        *n += 1;
        *big |= v > i128::from(i32::MAX);
        Some(v)
    }
    let tokens: Vec<&str> = rx!(r"\d[\d_]*|[*+()]").find_iter(expr).map(|m| m.as_str()).collect();
    if tokens.len() > 60 || expr.chars().any(|c| !(c.is_ascii_digit() || " \t_*+()".contains(c))) {
        return None;
    }
    let (mut pos, mut n, mut big) = (0, 0, false);
    let v = sum(&tokens, &mut pos, &mut n, &mut big)?;
    (pos == tokens.len()).then_some((v, n, big))
}

/// Is the number a fraction that binary floating point cannot hold exactly?
fn inexact(literal: &str) -> bool {
    let Some((_, frac)) = literal.split_once('.') else { return false };
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() || frac.len() > 9 {
        return !frac.is_empty();
    }
    let Ok(n) = frac.parse::<u64>() else { return false };
    (n * 64) % 10u64.pow(frac.len() as u32) != 0
}

/// Checks that read one line at a time: B023, B035, B036, B080, B081, C048.
fn by_line(src: &Src, hits: &mut Vec<Hit>) {
    let lang = src.lang;
    let money = src.tree.ctx.profile.on("C048");
    for i in 0..src.lines() {
        let code = src.code(i);
        if code.len() < 6 || code.len() > 2000 || code.trim().is_empty() {
            continue;
        }
        if code.contains('(') {
            maybe_null_result(src, i, code, hits);
        }
        if code.contains('[') {
            index_is_size(lang, i, code, hits);
        }
        if code.contains('*') && matches!(lang, "java" | "c" | "cpp" | "objc" | "scala" | "groovy") {
            literal_overflow(lang, i, code, hits);
        }
        if code.contains('<') || code.contains(">=") {
            never_negative(lang, i, code, hits);
        }
        if code.contains("==") || code.contains("!=") {
            float_equality(i, code, hits);
        }
        if money {
            money_in_float(lang, i, code, hits);
        }
    }
}

/// B023: something that returns null when it finds nothing, used right away.
fn maybe_null_result(src: &Src, i: usize, code: &str, hits: &mut Vec<Hit>) {
    let (lang, raw) = (src.lang, src.raw(i));
    let calls: &regex::Regex = match lang {
        "cs" => rx!(r"\.(?:FirstOrDefault|SingleOrDefault|LastOrDefault|Find)(?:Async)?\s*(?:<[^<>()]*>)?\s*\("),
        "js" => rx!(r"\.(?:find|match)\s*\("),
        "py" => rx!(r"\bos\.(?:environ\.get|getenv)\s*\(|\b(?:re\.)?(?:match|search|fullmatch|find)\s*\("),
        "java" | "groovy" | "scala" => rx!(r"\bSystem\.(?:getenv|getProperty)\s*\(|\.(?:getParameter|getHeader)\s*\("),
        _ => return,
    };
    for m in calls.find_iter(code) {
        let open = m.end() - 1;
        let Some(close) = close_paren(code, open) else { continue };
        let (name, args, rest) = (m.as_str(), &code[open + 1..close], code[close + 1..].trim_start());
        let before = &code[..m.start()];
        // already inside a lambda: an ORM turns it into a query, where null does not break
        if has_lambda(lang, before) || before.contains('?') {
            continue;
        }
        // the same call a little above: its result was tested there (`if find(x): find(x).y`)
        let call = &code[m.start()..=close];
        if before.contains(call) || (i.saturating_sub(5)..i).any(|k| src.code(k).contains(call)) {
            continue;
        }
        // `(await x.FirstOrDefaultAsync()).Name`
        let rest = if name.contains("Async") { rest.strip_prefix(')').unwrap_or("").trim_start() } else { rest };
        let member = rx!(r"^\.\s*([A-Za-z_]\w*)").captures(rest).map(|c| c.get(1).map_or("", |g| g.as_str()));
        let index = rest.starts_with('[');
        let risky = match lang {
            "cs" => {
                // a struct has no null, and an extension method may accept it: only a property read is sure to fail
                let property = rx!(r"^\.\s*[A-Za-z_]\w*\s*(?:[^\w\s(<]|$)").is_match(rest);
                let reference = property && member.is_some_and(|w| !matches!(w, "Key" | "Value" | "HasValue" | "ValueKind" | "Item1" | "Item2" | "Item3" | "Result"));
                if name.contains("Async") {
                    reference && rx!(r"\(\s*await\b[^()]*$").is_match(before)
                } else {
                    // `Find` is the one of a list only when it takes a predicate
                    reference && (!name.contains("Find") || args.contains("=>"))
                }
            }
            "js" => {
                // the elements of a page are written together with the script: `getElementById` is left alone
                if name.contains("find") {
                    member.is_some() && args.contains("=>")
                } else {
                    index && !always_matches(raw.get(open + 1..close).unwrap_or(""))
                }
            }
            "py" => {
                if name.contains("environ") || name.contains("getenv") {
                    // a second argument is the default
                    member.is_some() && !args.contains(',')
                } else if name.contains("find") {
                    member.is_some_and(|w| matches!(w, "text" | "attrib" | "tag" | "tail" | "attrs" | "string"))
                } else {
                    member.is_some_and(|w| matches!(w, "group" | "groups" | "groupdict" | "start" | "end" | "span")) && !(always_matches(raw.get(open + 1..close).unwrap_or("")) && !name.contains("fullmatch"))
                }
            }
            // `os.name`, `user.dir`, `java.version`, `line.separator`: the properties every JVM defines
            _ => member.is_some() && (!name.contains("getProperty") || !(args.contains(',') || rx!(r#"^\s*"(?:os|user|java|file|path|line|sun|jdk)\."#).is_match(raw.get(open + 1..close).unwrap_or("")))),
        };
        if risky {
            hits.push(Hit::with("B023", i, m.start(), name.trim_start_matches('.').trim_end_matches('(').trim().to_string()));
            return;
        }
    }
}

/// Is the first argument a pattern written right there that matches any text (`^\s*`, `([ \t]*)`)?
fn always_matches(args: &str) -> bool {
    let t = args.trim_start().trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U']);
    let Some(quote) = t.chars().next().filter(|c| matches!(c, '"' | '\'' | '/')) else { return false };
    let Some(end) = t[1..].rfind(quote) else { return false };
    let pattern = &t[1..1 + end];
    !pattern.is_empty() && rx!(r"^\^?(?:(?:\\.|\[[^\]]*\]|[^\\\[\]()*+?{}|^$])[*?]|\((?:\?:)?(?:(?:\\.|\[[^\]]*\]|[^\\\[\]()*+?{}|^$])[*?])+\)[*?]?|\([^()]*\)[*?])+$").is_match(pattern)
}

/// B035: `a[a.length]` is one past the last item.
fn index_is_size(lang: &str, i: usize, code: &str, hits: &mut Vec<Hit>) {
    let found = rx!(r"(\$?[A-Za-z_$][\w$.]*)\s*\[\s*(?:(\$?[A-Za-z_$][\w$.]*?)\.(?:length|Length|size\(\)|len\(\)|count|Count)|(?:len|count|sizeof)\s*\(\s*(\$?[A-Za-z_$][\w$.]*)\s*\))\s*\]").captures_iter(code);
    for c in found {
        let (Some(all), Some(base)) = (c.get(0), c.get(1)) else { continue };
        let inner = c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str());
        if base.as_str() != inner || code[..all.start()].chars().next_back().is_some_and(|ch| is_part(ch, true) || ch == '.') {
            continue;
        }
        // writing there appends where arrays grow, and adds a key where it may be a map
        let after = code[all.end()..].trim_start();
        if !matches!(lang, "java" | "c" | "objc" | "rs") && after.starts_with('=') && !after.starts_with("==") {
            continue;
        }
        hits.push(Hit::with("B035", i, all.start(), base.as_str().to_string()));
        return;
    }
}

/// B036: `long ms = 1000 * 60 * 60 * 24 * 365;` is computed with 32 bits and overflows before it is stored.
fn literal_overflow(lang: &str, i: usize, code: &str, hits: &mut Vec<Hit>) {
    let c = match lang {
        "scala" => rx!(r"\b(?:val|var)\s+(\w+)\s*:\s*(?:Long|Double)\s*=\s*([0-9_ \t*+()]+)$").captures(code),
        _ => rx!(r"\b(?:long|Long|int64_t|uint64_t|size_t|ssize_t|time_t|off_t|double|Double)\s+(?:long\s+)?(?:int\s+)?(\w+)\s*=\s*([0-9_ \t*+()]+);").captures(code),
    };
    let Some(c) = c else { return };
    let Some((value, numbers, big)) = literal_value(&c[2]) else { return };
    if numbers >= 2 && !big && value > i128::from(i32::MAX) && c[2].contains('*') {
        hits.push(Hit::with("B036", i, c.get(2).map_or(0, |m| m.start()), c[1].to_string()));
    }
}

/// B080: a size, a length or an absolute value is never below zero.
fn never_negative(lang: &str, i: usize, code: &str, hits: &mut Vec<Hit>) {
    let sizes: &regex::Regex = match lang {
        "js" | "dart" => rx!(r"(\.length|\bMath\.abs\s*\([^()]*\))\s*(?:<|>=)\s*0\b"),
        "java" | "kt" | "scala" | "groovy" => rx!(r"(\.length(?:\(\))?|\.size\(\))\s*(?:<|>=)\s*0\b"),
        "cs" => rx!(r"(\.Length|\.Count(?:\(\))?|\bMath\.Abs\s*\([^()]*\))\s*(?:<|>=)\s*0\b"),
        "py" => rx!(r"(\b(?:len|abs)\s*\([^()]*\))\s*(?:<|>=)\s*0\b"),
        "go" => rx!(r"(\b(?:len|cap)\s*\([^()]*\))\s*(?:<|>=)\s*0\b"),
        "php" => rx!(r"(\b(?:count|strlen|sizeof|abs)\s*\([^()]*\))\s*(?:<|>=)\s*0\b"),
        "rs" => rx!(r"(\.len\(\))\s*(?:<|>=)\s*0\b"),
        "swift" => rx!(r"(\.count)\s*(?:<|>=)\s*0\b"),
        "c" | "cpp" | "objc" => rx!(r"(\b(?:strlen|sizeof|fabs)\s*\([^()]*\)|\.size\(\)|\.length\(\))\s*(?:<|>=)\s*0\b"),
        _ => return,
    };
    for c in sizes.captures_iter(code) {
        let (Some(all), Some(what)) = (c.get(0), c.get(1)) else { continue };
        if goes_on(code, all.end()) {
            continue;
        }
        // `a - b.length < 0` compares the difference
        let start = if what.as_str().starts_with('.') { code[..all.start()].trim_end_matches(|ch: char| is_part(ch, true) || ch == '.').len() } else { all.start() };
        if code[..all.start()].ends_with([')', ']']) || !whole_operand(code, start) {
            continue;
        }
        hits.push(Hit::with("B080", i, all.start(), what.as_str().trim_start_matches('.').to_string()));
        return;
    }
}

/// B081: `x == 0.1` asks binary floating point for a value it cannot hold.
fn float_equality(i: usize, code: &str, hits: &mut Vec<Hit>) {
    if rx!(r"(?i)\b(?:assert|expect|approx|epsilon|eps|tolerance|version)\w*").is_match(code) {
        return;
    }
    for c in rx!(r"(?:[=!]==?\s*[-+]?(\d+\.\d+)|(\d+\.\d+)[fFdD]?\s*[=!]==?)").captures_iter(code) {
        let Some(all) = c.get(0) else { continue };
        let (literal, left) = match (c.get(1), c.get(2)) {
            (Some(m), _) => (m, false),
            (_, Some(m)) => (m, true),
            _ => continue,
        };
        let before = code[..literal.start()].chars().next_back();
        let after = code[literal.end()..].trim_start_matches(['f', 'F', 'd', 'D']).chars().next();
        if before.is_some_and(|ch| ch.is_alphanumeric() || ch == '.' || ch == '_') || (!left && after.is_some_and(|ch| ch.is_alphanumeric() || ch == '.' || ch == '_')) {
            continue;
        }
        // `<==`, `>==` do not exist; `a <= 0.1` is not an equality
        if !left && code[..all.start()].ends_with(['<', '>', '=', '!']) {
            continue;
        }
        if inexact(literal.as_str()) {
            hits.push(Hit::with("B081", i, all.start(), literal.as_str().to_string()));
            return;
        }
    }
}

/// C048: an amount of money kept in binary floating point.
fn money_in_float(lang: &str, i: usize, code: &str, hits: &mut Vec<Hit>) {
    const WORDS: &str = r"(?i:price|amount|balance|salary|payment|money|cost|fee|tax)";
    static TYPE_FIRST: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static NAME_FIRST: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = match lang {
        "java" | "cs" | "c" | "cpp" | "objc" | "dart" | "groovy" => TYPE_FIRST.get_or_init(|| regex::Regex::new(&format!(r"\b(?:float|double|Float|Double|Single)\s+(\w*{WORDS}\w*)\s*(?:[=;,)]|$)")).expect("valid expression")),
        "kt" | "swift" | "rs" | "scala" | "py" | "go" => {
            NAME_FIRST.get_or_init(|| regex::Regex::new(&format!(r"\b(\w*{WORDS}\w*)\s*(?::\s*(?:Double|Float|f32|f64|CGFloat|float)\b|\s+float(?:32|64)\b)")).expect("valid expression"))
        }
        _ => return,
    };
    if let Some(m) = re.captures(code).and_then(|c| c.get(1)) {
        hits.push(Hit::with("C048", i, m.start(), m.as_str().to_string()));
    }
}

/// B035: a loop that goes one step past the end, and an index past a size written in the same function.
fn loops_past_the_end(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    for (b, block) in tree.blocks.iter().enumerate() {
        if block.kind != Kind::Loop || !(block.header.contains("<=") || block.header.contains("+ 1") || block.header.contains("+1")) {
            continue;
        }
        let h = block.header.as_str();
        let c = if lang == "py" {
            rx!(r"^for\s+(\w+)\s+in\s+range\(\s*(?:0\s*,\s*)?len\(\s*([\w.]+)\s*\)\s*\+\s*1\s*\)").captures(h)
        } else {
            rx!(r"\b([A-Za-z_$][\w$]*)\s*<=\s*(?:(\$?[A-Za-z_$][\w$.]*?)\.(?:length|Length|size\(\)|len\(\)|Count|count)|(?:len|count)\(\s*(\$?[A-Za-z_$][\w$.]*)\s*\))\s*(?:[;)]|$)").captures(h)
        };
        let Some(c) = c else { continue };
        let index = &c[1];
        let Some(array) = c.get(2).or_else(|| c.get(3)).map(|m| m.as_str()) else { continue };
        let body: String = tree.body_text(b).chars().filter(|ch| !ch.is_whitespace()).collect();
        let index = index.trim_start_matches('$');
        let dollar = if lang == "php" { "$" } else { "" };
        let item = format!("{array}[{dollar}{index}]");
        let past = if matches!(lang, "js" | "php") {
            // reading past the end gives nothing instead of failing: only the use of what is not there is a mistake for sure
            occurrences(&body, &item).any(|at| body[at + item.len()..].starts_with(['.', '[', '(']) || body[at + item.len()..].starts_with("->"))
        } else {
            [item, format!("{array}.get({index})"), format!("{array}.at({index})")].iter().any(|form| occurrences(&body, form).next().is_some())
        };
        if past {
            hits.push(Hit::with("B035", block.head, 0, array.to_string()));
        }
    }
    if !matches!(lang, "c" | "cpp" | "objc" | "java" | "cs" | "go" | "rs") {
        return;
    }
    let sized: &regex::Regex = match lang {
        "java" | "cs" => rx!(r"\b([A-Za-z_]\w*)\s*=\s*new\s+[\w.<>]+\s*\[\s*(\d+)\s*\]\s*;"),
        "go" => rx!(r"\b(?:var\s+)?([A-Za-z_]\w*)\s*(?::=)?\s*\[(\d+)\][\w.*]+\s*(?:\{|$)"),
        "rs" => rx!(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\b[^=]*=\s*\[[^;\]]+;\s*(\d+)\s*\]\s*;"),
        _ => rx!(r"^\s*(?:(?:const|static|unsigned|signed|struct)\s+)*[A-Za-z_]\w*[\s*]+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]\s*(?:=[^=]|;)"),
    };
    for f in &tree.funcs {
        let end = f.end.min(src.lines().saturating_sub(1));
        // name -> (size, line of the declaration); `None` when it is declared or assigned twice
        let mut sizes: HashMap<&str, Option<(u64, usize)>> = HashMap::new();
        for i in f.body..=end {
            let code = tree.code(i);
            if !code.contains('[') {
                continue;
            }
            if let Some(c) = sized.captures(code) {
                let (Some(name), Ok(size)) = (c.get(1), c[2].parse::<u64>()) else { continue };
                if KEYWORDS.contains(&name.as_str()) || KEYWORDS.contains(&leading_word(code)) {
                    continue;
                }
                let twice = sizes.contains_key(name.as_str());
                sizes.insert(name.as_str(), (!twice && size > 0).then_some((size, i)));
            }
        }
        if sizes.is_empty() {
            continue;
        }
        for i in f.body..=end {
            let code = tree.code(i);
            for (name, entry) in sizes.iter_mut() {
                let Some((_, line)) = *entry else { continue };
                if i != line && occurrences(code, name).any(|at| rx!(r"^\s*=[^=]").is_match(&code[at + name.len()..])) {
                    *entry = None;
                }
            }
        }
        for i in f.body..=end {
            let code = tree.code(i);
            if !code.contains('[') || code.contains("sizeof") {
                continue;
            }
            for c in rx!(r"([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]").captures_iter(code) {
                let (Some(name), Ok(index)) = (c.get(1), c[2].parse::<u64>()) else { continue };
                let Some(Some((size, line))) = sizes.get(name.as_str()).copied() else { continue };
                if i > line && index >= size && !code[..name.start()].chars().next_back().is_some_and(|ch| is_part(ch, false) || ch == '.' || ch == '>') {
                    hits.push(Hit::with("B035", i, name.start(), name.as_str().to_string()));
                    break;
                }
            }
        }
    }
}

// ---------- arguments ----------

/// B038: the arguments of a call are the parameters of the function, in another order.
fn swapped_arguments(src: &Src, hits: &mut Vec<Hit>) {
    const GENERIC: &[&str] = &["left", "right", "lhs", "rhs", "first", "second", "one", "two", "other", "that", "self", "cls", "this"];
    let tree = src.tree;
    let lang = src.lang;
    if matches!(lang, "swift" | "objc") {
        return;
    }
    // name -> the function, or `None` when two functions share the name
    let mut defs: HashMap<&str, Option<(&Func, Vec<&str>)>> = HashMap::new();
    for f in &tree.funcs {
        let params: Vec<&str> = f.params.iter().map(String::as_str).filter(|p| !matches!(*p, "self" | "cls")).collect();
        let distinct: HashSet<&str> = params.iter().copied().collect();
        let usable = params.len() >= 2 && distinct.len() == params.len() && params.iter().all(|p| p.chars().count() >= 3 && !GENERIC.contains(p));
        let twice = defs.contains_key(f.name.as_str());
        defs.insert(f.name.as_str(), (usable && !twice).then_some((f, params)));
    }
    if !defs.values().any(Option::is_some) {
        return;
    }
    let call = rx!(r"([A-Za-z_$][\w$]*)\s*\(([^()]*)\)");
    for i in 0..src.lines() {
        let code = tree.code(i);
        if !code.contains(',') {
            continue;
        }
        for c in call.captures_iter(code) {
            let (Some(name), Some(inside)) = (c.get(1), c.get(2)) else { continue };
            let Some(Some((f, params))) = defs.get(name.as_str()) else { continue };
            // the function itself, and a call it makes to itself
            if i >= f.start && i <= f.end {
                continue;
            }
            let before = code[..name.start()].trim_end();
            let qualified = before.ends_with(['.', '>', ':']);
            if qualified && !rx!(r"(?:\bthis\s*\.|\bself\s*\.|\$this\s*->|\bself\s*::|\bstatic\s*::)$").is_match(before) {
                continue;
            }
            // `void resize(int height, int width);` declares; `return resize(height, width)` calls
            let word = trailing_word(before);
            if !qualified && !word.is_empty() && before.ends_with(word) && !matches!(word, "return" | "await" | "yield" | "throw" | "else" | "in" | "of" | "not" | "and" | "or" | "case" | "go" | "defer" | "new" | "echo" | "print") {
                continue;
            }
            let args: Vec<&str> = inside.as_str().split(',').map(|a| a.trim().trim_start_matches('$')).collect();
            if args.len() != params.len() || args.iter().any(|a| !rx!(r"^[A-Za-z_]\w*$").is_match(a)) || args == *params {
                continue;
            }
            let mut sorted = (args.clone(), params.clone());
            sorted.0.sort_unstable();
            sorted.1.sort_unstable();
            if sorted.0 == sorted.1 {
                hits.push(Hit::with("B038", i, name.start(), name.as_str().to_string()));
            }
        }
    }
}

// ---------- overwritten values ----------

/// What an assignment writes to.
struct Target {
    /// The variable, property or item, as written: two assignments to the same key write the same place.
    key: String,
    /// The variable it starts from.
    root: String,
    col: usize,
    /// The statement also declares the variable.
    declares: bool,
    /// What is assigned, as written (strings included).
    value: String,
}

/// The plain assignment the statement on line `i` is.
fn target(src: &Src, i: usize) -> Option<Target> {
    let (code, raw) = (src.code(i), src.raw(i));
    if let Some(d) = src.declared(i).filter(|_| !matches!(src.lang, "py" | "php")) {
        let init = d.init?;
        // the same place in the raw text, where the strings are still written
        let from = (init.as_ptr() as usize).checked_sub(code.as_ptr() as usize)?;
        let value = raw.get(from..code.trim_end().len()).unwrap_or("").to_string();
        return Some(Target { key: d.name.to_string(), root: d.name.to_string(), col: d.col, declares: true, value });
    }
    let c = rx!(r#"^\s*((?:(?:this|self)\s*\.\s*|\$this\s*->\s*)?\$?[A-Za-z_$][\w$]*)\s*(\[\s*(?:[\w$]+|"[^"]*"|'[^']*')\s*\])?\s*=([^=>].*)?$"#).captures(code)?;
    let (base, index) = (c.get(1)?, c.get(2));
    let eq = c.get(3).map_or(code.len(), |m| m.start());
    // the key of an item is compared as written: strings are blank in the code
    let left = raw.get(base.start()..index.map_or(base.end(), |m| m.end()))?;
    let key: String = left.chars().filter(|ch| !ch.is_whitespace()).collect();
    let root = root_of(base.as_str().trim_start_matches("this").trim_start_matches("self").trim_start_matches("$this").trim_start_matches(['.', '-', '>', ' '])).to_string();
    Some(Target { key, root, col: base.start(), declares: false, value: raw.get(eq..code.trim_end().len()).unwrap_or("").to_string() })
}

/// `0, b = 0`: the value is followed by another variable of the same declaration.
fn several(value: &str) -> bool {
    let mut depth = 0i32;
    for (i, c) in value.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 && rx!(r"^\s*[*&]*\s*\$?[A-Za-z_$][\w$]*\s*(?:=[^=]|[,;]|$)").is_match(&value[i + 1..]) => return true,
            _ => {}
        }
    }
    false
}

/// B039: a value is assigned and, in the very next statement, replaced without being read.
fn overwritten(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    if matches!(lang, "rs" | "kt" | "swift") {
        return;
    }
    let dollar = lang == "js";
    let put = rx!(r"^\s*([A-Za-z_$][\w$.]*)\.(put|set)\s*\(");
    for i in 0..src.lines() {
        let code = src.code(i);
        if !(code.contains('=') || code.contains(".put(") || code.contains(".set(")) || !src.starts_stmt(i) || !src.complete(i) {
            continue;
        }
        if lang != "py" && src.func_at(i).is_none() {
            continue;
        }
        let Some(j) = src.next_code(i).filter(|j| tree.block_at(*j) == tree.block_at(i) && src.starts_stmt(*j) && src.complete(*j)) else { continue };
        // `map.put("k", a); map.put("k", b);`
        if let (Some(a), Some(b)) = (put.captures(code), put.captures(src.code(j))) {
            let wanted = if lang == "js" { "set" } else { "put" };
            if a[1] == b[1] && &a[2] == wanted && &b[2] == wanted && matches!(lang, "js" | "java" | "groovy" | "scala") {
                // (key, value) of `x.put(key, value)`, as written
                let key = |line: usize, m: &regex::Captures| -> Option<(String, String)> {
                    let open = m.get(0)?.end() - 1;
                    let close = close_paren(src.code(line), open)?;
                    let args = src.code(line).get(open + 1..close)?;
                    let parts: Vec<&str> = args.split(',').collect();
                    if parts.len() != 2 {
                        return None;
                    }
                    let comma = open + 1 + parts[0].len();
                    Some((src.raw(line).get(open + 1..comma)?.trim().to_string(), src.raw(line).get(comma + 1..close)?.to_string()))
                };
                if let (Some((ka, _)), Some((kb, vb))) = (key(i, &a), key(j, &b)) {
                    let root = root_of(&a[1]);
                    if ka == kb && rx!(r#"^(?:"[^"]*"|'[^']*'|[\w$.]+)$"#).is_match(&ka) && !names(&vb, dollar).iter().any(|(_, w)| *w == root) {
                        hits.push(Hit::with("B039", j, 0, ka));
                    }
                }
            }
            continue;
        }
        let (Some(first), Some(second)) = (target(src, i), target(src, j)) else { continue };
        // a first value that only says "nothing yet" is a habit; the same item written twice is not
        if first.key != second.key || second.declares || (trivial(&first.value) && !first.key.contains('[')) {
            continue;
        }
        // letting go of a value (`x = null`), and reading twice to skip one (`t = next(); t = next();`)
        let clean = |v: &str| v.trim().trim_end_matches(';').trim().to_string();
        if matches!(clean(&second.value).as_str(), "null" | "None" | "nil" | "nullptr" | "NULL" | "undefined") || clean(&first.value) == clean(&second.value) || several(&first.value) || several(&second.value) {
            continue;
        }
        let root = first.root.as_str();
        // constants in capitals are often hardware registers; a C# property may do work when set
        if (root.len() < 2 && !first.key.contains('[')) || root.chars().all(|c| c.is_uppercase() || c.is_numeric() || c == '_') || root.starts_with('_') {
            continue;
        }
        if !first.declares && (matches!(lang, "c" | "cpp" | "objc") || (lang == "cs" && root.starts_with(|c: char| c.is_uppercase()))) {
            continue;
        }
        if names(&second.value, dollar).iter().any(|(_, w)| *w == root) || names(&first.value, dollar).iter().any(|(_, w)| *w == "await" || *w == "yield") {
            continue;
        }
        hits.push(Hit::with("B039", j, second.col, root.to_string()));
    }
}

/// B083: a variable or a property is used right after it was deleted.
fn use_after_delete(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    let deleted: &regex::Regex = match lang {
        "py" => rx!(r"^\s*del\s+([A-Za-z_]\w*)\s*$"),
        "js" => rx!(r"^\s*delete\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\s*;?\s*$"),
        _ => return,
    };
    for i in 0..src.lines() {
        let code = src.code(i);
        if !code.contains("del") {
            continue;
        }
        let Some(c) = deleted.captures(code) else { continue };
        if !src.starts_stmt(i) {
            continue;
        }
        let path = &c[1];
        let block = tree.block_at(i);
        let end = block.map_or(src.lines().saturating_sub(1), |b| tree.blocks[b].close).min(i + 40);
        for j in i + 1..=end.min(src.lines().saturating_sub(1)) {
            let line = src.code(j);
            if tree.block_at(j) != block {
                if src.mentions(j, root_of(path)) {
                    break;
                }
                continue;
            }
            let Some(at) = occurrences(line, path).next() else { continue };
            let after = line[at + path.len()..].trim_start();
            let reads = if lang == "py" {
                // any reading of a deleted name fails
                !(after.starts_with('=') && !after.starts_with("==")) && !rx!(r"^\s*(?:for|with|import|from|def|class|global|nonlocal|del|except)\b|\bas\s+\w+\s*:?\s*$|,").is_match(line) && src.starts_stmt(j) && certain(lang, line, at)
            } else {
                matches!(first_use(lang, line, path), Seen::Deref(_))
            };
            if reads {
                hits.push(Hit::with("B083", j, at, path.to_string()));
            }
            break;
        }
    }
}

// ---------- inside each function ----------

/// The checks that look at one function at a time: B039 (parameters), B080 (unsigned), B082, C041, C042, C044, C053.
fn in_functions(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    let magic = tree.ctx.profile.on("C053");
    for f in &tree.funcs {
        if f.end >= src.lines() || f.end < f.start {
            continue;
        }
        let uses = src.uses(f);
        // the last line of a function inside (in Python, a line of code) is not a line of this one
        let named = |i: usize| tree.block_at(i).and_then(|b| tree.ancestors(b).find(|a| tree.blocks[*a].kind == Kind::Func));
        let own: Vec<usize> = tree.own_code(f.block).into_iter().map(|(i, _)| i).filter(|i| *i > f.body && named(*i) == Some(f.block)).collect();
        // something reads the variables by name: nothing can be said about them
        let dynamic = ["eval", "locals", "vars", "exec", "compact", "extract", "get_defined_vars", "func_get_args", "arguments", "goto", "global", "nonlocal", "__asm__", "asm"].iter().any(|w| uses.contains_key(w))
            // a PHP file that is included reads the variables of the function that includes it
            || (lang == "php" && ["include", "include_once", "require", "require_once"].iter().any(|w| uses.contains_key(w)));
        if !dynamic {
            locals(src, f, &uses, &own, hits);
            parameters(src, f, &uses, &own, hits);
        }
        if matches!(lang, "c" | "cpp" | "objc" | "cs" | "rs" | "go" | "kt" | "swift") {
            unsigned_below_zero(src, f, hits);
        }
        if lang == "java" {
            boxed_equality(src, f, hits);
        }
        if magic {
            magic_numbers(src, &own, hits);
        }
    }
}

/// C042 and C041: a local that is never read, and a value stored in a local and never read.
fn locals(src: &Src, f: &Func, uses: &HashMap<&str, Use>, own: &[usize], hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    let unused_langs = matches!(lang, "js" | "py" | "cs" | "java" | "kt" | "scala" | "groovy" | "php" | "swift" | "c" | "cpp" | "objc" | "dart");
    let store_langs = matches!(lang, "js" | "py" | "cs" | "java" | "go" | "php" | "c");
    if !unused_langs && !store_langs {
        return;
    }
    // name -> line where it is declared; `None` when it is declared twice
    let mut declared: HashMap<&str, Option<usize>> = HashMap::new();
    let implicit = matches!(lang, "py" | "php");
    for &i in own {
        if !src.code(i).contains('=') && !src.code(i).contains(';') && !matches!(lang, "js" | "kt" | "swift" | "scala" | "go") {
            continue;
        }
        if !src.starts_stmt(i) {
            continue;
        }
        let in_class = tree.block_at(i).is_some_and(|b| tree.ancestors(b).take_while(|a| *a != f.block).any(|a| tree.blocks[a].kind == Kind::Class));
        if in_class {
            continue;
        }
        if lang == "js" {
            unused_destructured(src, i, uses, hits);
        }
        let Some(d) = src.declared(i) else { continue };
        let name = d.name;
        if implicit && declared.contains_key(name) {
            continue;
        }
        if let Some(seen) = declared.get_mut(name) {
            *seen = None;
            continue;
        }
        declared.insert(name, Some(i));
        // a parameter given a new value is not a new variable
        if implicit && f.params.iter().any(|p| p == name) {
            declared.insert(name, None);
            continue;
        }
        if !unused_langs || name.starts_with('_') || UNUSED_NAMES.contains(&name) || uses.get(name).map_or(0, |u| u.count) != 1 {
            continue;
        }
        if has_word(d.ty, "extern") || (name.starts_with("__") && name.ends_with("__")) {
            continue;
        }
        // an object in C++ may work just by being there (a lock, a timer): only plain values count
        if lang == "cpp" && !(d.ty.ends_with('*') || names(d.ty, false).iter().all(|(_, w)| matches!(*w, "int" | "char" | "short" | "long" | "float" | "double" | "bool" | "unsigned" | "signed" | "const" | "size_t" | "auto" | "static")) && !d.init.is_some_and(|v| v.contains('('))) {
            continue;
        }
        hits.push(Hit::with("C042", i, d.col, name.to_string()));
    }
    if !store_langs {
        return;
    }
    let assign = rx!(r"^\s*\$?([A-Za-z_$][\w$]*)\s*=([^=>].*)$");
    for &i in own {
        let code = src.code(i);
        if !code.contains('=') {
            continue;
        }
        let Some(c) = assign.captures(code) else { continue };
        let (Some(name), value) = (c.get(1), c.get(2).map_or("", |m| m.as_str())) else { continue };
        let Some(Some(line)) = declared.get(name.as_str()).copied() else { continue };
        let Some(u) = uses.get(name.as_str()) else { continue };
        // read later, or by a function that runs later, or through a pointer: not a dead store
        if line >= i || u.last != i || u.inner || trivial(value) || !src.starts_stmt(i) || !src.complete(i) {
            continue;
        }
        let Some(block) = tree.block_at(i) else { continue };
        if tree.func_of(block) != Some(f.block) || tree.in_loop(block) || src.func_at(line) != Some(f.block) {
            continue;
        }
        let aliased = (f.body..=f.end).filter(|k| src.mentions(*k, name.as_str())).any(|k| {
            let l = src.code(k);
            occurrences(l, name.as_str()).any(|at| {
                let before = l[..at].trim_end();
                before.ends_with('&') || rx!(r"\b(?:ref|out|in|static|volatile)$").is_match(before)
            }) || rx!(r"\b(?:static|volatile|extern)\b").is_match(l) && k == line
        });
        if aliased {
            continue;
        }
        hits.push(Hit::with("C041", i, name.start(), name.as_str().to_string()));
    }
}

/// C042 for `const { a, b } = value;`: each name taken out and never used.
fn unused_destructured(src: &Src, i: usize, uses: &HashMap<&str, Use>, hits: &mut Vec<Hit>) {
    let code = src.code(i);
    if !code.contains('{') {
        return;
    }
    let Some(c) = rx!(r"^\s*(?:const|let|var)\s*\{([^{}=.]*)\}\s*=[^=>]").captures(code) else { return };
    let Some(inside) = c.get(1) else { return };
    for piece in inside.as_str().split(',') {
        // `key: local`
        let local = piece.rsplit(':').next().unwrap_or("").trim();
        if local.is_empty() || local.starts_with('_') || !rx!(r"^[A-Za-z_$][\w$]*$").is_match(local) {
            continue;
        }
        // the name is written twice when the key and the local are the same word
        let limit = if piece.contains(':') && piece.split(':').next().is_some_and(|k| k.trim() == local) { 2 } else { 1 };
        if uses.get(local).map_or(0, |u| u.count) <= limit {
            let col = inside.start() + inside.as_str().find(local).unwrap_or(0);
            hits.push(Hit::with("C042", i, col, local.to_string()));
        }
    }
}

/// C044 and B039: a parameter that is never read, and one that is replaced before it is read.
fn parameters(src: &Src, f: &Func, uses: &HashMap<&str, Use>, own: &[usize], hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    let block = &tree.blocks[f.block];
    let header = block.header.as_str();
    if f.params.is_empty() {
        return;
    }
    // ----- replaced before it is read -----
    let by_reference = rx!(r"\b(?:out|ref|inout|in)\s|&|\.\.\.").is_match(header) && matches!(lang, "cs" | "cpp" | "swift" | "php" | "c" | "objc" | "dart");
    if matches!(lang, "js" | "py" | "java" | "cs" | "go" | "php" | "c" | "cpp" | "dart" | "groovy") && !by_reference {
        let opening = tree.code(f.body).get(block.open_col.min(tree.code(f.body).len())..).unwrap_or("");
        for p in f.params.iter().filter(|p| p.len() >= 2 && !p.starts_with('_') && !UNUSED_NAMES.contains(&p.as_str())) {
            if lang != "py" && occurrences(opening, p).next().is_some() {
                continue;
            }
            let Some(&i) = own.iter().find(|i| src.mentions(**i, p)) else { continue };
            // every line of the function counts, not only its own: a function inside may read it first
            if (f.body + 1..i).any(|k| src.mentions(k, p)) || tree.block_at(i) != Some(f.block) || !src.starts_stmt(i) || !src.complete(i) {
                continue;
            }
            let code = src.code(i);
            let assigned = code.trim_start().trim_start_matches('$').strip_prefix(p.as_str()).map(str::trim_start).is_some_and(|rest| rest.starts_with('=') && !rest.starts_with("==") && !rest.starts_with("=>"));
            if assigned && src.words[i].iter().filter(|w| **w == p.as_str()).count() == 1 {
                hits.push(Hit::with("B039", i, code.len() - code.trim_start().len(), p.clone()));
            }
        }
    }
    // ----- never read -----
    let eligible = src.private(f) || (lang == "py" && f.class.is_none() && block.parent.is_none() && f.name.starts_with('_') && !f.name.starts_with("__"));
    if !eligible || src.attributed(f) || called_by_name(lang, &f.name) || is_constructor(src, f) || handles_events(f, header) {
        return;
    }
    if rx!(r"\b(?:override|virtual|abstract|extern|native|operator|unused|maybe_unused|UNUSED|implements|open)\b").is_match(header) {
        return;
    }
    // called somewhere, and only called: a function handed over as a value must keep its shape
    let name = f.name.as_str();
    if src.counted(name) < 2 || src.counted(name) != src.calls.get(name).copied().unwrap_or(0) {
        return;
    }
    let body: Vec<&str> = own.iter().map(|i| src.code(*i).trim()).filter(|l| !l.is_empty() && *l != "}" && *l != "{").collect();
    // a function that is not written yet, or that is there only to fill a place
    let stub = |line: &str| rx!(r"^(?:throw|raise|pass|panic|fatalError|abort|TODO|todo|unimplemented|NotImplemented)\b|^\.\.\.").is_match(line) || line.strip_prefix("return").is_some_and(trivial);
    if body.is_empty() || (body.len() == 1 && stub(body[0])) {
        return;
    }
    let type_first = matches!(lang, "cs" | "java" | "c" | "cpp" | "objc" | "dart" | "groovy");
    for p in &f.params {
        if p.starts_with('_') || UNUSED_NAMES.contains(&p.as_str()) || KEYWORDS.contains(&p.as_str()) || uses.get(p.as_str()).map_or(0, |u| u.count) != 1 {
            continue;
        }
        // `void f(int)`: a type without a name
        if type_first && occurrences(header, p).any(|at| header[..at].trim_end().ends_with(['(', ','])) {
            continue;
        }
        let line = (f.start..=f.body).find(|i| src.mentions(*i, p)).unwrap_or(f.start);
        let col = occurrences(src.code(line), p).next().unwrap_or(0);
        hits.push(Hit::with("C044", line, col, p.clone()));
    }
}

/// Functions a runtime or a framework calls by their name.
fn called_by_name(lang: &str, name: &str) -> bool {
    matches!(name, "main" | "Main" | "constructor" | "get" | "set" | "init" | "deinit" | "operator" | "finalize" | "dispose" | "Dispose" | "toString" | "ToString" | "equals" | "Equals" | "hashCode" | "GetHashCode")
        || name.starts_with("test")
        || name.starts_with("Test")
        || (lang != "py" && name.starts_with("__"))
        || match lang {
            "java" | "kt" | "groovy" | "scala" => matches!(name, "readObject" | "writeObject" | "readResolve" | "writeReplace" | "readObjectNoData" | "readExternal" | "writeExternal"),
            "cs" => name.starts_with("ShouldSerialize") || matches!(name, "add" | "remove" | "Awake" | "Start" | "Update" | "FixedUpdate" | "LateUpdate" | "Reset") || (name.starts_with("On") && name[2..].starts_with(|c: char| c.is_uppercase())),
            _ => false,
        }
}

fn is_constructor(src: &Src, f: &Func) -> bool {
    f.class.is_some_and(|c| src.tree.blocks[c].name == f.name || src.tree.blocks[c].name.rsplit(['.', ':']).next() == Some(f.name.as_str()))
}

/// `void Button_Click(object sender, EventArgs e)`: wired to an event somewhere else.
fn handles_events(f: &Func, header: &str) -> bool {
    f.params.iter().any(|p| p == "sender") || header.contains("EventArgs") || header.contains("Event ")
}

/// B080: a variable of an unsigned type compared with zero in a way that is always true or always false.
fn unsigned_below_zero(src: &Src, f: &Func, hits: &mut Vec<Hit>) {
    let lang = src.lang;
    let range = f.start..=f.end.min(src.lines().saturating_sub(1));
    if !range.clone().any(|i| {
        let c = src.code(i);
        (c.contains("< 0") || c.contains("<0") || c.contains(">= 0") || c.contains(">=0")) && !c.contains("<<")
    }) {
        return;
    }
    let unsigned: &regex::Regex = match lang {
        "rs" => rx!(r"\b([a-z_]\w*)\s*:\s*(?:u8|u16|u32|u64|u128|usize)\b"),
        "go" => rx!(r"\b([A-Za-z_]\w*)\s+(?:uint(?:8|16|32|64)?|uintptr)\b|\b([A-Za-z_]\w*)\s*:=\s*uint(?:8|16|32|64)?\("),
        "kt" | "swift" => rx!(r"\b([A-Za-z_]\w*)\s*:\s*(?:UInt(?:8|16|32|64)?|ULong|UShort|UByte)\b"),
        _ => rx!(r"\b(?:unsigned(?:\s+(?:int|long|short|char))*|size_t|uint(?:8|16|32|64|ptr|max)_t|uint|ulong|ushort|UInt(?:16|32|64)|uintptr_t|NSUInteger|DWORD)\s+([A-Za-z_]\w*)\s*(?:[=;,)]|$)"),
    };
    let signed = rx!(r"\b(?:int|long|short|char|float|double|ssize_t|ptrdiff_t|int(?:8|16|32|64)_t|var|auto|i8|i16|i32|i64|isize|f32|f64)\s+\**([A-Za-z_]\w*)\s*(?:[=;,)]|$)|\b([a-z_]\w*)\s*:\s*(?:i8|i16|i32|i64|isize|f32|f64|Int|Long|Double|Float)\b");
    let mut vars: HashSet<&str> = HashSet::new();
    let mut other: HashSet<&str> = HashSet::new();
    for i in range.clone() {
        let code = src.code(i);
        let mut taken: Vec<std::ops::Range<usize>> = Vec::new();
        for c in unsigned.captures_iter(code) {
            if let (Some(all), Some(m)) = (c.get(0), c.get(1).or_else(|| c.get(2))) {
                if !KEYWORDS.contains(&m.as_str()) {
                    vars.insert(m.as_str());
                    taken.push(all.range());
                }
            }
        }
        // the same name declared with a sign somewhere else in the function: which one is compared is not known
        for c in signed.captures_iter(code) {
            if let (Some(all), Some(m)) = (c.get(0), c.get(1).or_else(|| c.get(2))) {
                // `unsigned int len` is not an `int len`
                if !taken.iter().any(|r| r.start <= all.start() && all.end() <= r.end) {
                    other.insert(m.as_str());
                }
            }
        }
    }
    if vars.is_empty() {
        return;
    }
    let compare = rx!(r"([A-Za-z_]\w*)\s*(?:<|>=)\s*0\b");
    for i in range {
        let code = src.code(i);
        if !(code.contains('<') || code.contains(">=")) {
            continue;
        }
        for c in compare.captures_iter(code) {
            let (Some(all), Some(name)) = (c.get(0), c.get(1)) else { continue };
            if !vars.contains(name.as_str()) || other.contains(name.as_str()) || goes_on(code, all.end()) {
                continue;
            }
            if code[..name.start()].chars().next_back().is_some_and(|ch| is_part(ch, false) || matches!(ch, '.' | '>' | ')' | ']')) || !whole_operand(code, name.start()) {
                continue;
            }
            // `<<` and `<=` are other operators
            let op = code[name.end()..].trim_start();
            if op.starts_with("<<") || op.starts_with("<=") {
                continue;
            }
            hits.push(Hit::with("B080", i, name.start(), name.as_str().to_string()));
            return;
        }
    }
}

/// B082: two boxed numbers compared with `==` are compared as objects, not as values.
fn boxed_equality(src: &Src, f: &Func, hits: &mut Vec<Hit>) {
    let range = f.start..=f.end.min(src.lines().saturating_sub(1));
    let boxed = rx!(r"\b(?:Integer|Long|Short|Character|Float|Double|BigDecimal|BigInteger)\s+([a-z_]\w*)\s*(?:[=;,)]|$)");
    let plain = rx!(r"\b(?:int|long|short|char|float|double|byte|boolean)\s+([a-z_]\w*)\s*(?:[=;,)]|$)");
    let mut vars: HashSet<&str> = HashSet::new();
    let mut other: HashSet<&str> = HashSet::new();
    for i in range.clone() {
        let code = src.code(i);
        vars.extend(boxed.captures_iter(code).filter_map(|c| c.get(1)).map(|m| m.as_str()));
        other.extend(plain.captures_iter(code).filter_map(|c| c.get(1)).map(|m| m.as_str()));
    }
    if vars.len() < 2 {
        return;
    }
    let compare = rx!(r"([A-Za-z_]\w*)\s*[=!]=\s*([A-Za-z_]\w*)");
    for i in range {
        let code = src.code(i);
        if !(code.contains("==") || code.contains("!=")) {
            continue;
        }
        for c in compare.captures_iter(code) {
            let (Some(a), Some(b)) = (c.get(1), c.get(2)) else { continue };
            let known = |m: regex::Match| vars.contains(m.as_str()) && !other.contains(m.as_str());
            let whole = !code[..a.start()].chars().next_back().is_some_and(|ch| is_part(ch, true) || ch == '.') && !code[b.end()..].chars().next().is_some_and(|ch| is_part(ch, true) || matches!(ch, '.' | '(' | '['));
            if known(a) && known(b) && a.as_str() != b.as_str() && whole {
                hits.push(Hit::with("B082", i, a.start(), a.as_str().to_string()));
            }
        }
    }
}

/// C053: a number that says nothing about what it means, in a condition or in a call.
fn magic_numbers(src: &Src, own: &[usize], hits: &mut Vec<Hit>) {
    const PLAIN: &[&str] = &["0", "1", "2", "10", "100", "1000", "0.0", "1.0", "2.0", "0.5", "10.0", "100.0"];
    for &i in own {
        let code = src.code(i);
        let t = code.trim_start();
        if !code.bytes().any(|b| b.is_ascii_digit()) || t.starts_with(['@', '[', '#']) || rx!(r"\b(?:const|final|static|readonly|constexpr|enum|case|define)\b|^\s*[A-Z][A-Z0-9_]*\s*=").is_match(code) {
            continue;
        }
        for m in rx!(r"\d+(?:\.\d+)?").find_iter(code) {
            let before = code[..m.start()].chars().next_back();
            let after = code[m.end()..].chars().next();
            if before.is_some_and(|c| is_part(c, true) || matches!(c, '.' | '#')) || after.is_some_and(|c| is_part(c, true) || c == '.') || PLAIN.contains(&m.as_str()) {
                continue;
            }
            let prev = code[..m.start()].trim_end().trim_end_matches('-').trim_end();
            let next = code[m.end()..].trim_start();
            // an index, and a value that already has a name next to it (`timeout=30`, `retries: 3`)
            if prev.ends_with(['[', '=', ':']) && !prev.ends_with("==") && !prev.ends_with("!=") && !prev.ends_with("<=") && !prev.ends_with(">=") {
                continue;
            }
            if next.starts_with(']') {
                continue;
            }
            let open = code[..m.start()].bytes().fold(0i32, |n, b| match b {
                b'(' => n + 1,
                b')' => n - 1,
                _ => n,
            });
            let compared = prev.ends_with(['<', '>']) || prev.ends_with("==") || prev.ends_with("!=") || next.starts_with(['<', '>']) || next.starts_with("==") || next.starts_with("!=");
            if open > 0 || compared {
                hits.push(Hit::with("C053", i, m.start(), m.as_str().to_string()));
                break;
            }
        }
    }
}

// ---------- unused in the file ----------

/// Is the name written only once in the file, comments included?
fn written_once(src: &Src, name: &str) -> bool {
    src.counted(name) <= 1 && word_count(src.tree.ctx.text, name, src.lang == "js") <= 1
}

/// C043: a function nothing outside the file can call, and nothing inside it does.
fn unused_functions(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    for f in &tree.funcs {
        let name = f.name.as_str();
        if name.chars().count() < 2 || called_by_name(src.lang, name) || !src.private(f) || src.attributed(f) || is_constructor(src, f) {
            continue;
        }
        let header = tree.blocks[f.block].header.as_str();
        if handles_events(f, header) || !written_once(src, name) {
            continue;
        }
        let col = occurrences(src.code(f.start), name).next().unwrap_or(0);
        hits.push(Hit::with("C043", f.start, col, name.to_string()));
    }
}

/// C045: something imported and never mentioned again.
fn unused_imports(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    let file = tree.ctx.file.replace('\\', "/").to_ascii_lowercase();
    let base = file.rsplit('/').next().unwrap_or("");
    match lang {
        "js" if !file.ends_with(".d.ts") => {}
        "py" if !matches!(base, "__init__.py" | "conftest.py") && !src.count.contains_key("__all__") => {}
        "java" | "php" => {}
        _ => return,
    }
    // names a template may write in another form: `<my-button>` for `MyButton`
    let kebab: HashSet<String> = if file.ends_with(".vue") { rx!(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)+").find_iter(tree.ctx.text).map(|m| m.as_str().replace('-', "")).collect() } else { HashSet::new() };
    // (first line, last line) of the import, the name it brings
    let report = |(start, end): (usize, usize), name: &str, hits: &mut Vec<Hit>| {
        if name.is_empty() || matches!(name, "React" | "h" | "Fragment" | "jsx" | "_") || kebab.contains(&name.to_ascii_lowercase()) {
            return;
        }
        // the import may write the name more than once: `import * as path from 'path'`
        let own: usize = (start..=end).map(|k| src.words.get(k).map_or(0, |w| w.iter().filter(|w| **w == name).count())).sum();
        if src.counted(name) as usize > own {
            return;
        }
        // a comment that names it is a use too: documentation links, type annotations in comments
        let own_text: usize = (start..=end).map(|k| word_count(src.raw(k), name, lang == "js")).sum();
        if word_count(tree.ctx.text, name, lang == "js") > own_text {
            return;
        }
        let line = (start..=end).find(|k| src.mentions(*k, name)).unwrap_or(start);
        let col = occurrences(src.code(line), name).next().unwrap_or(0);
        hits.push(Hit::with("C045", line, col, name.to_string()));
    };
    let mut i = 0;
    while i < src.lines() {
        let code = src.code(i);
        let t = code.trim_start();
        let start = i;
        i += 1;
        if !(t.starts_with("import") || t.starts_with("from") || t.starts_with("use")) {
            continue;
        }
        match lang {
            "js" => {
                if tree.block_at(start).is_some() || !rx!(r"^import\b").is_match(t) {
                    continue;
                }
                // the statement may take several lines: up to its `from` or its end
                let mut end = start;
                while end + 1 < src.lines() && end - start < 40 && !rx!(r"\bfrom\b|;\s*$|^\s*import\s*['\x22]").is_match(src.code(end)) {
                    end += 1;
                }
                i = end + 1;
                let text: String = (start..=end).map(|k| src.code(k)).collect::<Vec<_>>().join(" ");
                let Some(c) = rx!(r"^\s*import\s+(?:type\s+)?(.*?)\s*\bfrom\b").captures(&text) else { continue };
                let clause = &c[1];
                if clause.contains('=') {
                    continue;
                }
                let outside = rx!(r"\{[^}]*\}").replace(clause, "");
                if let Some(ns) = rx!(r"\*\s*as\s+([A-Za-z_$][\w$]*)").captures(&outside) {
                    report((start, end), &ns[1], hits);
                } else if let Some(d) = rx!(r"^\s*([A-Za-z_$][\w$]*)").captures(&outside) {
                    report((start, end), &d[1], hits);
                }
                if let Some(named) = rx!(r"\{([^}]*)\}").captures(clause) {
                    for piece in named[1].split(',') {
                        let local = piece.split_whitespace().last().unwrap_or("");
                        if rx!(r"^[A-Za-z_$][\w$]*$").is_match(local) {
                            report((start, end), local, hits);
                        }
                    }
                }
            }
            "py" => {
                // only the imports of the module itself; `# noqa` says the import is wanted
                if code.starts_with([' ', '\t']) || src.raw(start).contains("noqa") {
                    continue;
                }
                let mut end = start;
                while end + 1 < src.lines() && end - start < 40 && (src.depth.get(end + 1).copied().unwrap_or(0) > 0 || src.code(end).trim_end().ends_with('\\')) {
                    end += 1;
                }
                i = end + 1;
                if (start..=end).any(|k| src.raw(k).contains("noqa")) {
                    continue;
                }
                let text: String = (start..=end).map(|k| src.code(k)).collect::<Vec<_>>().join(" ").replace(['(', ')', '\\'], " ");
                if let Some(c) = rx!(r"^from\s+([\w.]+)\s+import\s+(.+)$").captures(text.trim()) {
                    // `from _impl import name`: a public module showing what a private one defines
                    if &c[1] == "__future__" || c[1].trim_start_matches('.').starts_with('_') {
                        continue;
                    }
                    for piece in c[2].split(',') {
                        let words: Vec<&str> = piece.split_whitespace().collect();
                        // `import x as x` exports the name on purpose
                        let local: &str = match words.as_slice() {
                            [name] => name,
                            [name, "as", alias] if name != alias => alias,
                            _ => continue,
                        };
                        if rx!(r"^[A-Za-z_]\w*$").is_match(local) {
                            report((start, end), local, hits);
                        }
                    }
                } else if let Some(c) = rx!(r"^import\s+(.+)$").captures(text.trim()) {
                    for piece in c[1].split(',') {
                        let words: Vec<&str> = piece.split_whitespace().collect();
                        let local: &str = match words.as_slice() {
                            [name] => name.split('.').next().unwrap_or(""),
                            [name, "as", alias] if name != alias => alias,
                            _ => continue,
                        };
                        // `import a.b` and `import a.c` both write `a`
                        if rx!(r"^[A-Za-z_]\w*$").is_match(local) {
                            report((start, end), local, hits);
                        }
                    }
                }
            }
            "java" => {
                if let Some(c) = rx!(r"^\s*import\s+(?:static\s+)?[\w.]*?\b([A-Za-z_]\w*)\s*;").captures(code) {
                    report((start, start), &c[1], hits);
                }
            }
            _ => {
                if tree.block_at(start).is_some_and(|b| tree.blocks[b].kind != Kind::Namespace) {
                    continue;
                }
                if let Some(c) = rx!(r"^\s*use\s+(?:function\s+|const\s+)?[\w\\]*?([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*;").captures(code) {
                    report((start, start), c.get(2).or_else(|| c.get(1)).map_or("", |m| m.as_str()), hits);
                }
            }
        }
    }
}

/// C046: a private field nothing in the file reads or writes.
fn unused_fields(src: &Src, hits: &mut Vec<Hit>) {
    let tree = src.tree;
    let lang = src.lang;
    let field: &regex::Regex = match lang {
        "cs" => rx!(r"^\s*private\s+(?:(?:static|readonly|volatile|const|unsafe|new)\s+)*[\w.<>,\[\]? ]+?\s+([A-Za-z_]\w*)\s*(?:=[^=>].*)?;\s*$"),
        "java" => rx!(r"^\s*private\s+(?:(?:static|final|volatile|transient)\s+)*[\w.<>,\[\]? ]+?\s+([A-Za-z_]\w*)\s*(?:=[^=>].*)?;\s*$"),
        "js" => rx!(r"^\s*(?:private\s+(?:(?:static|readonly|declare)\s+)*#?|(?:static\s+)?#)([A-Za-z_$][\w$]*)\s*[?!]?\s*(?::[^=;(]+)?(?:=[^>].*)?;?\s*$"),
        "kt" => rx!(r"^\s*private\s+(?:(?:const|lateinit|final)\s+)*(?:val|var)\s+([A-Za-z_]\w*)\b"),
        "php" => rx!(r"^\s*private\s+(?:(?:static|readonly)\s+)*(?:\??[\w\\|]+\s+)?\$([A-Za-z_]\w*)\s*(?:=.*)?;\s*$"),
        _ => return,
    };
    if !src.count.contains_key("private") && lang != "js" {
        return;
    }
    // generated accessors and layouts read by position use the fields without naming them
    if ["lombok", "StructLayout", "FieldOffset"].iter().any(|w| src.count.contains_key(w)) {
        return;
    }
    for i in 0..src.lines() {
        let code = src.code(i);
        if !(code.contains("private") || code.contains('#')) || src.depth.get(i).copied().unwrap_or(1) != 0 {
            continue;
        }
        // a class with no function of its own is data: a library reads and writes its fields by their names
        let in_class = match tree.block_at(i) {
            Some(b) => tree.blocks[b].kind == Kind::Class && !has_word(&tree.blocks[b].header, "partial") && tree.children[b].iter().any(|c| tree.blocks[*c].kind == Kind::Func),
            None => lang == "kt",
        };
        if !in_class {
            continue;
        }
        let Some(name) = field.captures(code).and_then(|c| c.get(1)) else { continue };
        let left = code[..name.start()].trim();
        if code.trim_end().ends_with(['{', '(', ',']) || code.contains("=>") || rx!(r"\b(?:event|delegate|class|struct|enum|interface|record|abstract|extern|return|new|function|get|set|async)\b").is_match(left) {
            continue;
        }
        if name.as_str() == "serialVersionUID" || KEYWORDS.contains(&name.as_str()) || !written_once(src, name.as_str()) {
            continue;
        }
        // an attribute right above may fill it: injection, serialization
        let above = if i > 0 { src.raw(i - 1).trim() } else { "" };
        if above.starts_with('@') || above.starts_with("#[") || (above.starts_with('[') && above.ends_with(']')) {
            continue;
        }
        hits.push(Hit::with("C046", i, name.start(), name.as_str().to_string()));
    }
    // TypeScript and Kotlin: a field declared in the parameters of the constructor
    if !matches!(lang, "js" | "kt" | "php") {
        return;
    }
    for f in tree.funcs.iter().filter(|f| matches!(f.name.as_str(), "constructor" | "__construct")) {
        let header = tree.blocks[f.block].header.as_str();
        for c in rx!(r"\bprivate\s+(?:readonly\s+)?(?:\??[\w\\|]+\s+)?\$?([A-Za-z_$][\w$]*)\s*[?:,)=]").captures_iter(header) {
            let Some(name) = c.get(1) else { continue };
            if matches!(name.as_str(), "readonly" | "static") || !written_once(src, name.as_str()) {
                continue;
            }
            let line = (f.start..=f.body).find(|i| src.mentions(*i, name.as_str())).unwrap_or(f.start);
            let col = occurrences(src.code(line), name.as_str()).next().unwrap_or(0);
            hits.push(Hit::with("C046", line, col, name.as_str().to_string()));
        }
    }
}
