//! The blocks of a file: where each function, class, branch and loop starts and ends.
//!
//! This is not a parser of any language. It reads the code with comments and strings
//! already blanked (`lang::mask`), follows the braces (or the indentation) and names
//! each block from the text that comes right before it. That is enough to measure
//! functions and to look at one branch or one loop at a time.

use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

use crate::analyze::Ctx;
use crate::lang::Blocks;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A named function or method (accessors included).
    Func,
    /// An anonymous function: lambda, closure, callback.
    Lambda,
    /// Class, struct, interface, enum, trait, impl.
    Class,
    Namespace,
    If,
    ElseIf,
    Else,
    Loop,
    Switch,
    Try,
    Catch,
    Finally,
    Lock,
    /// `using`, `with`, `defer`: a block that releases something at its end.
    Using,
    Other,
}

impl Kind {
    /// A branch or a loop: what makes code harder to follow when nested.
    pub fn is_control(self) -> bool {
        matches!(self, Kind::If | Kind::ElseIf | Kind::Else | Kind::Loop | Kind::Switch | Kind::Try | Kind::Catch | Kind::Finally | Kind::Lock | Kind::Using)
    }
}

#[derive(Debug, Clone)]
pub struct Block {
    pub kind: Kind,
    /// Line where the header starts.
    pub head: usize,
    /// Line of the `{` (with indentation: last line of the header).
    pub open: usize,
    /// Column right after the `{` (with indentation: right after the `:`, or the end of the line).
    pub open_col: usize,
    /// Line of the `}` (with indentation: last line of the body).
    pub close: usize,
    /// Column of the `}` (with indentation: the end of the line).
    pub close_col: usize,
    pub parent: Option<usize>,
    pub depth: u32,
    /// What comes before the block, in one line: `if (a > b)`, `public void Run(int n)`.
    pub header: String,
    /// Name, for functions, classes and namespaces.
    pub name: String,
    /// The condition of a branch or loop, without the keyword and the outer parentheses.
    pub cond: String,
}

/// A function or method found in a file.
#[derive(Debug, Clone, Default)]
pub struct Func {
    pub name: String,
    /// Index of its block in `Tree::blocks`.
    pub block: usize,
    /// Line with the header.
    pub start: usize,
    /// Line where the body opens.
    pub body: usize,
    /// Last line.
    pub end: usize,
    pub params: Vec<String>,
    /// Block of the class the function is in, if any.
    pub class: Option<usize>,
}

pub struct Tree<'a> {
    pub ctx: &'a Ctx<'a>,
    pub blocks: Vec<Block>,
    pub children: Vec<Vec<usize>>,
    pub funcs: Vec<Func>,
    /// Per line: the innermost block the start of the line is in.
    line_block: Vec<Option<usize>>,
}

impl<'a> Tree<'a> {
    /// The code of line `i`, without comments and string contents.
    pub fn code(&self, i: usize) -> &'a str {
        self.ctx.code.get(i).copied().unwrap_or("")
    }

    /// The innermost block that holds the start of line `i`.
    pub fn block_at(&self, i: usize) -> Option<usize> {
        self.line_block.get(i).copied().flatten()
    }

    /// The block and the ones around it, from the inside out.
    pub fn ancestors(&self, block: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(block), move |b| self.blocks[*b].parent)
    }

    /// The innermost function (named or not) around a block, the block itself included.
    pub fn func_of(&self, block: usize) -> Option<usize> {
        self.ancestors(block).find(|b| matches!(self.blocks[*b].kind, Kind::Func | Kind::Lambda))
    }

    /// Is the block inside a loop of the same function?
    pub fn in_loop(&self, block: usize) -> bool {
        self.ancestors(block).take_while(|b| !matches!(self.blocks[*b].kind, Kind::Func | Kind::Lambda)).any(|b| self.blocks[b].kind == Kind::Loop)
    }

    /// The lines of the body of a block: (line, columns of the line that belong to the body).
    pub fn body(&self, block: usize) -> impl Iterator<Item = (usize, Range<usize>)> + '_ {
        let b = &self.blocks[block];
        let indent = self.ctx.lang.blocks == Blocks::Indent;
        (b.open..=b.close).filter_map(move |i| {
            let len = self.code(i).len();
            let from = if i == b.open { b.open_col.min(len) } else { 0 };
            let to = if i == b.close && !indent { b.close_col.min(len) } else { len };
            (from < to || (i != b.open && i != b.close)).then_some((i, from..to.max(from)))
        })
    }

    /// The code of the body of a block, line by line.
    pub fn body_code(&self, block: usize) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        self.body(block).map(move |(i, r)| (i, &self.code(i)[r]))
    }

    /// The body in one string, one line of code per line.
    pub fn body_text(&self, block: usize) -> String {
        let mut out = String::new();
        for (_, line) in self.body_code(block) {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// The body of a function without the functions written inside it: what the function itself does.
    pub fn own_code(&self, block: usize) -> Vec<(usize, &'a str)> {
        let inner: Vec<&Block> = self.descendants(block).into_iter().map(|b| &self.blocks[b]).filter(|b| b.kind == Kind::Func).collect();
        self.body_code(block).filter(|(i, _)| !inner.iter().any(|b| *i > b.head && *i < b.close)).collect()
    }

    /// Every block inside this one, in the order they open.
    pub fn descendants(&self, block: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut todo: Vec<usize> = self.children[block].iter().rev().copied().collect();
        while let Some(b) = todo.pop() {
            out.push(b);
            todo.extend(self.children[b].iter().rev());
        }
        out
    }

    /// Does the body hold nothing but blank space (comments are already blanked)?
    pub fn is_empty(&self, block: usize) -> bool {
        self.body_code(block).all(|(_, l)| l.trim().is_empty())
    }

    /// Is there a comment inside the block? (An empty block with a comment says why it is empty.)
    pub fn has_comment(&self, block: usize) -> bool {
        let b = &self.blocks[block];
        (b.open..=b.close).any(|i| {
            let (raw, code) = (self.ctx.lines.get(i).copied().unwrap_or(""), self.code(i));
            raw.trim().len() > code.trim().len() && self.ctx.lang.line.iter().chain(self.ctx.lang.block.iter().map(|(a, _)| a)).any(|m| raw.contains(m))
        })
    }
}

/// Words that open a block and are not the name of a function.
const NOT_A_NAME: &[&str] = &[
    "if", "else", "for", "foreach", "while", "do", "switch", "catch", "using", "lock", "fixed", "synchronized", "return", "new", "sizeof", "typeof", "nameof", "when", "try", "await", "throw", "default",
    "case", "delete", "match", "loop", "unless", "until", "elif", "with", "function", "yield", "assert", "defer", "go", "select", "guard", "repeat", "finally", "checked",
    "unchecked", "unsafe", "stackalloc", "alignof", "decltype", "static_assert", "except", "super", "this", "base", "throws", "where", "let", "var", "const", "void",
];

/// Languages where a statement needs no `;`: the header of a block is found by the lines, not by the last `;`.
fn by_lines(lang: &str) -> bool {
    matches!(lang, "js" | "go" | "kt" | "swift" | "scala" | "groovy" | "r" | "ps" | "tf" | "lua" | "rb" | "ex")
}

/// Languages where the type comes after the name of a parameter (`name: Type`, `name Type`).
fn name_first(lang: &str) -> bool {
    matches!(lang, "js" | "kt" | "swift" | "rs" | "scala" | "py" | "go" | "php" | "rb" | "lua" | "ex" | "r" | "ps" | "pl")
}

pub fn tree<'a>(ctx: &'a Ctx<'a>) -> Tree<'a> {
    let mut blocks = match ctx.lang.blocks {
        Blocks::Braces => braces(ctx),
        Blocks::Indent => indented(ctx),
        Blocks::None => Vec::new(),
    };
    // the blocks come out in the order they open; a parent always comes before its children
    let mut children = vec![Vec::new(); blocks.len()];
    for i in 0..blocks.len() {
        if let Some(p) = blocks[i].parent {
            children[p].push(i);
            blocks[i].depth = blocks[p].depth + 1;
        }
    }
    let mut line_block: Vec<Option<usize>> = vec![None; ctx.code.len()];
    for (i, b) in blocks.iter().enumerate() {
        // children are visited after their parents, so the innermost block wins
        for slot in line_block.iter_mut().take(b.close + 1).skip(b.open + 1) {
            *slot = Some(i);
        }
    }
    let mut funcs = Vec::new();
    for (i, b) in blocks.iter().enumerate() {
        if b.kind != Kind::Func {
            continue;
        }
        let class = std::iter::successors(b.parent, |p| blocks[*p].parent).find(|p| blocks[*p].kind == Kind::Class);
        funcs.push(Func { name: b.name.clone(), block: i, start: b.head, body: b.open, end: b.close, params: params(ctx.lang.id, &b.header, &b.name), class });
    }
    Tree { ctx, blocks, children, funcs, line_block }
}

// ---------- languages with braces ----------

fn braces(ctx: &Ctx) -> Vec<Block> {
    let lang = ctx.lang.id;
    let lines_mode = by_lines(lang);
    let mut blocks: Vec<Block> = Vec::new();
    // (block, parentheses open when it started); `None` is a brace that is data, not a block
    let mut stack: Vec<(Option<usize>, i32)> = Vec::new();
    let mut paren = 0i32;
    // where the current statement starts: right after the last `;`, `{` or `}`
    let mut stmt = (0usize, 0usize);
    // the same, without the `;`
    let mut brace = (0usize, 0usize);
    for (li, line) in ctx.code.iter().enumerate() {
        for (ci, b) in line.bytes().enumerate() {
            match b {
                b'(' | b'[' => paren += 1,
                b')' | b']' => paren = (paren - 1).max(0),
                b';' if paren == 0 => stmt = (li, ci + 1),
                b'{' => {
                    // `f({ a, b })`, `(opts: { deep: boolean })`, `x = {}` inside a call: data
                    if paren > 0 && literal_brace(ctx.code, li, ci) {
                        stack.push((None, paren));
                        continue;
                    }
                    let (head, header) = header_of(ctx, if lines_mode { brace } else { stmt }, (li, ci), lines_mode);
                    let (kind, name, cond) = classify(lang, &header);
                    let parent = stack.iter().rev().find_map(|s| s.0);
                    blocks.push(Block { kind, head, open: li, open_col: ci + 1, close: ctx.code.len().saturating_sub(1), close_col: usize::MAX, parent, depth: 0, header, name, cond });
                    stack.push((Some(blocks.len() - 1), paren));
                    paren = 0;
                    stmt = (li, ci + 1);
                    brace = stmt;
                }
                b'}' => match stack.pop() {
                    Some((None, saved)) => paren = saved,
                    popped => {
                        if let Some((Some(idx), saved)) = popped {
                            blocks[idx].close = li;
                            blocks[idx].close_col = ci;
                            paren = saved;
                        }
                        stmt = (li, ci + 1);
                        brace = stmt;
                    }
                },
                _ => {}
            }
        }
    }
    blocks
}

/// Is the `{` at (line, col) the start of a value (object, type, destructuring) and not of a block?
/// Only asked inside parentheses: what comes before it tells.
fn literal_brace(code: &[&str], line: usize, col: usize) -> bool {
    let mut before = code[line][..col].trim_end();
    let mut i = line;
    while before.is_empty() && i > 0 && line - i < 4 {
        i -= 1;
        before = code[i].trim_end();
    }
    match before.as_bytes().last() {
        Some(b'(' | b',' | b':' | b'=' | b'[' | b'?' | b'|' | b'&' | b'<') => true,
        // `>{x}` in JSX, but not `=> {` and `-> {`
        Some(b'>') => !before.ends_with("=>") && !before.ends_with("->"),
        _ => false,
    }
}

/// Text of the header that ends at the `{` in `at`, and the line where it starts.
fn header_of(ctx: &Ctx, stmt: (usize, usize), at: (usize, usize), lines_mode: bool) -> (usize, String) {
    const MAX_LINES: usize = 40;
    let code = ctx.code;
    let preprocessor = matches!(ctx.lang.id, "c" | "cpp" | "objc" | "cs");
    let piece = |i: usize| -> &str {
        let line = code[i];
        let from = if i == stmt.0 { stmt.1.min(line.len()) } else { 0 };
        let to = if i == at.0 { at.1 } else { line.len() };
        let s = line.get(from..to.max(from)).unwrap_or("");
        if preprocessor && s.trim_start().starts_with('#') {
            ""
        } else {
            s
        }
    };
    let mut first = at.0;
    if lines_mode {
        // start at the line of the `{` (or the one before, when the brace is alone) and go
        // up only while a parenthesis opened above is still open
        while first > stmt.0 && piece(first).trim().is_empty() {
            first -= 1;
        }
        let mut balance = balance_of(piece(first));
        if first == at.0 && piece(first).trim().is_empty() {
            balance = 0;
        }
        let mut steps = 0;
        while balance < 0 && first > stmt.0 && steps < MAX_LINES {
            first -= 1;
            balance += balance_of(piece(first));
            steps += 1;
        }
    } else {
        first = stmt.0.max(at.0.saturating_sub(MAX_LINES));
    }
    let mut text = String::new();
    let mut head = first;
    let mut started = false;
    for i in first..=at.0 {
        let p = piece(i).trim();
        if p.is_empty() {
            continue;
        }
        if !started {
            head = i;
            started = true;
        } else {
            text.push(' ');
        }
        text.push_str(p);
    }
    if !started {
        head = at.0;
    }
    let mut text = squeeze(&text);
    if lines_mode {
        // `a(); if (x) {`: the header is what comes after the last `;`, unless the `;`
        // belongs to the header itself (`for i := 0; i < n; i++ {`, `if x := f(); x != nil {`)
        let word = first_word(text.trim_start_matches('}').trim_start());
        if !matches!(word, "for" | "if" | "else" | "switch" | "while" | "select") {
            if let Some(i) = last_top_level(&text, b';') {
                text = text[i + 1..].trim().to_string();
            }
        }
    }
    (head, text)
}

/// `(` and `[` minus `)` and `]`.
fn balance_of(s: &str) -> i32 {
    s.bytes().fold(0, |n, b| match b {
        b'(' | b'[' => n + 1,
        b')' | b']' => n - 1,
        _ => n,
    })
}

/// Position of the last `what` that is outside every parenthesis.
fn last_top_level(s: &str, what: u8) -> Option<usize> {
    let mut depth = 0i32;
    let mut found = None;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ if b == what && depth <= 0 => found = Some(i),
            _ => {}
        }
    }
    found
}

/// One space where there were several.
fn squeeze(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Position of the `(` that matches the `)` at the end of `s`.
fn open_of_last_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.last() != Some(&b')') {
        return None;
    }
    let mut depth = 0i32;
    for i in (0..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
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

/// The first parenthesized group of `s`, without the parentheses.
fn first_group(s: &str) -> Option<&str> {
    let start = s.find('(')?;
    let mut depth = 0i32;
    for (i, b) in s.bytes().enumerate().skip(start) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[start + 1..i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// What is left of a header when the attributes, annotations and labels in front of it are taken away.
fn bare(lang: &str, header: &str) -> String {
    let mut h = header.trim();
    // the opening tag of a PHP file is not part of the first declaration
    if lang == "php" {
        if let Some(m) = rx!(r"^<\?(?:php\b|=)?\s*").find(h) {
            h = &h[m.end()..];
        }
    }
    loop {
        let before = h;
        // C# attributes, C++ attributes
        if matches!(lang, "cs" | "cpp" | "c" | "swift") {
            if let Some(m) = rx!(r"^\[{1,2}[^\]]*\]{1,2}\s*").find(h) {
                h = &h[m.end()..];
            }
        }
        // annotations and decorators
        if let Some(m) = rx!(r"^@[\w.]+(?:\([^()]*(?:\([^()]*\)[^()]*)*\))?\s*").find(h) {
            // Objective-C `@interface`, `@implementation`, `@try`... are keywords, not annotations
            if !(lang == "objc" || rx!(r"^@(?:interface|implementation|protocol|try|catch|finally|synchronized|autoreleasepool)\b").is_match(h)) {
                h = &h[m.end()..];
            }
        }
        // Rust attributes
        if lang == "rs" {
            if let Some(m) = rx!(r"^#!?\[[^\]]*\]\s*").find(h) {
                h = &h[m.end()..];
            }
        }
        // `case 1:`, `default:`, labels
        if let Some(m) = rx!(r"^(?:case\b[^:]*:|default\s*:)\s*").find(h) {
            if !h[m.end()..].is_empty() {
                h = &h[m.end()..];
            }
        }
        if let Some(m) = rx!(r"^'?[A-Za-z_]\w*\s*:\s+(?:for|while|loop|do|switch)\b").find(h) {
            let colon = h[..m.end()].find(':').unwrap_or(0);
            h = h[colon + 1..].trim_start();
        }
        if h == before {
            break;
        }
    }
    h.to_string()
}

fn first_word(h: &str) -> &str {
    let end = h.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '@')).unwrap_or(h.len());
    &h[..end]
}

/// The condition of `if (...)`, `while ...`, `for ...`: without the keyword and the outer parentheses.
fn condition(rest: &str) -> String {
    let rest = rest.trim();
    if rest.starts_with('(') {
        if let Some(inner) = first_group(rest) {
            // `if (a) && (b)` is not one group
            if rest.len() == inner.len() + 2 || !matches!(rest.as_bytes().get(inner.len() + 2), Some(b' ' | b'&' | b'|' | b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'.' | b'?')) {
                return inner.trim().to_string();
            }
        }
    }
    rest.to_string()
}

/// Kind, name and condition of a block, from its header.
pub(super) fn classify(lang: &str, header: &str) -> (Kind, String, String) {
    let h = bare(lang, header);
    let h = h.strip_prefix("await ").unwrap_or(&h).to_string();
    let none = || (String::new(), String::new());
    let word = first_word(&h);
    let after = |n: usize| h.get(n..).unwrap_or("").trim().to_string();
    // ----- branches, loops and the like -----
    match word {
        "else" => {
            let rest = after(4);
            if let Some(r) = rest.strip_prefix("if").filter(|r| r.starts_with([' ', '('])) {
                return (Kind::ElseIf, String::new(), condition(r));
            }
            if rest.is_empty() {
                return (Kind::Else, String::new(), String::new());
            }
        }
        "elif" | "elsif" | "elseif" => return (Kind::ElseIf, String::new(), condition(&after(word.len()))),
        "if" | "unless" | "guard" => return (Kind::If, String::new(), condition(&after(word.len()))),
        "for" | "foreach" | "while" | "loop" | "repeat" | "until" | "forever" => return (Kind::Loop, String::new(), condition(&after(word.len()))),
        "do" if h == "do" => return (Kind::Loop, String::new(), String::new()),
        "switch" | "select" => return (Kind::Switch, String::new(), condition(&after(word.len()))),
        "match" | "when" if lang != "py" => return (Kind::Switch, String::new(), condition(&after(word.len()))),
        "try" | "@try" if h == word => return (Kind::Try, String::new(), String::new()),
        "try" if lang == "java" || lang == "kt" => {
            // try-with-resources
            if h[3..].trim_start().starts_with('(') {
                return (Kind::Try, String::new(), condition(&after(3)));
            }
        }
        "catch" | "@catch" | "except" | "rescue" => return (Kind::Catch, String::new(), condition(&after(word.len()))),
        "finally" | "@finally" | "ensure" if h == word => return (Kind::Finally, String::new(), String::new()),
        "lock" | "@synchronized" => return (Kind::Lock, String::new(), condition(&after(word.len()))),
        "synchronized" if h[word.len()..].trim_start().starts_with('(') && open_of_last_paren(&h).is_some_and(|i| h[..i].trim() == "synchronized") => {
            return (Kind::Lock, String::new(), condition(&after(word.len())));
        }
        "using" | "fixed" if h[word.len()..].trim_start().starts_with('(') => return (Kind::Using, String::new(), condition(&after(word.len()))),
        "defer" | "@autoreleasepool" | "unsafe" | "checked" | "unchecked" if h == word => return (Kind::Using, String::new(), String::new()),
        _ => {}
    }
    // `x match {`, `x switch {`, `val y = when (x) {`
    if rx!(r"\b(?:match|switch)$").is_match(&h) || (lang == "kt" && rx!(r"\bwhen\s*(?:\([^{}]*\))?$").is_match(&h)) {
        return (Kind::Switch, String::new(), String::new());
    }
    // an initializer or an assigned literal is data, not a block of code
    if h.ends_with('=') && !rx!(r"\bdef\b").is_match(&h) {
        let (n, c) = none();
        return (Kind::Other, n, c);
    }
    // ----- functions with a keyword -----
    let named = |caps: Option<regex::Captures>| caps.and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
    let keyword_func: Option<String> = match lang {
        "rs" => named(rx!(r"\bfn\s+(\w+)").captures(&h)),
        "go" => named(rx!(r"^func\s*(?:\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\])?\s*\(").captures(&h)),
        "kt" => named(rx!(r"\bfun\s+(?:<[^>]*>\s*)?(?:[\w<>?,\s]+\.)?(\w+)\s*\(").captures(&h)),
        "swift" => named(rx!(r"\bfunc\s+([^\s(<]+)").captures(&h)).or_else(|| rx!(r"(?:^|\s)(init|deinit)[?!]?\s*(?:\(|$)").captures(&h).map(|c| c[1].to_string())),
        "php" => named(rx!(r"\bfunction\s+&?(\w+)\s*\(").captures(&h)),
        "scala" => named(rx!(r"\bdef\s+(\w+)").captures(&h)),
        "pl" => named(rx!(r"^sub\s+(\w+)").captures(&h)),
        "ps" => named(rx!(r"(?i)^(?:function|filter)\s+([\w-]+)").captures(&h)),
        "r" => named(rx!(r"^([\w.]+)\s*(?:<-|=)\s*function\s*\(").captures(&h)),
        "js" => named(rx!(r"\bfunction\s*\*?\s*(\w+)\s*(?:<[^()]*>)?\s*\(").captures(&h))
            .or_else(|| named(rx!(r"(?:^|\s|\.)([\w$]+)\s*(?::[^=]+)?[:=]\s*(?:async\s+)?function\b").captures(&h)))
            .or_else(|| named(rx!(r"^(?:export\s+)?(?:default\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:<[^()]*>\s*)?(?:\(.*\)|[\w$]+)\s*(?::.*)?=>$").captures(&h)))
            .or_else(|| named(rx!(r"^(?:(?:public|private|protected|static|readonly|override)\s+)*([\w$]+)\s*=\s*(?:async\s*)?(?:\([^()]*\)|[\w$]+)\s*(?::[^=]*)?=>$").captures(&h))),
        "groovy" => named(rx!(r"\bdef\s+(\w+)\s*\(").captures(&h)),
        _ => None,
    };
    if let Some(name) = keyword_func {
        return (Kind::Func, name, String::new());
    }
    // ----- anonymous functions -----
    if h.ends_with("=>") || h.ends_with("->") || rx!(r"(?:\bfunction|\bfunc|\bfn|\bdelegate)\s*\([^()]*\)(?:\s*(?:use\s*\([^()]*\)|[\w.*\[\]<>]+|:\s*[\w\\?|]+))?$").is_match(&h) || rx!(r"\|[^|]*\|$").is_match(&h) {
        return (Kind::Lambda, String::new(), String::new());
    }
    // ----- classes -----
    if let Some(c) = rx!(
        r"^(?:(?:public|private|protected|internal|static|abstract|sealed|partial|final|open|data|export|default|declare|unsafe|pub(?:\([^)]*\))?|inner|value|case|companion|file|readonly|ref|new|strictfp|inline|annotation|typedef|extern|non-sealed|sealed|fileprivate|indirect|actor)\s+)*(class|struct|interface|enum|record|trait|impl|namespace|module|extension|protocol|object|union|mod|actor|@interface|@implementation|@protocol)\b\s*(?:class\s+|struct\s+)?(?:<[^>]*>\s*)?([\w.:$]*)"
    )
    .captures(&h)
    {
        let keyword = c.get(1).map_or("", |m| m.as_str());
        let mut name = c.get(2).map_or("", |m| m.as_str()).to_string();
        if keyword == "impl" {
            if let Some(f) = rx!(r"\bfor\s+([\w:]+)").captures(&h) {
                name = f[1].to_string();
            }
        }
        // `object` is a type in C# (`public object Take()`), and in C `struct node *find(int k)` is a function that returns one
        let returned = (keyword == "object" && lang == "cs") || (matches!(keyword, "struct" | "enum" | "union") && matches!(lang, "c" | "cpp" | "objc") && h.ends_with(')'));
        if !returned {
            // `enum` and friends also start a few expressions that are not a type: `new Foo() {` never gets here
            let kind = if matches!(keyword, "namespace" | "module" | "mod") { Kind::Namespace } else { Kind::Class };
            return (kind, name, String::new());
        }
    }
    if lang == "go" {
        if let Some(c) = rx!(r"^type\s+(\w+)(?:\[[^\]]*\])?\s+(?:struct|interface)$").captures(&h) {
            return (Kind::Class, c[1].to_string(), String::new());
        }
    }
    // ----- functions without a keyword: C, C++, C#, Java, Dart, Groovy, JavaScript methods -----
    if matches!(lang, "cs" | "java" | "c" | "cpp" | "objc" | "dart" | "groovy" | "js") {
        // C# accessors
        if lang == "cs" && matches!(h.as_str(), "get" | "set" | "init" | "add" | "remove" | "private set" | "protected set" | "internal set" | "private get" | "private init" | "protected init") {
            return (Kind::Func, h.rsplit(' ').next().unwrap_or("").to_string(), String::new());
        }
        if lang == "objc" {
            if let Some(c) = rx!(r"^[-+]\s*\([^)]*\)\s*(\w+)").captures(&h) {
                return (Kind::Func, c[1].to_string(), String::new());
            }
        }
        if let Some(name) = plain_function(lang, &h) {
            return (Kind::Func, name, String::new());
        }
    }
    let (n, c) = none();
    (Kind::Other, n, c)
}

/// `ReturnType Name(params)` and its cousins: the name, if the header is a function.
fn plain_function(lang: &str, h: &str) -> Option<String> {
    let mut s = h.trim().to_string();
    // what may come between the `)` and the `{`
    loop {
        let before = s.len();
        static TAILS: OnceLock<Vec<Regex>> = OnceLock::new();
        let tails = TAILS.get_or_init(|| {
            [
                r"\s*\bthrows\s+[\w.,<>\s]+$",
                r"\s*\bwhere\s+[^(){};]+$",
                r"\s*\b(?:const|override|final|noexcept|volatile|async\*?|sync\*|mutable)$",
                r"\s*noexcept\s*\([^()]*\)$",
                r"\s*->\s*[\w:<>*&\s,\[\]]+$",
                r"\s*&&?$",
            ]
            .iter()
            .map(|p| Regex::new(p).expect("valid expression"))
            .collect()
        });
        for tail in tails {
            if let Some(i) = tail.find(&s).map(|m| m.start()) {
                s.truncate(i);
            }
        }
        // constructor initializers: `: base(x)`, `: this(x)`, `: member_(x), other_(y)`
        if let Some(m) = rx!(r"\)\s*:\s*[\w:<>]+\s*[({]").find(&s) {
            s.truncate(m.start() + 1);
        }
        // TypeScript return type: `): Promise<void>`
        if lang == "js" {
            if let Some(m) = rx!(r"\)\s*:\s*[^(){}=]+$").find(&s) {
                s.truncate(m.start() + 1);
            }
        }
        if s.len() == before {
            break;
        }
    }
    let s = s.trim_end();
    let open = open_of_last_paren(s)?;
    let before = s[..open].trim_end();
    // `operator ==(...)`, `operator()(...)`, `implicit operator T(...)`
    if matches!(lang, "cpp" | "cs") && rx!(r"\boperator\b").is_match(before) {
        return Some("operator".to_string());
    }
    let m = rx!(r"(~?[A-Za-z_$][\w$]*(?:\s*<[^<>()]*>)?)$").find(before)?;
    let mut name = before[m.start()..].to_string();
    if let Some(i) = name.find('<') {
        name.truncate(i);
    }
    let name = name.trim().to_string();
    let prefix = before[..m.start()].trim_end();
    if NOT_A_NAME.contains(&name.as_str()) {
        return None;
    }
    // a call, an assignment or an object being built is not a declaration
    // the qualifier of a method written outside its class: `void IFoo.Bar()`, `Foo::bar()`
    let mut prefix = prefix;
    let mut qualified = false;
    while let Some(m) = rx!(r"[A-Za-z_]\w*(?:<[^<>]*>)?\s*(?:\.|::)$").find(prefix) {
        prefix = prefix[..m.start()].trim_end();
        qualified = true;
    }
    // `obj.method(x) {` is a call; a declaration has a return type in front (C++ aside)
    if qualified && prefix.is_empty() && lang != "cpp" {
        return None;
    }
    if prefix.contains('=') || prefix.contains('(') || prefix.ends_with(['.', ',', '!', '?', '+', '-', '/', '|', '&', ':']) {
        return None;
    }
    if rx!(r"(?:^|\s)(?:new|return|throw|await|yield|case|else|in|of|typeof|delete|do)$").is_match(prefix) {
        return None;
    }
    match lang {
        // C needs a return type in front of the name
        "c" | "objc" => (!prefix.is_empty() || name.chars().next().is_some_and(char::is_alphabetic)).then_some(name),
        "js" => {
            // a method: nothing before the name but modifiers
            rx!(r"^(?:(?:public|private|protected|static|async|readonly|override|abstract|get|set|export|default|\*|#)\s*)*$").is_match(prefix).then_some(name)
        }
        _ => Some(name),
    }
}

/// Names of the parameters of a function, from its header.
pub(super) fn params(lang: &str, header: &str, name: &str) -> Vec<String> {
    let h = bare(lang, header);
    // what comes before the name is not the parameter list: `pub(crate) fn run(...)`, `@Decorator(x) run(...)`
    let h = match (name.is_empty(), h.find(name)) {
        (false, Some(i)) if matches!(lang, "rs" | "kt" | "swift" | "php" | "scala" | "js" | "py" | "rb" | "lua" | "ex" | "pl" | "ps" | "groovy") => h[i..].to_string(),
        _ => h,
    };
    let group = if lang == "go" {
        // `func (r *T) name(params)`: the receiver is not a parameter
        rx!(r"^func\s*\([^)]*\)\s*\w+").find(&h).map_or(h.as_str(), |m| &h[m.end()..]).to_string()
    } else if matches!(lang, "cs" | "java" | "c" | "cpp" | "dart") {
        // the parameters are in the last group that is not an initializer
        let cut = rx!(r"\)\s*:\s*[\w:<>]+\s*[({]").find(&h).map_or(h.len(), |m| m.start() + 1);
        let s = h[..cut].trim_end();
        let s = rx!(r"\)[^()]*$").find(s).map_or(s, |m| &s[..m.start() + 1]);
        open_of_last_paren(s).map_or(String::new(), |i| s[i..].to_string())
    } else {
        h.clone()
    };
    let Some(inner) = first_group(&group) else {
        // `x => {`: one parameter without parentheses
        return rx!(r"([\w$]+)\s*=>$").captures(&h).map(|c| vec![c[1].to_string()]).unwrap_or_default();
    };
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    let bytes = inner.as_bytes();
    let mut pieces: Vec<&str> = Vec::new();
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'<' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            // `->` and `=>` are not the end of a generic
            b'>' if i > 0 && !matches!(bytes[i - 1], b'-' | b'=') => depth -= 1,
            b',' if depth <= 0 => {
                pieces.push(&inner[start..i]);
                start = i + 1;
                depth = 0;
            }
            _ => {}
        }
    }
    pieces.push(&inner[start..]);
    for piece in pieces {
        let piece = piece.split('=').next().unwrap_or("").trim();
        // `@Inject(TOKEN) private cfg: Config`, `[FromBody] Order order`, `@NonNull String s`
        let piece = rx!(r"^(?:(?:@[\w.]+(?:\([^()]*\))?|\[[^\]]*\])\s*)+").replace(piece, "");
        let piece = piece.trim();
        if piece.is_empty() || piece == "void" || piece == "..." || piece == "/" || piece == "*" {
            continue;
        }
        let name = if lang == "php" {
            rx!(r"\$(\w+)").captures(piece).map(|c| c[1].to_string())
        } else if name_first(lang) {
            // `name: Type`, `name Type`, `mut name: T`, `*args`, `...rest`, `label name: Type`
            let p = piece.trim_start_matches(['*', '&', '.', '@']).trim();
            let p = rx!(r"^(?:(?:mut|ref|var|val|let|vararg|inout|public|private|protected|readonly|override|final|required|noinline|crossinline|_)\s+)+").replace(p, "");
            let before_type = p.split(':').next().unwrap_or("").trim();
            // Swift: `label name: Type` has two words before the `:`
            let pick = if lang == "swift" { before_type.split_whitespace().last() } else { before_type.split_whitespace().next() };
            pick.map(|n| n.trim_end_matches('?').to_string())
        } else {
            // `Type name`, `final Type name`, `Type* name`, `Type name[]`, `Type name[SIZE]`, `this.name`
            let mut p = piece.trim();
            while p.ends_with(']') {
                let Some(open) = p.rfind('[') else { break };
                p = p[..open].trim_end();
            }
            rx!(r"([A-Za-z_$][\w$]*)$").captures(p).map(|c| c[1].to_string())
        };
        if let Some(n) = name.filter(|n| !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$')) {
            out.push(n);
        }
    }
    out
}

// ---------- languages that close a block by indentation ----------

fn indent_of(line: &str) -> usize {
    line.chars().take_while(|c| c.is_whitespace()).map(|c| if c == '\t' { 8 } else { 1 }).sum()
}

/// For each line: does it start inside a string of several lines (`"""..."""`)?
fn inside_strings(code: &[&str]) -> Vec<bool> {
    let mut out = Vec::with_capacity(code.len());
    let mut open: Option<&str> = None;
    for line in code {
        out.push(open.is_some());
        let mut rest = *line;
        loop {
            let found = match open {
                Some(q) => rest.find(q).map(|k| (k, None)),
                None => match (rest.find("\"\"\""), rest.find("'''")) {
                    (Some(a), Some(b)) if b < a => Some((b, Some("'''"))),
                    (Some(a), _) => Some((a, Some("\"\"\""))),
                    (None, Some(b)) => Some((b, Some("'''"))),
                    (None, None) => None,
                },
            };
            let Some((k, next)) = found else { break };
            rest = &rest[k + 3..];
            open = next;
        }
    }
    out
}

fn indented(ctx: &Ctx) -> Vec<Block> {
    let lang = ctx.lang.id;
    let code = ctx.code;
    let mut blocks: Vec<Block> = Vec::new();
    let inside = inside_strings(code);
    // (block, indentation of its header)
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut last_code = 0usize;
    let mut i = 0usize;
    while i < code.len() {
        let line = code[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        // the end of a string of several lines: where it is written says nothing about the blocks
        if inside[i] {
            last_code = i;
            i += 1;
            continue;
        }
        let indent = indent_of(line);
        // a line at the level of a header (or to its left) ends the block
        while let Some(&(b, level)) = stack.last() {
            if indent <= level {
                blocks[b].close = last_code;
                blocks[b].close_col = code[last_code].len();
                stack.pop();
            } else {
                break;
            }
        }
        // the header may go on while a parenthesis is open
        let mut end = i;
        let mut balance = balance_of(line) + line.matches('{').count() as i32 - line.matches('}').count() as i32;
        // ... and in Python while the line ends with `\`
        while (balance > 0 || (lang == "py" && code[end].trim_end().ends_with('\\'))) && end + 1 < code.len() && end - i < 60 {
            end += 1;
            balance += balance_of(code[end]) + code[end].matches('{').count() as i32 - code[end].matches('}').count() as i32;
        }
        let joined = code[i..=end].join(" ");
        let text = squeeze(&if lang == "py" { joined.replace('\\', " ") } else { joined });
        if let Some((kind, name, cond, inline)) = indent_header(lang, &text) {
            // `if x: return y` has its body on the same line
            let open_col = if inline { code[end].rfind(':').map_or(code[end].len(), |c| c + 1) } else { code[end].len() };
            blocks.push(Block { kind, head: i, open: end, open_col, close: end, close_col: code[end].len(), parent: stack.last().map(|s| s.0), depth: 0, header: text, name, cond });
            if !inline {
                stack.push((blocks.len() - 1, indent));
            }
        }
        last_code = end;
        i = end + 1;
    }
    while let Some((b, _)) = stack.pop() {
        blocks[b].close = last_code;
        blocks[b].close_col = code.get(last_code).map_or(0, |l| l.len());
    }
    blocks
}

/// (kind, name, condition, body on the same line) when the line opens a block.
fn indent_header(lang: &str, text: &str) -> Option<(Kind, String, String, bool)> {
    let t = text.trim();
    match lang {
        "py" => {
            let c = rx!(r"^(async\s+)?(def|class|if|elif|else|for|while|try|except|finally|with|match|case)\b(.*)$").captures(t)?;
            let (word, rest) = (c.get(2).map_or("", |m| m.as_str()), c.get(3).map_or("", |m| m.as_str()).trim());
            // the header ends at the `:` that is outside every bracket
            let colon = top_level_colon(rest)?;
            let (head, tail) = (rest[..colon].trim(), rest[colon + 1..].trim());
            let inline = !tail.is_empty();
            let name = || rx!(r"^([A-Za-z_]\w*)").captures(head).map_or(String::new(), |c| c[1].to_string());
            let kind = match word {
                "def" => return Some((Kind::Func, name(), String::new(), inline)),
                "class" => return Some((Kind::Class, name(), String::new(), inline)),
                "if" => Kind::If,
                "elif" => Kind::ElseIf,
                "else" => Kind::Else,
                "for" | "while" => Kind::Loop,
                "try" => Kind::Try,
                "except" => Kind::Catch,
                "finally" => Kind::Finally,
                "with" => Kind::Using,
                "match" => Kind::Switch,
                _ => Kind::Other,
            };
            Some((kind, String::new(), head.to_string(), inline))
        }
        "rb" => {
            if let Some(c) = rx!(r"^def\s+(?:self\.)?([\w?!=]+)").captures(t) {
                return Some((Kind::Func, c[1].to_string(), String::new(), rx!(r"\bend$").is_match(t) && t.contains(';')));
            }
            if let Some(c) = rx!(r"^(class|module)\s+([\w:]+)").captures(t) {
                return Some((if &c[1] == "class" { Kind::Class } else { Kind::Namespace }, c[2].to_string(), String::new(), false));
            }
            let c = rx!(r"^(if|unless|elsif|else|while|until|for|case|begin|rescue|ensure)\b(.*)$").captures(t);
            if let Some(c) = c {
                let rest = c.get(2).map_or("", |m| m.as_str()).trim();
                if rx!(r"\bend$").is_match(rest) {
                    return None;
                }
                let kind = match &c[1] {
                    "if" | "unless" => Kind::If,
                    "elsif" => Kind::ElseIf,
                    "else" => Kind::Else,
                    "while" | "until" | "for" => Kind::Loop,
                    "case" => Kind::Switch,
                    "begin" => Kind::Try,
                    "rescue" => Kind::Catch,
                    _ => Kind::Finally,
                };
                return Some((kind, String::new(), rest.trim_end_matches(" then").to_string(), false));
            }
            if rx!(r"\.(?:each|each_with_index|times|map|each_pair|each_key|each_value|upto|downto|step|each_slice|loop)\b.*\bdo(?:\s*\|[^|]*\|)?$").is_match(t) || rx!(r"^loop\s+do$").is_match(t) {
                return Some((Kind::Loop, String::new(), String::new(), false));
            }
            rx!(r"\bdo(?:\s*\|[^|]*\|)?$").is_match(t).then(|| (Kind::Lambda, String::new(), String::new(), false))
        }
        "lua" => {
            if let Some(c) = rx!(r"^(?:local\s+)?function\s+([\w.:]+)\s*\(").captures(t) {
                return Some((Kind::Func, c[1].to_string(), String::new(), rx!(r"\bend$").is_match(t)));
            }
            if let Some(c) = rx!(r"^(?:local\s+)?([\w.]+)\s*=\s*function\s*\(").captures(t) {
                return Some((Kind::Func, c[1].to_string(), String::new(), rx!(r"\bend$").is_match(t)));
            }
            let c = rx!(r"^(if|elseif|else|while|for|repeat)\b(.*)$").captures(t)?;
            let rest = c.get(2).map_or("", |m| m.as_str()).trim();
            if rx!(r"\bend$").is_match(rest) {
                return None;
            }
            let kind = match &c[1] {
                "if" => Kind::If,
                "elseif" => Kind::ElseIf,
                "else" => Kind::Else,
                _ => Kind::Loop,
            };
            Some((kind, String::new(), rest.trim_end_matches(" then").trim_end_matches(" do").to_string(), false))
        }
        "ex" => {
            if let Some(c) = rx!(r"^(?:def|defp|defmacro|defmacrop)\s+([\w?!]+)").captures(t) {
                return Some((Kind::Func, c[1].to_string(), String::new(), t.contains(", do:")));
            }
            if let Some(c) = rx!(r"^(?:defmodule|defprotocol|defimpl)\s+([\w.]+)").captures(t) {
                return Some((Kind::Namespace, c[1].to_string(), String::new(), false));
            }
            let c = rx!(r"^(if|unless|else|case|cond|with|for|try|rescue|catch|after|receive)\b(.*)$").captures(t)?;
            let rest = c.get(2).map_or("", |m| m.as_str()).trim();
            if rest.contains(", do:") {
                return None;
            }
            let kind = match &c[1] {
                "if" | "unless" => Kind::If,
                "else" => Kind::Else,
                "case" | "cond" | "receive" => Kind::Switch,
                "for" => Kind::Loop,
                "try" => Kind::Try,
                "rescue" | "catch" => Kind::Catch,
                "after" => Kind::Finally,
                _ => Kind::Using,
            };
            Some((kind, String::new(), rest.trim_end_matches(" do").to_string(), false))
        }
        _ => None,
    }
}

/// Position of the first `:` that is outside every bracket (and is not `::` or `:=`).
fn top_level_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    // a `lambda x: y` in the header has its own colon
    let mut lambdas = 0u32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'l' if depth == 0 && s[i..].starts_with("lambda") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) => lambdas += 1,
            b':' if depth == 0 => {
                if bytes.get(i + 1) == Some(&b'=') {
                    i += 1;
                } else if lambdas > 0 {
                    lambdas -= 1;
                } else {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::testing::{functions, shape, with_tree};
    use super::Kind::*;

    fn names(file: &str, text: &str) -> Vec<String> {
        functions(file, text).into_iter().map(|f| f.0).collect()
    }

    fn s(list: &[&str]) -> Vec<String> {
        list.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn csharp_blocks() {
        let code = r#"
namespace Shop.Orders
{
    [ApiController]
    public sealed class OrderService<T> : IOrderService
        where T : class
    {
        private readonly int _n = 3;
        public string Name { get; set; } = "x";
        public int Total { get { return _n; } private set { _total = value; } }

        public OrderService(IRepo repo, ILogger<OrderService<T>> log) : base(repo)
        {
            _repo = repo;
        }

        [HttpGet("{id}")]
        public async Task<IActionResult> Get(
            int id,
            CancellationToken ct = default)
        {
            if (id <= 0)
            {
                return BadRequest();
            }
            else if (id > 10 && _n > 2)
            {
                foreach (var x in items) { Use(x); }
            }
            else
            {
                lock (_gate) { _n++; }
            }
            var list = new List<int> { 1, 2 };
            var o = new Order(id) { Name = "a" };
            items.ForEach(x => { Use(x); });
            try { Run(); } catch (IOException ex) when (ex.HResult == 1) { Log(ex); } finally { Close(); }
            switch (id) { case 1: break; }
            using (var s = Open()) { s.Read(); }
            return Ok();
        }

        void IDisposable.Dispose() { }
        public static bool operator ==(Order a, Order b) { return true; }
    }
    public enum Kind { A, B }
    public record Point(int X, int Y) { }
    public interface IThing { void Run(); }
}
"#;
        let got = shape("src/Orders/OrderService.cs", code);
        let kinds: Vec<_> = got.iter().map(|(k, _)| *k).collect();
        assert_eq!(got[0], (Namespace, "Shop.Orders".into()));
        assert_eq!(got[1], (Class, "OrderService".into()));
        assert!(kinds.contains(&Lock) && kinds.contains(&Using) && kinds.contains(&Switch) && kinds.contains(&Try) && kinds.contains(&Catch) && kinds.contains(&Finally) && kinds.contains(&Lambda));
        assert_eq!(names("a.cs", code), s(&["get", "set", "OrderService", "Get", "Dispose", "operator"]));
        let f = functions("a.cs", code);
        let get = f.iter().find(|x| x.0 == "Get").unwrap();
        assert_eq!(get.1, s(&["id", "ct"]));
        assert_eq!(f.iter().find(|x| x.0 == "OrderService").unwrap().1, s(&["repo", "log"]));
        // conditions come without the keyword and the parentheses
        assert!(got.contains(&(If, "id <= 0".into())), "{got:?}");
        assert!(got.contains(&(ElseIf, "id > 10 && _n > 2".into())), "{got:?}");
        assert!(got.contains(&(Loop, "var x in items".into())), "{got:?}");
        // initializers and auto-properties are not functions
        assert_eq!(got.iter().filter(|(k, _)| *k == Func).count(), 6, "{got:?}");
        assert_eq!(got.iter().filter(|(k, _)| *k == Class).count(), 4, "{got:?}");
    }

    #[test]
    fn java_and_kotlin() {
        let java = r#"
package a.b;
public class Svc extends Base implements Runnable {
    private final Map<String, List<Integer>> m = new HashMap<>();
    static { init(); }
    public Svc(String name) { this.name = name; }
    @Override
    public synchronized <T extends Comparable<T>> List<T> sort(final List<T> in, int[] idx, String... rest) throws IOException, SQLException {
        synchronized (this) { n++; }
        for (int i = 0; i < 3; i++) { if (i == 1) { continue; } }
        Runnable r = new Runnable() { public void run() { go(); } };
        list.forEach(x -> { use(x); });
        try (var in2 = open()) { read(in2); } catch (IOException | RuntimeException e) { log(e); }
        do { step(); } while (more());
        return in;
    }
    interface Inner { void f(); }
    enum Color { RED, GREEN }
}
"#;
        assert_eq!(names("Svc.java", java), s(&["Svc", "sort", "run"]));
        let f = functions("Svc.java", java);
        assert_eq!(f[1].1, s(&["in", "idx", "rest"]));
        let got = shape("Svc.java", java);
        assert!(got.contains(&(Lock, "this".into())) && got.iter().any(|(k, _)| *k == Lambda) && got.iter().filter(|(k, _)| *k == Loop).count() == 2, "{got:?}");
        assert_eq!(got.iter().filter(|(k, _)| *k == Class).count(), 3, "{got:?}");

        let kt = r#"
package a
data class User(val id: Int, val name: String)
class Repo(private val db: Db) : Base(db), Closeable {
    companion object { const val X = 1 }
    fun find(id: Int, name: String = "x"): User? {
        if (id < 0) { return null }
        when (id) { 1 -> { one() } else -> { other() } }
        items.forEach { use(it) }
        for (i in 0..3) { step(i) }
        return db.get(id)
    }
    private suspend fun <T> List<T>.second(): T { return this[1] }
    override fun close() {}
}
fun String.shout() = uppercase()
"#;
        assert_eq!(names("Repo.kt", kt), s(&["find", "second", "close"]));
        assert_eq!(functions("Repo.kt", kt)[0].1, s(&["id", "name"]));
        let got = shape("Repo.kt", kt);
        assert!(got.iter().any(|(k, _)| *k == Switch) && got.iter().any(|(k, _)| *k == Loop), "{got:?}");
    }

    #[test]
    fn javascript_and_typescript() {
        let ts = r#"
import { a } from './a';
export class Cart extends Base<Item> implements OnInit {
  private items: Item[] = [];
  constructor(private readonly http: HttpClient, @Inject(TOKEN) private cfg: Config) { super(); }
  async load(id: string, opts?: { deep: boolean }): Promise<Item[]> {
    if (!id) { return []; }
    for (const x of this.items) { if (x.ok) { continue; } }
    const map = { a: 1, b: { c: 2 } };
    this.items.forEach((x) => { use(x); });
    return this.items.filter(function (x) { return x.ok; });
  }
  get total(): number { return 1; }
  static of<T>(v: T): Box<T> { return new Box(v); }
  handler = async (e: Event) => { stop(e); };
}
export function helper(a, b = 2, ...rest) { return a; }
export const sum = (a: number, b: number): number => { return a + b; };
const one = x => { return x; };
export default async function* gen() { yield 1; }
if (cond) { run(); } else { stop(); }
switch (v) { case 1: { go(); break; } default: { no(); } }
describe('cart', () => { it('adds', async () => { expect(1).toBe(1); }); });
"#;
        assert_eq!(names("cart.ts", ts), s(&["constructor", "load", "total", "of", "handler", "helper", "sum", "one", "gen"]));
        let f = functions("cart.ts", ts);
        assert_eq!(f[0].1, s(&["http", "cfg"]));
        assert_eq!(f[1].1, s(&["id", "opts"]));
        assert_eq!(f[5].1, s(&["a", "b", "rest"]));
        assert_eq!(f[6].1, s(&["a", "b"]));
        assert_eq!(f[7].1, s(&["x"]));
        let got = shape("cart.ts", ts);
        assert_eq!(got.iter().filter(|(k, _)| *k == Lambda).count(), 4, "{got:?}");
        assert!(got.contains(&(If, "cond".into())) && got.contains(&(Else, String::new())) && got.contains(&(Switch, "v".into())), "{got:?}");
        // object literals are not functions, and a call is not a declaration
        assert_eq!(got.iter().filter(|(k, _)| *k == Class).count(), 1);
    }

    #[test]
    fn statements_without_semicolons_do_not_leak_into_the_next_header() {
        let go = r#"
package main

import (
	"fmt"
)

type Server struct {
	addr string
}

func (s *Server) Handle(w http.ResponseWriter, r *http.Request) error {
	x := compute()
	if x > 0 {
		fmt.Println(x)
	} else if y := other(); y != nil {
		return y
	}
	for i := 0; i < 3; i++ {
		step(i)
	}
	for {
		break
	}
	switch x {
	case 1:
		one()
	}
	go func() {
		work()
	}()
	defer func() { done() }()
	return nil
}

func add(a, b int, names ...string) (int, error) { return a + b, nil }
func Map[T any](xs []T, f func(T) T) []T { return xs }
"#;
        assert_eq!(names("main.go", go), s(&["Handle", "add", "Map"]));
        let f = functions("main.go", go);
        assert_eq!(f[0].1, s(&["w", "r"]));
        assert_eq!(f[1].1, s(&["a", "b", "names"]));
        let got = shape("main.go", go);
        assert!(got.contains(&(If, "x > 0".into())), "{got:?}");
        assert!(got.contains(&(ElseIf, "y := other(); y != nil".into())), "{got:?}");
        assert_eq!(got.iter().filter(|(k, _)| *k == Loop).count(), 2, "{got:?}");
        assert_eq!(got.iter().filter(|(k, _)| *k == Lambda).count(), 2, "{got:?}");
        assert!(got.contains(&(Class, "Server".into())) || got.iter().any(|(k, n)| *k == Other && n.is_empty()), "{got:?}");

        let swift = r#"
struct Point { var x: Int }
final class Store: NSObject {
    init(name: String) { self.name = name }
    func load(from url: URL, _ retry: Int = 3) async throws -> [Item] {
        guard let d = data else { return [] }
        if d.isEmpty { return [] }
        for item in d { use(item) }
        items.forEach { use($0) }
        switch retry { case 1: one() default: other() }
        return []
    }
}
"#;
        assert_eq!(names("Store.swift", swift), s(&["init", "load"]));
        assert_eq!(functions("Store.swift", swift)[1].1, s(&["url", "retry"]));
    }

    #[test]
    fn rust_php_and_c() {
        let rs = r#"
use std::fmt;
pub struct P { x: i32 }
impl<T: Clone> fmt::Display for Wrapper<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            Kind::A => { write!(f, "a") }
            Kind::B if self.n > 1 => write!(f, "b"),
            _ => Ok(()),
        }
    }
}
pub(crate) async fn run<'a, T>(items: &'a [T], mut n: usize) -> Result<(), Error> where T: Send {
    'outer: loop { if n == 0 { break 'outer; } n -= 1; }
    while let Some(x) = it.next() { use_it(x); }
    let v: Vec<_> = items.iter().map(|x| { x.clone() }).collect();
    if let Some(y) = opt { go(y); } else { stop(); }
    unsafe { raw(); }
    Ok(())
}
#[cfg(test)]
mod tests { #[test] fn works() { assert!(true); } }
"#;
        assert_eq!(names("lib.rs", rs), s(&["fmt", "run", "works"]));
        assert_eq!(functions("lib.rs", rs)[1].1, s(&["items", "n"]));
        let got = shape("lib.rs", rs);
        assert!(got.contains(&(Class, "Wrapper".into())) && got.contains(&(Namespace, "tests".into())) && got.iter().any(|(k, _)| *k == Switch), "{got:?}");
        assert_eq!(got.iter().filter(|(k, _)| *k == Loop).count(), 2, "{got:?}");

        let php = r#"<?php
namespace App;
class Repo extends Base implements Countable {
    public function __construct(private PDO $db, ?string $name = null) {}
    public static function find(int $id, array &$out, ...$rest): ?User {
        if ($id < 0) { return null; } elseif ($id == 0) { return null; }
        foreach ($out as $k => $v) { use_it($v); }
        $f = function ($x) use ($id) { return $x; };
        return null;
    }
}
function helper($a) { return $a; }
"#;
        assert_eq!(names("Repo.php", php), s(&["__construct", "find", "helper"]));
        assert_eq!(functions("Repo.php", php)[1].1, s(&["id", "out", "rest"]));

        let c = r#"
#include <stdio.h>
struct point { int x; };
static const int table[] = { 1, 2, 3 };
typedef enum { A, B } kind_t;
static int
add(int a, const char *name, int values[])
{
    if (a > 0) { return a; }
    while (a < 10) { a++; }
    do { a--; } while (a > 0);
    return 0;
}
void Foo::bar(const std::string& s) const noexcept { run(s); }
Foo::Foo(int a) : a_(a), b_(0) { }
int main(void) { return add(1, "x", 0); }
"#;
        assert_eq!(names("a.cpp", c), s(&["add", "bar", "Foo", "main"]));
        let f = functions("a.cpp", c);
        assert_eq!(f[0].1, s(&["a", "name", "values"]));
        assert_eq!(f[1].1, s(&["s"]));
        assert_eq!(f[2].1, s(&["a"]));
        assert!(f[3].1.is_empty());
    }

    #[test]
    fn python_and_ruby_by_indentation() {
        let py = r#"
import os

class Repo(Base):
    """Doc."""
    limit = 10

    def __init__(self, db, *, name="x", **kw):
        self.db = db

    async def find(self, user_id: int,
                   deep: bool = False) -> "User":
        if user_id < 0:
            return None
        elif user_id == 0 and deep:
            for x in self.items:
                if x: continue
        else:
            with open("f") as f:
                data = f.read()
        try:
            run()
        except (IOError, ValueError) as e:
            log(e)
        finally:
            close()
        f = lambda a: a + 1
        return {"a": 1}

def helper(a, b=2): return a

while True:
    break
"#;
        assert_eq!(names("repo.py", py), s(&["__init__", "find", "helper"]));
        let f = functions("repo.py", py);
        assert_eq!(f[0].1, s(&["self", "db", "name", "kw"]));
        assert_eq!(f[1].1, s(&["self", "user_id", "deep"]));
        assert_eq!((f[1].2, f[1].3), (11, 28));
        let got = shape("repo.py", py);
        assert!(got.contains(&(Class, "Repo".into())) && got.contains(&(If, "user_id < 0".into())) && got.contains(&(ElseIf, "user_id == 0 and deep".into())), "{got:?}");
        assert!(got.contains(&(Using, "open(\"    \") as f".into())) || got.iter().any(|(k, _)| *k == Using), "{got:?}");
        assert_eq!(got.iter().filter(|(k, _)| *k == Loop).count(), 2, "{got:?}");
        with_tree("repo.py", py, |t| {
            let find = t.funcs.iter().find(|f| f.name == "find").unwrap();
            assert!(t.blocks[find.block].depth == 1 && find.class.is_some());
            // the loop is inside the elif, which is inside the function
            let lp = t.blocks.iter().position(|b| b.kind == Loop).unwrap();
            assert!(t.in_loop(t.children[lp][0]));
            assert_eq!(t.func_of(lp), Some(find.block));
        });

        let rb = r#"
module Shop
  class Cart < Base
    def initialize(items, tax: 0.1)
      @items = items
    end

    def total(extra = 0)
      return 0 if @items.empty?
      if extra > 0
        extra += 1
      elsif extra < 0
        extra = 0
      end
      @items.each do |i|
        use(i)
      end
      while extra > 0
        extra -= 1
      end
      extra
    end
  end
end
"#;
        assert_eq!(names("cart.rb", rb), s(&["initialize", "total"]));
        assert_eq!(functions("cart.rb", rb)[1].1, s(&["extra"]));
        let got = shape("cart.rb", rb);
        assert!(got.contains(&(If, "extra > 0".into())) && got.iter().filter(|(k, _)| *k == Loop).count() == 2, "{got:?}");
    }

    #[test]
    fn bodies_and_empty_blocks() {
        let code = "class A {\n  void f() { }\n  void g() {\n    // nothing yet\n  }\n  void h() { run(); }\n  int k() {\n    int a = 1;\n    return a;\n  }\n}\n";
        with_tree("A.java", code, |t| {
            let by = |n: &str| t.funcs.iter().find(|f| f.name == n).unwrap().block;
            assert!(t.is_empty(by("f")) && !t.has_comment(by("f")));
            assert!(t.is_empty(by("g")) && t.has_comment(by("g")));
            assert!(!t.is_empty(by("h")));
            assert_eq!(t.body_text(by("h")).trim(), "run();");
            let lines: Vec<&str> = t.body_code(by("k")).map(|(_, l)| l.trim()).filter(|l| !l.is_empty()).collect();
            assert_eq!(lines, ["int a = 1;", "return a;"]);
            assert_eq!(t.block_at(7), Some(by("k")));
        });
    }

    #[test]
    fn odd_input_does_not_panic() {
        for text in ["}}}}", "{{{{", "if (", ") {", "\u{feff}fn é() { }", "def :\n  x", "class\n{\n", "a => {\n", "x ? {} : {}", "#if X\nvoid f() {\n#else\nvoid g() {\n#endif\n}\n"] {
            for file in ["a.cs", "a.js", "a.py", "a.go", "a.rs", "a.rb", "a.c", "a.kt", "a.php", "a.lua", "a.ex"] {
                let _ = shape(file, text);
                let _ = functions(file, text);
            }
        }
    }
}
