//! Follows request data inside a file: from where it enters (the request object of a web
//! framework, a parameter the framework fills) through local variables to where it is used.
//!
//! The places where request data must not arrive are the rules written with `{{SRC}}`: each
//! of their expressions says "this call, with request data in it". Here the same expressions
//! are tried again on a copy of the line in which every variable that holds request data is
//! spelled as request data, so that
//!
//! ```text
//! const id = req.query.id;
//! res.redirect(id);
//! ```
//!
//! is found the way `res.redirect(req.query.id)` is. A function of the same file that is
//! called with request data is looked at once more, with that parameter as request data.
//!
//! What it does not do: follow data across files, through the fields of an object, through
//! collections, or through more than one call. A check on the value (`validate(id)`,
//! `/^\d+$/.test(id)`, a conversion to a number, an escape) ends the trail.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::analyze::{self, Ctx, Hit};
use crate::i18n::t;
use crate::lang;
use crate::rules::{self, Pattern, Rule, View};
use crate::structure::{Func, Kind, Tree};

/// An expression compiled once, where it is used.
macro_rules! rx {
    ($pattern:expr) => {{
        static CELL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        CELL.get_or_init(|| $crate::structure::compile($pattern))
    }};
}

/// Longer lines are generated code.
const MAX_LINE: usize = 2000;
/// Calls with request data that are followed in one file.
const MAX_CALLS: usize = 200;

/// A function is filled by a web framework: what is written above it says so.
const ROUTE: &str = r#"\[Http(?:Get|Post|Put|Delete|Patch)\b|\[Route\(|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@(?:GET|POST|PUT|DELETE|PATCH)\b|@[\w.]+\.(?:route|get|post|put|delete|patch|api_route)\(\s*(?:[rf]?["']/|["']["']|\))|@(?:Get|Post|Put|Delete|Patch|All)\(|@api_view\b"#;
/// A parameter is filled with request data: what is written before it says so.
const PARAM: &str = r"\[From(?:Query|Body|Route|Form|Header)\b|@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam|HeaderParam|MatrixVariable|RequestPart|ModelAttribute)\b|@(?:Query|Body|Param|Headers|UploadedFile)\(";
/// A parameter the framework fills with something that is not request data.
const NOT_DATA: &str = r"\[FromServices\]|\bDepends\(|@(?:Autowired|Inject|Context|AuthenticationPrincipal|Req|Res|Request|Response)\b|\b(?:CancellationToken|HttpContext|HttpRequest|HttpResponse|HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|Request|Response|Session|HttpSession|Principal|ClaimsPrincipal|Authentication|Model|ModelMap|BindingResult|Errors|Locale|BackgroundTasks|Pageable|\w+(?:Service|Repository|Context|Manager|Client|Logger|Options|Factory|Mediator|Handler|Provider|Mapper|Validator))\b";
/// A type that cannot carry an attack: a number, a date, an identifier with a fixed shape.
const FIXED_SHAPE: &str = r"(?:^|[\s:(\]])(?:int|long|short|byte|double|float|decimal|bool|boolean|Guid|UUID|Integer|Long|Double|Float|Boolean|Short|BigDecimal|BigInteger|DateTime|DateOnly|DateTimeOffset|LocalDate|LocalDateTime|Instant|number|uint|ulong|u?int(?:8|16|32|64)|float(?:32|64)|datetime|date|Decimal)\b";
/// Names a framework gives to what is not request data.
const NOT_DATA_NAMES: [&str; 21] = ["self", "cls", "this", "request", "req", "res", "response", "resp", "db", "session", "ctx", "context", "ct", "cancellationToken", "logger", "user", "current_user", "w", "r", "c", "env"];

/// The value was converted, escaped or compared: what is assigned is no longer request data.
const CLEANED: &str = r"(?i)\b(?:parse(?:int|float|bool)|number|int|float|bool|boolean|intval|floatval|boolval|atoi|uuid|guid)\s*\(|\b(?:int32|int64|int|long|guid|integer|double|uuid|convert|strconv|decimal|datetime)\.(?:try)?(?:parse\w*|valueof|fromstring|to(?:int|u?int\d+|double|decimal|boolean|datetime)|atoi)\s*\(|\.to_[if]\b|escape|sanitiz|purify|encodeuri|quote|basename|getfilename|filepath\.base|secure_filename|htmlspecialchars|htmlentities|strip_tags|filter_var|filter_input|bleach|validat|whitelist|allowlist|\.(?:length|size|count|len)\b|\blen\(|[=!]==?|\bis\s+(?:not\s+)?none\b|\binstanceof\b";
/// The value is checked on this line: from here on it is taken as safe.
const GUARD: &str = r"(?i)\b(?:is_?valid\w*|validat\w*|sanitiz\w*|assert\w*|ensure\w*|verif(?:y|ied)\w*|whitelist\w*|allowlist\w*|allowed\w*|is_?safe\w*|isnan|isfinite|isinteger|isinstance|is_numeric|is_int|ctype_\w+|preg_match|filter_var|typeof)\b|\.(?:test|match|matches|fullmatch|includes|contains|containskey|has|hasownproperty|indexof|ismatch|isdigit|isalnum|isnumeric|isalpha|isdecimal|tryparse)\(|^\s*(?:if|elif|assert|unless|while)\b.*\b(?:not\s+)?in\s";
/// Calls that hand back what they receive, in another shape: the result is still request data.
const PASSES: [&str; 48] = [
    "string", "str", "tostring", "to_s", "to_string", "trim", "strip", "lower", "upper", "tolowercase", "touppercase", "format", "sprintf", "concat", "join", "replace", "replaceall", "slice", "substring", "substr",
    "decode", "decodeuricomponent", "unescape", "urldecode", "base64_decode", "atob", "parse", "loads", "get", "getordefault", "getorelse", "orelse", "unwrap", "expect", "clone", "into", "as_str", "to_owned", "text", "value", "valueof", "resolve",
    "normalize", "combine", "url", "uri", "file", "path",
];

/// The expression converts, escapes or compares the value. `unescape` does the opposite.
fn cleaned(text: &str) -> bool {
    rx!(CLEANED).find_iter(text).any(|m| !(m.as_str().eq_ignore_ascii_case("escape") && text[..m.start()].to_ascii_lowercase().ends_with("un")))
}

/// A place where request data must not arrive: one expression of a rule written with `{{SRC}}`.
struct Sink {
    rule: &'static Rule,
    pat: &'static Pattern,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum How {
    /// Read from the request in this function.
    Source,
    /// A parameter the framework fills.
    Param,
    /// A parameter that received request data in a call of this file.
    Call,
}

/// A variable that holds request data.
#[derive(Clone, Debug)]
struct Var {
    name: String,
    /// Line where the request data came in (index).
    origin: usize,
    how: How,
    /// It is read as request data from this position on: (line, column).
    since: (usize, usize),
}

/// A function of the file called with request data in one argument.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Call {
    callee: usize,
    arg: usize,
    line: usize,
}

/// What a walk through the lines of a function needs to follow the calls it makes.
struct Calls<'a> {
    named: &'a HashMap<&'a str, usize>,
    own: Option<usize>,
    found: &'a mut Vec<Call>,
}

fn sinks(ctx: &Ctx) -> Vec<Sink> {
    let ext = analyze::ext_of(ctx.file);
    let mut out = Vec::new();
    for rule in rules::compiled() {
        for pat in &rule.patterns {
            if !pat.source.contains("{{SRC}}") || pat.multi {
                continue;
            }
            if !lang::covers(pat.langs, ctx.lang) || pat.except.contains(&ctx.lang.id) || !(pat.ext.is_empty() || pat.ext.contains(&ext.as_str())) {
                continue;
            }
            if pat.file_ok(ctx.text) {
                out.push(Sink { rule, pat });
            }
        }
    }
    out
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// A whole name at `at`, not a piece of a longer one.
fn bounded(text: &str, at: usize, len: usize) -> bool {
    let b = text.as_bytes();
    let before = at == 0 || !is_ident(b[at - 1]) || b[at] == b'$';
    before && b.get(at + len).is_none_or(|c| !is_ident(*c))
}

/// The name at `at` is a variable being read: not a field (`x.id`), not a key (`id: 1`),
/// not the left side of an assignment.
fn is_read(code: &str, at: usize, len: usize, lang: &str) -> bool {
    if !bounded(code, at, len) {
        return false;
    }
    let before = code[..at].trim_end();
    // `.` joins text in PHP and Perl, where a variable starts with `$`
    let field = before.ends_with('.') && !before.ends_with("...") && !code[at..].starts_with('$');
    if field || before.ends_with("->") || before.ends_with("::") {
        return false;
    }
    let after = code[at + len..].trim_start();
    if let Some(rest) = after.strip_prefix('=') {
        // `id = ...` writes; `id == x` and `id => x` read
        if !rest.starts_with('=') && !rest.starts_with('>') && !rest.starts_with('~') {
            return false;
        }
    }
    if after.starts_with(':') && !after.starts_with("::") && !matches!(lang, "py" | "rb" | "go") {
        // `{ id: 1 }` is a key; `ok ? id : other` reads
        return before.contains('?');
    }
    true
}

/// The parts of a line, inside a string, that the language fills with the value of
/// variables: `${id}`, `#{id}`, `{id}` in an f-string, `$id`.
fn interpolations(raw: &str, code: &str, lang: &str) -> Vec<Range<usize>> {
    let (r, c) = (raw.as_bytes(), code.as_bytes());
    // blanked in the code view: it is inside a string
    let in_string = |at: usize| r[at] != c[at];
    let mut out = Vec::new();
    for m in rx!(r"[$#]\{[^{}]*\}").find_iter(raw) {
        if in_string(m.start()) {
            out.push(m.start() + 2..m.end() - 1);
        }
    }
    if rx!(r#"(?:\b[fF][rR]?|\b[rR][fF]|\$@?|@\$)["']"#).is_match(raw) {
        for m in rx!(r"\{[^{}]*\}").find_iter(raw) {
            if in_string(m.start()) && !(m.start() > 0 && matches!(r[m.start() - 1], b'$' | b'#')) {
                out.push(m.start() + 1..m.end() - 1);
            }
        }
    }
    if matches!(lang, "kt" | "groovy" | "dart" | "scala" | "sh" | "php" | "pl") {
        for m in rx!(r"\$[A-Za-z_]\w*").find_iter(raw) {
            if in_string(m.start()) {
                out.push(m.start()..m.end());
            }
        }
    }
    out
}

/// Where a variable is read in a line. The second list is the places inside strings.
fn reads(code: &str, raw: &str, name: &str, lang: &str, from: usize, in_code: &mut Vec<Range<usize>>, in_text: &mut Vec<Range<usize>>) {
    for (at, _) in code.match_indices(name) {
        if at >= from && is_read(code, at, name.len(), lang) {
            in_code.push(at..at + name.len());
        }
    }
    // a `$name` in a string is the variable `name` where names are written without the `$`
    let bare = name.strip_prefix('$').unwrap_or(name);
    for span in interpolations(raw, code, lang) {
        let text = &raw[span.clone()];
        for (at, _) in text.match_indices(bare) {
            let start = span.start + at;
            let b = raw.as_bytes();
            let alone = (start == 0 || !(b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_' || b[start - 1] == b'.')) && b.get(start + bare.len()).is_none_or(|c| !is_ident(*c));
            if start >= from && alone {
                let start = if start > 0 && raw.as_bytes()[start - 1] == b'$' && name.starts_with('$') { start - 1 } else { start };
                in_text.push(start..span.start + at + bare.len());
            }
        }
    }
}

/// The variable written as request data.
fn spelled(name: &str) -> String {
    match name.strip_prefix('$') {
        Some(bare) => format!("$_GET['{bare}']"),
        None => format!("req.body.{name}"),
    }
}

/// The line with each of `spots` written as request data.
fn rewrite(line: &str, spots: &[(Range<usize>, &str)]) -> String {
    let mut out = String::with_capacity(line.len() + spots.len() * 12);
    let mut at = 0;
    for (r, name) in spots {
        if r.start < at || !line.is_char_boundary(r.start) || !line.is_char_boundary(r.end) {
            continue;
        }
        out.push_str(&line[at..r.start]);
        out.push_str(&spelled(name));
        at = r.end;
    }
    out.push_str(&line[at..]);
    out
}

/// The `)` that closes the `(` at `open`, in the same line.
fn closing(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, b) in code.bytes().enumerate().skip(open) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return (b == b')').then_some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The arguments between two parentheses, split at the commas that are not inside another group.
fn arguments(code: &str, inner: Range<usize>) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, inner.start);
    for (i, b) in code.bytes().enumerate().take(inner.end).skip(inner.start) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                out.push(start..i);
                start = i + 1;
            }
            _ => {}
        }
    }
    if !code[start..inner.end].trim().is_empty() || !out.is_empty() {
        out.push(start..inner.end);
    }
    out
}

/// The parts of an expression whose value ends up in its result: the arguments of a call
/// are left out, unless the call hands back what it receives (`String(x)`, `x.trim()`).
fn kept(code: &str, from: usize) -> Vec<Range<usize>> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut i) = (from, from);
    while i < b.len() {
        if b[i] == b'(' {
            let head = code[..i].trim_end();
            let name_at = head.bytes().rposition(|c| !is_ident(c)).map_or(0, |p| p + 1);
            let name = head[name_at..].to_ascii_lowercase();
            if !name.is_empty() && !PASSES.contains(&name.as_str()) {
                out.push(start..i + 1);
                // a call that goes on in the next line: the rest of this one is its arguments
                let Some(close) = closing(code, i) else { return out };
                start = close;
                i = close;
            }
        }
        i += 1;
    }
    if start < b.len() {
        out.push(start..b.len());
    }
    out
}

/// An assignment in a line of code: (end of the left side, start of the right side, it adds to what was there).
fn assignment(code: &str) -> Option<(usize, usize, bool)> {
    let b = code.as_bytes();
    let mut depth = 0i32;
    for (i, c) in b.iter().enumerate() {
        match c {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth <= 0 => {
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                let prev = if i > 0 { b[i - 1] } else { b' ' };
                if matches!(next, b'=' | b'>' | b'~') || matches!(prev, b'=' | b'!' | b'<' | b'>') {
                    // a comparison or an arrow: what comes after is not an assignment either
                    if next == b'>' || prev == b'=' && next != b'=' {
                        return None;
                    }
                    continue;
                }
                let mut lhs_end = i;
                while lhs_end > 0 && matches!(b[lhs_end - 1], b'+' | b'-' | b'*' | b'/' | b'%' | b'|' | b'&' | b'^' | b'.' | b'?') {
                    lhs_end -= 1;
                }
                let adds = lhs_end < i;
                // `:=` assigns
                if lhs_end > 0 && b[lhs_end - 1] == b':' {
                    lhs_end -= 1;
                }
                return Some((lhs_end, i + 1, adds));
            }
            _ => {}
        }
    }
    None
}

/// The local variables the left side of an assignment writes to. A field (`this.id`) or an
/// item (`ids[0]`) is not followed.
fn targets(lhs: &str, lang: &str) -> Vec<String> {
    let lhs = lhs.trim();
    if lhs.starts_with('<') {
        return Vec::new(); // an attribute of a JSX element
    }
    // `Map<String, List<String>> byName`: the commas of a type are not a list of names
    let lhs = rx!(r"<[^<>]*>").replace_all(lhs, "");
    let lhs = rx!(r"<[^<>]*>").replace_all(&lhs, "");
    let lhs = lhs.trim();
    let name_ok = |n: &str| !n.is_empty() && n.bytes().all(is_ident) && !n.as_bytes()[0].is_ascii_digit();
    // `const { a, b: c, ...rest } = `
    if lhs.ends_with('}') {
        let Some(open) = lhs.rfind('{') else { return Vec::new() };
        if !rx!(r"^(?:(?:export\s+)?(?:const|let|var)\s+)?\(?\s*$").is_match(&lhs[..open]) {
            return Vec::new();
        }
        return lhs[open + 1..lhs.len() - 1]
            .split(',')
            .map(|p| p.split('=').next().unwrap_or("").trim().trim_start_matches("..."))
            .map(|p| p.rsplit(':').next().unwrap_or("").trim())
            .filter(|p| name_ok(p))
            .map(str::to_string)
            .collect();
    }
    // `value, err := ` in Go: the first one holds the value
    let lhs = if lang == "go" { lhs.split(',').next().unwrap_or("").trim() } else { lhs };
    if lhs.contains(',') {
        return Vec::new();
    }
    // `name: Type`
    let untyped = match lhs.find(':') {
        Some(i) if !lhs[i..].starts_with("::") && !lhs[..i].ends_with(':') => lhs[..i].trim_end(),
        _ => lhs,
    };
    let Some(m) = rx!(r"\$?[A-Za-z_][\w]*$").find(untyped) else { return Vec::new() };
    let before = untyped[..m.start()].trim_end();
    if before.ends_with('.') || before.ends_with("->") || before.ends_with("::") || before.ends_with(']') || before.ends_with(')') {
        return Vec::new();
    }
    vec![m.as_str().to_string()]
}

/// The loop variable and what it goes through: `for (const x of list)`, `for x in list:`,
/// `foreach (var x in list)`, `for _, x := range list`, `foreach ($list as $x)`.
fn loop_over(code: &str) -> Option<(String, Range<usize>)> {
    if let Some(c) = rx!(r"\bforeach\s*\((.+?)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)").captures(code) {
        return Some((c[2].to_string(), c.get(1)?.range()));
    }
    if let Some(c) = rx!(r"\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:=\s*range\s+(.+)$").captures(code) {
        return Some((c[1].to_string(), c.get(2)?.range()));
    }
    let c = rx!(r"\bfor(?:each)?\b\s*\(?\s*(?:(?:const|let|var|final|auto|val)\s+)?(?:[\w<>\[\]?.]+\s+)?(\$?[A-Za-z_]\w*)\s*(?:\bof\b|\bin\b|:)\s*(.+)$").captures(code)?;
    Some((c[1].to_string(), c.get(2)?.range()))
}

/// The parameters of a function that a web framework fills with request data.
fn handler_params(tree: &Tree, f: &Func) -> Vec<String> {
    let ctx = tree.ctx;
    let last = f.body.min(f.start + 12).min(ctx.lines.len().saturating_sub(1));
    let header: String = (f.start..=last).map(|i| tree.code(i)).collect::<Vec<_>>().join(" ");
    // what is written right above the function: attributes, annotations, decorators
    let mut above = String::new();
    let mut i = f.start;
    for _ in 0..8 {
        if i == 0 {
            break;
        }
        i -= 1;
        let line = tree.code(i).trim();
        if line.is_empty() {
            if ctx.lines[i].trim().is_empty() {
                break;
            }
            continue; // a comment
        }
        if !(line.starts_with('@') || line.starts_with('[') || line.starts_with("#[")) {
            break;
        }
        above.push_str(ctx.lines[i]);
        above.push(' ');
    }
    let route = rx!(ROUTE).is_match(&above) || rx!(ROUTE).is_match(&header[..header.find(&f.name).unwrap_or(0)]);
    if !route && !rx!(PARAM).is_match(&header) {
        return Vec::new();
    }
    let Some(open) = header.find(&f.name).and_then(|at| header[at..].find('(').map(|p| at + p)) else { return Vec::new() };
    let Some(close) = closing(&header, open) else { return Vec::new() };
    let pieces: Vec<&str> = arguments(&header, open + 1..close).into_iter().map(|r| header[r].trim()).filter(|p| !p.is_empty() && *p != "*" && *p != "/").collect();
    if pieces.len() != f.params.len() {
        return Vec::new(); // the header was not understood: nothing is assumed
    }
    let mut out = Vec::new();
    for (piece, name) in pieces.iter().zip(&f.params) {
        let marked = rx!(PARAM).is_match(piece);
        if !(marked || route) || rx!(FIXED_SHAPE).is_match(piece) {
            continue;
        }
        if !marked && (rx!(NOT_DATA).is_match(piece) || NOT_DATA_NAMES.contains(&name.as_str())) {
            continue;
        }
        out.push(if ctx.lang.id == "php" { format!("${name}") } else { name.clone() });
    }
    out
}

fn detail(v: &Var) -> String {
    match v.how {
        How::Source => t!("detail.flow", name = v.name.as_str(), line = v.origin + 1),
        How::Param => t!("detail.flow_param", name = v.name.as_str()),
        How::Call => t!("detail.flow_call", name = v.name.as_str(), line = v.origin + 1),
    }
}

/// Goes through the lines of one function in order, with the variables that hold request data.
fn walk(tree: &Tree, sinks: &[Sink], lines: &[usize], mut vars: Vec<Var>, mut calls: Option<Calls>, seen: &mut HashSet<(usize, usize)>, hits: &mut Vec<Hit>) {
    let ctx = tree.ctx;
    let lang = ctx.lang.id;
    let src = rules::request_data();
    // what the project says about its own request data, in `[flow]` of molosk.toml
    let own = &ctx.profile.flow;
    let from_project = |text: &str| own.sources.as_ref().is_some_and(|s| s.is_match(text));
    for &i in lines {
        let (code, raw) = (tree.code(i), ctx.lines[i]);
        if code.trim().is_empty() || raw.len() > MAX_LINE || raw.len() != code.len() {
            continue;
        }
        let direct = src.is_match(code) || from_project(code);
        if vars.is_empty() && !direct {
            continue;
        }
        // ----- where the variables are read in this line -----
        let mut in_code: Vec<(Range<usize>, usize)> = Vec::new();
        let mut in_text: Vec<(Range<usize>, usize)> = Vec::new();
        for (vi, v) in vars.iter().enumerate() {
            if i < v.since.0 {
                continue;
            }
            let from = if i == v.since.0 { v.since.1 } else { 0 };
            let (mut a, mut b) = (Vec::new(), Vec::new());
            reads(code, raw, &v.name, lang, from, &mut a, &mut b);
            in_code.extend(a.into_iter().map(|r| (r, vi)));
            in_text.extend(b.into_iter().map(|r| (r, vi)));
        }
        in_code.sort_by_key(|(r, _)| r.start);
        in_text.retain(|(r, _)| !in_code.iter().any(|(c, _)| c.start < r.end && r.start < c.end));

        // ----- what a sanitizer of the project wraps is clean -----
        let mut wrapped: Vec<Range<usize>> = Vec::new();
        if let Some(clean) = &own.sanitizers {
            for m in clean.find_iter(code) {
                let open = m.end() - 1;
                wrapped.push(open..closing(code, open).unwrap_or(code.len()));
            }
        }
        let in_wrapped = |r: &Range<usize>| wrapped.iter().any(|w| r.start > w.start && r.end <= w.end);
        let mut cleaned_here: Vec<usize> = in_code.iter().filter(|(r, _)| in_wrapped(r)).map(|(_, vi)| *vi).collect();
        in_code.retain(|(r, _)| !in_wrapped(r));
        in_text.retain(|(r, _)| !in_wrapped(r));

        // ----- request data of the project read in this line, outside any variable -----
        let mut own_spots: Vec<Range<usize>> = Vec::new();
        if let Some(sources) = &own.sources {
            for m in sources.find_iter(code).filter(|m| !m.is_empty()) {
                // a call is taken whole, with its arguments
                let end = if code.as_bytes()[m.end() - 1] == b'(' { closing(code, m.end() - 1).map_or(m.end(), |c| c + 1) } else { m.end() };
                let r = m.start()..end;
                let overlaps = |o: &Range<usize>| o.start < r.end && r.start < o.end;
                if !in_wrapped(&r) && !in_code.iter().any(|(c, _)| overlaps(c)) && !own_spots.iter().any(overlaps) {
                    own_spots.push(r);
                }
            }
            in_text.retain(|(r, _)| !own_spots.iter().any(|o| o.start < r.end && r.start < o.end));
        }

        // ----- request data that arrives where it must not -----
        if !in_code.is_empty() || !in_text.is_empty() || !own_spots.is_empty() {
            let mut code_spots: Vec<(Range<usize>, &str)> = in_code.iter().map(|(r, vi)| (r.clone(), vars[*vi].name.as_str())).collect();
            code_spots.extend(own_spots.iter().map(|r| (r.clone(), "input")));
            code_spots.sort_by_key(|(r, _)| r.start);
            let mut raw_spots: Vec<(Range<usize>, &str)> = code_spots.iter().cloned().chain(in_text.iter().map(|(r, vi)| (r.clone(), vars[*vi].name.as_str()))).collect();
            raw_spots.sort_by_key(|(r, _)| r.start);
            let (new_code, new_raw) = (rewrite(code, &code_spots), rewrite(raw, &raw_spots));
            let first = in_code.iter().chain(in_text.iter()).min_by_key(|(r, _)| r.start).map(|(r, vi)| (r.start, *vi));
            let first_own = own_spots.iter().map(|r| r.start).min();
            for s in sinks {
                if seen.contains(&(s.rule.index, i)) {
                    continue;
                }
                let view = |p: &Pattern, as_written: bool| match (p.view, as_written) {
                    (View::Raw, true) => raw,
                    (View::Code, true) => code,
                    (View::Raw, false) => new_raw.as_str(),
                    (View::Code, false) => new_code.as_str(),
                };
                if s.pat.find(view(s.pat, false)).is_none() {
                    continue;
                }
                seen.insert((s.rule.index, i));
                // the rule already finds this line as it is written: nothing to add
                if sinks.iter().filter(|o| o.rule.index == s.rule.index).any(|o| o.pat.find(view(o.pat, true)).is_some()) {
                    continue;
                }
                match (first, first_own) {
                    (Some((col, vi)), own_col) if own_col.is_none_or(|o| col <= o) => hits.push(Hit::with(s.rule.def.id, i, col, detail(&vars[vi]))),
                    (_, Some(col)) => hits.push(Hit::with(s.rule.def.id, i, col, t!("detail.flow_own").to_string())),
                    _ => {}
                }
            }
        }

        // ----- calls of functions of this file with request data in an argument -----
        if let Some(calls) = calls.as_mut() {
            for c in rx!(r"([A-Za-z_$][\w$]*)\s*\(").captures_iter(code) {
                let (Some(name), Some(whole)) = (c.get(1), c.get(0)) else { continue };
                let Some(&callee) = calls.named.get(name.as_str()) else { continue };
                if Some(callee) == calls.own || i == tree.funcs[callee].start || calls.found.len() >= MAX_CALLS {
                    continue;
                }
                let before = code[..name.start()].trim_end();
                let other_object = (before.ends_with('.') && !before.ends_with("this.") && !before.ends_with("self.")) || (before.ends_with("->") && !before.ends_with("$this->"));
                if other_object {
                    continue;
                }
                let open = whole.end() - 1;
                let Some(close) = closing(code, open) else { continue };
                for (k, arg) in arguments(code, open + 1..close).into_iter().enumerate() {
                    let carried = in_code.iter().any(|(r, _)| r.start >= arg.start && r.end <= arg.end);
                    if carried || src.is_match(&code[arg.clone()]) {
                        calls.found.push(Call { callee, arg: k, line: i });
                    }
                }
            }
        }

        // ----- a sanitizer of the project called for its effect: `assertSafe(id);` -----
        if !cleaned_here.is_empty() && assignment(code).is_none() {
            cleaned_here.sort_unstable();
            cleaned_here.dedup();
            for vi in cleaned_here.into_iter().rev() {
                vars.remove(vi);
            }
            continue;
        }

        // ----- a check on the value ends the trail -----
        if !in_code.is_empty() && rx!(GUARD).is_match(code) {
            let mut checked: Vec<usize> = in_code.iter().map(|(_, vi)| *vi).collect();
            checked.sort_unstable();
            checked.dedup();
            for vi in checked.into_iter().rev() {
                vars.remove(vi);
            }
            continue;
        }

        // ----- what this line assigns -----
        let carries = |range: Range<usize>, vars: &[Var]| -> Option<(usize, How)> {
            if cleaned(&code[range.clone()]) || own.sanitizers.as_ref().is_some_and(|c| c.is_match(&code[range.clone()])) {
                return None;
            }
            let parts = kept(&code[..range.end], range.start);
            let left: String = parts.iter().map(|p| &code[p.clone()]).collect();
            if src.is_match(&left) || from_project(&left) {
                return Some((i, How::Source));
            }
            let inside = |r: &Range<usize>| parts.iter().any(|p| r.start >= p.start && r.end <= p.end);
            in_code.iter().chain(in_text.iter()).find(|(r, _)| r.start >= range.start && inside(r)).map(|(_, vi)| (vars[*vi].origin, vars[*vi].how))
        };
        if let Some((name, over)) = loop_over(code) {
            if let Some((origin, how)) = carries(over, &vars) {
                if !vars.iter().any(|v| v.name == name) {
                    vars.push(Var { name, origin, how, since: (i + 1, 0) });
                }
            }
            continue;
        }
        let Some((lhs_end, rhs, adds)) = assignment(code) else { continue };
        let names = targets(&code[..lhs_end], lang);
        if names.is_empty() {
            continue;
        }
        match carries(rhs..code.len(), &vars) {
            Some((origin, how)) => {
                for name in names {
                    if !vars.iter().any(|v| v.name == name) {
                        vars.push(Var { name, origin, how, since: (i + 1, 0) });
                    }
                }
            }
            // assigned again with something else: it no longer holds request data
            None if !adds => vars.retain(|v| !names.contains(&v.name)),
            None => {}
        }
    }
}

pub fn check(tree: &Tree, hits: &mut Vec<Hit>) {
    let ctx = tree.ctx;
    let own_source = ctx.profile.flow.sources.as_ref().is_some_and(|s| ctx.code.iter().any(|l| s.is_match(l)));
    if !own_source && !rules::request_data().is_match(ctx.text) && !rx!(ROUTE).is_match(ctx.text) && !rx!(PARAM).is_match(ctx.text) {
        return;
    }
    let sinks = sinks(ctx);
    if sinks.is_empty() {
        return;
    }
    let n = ctx.code.len().min(ctx.lines.len());
    // ----- one walk per function that is not inside another, and one for what is outside all -----
    let mut scope_of = vec![0usize; n];
    let mut tops: Vec<usize> = Vec::new();
    for (bi, b) in tree.blocks.iter().enumerate() {
        if !matches!(b.kind, Kind::Func | Kind::Lambda) || b.parent.is_some_and(|p| tree.func_of(p).is_some()) {
            continue;
        }
        tops.push(bi);
        for slot in scope_of.iter_mut().take(b.close + 1).skip(b.head) {
            *slot = tops.len();
        }
    }
    // functions that can be told apart by name
    let mut count: HashMap<&str, usize> = HashMap::new();
    for f in &tree.funcs {
        *count.entry(f.name.as_str()).or_insert(0) += 1;
    }
    let named: HashMap<&str, usize> = tree.funcs.iter().enumerate().filter(|(_, f)| f.name.len() >= 3 && count[f.name.as_str()] == 1).map(|(i, f)| (f.name.as_str(), i)).collect();

    let mut found: Vec<Call> = Vec::new();
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    let own_name = |name: &str| if ctx.lang.id == "php" { format!("${name}") } else { name.to_string() };
    let mut by_scope: Vec<Vec<usize>> = vec![Vec::new(); tops.len() + 1];
    for (i, scope) in scope_of.iter().enumerate() {
        by_scope[*scope].push(i);
    }
    for (scope, lines) in by_scope.iter().enumerate() {
        let (mut vars, mut own) = (Vec::new(), None);
        if scope > 0 {
            let block = tops[scope - 1];
            if let Some((fi, f)) = tree.funcs.iter().enumerate().find(|(_, f)| f.block == block) {
                own = Some(fi);
                let b = &tree.blocks[block];
                vars = handler_params(tree, f).into_iter().map(|name| Var { name, origin: f.start, how: How::Param, since: (b.open, b.open_col) }).collect();
            }
        }
        walk(tree, &sinks, lines, vars, Some(Calls { named: &named, own, found: &mut found }), &mut seen, hits);
    }

    // ----- one call away: the function that received request data, with that parameter as request data -----
    found.sort();
    found.dedup_by_key(|c| (c.callee, c.arg));
    for call in found {
        let f = &tree.funcs[call.callee];
        let skip = usize::from(matches!(f.params.first().map(String::as_str), Some("self" | "cls")));
        let Some(name) = f.params.get(call.arg + skip) else { continue };
        let b = &tree.blocks[f.block];
        let lines: Vec<usize> = (f.start..=f.end.min(n.saturating_sub(1))).collect();
        let var = Var { name: own_name(name), origin: call.line, how: How::Call, since: (b.open, b.open_col) };
        walk(tree, &sinks, &lines, vec![var], None, &mut seen, hits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_read_or_not() {
        let read = |code: &str, name: &str, lang: &str| {
            let (mut a, mut b) = (Vec::new(), Vec::new());
            reads(code, code, name, lang, 0, &mut a, &mut b);
            a.len()
        };
        assert_eq!(read("db.find(id)", "id", "js"), 1);
        assert_eq!(read("db.find(user.id, idx, valid)", "id", "js"), 0);
        assert_eq!(read("save({ id: 1, name })", "id", "js"), 0);
        assert_eq!(read("save({ id: 1, name })", "name", "js"), 1);
        assert_eq!(read("return ok ? id : other", "id", "js"), 1);
        assert_eq!(read("id = clean(id)", "id", "js"), 1);
        assert_eq!(read("if (id == other) run(...id)", "id", "js"), 2);
        assert_eq!(read("mysqli_query($c, $sql . $id)", "$id", "php"), 1);
        assert_eq!(read("open(path, mode=path)", "path", "py"), 2);
    }

    #[test]
    fn values_inside_strings() {
        let spans = |raw: &str, code: &str, lang: &str| interpolations(raw, code, lang).into_iter().map(|r| raw[r].to_string()).collect::<Vec<_>>();
        assert_eq!(spans("q(`a ${id} b`)", "q(`        `)", "js"), ["id"]);
        assert_eq!(spans("q(f\"a {id} b\")", "q(f\"        \")", "py"), ["id"]);
        assert_eq!(spans("q(\"a {id} b\")", "q(\"        \")", "py"), Vec::<String>::new());
        assert_eq!(spans("q(\"a #{id} b\")", "q(\"         \")", "rb"), ["id"]);
        assert_eq!(spans("q(\"a $id b\")", "q(\"       \")", "kt"), ["$id"]);
        // code, not a string: the code view already shows it
        assert_eq!(spans("x = ${id}", "x = ${id}", "sh"), Vec::<String>::new());
    }

    #[test]
    fn the_left_and_the_right_of_an_assignment() {
        let split = |code: &str| assignment(code).map(|(l, r, adds)| (code[..l].trim().to_string(), code[r..].trim().to_string(), adds));
        assert_eq!(split("const id = req.query.id;"), Some(("const id".into(), "req.query.id;".into(), false)));
        assert_eq!(split("sql += id"), Some(("sql".into(), "id".into(), true)));
        assert_eq!(split("$sql .= $id;"), Some(("$sql".into(), "$id;".into(), true)));
        assert_eq!(split("id, err := strconv.Atoi(v)"), Some(("id, err".into(), "strconv.Atoi(v)".into(), false)));
        assert_eq!(split("if (a == b) {"), None);
        assert_eq!(split("items.map(x => x.id)"), None);
        assert_eq!(split("if (a >= b || c != d) {"), None);
        assert_eq!(split("run(a = 1)"), None);
        assert_eq!(split("const f = (a) => a == 1"), Some(("const f".into(), "(a) => a == 1".into(), false)));

        assert_eq!(targets("const id", "js"), ["id"]);
        assert_eq!(targets("String id", "java"), ["id"]);
        assert_eq!(targets("let id: string", "js"), ["id"]);
        assert_eq!(targets("const { a, b: c, ...rest }", "js"), ["a", "c", "rest"]);
        assert_eq!(targets("id, err", "go"), ["id"]);
        assert_eq!(targets("a, b", "py"), Vec::<String>::new());
        assert_eq!(targets("this.id", "js"), Vec::<String>::new());
        assert_eq!(targets("ids[0]", "js"), Vec::<String>::new());
        assert_eq!(targets("$id", "php"), ["$id"]);
        assert_eq!(targets("Map<String, List<String>> byName", "java"), ["byName"]);
        assert_eq!(targets("<input value", "js"), Vec::<String>::new());
    }

    #[test]
    fn what_a_call_hands_back() {
        let left = |code: &str| kept(code, 0).into_iter().map(|r| &code[r]).collect::<String>();
        assert_eq!(left("await findUser(id)"), "await findUser()");
        assert_eq!(left("String(id).trim()"), "String(id).trim()");
        assert_eq!(left("req.getParameter(name) + other(x, y(z))"), "req.getParameter() + other()");
        assert_eq!(left("(a + b)"), "(a + b)");
        assert_eq!(left("load(a"), "load(");
        assert_eq!(left("new URL(target).href"), "new URL(target).href");
        assert!(cleaned("parseInt(req.query.n, 10)") && cleaned("html.escape(name)") && cleaned("a === b") && cleaned("items.length"));
        assert!(!cleaned("unescape(name)") && !cleaned("req.query.name.trim()"));
    }

    #[test]
    fn a_variable_spelled_as_request_data() {
        let line = "res.redirect(target + `?next=${next}`)";
        assert_eq!(rewrite(line, &[(13..19, "target"), (31..35, "next")]), "res.redirect(req.body.target + `?next=${req.body.next}`)");
        assert_eq!(rewrite("q($id)", &[(2..5, "$id")]), "q($_GET['id'])");
        assert!(rules::request_data().is_match(&spelled("anything")));
        assert!(rules::request_data().is_match(&spelled("$anything")));
    }

    #[test]
    fn loops_hand_the_data_to_their_variable() {
        let over = |code: &str| loop_over(code).map(|(name, r)| (name, code[r].to_string()));
        assert_eq!(over("for (const id of ids) {"), Some(("id".into(), "ids) {".into())));
        assert_eq!(over("for id in ids:"), Some(("id".into(), "ids:".into())));
        assert_eq!(over("foreach (var id in ids)"), Some(("id".into(), "ids)".into())));
        assert_eq!(over("for (String id : ids) {"), Some(("id".into(), "ids) {".into())));
        assert_eq!(over("for _, id := range ids {"), Some(("id".into(), "ids {".into())));
        assert_eq!(over("foreach ($ids as $k => $id) {"), Some(("$id".into(), "$ids".into())));
        assert_eq!(over("for (let i = 0; i < n; i++) {"), None);
    }
}
