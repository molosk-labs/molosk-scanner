//! Checks about resources, memory, locks, async code and work done inside loops.
//!
//! Nothing here follows the values of a program. Each check reads the text of one
//! function (or of one class) and reports what the text alone shows. When it is not
//! clear who owns something (it is returned, stored, handed to another function) there
//! is no finding: a missed leak costs less than a finding nobody believes.
//!
//! - Resources: B050 never released, B051 released only when nothing fails, B054 used
//!   after it was closed.
//! - Memory (C, C++, Objective-C): B052 use after free, B053 double free and free of
//!   what was not allocated, B055 address of a local returned, B056 stack at risk,
//!   B094 `realloc` over its own pointer, B095 allocated one way and released another.
//! - Locks: B060 not released on every path, B061 taken in opposite orders, B063 field
//!   written with and without the lock, B064 guarded field used without its lock, B090
//!   taken twice, B091 lock on an object nobody shares, B092 `wait` outside a loop, B093
//!   sleep while holding a lock, C097 nested lock on the same object.
//! - Async: B067 blocking call, B068 result dropped, B069 lost update, C083 `async`
//!   without `await`, C099 `await` in a loop.
//! - Loops: C090 string concatenation, C091 query or remote call, C092 expensive object
//!   built again, C093 slow lookup, C098 polling with sleep.


use std::collections::{HashMap, HashSet};

use crate::analyze::Hit;

use super::{Kind, Tree};

pub fn check(tree: &Tree, hits: &mut Vec<Hit>) {
    if tree.blocks.is_empty() {
        return;
    }
    let cx = Cx { tree, lang: tree.ctx.lang.id };
    // a function this long is generated, or is reported for its size: reading each of its lines against
    // the others would cost far more than it could tell
    let fns: Vec<Fx> = tree.funcs.iter().map(|f| Fx::new(&cx, f)).filter(|fx| fx.lines.len() <= LONGEST).collect();
    for fx in &fns {
        resources(&cx, fx, hits);
        used_after_close(&cx, fx, hits);
        if matches!(cx.lang, "c" | "cpp" | "objc") {
            memory(&cx, fx, hits);
        }
        if cx.lang == "cs" {
            stackalloc(&cx, fx, hits);
        }
    }
    locks(&cx, &fns, hits);
    async_code(&cx, &fns, hits);
    lost_updates(&cx, &fns, hits);
    loops(&cx, hits);
}

// ---------- what the checks share ----------

/// Lines of the longest function that is read, and how many resources, closes and frees of one function are followed.
const LONGEST: usize = 1500;
const FOLLOWED: usize = 40;
/// How far above a loop a declaration is looked for.
const ABOVE: usize = 300;

struct Cx<'t, 'a> {
    tree: &'t Tree<'a>,
    lang: &'static str,
}

/// One named function and the lines of its body.
struct Fx<'t> {
    block: usize,
    class: Option<usize>,
    name: &'t str,
    header: &'t str,
    /// The body, line by line, without the named functions written inside it.
    lines: Vec<(usize, &'t str)>,
    /// Last line of the function.
    end: usize,
    params: &'t [String],
}

impl<'t> Fx<'t> {
    fn new(cx: &Cx<'t, '_>, f: &'t super::Func) -> Fx<'t> {
        let b = &cx.tree.blocks[f.block];
        Fx { block: f.block, class: f.class, name: &b.name, header: &b.header, lines: cx.tree.own_code(f.block), end: b.close, params: &f.params }
    }

    fn params(&self, _: &Cx) -> &'t [String] {
        self.params
    }
}

impl Cx<'_, '_> {
    fn at(&self, hits: &mut Vec<Hit>, rule: &'static str, line: usize) {
        hits.push(Hit::new(rule, line, indent(self.tree.code(line))));
    }

    fn named(&self, hits: &mut Vec<Hit>, rule: &'static str, line: usize, what: &str) {
        hits.push(Hit::with(rule, line, indent(self.tree.code(line)), what.to_string()));
    }

    fn within(&self, inner: usize, outer: usize) -> bool {
        self.tree.ancestors(inner).any(|a| a == outer)
    }

    /// The innermost block of the function around a line.
    fn block(&self, line: usize, fx: &Fx) -> usize {
        self.tree.block_at(line).filter(|b| self.within(*b, fx.block)).unwrap_or(fx.block)
    }

    /// The blocks around a line, from the inside out, up to the function (left out).
    fn around<'x>(&'x self, line: usize, fx: &Fx) -> impl Iterator<Item = &'x super::Block> + 'x {
        let stop = fx.block;
        self.tree.ancestors(self.block(line, fx)).take_while(move |b| *b != stop).map(|b| &self.tree.blocks[b])
    }

    fn under(&self, line: usize, fx: &Fx, kinds: &[Kind]) -> bool {
        self.around(line, fx).any(|b| kinds.contains(&b.kind))
    }

    /// Inside a loop, with braces or as the single statement of a `while (...)` or `for (...)` above it.
    fn in_loop(&self, line: usize, fx: &Fx) -> bool {
        if self.tree.in_loop(self.block(line, fx)) {
            return true;
        }
        let above = fx.lines.iter().rev().find(|(i, c)| *i < line && !c.trim().is_empty()).map_or("", |(_, c)| *c);
        rx!(r"^\s*(?:\}\s*)?(?:while|for|foreach)\s*\(.*\)\s*$").is_match(above)
    }

    /// Is the line inside a function written inside this one (a callback: it runs later)?
    fn lambda(&self, line: usize, fx: &Fx) -> bool {
        self.tree.func_of(self.block(line, fx)) != Some(fx.block)
    }

    /// The blocks inside a function, the function itself included.
    fn blocks_of(&self, fx: &Fx) -> Vec<usize> {
        let mut all = vec![fx.block];
        all.extend(self.tree.descendants(fx.block));
        all
    }
}

fn indent(code: &str) -> usize {
    code.len() - code.trim_start().len()
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// The word a text ends with.
fn last_word(s: &str) -> &str {
    let start = s.char_indices().rev().take_while(|(_, c)| is_word(*c)).last().map_or(s.len(), |(i, _)| i);
    &s[start..]
}

/// Where `name` is written in `code` as a whole name, and not as a member of something else.
fn uses<'s>(code: &'s str, name: &'s str) -> impl Iterator<Item = usize> + 's {
    let path = name.contains(['.', '>']);
    code.match_indices(name).map(|(i, _)| i).filter(move |&i| {
        let (before, after) = (&code[..i], &code[i + name.len()..]);
        if name.is_empty() || before.chars().next_back().is_some_and(is_word) || after.chars().next().is_some_and(is_word) {
            return false;
        }
        path || !(before.ends_with('.') || before.ends_with("->") || before.ends_with("::"))
    })
}

fn mentions(code: &str, name: &str) -> bool {
    uses(code, name).next().is_some()
}

/// Is the value of `name` itself tested here (`!f`, `f == NULL`, `fd < 0`), not handed to something?
fn tests(code: &str, name: &str) -> bool {
    uses(code, name).any(|at| matches!(how(code, at, name), Use::Other | Use::Assigned))
}

/// What happens to a name at one place of the code.
#[derive(Debug, PartialEq)]
enum Use<'s> {
    /// `x.member`, `x->member`; true when the member is called.
    Member(&'s str, bool),
    /// Handed to a call: the name of what is called (empty when the call starts on another line).
    Arg(&'s str),
    /// The value itself is returned to the caller.
    Returned,
    /// The value itself goes somewhere else: assigned, put in a literal.
    Moved,
    /// The name receives a new value.
    Assigned,
    Other,
}

fn how<'s>(code: &'s str, at: usize, name: &str) -> Use<'s> {
    let after = code.get(at + name.len()..).unwrap_or("").trim_start();
    let member = ["?.", "!!.", "!.", "->"].iter().find_map(|p| after.strip_prefix(p)).or_else(|| after.strip_prefix('.').filter(|r| !r.starts_with('.')));
    if let Some(rest) = member {
        let rest = rest.trim_start();
        let end = rest.find(|c: char| !is_word(c)).unwrap_or(rest.len());
        return Use::Member(&rest[..end], rest[end..].trim_start().starts_with('('));
    }
    if (after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")) || after.starts_with(":=") {
        return Use::Assigned;
    }
    if after.starts_with(',') && rx!(r"^\s*(?:var\s+)?[\w$]+(?:\s*,\s*[\w$]+)+\s*:?=(?:[^=]|$)").find(code).is_some_and(|m| at < m.end()) {
        return Use::Assigned;
    }
    let mut before = code.get(..at).unwrap_or("").trim_end();
    // `&x`, `*x`, `ref x`, `await x`: what matters is where the value goes
    while let Some(rest) = ["&", "*", "...", "ref", "out", "await"].iter().find_map(|w| before.strip_suffix(w).filter(|r| !w.starts_with(char::is_alphabetic) || !r.chars().next_back().is_some_and(is_word))) {
        before = rest.trim_end();
    }
    match last_word(before) {
        "return" | "yield" => return Use::Returned,
        w @ ("with" | "delete" | "using") => return Use::Arg(w),
        _ => {}
    }
    if before.ends_with("delete[]") || before.ends_with("delete []") {
        return Use::Arg("delete");
    }
    let compared = ["==", "!=", "<=", ">="].iter().any(|op| before.ends_with(op));
    if before.ends_with("=>") || (before.ends_with('=') && !compared) || (before.ends_with(':') && !before.ends_with("::")) {
        return Use::Moved;
    }
    let closes = after.is_empty() || after.starts_with([')', ',', ']', '}', ';']);
    if before.is_empty() && (after.starts_with(',') || after.starts_with(')')) {
        // one argument per line: the call started above
        return Use::Arg("");
    }
    if before.ends_with(['(', ',', '[', '{']) && closes {
        return match opener(code, at) {
            Some((b'(', callee)) => Use::Arg(callee),
            Some(_) => Use::Moved,
            None => Use::Arg(""),
        };
    }
    Use::Other
}

/// Is something called on this line? (`if (x)` and `return (x)` call nothing.)
fn calls(code: &str) -> bool {
    rx!(r"([A-Za-z_$][\w$]*)\s*\(|[>\])]\s*\(").captures_iter(code).any(|c| {
        c.get(1).is_none_or(|m| !matches!(m.as_str(), "if" | "while" | "for" | "foreach" | "switch" | "catch" | "return" | "lock" | "synchronized" | "using" | "when" | "elif" | "and" | "or" | "not" | "in" | "sizeof" | "typeof" | "nameof" | "fixed" | "else"))
    })
}

/// The bracket that is open at `at` and, for a `(`, the name of what is called.
fn opener(code: &str, at: usize) -> Option<(u8, &str)> {
    let bytes = code.as_bytes();
    let mut depth = 0i32;
    for i in (0..at.min(bytes.len())).rev() {
        match bytes[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' | b'[' | b'{' => {
                let mut head = code[..i].trim_end();
                // `Parse<T>(x)`: the name comes before the type arguments
                if head.ends_with('>') && !head.ends_with("->") {
                    head = head.rfind('<').map_or(head, |lt| head[..lt].trim_end());
                }
                let start = head.char_indices().rev().take_while(|(_, c)| is_word(*c) || matches!(c, '.' | ':' | '>' | '-' | '?' | '!')).last().map_or(head.len(), |(j, _)| j);
                return Some((bytes[i], &head[start..]));
            }
            _ => {}
        }
    }
    None
}

/// The last name of a path: `fs.closeSync` -> `closeSync`.
fn tail(callee: &str) -> &str {
    callee.rsplit(['.', ':', '>']).next().unwrap_or(callee).trim_matches(['?', '!', '-'])
}

/// A name that says "this lets the resource go".
fn releasing(word: &str) -> bool {
    let w = word.to_ascii_lowercase();
    ["close", "closing", "dispose", "free", "release", "destroy", "cleanup", "shutdown", "disconnect", "terminate"].iter().any(|k| w.contains(k))
        || matches!(w.as_str(), "end" | "use" | "uselines" | "kill" | "quit" | "abort" | "delete" | "using" | "with" | "try" | "defer")
}

/// Functions that read or write what they receive and leave it with the caller.
const QUIET: &[&str] = &[
    "if", "while", "for", "foreach", "switch", "catch", "sizeof", "typeof", "nameof", "assert", "isinstance", "len", "print", "elif", "lock", "synchronized", "fixed", "match", "when", "until", "unless",
    // C
    "fread", "fwrite", "fprintf", "vfprintf", "fscanf", "fgets", "fputs", "fgetc", "fputc", "getc", "putc", "ungetc", "fseek", "fseeko", "ftell", "ftello", "rewind", "feof", "ferror", "clearerr", "fflush", "fileno", "setvbuf", "setbuf",
    "getline", "getdelim", "memcpy", "memset", "memmove", "memcmp", "strcpy", "strncpy", "strcat", "strncat", "strlen", "strcmp", "strncmp", "snprintf", "sprintf", "vsnprintf", "printf", "puts", "read", "write", "pread", "pwrite", "recv",
    "send", "recvfrom", "sendto", "bind", "listen", "connect", "setsockopt", "getsockopt", "ioctl", "fcntl", "lseek", "fstat", "fsync", "ftruncate", "readdir", "rewinddir", "strtol", "atoi", "bzero", "select", "poll", "getsockname",
    "getpeername", "perror",
    // Python
    "load", "dump", "safe_load", "safe_dump", "reader", "writer", "DictReader", "DictWriter", "copyfileobj", "parse", "str", "list", "enumerate", "sorted", "next", "iter",
    // Go
    "Copy", "CopyN", "ReadAll", "NewReader", "NewWriter", "NewScanner", "NewDecoder", "NewEncoder", "Fprintf", "Fprintln", "Fprint", "Fscan", "Fscanf", "Fscanln", "WriteString", "ReadFull",
    // C#
    "Deserialize", "DeserializeAsync", "Serialize", "SerializeAsync", "CopyTo", "CopyToAsync", "Load", "LoadAsync", "Parse", "ParseAsync", "Save", "SaveAsync", "ComputeHash", "ComputeHashAsync", "WriteTo", "WriteLine", "Write",
    "Equals", "ReferenceEquals",
    // Java
    "copy", "toString", "toByteArray", "readValue", "writeValue", "store", "readAllBytes", "transferTo", "println", "printf", "equals", "requireNonNull",
    // JavaScript, PHP
    "readSync", "writeSync", "fstatSync", "ftruncateSync", "fsyncSync", "log", "fgetcsv", "fputcsv", "flock", "stream_get_contents", "fpassthru", "is_resource",
];

fn quiet(callee: &str) -> bool {
    let name = tail(callee);
    QUIET.contains(&name) || ["Command", "DataAdapter", "BulkCopy"].iter().any(|s| name.ends_with(s))
}

/// Is `name` a local of the function, declared in its body?
fn declared(cx: &Cx, fx: &Fx, name: &str) -> bool {
    let outside = |code: &str| rx!(r"^\s*(?:global|nonlocal|static)\b").is_match(code) && mentions(code, name);
    fx.lines.iter().any(|(_, code)| declares(cx.lang, code, name)) && !fx.lines.iter().any(|(_, code)| outside(code))
}

const NOT_A_TYPE: &[&str] = &["return", "else", "case", "goto", "new", "delete", "throw", "typedef", "namespace", "yield", "await", "in", "is", "as", "not", "and", "or", "if", "while", "do", "package", "import", "out", "ref"];

fn declares(lang: &str, code: &str, name: &str) -> bool {
    uses(code, name).any(|at| {
        let before = &code[..at];
        let after = code[at + name.len()..].trim_start();
        match lang {
            "py" | "rb" | "php" | "lua" | "ex" => (after.starts_with('=') && !after.starts_with("==")) || (after.starts_with(':') && after.contains('=')),
            "go" => after.starts_with(":=") || last_word(before.trim_end()) == "var" || (after.starts_with(',') && code.contains(":=")),
            "js" | "kt" | "rs" | "scala" => matches!(last_word(before.trim_end()), "let" | "const" | "var" | "val" | "mut"),
            _ => {
                rx!(r"^\s*(?:(?:for|foreach|using|try)\s*\(\s*)?(?:[A-Za-z_][\w:.]*(?:<[^;(){}=]*>)?(?:\[[\s,]*\])?\??[\s*&^]+)+$").is_match(before)
                    && !before.split(|c: char| !is_word(c)).any(|w| NOT_A_TYPE.contains(&w))
            }
        }
    })
}

/// The line where a call closes and the text that follows its `)`; `rest` starts at its `(`.
fn after_call<'x>(cx: &'x Cx, line: usize, rest: &'x str) -> Option<(usize, &'x str)> {
    let mut depth = 0i32;
    let mut text = rest;
    for next in line + 1..line + 30 {
        for (i, c) in text.char_indices() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((next - 1, &text[i + 1..]));
                    }
                }
                _ => {}
            }
        }
        if next >= cx.tree.ctx.code.len() {
            break;
        }
        text = cx.tree.code(next);
    }
    None
}

// ---------- resources: opened and not released ----------

/// A resource opened into a local: the name, and whether it is a Go HTTP response (its body is what gets closed).
fn opened(cx: &Cx, fx: &Fx, line: usize, code: &str) -> Option<(String, bool)> {
    let t = code.trim_start();
    if ["using", "await using", "return", "try", "with", "defer"].iter().any(|w| t.strip_prefix(w).is_some_and(|r| r.starts_with([' ', '(']))) {
        return None;
    }
    // what wraps another stream is only a leak when it opens the file itself
    let fresh = |rest: &str| rx!(r#"^\(\s*[@$]*"|new\s+(?:[\w.]+\.)?File(?:Stream|InputStream|OutputStream|Reader|Writer)\b|\bFile\.(?:Open|Create|AppendText)|\bFiles\.new"#).is_match(rest);
    let caps = match cx.lang {
        "cs" => rx!(
            r"^\s*(?:(?:var|[\w.<>\[\],?]+)\s+)?(?P<n>\w+)\s*=\s*(?:await\s+)?(?:new\s+(?:[\w.]+\.)?(?:FileStream|\w*(?:Sql|Npgsql|Sqlite|SQLite|Oracle|Odbc|OleDb)\w*Connection|TcpClient|UdpClient|(?P<w>StreamReader|StreamWriter|BinaryReader|BinaryWriter|ZipArchive|GZipStream|DeflateStream|BrotliStream|BufferedStream))|(?:System\.IO\.)?File\.(?:Open|OpenRead|OpenWrite|OpenText|Create|CreateText|AppendText))\s*(?P<p>\()"
        )
        .captures(code)?,
        "java" => {
            if code.contains("@Cleanup") || rx!(r"System\.(?:in|out|err)\b|StringReader|StringWriter|ByteArray|CharArray").is_match(code) {
                return None;
            }
            rx!(
                r"^\s*(?:(?:final\s+|val\s+|var\s+|def\s+)?[\w.<>\[\],?]+\s+)?(?P<n>\w+)\s*=\s*(?:new\s+(?:[\w.]+\.)?(?:FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|Socket|ServerSocket|ZipFile|JarFile|(?P<w>BufferedReader|BufferedWriter|BufferedInputStream|BufferedOutputStream|PrintWriter|ZipInputStream|ZipOutputStream|GZIPInputStream|GZIPOutputStream|ObjectInputStream|ObjectOutputStream|DataInputStream|DataOutputStream|InputStreamReader|OutputStreamWriter))|(?:[\w.]+\.)?(?:Files\.new(?:BufferedReader|BufferedWriter|InputStream|OutputStream|ByteChannel|DirectoryStream)|Files\.(?:lines|list|walk)|DriverManager\.getConnection|\w+\.getConnection|\w+\.prepareStatement|\w+\.prepareCall|\w+\.createStatement|FileChannel\.open))\s*(?P<p>\()"
            )
            .captures(code)?
        }
        "kt" => rx!(
            r"^\s*(?:val|var)\s+(?P<n>\w+)(?:\s*:\s*[\w.<>?]+)?\s*=\s*(?:(?:(?:java\.[\w.]+\.)?(?:FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|Socket|ServerSocket|ZipFile)|DriverManager\.getConnection|\w+\.getConnection|\w+\.prepareStatement)\s*(?P<p>\()|.*\.(?:inputStream|outputStream|bufferedReader|bufferedWriter|printWriter)(?P<q>\()\)\s*$)"
        )
        .captures(code)?,
        "py" => rx!(r"^\s*(?P<n>\w+)\s*(?::\s*[\w.\[\], ]+)?=\s*(?:(?:io\.|codecs\.|gzip\.|bz2\.|lzma\.|tarfile\.)?open|(?:zipfile\.)?ZipFile|socket\.socket|socket\.create_connection|sqlite3\.connect|(?:urllib\.request\.)?urlopen)\s*(?P<p>\()")
            .captures(code)?,
        "go" => rx!(
            r"^\s*(?P<n>\w+)\s*,\s*\w+\s*:?=\s*(?:os\.(?:Open|Create|OpenFile|CreateTemp)|ioutil\.TempFile|net\.(?:Dial|DialTimeout|Listen)|sql\.Open|(?:db|tx|conn|stmt|\w+DB|\w+Db)\.(?:Query|QueryContext)|(?P<w>[\w.]+\.(?:Do|Get|Post|Head|PostForm)))\s*(?P<p>\()"
        )
        .captures(code)?,
        "c" | "cpp" | "objc" => rx!(
            r"^\s*(?P<d>(?:(?:const|unsigned|signed|struct|static|volatile|register)\s+)*[A-Za-z_][\w:]*[\s*]+)?(?P<n>[A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?(?P<f>fopen|fdopen|tmpfile|popen|malloc|calloc|strdup|strndup|open|socket|accept|opendir)\s*(?P<p>\()"
        )
        .captures(code)?,
        "php" => rx!(r"^\s*(?P<n>\$\w+)\s*=\s*@?\s*\\?(?:fopen|opendir|popen|fsockopen|tmpfile)\s*(?P<p>\()").captures(code)?,
        "js" => rx!(r"^\s*(?:const|let|var)\s+(?P<n>[\w$]+)(?:\s*:\s*[\w.<>\[\]| ]+)?\s*=\s*(?:(?:fs\.)?openSync|await\s+(?:fs\.promises|fsPromises|fsp)\.open)\s*(?P<p>\()").captures(code)?,
        "rb" => rx!(r"^\s*(?P<n>\w+)\s*=\s*File\.(?:open|new)\s*(?P<p>\()").captures(code).filter(|_| !rx!(r"\bdo\b|\{\s*\|").is_match(code))?,
        _ => return None,
    };
    let name = caps.name("n")?.as_str();
    let paren = caps.name("p").or_else(|| caps.name("q"))?.start();
    let rest = &code[paren..];
    // `open(p).read()`: what is kept is not the resource
    let chained = |(end, tail): (usize, &str)| tail.trim_start().starts_with(['.', '?', '!', '-', '[']) || (tail.trim().is_empty() && cx.tree.code(end + 1).trim_start().starts_with('.'));
    if name == "_" || after_call(cx, line, rest).is_none_or(chained) {
        return None;
    }
    let mut body = false;
    match cx.lang {
        "cs" | "java" => {
            if caps.name("w").is_some() && !fresh(rest) {
                return None;
            }
            // `x = new ...` without a type: only when `x` is a local of the function, not a field
            let typed = rx!(r"^\s*[\w.<>\[\],?]+\s+[\w.<>\[\],?]").is_match(code);
            if !typed && !declared(cx, fx, name) {
                return None;
            }
        }
        "go" if caps.name("w").is_some() => {
            // an HTTP response: the function reads its body or its status
            body = fx.lines.iter().any(|(_, c)| uses(c, name).any(|at| matches!(how(c, at, name), Use::Member("Body" | "StatusCode", _))));
            if !body {
                return None;
            }
        }
        "c" | "cpp" | "objc" => {
            let decl = caps.name("d").map(|m| m.as_str());
            if decl.is_some_and(|d| d.contains("static")) || (decl.is_none() && !declared(cx, fx, name)) {
                return None;
            }
            // `open(path, flags)`: a call with one argument is something else
            if &caps["f"] == "open" && !rest.contains(',') {
                return None;
            }
        }
        "py" | "php" | "rb" if !declared(cx, fx, name) => return None,
        _ => {}
    }
    Some((name.to_string(), body))
}

struct Fate {
    /// Lines where it is released, and whether that release also runs when something fails.
    releases: Vec<(usize, bool)>,
    /// Lines where it is returned to the caller, who then owns it.
    returned: Vec<usize>,
    /// It is returned, stored or handed over: releasing it is someone else's job.
    escaped: bool,
}

fn fate(cx: &Cx, fx: &Fx, name: &str, from: usize, body: bool) -> Fate {
    let mut out = Fate { releases: Vec::new(), returned: Vec::new(), escaped: false };
    for &(i, code) in fx.lines.iter().filter(|(i, _)| *i > from) {
        let safe = |by: &str| {
            matches!(by, "using" | "with" | "try" | "closing" | "use" | "useLines")
                || code.trim_start().starts_with("defer")
                || cx.lambda(i, fx)
                || cx.around(i, fx).any(|b| matches!(b.kind, Kind::Finally | Kind::Catch) || b.header.starts_with("defer"))
        };
        for at in uses(code, name) {
            match how(code, at, name) {
                Use::Member("Body", _) if body => {
                    if code[at..].starts_with(&format!("{name}.Body.Close(")) {
                        out.releases.push((i, safe("")));
                    }
                }
                Use::Member(m, call) if !body && releasing(m) && (call || matches!(m, "close" | "Close" | "dispose" | "Dispose" | "use" | "useLines")) => out.releases.push((i, safe(m))),
                Use::Arg(callee) if releasing(tail(callee)) => out.releases.push((i, safe(tail(callee)))),
                Use::Arg(callee) if !quiet(callee) => out.escaped = true,
                Use::Returned => out.returned.push(i),
                Use::Moved => out.escaped = true,
                _ => {}
            }
        }
    }
    out
}

fn resources(cx: &Cx, fx: &Fx, hits: &mut Vec<Hit>) {
    // the headers of `try (...)` and `using (...)`: what is opened there is released by the block
    let headers: Vec<(usize, usize)> = cx.blocks_of(fx).iter().map(|b| &cx.tree.blocks[*b]).filter(|b| matches!(b.kind, Kind::Try | Kind::Using)).map(|b| (b.head, b.open)).collect();
    let mut followed = 0;
    for &(i, code) in &fx.lines {
        let Some((name, body)) = opened(cx, fx, i, code) else { continue };
        if headers.iter().any(|(head, open)| *head <= i && i <= *open) {
            continue;
        }
        followed += 1;
        if followed > FOLLOWED {
            break;
        }
        let fate = fate(cx, fx, &name, i, body);
        if fate.escaped || fate.releases.iter().any(|r| r.1) {
            continue;
        }
        if !fate.returned.is_empty() {
            // the caller gets it at the end; what leaks is a `return` before that, without it and without a release
            if matches!(cx.lang, "c" | "cpp" | "objc" | "go") {
                let covered: Vec<(usize, bool)> = fate.releases.iter().copied().chain(fate.returned.iter().map(|l| (*l, false))).collect();
                if let Some(at) = leak_path(cx, fx, &name, i, &covered, true) {
                    cx.at(hits, "B050", at);
                }
            }
            continue;
        }
        let Some(&(first, _)) = fate.releases.first() else {
            cx.at(hits, "B050", i);
            continue;
        };
        match cx.lang {
            // without exceptions, what skips the release is a `return` on the way to it
            "c" | "cpp" | "objc" => {
                if let Some(at) = leak_path(cx, fx, &name, i, &fate.releases, true) {
                    cx.at(hits, "B050", at);
                }
            }
            "go" => {
                if let Some(at) = leak_path(cx, fx, &name, i, &fate.releases, true) {
                    cx.at(hits, "B051", at);
                }
            }
            // a call between the two can throw, and then the release never runs
            "cs" | "java" | "kt" | "py" if fx.lines.iter().any(|(l, c)| *l > i && *l < first && calls(c)) => cx.at(hits, "B051", i),
            _ => {}
        }
    }
}

/// A `return` after line `from` that leaves the function with `name` still held: no release covers it.
///
/// `checked`: what was acquired may have failed, and the test of that comes right after it.
fn leak_path(cx: &Cx, fx: &Fx, name: &str, from: usize, releases: &[(usize, bool)], checked: bool) -> Option<usize> {
    let home = cx.block(from, fx);
    let last = releases.iter().map(|r| r.0).max()?;
    let mut previous = "";
    for &(i, code) in &fx.lines {
        let before = previous;
        if !code.trim().is_empty() {
            previous = code;
        }
        if i <= from || i >= last || !rx!(r"\b(?:return|throw)\b").is_match(code) {
            continue;
        }
        let b = cx.block(i, fx);
        // the value itself is returned, or the line is the test of whether it was acquired at all
        if !cx.within(b, home) || cx.lambda(i, fx) || mentions(code, name) {
            continue;
        }
        if releases.iter().any(|(l, _)| *l == i || (*l < i && cx.within(b, cx.block(*l, fx)))) {
            continue;
        }
        // the branch of a failed acquisition: `if (!f) { return; }`, `if err != nil { return err }` right after it
        // right after the acquisition, a test of what says whether it worked
        let failure = |cond: &str| checked && rx!(r"(?i)\berr\w*\b|\be\b|\brc\b|\bret\w*\b|\bres(?:ult)?\b|\bstat(?:us)?\b|\bok\b|\bfail\w*\b|\bsuccess\w*\b|\bhr\b").is_match(cond);
        let failed = cx.around(i, fx).any(|a| matches!(a.kind, Kind::If | Kind::ElseIf | Kind::Else) && (a.kind == Kind::Else || tests(&a.cond, name) || (a.head > from && a.head <= from + 2 && failure(&a.cond))));
        let bare_if = rx!(r"^\s*(?:\}\s*)?(?:else\s+)?if\b.*\)\s*$").is_match(before) && (tests(before, name) || (i <= from + 3 && failure(before)));
        if failed || bare_if {
            continue;
        }
        return Some(i);
    }
    None
}

// ---------- resources: used after they were closed ----------

/// Member calls that need the resource open.
fn needs_open(member: &str) -> bool {
    let m = member.to_ascii_lowercase();
    ["read", "write", "flush", "seek", "send", "recv", "receive", "execute", "query", "fetch", "peek", "print", "append", "truncate", "commit", "rollback", "preparestatement", "createstatement", "createcommand", "begintransaction", "accept"]
        .iter()
        .any(|v| m.starts_with(v))
}

/// Functions that read or write the handle they receive.
const HANDLE_IO: &[&str] = &[
    "fread", "fwrite", "fprintf", "vfprintf", "fgets", "fputs", "fseek", "ftell", "fflush", "fscanf", "fgetc", "fputc", "getc", "putc", "feof", "rewind", "read", "write", "pread", "pwrite", "recv", "send", "lseek", "fstat", "ioctl",
    "readdir", "getline", "readSync", "writeSync", "fstatSync", "ftruncateSync", "fsyncSync", "fgetcsv", "fputcsv", "stream_get_contents", "fpassthru",
];

fn used_after_close(cx: &Cx, fx: &Fx, hits: &mut Vec<Hit>) {
    if !matches!(cx.lang, "cs" | "java" | "kt" | "py" | "js" | "go" | "php" | "c" | "cpp") {
        return;
    }
    let mut followed = 0;
    for &(i, code) in &fx.lines {
        // `x.Close();` and `fclose(x);` as statements of their own
        let closed = rx!(r"^\s*(?:await\s+)?(?P<n>[\w$]+(?:\.[\w$]+)*)(?:\?|!!)?(?:\.|->)(?:Close|Dispose|DisposeAsync|CloseAsync|close|aclose|dispose|destroy|end)\(\s*\)\s*;?\s*$")
            .captures(code)
            .or_else(|| rx!(r"^\s*(?:[\w.]+[.:])?(?:fclose|pclose|close|closesocket|closedir|closeSync)\s*\(\s*(?P<n>\$?[A-Za-z_]\w*)\s*\)\s*;?\s*$").captures(code));
        let Some(c) = closed else { continue };
        let name = &c["n"];
        if matches!(name, "this" | "self" | "super" | "base") || cx.lambda(i, fx) {
            continue;
        }
        followed += 1;
        if followed > FOLLOWED {
            break;
        }
        let block = cx.block(i, fx);
        if let Some(at) = late_use(cx, fx, name, i, cx.tree.blocks[block].close, block) {
            cx.at(hits, "B054", at);
        }
    }
    // after the block that owns it ended: `using (x) { } x.Read()`, `with open(p) as f: ...` and then `f.read()`
    for b in cx.blocks_of(fx) {
        let block = &cx.tree.blocks[b];
        if block.kind != Kind::Using {
            continue;
        }
        let names: Vec<&str> = match cx.lang {
            "cs" => rx!(r"^\w+$").find(block.cond.trim()).map(|m| m.as_str()).into_iter().collect(),
            "py" => rx!(r"\bopen\s*\((?:[^()]|\([^()]*\))*\)\s+as\s+(\w+)").captures_iter(&block.cond).filter_map(|c| c.get(1).map(|m| m.as_str())).collect(),
            _ => Vec::new(),
        };
        let Some(parent) = block.parent.filter(|p| cx.within(*p, fx.block)) else { continue };
        for name in names {
            if let Some(at) = late_use(cx, fx, name, block.close, cx.tree.blocks[parent].close, parent) {
                cx.at(hits, "B054", at);
            }
        }
    }
}

/// The first line after `from` (up to `to`, in block `home`) that uses `name` as if it were still open.
fn late_use(cx: &Cx, fx: &Fx, name: &str, from: usize, to: usize, home: usize) -> Option<usize> {
    // a field, not a local: a method of the same object may open it again
    let member = name.contains('.') || !(declared(cx, fx, name) || fx.params(cx).iter().any(|p| p == name));
    let owner = name.rfind('.').map(|dot| &name[..dot]);
    for &(i, code) in fx.lines.iter().filter(|(i, _)| *i > from && *i <= to) {
        if member && !mentions(code, name) {
            let own_call = rx!(r"^\s*(?:(?:this|self|base|super)\s*(?:\.|->)\s*)?([A-Za-z_]\w*)\s*\(").captures(code).is_some_and(|c| calls(&c[0]));
            let by_owner = owner.is_some_and(|o| uses(code, o).any(|at| rx!(r"^\s*(?:\.|->)\s*\w+\s*\(").is_match(&code[at + o.len()..])));
            if own_call || by_owner {
                return None;
            }
        }
        for at in uses(code, name) {
            let before = code[..at].trim_end();
            match how(code, at, name) {
                Use::Assigned => return None,
                _ if matches!(last_word(before), "as" | "for" | "var" | "let" | "const" | "val") => return None,
                Use::Member(m, true) if needs_open(m) => return Some(i),
                Use::Arg(callee) if HANDLE_IO.contains(&tail(callee)) => return Some(i),
                _ if cx.lang == "py" && last_word(before) == "in" && code.trim_start().starts_with("for ") => return Some(i),
                _ => {}
            }
        }
        // the block ends here for whoever reaches this line
        if cx.block(i, fx) == home && rx!(r"^\s*(?:return|break|continue|throw|raise|goto)\b").is_match(code) {
            return None;
        }
    }
    None
}

// ---------- memory: C, C++ and Objective-C ----------

const FREED: &str = r"^\s*(?:(?:std::)?free|kfree|g_free|xfree)\s*\(\s*(?P<n>[A-Za-z_]\w*(?:(?:->|\.)\w+)*)\s*\)\s*;(?P<r>.*)$";
const DELETED: &str = r"^\s*delete\s*(?P<a>\[\s*\])?\s*(?P<n>[A-Za-z_]\w*(?:(?:->|\.)\w+)*)\s*;(?P<r>.*)$";

/// Bytes of one element of a C type, as far as the name tells (1 when it does not).
fn size_of(kind: &str, long: bool, pointer: bool) -> u64 {
    if pointer {
        return 8;
    }
    match kind {
        "short" | "int16_t" | "uint16_t" | "wchar_t" | "WORD" | "u16" | "char16_t" => 2,
        "long" if long => 8,
        "int" | "float" | "int32_t" | "uint32_t" | "DWORD" | "u32" | "unsigned" | "signed" | "long" | "char32_t" => 4,
        "double" | "int64_t" | "uint64_t" | "size_t" | "ssize_t" | "u64" | "uintptr_t" | "intptr_t" | "off_t" | "time_t" => 8,
        _ => 1,
    }
}

/// `1024`, `0x1000`, `64 * 1024`: the value of a size written with numbers only.
fn constant(expr: &str) -> Option<u64> {
    expr.split('*').try_fold(1u64, |total, part| {
        let p = part.trim().trim_end_matches(['u', 'U', 'l', 'L']);
        let value = match p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).ok()?,
            None => p.parse::<u64>().ok()?,
        };
        total.checked_mul(value)
    })
}

const STACK_LIMIT: u64 = 64 * 1024;

fn memory(cx: &Cx, fx: &Fx, hits: &mut Vec<Hit>) {
    let params = fx.params(cx);
    // a name in capitals is a constant of the build (`buf[MAX_LEN]`), whatever the list of parameters seems to say
    let uses_param = |expr: &str| params.iter().any(|p| p.chars().any(|c| c.is_ascii_lowercase()) && mentions(expr, p));
    let mut arrays: Vec<&str> = Vec::new();
    let mut followed = 0;
    // how each pointer was allocated last: `n`ew, `a`rray new, `m`alloc
    let mut allocated: HashMap<&str, u8> = HashMap::new();
    let mut previous = "";
    for &(i, code) in &fx.lines {
        let before = previous;
        if !code.trim().is_empty() {
            previous = code;
        }
        if code.trim_start().starts_with('#') {
            continue;
        }
        // ----- arrays on the stack -----
        let array = rx!(
            r"^\s*(?P<m>(?:(?:static|const|unsigned|signed|struct|volatile|register|extern|thread_local|typedef|long|short)\s+)*)(?P<t>[A-Za-z_][\w:]*)(?P<s>[\s*]+)(?P<n>[A-Za-z_]\w*)\s*(?P<d>(?:\[[^\]]*\])+)\s*(?:=|;)"
        )
        .captures(code)
        .filter(|c| !NOT_A_TYPE.contains(&&c["t"]) && !rx!(r"\b(?:static|extern|thread_local|typedef)\b").is_match(&c["m"]));
        if let Some(c) = array {
            let (name, dims) = (c.name("n").map_or("", |m| m.as_str()), c.name("d").map_or("", |m| m.as_str()));
            arrays.push(name);
            let sizes: Vec<&str> = rx!(r"\[([^\]]*)\]").captures_iter(dims).filter_map(|d| d.get(1).map(|m| m.as_str().trim())).collect();
            let known: Option<u64> = sizes.iter().try_fold(1u64, |total, s| total.checked_mul(constant(s)?));
            let element = size_of(&c["t"], c["m"].contains("long"), c["s"].contains('*'));
            match known {
                Some(n) if n.saturating_mul(element) >= STACK_LIMIT => cx.at(hits, "B056", i),
                // a size that comes from a parameter: the caller decides how much stack is taken
                None if sizes.iter().any(|s| uses_param(s)) => cx.at(hits, "B056", i),
                _ => {}
            }
        }
        if let Some(c) = rx!(r"\b(?:alloca|_alloca|__builtin_alloca)\s*\(([^;]*)").captures(code) {
            if uses_param(&c[1]) {
                cx.at(hits, "B056", i);
            }
        }
        // ----- the address of a local leaves the function -----
        if let Some(c) = rx!(r"^\s*return\s*&\s*(?P<n>[A-Za-z_]\w*)\s*(?P<r>(?:\[[^\]]*\]|\.\w+)*)\s*;").captures(code) {
            let (name, inside) = (&c["n"], !c["r"].is_empty());
            let local = arrays.contains(&name) || {
                let decl = fx.lines.iter().find(|(_, l)| declares(cx.lang, l, name)).map(|(_, l)| *l);
                match decl {
                    Some(d) => {
                        let at = uses(d, name).next().unwrap_or(0);
                        let kind = d[..at].trim_end();
                        // a reference stands for something else; `&p->x` and `&p[i]` point into what the pointer points to
                        !rx!(r"\b(?:static|extern|thread_local)\b").is_match(d) && !kind.ends_with('&') && !(inside && kind.ends_with('*'))
                    }
                    None => !inside && params.iter().any(|p| p == name) && !rx!(r"&\s*\w+\s*[,)]").is_match(fx.header),
                }
            };
            if local {
                cx.at(hits, "B055", i);
            }
        }
        if let Some(c) = rx!(r"^\s*return\s+([A-Za-z_]\w*)\s*;").captures(code) {
            // the function returns a pointer, so the array decays into the address of the stack
            let pointer = fx.header.find(fx.name).is_some_and(|at| fx.header[..at].contains('*'));
            if pointer && !fx.name.is_empty() && arrays.contains(&&c[1]) {
                cx.at(hits, "B055", i);
            }
        }
        // ----- allocations, to tell `delete` from `delete[]` from `free` -----
        if cx.lang == "cpp" {
            if let Some(c) = rx!(r"(?P<n>[A-Za-z_]\w*)\s*=\s*new\s+(?:[A-Za-z_][\w:]*(?:<[^;]*>)?[\s*&]*)(?P<k>\[)?").captures(code) {
                let m = c.name("n").expect("the name");
                if !code[..m.start()].trim_end().ends_with(['.', '>']) {
                    allocated.insert(m.as_str(), if c.name("k").is_some() { b'a' } else { b'n' });
                }
            } else if let Some(c) = rx!(r"(?P<n>[A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?(?:malloc|calloc|realloc|strdup)\s*\(").captures(code) {
                let m = c.name("n").expect("the name");
                if !code[..m.start()].trim_end().ends_with(['.', '>']) {
                    allocated.insert(m.as_str(), b'm');
                }
            }
        }
        // ----- `p = realloc(p, n)`: when it fails, the only pointer to the block is gone -----
        if let Some(c) = rx!(r"(?P<a>[A-Za-z_]\w*(?:(?:->|\.)\w+)*)\s*=\s*(?:\([^()]*\)\s*)?realloc\s*\(\s*(?P<b>[A-Za-z_]\w*(?:(?:->|\.)\w+)*)\s*,").captures(code) {
            // a copy of a pointer that somebody else still holds (a parameter, `T p = *out;`) loses nothing
            let name = &c["a"];
            let only = name.contains(['.', '>'])
                || fx.lines.iter().any(|(l, earlier)| *l < i && mentions(earlier, name) && rx!(r"=\s*(?:\([^()]*\)\s*)?(?:malloc|calloc|strdup|realloc)\s*\(").is_match(earlier) && uses(earlier, name).any(|at| matches!(how(earlier, at, name), Use::Assigned)))
                || !(declared(cx, fx, name) || params.iter().any(|p| p == name));
            if c["a"] == c["b"] && only {
                cx.at(hits, "B094", i);
            }
        }
        // ----- free of what was never allocated -----
        if rx!(r"\bfree\s*\(\s*&\s*[A-Za-z_]\w*\s*\)|\bdelete\s*(?:\[\s*\])?\s*&\s*[A-Za-z_]\w*\s*;").is_match(code) {
            cx.at(hits, "B053", i);
        }
        // ----- what happens after a `free` or a `delete` -----
        let (freed, by_delete) = match rx!(FREED).captures(code) {
            Some(c) => (Some(c), false),
            None => (rx!(DELETED).captures(code), true),
        };
        let Some(c) = freed else { continue };
        let (name, rest) = (c.name("n").map_or("", |m| m.as_str()), c.name("r").map_or("", |m| m.as_str()));
        if name == "this" || cx.lambda(i, fx) {
            continue;
        }
        if arrays.contains(&name) {
            cx.at(hits, "B053", i);
            continue;
        }
        let wrong = matches!((allocated.get(name), by_delete, c.name("a").is_some()), (Some(b'n' | b'a'), false, _) | (Some(b'm'), true, _) | (Some(b'a'), true, false) | (Some(b'n'), true, true));
        if wrong {
            cx.at(hits, "B095", i);
        }
        // `if (x) free(p);`, `else free(p);`: not every path frees it
        if rx!(r"^\s*(?:\}\s*)?(?:else|(?:else\s+)?(?:if|while|for)\b.*\))\s*$").is_match(before) {
            continue;
        }
        followed += 1;
        if followed > FOLLOWED {
            continue;
        }
        match after_free(cx, fx, name, i, rest) {
            Some((at, true)) => cx.at(hits, "B053", at),
            Some((at, false)) => cx.at(hits, "B052", at),
            None => {}
        }
    }
}

/// The first use of a pointer after it was freed on line `line`: (line, it is freed again).
fn after_free(cx: &Cx, fx: &Fx, name: &str, line: usize, rest: &str) -> Option<(usize, bool)> {
    let home = cx.block(line, fx);
    let end = cx.tree.blocks[home].close;
    let root = name.split(['.', '-']).next().unwrap_or(name);
    let following = fx.lines.iter().copied().filter(|(l, _)| *l > line && *l <= end);
    for (l, code) in std::iter::once((line, rest)).chain(following) {
        if code.trim_start().starts_with('#') {
            continue;
        }
        if l > line && cx.block(l, fx) == home && rx!(r"^\s*(?:case\b|default\s*:)").is_match(code) {
            return None;
        }
        if root != name && uses(code, root).any(|at| how(code, at, root) == Use::Assigned) {
            return None;
        }
        for at in uses(code, name) {
            let before = code[..at].trim_end();
            let after = code[at + name.len()..].trim_start();
            // `&p`: whoever receives it may give it a new value
            if before.ends_with('&') && !before.ends_with("&&") {
                return None;
            }
            if rx!(r"(?:\bfree|\bkfree|\bg_free|\bxfree)\s*\(\s*$|\bdelete\s*(?:\[\s*\])?\s*$").is_match(before) && after.starts_with([')', ';']) {
                return Some((l, true));
            }
            let deref = before.strip_suffix('*').is_some_and(|b| !b.trim_end().chars().next_back().is_some_and(|c| is_word(c) || c == ')' || c == ']'));
            if deref || after.starts_with('[') {
                return Some((l, false));
            }
            match how(code, at, name) {
                Use::Assigned => return None,
                Use::Member(..) | Use::Moved | Use::Returned => return Some((l, false)),
                Use::Arg(callee) if !matches!(tail(callee), "sizeof" | "if" | "while" | "for" | "switch" | "assert" | "") => return Some((l, false)),
                _ => {}
            }
        }
        if l > line && cx.block(l, fx) == home && rx!(r"^\s*(?:return|break|continue|goto|exit|abort|throw)\b").is_match(code) {
            return None;
        }
    }
    None
}

/// C#: `stackalloc` with a size that nothing in the function limits.
fn stackalloc(cx: &Cx, fx: &Fx, hits: &mut Vec<Hit>) {
    for &(i, code) in &fx.lines {
        let Some(c) = rx!(r"\bstackalloc\s+[\w.<>?]+\s*\[\s*([^\]]+?)\s*\]").captures(code) else { continue };
        // a variable: a name that starts in lower case (constants and types start in upper case)
        let Some(var) = rx!(r"(?:^|[^\w.])([a-z_]\w*)").captures(&c[1]).and_then(|v| v.get(1)).map(|m| m.as_str()) else { continue };
        if matches!(var, "sizeof" | "checked" | "unchecked" | "int" | "uint" | "long") {
            continue;
        }
        let limited = |line: &str| {
            line.contains("Math.Min(") && mentions(line, var)
                || uses(line, var).any(|at| {
                    let after = line[at + var.len()..].trim_start();
                    let after = after.strip_prefix(".Length").or_else(|| after.strip_prefix(".Count")).unwrap_or(after).trim_start();
                    let before = line[..at].trim_end();
                    after.starts_with(['<', '>']) || ((before.ends_with('<') || before.ends_with('>') || before.ends_with("<=") || before.ends_with(">=")) && !before.ends_with("=>"))
                })
        };
        if !fx.lines.iter().any(|(l, text)| *l <= i && limited(text)) {
            cx.at(hits, "B056", i);
        }
    }
}

// ---------- locks ----------

struct Acquire {
    line: usize,
    name: String,
    read: bool,
    /// A statement of its own (`mu.Lock()`), not a test (`if (lock.tryLock())`).
    plain: bool,
    /// Written as a member of the object the function belongs to: `this.x`, `self.x`, `s.mu`.
    own: bool,
}

struct Release {
    line: usize,
    name: String,
    /// It runs on every way out: `finally`, `defer`.
    safe: bool,
    /// It runs when the function ends, not where it is written.
    deferred: bool,
}

/// A stretch of a function where a lock is held.
struct Held {
    name: String,
    from: usize,
    to: usize,
    read: bool,
    /// Taken by a block that can be entered again by the same thread (`lock`, `synchronized`).
    block: bool,
    /// The lock is a member of the object the function belongs to.
    own: bool,
}

struct Locks {
    acquires: Vec<Acquire>,
    releases: Vec<Release>,
    held: Vec<Held>,
}

impl Locks {
    fn holds(&self, line: usize) -> bool {
        self.held.iter().any(|h| line > h.from && line <= h.to)
    }
}

/// The lock as written, without what changes from one place to another: `this.`, `&`, spaces.
fn lock_name(text: &str, receiver: Option<&str>) -> String {
    let s: String = text.trim().trim_start_matches(['&', '*']).split_whitespace().collect();
    let s = ["this.", "self.", "this->"].iter().find_map(|p| s.strip_prefix(p)).unwrap_or(&s);
    let s = receiver.and_then(|r| s.strip_prefix(r)).and_then(|r| r.strip_prefix('.')).unwrap_or(s);
    s.to_string()
}

/// Is the lock written as a member of the object itself (`this`, `this.x`, `self.x`, `s.mu` in a method of `s`)?
fn own_lock(text: &str, receiver: Option<&str>) -> bool {
    let s: String = text.trim().trim_start_matches(['&', '*']).split_whitespace().collect();
    matches!(s.as_str(), "this" | "self") || ["this.", "self.", "cls.", "this->"].iter().any(|p| s.starts_with(p)) || receiver.is_some_and(|r| s.strip_prefix(r).is_some_and(|rest| rest.starts_with('.')))
}

/// Go: the receiver of a method, `(variable, type)`.
fn receiver<'x>(cx: &Cx, fx: &Fx<'x>) -> Option<(&'x str, &'x str)> {
    if cx.lang != "go" {
        return None;
    }
    let c = rx!(r"^func\s*\(\s*(\w+)\s+\*?(\w+)").captures(fx.header)?;
    Some((c.get(1)?.as_str(), c.get(2)?.as_str()))
}

/// Where the functions of a class share their locks and fields: the class, or the type of the receiver.
fn scope_of(cx: &Cx, fx: &Fx) -> Option<String> {
    match cx.lang {
        "go" => receiver(cx, fx).map(|(_, kind)| kind.to_string()),
        _ => fx.class.map(|c| c.to_string()),
    }
}

fn lock_calls(cx: &Cx, fx: &Fx) -> (Vec<Acquire>, Vec<Release>) {
    let (mut acquires, mut releases) = (Vec::new(), Vec::new());
    let recv = receiver(cx, fx).map(|r| r.0);
    let lockish = |name: &str| rx!(r"(?i)lock|mutex|mtx|sem|gate").is_match(tail(name));
    for &(i, code) in &fx.lines {
        let t = code.trim_start();
        let deferred = t.starts_with("defer") || cx.lambda(i, fx) || cx.around(i, fx).any(|b| b.header.starts_with("defer"));
        let safe = deferred || cx.under(i, fx, &[Kind::Finally]);
        let starts = |at: usize| code[..at].trim().is_empty() || code[..at].trim() == "await";
        let mut take = |name: &str, at: usize, read: bool| acquires.push(Acquire { line: i, name: lock_name(name, recv), read, plain: starts(at), own: own_lock(name, recv) });
        let mut give = |name: &str| releases.push(Release { line: i, name: lock_name(name, recv), safe, deferred });
        match cx.lang {
            "java" | "kt" | "cpp" => {
                for c in rx!(r"(?P<n>[\w$]+(?:\.[\w$]+|\(\))*)\.(?P<m>lock|lockInterruptibly|tryLock|unlock)\s*\(").captures_iter(code) {
                    let (name, m) = (c.name("n").expect("the lock"), &c["m"]);
                    match m {
                        "unlock" => give(name.as_str()),
                        _ => take(name.as_str(), if m == "tryLock" { code.len() } else { name.start() }, name.as_str().contains("eadLock")),
                    }
                }
            }
            "cs" => {
                for c in rx!(r"\bMonitor\.(?P<m>Enter|TryEnter|Exit)\s*\(\s*(?P<n>[^,)]+)").captures_iter(code) {
                    let whole = c.get(0).expect("the call");
                    match &c["m"] {
                        "Exit" => give(&c["n"]),
                        m => take(&c["n"], if m == "Enter" { whole.start() } else { code.len() }, false),
                    }
                }
                for c in rx!(r"(?P<n>[\w.]+)\.(?P<m>Wait|WaitAsync|Release|WaitOne|ReleaseMutex|Enter(?:Read|Write|UpgradeableRead)Lock|Exit(?:Read|Write|UpgradeableRead)Lock)\s*\(").captures_iter(code) {
                    let (name, m) = (c.name("n").expect("the lock"), &c["m"]);
                    if !lockish(name.as_str()) {
                        continue;
                    }
                    match m {
                        "Release" | "ReleaseMutex" => give(name.as_str()),
                        m if m.starts_with("Exit") => give(name.as_str()),
                        m => take(name.as_str(), name.start(), m == "EnterReadLock"),
                    }
                }
            }
            "go" => {
                for c in rx!(r"(?P<n>[\w.]+)\.(?P<m>Lock|RLock|Unlock|RUnlock)\(\)").captures_iter(code) {
                    let (name, m) = (c.name("n").expect("the lock"), &c["m"]);
                    match m {
                        "Unlock" | "RUnlock" => give(name.as_str()),
                        _ => take(name.as_str(), name.start(), m == "RLock"),
                    }
                }
            }
            "py" => {
                for c in rx!(r"(?P<n>[\w.]+)\.(?P<m>acquire|release)\s*\((?P<a>\s*\))?").captures_iter(code) {
                    let (name, m) = (c.name("n").expect("the lock"), &c["m"]);
                    if !rx!(r"(?i)lock|mutex|sem|cond|cv").is_match(tail(name.as_str())) {
                        continue;
                    }
                    match m {
                        "release" => give(name.as_str()),
                        _ => take(name.as_str(), if c.name("a").is_some() { name.start() } else { code.len() }, false),
                    }
                }
            }
            _ => {}
        }
        if matches!(cx.lang, "c" | "cpp") {
            let calls = rx!(
                r"\b(?P<f>pthread_mutex_lock|pthread_rwlock_rdlock|pthread_rwlock_wrlock|pthread_spin_lock|mtx_lock|EnterCriticalSection|mutex_lock|spin_lock|g_mutex_lock|pthread_mutex_unlock|pthread_rwlock_unlock|pthread_spin_unlock|mtx_unlock|LeaveCriticalSection|mutex_unlock|spin_unlock|g_mutex_unlock)\s*\(\s*(?P<n>[^()]+?)\s*\)"
            );
            for c in calls.captures_iter(code) {
                let (whole, f) = (c.get(0).expect("the call"), &c["f"]);
                if f.contains("unlock") || f.starts_with("Leave") {
                    give(&c["n"]);
                } else {
                    take(&c["n"], whole.start(), f.contains("rdlock"));
                }
            }
        }
    }
    // C++: what a `unique_lock` locks and unlocks is released by the guard itself
    if cx.lang == "cpp" {
        acquires.retain(|a| !fx.lines.iter().any(|(_, c)| c.contains("unique_lock") && mentions(c, &a.name)));
    }
    (acquires, releases)
}

fn held(cx: &Cx, fx: &Fx, acquires: &[Acquire], releases: &[Release]) -> Vec<Held> {
    let mut out = Vec::new();
    let recv = receiver(cx, fx).map(|r| r.0);
    for b in cx.blocks_of(fx) {
        let block = &cx.tree.blocks[b];
        match block.kind {
            Kind::Lock => out.push(Held { name: lock_name(&block.cond, recv), from: block.head, to: block.close, read: false, block: true, own: own_lock(&block.cond, recv) }),
            Kind::Using if cx.lang == "py" => {
                for part in block.cond.split(',') {
                    let lock = part.split(" as ").next().unwrap_or("").trim();
                    if rx!(r"(?i)^[\w.]*(?:lock|mutex|mtx)\w*$").is_match(lock) {
                        out.push(Held { name: lock_name(lock, recv), from: block.head, to: block.close, read: false, block: false, own: own_lock(lock, recv) });
                    }
                }
            }
            _ => {}
        }
    }
    if cx.lang == "java" && rx!(r"\bsynchronized\b").is_match(fx.header) {
        out.push(Held { name: "this".to_string(), from: cx.tree.blocks[fx.block].head, to: fx.end, read: false, block: true, own: true });
    }
    for a in acquires {
        let after = || releases.iter().filter(|r| r.name == a.name && r.line > a.line);
        // held up to the first release that is written after it; a deferred one runs at the end of the function
        let to = match after().filter(|r| !r.deferred).map(|r| r.line).min() {
            Some(line) => line,
            None if after().next().is_some() => fx.end,
            // never released here: where it stops being held is not in this function
            None => continue,
        };
        out.push(Held { name: a.name.clone(), from: a.line, to, read: a.read, block: matches!(cx.lang, "java" | "kt" | "cs"), own: a.own });
    }
    for &(i, code) in &fx.lines {
        let end = cx.tree.blocks[cx.block(i, fx)].close;
        match cx.lang {
            "cpp" => {
                let Some(c) = rx!(r"\b(?:std::)?(lock_guard|unique_lock|scoped_lock|shared_lock)\s*(?:<[^>]*>)?\s+\w+\s*[({]\s*([^(){}]+)[)}]").captures(code) else { continue };
                if rx!(r"defer_lock|try_to_lock|adopt_lock").is_match(&c[2]) {
                    continue;
                }
                for mutex in c[2].split(',') {
                    out.push(Held { name: lock_name(mutex, recv), from: i, to: end, read: &c[1] == "shared_lock", block: false, own: true });
                }
            }
            "rs" => {
                let Some(c) = rx!(r"^\s*let\s+(?:mut\s+)?(\w+)\s*=\s*([\w.]+)\.(lock|read|write)\(\)(?:\.await)?(?:\.unwrap\(\)|\.expect\([^)]*\)|\?)?\s*;").captures(code) else { continue };
                let guard = &c[1];
                if guard == "_" {
                    continue;
                }
                let dropped = fx.lines.iter().find(|(l, text)| *l > i && *l <= end && text.contains("drop(") && mentions(text, guard)).map(|(l, _)| *l);
                out.push(Held { name: lock_name(&c[2], recv), from: i, to: dropped.unwrap_or(end), read: &c[3] == "read", block: false, own: true });
            }
            _ => {}
        }
    }
    out
}

/// A lock on an object that the function has just made and shows to nobody: every call locks an object of
/// its own, so no two threads ever wait on the same one. What can be read on the line of the lock alone
/// (`lock (new object())`, a literal, a boxed value) is the finding of another rule (B065) and is left to it.
fn local_locks(cx: &Cx, fx: &Fx, hits: &mut Vec<Hit>) {
    if !matches!(cx.lang, "cs" | "java" | "kt" | "py") {
        return;
    }
    let tree = cx.tree;
    // straight in the body of the function: not in a callback, which another thread may run
    let plain = |b: usize| {
        tree.ancestors(b).skip(1).take_while(|a| *a != fx.block).all(|a| matches!(tree.blocks[a].kind, Kind::If | Kind::ElseIf | Kind::Else | Kind::Loop | Kind::Switch | Kind::Try | Kind::Catch | Kind::Finally | Kind::Lock | Kind::Using))
    };
    // (name, line) of the locks on a plain name
    let locked: Vec<(&str, usize)> = tree
        .descendants(fx.block)
        .into_iter()
        .filter_map(|b| {
            let block = &tree.blocks[b];
            let name = block.cond.trim();
            let lock = matches!((block.kind, cx.lang), (Kind::Lock, "cs" | "java" | "kt") | (Kind::Using, "py"));
            let starts = rx!(r"^\s*(?:\}\s*)?(?:lock|synchronized|with|async\s+with)\b").is_match(tree.code(block.head));
            (lock && starts && !name.is_empty() && name.chars().all(is_word) && plain(b)).then_some((name, block.head))
        })
        .collect();
    let mut seen: HashSet<&str> = HashSet::new();
    for &(name, first) in &locked {
        if !seen.insert(name) {
            continue;
        }
        // made in this function, as an object of its own
        let Some(made) = fx.lines.iter().find(|(_, c)| declares(cx.lang, c, name)).filter(|(i, c)| *i < first && fresh_lock(cx.lang, c, name)).map(|(i, _)| *i) else { continue };
        // and seen by nothing else: every other place where the name is written is a lock on it
        let alone = (tree.blocks[fx.block].head..=fx.end).all(|i| match uses(tree.code(i), name).count() {
            0 => true,
            1 => i == made || locked.iter().any(|(n, at)| *n == name && *at == i),
            _ => false,
        });
        if alone {
            cx.at(hits, "B091", first);
        }
    }
}

/// Does the line give the name a new object that is good for nothing but locking?
fn fresh_lock(lang: &str, code: &str, name: &str) -> bool {
    let Some(at) = uses(code, name).next() else { return false };
    let (before, after) = (code[..at].trim_end(), &code[at + name.len()..]);
    match lang {
        "cs" => {
            rx!(r"^\s*=\s*new\s+(?:System\.)?(?:[oO]bject|(?:Threading\.)?Lock)\s*\(\s*\)\s*;\s*$").is_match(after)
                || (rx!(r"^\s*=\s*new\s*\(\s*\)\s*;\s*$").is_match(after) && matches!(last_word(before), "object" | "Object" | "Lock"))
        }
        "java" => rx!(r"^\s*=\s*new\s+Object\s*\(\s*\)\s*;\s*$").is_match(after),
        "kt" => rx!(r"^\s*=\s*(?:Any|Object)\s*\(\s*\)\s*;?\s*$").is_match(after),
        _ => rx!(r"^\s*=\s*(?:threading\.|multiprocessing\.)?R?Lock\s*\(\s*\)\s*$").is_match(after),
    }
}

fn locks(cx: &Cx, fns: &[Fx], hits: &mut Vec<Hit>) {
    if !matches!(cx.lang, "cs" | "java" | "kt" | "go" | "c" | "cpp" | "py" | "rs") {
        return;
    }
    let text = cx.tree.ctx.text;
    if !rx!(r"(?i)lock|synchronized|mutex|monitor|semaphore|acquire|guarded|CriticalSection|wait\s*\(").is_match(text) {
        return;
    }
    let all: Vec<Locks> = fns
        .iter()
        .map(|fx| {
            let (acquires, releases) = lock_calls(cx, fx);
            let held = held(cx, fx, &acquires, &releases);
            Locks { acquires, releases, held }
        })
        .collect();
    let released: HashSet<&str> = all.iter().flat_map(|l| l.releases.iter().map(|r| r.name.as_str())).collect();
    // the same thread may take these locks again without blocking
    let reentrant = match cx.lang {
        "go" | "rs" => false,
        "py" => text.contains("RLock"),
        "c" | "cpp" => text.contains("recursive_mutex") || text.contains("PTHREAD_MUTEX_RECURSIVE"),
        _ => true,
    };
    // (scope, first lock, second lock) -> line where the second one is taken
    let mut orders: HashMap<(String, String, String), usize> = HashMap::new();
    for (fx, l) in fns.iter().zip(&all) {
        unreleased(cx, fx, l, &released, hits);
        let scope = scope_of(cx, fx).unwrap_or_default();
        // one finding per line, however many locks are around it
        let mut again: HashSet<usize> = HashSet::new();
        for outer in &l.held {
            for inner in l.held.iter().filter(|h| h.from > outer.from && h.from <= outer.to) {
                if inner.name != outer.name {
                    orders.entry((scope.clone(), outer.name.clone(), inner.name.clone())).or_insert(inner.from);
                } else if inner.block && outer.block {
                    if again.insert(inner.from) {
                        cx.at(hits, "C097", inner.from);
                    }
                } else if !reentrant && !inner.block && !outer.block && !(inner.read && outer.read) && cx.within(cx.block(inner.from, fx), cx.block(outer.from, fx)) && again.insert(inner.from) {
                    cx.at(hits, "B090", inner.from);
                }
            }
        }
        let sleeps = match cx.lang {
            "cs" => rx!(r"\bThread\.Sleep\s*\("),
            "java" | "kt" => rx!(r"\bThread\.sleep\s*\(|\bTimeUnit\.\w+\.sleep\s*\("),
            "go" => rx!(r"\btime\.Sleep\s*\("),
            "py" => rx!(r"\btime\.sleep\s*\("),
            "rs" => rx!(r"\bthread::sleep\s*\("),
            _ => rx!(r"\b(?:sleep|usleep|nanosleep|Sleep|sleep_for|sleep_until)\s*\("),
        };
        for &(i, code) in &fx.lines {
            if cx.lambda(i, fx) {
                continue;
            }
            if sleeps.is_match(code) && l.holds(i) {
                cx.at(hits, "B093", i);
            }
            // a wait wakes up for no reason now and then: the condition has to be tested again, in a loop
            let waits = match cx.lang {
                "java" => l.holds(i) && rx!(r"(?:^|[^\w.])(?:this\.)?wait\s*\(\s*\)|\b[\w.]+\.(?:wait|await)\s*\(\s*\)").is_match(code),
                "cs" => rx!(r"\bMonitor\.Wait\s*\(\s*[^,()]+\)").is_match(code),
                "py" => rx!(r"(?i)\b[\w.]*(?:cond|cv)\w*\.wait\s*\(\s*\)").is_match(code),
                "go" => rx!(r"(?i)\b[\w.]*cond\w*\.Wait\(\)").is_match(code),
                "c" => rx!(r"\b(?:pthread_cond_wait|cnd_wait)\s*\(").is_match(code),
                "cpp" => rx!(r"\bpthread_cond_wait\s*\(|(?i)\b\w*(?:cv|cond)\w*\.wait\s*\(\s*\w+\s*\)").is_match(code),
                _ => false,
            };
            // Java: a wait that is the first thing under an `if` is the finding of another rule (B066), which
            // reads the two together; the expression is the one of that rule
            let under_if = waits && cx.lang == "java" && {
                let above = fx.lines.iter().rev().find(|(j, c)| *j < i && !c.trim().is_empty()).map_or("", |(_, c)| *c);
                let both = format!("{above}\n{code}");
                rx!(r"\bif\s*\((?:[^(){};]|\([^(){};]*\))*\)\s*\{?\s*(?:[\w.]+\.)?wait\s*\(\s*\d*\s*\)\s*;").find_iter(&both).any(|m| m.end() > above.len() + 1)
            };
            // `goto retry` is a loop too
            if waits && !under_if && !cx.in_loop(i, fx) && !fx.lines.iter().any(|(_, c)| rx!(r"\bgoto\b").is_match(c)) {
                cx.at(hits, "B092", i);
            }
        }
        local_locks(cx, fx, hits);
    }
    for ((scope, a, b), line) in &orders {
        if a < b {
            if let Some(other) = orders.get(&(scope.clone(), b.clone(), a.clone())) {
                cx.named(hits, "B061", *line.max(other), &format!("{a} / {b}"));
            }
        }
    }
    shared_fields(cx, fns, &all, hits);
    guarded_fields(cx, fns, &all, hits);
}

/// B060: a lock taken by a call and not released on every way out of the function.
fn unreleased(cx: &Cx, fx: &Fx, l: &Locks, released: &HashSet<&str>, hits: &mut Vec<Hit>) {
    let throws = matches!(cx.lang, "cs" | "java" | "kt" | "py");
    for a in l.acquires.iter().filter(|a| a.plain).take(FOLLOWED) {
        if cx.lambda(a.line, fx) {
            continue;
        }
        let after: Vec<&Release> = l.releases.iter().filter(|r| r.name == a.name && r.line > a.line).collect();
        if after.iter().any(|r| r.safe) {
            continue;
        }
        let Some(first) = after.first() else {
            // released by another function of the file, or by the caller of a function made to take the lock
            let handed = released.contains(a.name.as_str()) || rx!(r"(?i)lock|acquire|enter|begin|wait|take").is_match(fx.name) || fx.lines.iter().any(|(_, c)| rx!(r"\breturn\b").is_match(c) && c.contains(a.name.as_str()));
            // `x.Wait()` is also how an event, a task or a rate limiter is waited for: without a release anywhere, only a declared lock counts
            let known = cx.lang != "cs" || {
                let name = tail(&a.name);
                cx.tree.ctx.code.iter().any(|c| c.contains(name) && rx!(r"\b(?:SemaphoreSlim|Semaphore|Mutex|ReaderWriterLockSlim|ReaderWriterLock|SpinLock)\b").is_match(c)) || fx.lines.iter().any(|(i, c)| *i == a.line && c.contains("Monitor."))
            };
            if !handed && known {
                cx.at(hits, "B060", a.line);
            }
            continue;
        };
        let lines: Vec<(usize, bool)> = after.iter().map(|r| (r.line, false)).collect();
        if let Some(at) = leak_path(cx, fx, &a.name, a.line, &lines, false) {
            cx.at(hits, "B060", at);
        } else if throws && fx.lines.iter().any(|(i, c)| *i > a.line && *i < first.line && calls(c)) {
            cx.at(hits, "B060", a.line);
        }
    }
}

/// Functions that run before the object is shared, or after nobody else uses it.
fn setup(cx: &Cx, fx: &Fx) -> bool {
    let class = fx.class.map_or("", |c| cx.tree.blocks[c].name.as_str());
    fx.name == class || rx!(r"(?i)^(?:__\w+__|init|initialize|setup|dispose|close|finalize|destroy|shutdown|reset|clear|start|stop|configure|load|main)\w*$").is_match(fx.name)
}

/// Functions that say in their name that the caller already holds the lock.
fn caller_locks(fx: &Fx) -> bool {
    rx!(r"(?i)(?:locked|nolock|unsafe|unlocked|internal|core|impl)$").is_match(fx.name)
}

/// `field = ...`, `this.field++`, `s.count += 1`: the field a statement writes to.
fn written_field<'x>(code: &'x str, owner: Option<&str>) -> Option<&'x str> {
    let t = code.trim_start();
    let t = match owner {
        Some(o) => t.strip_prefix(o)?.strip_prefix('.')?,
        None => t.strip_prefix("this.").unwrap_or(t),
    };
    let end = t.find(|c: char| !is_word(c)).filter(|e| *e > 0)?;
    let rest = t[end..].trim_start();
    let rest = if rest.starts_with('[') { rest.find(']').map(|e| rest[e + 1..].trim_start())? } else { rest };
    let writes = (rest.starts_with('=') && !rest.starts_with("==") && !rest.starts_with("=>")) || ["++", "--", "+=", "-=", "*=", "/=", "|=", "&=", "^="].iter().any(|op| rest.starts_with(op));
    writes.then_some(&t[..end])
}

/// B063: a field written with the lock in one method and without it in another.
fn shared_fields(cx: &Cx, fns: &[Fx], all: &[Locks], hits: &mut Vec<Hit>) {
    if !matches!(cx.lang, "cs" | "java" | "kt" | "go" | "py") || all.iter().all(|l| l.held.is_empty()) {
        return;
    }
    // every statement that writes to what may be a field: (scope, name, function, line, lock held, written as `this.x`, the lock is the class's own)
    let mut writes: Vec<(String, &str, usize, usize, bool, bool, bool)> = Vec::new();
    for (n, (fx, l)) in fns.iter().zip(all).enumerate() {
        let Some(scope) = scope_of(cx, fx) else { continue };
        // methods defined under a condition (`if windows: def kill(self)`) belong to another variant of the class
        let variant = cx.tree.blocks[fx.block].parent.filter(|p| matches!(cx.tree.blocks[*p].kind, Kind::If | Kind::ElseIf | Kind::Else)).map_or(String::new(), |p| p.to_string());
        let scope = format!("{scope}/{variant}");
        let owner = match cx.lang {
            "go" => receiver(cx, fx).map(|r| r.0),
            "py" => Some("self"),
            _ => None,
        };
        for &(i, code) in &fx.lines {
            let Some(field) = written_field(code, owner) else { continue };
            let held = l.holds(i);
            // the lock of another object (an iterator that takes the lock of its collection) says nothing about the fields of this one
            let own = l.held.iter().filter(|h| i > h.from && i <= h.to).any(|h| h.own || (matches!(cx.lang, "java" | "cs" | "kt") && in_class(cx, fx, tail(&h.name))));
            if held || !cx.lambda(i, fx) {
                writes.push((scope.clone(), field, n, i, held, owner.is_some() || code.trim_start().starts_with("this."), own));
            }
        }
    }
    // (scope, field) -> a function that writes it with a lock held
    let mut locked: HashMap<(&str, &str), usize> = HashMap::new();
    for (scope, field, n, _, held, explicit, own) in &writes {
        if *held && *own && (*explicit || is_field(cx, &fns[*n], field)) {
            locked.entry((scope.as_str(), *field)).or_insert(*n);
        }
    }
    // what the file calls with a lock held: a helper like that runs under the lock of its caller
    let mut under_lock: HashSet<&str> = HashSet::new();
    for (g, l) in fns.iter().zip(all).filter(|(_, l)| !l.held.is_empty()) {
        for &(_, c) in g.lines.iter().filter(|(i, _)| l.holds(*i)) {
            under_lock.extend(rx!(r"([A-Za-z_$][\w$]*)\s*\(").captures_iter(c).filter_map(|m| m.get(1)).map(|m| m.as_str()));
        }
    }
    let mut reported: HashSet<(&str, &str)> = HashSet::new();
    // functions that already have a finding: one is enough to send somebody there
    let mut busy: HashSet<usize> = HashSet::new();
    for (scope, field, n, line, held, explicit, _) in &writes {
        let key = (scope.as_str(), *field);
        let Some(&with_lock) = locked.get(&key) else { continue };
        let fx = &fns[*n];
        if *held || with_lock == *n || setup(cx, fx) || caller_locks(fx) || reported.contains(&key) || !(*explicit || is_field(cx, fx, field)) {
            continue;
        }
        // a private helper is called by code that holds the lock; a function that locks part of itself chose what to protect
        let open = match cx.lang {
            "java" | "cs" => rx!(r"\bpublic\b").is_match(fx.header),
            "kt" => !rx!(r"\b(?:private|protected|internal)\b").is_match(fx.header),
            "go" => fx.name.starts_with(|c: char| c.is_ascii_uppercase()),
            _ => !fx.name.starts_with('_'),
        };
        if !open || !all[*n].held.is_empty() || !all[*n].acquires.is_empty() || busy.contains(n) {
            continue;
        }
        busy.insert(*n);
        // a helper that the class only calls with the lock held
        if under_lock.contains(fx.name) {
            continue;
        }
        reported.insert(key);
        cx.at(hits, "B063", *line);
    }
}

/// Is the name declared in the body of the class of the function (and not inside one of its functions)?
fn in_class(cx: &Cx, fx: &Fx, name: &str) -> bool {
    let Some(class) = fx.class else { return false };
    let block = &cx.tree.blocks[class];
    (block.open..=block.close).filter(|i| cx.tree.block_at(*i) == Some(class)).any(|i| declares(cx.lang, cx.tree.code(i), name))
}

/// Is the name a field of the class of the function: declared in the class, and not a local or a parameter?
fn is_field(cx: &Cx, fx: &Fx, name: &str) -> bool {
    let Some(class) = fx.class else { return false };
    if fx.params(cx).iter().any(|p| p == name) || declared(cx, fx, name) {
        return false;
    }
    let block = &cx.tree.blocks[class];
    (block.open..=block.close).filter(|i| cx.tree.block_at(*i) == Some(class)).map(|i| cx.tree.code(i)).any(|code| declares(cx.lang, code, name) && !rx!(r"\b(?:volatile|final|readonly|const|val)\b|Atomic|Concurrent|ThreadLocal|ThreadStatic").is_match(code))
}

/// B064: a field that says which lock guards it, used where that lock is not held.
fn guarded_fields(cx: &Cx, fns: &[Fx], all: &[Locks], hits: &mut Vec<Hit>) {
    let ctx = cx.tree.ctx;
    if !rx!(r"(?i)guarded[ _-]?by").is_match(ctx.text) {
        return;
    }
    for (i, raw) in ctx.lines.iter().enumerate() {
        let Some(c) = rx!(r#"(?i)guarded[ _-]?by\s*[(:=]?\s*(?:nameof\s*\(\s*)?["'`]?\s*([A-Za-z_][\w.>-]*)"#).captures(raw) else { continue };
        let lock = lock_name(&c[1], None);
        // the field is declared on this line, or on the next line that has code
        let code = cx.tree.code(i);
        let own = rx!(r"@?\[?GuardedBy\s*\([^)]*\)\]?|GUARDED_BY\s*\([^)]*\)").replace(code, "");
        let (at, decl) = if own.trim().is_empty() {
            let Some(next) = (i + 1..ctx.code.len().min(i + 4)).find(|j| !cx.tree.code(*j).trim().is_empty() && !cx.tree.code(*j).trim_start().starts_with(['@', '['])) else { continue };
            (next, cx.tree.code(next).to_string())
        } else {
            (i, own.to_string())
        };
        let field = match cx.lang {
            "py" => rx!(r"^\s*(?:self\.)?(\w+)\s*(?::[^=]+)?=").captures(&decl),
            "go" => rx!(r"^\s*(\w+)\s+\S").captures(&decl),
            "kt" | "scala" | "rs" => rx!(r"\b(?:val|var|let)\s+(\w+)|^\s*(?:pub\s+)?(\w+)\s*:").captures(&decl),
            _ => rx!(r"([A-Za-z_]\w*)\s*(?:=[^=]|;|\{|$)").captures(&decl).filter(|_| !rx!(r"\)\s*(?:\{|;|$)").is_match(&decl)),
        };
        let Some(field) = field.and_then(|c| c.get(1).or_else(|| c.get(2))).map(|m| m.as_str().to_string()) else { continue };
        let home = cx.tree.block_at(at);
        let class = home.and_then(|b| cx.tree.ancestors(b).find(|a| cx.tree.blocks[*a].kind == Kind::Class));
        let kind = class.map(|c| cx.tree.blocks[c].name.clone());
        'functions: for (fx, l) in fns.iter().zip(all) {
            let inside = match cx.lang {
                "go" => receiver(cx, fx).map(|r| r.1.to_string()) == kind && kind.is_some(),
                "cpp" if class.is_none() => true,
                _ => class.is_some() && fx.class == class,
            };
            if !inside || setup(cx, fx) || caller_locks(fx) || rx!(r"(?i)guarded|REQUIRES|LOCKS_REQUIRED").is_match(fx.header) || fx.params(cx).contains(&field) {
                continue;
            }
            let written = match (cx.lang, receiver(cx, fx)) {
                ("go", Some((var, _))) => format!("{var}.{field}"),
                ("py", _) => format!("self.{field}"),
                _ => field.clone(),
            };
            if written == field && declared(cx, fx, &field) {
                continue;
            }
            for &(j, code) in &fx.lines {
                let used = mentions(code, &written) || (written == field && (code.contains(&format!("this.{field}")) || code.contains(&format!("this->{field}"))) && uses(code, &format!("this.{field}")).chain(uses(code, &format!("this->{field}"))).next().is_some());
                if !used || j == at {
                    continue;
                }
                let covered = l.held.iter().any(|h| j > h.from && j <= h.to && tail(&h.name) == tail(&lock));
                if !covered {
                    cx.at(hits, "B064", j);
                    break 'functions;
                }
            }
        }
    }
}

// ---------- async code ----------

fn is_async(cx: &Cx, header: &str) -> bool {
    match cx.lang {
        "kt" => rx!(r"\bsuspend\b").is_match(header),
        _ => rx!(r"\basync\b").is_match(header),
    }
}

/// What a function runs itself: its body without the functions and callbacks written inside it.
fn own_lines<'t>(cx: &Cx<'t, '_>, block: usize) -> Vec<(usize, &'t str)> {
    let tree = cx.tree;
    let open = tree.blocks[block].open;
    tree.body_code(block).filter(|(i, _)| *i == open || tree.block_at(*i).and_then(|b| tree.func_of(b)) == Some(block)).collect()
}

fn async_code(cx: &Cx, fns: &[Fx], hits: &mut Vec<Hit>) {
    let ctx = cx.tree.ctx;
    if !matches!(cx.lang, "cs" | "js" | "py" | "rs" | "kt") || !rx!(r"\b(?:async|suspend)\b").is_match(ctx.text) {
        return;
    }
    // the async functions of the file; a name that a function that is not async also has tells nothing
    let mut names: HashMap<&str, bool> = HashMap::new();
    for fx in fns {
        let awaitable = is_async(cx, fx.header) && !rx!(r"\basync\s+void\b").is_match(fx.header);
        names.entry(fx.name).and_modify(|all| *all &= awaitable).or_insert(awaitable);
    }
    // in a command-line tool, blocking the only thing that runs is not a problem: in JavaScript only a file
    // that answers requests counts
    let script = cx.lang == "js"
        && (ctx.text.starts_with("#!")
            || rx!(r"\bprocess\.(?:argv|exit)\b").is_match(ctx.text)
            || rx!(r"(?i)(?:^|[/\\])(?:scripts?|tools?|bin|build|tasks|cli|migrations?|seeds?)[/\\]|gulpfile|webpack|rollup|vite\.config|\.config\.").is_match(ctx.file)
            || !rx!(r"\b(?:express|fastify|koa|hapi|restify)\b|@nestjs/|@(?:Injectable|Controller|Resolver)\s*\(|\bcreateServer\s*\(|\b(?:req|request)\s*,\s*(?:res|reply|response)\b|\bNext(?:Request|Response)\b|\bAPIGatewayProxy|\bexports\.handler\b|\bctx\.(?:body|request)\b").is_match(ctx.text));
    for (b, block) in cx.tree.blocks.iter().enumerate() {
        if !matches!(block.kind, Kind::Func | Kind::Lambda) || !is_async(cx, &block.header) {
            continue;
        }
        let lines = own_lines(cx, b);
        // after `await Task.WhenAll(...)` the results are there: `.Result` does not block
        let waited = lines.iter().any(|(_, c)| rx!(r"\bWhenAll\b|\bWhenAny\b|\.IsCompleted").is_match(c));
        let mut previous = "";
        for &(i, code) in &lines {
            let before = previous;
            if !code.trim().is_empty() {
                previous = code;
            }
            let blocking = match cx.lang {
                "cs" => {
                    rx!(r"\.GetAwaiter\(\)\s*\.GetResult\(\)|\bThread\.Sleep\s*\(|\.Wait\(\s*\)|\bTask\.WaitAll\s*\(|\bTask\.WaitAny\s*\(").is_match(code)
                        || (!waited && rx!(r"Async\((?:[^()]|\([^()]*\))*\)\s*\.Result\b|\b\w*[tT]ask\w*\.Result\b").is_match(code))
                }
                "py" => {
                    !rx!(r"to_thread|run_in_executor").is_match(code)
                        && rx!(r"\btime\.sleep\s*\(|\brequests\.(?:get|post|put|delete|patch|head|request)\s*\(|\bsubprocess\.(?:run|call|check_output|check_call)\s*\(|\burllib\.request\.urlopen\s*\(|\bos\.system\s*\(").is_match(code)
                }
                "js" => !script && rx!(r"\b(?:readFile|writeFile|appendFile|readdir|exec|execFile|spawn|copyFile|rm|unlink|mkdir|stat|lstat|access|exists|rename)Sync\s*\(").is_match(code),
                "rs" => rx!(r"\b(?:std::)?thread::sleep\s*\(|\breqwest::blocking::").is_match(code),
                "kt" => rx!(r"\brunBlocking\b|\bThread\.sleep\s*\(").is_match(code),
                _ => false,
            };
            if blocking {
                cx.at(hits, "B067", i);
            }
            // a call to an async function as a statement of its own: nobody waits for it, nobody sees it fail
            if !matches!(cx.lang, "cs" | "js" | "py") {
                continue;
            }
            let Some(c) = rx!(r"^\s*(?:(?:this|self|base)\s*\.\s*)?(?P<r>(?:[\w$]+\s*\.\s*)*)(?P<n>[\w$]+)\s*(?P<p>\()").captures(code) else { continue };
            let name = &c["n"];
            let known = c["r"].is_empty() && names.get(name).copied().unwrap_or(false);
            let by_name = cx.lang == "cs" && name.len() > 5 && name.ends_with("Async");
            if !(known || by_name) {
                continue;
            }
            // the line starts a statement (the one before it ended), and the statement is the call alone
            let goes_on = rx!(r"(?:[(,\[=+\-*/|&?.\\]|=>|\breturn|\bawait)\s*$").is_match(before) || (cx.lang != "py" && before.trim_end().ends_with(':'));
            let paren = c.name("p").map_or(0, |m| m.start());
            let alone = after_call(cx, i, &code[paren..]).is_some_and(|(end, rest)| matches!(rest.trim(), "" | ";") && !cx.tree.code(end + 1).trim_start().starts_with(['.', '?']));
            if alone && !goes_on {
                cx.at(hits, "B068", i);
            }
        }
    }
    for fx in fns.iter().filter(|fx| is_async(cx, fx.header)) {
        let head = cx.tree.blocks[fx.block].head;
        match cx.lang {
            "cs" => {
                // `async void`: the caller cannot wait for it, and what it throws takes the process down
                let handler = rx!(r"\(\s*object\??\s+\w+\s*,\s*[\w.<>]*EventArgs\w*\??\s+\w+\s*\)").is_match(fx.header);
                if rx!(r"\basync\s+void\b").is_match(fx.header) && !handler && !rx!(r"\boverride\b").is_match(fx.header) {
                    cx.at(hits, "B068", head);
                }
                let code: Vec<&str> = fx.lines.iter().map(|(_, c)| c.trim()).filter(|c| !c.is_empty()).collect();
                let stub = code.is_empty() || (code.len() == 1 && code[0].starts_with("throw"));
                if !stub && !rx!(r"\bawait\b|\byield\b").is_match(&cx.tree.body_text(fx.block)) {
                    cx.at(hits, "C083", head);
                }
            }
            "py" => {
                let stub = fx.lines.iter().all(|(_, c)| c.trim().is_empty() || rx!(r#"^(?:pass|\.\.\.|raise\b.*|return(?:\s+None)?|[rRbBuU]*["'].*)$"#).is_match(c.trim()));
                // a decorator or a base class decides the signature: the function has to be async even with nothing to wait for
                let decorated = head > 0 && cx.tree.code(head - 1).trim_start().starts_with('@');
                let inherits = fx.class.is_some_and(|c| cx.tree.blocks[c].header.contains('('));
                if stub || decorated || inherits || rx!(r"^__\w+__$").is_match(fx.name) {
                    continue;
                }
                if !fx.lines.iter().any(|(_, c)| rx!(r"\bawait\b|\basync\s+(?:for|with)\b|\byield\b").is_match(c)) {
                    cx.at(hits, "C083", head);
                }
            }
            _ => {}
        }
    }
}

// ---------- lost updates ----------

/// What shows that somebody thought about two writers at the same time.
const CONCURRENCY_CARE: &str = r"(?i)transaction|isolationlevel|rowversion|concurrency|\bversion\b|etag|\block\s*\(|synchronized|interlocked|findoneandupdate|for\s*update|@lock|serializable|optimistic|pessimistic|xmin|atomic";

/// `x++`, `x += n`, `x = x + n`: a value read, changed and written back.
fn read_modify_write(code: &str, name: &str) -> bool {
    uses(code, name).any(|at| {
        let before = code[..at].trim_end();
        let after = code[at + name.len()..].trim_start();
        let numeric = |rest: &str| !rest.trim_start().starts_with(['"', '$', '@', '\'', '[']);
        before.ends_with("++")
            || before.ends_with("--")
            || after.starts_with("++")
            || after.starts_with("--")
            || ((after.starts_with("+=") || after.starts_with("-=")) && numeric(&after[2..]))
            || after.strip_prefix('=').filter(|r| !r.starts_with(['=', '>'])).is_some_and(|r| r.trim_start().strip_prefix(name).is_some_and(|r| r.trim_start().starts_with(['+', '-'])))
    })
}

fn lost_updates(cx: &Cx, fns: &[Fx], hits: &mut Vec<Hit>) {
    let ctx = cx.tree.ctx;
    let tree = cx.tree;
    let careful = |fx: &Fx| (tree.blocks[fx.block].head.saturating_sub(3)..=fx.end).any(|i| rx!(CONCURRENCY_CARE).is_match(ctx.lines.get(i).copied().unwrap_or("")));
    let free = |fx: &Fx, i: usize| {
        let (acquires, releases) = lock_calls(cx, fx);
        !held(cx, fx, &acquires, &releases).iter().any(|h| i > h.from && i <= h.to)
    };
    // ----- an entity loaded, changed from its own value and saved, with nothing against a second writer -----
    if matches!(cx.lang, "cs" | "java") && !rx!(r"\[Timestamp\]|\[ConcurrencyCheck\]|IsConcurrencyToken|IsRowVersion|@Version\b").is_match(ctx.text) {
        for fx in fns {
            let mut loaded: Vec<&str> = Vec::new();
            let mut saved = false;
            for &(_, code) in &fx.lines {
                let load = rx!(
                    r"(?:^|[\s(])(?P<n>\w+)\s*=\s*(?P<r>[^=;]*?)\.(?:Find|FindAsync|FirstOrDefault|FirstOrDefaultAsync|First|FirstAsync|Single|SingleAsync|SingleOrDefault|SingleOrDefaultAsync|GetById|GetByIdAsync|GetAsync|findById|findOne|getOne|getReferenceById|getById|findBy\w+)\s*\("
                )
                .captures(code);
                if let Some(c) = load {
                    // a query to a store, not a search in a list in memory
                    if cx.lang != "cs" || rx!(r"(?i)\bawait\b|db|context|repo|collection|session").is_match(&c["r"]) {
                        loaded.push(c.name("n").map_or("", |m| m.as_str()));
                    }
                }
                saved |= rx!(r"\.(?:SaveChanges|SaveChangesAsync|Update|UpdateAsync|ReplaceOne|ReplaceOneAsync|save|saveAndFlush|merge|persist)\s*\(").is_match(code);
            }
            if loaded.is_empty() || !saved || careful(fx) {
                continue;
            }
            for &(i, code) in &fx.lines {
                let t = code.trim_start();
                let changed = loaded.iter().any(|name| {
                    let Some(rest) = t.strip_prefix(name).and_then(|r| r.strip_prefix('.')) else { return false };
                    let end = rest.find(|c: char| !is_word(c)).unwrap_or(rest.len());
                    let (member, tail) = (&rest[..end], rest[end..].trim_start());
                    let path = format!("{name}.{member}");
                    // `x.setCount(x.getCount() + 1)`
                    let setter = member.strip_prefix("set").is_some_and(|p| tail.strip_prefix('(').is_some_and(|a| a.trim_start().strip_prefix(format!("{name}.get{p}()").as_str()).is_some_and(|r| r.trim_start().starts_with(['+', '-']))));
                    setter || (t.starts_with(&path) && read_modify_write(t, &path))
                });
                if changed {
                    cx.at(hits, "B069", i);
                }
            }
        }
    }
    // ----- a counter every thread sees, changed without a lock -----
    let mut counters: Vec<(Option<usize>, &str)> = Vec::new();
    match cx.lang {
        "cs" | "java" => {
            for i in 0..ctx.code.len() {
                let Some(class) = tree.block_at(i).filter(|b| tree.blocks[*b].kind == Kind::Class) else { continue };
                let code = tree.code(i);
                let field = rx!(r"^\s*(?:(?:private|public|internal|protected)\s+)*static\s+(?:(?:private|public|internal|protected)\s+)*(?:int|long|uint|ulong|short|double|float|decimal)\s+(\w+)\s*(?:=[^=>]|;)").captures(code);
                let Some(name) = field.and_then(|c| c.get(1)).map(|m| m.as_str()) else { continue };
                let above = if i > 0 { tree.code(i - 1) } else { "" };
                if !rx!(r"\b(?:readonly|const|final|volatile)\b|ThreadStatic|ThreadLocal").is_match(code) && !above.contains("ThreadStatic") {
                    counters.push((Some(class), name));
                }
            }
        }
        "go" if rx!(r"\bgo\s+(?:func\b|[\w.]+\()|\bhttp\.Handle|\bsync\.").is_match(ctx.text) => {
            for i in (0..ctx.code.len()).filter(|i| tree.block_at(*i).is_none()) {
                if let Some(c) = rx!(r"^var\s+(\w+)\s+(?:u?int(?:8|16|32|64)?|float(?:32|64))\b|^var\s+(\w+)\s*=\s*\d+\s*$").captures(tree.code(i)) {
                    counters.push((None, c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str())));
                }
            }
        }
        _ => {}
    }
    let threaded = cx.lang == "py" && rx!(r"\bthreading\b|concurrent\.futures|ThreadPoolExecutor").is_match(ctx.text);
    if counters.is_empty() && !threaded {
        return;
    }
    for fx in fns {
        if setup(cx, fx) || caller_locks(fx) {
            continue;
        }
        // Python: the globals the function says it writes to
        let globals: Vec<&str> = if threaded { fx.lines.iter().filter_map(|(_, c)| c.trim_start().strip_prefix("global ")).flat_map(|names| names.split(',').map(str::trim)).collect() } else { Vec::new() };
        let shared = counters.iter().filter(|(class, _)| class.is_none() || *class == fx.class).map(|(_, name)| *name).chain(globals).filter(|name| !name.is_empty() && (cx.lang == "py" || !(declared(cx, fx, name) || fx.params(cx).iter().any(|p| p == name))));
        let shared: Vec<&str> = shared.collect();
        for &(i, code) in &fx.lines {
            if rx!(r"(?i)interlocked|atomic").is_match(code) || cx.lambda(i, fx) {
                continue;
            }
            if shared.iter().any(|name| read_modify_write(code, name)) && free(fx, i) {
                cx.at(hits, "B069", i);
            }
        }
    }
}

// ---------- work done inside loops ----------

/// The loop around a line, inside the same function.
fn loop_of(tree: &Tree, line: usize) -> Option<usize> {
    let block = tree.block_at(line)?;
    tree.ancestors(block).take_while(|b| !matches!(tree.blocks[*b].kind, Kind::Func | Kind::Lambda)).find(|b| tree.blocks[*b].kind == Kind::Loop)
}

/// `for` and `foreach`: a loop over a collection, where each turn is independent of the others.
fn over_collection(lang: &str, header: &str) -> bool {
    let h = header.trim_start();
    let h = h.strip_prefix("await ").unwrap_or(h);
    let counted = h.matches(';').count() == 2;
    if counted {
        let mut parts = h.split(';').skip(1);
        let (cond, step) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        // a fixed number of turns is a retry, a step that is not one is a batch
        if rx!(r"[<>]=?\s*\d+\s*$").is_match(cond.trim()) || !rx!(r"\+\+|--|[+-]=\s*1\s*\)?\s*$").is_match(step) {
            return false;
        }
    }
    if rx!(r"(?i)chunk|batch|page|partition|range\s*\(\s*\d+\s*\)|\.\.\s*=?\s*\d+\b|\btimes\b").is_match(h) {
        return false;
    }
    match lang {
        "go" => h.starts_with("for") && (h.contains("range") || counted),
        "rs" | "py" | "kt" | "rb" => rx!(r"^(?:async\s+)?for\b").is_match(h),
        _ => rx!(r"^(?:for|foreach)\b").is_match(h),
    }
}

/// Are the arguments of a call written with literals and constants only? (`rest` starts at the `(`.)
fn constant_args(rest: &str) -> bool {
    let mut depth = 0i32;
    let mut end = None;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else { return false };
    let args = &rest[1..end];
    // text built from values: `$"..."`, `f"..."`, a template
    if rx!(r#"\$@?"|@\$"|\b[fF][rR]?["']|`"#).is_match(args) {
        return false;
    }
    rx!(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*").find_iter(args).all(|m| {
        let (path, after) = (m.as_str(), &args[m.end()..]);
        let first = path.split('.').next().unwrap_or("");
        matches!(path, "true" | "false" | "null" | "None" | "True" | "False" | "nil" | "new")
            || first.starts_with(|c: char| c.is_ascii_uppercase())
            || (first == "re" && path.len() > 3)
            // the prefix of a string: r"...", b'...'
            || (path.len() <= 2 && after.starts_with(['"', '\'']))
    })
}

fn loops(cx: &Cx, hits: &mut Vec<Hit>) {
    let tree = cx.tree;
    let lang = cx.lang;
    if !tree.blocks.iter().any(|b| b.kind == Kind::Loop) {
        return;
    }
    // per loop: it tries again what failed (a loop like that is not a batch of independent items)
    let mut retries: HashMap<usize, bool> = HashMap::new();
    let mut retrying = |lp: usize| *retries.entry(lp).or_insert_with(|| rx!(r"(?i)attempt|retr[yi]|tries|backoff").is_match(&tree.blocks[lp].header) || tree.body_code(lp).any(|(_, c)| rx!(r"(?i)\bretr[yi]|attempt|backoff").is_match(c)));
    let mut awaited: HashSet<usize> = HashSet::new();
    let mut queried: HashSet<usize> = HashSet::new();
    let mut grown: HashSet<usize> = HashSet::new();
    let mut slow: HashSet<usize> = HashSet::new();
    for i in 0..tree.ctx.code.len() {
        let Some(lp) = loop_of(tree, i) else { continue };
        let code = tree.code(i);
        if code.trim().is_empty() {
            continue;
        }
        let block = &tree.blocks[lp];
        // where the function of the loop starts: what is declared from there to the loop is outside the loop
        let start = tree.func_of(lp).map_or(0, |f| tree.blocks[f].head).max(block.head.saturating_sub(ABOVE));
        let outside = || (start..block.head).map(|j| tree.code(j));
        let collection = over_collection(lang, &block.header);
        // a number of turns written in the code is small: nothing to gain
        if rx!(r"\brange\s*\(\s*\d+\s*\)|;\s*\w+\s*<=?\s*\d+\s*;|\.\.=?\s*\d+\b|\b\d+\s*\.\s*times\b").is_match(&block.header) {
            continue;
        }

        // ----- C090: a string that grows by one piece per turn -----
        if matches!(lang, "cs" | "java" | "kt" | "go") {
            let grows = rx!(r"^\s*(?P<n>\w+)\s*\+=\s*\S").captures(code).map(|c| c.name("n").map_or("", |m| m.as_str())).or_else(|| {
                let c = rx!(r"^\s*(?P<n>\w+)\s*=\s*(?P<m>\w+)\s*\+\s*\S").captures(code)?;
                (c["n"] == c["m"]).then(|| c.name("n").map_or("", |m| m.as_str()))
            });
            if let Some(name) = grows {
                let text = match lang {
                    "cs" => rx!(r#"\b(?:string\??|String)\s+(\w+)\s*(?:=|;)|\bvar\s+(\w+)\s*=\s*(?:[@$]*"|string\.Empty|String\.Empty)"#),
                    "java" => rx!(r"\bString\s+(\w+)\s*(?:=|;)()"),
                    "kt" => rx!(r#"\bvar\s+(\w+)\s*(?::\s*String\b|=\s*")()"#),
                    _ => rx!(r#"\b(\w+)\s*:=\s*(?:"|fmt\.Sprintf\()|\bvar\s+(\w+)\s+string\b"#),
                };
                let declared = outside().any(|l| text.captures_iter(l).any(|c| c.get(1).or_else(|| c.get(2)).is_some_and(|m| m.as_str() == name)));
                if declared && grown.insert(lp) {
                    cx.at(hits, "C090", i);
                }
            }
        }

        // ----- C091: one query or one remote call per item -----
        let remote = match lang {
            // the store itself, at most one property away (`_db.Users.FindAsync(id)`): further down the line it is a list in memory
            "cs" => {
                rx!(
                    r"\bawait\s+[\w.]*(?i:http|client)\w*\.(?:GetAsync|PostAsync|PutAsync|DeleteAsync|SendAsync|GetStringAsync|GetFromJsonAsync|PostAsJsonAsync|GetByteArrayAsync|GetStreamAsync)\s*\(|\.Execute(?:Reader|Scalar|NonQuery)(?:Async)?\s*\(|\b(?:_?db\w*|_?dbContext|_context|_ctx|_session|\w*[rR]epository|_\w*[rR]epo)(?:\.\w+)?\.(?:Find|FindAsync|FirstOrDefault|FirstOrDefaultAsync|Single|SingleAsync|SingleOrDefault|SingleOrDefaultAsync|First|FirstAsync|Any|AnyAsync|Count|CountAsync|ToList|ToListAsync|CountDocuments|CountDocumentsAsync|InsertOne|InsertOneAsync|ReplaceOne|ReplaceOneAsync|UpdateOne|UpdateOneAsync|DeleteOne|DeleteOneAsync|FindOneAndUpdate|FindOneAndUpdateAsync|GetById\w*|GetAsync|SaveChanges|SaveChangesAsync)\s*\(|\b\w*[cC]ollection\.(?:FindAsync|CountDocuments|CountDocumentsAsync|InsertOne|InsertOneAsync|ReplaceOne|ReplaceOneAsync|UpdateOne|UpdateOneAsync|DeleteOne|DeleteOneAsync|FindOneAndUpdate|FindOneAndUpdateAsync)\s*\("
                )
                .is_match(code)
                    || (rx!(r"\b(?:_?db\w*|_?dbContext|_context|_ctx|_session)\.\w+\.(?:Where|Include|AsNoTracking|OrderBy\w*)\s*\(").is_match(code)
                        && rx!(r"\.(?:ToList|ToArray|First|FirstOrDefault|Single|SingleOrDefault|Any|Count)(?:Async)?\s*\(").is_match(code))
            }
            "py" => rx!(r"\b(?:requests|httpx)\.(?:get|post|put|delete|patch|head)\s*\(|\bsession\.(?:query|execute|get|scalar|scalars)\s*\(|\.objects\.(?:get|filter|all|count|create|exclude)\s*\(|\b(?:cursor|cur|conn|connection|db)\.execute\s*\(").is_match(code),
            "java" | "kt" => rx!(
                r"\b\w*(?:[rR]epository|[rR]epo|Dao|DAO)\.(?:find|get|exists|count|save|delete)\w*\s*\(|\.(?:executeQuery|executeUpdate|prepareStatement)\s*\(|\b(?:entityManager|em)\.(?:find|createQuery|createNativeQuery|merge|persist)\s*\(|\brestTemplate\.\w+\s*\(|\b(?:httpClient|client)\.send\s*\("
            )
            .is_match(code),
            "js" => rx!(
                r"\bawait\s+(?:fetch|axios(?:\.\w+)?)\s*\(|\bawait\s+[\w.$]*\b(?:prisma|knex)\.[\w.$]+\s*\(|\bawait\s+[\w.$]+\.(?:findOne|findById|findByPk|findUnique|findFirst|findMany|findAll|countDocuments|findOneAndUpdate|updateOne|insertOne|deleteOne)\s*\(|\bawait\s+(?:this\.)?(?:pool|client|db|conn|connection)\.(?:query|execute)\s*\("
            )
            .is_match(code),
            "go" => rx!(r"\b(?:db|tx|conn|stmt|\w+DB|\w+Db)\.(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Get|Select)\s*\(|\bhttp\.(?:Get|Post|Head|PostForm)\s*\(|\b\w*[cC]lient\w*\.Do\s*\(").is_match(code),
            "php" => rx!(r"\bmysqli_query\s*\(|->(?:query|prepare)\s*\(|\bDB::(?:table|select|insert|update|delete)\s*\(|\bcurl_exec\s*\(|\b[A-Z]\w+::(?:find|where|findOrFail|firstWhere)\s*\(").is_match(code),
            "rs" => rx!(r"\.(?:fetch_one|fetch_all|fetch_optional|send)\s*\([^()]*\)\s*\.await").is_match(code),
            _ => false,
        };
        // a call that already takes many items at once is the cure, not the problem
        let bulk = rx!(r"(?i)\.In\s*\(|\$in\b|\bIN\s*\(|bulk|many\b|batch|\.Skip\s*\(|\.Take\s*\(|chunk").is_match(code);
        if remote && collection && !bulk && i > block.open && !queried.contains(&lp) && !retrying(lp) {
            queried.insert(lp);
            cx.at(hits, "C091", i);
        }

        // ----- C092: the same object built again on every turn -----
        let built = match lang {
            "cs" => rx!(r"\bnew\s+(?:Regex|HttpClient|Random|JsonSerializerOptions|XmlSerializer)\s*(?P<p>\()|\bnew\s+JsonSerializerOptions\s*(?P<b>\{)").captures(code),
            "java" => rx!(r"(?:\bPattern\.compile|\bnew\s+(?:SimpleDateFormat|ObjectMapper|Random|SecureRandom|Gson|DecimalFormat)|\bDateTimeFormatter\.ofPattern)\s*(?P<p>\()").captures(code),
            "kt" => rx!(r#"(?:\bPattern\.compile|\b(?:Regex|SimpleDateFormat|ObjectMapper|Gson)|\bDateTimeFormatter\.ofPattern)\s*(?P<p>\()|"\s*\.toRegex(?P<b>\()\)"#).captures(code),
            "py" => rx!(r"\bre\.compile\s*(?P<p>\()").captures(code),
            "go" => rx!(r"\bregexp\.(?:MustCompile|Compile|MustCompilePOSIX)\s*(?P<p>\()").captures(code),
            "js" => rx!(r"\bnew\s+(?:RegExp|Intl\.\w+)\s*(?P<p>\()").captures(code),
            "rs" => rx!(r"\bRegex::new\s*(?P<p>\()").captures(code),
            _ => None,
        };
        if let Some(c) = built {
            if i > block.open && (c.name("b").is_some() || c.name("p").is_some_and(|p| constant_args(&code[p.start()..]))) {
                cx.at(hits, "C092", i);
            }
        }

        // ----- C093: a search through a whole list, or a shift of a whole list, on every turn -----
        if i > block.open {
            let shifted = match lang {
                "cs" => rx!(r"\b(\w+)\.(?:RemoveAt\(\s*0\s*\)|Insert\(\s*0\s*,)").captures(code),
                "java" | "kt" => rx!(r"\b(\w+)\.(?:remove(?:At)?\(\s*0\s*\)|add\(\s*0\s*,)").captures(code),
                // JavaScript engines make `shift()` cheap for the arrays a queue usually is
                "py" => rx!(r"(?:^|[^\w.])(\w+)\.(?:pop\(\s*0\s*\)|insert\(\s*0\s*,)").captures(code),
                _ => None,
            };
            // a list made inside the loop is new on every turn: one shift of it is one shift
            let shifts = shifted.is_some_and(|c| {
                let name = &c[1];
                let queue = tree.ctx.code.iter().any(|l| l.contains(name) && rx!(r"\b(?:LinkedList|ArrayDeque|Deque|Queue|deque|LinkedBlockingDeque|ConcurrentLinkedDeque)\b").is_match(l) && mentions(l, name));
                !queue && !(block.head..i).any(|j| {
                    let line = tree.code(j);
                    uses(line, name).any(|at| matches!(how(line, at, name), Use::Assigned)) && !line.contains(&format!("{name}."))
                })
            });
            let searched = match lang {
                "cs" => rx!(r"\b(\w+)\.Contains\s*\(").captures(code),
                "java" | "kt" => rx!(r"\b(\w+)\.(?:contains|indexOf)\s*\(").captures(code),
                "js" => rx!(r"\b(\w+)\.(?:includes|indexOf)\s*\(").captures(code),
                "py" if !rx!(r"^\s*(?:async\s+)?for\b").is_match(code) => rx!(r"\bin\s+(\w+)\s*(?::|\)|$|\band\b|\bor\b)").captures(code).filter(|c| !rx!(r"\bfor\s+[\w, ()]+\s$").is_match(&code[..c.get(0).map_or(0, |m| m.start())])),
                _ => None,
            };
            // only a list built from other data: one written out in the code is small
            let list = searched.and_then(|c| c.get(1)).map(|m| m.as_str()).filter(|name| {
                let made = match lang {
                    "cs" => rx!(r"\b(?:List<[^;=]*>|IList<[^;=]*>)\s+(\w+)\s*=\s*new\b[^{;]*;|\bvar\s+(\w+)\s*=\s*(?:new\s+List<[^{;]*;|[^;]*\.ToList\(\)\s*;|[^;]*\.ToArray\(\)\s*;)"),
                    "java" => rx!(r"\b(?:List|ArrayList|LinkedList)<[^;=]*>\s+(\w+)\s*=\s*(?:new\s+(?:ArrayList|LinkedList)\b|[^;]*\.(?:toList\(\)|collect\())()"),
                    "kt" => rx!(r"\b(?:val|var)\s+(\w+)(?:\s*:\s*[^=]+)?\s*=\s*(?:(?:mutableListOf|arrayListOf|ArrayList)\s*(?:<[^>]*>)?\s*\(\s*\)|.*\.toList\(\)\s*$|.*\.toMutableList\(\)\s*$)()"),
                    "js" => rx!(r"\b(?:const|let|var)\s+(\w+)(?:\s*:\s*[^=]+)?\s*=\s*(?:\[\s*\]|Array\.from\(|[^;]*\.(?:map|filter|concat|flatMap)\([^;]*\)\s*;?\s*$)()"),
                    _ => rx!(r"^\s*(\w+)\s*(?::\s*[\w\[\], .]+)?=\s*(?:\[\s*\]|list\(|sorted\(|\[[^\]]*\bfor\b)()"),
                };
                // what it was given last, before the loop, is what it is
                let last = outside().rfind(|l| uses(l, name).any(|at| matches!(how(l, at, name), Use::Assigned)));
                last.is_some_and(|l| made.captures_iter(l).any(|c| c.get(1).or_else(|| c.get(2)).is_some_and(|m| m.as_str() == *name)))
            });
            // `list.Count < 200` next to the search: the author kept the list small on purpose
            let bounded = rx!(r"\.(?:Count|Length|length|size\(\))\s*<=?\s*\d+").is_match(code);
            if (shifts || (list.is_some() && !bounded)) && slow.insert(lp) {
                cx.at(hits, "C093", i);
            }
        }

        // ----- C099: one `await` after the other, where the turns do not depend on each other -----
        let waits = match lang {
            "rs" => code.contains(".await"),
            "cs" | "js" | "py" => rx!(r"\bawait\b").is_match(code),
            _ => false,
        };
        // seen once per loop, whatever the answer
        if waits && collection && i > block.open && awaited.insert(lp) && !retrying(lp) && !tree.body_code(lp).any(|(_, c)| rx!(r"\b(?:break|return)\b").is_match(c)) {
            // a query per item is already reported on this line, with the better fix: one call for all
            if !hits.iter().any(|h| h.rule == "C091" && h.line as usize == i + 1) {
                cx.at(hits, "C099", i);
            }
        }
    }

    for (lp, block) in tree.blocks.iter().enumerate().filter(|(_, b)| b.kind == Kind::Loop) {
        let body = || tree.body_code(lp).filter(|(_, c)| !c.trim().is_empty() && !matches!(c.trim(), "{" | "}"));
        // ----- C093: the keys of a map, and then the map again for each value -----
        let keyed = match lang {
            "py" => rx!(r"^for\s+(\w+)\s+in\s+([\w.]+)\.keys\(\)").captures(&block.header).map(|c| format!("{}[{}]", &c[2], &c[1])),
            "cs" => rx!(r"^foreach\s*\(\s*(?:var|[\w.<>]+)\s+(\w+)\s+in\s+([\w.]+)\.Keys\s*\)").captures(&block.header).map(|c| format!("{}[{}]", &c[2], &c[1])),
            "java" => rx!(r"^for\s*\(\s*(?:final\s+)?[\w.<>]+\s+(\w+)\s*:\s*([\w.]+)\.keySet\(\)\s*\)").captures(&block.header).map(|c| format!("{}.get({})", &c[2], &c[1])),
            "kt" => rx!(r"^for\s*\(\s*(\w+)\s+in\s+([\w.]+)\.keys\s*\)").captures(&block.header).map(|c| format!("{}[{}]", &c[2], &c[1])),
            _ => None,
        };
        if keyed.is_some_and(|lookup| body().any(|(_, c)| c.contains(&lookup))) {
            cx.at(hits, "C093", block.head);
        }
        // ----- C098: a loop that only sleeps until something else changes a value -----
        let sleeps = match lang {
            "cs" => rx!(r"\bThread\.Sleep\s*\(|\bTask\.Delay\s*\("),
            "java" | "kt" => rx!(r"\bThread\.sleep\s*\(|\bTimeUnit\.\w+\.sleep\s*\(|\bdelay\s*\("),
            "py" => rx!(r"\b(?:time|asyncio)\.sleep\s*\("),
            "go" => rx!(r"\btime\.Sleep\s*\("),
            "js" => rx!(r"\bawait\s+(?:sleep|delay|wait)\s*\(|\bawait\s+new\s+Promise\b.*setTimeout"),
            "rs" => rx!(r"\bthread::sleep\s*\(|\bsleep\s*\(.*\)\s*\.await"),
            "php" => rx!(r"\b(?:sleep|usleep)\s*\("),
            "c" | "cpp" => rx!(r"\b(?:sleep|usleep|nanosleep|Sleep|sleep_for)\s*\("),
            _ => continue,
        };
        let h = block.header.trim_start();
        let waiting_for = (h.starts_with("while") || h.starts_with("until") || (lang == "go" && h.starts_with("for") && !h.contains(';') && !h.contains("range")))
            && rx!(r"^\s*(?:!|not\s)|[!=]=\s*(?:null|nil|None|false|nullptr|NULL)\b|\bis\s+(?:null|None)\b").is_match(&block.cond)
            && !rx!(r"[<>]").is_match(&block.cond.replace("->", ".").replace("=>", " "));
        if waiting_for && body().count() <= 3 && body().any(|(_, c)| sleeps.is_match(c)) {
            cx.at(hits, "C098", block.head);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structure::testing::with_tree;

    fn way(code: &str, name: &str) -> Use<'static> {
        let at = uses(code, name).next().expect("the name is there");
        match how(code, at, name) {
            Use::Member(m, call) => Use::Member(if m == "Close" { "Close" } else { "other" }, call),
            Use::Arg(callee) => Use::Arg(if callee == "fclose" { "fclose" } else { "other" }),
            Use::Returned => Use::Returned,
            Use::Moved => Use::Moved,
            Use::Assigned => Use::Assigned,
            Use::Other => Use::Other,
        }
    }

    #[test]
    fn how_a_name_is_used() {
        assert_eq!(uses("f.x(f, ff, self.f, f2)", "f").collect::<Vec<_>>(), vec![0, 4]);
        assert_eq!(way("fs.Close();", "fs"), Use::Member("Close", true));
        assert_eq!(way("var n = fs.Length;", "fs"), Use::Member("other", false));
        assert_eq!(way("fclose(f);", "f"), Use::Arg("fclose"));
        assert_eq!(way("list.Add(await fs);", "fs"), Use::Arg("other"));
        assert_eq!(way("return fs;", "fs"), Use::Returned);
        assert_eq!(way("this.stream = fs;", "fs"), Use::Moved);
        assert_eq!(way("var box = new Box { Stream = fs };", "fs"), Use::Moved);
        assert_eq!(way("fs = null;", "fs"), Use::Assigned);
        assert_eq!(way("f, err := os.Open(p)", "f"), Use::Assigned);
        assert_eq!(way("if (fs == null) {", "fs"), Use::Other);
        // a name with letters of other alphabets is one name
        assert_eq!(uses("ação.Close(); açãozinha.Close();", "ação").count(), 1);
    }

    #[test]
    fn what_calls_and_what_only_tests() {
        assert!(calls("total = sum(items);"));
        assert!(calls("items.get(0).run();"));
        assert!(!calls("if (a && (b || c)) {"));
        assert!(!calls("return (a + b) * 2;"));
        assert!(!calls("} else if (x > 0)"));
    }

    #[test]
    fn sizes_written_with_numbers() {
        assert_eq!(constant("64 * 1024"), Some(65_536));
        assert_eq!(constant("0x1000"), Some(4096));
        assert_eq!(constant("16u"), Some(16));
        assert_eq!(constant("n * 2"), None);
        assert_eq!(constant("99999999999999999999999"), None);
        assert_eq!(constant("4294967296 * 4294967296 * 16"), None);
    }

    /// The code view has the text of the strings blanked: that is what this reads.
    #[test]
    fn arguments_that_never_change() {
        assert!(constant_args(r#"("        ")"#));
        assert!(constant_args(r#"("        ", RegexOptions.Compiled | RegexOptions.IgnoreCase)"#));
        assert!(constant_args(r#"(r"     ", re.I)"#));
        assert!(constant_args("()"));
        assert!(!constant_args("(pattern)"));
        assert!(!constant_args(r#"($"        ")"#));
        assert!(!constant_args(r#"(f"        ")"#));
        assert!(!constant_args(r#"(" " + name)"#));
        // the call does not end on this line
        assert!(!constant_args(r#"(" ","#));
    }

    #[test]
    fn loops_over_items_and_loops_that_count() {
        assert!(over_collection("cs", "foreach (var order in orders)"));
        assert!(over_collection("cs", "for (var i = 0; i < orders.Count; i++)"));
        assert!(!over_collection("cs", "for (var i = 0; i < 3; i++)"));
        assert!(!over_collection("cs", "for (var i = 0; i < ids.Count; i += 500)"));
        assert!(!over_collection("cs", "foreach (var chunk in ids.Chunk(500))"));
        assert!(!over_collection("cs", "while (await reader.ReadAsync())"));
        assert!(over_collection("go", "for _, o := range orders"));
        assert!(!over_collection("go", "for attempt := 0; attempt < 5; attempt++"));
        assert!(over_collection("py", "for order in orders"));
        assert!(!over_collection("py", "for _ in range(3)"));
        assert!(over_collection("rs", "for order in orders.iter_mut()"));
        assert!(!over_collection("rs", "for _ in 0..3"));
    }

    #[test]
    fn whose_lock_it_is() {
        assert_eq!(lock_name(" this._sync ", None), "_sync");
        assert_eq!(lock_name("&s->mu", None), "s->mu");
        assert_eq!(lock_name("s.mu", Some("s")), "mu");
        assert!(own_lock("this", None) && own_lock("self._lock", None) && own_lock("s.mu", Some("s")));
        assert!(!own_lock("events._lock", None) && !own_lock("other.mu", Some("s")) && !own_lock("sx.mu", Some("s")));
    }

    /// One function with thousands of lines of resources, locks and loops: each check gives up on it
    /// instead of reading every line against every other one.
    #[test]
    fn a_giant_function_does_not_stall_the_scan() {
        let mut cs = String::from("public class Big {\n  public async Task Run(List<string> items) {\n");
        let mut c = String::from("int run(int n) {\n");
        let mut py = String::from("async def run(items):\n");
        for i in 0..1200 {
            cs.push_str(&format!("    var f{i} = new FileStream(path{i}, FileMode.Open);\n    f{i}.Write(buf, 0, {i});\n    f{i}.Close();\n    lock (_sync{}) {{ _count{}++; }}\n    foreach (var x in items) {{ text += x; await _db.Users.FindAsync(x); if (known.Contains(x)) n++; }}\n", i % 7, i % 11));
            c.push_str(&format!("    char *p{i} = malloc(n);\n    if (!p{i}) return -1;\n    pthread_mutex_lock(&mu{});\n    p{i}[0] = 1;\n    pthread_mutex_unlock(&mu{});\n    free(p{i});\n", i % 5, i % 5));
            py.push_str(&format!("    f{i} = open(path{i})\n    f{i}.read()\n    f{i}.close()\n    with self._lock{}:\n        self.count{} += 1\n    for x in items:\n        await send(x)\n", i % 7, i % 11));
        }
        cs.push_str("  }\n}\n");
        c.push_str("    return 0;\n}\n");
        let started = std::time::Instant::now();
        for (file, text) in [("Big.cs", &cs), ("big.c", &c), ("big.py", &py)] {
            with_tree(file, text, |tree| {
                let mut hits = Vec::new();
                check(tree, &mut hits);
            });
        }
        // a few seconds in a debug build on a busy machine; without the limits it is minutes
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    /// The limit is on the function, not on the file: many functions of ordinary size are all read.
    #[test]
    fn ordinary_functions_in_a_long_file_are_all_read() {
        let mut text = String::from("public class Many {\n");
        for i in 0..400 {
            text.push_str(&format!("  public int First{i}(string path) {{\n    var fs = new FileStream(path, FileMode.Open);\n    return fs.ReadByte();\n  }}\n"));
        }
        text.push_str("}\n");
        let found = with_tree("Many.cs", &text, |tree| {
            let mut hits = Vec::new();
            check(tree, &mut hits);
            hits.len()
        });
        assert_eq!(found, 400);
    }
}
