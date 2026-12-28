//! Languages and file kinds the scanner understands: how a file is recognized,
//! how its comments and strings look, and a view of the text with both blanked.
//!
//! Nothing here parses a language. The masked view only knows where comments
//! and string literals start and end, which is enough for the rules that must
//! look at code and not at prose, and for the block analysis in `structure.rs`.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// General-purpose programming language.
    Code,
    /// Configuration and infrastructure files.
    Config,
    /// Markup and templates.
    Markup,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Blocks {
    Braces,
    Indent,
    None,
}

/// `"..."` with backslash escapes.
pub const DQ: u16 = 1;
/// `'...'` is a string.
pub const SQ: u16 = 2;
/// `'x'` is a character literal; a lone `'` is something else (lifetime, label).
pub const SQ_CHAR: u16 = 4;
/// `` `...` `` may span lines.
pub const BACKTICK: u16 = 8;
/// `"""..."""` (and `'''...'''` when `SQ`) may span lines.
pub const TRIPLE: u16 = 16;
/// C# `@"..."`, where `""` is the escape.
pub const VERBATIM: u16 = 32;
/// `/.../` regular expression literals.
pub const REGEX: u16 = 64;
/// Rust `r"..."` and `r#"..."#`.
pub const RAW_HASH: u16 = 128;
/// A `#` (or `;`) comment only counts at the start of the line.
pub const BOL_COMMENT: u16 = 256;
/// A `#` comment needs whitespace before it (`$#`, `a#b` are not comments).
pub const SPACED_HASH: u16 = 512;

#[derive(Debug)]
pub struct Lang {
    /// Language code used by the rules.
    pub id: &'static str,
    /// Name shown in the `languages` metric.
    pub name: &'static str,
    pub class: Class,
    pub blocks: Blocks,
    pub line: &'static [&'static str],
    pub block: &'static [(&'static str, &'static str)],
    pub strings: u16,
    /// The comments of this language are found the way the first versions of the
    /// scanner did (line by line), so the findings of the original rules stay the same.
    pub legacy: bool,
}

const C_LINE: &[&str] = &["//"];
const C_BLOCK: &[(&str, &str)] = &[("/*", "*/")];
const HASH: &[&str] = &["#"];
const XML_BLOCK: &[(&str, &str)] = &[("<!--", "-->")];
const NONE: &[&str] = &[];
const NO_BLOCK: &[(&str, &str)] = &[];

macro_rules! lang {
    ($id:literal, $name:literal, $class:ident, $blocks:ident, $line:expr, $block:expr, $strings:expr) => {
        Lang { id: $id, name: $name, class: Class::$class, blocks: Blocks::$blocks, line: $line, block: $block, strings: $strings, legacy: false }
    };
    ($id:literal, $name:literal, $class:ident, $blocks:ident, $line:expr, $block:expr, $strings:expr, legacy) => {
        Lang { id: $id, name: $name, class: Class::$class, blocks: Blocks::$blocks, line: $line, block: $block, strings: $strings, legacy: true }
    };
}

pub static LANGS: &[Lang] = &[
    // the seven of the first versions
    lang!("js", "JavaScript", Code, Braces, C_LINE, C_BLOCK, DQ | SQ | BACKTICK | REGEX, legacy),
    lang!("py", "Python", Code, Indent, HASH, NO_BLOCK, DQ | SQ | TRIPLE, legacy),
    lang!("rs", "Rust", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR | RAW_HASH, legacy),
    lang!("cs", "C#", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR | VERBATIM | TRIPLE, legacy),
    lang!("sh", "Shell", Code, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH, legacy),
    lang!("ps", "PowerShell", Code, Braces, HASH, &[("<#", "#>")], DQ | SQ | SPACED_HASH, legacy),
    lang!("msbuild", "MSBuild", Config, None, NONE, XML_BLOCK, DQ | SQ, legacy),
    // general-purpose languages
    lang!("java", "Java", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR | TRIPLE),
    lang!("kt", "Kotlin", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR | TRIPLE),
    lang!("scala", "Scala", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR | TRIPLE),
    lang!("groovy", "Groovy", Code, Braces, C_LINE, C_BLOCK, DQ | SQ | TRIPLE),
    lang!("go", "Go", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR | BACKTICK),
    lang!("php", "PHP", Code, Braces, &["//", "#"], C_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("rb", "Ruby", Code, Indent, HASH, &[("=begin", "=end")], DQ | SQ | SPACED_HASH),
    lang!("swift", "Swift", Code, Braces, C_LINE, C_BLOCK, DQ | TRIPLE),
    lang!("objc", "Objective-C", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR),
    lang!("c", "C", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR),
    lang!("cpp", "C++", Code, Braces, C_LINE, C_BLOCK, DQ | SQ_CHAR),
    lang!("dart", "Dart", Code, Braces, C_LINE, C_BLOCK, DQ | SQ | TRIPLE),
    lang!("lua", "Lua", Code, Indent, &["--"], &[("--[[", "]]")], DQ | SQ),
    lang!("pl", "Perl", Code, Braces, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("r", "R", Code, Braces, HASH, NO_BLOCK, DQ | SQ),
    lang!("ex", "Elixir", Code, Indent, HASH, NO_BLOCK, DQ | TRIPLE),
    lang!("vb", "Visual Basic", Code, None, &["'"], NO_BLOCK, DQ),
    lang!("sql", "SQL", Code, None, &["--"], C_BLOCK, SQ),
    // markup and templates
    lang!("html", "HTML", Markup, None, NONE, XML_BLOCK, 0),
    // configuration and infrastructure
    lang!("docker", "Dockerfile", Config, None, HASH, NO_BLOCK, DQ | SQ | BOL_COMMENT),
    lang!("tf", "Terraform", Config, Braces, &["#", "//"], C_BLOCK, DQ | SPACED_HASH),
    lang!("k8s", "Kubernetes", Config, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("compose", "Docker Compose", Config, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("cfn", "CloudFormation", Config, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("gha", "GitHub Actions", Config, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("ci", "CI pipeline", Config, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("yaml", "YAML", Config, None, HASH, NO_BLOCK, DQ | SQ | SPACED_HASH),
    lang!("conf", "Config", Config, None, &["#", ";"], XML_BLOCK, BOL_COMMENT),
];

/// Codes of the general-purpose languages, in the order of the table.
pub fn code_langs() -> Vec<&'static str> {
    LANGS.iter().filter(|l| l.class == Class::Code).map(|l| l.id).collect()
}

/// How many built-in rules look at each language, opt-in ones included.
pub fn rule_counts() -> Vec<(&'static Lang, usize)> {
    LANGS.iter().map(|l| (l, crate::rules::compiled().iter().filter(|r| r.covers(l)).count())).collect()
}

/// The languages and file types the scanner reads (`molosk rules --languages --format json`).
pub fn catalog_json() -> serde_json::Value {
    let list: Vec<serde_json::Value> = rule_counts()
        .into_iter()
        .map(|(l, rules)| {
            let class = match l.class {
                Class::Code => "code",
                Class::Markup => "markup",
                Class::Config => "config",
            };
            serde_json::json!({ "id": l.id, "name": l.name, "class": class, "rules": rules })
        })
        .collect();
    serde_json::json!({ "languages": list })
}

pub fn by_id(id: &str) -> Option<&'static Lang> {
    LANGS.iter().find(|l| l.id == id)
}

fn get(id: &str) -> &'static Lang {
    by_id(id).unwrap_or(&LANGS[0])
}

/// The six languages every "general" rule of the first versions lists.
const FIRST_SIX: [&str; 6] = ["js", "py", "rs", "cs", "sh", "ps"];

/// Does a rule written for `langs` apply to a file in `lang`? A rule that lists the
/// six first languages is a general one: it also covers the languages added later.
pub fn covers(langs: &[&str], lang: &Lang) -> bool {
    if langs.contains(&lang.id) || langs.contains(&"*") {
        return true;
    }
    !lang.legacy && lang.class == Class::Code && FIRST_SIX.iter().all(|l| langs.contains(l))
}

fn ext_of(file: &str) -> String {
    let base = file.rsplit('/').next().unwrap_or(file);
    match base.rfind('.') {
        Some(i) if i > 0 => base[i + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// Language of a file from its name alone. YAML and header files are settled
/// later, with the content (`refine`).
pub fn detect(file: &str) -> Option<&'static Lang> {
    let base = file.rsplit('/').next().unwrap_or(file).to_ascii_lowercase();
    let ext = ext_of(file);
    // names first: several of these have no extension, or one that says nothing
    if base == "dockerfile" || base == "containerfile" || base.starts_with("dockerfile.") || ext == "dockerfile" {
        return Some(get("docker"));
    }
    if base == "jenkinsfile" {
        return Some(get("groovy"));
    }
    if base == "rakefile" || base == "vagrantfile" {
        return Some(get("rb"));
    }
    if base == "pnpm-lock.yaml" || base.ends_with(".lock.yaml") || base.ends_with(".lock.yml") {
        return None;
    }
    if base == ".env" || base.starts_with(".env.") {
        // templates of a .env file hold placeholders, not secrets
        let tail = base.trim_start_matches(".env");
        if [".example", ".sample", ".template", ".dist", ".defaults"].iter().any(|t| tail.starts_with(t)) {
            return None;
        }
        return Some(get("conf"));
    }
    if matches!(base.as_str(), "web.config" | "app.config" | "nuget.config" | "androidmanifest.xml" | "settings.xml" | ".npmrc" | ".pypirc" | ".netrc" | "local.settings.json")
        || (base.starts_with("appsettings") && ext == "json")
    {
        return Some(get("conf"));
    }
    Some(get(match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts" | "vue" | "svelte" => "js",
        "py" | "pyw" => "py",
        "rs" => "rs",
        "cs" => "cs",
        "sh" | "bash" | "zsh" | "bat" | "cmd" => "sh",
        "ps1" | "psm1" => "ps",
        "targets" | "props" => "msbuild",
        "java" => "java",
        "kt" | "kts" => "kt",
        "scala" | "sc" => "scala",
        "groovy" | "gradle" => "groovy",
        "go" => "go",
        "php" | "phtml" => "php",
        "rb" | "rake" | "gemspec" => "rb",
        "swift" => "swift",
        "m" | "mm" => "objc",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ino" => "cpp",
        "dart" => "dart",
        "lua" => "lua",
        "pl" | "pm" => "pl",
        "r" => "r",
        "ex" | "exs" => "ex",
        "vb" => "vb",
        "sql" => "sql",
        "html" | "htm" | "xhtml" | "cshtml" | "razor" | "erb" | "ejs" | "hbs" | "mustache" | "twig" | "jinja" | "j2" | "jsp" | "aspx" => "html",
        "tf" | "tfvars" | "hcl" => "tf",
        "yml" | "yaml" => "yaml",
        "properties" | "ini" | "cfg" | "conf" | "config" | "plist" => "conf",
        _ => return None,
    }))
}

fn has_line(text: &str, starts: &[&str]) -> bool {
    text.lines().take(400).any(|l| starts.iter().any(|s| l.trim_start_matches(['-', ' ']).starts_with(s)))
}

/// Settles what the name alone cannot tell: which kind of YAML a file is, and
/// whether a `.h` or `.m` file is what its extension suggests.
pub fn refine(lang: &'static Lang, file: &str, text: &str) -> Option<&'static Lang> {
    let lower = file.to_ascii_lowercase();
    match lang.id {
        "yaml" => {
            let base = lower.rsplit('/').next().unwrap_or(&lower);
            if lower.contains(".github/workflows/") || (lower.contains(".github/actions/") && base.starts_with("action.")) {
                return Some(get("gha"));
            }
            if base.starts_with("docker-compose") || base.starts_with("compose.") || base.starts_with("compose-") {
                return Some(get("compose"));
            }
            if base.starts_with(".gitlab-ci") || base.starts_with("azure-pipelines") || base.starts_with("bitbucket-pipelines") || lower.contains(".circleci/") || base == ".drone.yml" || base == ".travis.yml" || base.starts_with("cloudbuild") || base.starts_with("buildspec") {
                return Some(get("ci"));
            }
            if text.contains("AWSTemplateFormatVersion") || (has_line(text, &["Resources:"]) && text.contains("Type: AWS::")) || text.contains("Type: \"AWS::") || text.contains("Type: 'AWS::") {
                return Some(get("cfn"));
            }
            if has_line(text, &["apiVersion:"]) && has_line(text, &["kind:"]) {
                return Some(get("k8s"));
            }
            if has_line(text, &["services:"]) && (text.contains("image:") || text.contains("build:")) {
                return Some(get("compose"));
            }
            Some(lang)
        }
        "c" if lower.ends_with(".h") => {
            let head: String = text.chars().take(20_000).collect();
            if head.contains("@interface") || head.contains("@protocol") || head.contains("#import <Foundation") {
                Some(get("objc"))
            } else if ["class ", "namespace ", "template<", "template <", "std::", "public:", "private:"].iter().any(|m| head.contains(m)) {
                Some(get("cpp"))
            } else {
                Some(lang)
            }
        }
        // `.m` is also MATLAB and Mercury: only Objective-C files are analyzed
        "objc" if lower.ends_with(".m") => {
            let head: String = text.chars().take(20_000).collect();
            if ["@interface", "@implementation", "@protocol", "#import", "@import", "#include"].iter().any(|m| head.contains(m)) {
                Some(lang)
            } else {
                None
            }
        }
        _ => Some(lang),
    }
}

/// Name shown in the `languages` metric. A few language codes cover more than one name.
pub fn display_name(lang: &Lang, file: &str) -> &'static str {
    let ext = ext_of(file);
    match (lang.id, ext.as_str()) {
        ("js", "ts" | "tsx" | "mts" | "cts") => "TypeScript",
        ("js", "vue") => "Vue",
        ("js", "svelte") => "Svelte",
        ("sh", "bat" | "cmd") => "Batch",
        ("ci", _) => "YAML",
        _ => lang.name,
    }
}

/// The text with comments and string contents replaced by spaces, byte for byte:
/// line and column numbers stay the same.
pub struct Masked {
    pub code: String,
    /// Per line: the line holds only comment text.
    pub comment_only: Vec<bool>,
}

fn starts(b: &[u8], i: usize, token: &str) -> bool {
    b.len() >= i + token.len() && &b[i..i + token.len()] == token.as_bytes()
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// Does a `/` at `i` start a regular expression literal? Decided by what comes before it.
fn regex_starts(out: &[u8], i: usize) -> bool {
    let mut j = i;
    while j > 0 && (out[j - 1] == b' ' || out[j - 1] == b'\t') {
        j -= 1;
    }
    if j == 0 || out[j - 1] == b'\n' {
        return true;
    }
    let p = out[j - 1];
    if b"(,=:[!&|?{};+-*%<>~^".contains(&p) {
        return true;
    }
    if is_ident(p) {
        let mut k = j;
        while k > 0 && is_ident(out[k - 1]) {
            k -= 1;
        }
        return matches!(&out[k..j], b"return" | b"typeof" | b"case" | b"in" | b"of" | b"delete" | b"void" | b"throw" | b"new" | b"do" | b"else");
    }
    false
}

pub fn mask(text: &str, lang: &Lang) -> Masked {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let lines = text.split('\n').count();
    let mut has_comment = vec![false; lines];
    let mut has_other = vec![false; lines];
    let s = lang.strings;
    let mut line = 0usize;
    let mut i = 0usize;
    let mut at_bol = true;

    // blanks out[from..to], keeping line breaks and counting the lines it crosses
    macro_rules! blank {
        ($from:expr, $to:expr, $comment:expr) => {{
            let to = ($to).min(b.len());
            for k in $from..to {
                if b[k] == b'\n' {
                    line += 1;
                } else if b[k] != b'\r' {
                    out[k] = b' ';
                    if !b[k].is_ascii_whitespace() {
                        if $comment {
                            has_comment[line.min(lines - 1)] = true;
                        } else {
                            has_other[line.min(lines - 1)] = true;
                        }
                    }
                }
            }
        }};
    }
    // end of a quoted run starting after `from`: closing quote on the same line, or the line end
    let close_on_line = |from: usize, q: u8, escapes: bool| -> usize {
        let mut k = from;
        while k < b.len() && b[k] != b'\n' {
            if escapes && b[k] == b'\\' {
                k += 2;
                continue;
            }
            if b[k] == q {
                return k;
            }
            k += 1;
        }
        k.min(b.len())
    };
    let find = |from: usize, token: &[u8]| -> usize {
        if from >= b.len() {
            return b.len();
        }
        b[from..].windows(token.len()).position(|w| w == token).map_or(b.len(), |p| from + p)
    };

    'outer: while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            at_bol = true;
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' || c == b'\r' {
            i += 1;
            continue;
        }
        // Perl: the documentation between a `=word` line and `=cut` is not code
        if lang.id == "pl" && c == b'=' && (i == 0 || b[i - 1] == b'\n') && b.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            let stop = (find(i, b"\n=cut") + 5).min(b.len());
            blank!(i, stop, true);
            i = stop;
            at_bol = false;
            continue 'outer;
        }
        // block comments
        for (open, close) in lang.block {
            if starts(b, i, open) {
                let end = find(i + open.len(), close.as_bytes());
                let stop = (end + close.len()).min(b.len());
                blank!(i, stop, true);
                i = stop;
                at_bol = false;
                continue 'outer;
            }
        }
        // line comments
        for token in lang.line {
            if !starts(b, i, token) {
                continue;
            }
            let hashish = *token == "#" || *token == ";" || *token == "'";
            if hashish && s & BOL_COMMENT != 0 && !at_bol {
                continue;
            }
            if *token == "#" {
                if s & SPACED_HASH != 0 && !at_bol && i > 0 && !b[i - 1].is_ascii_whitespace() {
                    continue;
                }
                // PHP attributes and shebang-like directives are code
                if lang.id == "php" && starts(b, i, "#[") {
                    continue;
                }
            }
            let end = find(i, b"\n");
            blank!(i, end, true);
            i = end;
            continue 'outer;
        }
        at_bol = false;
        let l = line.min(lines - 1);
        // strings
        if c == b'"' && s & (DQ | TRIPLE | VERBATIM) != 0 {
            if s & TRIPLE != 0 && starts(b, i, "\"\"\"") {
                let end = find(i + 3, b"\"\"\"");
                blank!(i + 3, end, false);
                has_other[l] = true;
                i = (end + 3).min(b.len());
                continue;
            }
            if s & VERBATIM != 0 && i > 0 && (b[i - 1] == b'@' || (b[i - 1] == b'$' && i > 1 && b[i - 2] == b'@')) {
                // "" is the escape; the string may span lines
                let mut k = i + 1;
                while k < b.len() {
                    if b[k] == b'"' {
                        if k + 1 < b.len() && b[k + 1] == b'"' {
                            k += 2;
                            continue;
                        }
                        break;
                    }
                    k += 1;
                }
                blank!(i + 1, k, false);
                has_other[l] = true;
                i = (k + 1).min(b.len());
                continue;
            }
            if s & DQ != 0 {
                let end = close_on_line(i + 1, b'"', true);
                blank!(i + 1, end, false);
                has_other[l] = true;
                i = (end + 1).min(b.len());
                continue;
            }
        }
        if c == b'\'' {
            if s & SQ != 0 {
                if s & TRIPLE != 0 && starts(b, i, "'''") {
                    let end = find(i + 3, b"'''");
                    blank!(i + 3, end, false);
                    has_other[l] = true;
                    i = (end + 3).min(b.len());
                    continue;
                }
                let end = close_on_line(i + 1, b'\'', lang.id != "sql" && lang.id != "sh");
                blank!(i + 1, end, false);
                has_other[l] = true;
                i = (end + 1).min(b.len());
                continue;
            }
            if s & SQ_CHAR != 0 {
                // 'x', '\n', '\u{1F600}': a short run closed on the same line
                let end = if i + 1 < b.len() && b[i + 1] == b'\\' {
                    let e = close_on_line(i + 2, b'\'', false);
                    (e < b.len() && b[e] == b'\'' && e - i <= 12).then_some(e)
                } else {
                    let width = text[i + 1..].chars().next().map_or(1, char::len_utf8);
                    let e = i + 1 + width;
                    (e < b.len() && b[e] == b'\'' && b[i + 1] != b'\'').then_some(e)
                };
                if let Some(end) = end {
                    blank!(i + 1, end, false);
                    has_other[l] = true;
                    i = end + 1;
                    continue;
                }
            }
        }
        if c == b'`' && s & BACKTICK != 0 {
            let mut k = i + 1;
            while k < b.len() && b[k] != b'`' {
                k += if b[k] == b'\\' { 2 } else { 1 };
            }
            let k = k.min(b.len());
            blank!(i + 1, k, false);
            has_other[l] = true;
            i = (k + 1).min(b.len());
            continue;
        }
        if c == b'r' && s & RAW_HASH != 0 && (i == 0 || !is_ident(b[i - 1])) {
            let mut k = i + 1;
            while k < b.len() && b[k] == b'#' {
                k += 1;
            }
            if k < b.len() && b[k] == b'"' {
                let hashes = k - i - 1;
                let mut close = vec![b'"'];
                close.extend(std::iter::repeat_n(b'#', hashes));
                let end = find(k + 1, &close);
                blank!(k + 1, end, false);
                has_other[l] = true;
                i = (end + close.len()).min(b.len());
                continue;
            }
        }
        if c == b'/' && s & REGEX != 0 && i + 1 < b.len() && b[i + 1] != b'/' && b[i + 1] != b'*' && regex_starts(&out, i) {
            let (mut k, mut in_class, mut closed) = (i + 1, false, false);
            while k < b.len() && b[k] != b'\n' {
                match b[k] {
                    b'\\' => k += 1,
                    b'[' => in_class = true,
                    b']' => in_class = false,
                    b'/' if !in_class => {
                        closed = true;
                        break;
                    }
                    _ => {}
                }
                k += 1;
            }
            if closed {
                blank!(i + 1, k, false);
                has_other[l] = true;
                i = k + 1;
                continue;
            }
        }
        has_other[l] = true;
        i += 1;
    }
    let comment_only = has_comment.iter().zip(&has_other).map(|(c, o)| *c && !*o).collect();
    Masked { code: String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()), comment_only }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(lang: &str, text: &str) -> String {
        mask(text, by_id(lang).unwrap()).code
    }

    #[test]
    fn files_are_recognized_by_name_and_extension() {
        let id = |f: &str| detect(f).map(|l| l.id);
        assert_eq!(id("src/Main.java"), Some("java"));
        assert_eq!(id("app/models/user.rb"), Some("rb"));
        assert_eq!(id("cmd/server/main.go"), Some("go"));
        assert_eq!(id("lib/a.dart"), Some("dart"));
        assert_eq!(id("Dockerfile"), Some("docker"));
        assert_eq!(id("docker/Dockerfile.prod"), Some("docker"));
        assert_eq!(id("api.dockerfile"), Some("docker"));
        assert_eq!(id("infra/main.tf"), Some("tf"));
        assert_eq!(id("k8s/base.yaml"), Some("yaml"));
        assert_eq!(id(".env"), Some("conf"));
        assert_eq!(id(".env.production"), Some("conf"));
        assert_eq!(id(".env.example"), None);
        assert_eq!(id("pnpm-lock.yaml"), None);
        assert_eq!(id("src/appsettings.Development.json"), Some("conf"));
        assert_eq!(id("data.json"), None);
        assert_eq!(id("notes.txt"), None);
        assert_eq!(id("Makefile"), None);
    }

    #[test]
    fn yaml_and_headers_are_settled_by_content() {
        let yaml = detect("a.yaml").unwrap();
        let kind = |file: &str, text: &str| refine(yaml, file, text).map(|l| l.id);
        assert_eq!(kind("k8s/base.yaml", "apiVersion: apps/v1\nkind: Deployment\n"), Some("k8s"));
        assert_eq!(kind("deploy/all.yaml", "---\n- apiVersion: v1\n  kind: Pod\n"), Some("k8s"));
        assert_eq!(kind("docker-compose.yml", "services:\n  db:\n    image: postgres\n"), Some("compose"));
        assert_eq!(kind("stack.yml", "services:\n  db:\n    image: postgres\n"), Some("compose"));
        assert_eq!(kind(".github/workflows/ci.yml", "on: push\n"), Some("gha"));
        assert_eq!(kind(".gitlab-ci.yml", "stages: [build]\n"), Some("ci"));
        assert_eq!(kind("template.yaml", "AWSTemplateFormatVersion: '2010-09-09'\n"), Some("cfn"));
        assert_eq!(kind("i18n/en.yml", "hello: Hello\n"), Some("yaml"));
        let c = detect("a.h").unwrap();
        assert_eq!(refine(c, "a.h", "namespace x { class A {}; }").map(|l| l.id), Some("cpp"));
        assert_eq!(refine(c, "a.h", "int add(int a, int b);").map(|l| l.id), Some("c"));
        let m = detect("a.m").unwrap();
        assert_eq!(refine(m, "a.m", "function y = f(x)\n y = x;\nend").map(|l| l.id), None);
        assert_eq!(refine(m, "a.m", "#import \"A.h\"\n@implementation A\n@end").map(|l| l.id), Some("objc"));
    }

    #[test]
    fn general_rules_cover_the_languages_added_later() {
        let six = ["js", "py", "rs", "cs", "sh", "ps"];
        assert!(covers(&six, by_id("java").unwrap()));
        assert!(covers(&six, by_id("go").unwrap()));
        assert!(!covers(&six, by_id("docker").unwrap()));
        assert!(!covers(&six, by_id("msbuild").unwrap()));
        assert!(!covers(&["js", "py"], by_id("java").unwrap()));
        assert!(covers(&["docker"], by_id("docker").unwrap()));
        assert!(covers(&["*"], by_id("yaml").unwrap()));
    }

    #[test]
    fn comments_and_strings_are_blanked_in_place() {
        let src = "int a = 1; // note\nchar *s = \"a // b\"; /* x\n y */ int b;";
        let out = code("c", src);
        assert_eq!(out.len(), src.len());
        assert_eq!(out, "int a = 1;        \nchar *s = \"      \";     \n      int b;");
        // character literals, lifetimes and raw strings
        assert_eq!(code("rs", "let c = '\"'; fn f<'a>(x: &'a str) {} let r = r#\"a \" b\"#;"), "let c = ' '; fn f<'a>(x: &'a str) {} let r = r#\"     \"#;");
        // template literals span lines; regular expressions do not open a string
        assert_eq!(code("js", "const a = `x\n${y}`; const r = /[\"']/g; z = a / b;"), "const a = ` \n    `; const r = /    /g; z = a / b;");
        // triple quotes and # comments
        assert_eq!(code("py", "x = \"\"\"a\n# not a comment\n\"\"\" # real\ny = 'b'"), "x = \"\"\" \n               \n\"\"\"       \ny = ' '");
        // verbatim strings keep "" as content
        assert_eq!(code("cs", "var p = @\"C:\\dir\\\"\"x\"\"\"; int n;"), "var p = @\"            \"; int n;");
        // a # in the middle of a word is not a comment in shell
        assert_eq!(code("sh", "echo $# ${#a} # tail"), "echo $# ${#a}       ");
        assert_eq!(code("docker", "RUN echo a # b\n# c"), "RUN echo a # b\n   ");
        assert_eq!(code("sql", "SELECT 'it''s' -- c\nFROM t"), "SELECT '  '' '     \nFROM t");
    }

    #[test]
    fn comment_only_lines_are_told_apart_from_string_lines() {
        let m = mask("// a\nx = 1; // b\n/* c\n d */\ns = `\n text\n`;", by_id("js").unwrap());
        assert_eq!(m.comment_only, vec![true, false, true, true, false, false, false]);
    }

    #[test]
    fn masking_never_panics_on_odd_input() {
        for lang in LANGS {
            for text in ["", "\"", "'", "`", "/*", "r#\"", "@\"", "'''", "\"\"\"", "/", "a /", "é'é", "'\\", "x = '\u{1F600}'", "#", "\n\n", "\r\n\"\r\n"] {
                let m = mask(text, lang);
                assert_eq!(m.code.len(), text.len(), "{} on {text:?}", lang.id);
                assert_eq!(m.comment_only.len(), text.split('\n').count());
            }
        }
    }
}
