//! Analysis of a single file: applies the rules line by line, measures complexity,
//! nesting and duplication, and evaluates the whole-file rules.
//!
//! It is the same logic as the package analysis of the Molosk platform, applied to
//! local files. Nothing is executed: the content is only read as text.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::excerpt::{self, Excerpt};
use crate::i18n::t;
use crate::rules::{self, Rule};

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static CELL: OnceLock<Regex> = OnceLock::new();
            CELL.get_or_init(|| Regex::new($pat).expect("invalid internal expression"))
        }
    };
}

re!(test_path, r"(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|examples?|samples?|docs?|benchmarks?|bench|testing|e2e|__mocks__|testdata|ci|tools|scripts|\.github|vendored[\w-]*|third_party)/");
re!(test_base, r"\.(test|spec)\.[cm]?[jt]sx?$|_test\.(py|rs)$|^test_.*\.py$|\.d\.[cm]?ts$");
re!(binary_ext, r"(?i)\.(exe|dll|so|dylib|node|bin|pyd|a|lib|jar|class|wasm|msi|scr|com|elf)$");
re!(decisions, r"(?-u)\b(?:if|for|while|case|catch|elif|except|match|foreach)\b|&&|\|\||\?\?|\?");
re!(funcs, r"(?-u)\bfunction\b|=>|\bdef\s|\bfn\s|\b(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?[\w<>\[\],]+\s+\w+\s*\(");
re!(dup_skip, r"^(?://|#|\*|import |from |use |using |\}|\{)");
re!(hook_prepare, r"curl|wget|node\s|sh\s");
re!(hook_script, r"(?:node|sh|bash|python3?)\s+([\w./-]+)");
re!(hook_danger, r"curl|wget|https?://|node\s+-e|eval|base64");
re!(setup_cmdclass, r"cmdclass\s*=|class\s+\w+\s*\(\s*(?:install|develop|build_py|egg_info)\s*\)");
re!(msbuild_exec, r"(?i)<Exec\s+Command=|<DownloadFile\b|<UsingTask\b[^>]*TaskFactory");
re!(nuget_ps1, r"^(?:install|init|uninstall)\.ps1$");
re!(hidden_quoted, r#"['"`]([A-Za-z0-9+/_=-]{16,400})['"`]"#);
re!(hidden_b64, r"^[A-Za-z0-9+/_-]{16,}={0,2}$");
re!(hidden_hex, r"^(?:[0-9a-fA-F]{2}){8,}$");
re!(urlish, r"(?i)^\s*(?:https?|wss?|ftp)://[\w.-]+\.[a-z]{2,}|^\s*(?:https?|wss?)://\d+\.\d+");
re!(hidden_pieces, r#"(?i)['"`]h['"`]\s*\+\s*['"`]t{1,2}['"`]|['"`]ht['"`]\s*\+\s*['"`]tp|['"`]htt['"`]\s*\+\s*['"`]p|['"`]https?['"`]\s*\+\s*['"`]://['"`]|['"`]https?:['"`]\s*\+\s*['"`]//|['"`]hxxps?://"#);
re!(hidden_codes, r"(?i)\[\s*104\s*,\s*116\s*,\s*116\s*,\s*112\b|\b0x68\s*,\s*0x74\s*,\s*0x74\s*,\s*0x70\b|\\x68\\x74\\x74\\x70|\\u0068\\u0074\\u0074\\u0070");
re!(hidden_reversed, r#"['"`][^'"`\n]{0,80}//:s?ptth['"`]"#);

fn fingerprint_marks() -> &'static [Regex] {
    static CELL: OnceLock<Vec<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        [
            r"os\.hostname\s*\(|socket\.gethostname\s*\(|platform\.node\s*\(",
            r"os\.userInfo\s*\(|getpass\.getuser\s*\(|os\.getlogin\s*\(",
            r"os\.networkInterfaces\s*\(|uuid\.getnode\s*\(",
            r#"os\.homedir\s*\(|expanduser\s*\(\s*['"]~"#,
            r"__dirname|os\.getcwd\s*\(|process\.cwd\s*\(",
            r#"dns\.lookup|dns\.resolve|\.burpcollaborator|package\.json['"]\s*\)\.(?:name|version)"#,
        ]
        .iter()
        .map(|p| Regex::new(p).expect("invalid internal expression"))
        .collect()
    })
}

/// Maximum size of an analyzed text file.
pub const MAX_FILE: u64 = 3 * 1024 * 1024;

/// Internal language (used by the rules) from the file extension.
pub fn lang_of_ext(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts" => "js",
        "py" | "pyw" => "py",
        "rs" => "rs",
        "cs" => "cs",
        "sh" | "bash" | "zsh" | "bat" | "cmd" => "sh",
        "ps1" | "psm1" => "ps",
        "targets" | "props" => "msbuild",
        _ => return None,
    })
}

/// Display name of the language (`languages` metric).
pub fn language_name(ext: &str, base: &str) -> &'static str {
    if base == "package.json" {
        return "JSON";
    }
    match ext {
        "js" | "mjs" | "cjs" | "jsx" => "JavaScript",
        "ts" | "tsx" | "mts" | "cts" => "TypeScript",
        "py" | "pyw" => "Python",
        "rs" => "Rust",
        "cs" => "C#",
        "sh" | "bash" | "zsh" => "Shell",
        "bat" | "cmd" => "Batch",
        "ps1" | "psm1" => "PowerShell",
        "targets" | "props" => "MSBuild",
        _ => "Outros",
    }
}

pub fn ext_of(file: &str) -> String {
    file.rsplit('.').next().unwrap_or("").to_ascii_lowercase()
}

pub fn base_of(file: &str) -> String {
    file.rsplit('/').next().unwrap_or(file).to_ascii_lowercase()
}

/// Can the file be analyzed (known language, or a package.json)?
pub fn is_source(file: &str) -> bool {
    base_of(file) == "package.json" || lang_of_ext(&ext_of(file)).is_some()
}

pub fn is_test_path(file: &str) -> bool {
    test_path().is_match(file) || test_base().is_match(&base_of(file))
}

pub fn is_binary_name(file: &str) -> bool {
    binary_ext().is_match(file)
}

/// Executable signatures: PE (MZ), ELF, Mach-O and "fat"/Java class files.
pub fn is_binary_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return head.len() >= 2 && head[0] == 0x4d && head[1] == 0x5a;
    }
    if head[0] == 0x4d && head[1] == 0x5a {
        return true;
    }
    if head[..4] == [0x7f, 0x45, 0x4c, 0x46] {
        return true;
    }
    let v = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    matches!(v, 0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe)
}

#[derive(Debug, Clone, Default)]
pub struct Extra {
    pub install: bool,
    pub test: bool,
    pub soft: bool,
    pub detail: Option<String>,
}

/// Finding without its final severity yet (adjusted in `effective_sev`).
#[derive(Debug, Clone)]
pub struct RawFinding {
    pub rule: usize,
    pub line: u32,
    pub snippet: String,
    /// The line and a few around it, with secrets hidden. `None` when the finding is about the whole file.
    pub code: Option<Excerpt>,
    pub extra: Extra,
}

#[derive(Debug, Default)]
pub struct FileResult {
    pub file: String,
    pub language: &'static str,
    pub total_lines: u64,
    pub code_lines: u64,
    pub minified: bool,
    pub is_test: bool,
    pub decisions: u64,
    pub functions: u64,
    pub findings: Vec<RawFinding>,
    /// (rule index, occurrences in the file) for the line rules.
    pub hits: Vec<(usize, u32)>,
    pub caps: BTreeSet<&'static str>,
    /// Hashes of the 8-line windows (step 4), for duplication detection.
    pub dup_windows: Vec<u64>,
    pub dup_base: u64,
    /// Files run by the install hooks of this package.json.
    pub install_files: Vec<String>,
}

/// Final severity of a finding: common capabilities weigh more in install
/// scripts, and everything weighs one level less in tests and examples.
pub fn effective_sev(rule: &Rule, file: &str, extra: &Extra) -> &'static str {
    let d = rule.def;
    let mut sev = d.sev;
    if extra.install
        && d.kind == "suspeita"
        && (sev == "info" || sev == "minor")
        && d.id != "S019"
        && !(file.ends_with("setup.py") && d.cap != Some("net"))
    {
        sev = "major";
    }
    if extra.soft {
        sev = "minor";
    }
    if extra.test && d.kind == "suspeita" && !extra.install {
        sev = match sev {
            "blocker" => "critical",
            "critical" => "major",
            "major" => "minor",
            _ => "info",
        };
    }
    sev
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

pub fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_string(),
        None => s.to_string(),
    }
}

/// Snippet shown in the local reports: up to 60 characters before the match and 220 in total.
fn snippet_of(line: &str, start: usize, end: usize, mask: bool) -> String {
    let at = floor_boundary(line, start.saturating_sub(60));
    let stop = floor_boundary(line, at + 220);
    let out = if mask && end > start && end <= line.len() && start >= at {
        // secrets are not copied, not even into the local report
        let m = &line[start..end];
        let keep = match m.find(['"', '\'']) {
            Some(q) => q + 1,
            None => floor_boundary(m, 6.min(m.len())),
        };
        let tail_from = end.min(stop).max(start);
        format!("{}{}…{}{}", &line[at..start], &m[..keep], t!("detail.masked"), &line[tail_from..stop.max(tail_from)])
    } else {
        line[at..stop].to_string()
    };
    truncate_chars(out.trim(), 240)
}

fn decode_base64_lenient(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn decode_maybe(s: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(3);
    if hidden_b64().is_match(s) {
        out.push(latin1(&decode_base64_lenient(s)));
    }
    if hidden_hex().is_match(s) {
        let b = s.as_bytes();
        let bytes: Vec<u8> = b
            .chunks(2)
            .filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
            .collect();
        out.push(latin1(&bytes));
    }
    out.push(s.chars().rev().collect());
    out
}

/// Rule S030: address stored as base64, hex, reversed, in pieces or as character codes.
pub fn hidden_url(line: &str) -> Option<String> {
    let line = &line[..floor_boundary(line, 20_000)];
    for c in hidden_quoted().captures_iter(line) {
        for d in decode_maybe(&c[1]) {
            if urlish().is_match(&d) {
                return Some(t!("detail.decodes_to", value = truncate_chars(d.trim(), 80)));
            }
        }
    }
    if hidden_pieces().is_match(line) {
        return Some(t!("detail.url_pieces").into());
    }
    if hidden_codes().is_match(line) {
        return Some(t!("detail.url_codes").into());
    }
    if hidden_reversed().is_match(line) {
        return Some(t!("detail.url_reversed").into());
    }
    None
}

/// Counts the decision points of a line (if, for, &&, ||, ??, ternary...).
fn count_decisions(raw: &str) -> u64 {
    let mut n = 0;
    for m in decisions().find_iter(raw) {
        if m.as_str() == "?" {
            // ternary: needs a ":" ahead, before a ".", "?" or another ":"
            let rest = &raw[m.end()..];
            match rest.find(['.', ':', '?']) {
                Some(i) if rest.as_bytes()[i] == b':' => n += 1,
                _ => {}
            }
        } else {
            n += 1;
        }
    }
    n
}

fn fnv1a(lines: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            h ^= u64::from(b'\n');
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        for b in l.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

fn posix_join_dir(file: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = match file.rfind('/') {
        Some(i) => file[..i].split('/').collect(),
        None => Vec::new(),
    };
    for p in rel.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn is_comment_start(t: &str) -> bool {
    t.starts_with("//")
        || (t.starts_with('#') && !t.starts_with("#!"))
        || t.starts_with('*')
        || t.starts_with("<!--")
        || t.starts_with(">>>")
        || (t.starts_with("...") && t[3..].chars().next().is_some_and(char::is_whitespace))
}

/// Analyzes a file. `file` is the path relative to the root, with "/".
/// `install` means the file runs during installation or the build.
pub fn analyze_file(file: &str, text: &str, install: bool) -> Option<FileResult> {
    let ext = ext_of(file);
    let base = base_of(file);
    let lang = if base == "package.json" { "json" } else { lang_of_ext(&ext)? };
    let is_test = is_test_path(file);
    let lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let code_lines = lines.iter().filter(|l| !l.trim().is_empty()).count() as u64;
    let longest = lines.iter().map(|l| l.len()).max().unwrap_or(0);
    let minified = lang == "js"
        && code_lines > 0
        && (text.len() as f64 / code_lines as f64 > 400.0 || (longest > 5000 && code_lines < 60));

    let mut res = FileResult {
        file: file.to_string(),
        language: language_name(&ext, &base),
        total_lines: if text.is_empty() { 0 } else { lines.len() as u64 - u64::from(text.ends_with('\n')) },
        code_lines,
        minified,
        is_test,
        ..Default::default()
    };
    let base_extra = Extra { install, test: is_test, soft: false, detail: None };

    // package.json: install hooks
    if lang == "json" {
        let Ok(j) = serde_json::from_str::<serde_json::Value>(text) else { return Some(res) };
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            let Some(cmd) = j.get("scripts").and_then(|s| s.get(hook)).and_then(|c| c.as_str()) else { continue };
            if cmd.is_empty() || (hook == "prepare" && !hook_prepare().is_match(cmd)) {
                continue;
            }
            let snippet = truncate_chars(&format!("\"{hook}\": \"{cmd}\""), 240);
            // the line of the file where the hook is written
            let key = format!("\"{hook}\"");
            let at = lines.iter().position(|l| l.trim_start().strip_prefix(&key).is_some_and(|rest| rest.trim_start().starts_with(':')));
            let line = at.map_or(1, |i| i as u32 + 1);
            let code = at.map(|i| excerpt::build(&lines, i, 0));
            if hook != "prepare" {
                res.findings.push(RawFinding { rule: rules::by_id("S060").index, line, snippet: snippet.clone(), code: code.clone(), extra: base_extra.clone() });
            }
            for c in hook_script().captures_iter(cmd) {
                let rel = c[1].strip_prefix("./").unwrap_or(&c[1]);
                res.install_files.push(posix_join_dir(file, rel));
            }
            let as_install = Extra { install: true, ..base_extra.clone() };
            for id in ["S001", "S020", "S031", "S032", "S042", "S066"] {
                let r = rules::by_id(id);
                if r.find(cmd).is_some() {
                    res.findings.push(RawFinding { rule: r.index, line, snippet: snippet.clone(), code: code.clone(), extra: as_install.clone() });
                }
            }
            if hook_danger().is_match(cmd) {
                res.findings.push(RawFinding { rule: rules::by_id("S061").index, line, snippet: snippet.clone(), code: code.clone(), extra: as_install });
            }
        }
        return Some(res);
    }

    let all = rules::compiled();
    let active: Vec<&Rule> = all
        .iter()
        .filter(|r| {
            let d = r.def;
            (r.re.is_some() || d.func == Some("hiddenUrl"))
                && d.langs.contains(&lang)
                && (d.ext.is_empty() || d.ext.contains(&ext.as_str()))
                // bugs, smells and hotspots: only in readable production code
                && !(d.kind != "suspeita" && d.id != "V001" && (is_test || minified))
        })
        .collect();

    let mut per_rule = vec![0u32; all.len()];
    let mut depth: i64 = 0;
    let mut max_depth: i64 = 0;
    let mut decisions_n: u64 = 0;
    let mut long_lines = 0u32;
    let mut comment = false;

    for (i, raw) in lines.iter().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let t = raw.trim_start();
        // comments: most rules do not look at them
        let mut is_comment = comment
            || (is_comment_start(t) && !(lang == "cs" && t.starts_with('#')) && !(lang == "rs" && t.starts_with("#[")));
        if lang != "py" && lang != "sh" {
            if !comment && t.starts_with("/*") {
                is_comment = true;
            }
            if t.contains("/*") && !t.contains("*/") {
                comment = true;
            } else if comment && t.contains("*/") {
                comment = false;
            }
        }
        if !minified && raw.len() > 300 && !is_comment {
            long_lines += 1;
        }
        if !is_comment {
            decisions_n += count_decisions(raw);
            if !minified && lang != "py" {
                if raw.len() < 2000 {
                    for b in raw.bytes() {
                        if b == b'{' {
                            depth += 1;
                            max_depth = max_depth.max(depth);
                        } else if b == b'}' {
                            depth = (depth - 1).max(0);
                        }
                    }
                }
            } else if lang == "py" {
                max_depth = max_depth.max(((raw.len() - t.len()) / 4) as i64);
            }
        }
        let line = &raw[..floor_boundary(raw, 60_000)];
        for r in &active {
            let d = r.def;
            if is_comment && !d.keep_comments {
                continue;
            }
            let clock = timing::start();
            let (hit, detail) = if r.re.is_some() {
                (r.find(line), None)
            } else {
                match hidden_url(line) {
                    Some(detail) => (Some((0, 0)), Some(detail)),
                    None => (None, None),
                }
            };
            timing::stop(clock, r.index);
            let Some((start, end)) = hit else { continue };
            if let Some(c) = d.cap {
                res.caps.insert(c);
            }
            let seen = per_rule[r.index];
            per_rule[r.index] = seen + 1;
            if seen < d.max {
                let mask = d.id == "V001" || d.id == "V002";
                res.findings.push(RawFinding {
                    rule: r.index,
                    line: (i + 1) as u32,
                    snippet: snippet_of(line, start, end, mask),
                    code: Some(excerpt::build(&lines, i, start)),
                    extra: Extra { detail, ..base_extra.clone() },
                });
            }
        }
    }
    res.hits = per_rule.iter().enumerate().filter(|(_, &n)| n > 0).map(|(i, &n)| (i, n)).collect();

    // whole-file rules
    let funcs_n = if text.len() < 2_000_000 { funcs().find_iter(text).count() as u64 } else { 0 };
    res.decisions = decisions_n;
    res.functions = funcs_n.max(1);
    let add = |res: &mut FileResult, id: &str, snippet: String, extra: Extra| {
        res.findings.push(RawFinding { rule: rules::by_id(id).index, line: 1, snippet, code: None, extra });
    };
    if minified {
        add(&mut res, "S019", t!("detail.minified", kb = text.len() / 1024, lines = code_lines), base_extra.clone());
    } else if !is_test {
        if decisions_n > 250 {
            add(&mut res, "C010", t!("detail.decisions", decisions = decisions_n, lines = code_lines), base_extra.clone());
        }
        if max_depth > 6 {
            add(&mut res, "C011", t!("detail.nesting", depth = max_depth), base_extra.clone());
        }
        if code_lines > 1500 {
            add(&mut res, "C012", t!("detail.lines", lines = code_lines), base_extra.clone());
        }
        if long_lines > 3 {
            add(&mut res, "C013", t!("detail.long_lines", n = long_lines), base_extra.clone());
        }
        if code_lines > 150 && decisions_n as f64 / code_lines as f64 > 0.6 && max_depth > 7 {
            add(
                &mut res,
                "S070",
                t!("detail.dense", decisions = decisions_n, lines = code_lines, depth = max_depth),
                base_extra.clone(),
            );
        }
        // duplication: identical 8-line blocks across files or within the same file
        let norm: Vec<&str> = lines.iter().map(|l| l.trim()).filter(|l| l.len() > 12 && !dup_skip().is_match(l)).collect();
        let mut i = 0;
        while i + 8 <= norm.len() {
            res.dup_windows.push(fnv1a(&norm[i..i + 8]));
            i += 4;
        }
        res.dup_base = norm.len() as u64;
    }

    // ----- wrap-up: combined rules -----
    let has = |c: &str| res.caps.contains(c);
    let (net, shell, eval) = (has("net"), has("shell"), has("eval"));
    let (envall, secretfile, blob) = (has("envall"), has("secretfile"), has("blob"));
    // machine fingerprinting: needs several signals in the same file
    if lang == "js" || lang == "py" {
        let marks = fingerprint_marks().iter().filter(|re| re.is_match(text)).count();
        if marks >= 4 && net {
            add(
                &mut res,
                "S052",
                t!("detail.fingerprint", n = marks),
                base_extra.clone(),
            );
        }
    }
    // in setup.py, running commands and reading the version file is routine: only the network counts
    if install && (net || (base != "setup.py" && (shell || eval))) {
        let mut what = Vec::new();
        if net {
            what.push(t!("detail.what.net"));
        }
        if shell {
            what.push(t!("detail.what.shell"));
        }
        if eval {
            what.push(t!("detail.what.eval"));
        }
        add(&mut res, "S061", t!("detail.uses", what = what.join(", ")), base_extra.clone());
    }
    if (envall || secretfile) && net && !is_test {
        let what = if secretfile { t!("detail.secret_files_net") } else { t!("detail.env_net") };
        add(&mut res, "S080", what.into(), base_extra.clone());
    }
    if blob && eval {
        add(&mut res, "S081", t!("detail.blob_eval").into(), base_extra.clone());
    }
    // install hooks outside npm
    if base == "setup.py" && setup_cmdclass().is_match(text) {
        add(
            &mut res,
            "S060",
            t!("detail.cmdclass").into(),
            Extra { soft: true, ..base_extra.clone() },
        );
    }
    if lang == "msbuild" && msbuild_exec().is_match(text) {
        add(&mut res, "S060", t!("detail.msbuild").into(), base_extra.clone());
    }
    if nuget_ps1().is_match(&base) {
        add(&mut res, "S060", t!("detail.nuget", file = base), base_extra.clone());
    }
    Some(res)
}

/// Rule performance diagnostics: with `MOLOSK_TIMING=1`, the time spent
/// on each rule is printed to stderr at the end of the scan.
pub mod timing {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    use std::time::Instant;

    fn table() -> Option<&'static Vec<AtomicU64>> {
        static CELL: OnceLock<Option<Vec<AtomicU64>>> = OnceLock::new();
        CELL.get_or_init(|| {
            std::env::var_os("MOLOSK_TIMING").filter(|v| !v.is_empty()).map(|_| (0..crate::rules::RULES.len()).map(|_| AtomicU64::new(0)).collect())
        })
        .as_ref()
    }

    pub fn start() -> Option<Instant> {
        table().map(|_| Instant::now())
    }

    pub fn stop(clock: Option<Instant>, rule: usize) {
        if let (Some(t), Some(table)) = (clock, table()) {
            table[rule].fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
    }

    pub fn report() {
        let Some(table) = table() else { return };
        let mut rows: Vec<(u64, &str)> = table.iter().enumerate().map(|(i, n)| (n.load(Ordering::Relaxed), crate::rules::RULES[i].id)).collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.0));
        let total: u64 = rows.iter().map(|r| r.0).sum();
        eprintln!("molosk: time per rule (sum across threads): {} ms", total / 1_000_000);
        for (ns, id) in rows.iter().take(15) {
            eprintln!("  {id}  {:>8} ms", ns / 1_000_000);
        }
    }
}
