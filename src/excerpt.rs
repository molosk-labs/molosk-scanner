//! Code excerpt of a finding: its line and a few around it, ready to be shown.
//!
//! It is what the local HTML report displays and, only with `--upload --with-code`,
//! what goes to the dashboard. Everything that looks like a secret is replaced by
//! [`MASK`] here, before the excerpt exists: no other part of the scanner ever
//! holds an unmasked one. When in doubt, the value is hidden. The formats are the known
//! ones: no list can recognize every secret.

use std::ops::Range;

use regex::Regex;
use serde::Serialize;

/// Lines shown before and after the line of the finding.
const AROUND: usize = 3;
/// Characters kept of each line.
const MAX_LINE: usize = 200;
/// Bytes of a very long line that are looked at, before and after the window that is shown.
const MARGIN: usize = 2_000;
/// How far the beginning or the end of a private key is looked for.
const KEY_LINES: usize = 80;
/// What stands in for a hidden value. The same in every language: it is part of the upload.
pub const MASK: &str = "••••••";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Excerpt {
    /// Number of the first line.
    pub start: u32,
    pub lines: Vec<String>,
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static CELL: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            CELL.get_or_init(|| Regex::new($pat).expect("invalid internal expression"))
        }
    };
}

// formats of well-known services: hidden wherever they are
re!(known_token, r"(?:AKIA|ASIA)[0-9A-Z]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|xox[a-z]-[A-Za-z0-9-]{10,}|(?:sk|rk|pk|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]+|npm_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{12,}|pypi-[A-Za-z0-9_-]{16,}|mlk_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?");
// the value is in the only group of each expression below
re!(url_login, r#"(?i)[a-z][a-z0-9+.-]*://([^\s/@'"`]*:[^\s/@'"`]+)@"#);
re!(webhook, r#"(?i)(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/(?:services|workflows)|webhook\.office\.com|api\.telegram\.org/bot)([^\s'"`]+)"#);
re!(auth_header, r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})");
re!(flag_value, r#"(?i)(?:^|[\s'"`])(?:--?(?:password|passwd|pass|pwd|token|secret|api-?key|auth)(?:=|\s+)|-u\s+)([^\s$'"`{}]{3,})"#);
re!(pair_value, r#"(?i)(?:password|passwd|pwd|accountkey|sharedaccesskey|secret|token|api_?key|access_?key|signature|sig)=([^;&\s'"`$<{][^;&\s'"`]*)"#);
re!(env_value, r#"\b[A-Z0-9_]*(?:PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL|SENHA)[A-Z0-9_]*\s*=\s*([^\s'"`$=][^\s'"`]*)"#);
// a word that tells that the values of the line may be secret
re!(sensitive, r"(?i)pass(?:word|wd|phrase|code)|\bpass\b|_pass\b|pwd|senha|contrase|passwort|mot_?de_?passe|secret|segredo|token|(?:api|access|private|encryption|signing|master|account|auth)[_-]?key|credential|credencia|authorization|\bauth\b|cookie|jwt|connection[_-]?string|\bdsn\b|\bsalt\b|hmac|cipher|(?:en|de)crypt|\bsign(?:er)?\b|getconnection|createconnection|mysqli?_p?connect|\bpdo\(|basic_?auth|\blogin\(|securestring|sshpass|\bkeyring\b");
// `-p` is the password for these programs
re!(short_flag, r#"(?i)\b(?:mysql\w*|mariadb\w*|sshpass|sqlcmd|bcp|mongo\w*|redis-cli|(?:docker|podman|helm|oras|crane|az|registry)\s+(?:\S+\s+)?login)\b.*?\s-(?:p|a)\s*['"]?([^\s'"$-][^\s'"]{2,})"#);
re!(plain_value, r"(?i)(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|token|key|credential)[\w-]*(?:\s+[\w-]+){0,3}\s*[=:]\s*([A-Za-z0-9+/_.!@#%^&*~=-]{6,})");
// in a comment there are no variables: what comes after the name is the value
re!(comment_value, r#"(?i)(?://|#|/\*|^\s*\*|<!--|--\s).*?(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|segredo|token|key|credential|contrase\w+)[\w-]*(?:\s+[\w-]+){0,3}\s*[=:]\s*([^\s'"`]{3,})"#);
// `password: value` alone in the line, as in YAML
re!(setting_value, r#"(?i)^\s*-?\s*[\w.-]*(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|token|key|credential)[\w.-]*\s*:\s*([^\s'"`{\[(|>&*$][^\s,;]*)\s*$"#);
re!(type_name, r"^(?i:str(?:ing)?|int|number|bool(?:ean)?|any|unknown|null|none|nil|undefined|true|false|bytes|object|secretstr)\b|[<\[(]");
re!(algorithm, r"^(?i:(?:hmac-?)?(?:sha-?[0-9][0-9/-]{0,6}|md[245]|(?:3?des|aes|rc[245]|bf|blowfish|rsa|ecdsa|hs|rs|es)(?:-?[0-9]{1,4})?(?:[-/](?:ede3?|ecb|cbc|gcm|ctr|cfb|ofb))*(?:/\w*padding)?))$");
re!(long_run, r"[A-Za-z0-9+/_=-]{20,}");
re!(identifier, r"^[\w.:-]+$");
// the name right before `=` or `:`
re!(name_before, r#"([\w.$-]+)['"`\])]*\s*[:=]+>?$"#);
re!(address, r"^(?:\.{0,2}/|@|(?i:https?)://)[\w./@:?-]*$");
re!(base64_line, r#"^[\s'"`+,;\\rn]*[A-Za-z0-9+/=]{4,}[\s'"`+,;\\rn]*$"#);
re!(key_header, r"^\s*(?:Proc-Type|DEK-Info|Comment|Version):");

/// Bits per character: random text is high, words and paths are low.
fn entropy(s: &str) -> f64 {
    let mut count = [0u32; 256];
    s.bytes().for_each(|b| count[b as usize] += 1);
    let n = s.len() as f64;
    count.iter().filter(|&&c| c > 0).map(|&c| f64::from(c) / n).map(|p| -p * p.log2()).sum()
}

fn looks_random(s: &str, min_digits: usize) -> bool {
    let digits = s.bytes().filter(u8::is_ascii_digit).count();
    digits >= min_digits && s.bytes().any(|b| b.is_ascii_alphabetic()) && entropy(s) >= 3.2
}

/// Contents of the string literals of the line, without the quotes. One left open goes to the end.
fn literals(line: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut open: Option<(u8, usize)> = None;
    let mut escaped = false;
    for (i, b) in line.bytes().enumerate() {
        match open {
            Some((q, from)) => {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    out.push(from..i);
                    open = None;
                }
            }
            None if matches!(b, b'"' | b'\'' | b'`') => open = Some((b, i + 1)),
            None => {}
        }
    }
    if let Some((_, from)) = open {
        out.push(from..line.len());
    }
    out
}

/// The parts of the line to hide. `cut` = the text starts in the middle of a line, so
/// there is no telling what is inside quotes.
fn secrets(line: &str, cut: bool) -> Vec<Range<usize>> {
    let mut out: Vec<Range<usize>> = known_token().find_iter(line).map(|m| m.range()).collect();
    for re in [url_login(), webhook(), auth_header(), flag_value(), env_value(), comment_value(), short_flag()] {
        out.extend(re.captures_iter(line).filter_map(|c| c.get(1)).map(|m| m.range()));
    }
    out.extend(setting_value().captures(line).and_then(|c| c.get(1)).filter(|m| !type_name().is_match(m.as_str())).map(|m| m.range()));
    let quoted = literals(line);
    let in_quotes = |r: &Range<usize>| cut || quoted.iter().any(|q| q.start <= r.start && r.end <= q.end);
    out.extend(pair_value().captures_iter(line).filter_map(|c| c.get(1)).map(|m| m.range()).filter(in_quotes));
    out.extend(long_run().find_iter(line).map(|m| m.range()).filter(|r| {
        let quoted = in_quotes(r);
        (quoted || r.len() >= 32) && !algorithm().is_match(&line[r.clone()]) && looks_random(&line[r.clone()], if quoted { 1 } else { 4 })
    }));

    if !sensitive().is_match(line) {
        return out;
    }
    for q in &quoted {
        let text = &line[q.clone()];
        // the name of the algorithm is often the very problem being pointed out
        if text.is_empty() || algorithm().is_match(text) {
            continue;
        }
        // `password = "..."`, `"token": "..."`, `login(secret, "...")`: the name comes before, the value is hidden whole
        let before = line[..q.start - 1].trim_end();
        let from = before.char_indices().rev().nth(80).map_or(0, |(i, _)| i);
        let assigned = before.ends_with(['=', ':', '(', ',', '>', '+', '[', '?', '|', '&']) && sensitive().is_match(&before[from..]);
        // `getenv("API_TOKEN")`, `type="password"`: it is the name of the thing, not its value
        let is_name = identifier().is_match(text) && sensitive().is_match(text) && !looks_random(text, 1);
        let is_key = line[q.end..].trim_start_matches(['"', '\'', '`']).trim_start().starts_with([':', ']']);
        let is_address = address().is_match(text);
        let named = name_before().captures(before).is_some_and(|c| sensitive().is_match(&c[1]));
        if (assigned && !is_key && (named || !is_name)) || (text.len() >= 6 && !text.contains(char::is_whitespace) && !is_name && !is_key && !is_address) {
            out.push(q.clone());
        }
    }
    // without quotes, as in comments and settings: only what has the look of a value, not of a variable
    out.extend(plain_value().captures_iter(line).filter_map(|c| c.get(1)).map(|m| m.range()).filter(|r| {
        let v = &line[r.clone()];
        v.bytes().any(|b| b.is_ascii_digit()) && v.bytes().any(|b| b.is_ascii_alphabetic()) && !line[r.end..].starts_with(['(', '[', '.'])
    }));
    out
}

fn boundary_down(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Nothing invisible reaches the screen: a tab becomes spaces, and the characters used to
/// disguise code (text direction, zero width) and control ones show their code.
fn push_visible(out: &mut String, c: char) {
    match c {
        '\t' => out.push_str("    "),
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{2028}' | '\u{2029}' => out.push_str(&format!("⟨U+{:04X}⟩", c as u32)),
        c if c.is_control() => out.push_str(&format!("⟨U+{:04X}⟩", c as u32)),
        c => out.push(c),
    }
}

/// The line as it is shown, from the byte `at` on, with the secrets hidden.
fn show(line: &str, at: usize) -> String {
    let at = boundary_down(line, at);
    let from = boundary_down(line, at.saturating_sub(MARGIN));
    let to = boundary_down(line, at + MARGIN);
    let mut hidden = secrets(&line[from..to], from > 0);
    hidden.sort_by_key(|r| r.start);

    let mut out = String::new();
    if at > 0 {
        out.push('…');
    }
    let mut next = 0;
    let mut shown = 0;
    let mut covered = 0; // end of the hidden part being skipped
    for (i, c) in line[from..to].char_indices() {
        let mut hide = i < covered;
        while next < hidden.len() && hidden[next].start <= i {
            if hidden[next].end > i {
                if !hide && from + i >= at {
                    out.push_str(MASK);
                    shown += MASK.chars().count();
                }
                hide = true;
                covered = covered.max(hidden[next].end);
            }
            next += 1;
        }
        if hide {
            // the window starts inside a hidden part: say so
            if from + i == at && out.ends_with('…') {
                out.push_str(MASK);
            }
            continue;
        }
        if from + i < at {
            continue;
        }
        if shown >= MAX_LINE {
            out.push('…');
            return out;
        }
        push_visible(&mut out, c);
        shown += 1;
    }
    if to < line.len() {
        out.push('…');
    }
    out.truncate(out.trim_end().len());
    out
}

/// Which lines from `first` to `last` belong to a private key written over several lines.
/// The beginning or the end of the key may be out of the excerpt.
fn key_lines(lines: &[&str], first: usize, last: usize) -> Vec<bool> {
    let body = |l: &str| base64_line().is_match(l) || l.trim().is_empty() || key_header().is_match(l);
    let mut hide = vec![false; last - first + 1];
    // below the beginning
    let mut inside = false;
    for i in first.saturating_sub(KEY_LINES)..=last {
        inside = if lines[i].contains(" KEY-----") && lines[i].contains("-----BEGIN ") { !lines[i].contains("-----END ") } else { inside && body(lines[i]) };
        if i >= first && inside && !lines[i].contains("-----BEGIN ") {
            hide[i - first] = true;
        }
    }
    // above the end
    let mut inside = false;
    for i in (first..lines.len().min(last + KEY_LINES)).rev() {
        inside = if lines[i].contains(" KEY-----") && lines[i].contains("-----END ") { !lines[i].contains("-----BEGIN ") } else { inside && body(lines[i]) };
        if i <= last && inside && !lines[i].contains("-----END ") {
            hide[i - first] = true;
        }
    }
    // the last line of any encoded block is short: it goes with the one before
    for i in first.max(1)..=last {
        if base64_line().is_match(lines[i]) && lines[i - 1].trim().len() >= 40 && base64_line().is_match(lines[i - 1]) {
            hide[i - first] = true;
        }
    }
    hide
}

/// Excerpt around the line `hit` (from 0), whose match starts at the byte `at`.
pub fn build(lines: &[&str], hit: usize, at: usize) -> Excerpt {
    let mut first = hit.saturating_sub(AROUND);
    let mut last = (hit + AROUND).min(lines.len() - 1);
    // blank lines at the ends say nothing
    while first < hit && lines[first].trim().is_empty() {
        first += 1;
    }
    while last > hit && lines[last].trim().is_empty() {
        last -= 1;
    }
    let part = &lines[first..=last];
    let hide = key_lines(lines, first, last);
    let mut windowed = None;
    let mut out: Vec<String> = part
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if hide[i] {
                return MASK.to_string();
            }
            let long = first + i == hit && l.chars().nth(MAX_LINE).is_some();
            if long && at > 60 {
                windowed = Some(i);
                return show(l, at - 60);
            }
            show(l, 0)
        })
        .collect();
    // the indentation that every line has only takes up room
    let indent = |l: &String| l.len() - l.trim_start_matches(' ').len();
    let common = out.iter().enumerate().filter(|(i, l)| !l.is_empty() && !hide[*i] && windowed != Some(*i)).map(|(_, l)| indent(l)).min().unwrap_or(0);
    for l in &mut out {
        l.drain(..indent(l).min(common));
    }
    Excerpt { start: (first + 1) as u32, lines: out }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(s: &str) -> String {
        build(&[s], 0, 0).lines.remove(0)
    }

    #[test]
    fn secrets_never_get_into_an_excerpt() {
        // (line, what must not be in the excerpt)
        let digits = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";
        let cases: Vec<(String, &str)> = vec![
            (r#"const password = "Tr0ub4dor-Harbor-2024";"#.into(), "Tr0ub4dor"),
            (r#"const password = "correct horse battery staple";"#.into(), "horse"),
            (r#"password: 'abc','#"#.into(), "abc"),
            (r#"const p = process.env.DB_PASSWORD || "fallback-1";"#.into(), "fallback-1"),
            (r#"{ "token": "short1" }"#.into(), "short1"),
            (r#"login("admin", "Sup3rSecret!");"#.into(), "Sup3rSecret"),
            (r#"if (user.password === "hunter2") return true;"#.into(), "hunter2"),
            (r#"client.auth("robot", "hunter2")"#.into(), "hunter2"),
            (r#"let senha = `minha senha`;"#.into(), "minha"),
            (r#"var secret = "unterminated value"#.into(), "unterminated"),
            (r#"password = "with \" quote inside""#.into(), "inside"),
            (format!("const k = '{}{}';", "AKIA", "ABCDEFGHIJKLMNOP"), "ABCDEFGH"),
            (format!("x = \"{}_{}\"", "ghp", "abcdefghijklmnopqrstuvwxyz0123456789"), "abcdefgh"),
            (format!("send('{}')", digits), "9f8e7d6c"),
            (format!("# {digits}"), "9f8e7d6c"),
            ("mongodb://root:s3cr3t@db.example.com/app".into(), "s3cr3t"),
            (r#"const url = "postgres://app:pw@db/app";"#.into(), ":pw@"),
            (r#"fetch(u, { headers: { Authorization: "Bearer abc.def.ghi" } })"#.into(), "abc.def"),
            ("curl -u robot:hunter2 https://example.com".into(), "hunter2"),
            (r#"exec("mysql --password=hunter2 -h db")"#.into(), "hunter2"),
            (r#"exec("tool --token hunter2 run")"#.into(), "hunter2"),
            (r#"var c = "Server=db;User Id=sa;Password=hunter2;";"#.into(), "hunter2"),
            (r#"get("https://example.com/x?token=hunter2&a=1")"#.into(), "hunter2"),
            ("export API_TOKEN=hunter2".into(), "hunter2"),
            ("DB_PASSWORD=hunter".into(), "=hunter"),
            ("// token: abc123def456".into(), "abc123"),
            (r#"post("https://hooks.slack.com/services/T000/B000/XYZ")"#.into(), "B000"),
            ("const pin = 1; /* senha do banco: abacaxi */".into(), "abacaxi"),
            ("# db password: pineapple".into(), "pineapple"),
            (r#"SqlMapper.GetConnection(url, "root", "hunter22");"#.into(), "hunter22"),
            (r#"mysql.createConnection("db", "root", "hunter22")"#.into(), "hunter22"),
            (r#"$c = ConvertTo-SecureString "hunter22" -AsPlainText -Force"#.into(), "hunter22"),
            ("mysql -u root -phunter2 app".into(), "hunter2"),
            ("sshpass -p 'hunter2' ssh host".into(), "hunter2"),
            ("docker login -u bot -p hunter2 ghcr.io".into(), "hunter2"),
            ("  password: pineapple".into(), "pineapple"),
            (r#"crypto.createHmac("sha256", "hunter22");"#.into(), "hunter22"),
            (r#"jwt.sign(payload, "hunter2");"#.into(), "hunter2"),
            (r#"post("https://discord.com/api/webhooks/123/abc")"#.into(), "123/abc"),
        ];
        for (text, secret) in cases {
            assert!(text.contains(secret), "bad case: {text}");
            let shown = line(&text);
            assert!(!shown.contains(secret), "leaked {secret:?}: {shown}");
            assert!(shown.contains(MASK), "no mark in: {shown}");
        }
    }

    #[test]
    fn ordinary_code_stays_readable() {
        for text in [
            r#"const { execSync } = require('child_process');"#,
            r#"import { AuthService } from "./core/auth.service";"#,
            r#"const token = process.env.API_TOKEN;"#,
            r#"const token = os.getenv("API_TOKEN");"#,
            r#"<input type="password" name="password">"#,
            r#"const password = readPassword(prompt);"#,
            "docker run -p 8080:80 nginx",
            r#"app.post("/login", handler);"#,
            r#"crypto.createCipheriv("des-ecb", key, null);"#,
            r#"Cipher.getInstance("AES/ECB/PKCS5Padding");"#,
            "password: string;",
            "token: str","secret: Option<String>",
            r#"throw new Error("the password is not valid");"#,
            "return execSync(`git rev-parse ${branch}`).toString();",
            r#"el.innerHTML = "<b>" + name + "</b>";"#,
            "fn upload_payload_follows_the_contract_and_has_no_code() {",
            r#"fetch("https://example.com/api/v1/token")"#,
            "for (let i = 0; i < list.length; i++) total += list[i].price;",
        ] {
            assert_eq!(line(text), text);
        }
    }

    #[test]
    fn a_private_key_is_hidden_line_by_line() {
        let begin = format!("-----BEGIN RSA {} KEY-----", "PRIVATE");
        let end = format!("-----END RSA {} KEY-----", "PRIVATE");
        let body = "MIIEowIBAAKCAQEAwJ7zQm0kq9Yd3Fh2sV8xLpT5uNcRbEaGiHoKjMlPnQrStUvW";
        let all = ["key = '''", &begin, body, body, "kJ8=", &end, "'''"];
        for hit in 0..all.len() {
            let shown = build(&all, hit, 0).lines.join("\n");
            assert!(!shown.contains("MIIE") && !shown.contains("kJ8"), "hit {hit}: {shown}");
        }
        // code that only mentions the markers is not a key
        let code = ["k = k.replace('-----BEGIN PRIVATE KEY-----', '')", "go(k);", "done();"];
        assert_eq!(build(&code, 1, 0).lines[1..], ["go(k);", "done();"]);
        // neither the beginning nor the end in sight
        let shown = build(&[body, body, body, "kJ8=", "x", "y", "z", "w"], 6, 0).lines.join("\n");
        assert!(!shown.contains("kJ8"), "{shown}");
    }

    #[test]
    fn the_lines_around_come_with_their_numbers() {
        let src = ["a", "", "    if (x) {", "\t\tone();", "        two();", "        three();", "    }", "", "end"];
        let e = build(&src, 4, 0);
        assert_eq!((e.start, e.lines.len()), (3, 5), "blank lines at the ends are left out");
        assert_eq!(e.lines, ["if (x) {", "    one();", "    two();", "    three();", "}"]);
        assert_eq!(build(&src, 0, 0).start, 1);
        assert_eq!(build(&["only"], 0, 0), Excerpt { start: 1, lines: vec!["only".into()] });
    }

    #[test]
    fn long_lines_and_invisible_characters_are_tamed() {
        let far = format!("ok();{}steal(data);{}", " ".repeat(500), "x();".repeat(20_000));
        let shown = build(&[&far], 0, 505).lines.remove(0);
        assert!(shown.starts_with('…') && shown.ends_with('…') && shown.contains("steal(data);"), "{shown}");
        assert!(shown.chars().count() <= MAX_LINE + 2);
        // the secret of a long line is hidden even when the window starts in the middle of it
        let long = format!("{}const password = \"{}\";{}", "a();".repeat(200), "hunter2 ".repeat(20), "b();".repeat(200));
        for at in (700..1100).step_by(7) {
            let shown = build(&[&long], 0, at).lines.remove(0);
            assert!(!shown.contains("hunter2"), "at {at}: {shown}");
        }
        assert_eq!(line("a\u{202e}b\u{200b}c\u{7}"), "a⟨U+202E⟩b⟨U+200B⟩c⟨U+0007⟩");
        assert!(line(&"ç".repeat(5_000)).chars().count() <= MAX_LINE + 1);
    }
}
