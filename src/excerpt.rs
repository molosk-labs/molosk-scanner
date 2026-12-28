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
/// How far the rest of a document of a manifest is looked through.
const MANIFEST_LINES: usize = 400;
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
// `ENV NAME value` of a Dockerfile, the form without `=`: the rest of the line is the value
re!(docker_env, r"(?i)^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL|SENHA)[A-Z0-9_]*[ \t]+(\S.*?)\s*$");
// a word that tells that the values of the line may be secret
re!(sensitive, r"(?i)pass(?:word|wd|phrase|code)|\bpass\b|_pass\b|pwd|senha|contrase|passwort|mot_?de_?passe|secret|segredo|token|(?:api|access|private|encryption|signing|master|account|auth)[_-]?key|credential|credencia|authorization|\bauth\b|cookie|jwt|connection[_-]?string|\bdsn\b|\bsalt\b|hmac|cipher|(?:en|de)crypt|\bsign(?:er)?\b|getconnection|createconnection|mysqli?_p?connect|\bpdo\(|basic_?auth|\blogin\(|securestring|sshpass|\bkeyring\b");
// `-p` is the password for these programs
re!(short_flag, r#"(?i)\b(?:mysql\w*|mariadb\w*|sshpass|sqlcmd|bcp|mongo\w*|redis-cli|(?:docker|podman|helm|oras|crane|az|registry)\s+(?:\S+\s+)?login)\b.*?\s-(?:p|a)\s*['"]?([^\s'"$-][^\s'"]{2,})"#);
re!(plain_value, r"(?i)(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|token|key|credential)[\w-]*(?:\s+[\w-]+){0,3}\s*[=:]\s*([A-Za-z0-9+/_.!@#%^&*~=-]{6,})");
// in a comment there are no variables: what comes after the name is the value
re!(comment_value, r#"(?i)(?://|#|/\*|^\s*\*|<!--|--\s).*?(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|segredo|token|key|credential|contrase\w+)[\w-]*(?:\s+[\w-]+){0,3}\s*[=:]\s*([^\s'"`]{3,})"#);
// `password: value` alone in the line, as in YAML; the value may have `,` and `;` inside and a comment after it
re!(setting_value, r#"(?i)^\s*-?\s*[\w.-]*(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|token|key|credential)[\w.-]*\s*:\s*([^\s'"`{\[(|>&*$](?:\S*[^\s,;])?)(?:\s+#.*)?\s*$"#);
// `- name=value`, an item of a list of variables, whatever the case of the name
re!(listed_value, r#"(?i)^\s*-\s+["']?[\w.-]*(?:pass(?:word|wd|phrase|code)?|pwd|senha|secret|token|key|credential)[\w.-]*=([^\s'"`$<{][^\s'"`]*)"#);
re!(type_name, r"^(?i:str(?:ing)?|int|number|bool(?:ean)?|any|unknown|null|none|nil|undefined|true|false|bytes|object|secretstr)\b|[<\[(]");
re!(algorithm, r"^(?i:(?:hmac-?)?(?:sha-?[0-9][0-9/-]{0,6}|md[245]|(?:3?des|aes|rc[245]|bf|blowfish|rsa|ecdsa|hs|rs|es)(?:-?[0-9]{1,4})?(?:[-/](?:ede3?|ecb|cbc|gcm|ctr|cfb|ofb))*(?:/\w*padding)?))$");
re!(long_run, r"[A-Za-z0-9+/_=-]{20,}");
re!(identifier, r"^[\w.:-]+$");
// the name right before `=` or `:`
re!(name_before, r#"([\w.$-]+)['"`\])]*\s*[:=]+>?$"#);
re!(address, r"^(?:\.{0,2}/|@|(?i:https?)://)[\w./@:?-]*$");
re!(base64_line, r#"^[\s'"`+,;\\rn]*[A-Za-z0-9+/=]{4,}[\s'"`+,;\\rn]*$"#);
re!(key_header, r"^\s*(?:Proc-Type|DEK-Info|Comment|Version):");
// a Kubernetes `Secret`, the blocks that hold its values, and one entry of them
re!(secret_kind, r#"^kind:\s*["']?Secret["']?\s*$"#);
re!(secret_block, r"^(?:data|stringData):\s*$");
re!(entry_line, r#"^(\s*(?:"[^"]*"|'[^']*'|[^\s:#'"][^:]*):\s+)(\S.*)$"#);
re!(block_mark, r"^[|>][+-]?[0-9]?[+-]?\s*(?:#.*)?$");
// `name:` and `value:` on neighbouring lines, as in the environment of a container
re!(name_line, r#"^\s*(?:-\s+)?name:\s*["']?([\w.-]+)["']?\s*$"#);
re!(value_line, r"^(\s*(?:-\s+)?value:\s*)\S");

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
    for re in [url_login(), webhook(), auth_header(), flag_value(), env_value(), docker_env(), listed_value(), comment_value(), short_flag()] {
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
    let values = plain_value().captures_iter(line).filter_map(|c| c.get(1)).map(|m| m.range()).filter(|r| {
        let v = &line[r.clone()];
        v.bytes().any(|b| b.is_ascii_digit()) && v.bytes().any(|b| b.is_ascii_alphabetic()) && !line[r.end..].starts_with(['(', '[', '.'])
    });
    // a value may have other characters (`ab12,cd;ef`): it goes as far as the text does
    out.extend(values.map(|r| r.start..r.end + line[r.end..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`')).unwrap_or(line.len() - r.end)));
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

/// The line as it is shown, from the byte `at` on, with the secrets hidden. `also`: a
/// part of the line that is hidden whatever it looks like.
fn show(line: &str, at: usize, also: Option<Range<usize>>) -> String {
    let at = boundary_down(line, at);
    let from = boundary_down(line, at.saturating_sub(MARGIN));
    let to = boundary_down(line, at + MARGIN);
    let mut hidden = secrets(&line[from..to], from > 0);
    hidden.extend(also.map(|r| r.start.clamp(from, to) - from..r.end.clamp(from, to) - from).filter(|r| !r.is_empty()));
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

/// Values that only their place tells to be secret, in a YAML manifest: the entries of a
/// Kubernetes `Secret`, and the `value:` next to a `name:` of a password or a key. For
/// each line from `first` to `last`, the byte from which it is hidden.
fn manifest_values(lines: &[&str], first: usize, last: usize) -> Vec<Option<usize>> {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let blank = |l: &str| l.trim().is_empty();
    let boundary = |l: &str| l.starts_with("---") || l.starts_with("...");
    let mut out = vec![None; last - first + 1];
    for i in first..=last {
        let l = lines[i];
        if blank(l) {
            continue;
        }
        if let Some(c) = value_line().captures(l) {
            let near = [lines[..i].iter().rev().find(|x| !blank(x)), lines[i + 1..].iter().find(|x| !blank(x))];
            if near.into_iter().flatten().any(|x| name_line().captures(x).is_some_and(|n| sensitive().is_match(&n[1]))) {
                out[i - first] = Some(c[1].len());
                continue;
            }
        }
        if indent(l) == 0 {
            continue;
        }
        // the key at the first column that this line is under
        let Some(block) = (i.saturating_sub(MANIFEST_LINES)..i).rev().find(|&j| !blank(lines[j]) && indent(lines[j]) == 0 && !lines[j].starts_with('#')) else { continue };
        if !secret_block().is_match(lines[block]) {
            continue;
        }
        let top = block.saturating_sub(MANIFEST_LINES);
        let start = (top..block).rev().find(|&j| boundary(lines[j])).map_or(top, |j| j + 1);
        let bottom = lines.len().min(block + MANIFEST_LINES);
        let end = (block..bottom).find(|&j| boundary(lines[j])).unwrap_or(bottom);
        if !lines[start..end].iter().any(|x| secret_kind().is_match(x)) {
            continue;
        }
        // `key: value` hides the value; a line of a longer value is hidden whole
        let entries = lines[block + 1..=i].iter().find(|x| !blank(x)).map_or(0, |x| indent(x));
        out[i - first] = match entry_line().captures(l).filter(|_| indent(l) == entries) {
            Some(c) if block_mark().is_match(&c[2]) => None,
            Some(c) => Some(c[1].len()),
            None if indent(l) == entries && l.trim_end().ends_with(':') => None,
            None => Some(indent(l)),
        };
    }
    out
}

/// Excerpt around the line `hit` (from 0), whose match starts at the byte `at`.
pub fn build(lines: &[&str], hit: usize, at: usize) -> Excerpt {
    build_hiding(lines, hit, at, at)
}

/// The same for a rule that finds secrets: what it matched, from `at` to `end`, is hidden
/// even when nothing in its format tells that it is one. The name it starts with stays,
/// with what separates it from the value; a match with no name shows its first characters.
pub fn build_hiding(lines: &[&str], hit: usize, at: usize, end: usize) -> Excerpt {
    let matched = lines[hit].get(at..end).filter(|m| !m.is_empty()).map(|m| {
        let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | '$');
        let lead = m.find(name).unwrap_or(0);
        let value = match m[lead..].find(|c: char| !name(c)) {
            Some(i) => m[lead + i..].trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '=' | ':' | '"' | '\'')),
            None => &m[boundary_down(m, 6)..],
        };
        // the quote that closes the value stays, as the one that opens it
        let quoted = m[..m.len() - value.len()].ends_with(['"', '\'']) && value.len() > 1 && value.ends_with(['"', '\'']);
        end - value.len()..end - usize::from(quoted)
    });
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
    let values = manifest_values(lines, first, last);
    let mut windowed = None;
    let mut out: Vec<String> = part
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if hide[i] {
                return MASK.to_string();
            }
            if let Some(head) = values[i].and_then(|col| l.get(..col)) {
                // `show` drops the spaces at the end: the ones before the value are put back
                return format!("{}{}{MASK}", show(head, 0, None), " ".repeat(head.len() - head.trim_end().len()));
            }
            let also = matched.clone().filter(|_| first + i == hit);
            let long = first + i == hit && l.chars().nth(MAX_LINE).is_some();
            if long && at > 60 {
                windowed = Some(i);
                return show(l, at - 60, also);
            }
            show(l, 0, also)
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

// in src/tests because the samples look like real secrets
#[cfg(test)]
#[path = "tests/excerpt.rs"]
mod tests;
