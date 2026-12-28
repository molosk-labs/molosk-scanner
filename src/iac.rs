//! Checks for infrastructure files: Dockerfile, Compose, Kubernetes, Terraform,
//! CloudFormation and CI pipelines.
//!
//! Nothing here is a full parser. A Dockerfile is read as a list of instructions,
//! YAML by its indentation and Terraform by its braces: enough to tell which
//! container, resource or job a setting belongs to, and to notice one that is missing.
//! What cannot be told for sure (a value that comes from a variable, a template that
//! is filled in later) is left alone.

use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

use crate::analyze::{Ctx, Hit};

macro_rules! re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static CELL: OnceLock<Regex> = OnceLock::new();
            CELL.get_or_init(|| Regex::new($pat).expect("invalid internal expression"))
        }
    };
}

// samples and fixtures are not what gets deployed; `ci/`, `scripts/` and `.github/` are
re!(sample_path, r"(?i)(?:^|/)(?:tests?|__tests__|specs?|fixtures?|examples?|samples?|docs?|testdata|__mocks__|e2e|benchmarks?|bench|testing|vendored[\w-]*|third_party)/");
// a download handed straight to a shell
re!(pipe_to_shell, r#"(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|\S*)\s+)*(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]*\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b"#);
// certificate checks turned off in a command or in a setting
re!(
    tls_off,
    concat!(
        r"(?i)\bcurl\s(?:[^|;&\n]*\s)?(?:--insecure\b|(?-i:-[a-zA-Z]*k[a-zA-Z]*)(?:\s|$))",
        r"|\bwget\s[^|;&\n]*--no-check-certificate\b",
        r"|\bgit\s[^|;&\n]*http\.sslVerify[\s=]+(?:false|0)\b",
        r#"|\b(?:GIT_SSL_NO_VERIFY\s*[:=]\s*["']?(?:1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0|PYTHONHTTPSVERIFY\s*[:=]\s*["']?0)\b"#,
        r"|\b(?:npm|yarn|pnpm)\s[^|;&\n]*strict-ssl[\s=]+false\b",
        r"|\bpip[0-9.]*\s[^|;&\n]*--trusted-host\b",
        r"|\bapt(?:-get)?\s[^|;&\n]*--allow-(?:unauthenticated|insecure-repositories)\b|\bapk\s[^|;&\n]*--allow-untrusted\b",
        r"|--insecure-skip-tls-verify(?:=true\b|\s|$)|\bvalidate_certs\s*:\s*(?:no|false)\b",
        r"|\bdocker\b[^|;&\n]*--insecure-registry\b",
    )
);
// the socket of the container runtime: whoever reaches it controls the host
re!(runtime_socket, r#"(?:^|[\s"':=,-])/(?:var/)?run/(?:docker\.sock|containerd/containerd\.sock|crio/crio\.sock)"#);
re!(secret_name, r"(?i)^[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|APIKEY|PRIVATE_?KEY|ACCESS_?KEY|SECRET_?KEY)$");
re!(placeholder, r"(?i)^$|\{\{|\$\{|\$\(|^<|^\$|change[_-]?me|replace|example|placeholder|dummy|redacted|^x{3,}$|^your[_-]|^todo$");
re!(heredoc, r#"<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?"#);
re!(hcl_resource, r#"^\s*(?:resource|data)\s+"([\w-]+)"\s+"[^"]*"\s*\{"#);
re!(deny_effect, r#"(?i)["']?effect["']?\s*[:=]\s*["']?deny"#);
re!(allow_effect, r#"(?i)["']?effect["']?\s*[:=]\s*["']?allow"#);
re!(star_action, r#"(?i)^\s*-?\s*["']?actions?["']?\s*[:=]\s*\[?\s*["'](?:\*|\*:\*)["']\s*\]?\s*,?\s*$"#);
re!(action_key, r#"(?i)^\s*-?\s*["']?actions?["']?\s*[:=]\s*\[?\s*$"#);
re!(star_item, r#"^\s*-?\s*["'](?:\*|\*:\*)["']\s*,?\s*\]?\s*,?\s*$"#);
re!(broad_role, r#"(?i)arn:aws[\w-]*:iam::aws:policy/AdministratorAccess\b|\brole\s*=\s*"roles/(?:owner|editor)"|\brole_definition_name\s*=\s*"Owner""#);
re!(
    weak_transit,
    concat!(
        r#"(?i)^\s*(?:(?:enable_https_traffic_only|https_traffic_only_enabled|ssl_enforcement_enabled|transit_encryption_enabled|require_ssl|enforce_https|node_to_node_encryption_enabled)\s*=\s*false\b"#,
        r#"|(?:min_tls_version|minimum_tls_version|tls_minimal_version|minimal_tls_version)\s*=\s*"(?:TLS1_0|TLS1_1|TLS_1_0|TLS_1_1|1\.0|1\.1|TLSV1|TLSV1\.1)""#,
        r#"|minimum_protocol_version\s*=\s*"(?:SSLv3|TLSv1|TLSv1_2016|TLSv1\.1_2016)""#,
        r#"|ssl_policy\s*=\s*"ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-0-2015-04|TLS-1-1-2017-01)""#,
        r#"|viewer_protocol_policy\s*=\s*"allow-all""#,
        r#"|ssl_mode\s*=\s*"ALLOW_UNENCRYPTED_AND_ENCRYPTED")"#,
    )
);
// text of an event that anyone outside the repository can write
re!(
    untrusted_event,
    concat!(
        r"\$\{\{([^}]*?\b(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|discussion_comment)\.(?:title|body)",
        r"|github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)",
        r"|github\.event\.(?:head_commit|commits\[[^\]]*\]|commits\.\*)\.(?:message|author\.(?:name|email))",
        r"|github\.event\.workflow_run\.(?:head_branch|head_commit\.message|display_title)",
        r"|github\.event\.pages\[[^\]]*\]\.page_name|github\.head_ref)\b[^}]*)\}\}",
    )
);
re!(pr_head, r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/\$\{\{[^}]*\}\}/(?:merge|head)|github\.event\.workflow_run\.head_(?:sha|branch)|github\.event\.pull_request\.merge_commit_sha");
re!(hex_sha, r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$");
re!(block_scalar, r"^[|>][+-]?[0-9]?[+-]?$");
re!(env_ref, r"\$\{[^}]*\}");

/// Remote administration.
const ADMIN_PORTS: [u32; 6] = [22, 23, 2375, 2376, 3389, 5900];
/// Databases, caches and stores that should not face every network.
const DATA_PORTS: [u32; 11] = [1433, 1521, 2379, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017];
/// Capabilities that give a container the keys of the host.
const HOST_CAPS: [&str; 9] = ["ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "DAC_READ_SEARCH", "BPF"];
/// Events that run with the secrets and the token of the repository even when someone outside it fires them.
const PRIVILEGED_EVENTS: [&str; 6] = ["issues", "issue_comment", "pull_request_target", "discussion", "discussion_comment", "workflow_run"];

fn sensitive_port(port: u32) -> bool {
    ADMIN_PORTS.contains(&port) || DATA_PORTS.contains(&port)
}

fn truthy(v: &str) -> bool {
    v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
}

fn is_false(v: &str) -> bool {
    v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("no")
}

fn unquote(v: &str) -> &str {
    let v = v.trim();
    if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

/// Items of `[a, "b", c]`. A plain value is a list of one.
fn flow_items(v: &str) -> Vec<&str> {
    let v = v.trim();
    let inner = v.strip_prefix('[').map_or(v, |x| x.trim_end().trim_end_matches(']'));
    inner.split(',').map(unquote).filter(|x| !x.is_empty()).collect()
}

/// Value of `key` in a mapping written in flow style, `{ a: 1, b: { c: [x, y] } }`, at any depth.
fn flow_value<'a>(flow: &'a str, key: &str) -> Option<&'a str> {
    let bytes = flow.as_bytes();
    let mut from = 0;
    while let Some(pos) = flow[from..].find(key) {
        let start = from + pos;
        from = start + key.len();
        let named = start == 0 || matches!(bytes[start - 1], b'{' | b',' | b' ' | b'"' | b'\'' | b'[');
        let Some(value) = flow[from..].trim_start_matches(['"', '\'']).strip_prefix(':').filter(|_| named) else { continue };
        // up to the comma or the bracket that closes the mapping the key is in
        let mut depth = 0;
        let mut stop = value.len();
        for (i, c) in value.bytes().enumerate() {
            match c {
                b'{' | b'[' => depth += 1,
                b'}' | b']' | b',' if depth == 0 => {
                    stop = i;
                    break;
                }
                b'}' | b']' => depth -= 1,
                _ => {}
            }
        }
        return Some(value[..stop].trim());
    }
    None
}

/// An image reference that says nothing about the version: no tag, or `latest`.
/// One that comes from a variable or a template cannot be told.
fn unpinned(image: &str) -> bool {
    let image = unquote(image);
    if image.is_empty() || image.contains(['$', '{', '@', ' ']) || image.eq_ignore_ascii_case("scratch") {
        return false;
    }
    let name = image.rsplit('/').next().unwrap_or(image);
    match name.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag.eq_ignore_ascii_case("latest"),
    }
}

fn is_root(user: &str) -> bool {
    let user = unquote(user);
    let name = user.split(':').next().unwrap_or(user);
    name == "root" || name == "0"
}

pub fn analyze(ctx: &Ctx) -> Vec<Hit> {
    if sample_path().is_match(ctx.file) {
        return Vec::new();
    }
    let mut out = Vec::new();
    match ctx.lang.id {
        "docker" => docker(ctx, &mut out),
        "tf" => terraform(ctx, &mut out),
        "compose" | "k8s" | "gha" | "ci" | "cfn" | "yaml" => {
            let y = Yaml::parse(ctx.lines);
            commands(&y, matches!(ctx.lang.id, "compose" | "k8s"), &mut out);
            match ctx.lang.id {
                "compose" => compose(&y, &mut out),
                "k8s" => kubernetes(ctx, &y, &mut out),
                "gha" => workflow(&y, &mut out),
                "ci" => pipeline(&y, &mut out),
                "cfn" => cloudformation(&y, &mut out),
                _ => {}
            }
            if matches!(ctx.lang.id, "cfn" | "yaml") {
                let lines: Vec<&str> = y.ls.iter().map(|l| l.text).collect();
                policies(&lines, true, &mut out);
            }
        }
        _ => {}
    }
    out.sort_by_key(|h| (h.line, h.rule));
    out.dedup_by(|a, b| a.line == b.line && a.rule == b.rule);
    out
}

// ---------------------------------------------------------------- Dockerfile

/// One instruction, with its continuation lines joined.
struct Ins {
    /// Index of the first and of the last line.
    line: usize,
    last: usize,
    /// Keyword in upper case.
    kw: String,
    args: String,
}

fn instructions(lines: &[&str]) -> Vec<Ins> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with('#') {
            i += 1;
            continue;
        }
        let start = i;
        let mut text = String::new();
        loop {
            let l = lines[i].trim();
            i += 1;
            // comments and empty lines inside a continuation are skipped
            if i - 1 > start && (l.is_empty() || l.starts_with('#')) {
                if i >= lines.len() {
                    break;
                }
                continue;
            }
            match l.strip_suffix('\\') {
                Some(body) if i < lines.len() => {
                    text.push_str(body.trim_end());
                    text.push(' ');
                }
                _ => {
                    text.push_str(l);
                    break;
                }
            }
        }
        // a here-document: its lines belong to the instruction
        if let Some(tag) = heredoc().captures(&text).map(|c| c[1].to_string()) {
            if let Some(end) = (i..lines.len()).find(|&j| lines[j].trim() == tag) {
                for l in &lines[i..end] {
                    text.push('\n');
                    text.push_str(l.trim());
                }
                i = end + 1;
            }
        }
        let (mut kw, mut args) = text.split_once(char::is_whitespace).map_or((text.as_str(), ""), |(k, a)| (k, a.trim_start()));
        if kw.eq_ignore_ascii_case("ONBUILD") {
            (kw, args) = args.split_once(char::is_whitespace).map_or((args, ""), |(k, a)| (k, a.trim_start()));
        }
        out.push(Ins { line: start, last: i - 1, kw: kw.to_ascii_uppercase(), args: args.to_string() });
    }
    out
}

/// Line of the instruction where `word` is written, for a finding about that command.
fn line_with(lines: &[&str], ins: &Ins, word: &str) -> usize {
    (ins.line..=ins.last.min(lines.len() - 1)).find(|&i| lines[i].contains(word)).unwrap_or(ins.line)
}

struct Stage {
    from: usize,
    image: String,
    alias: String,
    /// Line and value of the last USER.
    user: Option<(usize, String)>,
    health: bool,
}

/// The user a stage ends with: its own USER, or the one of the stage it starts from.
/// `None` when the image it starts from decides.
fn stage_user(stages: &[Stage], at: usize) -> Option<(usize, String)> {
    let s = &stages[at];
    if s.user.is_some() {
        return s.user.clone();
    }
    let base = s.image.to_ascii_lowercase();
    let parent = stages[..at].iter().rposition(|p| !p.alias.is_empty() && p.alias == base)?;
    stage_user(stages, parent)
}

/// The image a stage is built on, following the stages it starts from.
fn base_image(stages: &[Stage], at: usize) -> &str {
    let base = stages[at].image.to_ascii_lowercase();
    match stages[..at].iter().rposition(|p| !p.alias.is_empty() && p.alias == base) {
        Some(parent) => base_image(stages, parent),
        None => &stages[at].image,
    }
}

fn docker(ctx: &Ctx, out: &mut Vec<Hit>) {
    let lines = ctx.lines;
    let all = instructions(lines);
    let mut stages: Vec<Stage> = Vec::new();
    let last_from = all.iter().rposition(|x| x.kw == "FROM");
    let no_pip_cache = ctx.text.contains("PIP_NO_CACHE_DIR");
    let no_recommends = ctx.text.contains("Install-Recommends");
    for (k, x) in all.iter().enumerate() {
        let last_stage = last_from.is_some_and(|f| k > f);
        match x.kw.as_str() {
            "FROM" => {
                let mut words = x.args.split_whitespace().filter(|w| !w.starts_with("--"));
                let image = words.next().unwrap_or("").to_string();
                let alias = match (words.next(), words.next()) {
                    (Some(a), Some(name)) if a.eq_ignore_ascii_case("as") => name.to_ascii_lowercase(),
                    _ => String::new(),
                };
                let lower = image.to_ascii_lowercase();
                let earlier = stages.iter().any(|s| !s.alias.is_empty() && s.alias == lower);
                if !earlier && unpinned(&image) {
                    out.push(Hit::new("H101", x.line, lines[x.line].find(&image).unwrap_or(0)));
                }
                stages.push(Stage { from: x.line, image, alias, user: None, health: false });
            }
            "USER" => {
                if let Some(s) = stages.last_mut() {
                    s.user = Some((x.line, x.args.trim().to_string()));
                }
            }
            "HEALTHCHECK" => {
                if let Some(s) = stages.last_mut() {
                    s.health = !x.args.trim().eq_ignore_ascii_case("NONE");
                }
            }
            "ADD" | "COPY" => {
                let json = x.args.trim_start().starts_with('[');
                let words: Vec<&str> = if json { flow_items(&x.args) } else { x.args.split_whitespace().collect() };
                let from_stage = words.iter().any(|w| w.starts_with("--from"));
                let checked = words.iter().any(|w| w.starts_with("--checksum"));
                let paths: Vec<&str> = words.iter().copied().filter(|w| !w.starts_with("--")).collect();
                let Some((_, sources)) = paths.split_last() else { continue };
                let remote = |s: &&str| ["http://", "https://", "ftp://"].iter().any(|p| s.to_ascii_lowercase().starts_with(p));
                if x.kw == "ADD" && !checked && sources.iter().any(remote) {
                    out.push(Hit::new("H102", x.line, 0));
                }
                if !from_stage && sources.iter().any(|s| matches!(*s, "." | "./")) {
                    out.push(Hit::new("H107", x.line, 0));
                }
                let archive = |s: &&str| [".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst"].iter().any(|e| s.to_ascii_lowercase().ends_with(e));
                if x.kw == "ADD" && !sources.is_empty() && !sources.iter().any(|s| remote(s) || archive(s) || s.contains('$') || s.starts_with("git@")) {
                    out.push(Hit::new("C124", x.line, 0));
                }
            }
            "EXPOSE" => {
                let admin = x.args.split_whitespace().any(|p| p.split('/').next().and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| ADMIN_PORTS.contains(&n)));
                if admin {
                    out.push(Hit::new("H106", x.line, 0));
                }
            }
            // a variable that turns the certificate check off for everything that runs later
            "ENV" if tls_off().is_match(&x.args) => out.push(Hit::new("H128", x.line, 0)),
            "ARG" => {
                // a secret given as a build argument stays in the history of the image;
                // one with a value written here is found by the expression of the rule
                for word in x.args.split_whitespace() {
                    let (name, default) = word.split_once('=').unwrap_or((word, ""));
                    if secret_name().is_match(name) && unquote(default).is_empty() {
                        out.push(Hit::new("H104", x.line, lines[x.line].find(name).unwrap_or(0)));
                    }
                }
            }
            "RUN" => {
                let a = x.args.as_str();
                if pipe_to_shell().is_match(a) {
                    // the line of the download: the one with the whole command, or the last that names the tool
                    let range = x.line..=x.last.min(lines.len() - 1);
                    let named = |i: &usize| ["curl", "wget", "iwr", "irm", "Invoke-"].iter().any(|w| lines[*i].contains(w));
                    let at = range.clone().find(|&i| pipe_to_shell().is_match(lines[i])).or_else(|| range.rev().find(named)).unwrap_or(x.line);
                    out.push(Hit::new("H103", at, 0));
                }
                if let Some(m) = tls_off().find(a) {
                    let word = m.as_str().split_whitespace().next().unwrap_or("");
                    out.push(Hit::new("H128", line_with(lines, x, word), 0));
                }
                if a.trim_start().starts_with("cd ") && a.contains("&&") {
                    out.push(Hit::new("C125", x.line, 0));
                }
                // what is left in a build stage does not reach the final image
                if !last_stage {
                    continue;
                }
                let cached = a.contains("--mount=type=cache");
                let apt = has_word(a, "apt-get", "install") || has_word(a, "apt", "install");
                if apt && !cached && !a.contains("/var/lib/apt/lists") {
                    out.push(Hit::new("C120", line_with(lines, x, "install"), 0));
                } else if has_word(a, "apk", "add") && !cached && !a.contains("--no-cache") && !a.contains("/var/cache/apk") {
                    out.push(Hit::new("C120", line_with(lines, x, "apk"), 0));
                } else if (has_word(a, "pip", "install") || has_word(a, "pip3", "install")) && !cached && !no_pip_cache && !a.contains("--no-cache-dir") {
                    out.push(Hit::new("C120", line_with(lines, x, "pip"), 0));
                } else if ["yum", "dnf", "microdnf"].iter().any(|p| has_word(a, p, "install")) && !cached && !a.contains("clean all") && !a.contains("/var/cache/") {
                    out.push(Hit::new("C120", line_with(lines, x, "install"), 0));
                }
                if apt && !no_recommends && !a.contains("--no-install-recommends") {
                    out.push(Hit::new("C123", line_with(lines, x, "install"), 0));
                }
            }
            _ => {}
        }
    }

    let Some(last) = stages.len().checked_sub(1) else { return };
    let base = base_image(&stages, last).to_ascii_lowercase();
    // an image that comes from a variable, a Windows image and one made to run without root say nothing here
    let unknown = base.contains('$') || base.starts_with("cgr.dev/chainguard/") || ["nonroot", "unprivileged", "rootless", "chiseled", "bitnami/", "windows", "nanoserver", "servercore"].iter().any(|w| base.contains(w));
    match stage_user(&stages, last) {
        Some((line, user)) if is_root(&user) => out.push(Hit::new("H100", if line >= stages[last].from { line } else { stages[last].from }, 0)),
        None if !unknown => out.push(Hit::new("H100", stages[last].from, 0)),
        _ => {}
    }
    if !stages[last].health {
        out.push(Hit::new("C121", stages[last].from, 0));
    }
}

/// `tool ... verb` in the same command of a shell line, as in `apk --update add`.
fn has_word(text: &str, tool: &str, verb: &str) -> bool {
    text.split(['&', ';', '|', '\n']).any(|cmd| {
        let mut words = cmd.split_whitespace().skip_while(|w| *w != tool && !w.ends_with(&format!("/{tool}")));
        words.next().is_some() && words.take_while(|w| w.starts_with('-') || *w == verb).any(|w| w == verb)
    })
}

// ---------------------------------------------------------------------- YAML

/// One line of a YAML file, as far as the checks need it.
struct L<'a> {
    /// Column of the first character (the dash, for a list item).
    indent: usize,
    /// The line starts a list item.
    item: bool,
    /// Column where the key is (after the dash of a list item).
    kcol: usize,
    /// Key without quotes; empty when the line has none.
    key: &'a str,
    /// What comes after the key, or the whole text when there is no key.
    val: &'a str,
    /// The line without its comment.
    text: &'a str,
    blank: bool,
    /// Text of a block scalar (`key: |`): a script, a certificate.
    scalar: bool,
    /// `---`
    doc: bool,
}

struct Yaml<'a> {
    ls: Vec<L<'a>>,
}

/// The line without its `#` comment. A `#` inside quotes is text.
///
/// `quote` is the quote still open when the line starts, and the one left open when it ends. In
/// the script of a block scalar (`script`) a string goes on past the end of its line: a line of it
/// that starts with `#` is text of the string, and what follows the closing quote is a command.
/// There any quote opens a string, and a backslash takes the quote after it as text.
fn strip_comment<'a>(line: &'a str, quote: &mut u8, script: bool) -> &'a str {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if *quote != 0 {
            if c == b'\\' && *quote == b'"' {
                i += 2;
                continue;
            }
            if c == *quote {
                *quote = 0;
            }
        } else if c == b'#' && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') {
            return &line[..i];
        } else if c == b'\\' && script {
            i += 2;
            continue;
        } else if (c == b'"' || c == b'\'') && (script || i == 0 || matches!(b[i - 1], b' ' | b'\t' | b':' | b'-' | b'[' | b'{' | b',' | b'=' | b'(')) {
            *quote = c;
        }
        i += 1;
    }
    line
}

/// `key: value` → (key, value). No key → ("", text).
fn split_key(s: &str) -> (&str, &str) {
    let Some(&first) = s.as_bytes().first() else { return ("", "") };
    if first == b'"' || first == b'\'' {
        if let Some(end) = s[1..].find(first as char) {
            if let Some(rest) = s[end + 2..].trim_start().strip_prefix(':') {
                if rest.is_empty() || rest.starts_with([' ', '\t']) {
                    return (&s[1..end + 1], rest.trim());
                }
            }
        }
        return ("", s);
    }
    if matches!(first, b'[' | b'{' | b'&' | b'*' | b'!' | b'|' | b'>' | b'%' | b'@' | b'`' | b'#') {
        return ("", s);
    }
    for (i, c) in s.bytes().enumerate() {
        match c {
            b':' => {
                let rest = &s[i + 1..];
                if rest.is_empty() || rest.starts_with([' ', '\t']) {
                    return (s[..i].trim_end(), rest.trim());
                }
            }
            b'"' | b'\'' | b'{' | b'[' | b'$' | b'=' | b'(' => break,
            _ => {}
        }
    }
    ("", s)
}

impl<'a> Yaml<'a> {
    fn parse(lines: &[&'a str]) -> Yaml<'a> {
        let mut ls: Vec<L<'a>> = Vec::with_capacity(lines.len());
        // column of the key whose block scalar is being read
        let mut scalar_of: Option<usize> = None;
        let mut quote = 0u8;
        for raw in lines {
            // a quote stays open from one line to the next only inside the text of a block scalar
            let lead = raw.len() - raw.trim_start().len();
            let script = scalar_of.is_some_and(|col| lead > col || raw.trim().is_empty());
            if !script {
                quote = 0;
            }
            let text = strip_comment(raw, &mut quote, script).trim_end();
            let t = text.trim_start();
            let indent = text.len() - t.len();
            if let Some(col) = scalar_of {
                if t.is_empty() || indent > col {
                    ls.push(L { indent, item: false, kcol: indent, key: "", val: t, text, blank: t.is_empty(), scalar: true, doc: false });
                    continue;
                }
                scalar_of = None;
            }
            if t.is_empty() {
                ls.push(L { indent, item: false, kcol: indent, key: "", val: "", text, blank: true, scalar: false, doc: false });
                continue;
            }
            if indent == 0 && (t == "---" || t.starts_with("--- ") || t == "...") {
                ls.push(L { indent, item: false, kcol: 0, key: "", val: "", text, blank: false, scalar: false, doc: true });
                continue;
            }
            let (mut rest, mut kcol, mut item) = (t, indent, false);
            while rest == "-" || rest.starts_with("- ") {
                item = true;
                let after = rest[1..].trim_start();
                kcol += rest.len() - after.len();
                rest = after;
            }
            let (key, val) = split_key(rest);
            if block_scalar().is_match(val) {
                scalar_of = Some(if key.is_empty() { indent } else { kcol });
            }
            ls.push(L { indent, item, kcol, key, val, text, blank: false, scalar: false, doc: false });
        }
        Yaml { ls }
    }

    /// A line with a key or a list item on it.
    fn real(&self, i: usize) -> bool {
        let l = &self.ls[i];
        !l.blank && !l.scalar && !l.doc
    }

    /// The documents of the file.
    fn docs(&self) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut start = 0;
        for (i, l) in self.ls.iter().enumerate() {
            if l.doc {
                out.push(start..i);
                start = i + 1;
            }
        }
        out.push(start..self.ls.len());
        out.retain(|r| r.clone().any(|i| self.real(i)));
        out
    }

    /// The lines under the key of line `i`.
    fn kids(&self, i: usize) -> Range<usize> {
        let col = self.ls[i].kcol;
        let mut end = i + 1;
        for (j, l) in self.ls.iter().enumerate().skip(i + 1) {
            if l.doc {
                break;
            }
            if l.blank {
                continue;
            }
            // a list may sit at the column of its own key
            if l.indent > col || (l.item && !l.scalar && l.indent == col) {
                end = j + 1;
            } else {
                break;
            }
        }
        i + 1..end
    }

    /// The items of the list that fills `r`.
    fn items(&self, r: Range<usize>) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let Some(first) = r.clone().find(|&j| self.real(j)) else { return out };
        if !self.ls[first].item {
            return out;
        }
        let dash = self.ls[first].indent;
        let mut start = first;
        for j in first + 1..r.end {
            if self.real(j) && self.ls[j].item && self.ls[j].indent == dash {
                out.push(start..j);
                start = j;
            }
        }
        out.push(start..r.end);
        out
    }

    /// The lines with the keys of the mapping that fills `r`.
    fn entries(&self, r: Range<usize>) -> Vec<usize> {
        let Some(first) = r.clone().find(|&j| self.real(j)) else { return Vec::new() };
        let col = self.ls[first].kcol;
        r.filter(|&j| self.real(j) && self.ls[j].kcol == col && !self.ls[j].key.is_empty()).collect()
    }

    fn get(&self, r: Range<usize>, key: &str) -> Option<usize> {
        self.entries(r).into_iter().find(|&i| self.ls[i].key == key)
    }

    fn child(&self, r: Range<usize>, key: &str) -> Option<Range<usize>> {
        self.get(r, key).map(|i| self.kids(i))
    }

    /// Value written on the line, without quotes.
    fn value(&self, i: usize) -> &'a str {
        unquote(self.ls[i].val)
    }

    /// Values of the list under the key of line `i`, each with its line: `[a, b]`,
    /// `- a` lines, or a single value.
    fn list(&self, i: usize) -> Vec<(usize, &'a str)> {
        let v = self.ls[i].val;
        if !v.is_empty() {
            return flow_items(v).into_iter().map(|x| (i, x)).collect();
        }
        self.items(self.kids(i)).into_iter().map(|r| r.start).filter(|&j| self.ls[j].key.is_empty()).map(|j| (j, unquote(self.ls[j].val))).collect()
    }

    /// The field `key` of the mapping on line `i`, written below it or in flow style
    /// on the line itself: where it is, and its value.
    fn field(&self, i: usize, key: &str) -> Option<(usize, &'a str)> {
        match self.get(self.kids(i), key) {
            Some(j) => Some((j, self.value(j))),
            None => flow_value(self.ls[i].val, key).map(|v| (i, unquote(v))),
        }
    }

    /// The same for a field that is a list.
    fn field_list(&self, i: usize, key: &str) -> Vec<(usize, &'a str)> {
        match self.get(self.kids(i), key) {
            Some(j) => self.list(j),
            None => flow_value(self.ls[i].val, key).map(|v| flow_items(v).into_iter().map(|x| (i, x)).collect()).unwrap_or_default(),
        }
    }

    /// The line with the key that holds the key of line `i`.
    fn parent(&self, i: usize) -> Option<usize> {
        let col = self.ls[i].kcol;
        for j in (0..i).rev() {
            if self.ls[j].doc {
                return None;
            }
            if self.real(j) && self.ls[j].kcol < col && !self.ls[j].key.is_empty() {
                return Some(j);
            }
        }
        None
    }

    /// The text of a range, to look for something anywhere in it.
    fn text(&self, r: Range<usize>) -> String {
        r.map(|i| self.ls[i].text).collect::<Vec<_>>().join("\n")
    }

    fn hit(&self, rule: &'static str, i: usize) -> Hit {
        Hit::new(rule, i, self.ls[i].kcol)
    }
}

/// What every kind of YAML may carry: commands (of a job, of a container) and mounts.
fn commands(y: &Yaml, containers: bool, out: &mut Vec<Hit>) {
    for (i, l) in y.ls.iter().enumerate() {
        if l.blank || l.doc {
            continue;
        }
        if let Some(m) = pipe_to_shell().find(l.text) {
            out.push(Hit::new("H103", i, m.start()));
        }
        if let Some(m) = tls_off().find(l.text) {
            out.push(Hit::new("H128", i, m.start()));
        }
        if containers && runtime_socket().is_match(l.text) {
            out.push(Hit::new("H112", i, l.kcol));
        }
    }
}

/// Is a published port one of a database or of remote administration, open to every
/// interface? `HOST:CONTAINER`, `IP:HOST:CONTAINER`, with or without `/tcp`.
fn published_everywhere(v: &str) -> bool {
    let plain = env_ref().replace_all(unquote(v), "X");
    let v = plain.split('/').next().unwrap_or("");
    // [::1]:5432:5432
    let (ip, rest) = match v.strip_prefix('[').and_then(|x| x.split_once("]:")) {
        Some((ip, rest)) => (Some(ip), rest),
        None => match v.matches(':').count() {
            2 => v.split_once(':').map_or((None, v), |(ip, rest)| (Some(ip), rest)),
            _ => (None, v),
        },
    };
    let Some((_, container)) = rest.split_once(':') else { return false };
    let local = ip.is_some_and(|ip| ip.starts_with("127.") || ip == "localhost" || ip == "::1" || ip == "X");
    !local && container.split('-').next().and_then(|p| p.parse::<u32>().ok()).is_some_and(sensitive_port)
}

fn compose(y: &Yaml, out: &mut Vec<Hit>) {
    for doc in y.docs() {
        let Some(services) = y.child(doc, "services") else { continue };
        for s in y.entries(services) {
            let r = y.kids(s);
            let built = y.get(r.clone(), "build").is_some();
            for i in y.entries(r.clone()) {
                let v = y.value(i);
                match y.ls[i].key {
                    "image" if !built && unpinned(v) => out.push(y.hit("H101", i)),
                    "privileged" if truthy(v) => out.push(y.hit("H110", i)),
                    "network_mode" | "pid" | "ipc" | "userns_mode" | "uts" | "cgroup" if v == "host" => out.push(y.hit("H111", i)),
                    "user" if is_root(v) => out.push(y.hit("H100", i)),
                    "cap_add" => {
                        for (j, cap) in y.list(i) {
                            if HOST_CAPS.contains(&cap.trim_start_matches("CAP_").to_ascii_uppercase().as_str()) {
                                out.push(y.hit("H114", j));
                            }
                        }
                    }
                    "security_opt" => {
                        for (j, opt) in y.list(i) {
                            let opt = opt.to_ascii_lowercase().replace('=', ":");
                            if matches!(opt.as_str(), "seccomp:unconfined" | "apparmor:unconfined" | "no-new-privileges:false" | "label:disable" | "systempaths:unconfined") {
                                out.push(y.hit("H130", j));
                            }
                        }
                    }
                    "ports" => {
                        for (j, port) in y.list(i) {
                            if published_everywhere(port) {
                                out.push(y.hit("H113", j));
                            }
                        }
                        // the long form: one mapping per port
                        for item in y.items(y.kids(i)) {
                            let field = |k: &str| y.get(item.clone(), k).map(|n| y.value(n));
                            let target = field("target").and_then(|p| p.parse::<u32>().ok()).is_some_and(sensitive_port);
                            let local = field("host_ip").is_some_and(|ip| ip.starts_with("127.") || ip == "localhost" || ip == "::1" || ip.contains('$'));
                            if target && field("published").is_some() && !local {
                                out.push(y.hit("H113", item.start));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

// ---------------------------------------------------------------- Kubernetes

fn kubernetes(ctx: &Ctx, y: &Yaml, out: &mut Vec<Hit>) {
    // a chart template is filled in later: what is missing here may come from the values
    let templated = ctx.text.contains("{{");
    for doc in y.docs() {
        let kind_line = y.get(doc.clone(), "kind");
        let kind = kind_line.map_or("", |i| y.value(i));
        let spec = y.child(doc.clone(), "spec");
        match kind {
            "Secret" => {
                for block in ["data", "stringData"] {
                    let Some(i) = y.get(doc.clone(), block) else { continue };
                    let literal = y.entries(y.kids(i)).into_iter().any(|e| {
                        let v = y.value(e);
                        // `key: |` holds the value on the lines below
                        block_scalar().is_match(v) || !placeholder().is_match(v)
                    });
                    if literal {
                        out.push(y.hit("V110", i));
                    }
                }
            }
            "Role" | "ClusterRole" => {
                let Some(rules) = y.get(doc.clone(), "rules") else { continue };
                for rule in y.items(y.kids(rules)) {
                    let block = ["verbs", "resources"].into_iter().filter_map(|k| y.get(rule.clone(), k)).flat_map(|i| y.list(i)).find(|(_, v)| *v == "*");
                    // `- { resources: ["*"], verbs: ["*"] }`
                    let whole = y.ls[rule.start].val;
                    let flow = ["verbs", "resources"].into_iter().filter_map(|k| flow_value(whole, k)).any(|v| flow_items(v).contains(&"*"));
                    if let Some(line) = block.map(|(line, _)| line).or(flow.then_some(rule.start)) {
                        out.push(y.hit("H117", line));
                    }
                }
            }
            "RoleBinding" | "ClusterRoleBinding" => {
                if let Some(name) = y.child(doc.clone(), "roleRef").and_then(|r| y.get(r, "name")) {
                    if y.value(name) == "cluster-admin" {
                        out.push(y.hit("H117", name));
                    }
                }
                if let Some(subjects) = y.get(doc.clone(), "subjects") {
                    for s in y.items(y.kids(subjects)) {
                        let Some(name) = y.get(s, "name") else { continue };
                        if matches!(y.value(name), "system:anonymous" | "system:unauthenticated") {
                            out.push(y.hit("H117", name));
                        }
                    }
                }
            }
            "Service" => {
                let Some(spec) = spec.clone() else { continue };
                let Some(t) = y.get(spec.clone(), "type") else { continue };
                let text = y.text(doc.clone()).to_ascii_lowercase();
                let internal = ["-internal: \"true\"", "-internal: 'true'", "-internal: true", "load-balancer-type: internal", "load-balancer-type: \"internal\"", "scheme: internal", "scheme: \"internal\""].iter().any(|a| text.contains(a));
                match y.value(t) {
                    "NodePort" => out.push(y.hit("H118", t)),
                    "LoadBalancer" if !internal && y.get(spec, "loadBalancerSourceRanges").is_none() => out.push(y.hit("H118", t)),
                    _ => {}
                }
            }
            "Ingress" => {
                let text = y.text(doc.clone());
                // the certificate is set by an annotation of the controller, or the backend does the TLS itself
                let elsewhere = ["certificate-arn", "ssl-cert", "pre-shared-cert", "managed-certificates", "tls-acme", "cert-manager.io/", "router.tls", "websecure", "force-ssl-redirect", "ssl-passthrough", "allow-http: \"false\""].iter().any(|a| text.contains(a));
                if let (Some(spec), Some(line)) = (spec.clone(), kind_line) {
                    if y.get(spec, "tls").is_none() && !elsewhere {
                        out.push(y.hit("H119", line));
                    }
                }
            }
            _ => {}
        }

        for i in doc.clone().filter(|&i| y.real(i)) {
            let l = &y.ls[i];
            let v = y.value(i);
            // `securityContext: { privileged: true }`: the same settings, written on one line
            if l.val.starts_with('{') {
                for (key, rule) in [("privileged", "H110"), ("allowPrivilegeEscalation", "H115"), ("hostNetwork", "H111"), ("hostPID", "H111"), ("hostIPC", "H111")] {
                    if flow_value(l.val, key).is_some_and(|v| truthy(unquote(v))) {
                        out.push(y.hit(rule, i));
                    }
                }
                if l.key != "seccompProfile" && ["seccompProfile", "appArmorProfile"].iter().any(|k| flow_value(l.val, k).is_some_and(|v| v.contains("Unconfined"))) {
                    out.push(y.hit("H130", i));
                }
            }
            match l.key {
                "hostNetwork" | "hostPID" | "hostIPC" if truthy(v) => out.push(y.hit("H111", i)),
                "privileged" if truthy(v) => out.push(y.hit("H110", i)),
                "allowPrivilegeEscalation" if truthy(v) => out.push(y.hit("H115", i)),
                "procMount" if v == "Unmasked" => out.push(y.hit("H130", i)),
                "seccompProfile" | "appArmorProfile" => {
                    let kind = y.get(y.kids(i), "type");
                    if kind.is_some_and(|t| y.value(t) == "Unconfined") || l.val.contains("Unconfined") {
                        out.push(y.hit("H130", kind.unwrap_or(i)));
                    }
                }
                k if (k.starts_with("container.apparmor.security.beta.kubernetes.io/") || k.starts_with("seccomp.security.alpha.kubernetes.io/") || k.starts_with("container.seccomp.security.alpha.kubernetes.io/")) && v == "unconfined" => {
                    out.push(y.hit("H130", i));
                }
                "hostPort" if v.parse::<u32>().is_ok_and(sensitive_port) => out.push(y.hit("H113", i)),
                "hostPath" => {
                    // the socket of the runtime has a rule of its own
                    let path = y.get(y.kids(i), "path").map_or(l.val, |p| y.ls[p].text);
                    if !runtime_socket().is_match(path) {
                        out.push(y.hit("H116", i));
                    }
                }
                "containers" | "initContainers" | "ephemeralContainers" if l.val.is_empty() => {
                    let pod = y.parent(i).map(|p| y.kids(p)).unwrap_or(doc.clone());
                    for c in y.items(y.kids(i)) {
                        container(y, c, &pod, l.key == "containers", templated, out);
                    }
                }
                "env" if l.val.is_empty() => {
                    // `- name: DB_PASSWORD` followed by `value: ...`: the secret is written in the manifest
                    for e in y.items(y.kids(i)) {
                        let (Some(name), Some(value)) = (y.get(e.clone(), "name"), y.get(e, "value")) else { continue };
                        if secret_name().is_match(y.value(name)) && !placeholder().is_match(y.value(value)) {
                            out.push(y.hit("H105", name));
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn container(y: &Yaml, c: Range<usize>, pod: &Range<usize>, main: bool, templated: bool, out: &mut Vec<Hit>) {
    let image = y.get(c.clone(), "image");
    if let Some(i) = image {
        if unpinned(y.value(i)) {
            out.push(y.hit("H101", i));
        }
    }
    let own = y.get(c.clone(), "securityContext");
    // `capabilities:` with its lists below, `capabilities: { drop: [ALL] }`, or all of it on the line of `securityContext`
    let caps = |key: &str| match own {
        Some(sc) => match y.get(y.kids(sc), "capabilities") {
            Some(i) => y.field_list(i, key),
            None => y.field_list(sc, key),
        },
        None => Vec::new(),
    };
    let dangerous = |cap: &str| HOST_CAPS.contains(&cap.trim_start_matches("CAP_").to_ascii_uppercase().as_str());
    for (line, _) in caps("add").into_iter().filter(|(_, cap)| dangerous(cap)) {
        out.push(y.hit("H114", line));
    }

    // what is missing is only told for a whole container: a patch names a few fields
    let Some(anchor) = image.filter(|_| !templated) else { return };
    let shared = y.get(pod.clone(), "securityContext");
    let field = |key: &str| own.and_then(|i| y.field(i, key)).or_else(|| shared.and_then(|i| y.field(i, key)));

    if own.and_then(|i| y.field(i, "allowPrivilegeEscalation")).is_none() {
        out.push(y.hit("H115", anchor));
    }
    let user = field("runAsUser");
    let non_root = field("runAsNonRoot");
    match (user.map(|(i, v)| (i, v.parse::<u64>().ok())), non_root) {
        (Some((i, Some(0))), _) => out.push(y.hit("H100", i)),
        (Some((_, Some(_))), _) => {}
        (_, Some((i, v))) if is_false(v) => out.push(y.hit("H100", i)),
        (None, None) => out.push(y.hit("H100", anchor)),
        _ => {}
    }
    if !caps("drop").iter().any(|(_, cap)| cap.eq_ignore_ascii_case("ALL")) {
        out.push(y.hit("H129", anchor));
    }

    if main {
        let limits = y.get(c, "resources").is_some_and(|i| y.ls[i].val.contains("limits") || y.get(y.kids(i), "limits").is_some());
        if !limits {
            out.push(y.hit("C122", anchor));
        }
    }
}

// ----------------------------------------------------------------- pipelines

/// GitHub Actions: a workflow, or the steps of a composite action.
fn workflow(y: &Yaml, out: &mut Vec<Hit>) {
    let doc = 0..y.ls.len();
    let events: Vec<&str> = match y.get(doc.clone(), "on") {
        None => Vec::new(),
        Some(i) => {
            let keys: Vec<&str> = y.entries(y.kids(i)).into_iter().map(|e| y.ls[e].key).collect();
            if keys.is_empty() {
                y.list(i).into_iter().map(|(_, v)| v).collect()
            } else {
                keys
            }
        }
    };
    let privileged = events.iter().any(|e| PRIVILEGED_EVENTS.contains(e));
    let from_forks = events.iter().any(|e| matches!(*e, "pull_request" | "pull_request_target"));

    // the token of the job: everything it may do when nothing narrows it
    let top = y.get(doc.clone(), "permissions");
    if let Some(i) = top.filter(|&i| y.value(i) == "write-all") {
        out.push(y.hit("H126", i));
    }
    let jobs = y.child(doc.clone(), "jobs").map(|r| y.entries(r)).unwrap_or_default();
    let mut open_job = None;
    for &job in &jobs {
        let r = y.kids(job);
        match y.get(r.clone(), "permissions") {
            Some(i) if y.value(i) == "write-all" => out.push(y.hit("H126", i)),
            Some(_) => {}
            None => open_job = open_job.or(Some(job)),
        }
        if let Some(i) = y.get(r, "runs-on") {
            let own_machine = format!("{}\n{}", y.ls[i].val, y.text(y.kids(i))).to_ascii_lowercase().contains("self-hosted");
            if own_machine && from_forks {
                out.push(y.hit("H127", i));
            }
        }
    }
    if let (None, Some(job)) = (top, open_job) {
        out.push(y.hit("H126", job));
    }

    for i in (0..y.ls.len()).filter(|&i| y.real(i)) {
        let l = &y.ls[i];
        let v = y.value(i);
        match l.key {
            "uses" => {
                // the code of someone else, by a name that its owner can point elsewhere
                let local = v.starts_with("./") || v.starts_with("../") || v.starts_with("docker://") || v.contains("${{");
                let Some((name, version)) = v.rsplit_once('@') else { continue };
                let owner = name.split('/').next().unwrap_or("").to_ascii_lowercase();
                if !local && !hex_sha().is_match(version) && !matches!(owner.as_str(), "actions" | "github") {
                    out.push(y.hit("H125", i));
                }
            }
            "ACTIONS_ALLOW_UNSECURE_COMMANDS" if truthy(v) => out.push(y.hit("H132", i)),
            "steps" => {
                for step in y.items(y.kids(i)) {
                    let checkout = y.get(step.clone(), "uses").is_some_and(|u| y.value(u).to_ascii_lowercase().starts_with("actions/checkout@"));
                    let head = y.get(step, "with").and_then(|w| y.field(w, "ref")).filter(|(_, v)| pr_head().is_match(v)).map(|(r, _)| r);
                    if let (true, Some(r)) = (checkout && events.iter().any(|e| matches!(*e, "pull_request_target" | "workflow_run")), head) {
                        out.push(y.hit("V111", r));
                    }
                }
            }
            "run" | "script" => {
                let body = y.kids(i);
                let lines = std::iter::once(i).chain(body.filter(|&j| y.ls[j].scalar));
                for j in lines {
                    let Some(c) = untrusted_event().captures(y.ls[j].text) else { continue };
                    // a comparison gives true or false, whatever the text is
                    let inner = &c[1];
                    if ["contains(", "startsWith(", "endsWith(", "==", "!="].iter().any(|f| inner.contains(f)) {
                        continue;
                    }
                    let at = c.get(0).map_or(0, |m| m.start());
                    out.push(Hit::new(if privileged { "V112" } else { "H131" }, j, at));
                }
            }
            _ => {}
        }
    }
}

/// Other pipelines (GitLab CI, Azure Pipelines, CircleCI...): the image of a job.
fn pipeline(y: &Yaml, out: &mut Vec<Hit>) {
    for i in (0..y.ls.len()).filter(|&i| y.real(i)) {
        if y.ls[i].key == "image" && !y.ls[i].val.is_empty() && unpinned(y.value(i)) {
            out.push(y.hit("H101", i));
        }
    }
}

// --------------------------------------------------------------------- cloud

fn open_range(v: &str) -> bool {
    let v = unquote(v);
    v == "0.0.0.0/0" || v == "::/0"
}

/// Do the ports of a rule reach remote administration or a database?
fn reaches_sensitive(from: Option<i64>, to: Option<i64>, protocol: &str) -> bool {
    if protocol == "-1" || protocol.eq_ignore_ascii_case("all") {
        return true;
    }
    match (from, to.or(from)) {
        (Some(f), Some(t)) => (f == 0 && (t == 0 || t >= 65535)) || ADMIN_PORTS.iter().chain(&DATA_PORTS).any(|&p| f <= i64::from(p) && i64::from(p) <= t),
        _ => false,
    }
}

/// A port, a range (`1000-2000`) or `*` of a firewall rule.
fn range_is_sensitive(v: &str) -> bool {
    let v = unquote(v.trim().trim_end_matches(','));
    if v == "*" {
        return true;
    }
    let (from, to) = v.split_once('-').unwrap_or((v, v));
    match (from.trim().parse::<i64>(), to.trim().parse::<i64>()) {
        (Ok(f), Ok(t)) => reaches_sensitive(Some(f), Some(t), ""),
        _ => false,
    }
}

/// Policies that allow everything: JSON inside Terraform, or YAML. `stated`: the
/// statement has to say `Effect: Allow` (in Terraform it is what a statement does
/// when it says nothing).
fn policies(lines: &[&str], stated: bool, out: &mut Vec<Hit>) {
    for (i, l) in lines.iter().enumerate() {
        if broad_role().is_match(l) {
            out.push(Hit::new("H123", i, 0));
            continue;
        }
        let next = || lines[i + 1..].iter().find(|n| !n.trim().is_empty()).copied().unwrap_or("");
        let star = star_action().is_match(l) || (action_key().is_match(l) && star_item().is_match(next()));
        if !star {
            continue;
        }
        // `Deny` with every action is the opposite of the problem
        let around = &lines[i.saturating_sub(6)..(i + 7).min(lines.len())];
        let denied = around.iter().any(|n| deny_effect().is_match(n));
        if !denied && (!stated || around.iter().any(|n| allow_effect().is_match(n))) {
            out.push(Hit::new("H123", i, 0));
        }
    }
}

fn cloudformation(y: &Yaml, out: &mut Vec<Hit>) {
    let doc = 0..y.ls.len();
    for r in y.child(doc.clone(), "Resources").map(|r| y.entries(r)).unwrap_or_default() {
        let body = y.kids(r);
        let Some(type_line) = y.get(body.clone(), "Type") else { continue };
        let props = y.child(body.clone(), "Properties").unwrap_or(0..0);
        let has = |key: &str| y.get(props.clone(), key).is_some();
        let ingress = |rule: Range<usize>, out: &mut Vec<Hit>| {
            let field = |k: &str| y.get(rule.clone(), k).map(|i| y.value(i));
            let port = |k: &str| field(k).and_then(|p| p.parse::<i64>().ok());
            let open = ["CidrIp", "CidrIpv6"].into_iter().filter_map(|k| y.get(rule.clone(), k)).find(|&i| open_range(y.value(i)));
            if let Some(i) = open {
                if reaches_sensitive(port("FromPort"), port("ToPort"), field("IpProtocol").unwrap_or("")) {
                    out.push(y.hit("H120", i));
                }
            }
        };
        match y.value(type_line) {
            "AWS::EC2::SecurityGroup" => {
                if let Some(i) = y.get(props.clone(), "SecurityGroupIngress") {
                    for rule in y.items(y.kids(i)) {
                        ingress(rule, out);
                    }
                }
            }
            "AWS::EC2::SecurityGroupIngress" => ingress(props.clone(), out),
            "AWS::S3::Bucket" => {
                if let Some(i) = y.get(props.clone(), "AccessControl").filter(|&i| y.value(i).starts_with("PublicRead")) {
                    out.push(y.hit("H121", i));
                }
                if let Some(block) = y.child(props.clone(), "PublicAccessBlockConfiguration") {
                    if let Some(i) = y.entries(block).into_iter().find(|&i| is_false(y.value(i))) {
                        out.push(y.hit("H121", i));
                    }
                }
            }
            "AWS::EC2::Volume" | "AWS::EFS::FileSystem" if !has("Encrypted") && !has("SnapshotId") => out.push(y.hit("H122", type_line)),
            "AWS::RDS::DBInstance" if !has("StorageEncrypted") && !["SourceDBInstanceIdentifier", "DBSnapshotIdentifier", "DBClusterIdentifier", "DBClusterSnapshotIdentifier"].iter().any(|k| has(k)) => {
                out.push(y.hit("H122", type_line));
            }
            "AWS::RDS::DBCluster" if !has("StorageEncrypted") && !["SnapshotIdentifier", "SourceDBClusterIdentifier", "GlobalClusterIdentifier", "ReplicationSourceIdentifier"].iter().any(|k| has(k)) => {
                out.push(y.hit("H122", type_line));
            }
            "AWS::ElasticLoadBalancingV2::Listener" => {
                if let Some(i) = y.get(props.clone(), "Protocol").filter(|&i| y.value(i) == "HTTP") {
                    if !y.text(props.clone()).contains("RedirectConfig") {
                        out.push(y.hit("H133", i));
                    }
                }
            }
            _ => {}
        }
    }
    for i in doc.filter(|&i| y.real(i)) {
        let v = y.value(i);
        match y.ls[i].key {
            "Encrypted" | "StorageEncrypted" | "AtRestEncryptionEnabled" | "KmsEncrypted" if is_false(v) => out.push(y.hit("H122", i)),
            "PubliclyAccessible" if truthy(v) => out.push(y.hit("H124", i)),
            "TransitEncryptionEnabled" if is_false(v) => out.push(y.hit("H133", i)),
            "ViewerProtocolPolicy" if v == "allow-all" => out.push(y.hit("H133", i)),
            _ => {}
        }
    }
}

// ----------------------------------------------------------------- Terraform

/// The line without its comment, told apart with the view that has comments blanked.
fn hcl_line<'a>(raw: &'a str, code: &str) -> &'a str {
    let (r, c) = (raw.as_bytes(), code.as_bytes());
    let mut quoted = false;
    for i in 0..r.len().min(c.len()) {
        if c[i] == b'"' {
            quoted = !quoted;
        } else if !quoted && c[i] == b' ' && r[i] != b' ' && r[i] != b'\t' && raw.is_char_boundary(i) {
            return &raw[..i];
        }
    }
    raw
}

/// Value of `name = value` on the first line of `s..=e` that sets it.
fn attr<'a>(lines: &[&'a str], s: usize, e: usize, name: &str) -> Option<(usize, &'a str)> {
    (s..=e.min(lines.len() - 1)).find_map(|j| {
        let rest = lines[j].trim_start().strip_prefix(name)?.trim_start().strip_prefix('=')?;
        (!rest.starts_with('=')).then(|| (j, rest.trim().trim_end_matches(',').trim()))
    })
}

/// Last line of the block that opens on line `start`.
fn block_end(code: &[&str], start: usize) -> usize {
    let mut depth = 0i32;
    let mut opened = false;
    for (j, l) in code.iter().enumerate().skip(start) {
        for b in l.bytes() {
            match b {
                b'{' => {
                    depth += 1;
                    opened = true;
                }
                b'}' => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            return j;
        }
    }
    code.len() - 1
}

/// The blocks named `name` inside `s..=e`: `name { ... }` or `name = [{ ... }]`.
fn blocks(code: &[&str], s: usize, e: usize, name: &str) -> Vec<(usize, usize)> {
    (s + 1..=e.min(code.len() - 1))
        .filter(|&j| {
            code[j].trim_start().strip_prefix(name).is_some_and(|rest| {
                let rest = rest.trim_start();
                rest.starts_with('{') || rest.strip_prefix('=').is_some_and(|x| x.trim_start().trim_start_matches('[').trim_start().starts_with('{'))
            })
        })
        .map(|j| (j, block_end(code, j).min(e)))
        .collect()
}

fn number(v: &str) -> Option<i64> {
    unquote(v).parse().ok()
}

fn terraform(ctx: &Ctx, out: &mut Vec<Hit>) {
    let n = ctx.lines.len().min(ctx.code.len());
    if n == 0 {
        return;
    }
    let code = &ctx.code[..n];
    let lines: Vec<&str> = (0..n).map(|i| if ctx.comment_only.get(i).copied().unwrap_or(false) { "" } else { hcl_line(ctx.lines[i], code[i]) }).collect();
    let open_line = |s: usize, e: usize| (s..=e).find(|&j| lines[j].contains("\"0.0.0.0/0\"") || lines[j].contains("\"::/0\""));
    let is = |s: usize, e: usize, name: &str, wanted: &str| attr(&lines, s, e, name).is_some_and(|(_, v)| unquote(v).eq_ignore_ascii_case(wanted));

    let mut i = 0;
    while i < n {
        let Some(kind) = hcl_resource().captures(lines[i]).map(|c| c[1].to_string()) else {
            i += 1;
            continue;
        };
        let (s, e) = (i, block_end(code, i));
        i = e + 1;
        let set = |name: &str| attr(&lines, s, e, name);
        let ports_of = |s: usize, e: usize| reaches_sensitive(attr(&lines, s, e, "from_port").and_then(|(_, v)| number(v)), attr(&lines, s, e, "to_port").and_then(|(_, v)| number(v)), attr(&lines, s, e, "protocol").or(attr(&lines, s, e, "ip_protocol")).map_or("", |(_, v)| unquote(v)));
        match kind.as_str() {
            // ----- firewalls open to the whole internet
            "aws_security_group" | "aws_default_security_group" => {
                for (bs, be) in blocks(code, s, e, "ingress") {
                    if let Some(line) = open_line(bs, be).filter(|_| ports_of(bs, be)) {
                        out.push(Hit::new("H120", line, 0));
                    }
                }
            }
            "aws_security_group_rule" if is(s, e, "type", "ingress") => {
                if let Some(line) = open_line(s, e).filter(|_| ports_of(s, e)) {
                    out.push(Hit::new("H120", line, 0));
                }
            }
            "aws_vpc_security_group_ingress_rule" => {
                if let Some(line) = open_line(s, e).filter(|_| ports_of(s, e)) {
                    out.push(Hit::new("H120", line, 0));
                }
            }
            "azurerm_network_security_rule" | "azurerm_network_security_group" => {
                let rules = if kind == "azurerm_network_security_rule" { vec![(s, e)] } else { blocks(code, s, e, "security_rule") };
                for (bs, be) in rules {
                    let source = attr(&lines, bs, be, "source_address_prefix").filter(|(_, v)| matches!(unquote(v).to_ascii_lowercase().as_str(), "*" | "0.0.0.0/0" | "internet" | "any"));
                    let ports = attr(&lines, bs, be, "destination_port_range").is_some_and(|(_, v)| range_is_sensitive(v))
                        || attr(&lines, bs, be, "destination_port_ranges").is_some_and(|(_, v)| flow_items(v).iter().any(|p| range_is_sensitive(p)));
                    if let Some((line, _)) = source.filter(|_| ports && is(bs, be, "direction", "Inbound") && is(bs, be, "access", "Allow")) {
                        out.push(Hit::new("H120", line, 0));
                    }
                }
            }
            "google_compute_firewall" if !is(s, e, "direction", "EGRESS") => {
                let Some(line) = open_line(s, e) else { continue };
                let reach = blocks(code, s, e, "allow").into_iter().any(|(bs, be)| match attr(&lines, bs, be, "ports") {
                    Some((_, v)) => flow_items(v).iter().any(|p| range_is_sensitive(p)),
                    // no list of ports: every port of the protocol
                    None => !is(bs, be, "protocol", "icmp"),
                });
                if reach {
                    out.push(Hit::new("H120", line, 0));
                }
            }
            // ----- storage anyone can read
            "aws_s3_bucket" | "aws_s3_bucket_acl" => {
                if let Some((line, _)) = set("acl").filter(|(_, v)| unquote(v).starts_with("public-read")) {
                    out.push(Hit::new("H121", line, 0));
                }
            }
            "aws_s3_bucket_public_access_block" => {
                let off = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"].iter().find_map(|k| set(k).filter(|(_, v)| *v == "false"));
                if let Some((line, _)) = off {
                    out.push(Hit::new("H121", line, 0));
                }
            }
            "azurerm_storage_container" => {
                if let Some((line, _)) = set("container_access_type").filter(|(_, v)| matches!(unquote(v), "blob" | "container")) {
                    out.push(Hit::new("H121", line, 0));
                }
            }
            "azurerm_storage_account" => {
                let public = ["allow_blob_public_access", "allow_nested_items_to_be_public"].iter().find_map(|k| set(k).filter(|(_, v)| *v == "true"));
                if let Some((line, _)) = public {
                    out.push(Hit::new("H121", line, 0));
                }
            }
            k if k.starts_with("google_storage_") => {
                let public = (s..=e).find(|&j| lines[j].contains("allUsers") || lines[j].contains("allAuthenticatedUsers") || lines[j].contains("\"publicRead"));
                if let Some(line) = public {
                    out.push(Hit::new("H121", line, 0));
                }
            }
            // ----- data kept without encryption: for these, leaving the setting out means "no"
            "aws_ebs_volume" | "aws_efs_file_system" if set("encrypted").is_none() && set("snapshot_id").is_none() => out.push(Hit::new("H122", s, 0)),
            "aws_db_instance" | "aws_rds_cluster"
                if set("storage_encrypted").is_none()
                    && !["replicate_source_db", "snapshot_identifier", "restore_to_point_in_time", "replication_source_identifier", "global_cluster_identifier", "kms_key_id"].iter().any(|k| set(k).is_some())
                    && !(kind == "aws_db_instance" && set("engine").is_some_and(|(_, v)| v.contains("aurora"))) =>
            {
                out.push(Hit::new("H122", s, 0));
            }
            "google_sql_database_instance" => {
                for (bs, be) in blocks(code, s, e, "authorized_networks") {
                    if let Some(line) = open_line(bs, be) {
                        out.push(Hit::new("H124", line, 0));
                    }
                }
            }
            "aws_lb_listener" | "aws_alb_listener" => {
                if let Some((line, _)) = set("protocol").filter(|(_, v)| unquote(v) == "HTTP") {
                    if blocks(code, s, e, "redirect").is_empty() {
                        out.push(Hit::new("H133", line, 0));
                    }
                }
            }
            _ => {}
        }
        for name in ["encrypt_at_rest", "server_side_encryption"] {
            for (bs, be) in blocks(code, s, e, name) {
                if let Some((line, _)) = attr(&lines, bs, be, "enabled").filter(|(_, v)| *v == "false") {
                    out.push(Hit::new("H122", line, 0));
                }
            }
        }
    }

    for (j, l) in lines.iter().enumerate() {
        let t = l.trim_start();
        let off = |names: &[&str], value: &str| names.iter().any(|k| t.strip_prefix(k).and_then(|r| r.trim_start().strip_prefix('=')).is_some_and(|v| v.trim() == value));
        if off(&["encrypted", "storage_encrypted", "at_rest_encryption_enabled", "encryption_at_rest_enabled", "kms_encrypted"], "false") {
            out.push(Hit::new("H122", j, 0));
        }
        if off(&["publicly_accessible"], "true") {
            out.push(Hit::new("H124", j, 0));
        }
        if weak_transit().is_match(l) {
            out.push(Hit::new("H133", j, 0));
        }
    }
    policies(&lines, false, out);
}
