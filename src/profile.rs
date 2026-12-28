//! What a project changes in the analysis: rules turned off or on, severities,
//! findings to ignore, thresholds, and the rules it writes itself.
//!
//! Everything comes from the `molosk.toml` of the scanned project and from the
//! command line. The default profile (`Profile::default`) changes nothing.

use std::collections::HashMap;
use std::sync::OnceLock;

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::Regex;

use crate::config::{CustomRule, IgnoreEntry, ProjectConfig};
use crate::i18n::t;
use crate::lang;
use crate::rules::{self, Matcher, Pattern, Rule, RuleDef, Scope, View};

/// Limits of the measurements. Every one can be changed in `[thresholds]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Thresholds {
    /// Lines of a function (C020).
    pub function_lines: u32,
    /// Decision points of a function (C021).
    pub function_complexity: u32,
    /// Cognitive complexity of a function (C022).
    pub cognitive_complexity: u32,
    /// Parameters of a function (C006).
    pub parameters: u32,
    /// Control structures nested inside a function (C023).
    pub nesting: u32,
    /// Methods of a class (C024).
    pub class_methods: u32,
    /// Lines of a class (C024).
    pub class_lines: u32,
    /// Imports of a file (C025).
    pub imports: u32,
    /// Decision points of a file (C010).
    pub file_complexity: u32,
    /// Block nesting of a file (C011).
    pub file_nesting: u32,
    /// Non-empty lines of a file (C012).
    pub file_lines: u32,
    /// Characters of a line (C013).
    pub line_length: u32,
    /// Long lines tolerated in a file (C013).
    pub long_lines: u32,
    /// Duplicated lines tolerated in a file (C014).
    pub duplicated_lines: u32,
}

impl Default for Thresholds {
    fn default() -> Thresholds {
        Thresholds {
            function_lines: 100,
            function_complexity: 20,
            cognitive_complexity: 15,
            parameters: 8,
            nesting: 4,
            class_methods: 35,
            class_lines: 1000,
            imports: 40,
            file_complexity: 250,
            file_nesting: 6,
            file_lines: 1500,
            line_length: 300,
            long_lines: 3,
            duplicated_lines: 40,
        }
    }
}

/// Path patterns in the style of `.gitignore`, matched against paths relative to the scanned folder.
pub struct Globs(Gitignore);

impl Globs {
    pub fn new(patterns: &[String]) -> Result<Option<Globs>, String> {
        let patterns: Vec<&str> = patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect();
        if patterns.is_empty() {
            return Ok(None);
        }
        let mut b = GitignoreBuilder::new("");
        for p in patterns {
            b.add_line(None, p).map_err(|e| t!("walk.bad_exclude", glob = p, err = e))?;
        }
        b.build().map(|g| Some(Globs(g))).map_err(|e| t!("walk.bad_excludes", err = e))
    }

    pub fn matches(&self, file: &str) -> bool {
        self.0.matched_path_or_any_parents(file, false).is_ignore()
    }
}

/// One `[[ignore]]` entry: findings it matches are left out of the report.
pub struct Ignore {
    /// Rule selectors; empty means every rule.
    pub rules: Vec<String>,
    pub paths: Option<Globs>,
    /// Expression tested on the line of the finding.
    pub pattern: Option<Matcher>,
    pub reason: Option<String>,
}

/// Where a custom rule looks.
pub struct CustomPaths {
    pub only: Option<Globs>,
    pub except: Option<Globs>,
}

/// Why a finding was left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// A `molosk-ignore` comment in the code.
    Comment,
    /// An `[[ignore]]` entry of `molosk.toml`.
    Config,
}

/// Request data and the calls that clean it, as the project declares them in `[flow]`.
#[derive(Debug, Default)]
pub struct Flow {
    /// A call of one of the sanitizers, up to its opening parenthesis.
    pub sanitizers: Option<Regex>,
    /// Any of the expressions that read request data.
    pub sources: Option<Regex>,
}

pub struct Profile {
    off: Vec<bool>,
    severity: Vec<Option<&'static str>>,
    pub ignores: Vec<Ignore>,
    pub thresholds: Thresholds,
    /// Rules written by the user. Their indexes come after the built-in ones.
    pub custom: Vec<Rule>,
    custom_paths: Vec<CustomPaths>,
    /// `molosk-ignore` comments are honored.
    pub comments: bool,
    /// Other markers that silence the line they are on (for example `NOSONAR`).
    pub markers: Vec<String>,
    /// Language codes left out of the analysis.
    pub skip_langs: Vec<&'static str>,
    /// Nothing is left out: suppressions and `[[ignore]]` entries are not applied (`--no-suppress`).
    pub show_all: bool,
    /// Entries of `[[ignore]]` that are past their `expires` date.
    pub expired: Vec<String>,
    /// The project changed something: rules, severities, ignores, thresholds or its own rules.
    pub customized: bool,
    /// Dependencies the project forbids between its parts (`[[architecture.forbid]]`).
    pub layers: Vec<Layer>,
    /// `[flow]`: request data and sanitizers of the project.
    pub flow: Flow,
}

/// Files matching `from` must not import what matches `to`.
pub struct Layer {
    pub from: Globs,
    /// The same patterns as paths of files of the project...
    pub to: Globs,
    /// ...and as names written in an import.
    pub to_names: Vec<String>,
    pub reason: Option<String>,
}

impl Default for Profile {
    fn default() -> Profile {
        let all = rules::compiled();
        Profile {
            off: all.iter().map(|r| r.opt_in).collect(),
            severity: vec![None; all.len()],
            ignores: Vec::new(),
            thresholds: Thresholds::default(),
            custom: Vec::new(),
            custom_paths: Vec::new(),
            comments: true,
            markers: Vec::new(),
            skip_langs: Vec::new(),
            show_all: false,
            expired: Vec::new(),
            customized: false,
            layers: Vec::new(),
            flow: Flow::default(),
        }
    }
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

fn leak_list(list: Vec<&'static str>) -> &'static [&'static str] {
    Box::leak(list.into_boxed_slice())
}

/// Language code from what the user wrote: a code (`cs`), a name (`C#`) or a common alias.
pub fn lang_code(name: &str) -> Option<&'static str> {
    let n = name.trim().to_ascii_lowercase();
    if n == "*" || n == "all" {
        return Some("*");
    }
    if let Some(l) = lang::LANGS.iter().find(|l| l.id == n || l.name.to_ascii_lowercase() == n) {
        return Some(l.id);
    }
    Some(match n.as_str() {
        "javascript" | "typescript" | "ts" | "node" | "vue" | "svelte" => "js",
        "python" => "py",
        "rust" => "rs",
        "csharp" | "c-sharp" | "dotnet" => "cs",
        "shell" | "bash" | "batch" => "sh",
        "powershell" => "ps",
        "kotlin" => "kt",
        "golang" => "go",
        "ruby" => "rb",
        "objective-c" | "objectivec" | "obj-c" => "objc",
        "c++" | "cplusplus" => "cpp",
        "perl" => "pl",
        "elixir" => "ex",
        "vbnet" | "vb.net" | "visualbasic" => "vb",
        "dockerfile" => "docker",
        "terraform" | "hcl" => "tf",
        "kubernetes" | "helm" => "k8s",
        "docker-compose" | "dockercompose" => "compose",
        "cloudformation" => "cfn",
        "github-actions" | "githubactions" | "actions" => "gha",
        "config" | "properties" | "env" => "conf",
        _ => return None,
    })
}

fn kind_of(value: Option<&str>) -> Result<&'static str, String> {
    Ok(match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("smell") | Some("code_smell") | Some("code-smell") => "smell",
        Some("bug") => "bug",
        Some("vuln") | Some("vulnerability") => "vuln",
        Some("hotspot") | Some("security_hotspot") | Some("security-hotspot") => "hotspot",
        Some("suspeita") | Some("suspicious") => "suspeita",
        Some(other) => return Err(t!("config.bad_type", value = other)),
    })
}

fn severity_of(value: &str) -> Result<&'static str, String> {
    let v = value.trim().to_ascii_lowercase();
    rules::SEV_ORDER.iter().copied().find(|s| *s == v).ok_or_else(|| t!("config.bad_rule_severity", value = value))
}

fn id_ok(id: &str) -> bool {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_.\-]{1,39}$").expect("invalid internal expression")).is_match(id)
}

/// Date of today as `YYYY-MM-DD`, for the `expires` of an ignore entry.
fn today() -> String {
    crate::util::iso_now().chars().take(10).collect()
}

impl Profile {
    /// Builds the profile of a project from its `molosk.toml` and the command line.
    pub fn build(cfg: &ProjectConfig, cli: &Overrides) -> Result<Profile, String> {
        let mut p = Profile::default();
        let builtin = rules::compiled();

        // ----- the project's own rules -----
        let mut seen: Vec<String> = Vec::new();
        for (n, c) in cfg.rule.iter().enumerate() {
            let rule = custom_rule(c, builtin.len() + n).map_err(|e| t!("config.bad_rule", id = c.id.as_str(), err = e))?;
            let id = c.id.to_ascii_lowercase();
            if seen.contains(&id) || builtin.iter().any(|r| r.def.id.eq_ignore_ascii_case(&c.id)) {
                return Err(t!("config.bad_rule", id = c.id.as_str(), err = t!("config.rule.duplicate")));
            }
            seen.push(id);
            p.custom_paths.push(CustomPaths { only: Globs::new(&c.paths)?, except: Globs::new(&c.exclude)? });
            p.custom.push(rule);
        }
        p.off.resize(builtin.len() + p.custom.len(), false);
        p.severity.resize(builtin.len() + p.custom.len(), None);

        // ----- profile, then what is turned off and on -----
        let profile = cli.profile.as_deref().or(cfg.rules.profile.as_deref()).unwrap_or("recommended").trim().to_ascii_lowercase();
        match profile.as_str() {
            "recommended" | "default" => {}
            "strict" | "all" => p.off.iter_mut().for_each(|o| *o = false),
            "security" => {
                for r in builtin {
                    if !matches!(r.def.kind, "suspeita" | "vuln" | "hotspot") {
                        p.off[r.index] = true;
                    }
                }
            }
            other => return Err(t!("config.bad_profile", value = other)),
        }
        let mut unknown: Vec<String> = Vec::new();
        let apply = |p: &mut Profile, selectors: &[String], off: bool, unknown: &mut Vec<String>| {
            for sel in selectors {
                let mut hit = false;
                for i in 0..p.off.len() {
                    if rules::selects(sel, p.rule(i)) {
                        p.off[i] = off;
                        hit = true;
                    }
                }
                if !hit {
                    unknown.push(sel.clone());
                }
            }
        };
        apply(&mut p, &cfg.rules.disable, true, &mut unknown);
        apply(&mut p, &cli.disable, true, &mut unknown);
        apply(&mut p, &cfg.rules.enable, false, &mut unknown);
        apply(&mut p, &cli.enable, false, &mut unknown);

        // ----- severities -----
        for (sel, value) in &cfg.rules.severity {
            let sev = severity_of(value)?;
            let mut hit = false;
            for i in 0..p.severity.len() {
                if rules::selects(sel, p.rule(i)) {
                    p.severity[i] = Some(sev);
                    hit = true;
                }
            }
            if !hit {
                unknown.push(sel.clone());
            }
        }
        if let Some(sel) = unknown.first() {
            return Err(t!("config.unknown_rule", value = sel.as_str()));
        }

        // ----- findings to ignore -----
        let now = today();
        for (n, e) in cfg.ignore.iter().enumerate() {
            let entry = ignore_entry(e).map_err(|err| t!("config.bad_ignore", n = n + 1, err = err))?;
            for sel in &entry.rules {
                if !(0..p.off.len()).any(|i| rules::selects(sel, p.rule(i))) {
                    return Err(t!("config.unknown_rule", value = sel.as_str()));
                }
            }
            if let Some(date) = e.expires.as_deref().map(str::trim) {
                let valid = date.len() == 10 && date.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
                if !valid {
                    return Err(t!("config.bad_ignore", n = n + 1, err = t!("config.ignore.bad_date", value = date)));
                }
                if date < now.as_str() {
                    p.expired.push(e.reason.clone().unwrap_or_else(|| format!("#{}", n + 1)));
                    continue;
                }
            }
            p.ignores.push(entry);
        }

        // ----- thresholds -----
        let th = &cfg.thresholds;
        let d = &mut p.thresholds;
        for (slot, value, name) in [
            (&mut d.function_lines, th.function_lines, "function_lines"),
            (&mut d.function_complexity, th.function_complexity, "function_complexity"),
            (&mut d.cognitive_complexity, th.cognitive_complexity, "cognitive_complexity"),
            (&mut d.parameters, th.parameters, "parameters"),
            (&mut d.nesting, th.nesting, "nesting"),
            (&mut d.class_methods, th.class_methods, "class_methods"),
            (&mut d.class_lines, th.class_lines, "class_lines"),
            (&mut d.imports, th.imports, "imports"),
            (&mut d.file_complexity, th.file_complexity, "file_complexity"),
            (&mut d.file_nesting, th.file_nesting, "file_nesting"),
            (&mut d.file_lines, th.file_lines, "file_lines"),
            (&mut d.line_length, th.line_length, "line_length"),
            (&mut d.long_lines, th.long_lines, "long_lines"),
            (&mut d.duplicated_lines, th.duplicated_lines, "duplicated_lines"),
        ] {
            if let Some(v) = value {
                if v == 0 && name != "long_lines" {
                    return Err(t!("config.bad_threshold", name = name));
                }
                *slot = v;
            }
        }

        // ----- suppression comments and languages -----
        p.comments = cfg.suppress.comments.unwrap_or(true);
        p.markers = cfg.suppress.markers.iter().map(|m| m.trim().to_string()).filter(|m| m.len() >= 3).collect();
        for name in &cfg.languages.disable {
            match lang_code(name) {
                Some(code) if code != "*" => p.skip_langs.push(code),
                _ => return Err(t!("config.bad_language", value = name.as_str())),
            }
        }
        p.show_all = cli.show_all;
        // ----- dependencies the project forbids -----
        for entry in &cfg.architecture.forbid {
            let (Some(from), Some(to)) = (Globs::new(&entry.from)?, Globs::new(&entry.to)?) else {
                return Err(t!("config.bad_layer").to_string());
            };
            let to_names = entry.to.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
            p.layers.push(Layer { from, to, to_names, reason: entry.reason.as_deref().map(str::trim).filter(|r| !r.is_empty()).map(str::to_string) });
        }

        // ----- request data of the project -----
        let mut names = Vec::new();
        for name in cfg.flow.sanitizers.iter().map(|n| n.trim()) {
            let ok = !name.is_empty() && name.len() <= 100 && name.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$') && name.chars().all(|c| c.is_alphanumeric() || "_$.:\\".contains(c));
            if !ok {
                return Err(t!("config.bad_sanitizer", value = name));
            }
            names.push(regex::escape(name));
        }
        if !names.is_empty() {
            p.flow.sanitizers = Some(Regex::new(&format!(r"(?:^|[^\w$])(?:{})\s*\(", names.join("|"))).map_err(|e| t!("config.bad_pattern", err = e))?);
        }
        let mut sources = Vec::new();
        for source in &cfg.flow.sources {
            match Regex::new(source) {
                Ok(re) if !re.is_match("") => sources.push(format!("(?:{source})")),
                Ok(_) => return Err(t!("config.bad_source", value = source.as_str(), err = t!("config.source.empty"))),
                Err(e) => return Err(t!("config.bad_source", value = source.as_str(), err = e)),
            }
        }
        if !sources.is_empty() {
            p.flow.sources = Some(Regex::new(&sources.join("|")).map_err(|e| t!("config.bad_pattern", err = e))?);
        }

        p.customized = !p.layers.is_empty()
            || p.flow.sanitizers.is_some()
            || p.flow.sources.is_some()
            || !p.custom.is_empty()
            || !p.ignores.is_empty()
            || !p.skip_langs.is_empty()
            || p.thresholds != Thresholds::default()
            || p.severity.iter().any(Option::is_some)
            || builtin.iter().any(|r| p.off[r.index] != r.opt_in);
        Ok(p)
    }

    /// Built-in rules first, then the project's own.
    pub fn rule(&self, index: usize) -> &Rule {
        let builtin = rules::compiled();
        if index < builtin.len() {
            &builtin[index]
        } else {
            &self.custom[index - builtin.len()]
        }
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        rules::compiled().iter().chain(self.custom.iter())
    }

    pub fn total(&self) -> usize {
        rules::compiled().len() + self.custom.len()
    }

    pub fn enabled(&self, index: usize) -> bool {
        !self.off.get(index).copied().unwrap_or(false)
    }

    /// Is the built-in rule with this id on?
    pub fn on(&self, id: &str) -> bool {
        rules::find_id(id).is_some_and(|r| self.enabled(r.index))
    }

    /// Severity the project gave the rule, or the catalog one.
    pub fn base_severity(&self, rule: &Rule) -> &'static str {
        self.severity.get(rule.index).copied().flatten().unwrap_or(rule.def.sev)
    }

    /// Does a custom rule look at this file?
    pub fn custom_applies(&self, rule: &Rule, file: &str) -> bool {
        let Some(paths) = rule.index.checked_sub(rules::compiled().len()).and_then(|i| self.custom_paths.get(i)) else { return true };
        paths.only.as_ref().is_none_or(|g| g.matches(file)) && !paths.except.as_ref().is_some_and(|g| g.matches(file))
    }

    /// The `[[ignore]]` entry that leaves this finding out, if any.
    pub fn ignored(&self, rule: &Rule, file: &str, line_text: &str) -> Option<&Ignore> {
        if self.show_all {
            return None;
        }
        self.ignores.iter().find(|e| e.covers(file) && e.matches(rule, line_text))
    }
}

impl Ignore {
    /// Is the file one this entry is about?
    pub fn covers(&self, file: &str) -> bool {
        self.paths.as_ref().is_none_or(|g| g.matches(file))
    }

    /// Does the entry leave out a finding of this rule on a line with this text?
    /// An entry with a `pattern` never matches a finding about the whole file.
    pub fn matches(&self, rule: &Rule, line_text: &str) -> bool {
        (self.rules.is_empty() || self.rules.iter().any(|s| rules::selects(s, rule))) && self.pattern.as_ref().is_none_or(|m| m.is_match(line_text))
    }
}

/// What the command line changes in the profile.
#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub profile: Option<String>,
    pub disable: Vec<String>,
    pub enable: Vec<String>,
    pub show_all: bool,
}

fn ignore_entry(e: &IgnoreEntry) -> Result<Ignore, String> {
    if e.rules.is_empty() && e.paths.is_empty() && e.pattern.is_none() {
        return Err(t!("config.ignore.empty").into());
    }
    let pattern = e.pattern.as_deref().map(Matcher::try_new).transpose().map_err(|err| t!("config.bad_pattern", err = err))?;
    Ok(Ignore { rules: e.rules.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect(), paths: Globs::new(&e.paths)?, pattern, reason: e.reason.clone() })
}

fn custom_rule(c: &CustomRule, index: usize) -> Result<Rule, String> {
    if !id_ok(&c.id) {
        return Err(t!("config.rule.bad_id").into());
    }
    let title = c.title.trim();
    if title.is_empty() || title.chars().count() > 200 || title.chars().any(char::is_control) {
        return Err(t!("config.rule.bad_title").into());
    }
    let kind = kind_of(c.kind.as_deref())?;
    let sev = severity_of(c.severity.as_deref().unwrap_or("major"))?;
    let mut langs: Vec<&'static str> = Vec::new();
    for name in &c.languages {
        langs.push(lang_code(name).ok_or_else(|| t!("config.bad_language", value = name.as_str()))?);
    }
    if langs.is_empty() || langs.contains(&"*") {
        langs = vec!["*"];
    }
    let langs = leak_list(langs);
    let scope = match c.scope.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("prod") | Some("production") => Scope::Prod,
        Some("tests") | Some("test") => Scope::Tests,
        Some("all") | Some("any") => Scope::Any,
        Some(other) => return Err(t!("config.rule.bad_scope", value = other)),
    };
    let pattern = Pattern {
        not_source: c.not.as_deref().map(leak),
        file_has_source: c.file_has.as_deref().map(leak),
        file_not_source: c.file_not.as_deref().map(leak),
        view: if c.code_only { View::Code } else { View::Raw },
        multi: c.multiline,
        ..Pattern::new(langs, leak(&c.pattern))
    };
    pattern.check().map_err(|err| t!("config.bad_pattern", err = err))?;
    let why = c.description.as_deref().map(str::trim).filter(|d| !d.is_empty()).unwrap_or(title);
    let def: &'static RuleDef = Box::leak(Box::new(RuleDef {
        id: leak(&c.id),
        kind,
        sev,
        group: "Custom",
        title: leak(title),
        why: leak(why),
        langs,
        ext: &[],
        re: Some(pattern.source),
        not: pattern.not_source,
        cap: None,
        func: None,
        max: c.max.unwrap_or(20).clamp(1, 1000),
        min: c.debt.unwrap_or(10).min(10_000),
        keep_comments: c.comments,
        file: false,
        combo: false,
    }));
    let tags: Vec<&'static str> = c.tags.iter().map(|t| leak(&t.trim().to_ascii_lowercase())).filter(|t| !t.is_empty()).collect();
    Ok(Rule { def, index, patterns: vec![pattern], scope, opt_in: false, tags, secret: c.secret, custom: true, custom_fix: c.fix.as_deref().map(str::trim).filter(|f| !f.is_empty()).map(leak) })
}

/// The `molosk-ignore` comments of a file.
#[derive(Debug, Default)]
pub struct Suppressions {
    /// Selectors for the whole file. An empty list inside means every rule.
    file: Vec<Vec<String>>,
    /// Line (1-based) to the selectors that silence it.
    lines: HashMap<u32, Vec<Vec<String>>>,
    /// (first line, last line, selectors).
    ranges: Vec<(u32, u32, Vec<String>)>,
    /// Lines that carry one of the project's own markers.
    marked: Vec<u32>,
}

fn marker_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"(?i)\bmolosk-ignore(-next-line|-file|-start|-end)?\b([^\n]*)").expect("invalid internal expression"))
}

/// Rule selectors written after a marker: `V002, H002: reason` gives `["V002", "H002"]`.
fn selectors(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    // what comes after ":" or " -- " is the reason
    let list = rest.split([':']).next().unwrap_or("");
    for token in list.split([',', ' ', '\t']) {
        let token = token.trim_matches(|c: char| c == '*' && token.len() == 2 || c == '/' || c == '-' && token.starts_with("--") || c == '>' || c == ')' || c == '(' || c == ']' || c == '[');
        if token.is_empty() {
            continue;
        }
        let ok = token.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && token.chars().all(|c| c.is_ascii_alphanumeric() || "_.-*".contains(c)) && token.chars().any(|c| c.is_ascii_digit() || c == '*');
        let prefixed = ["type=", "group=", "tag="].iter().any(|p| token.starts_with(p));
        if ok {
            out.push(token.to_string());
        } else if prefixed {
            out.push(token.replacen('=', ":", 1));
        } else {
            // the first word that is not a rule ends the list: the rest is the reason
            break;
        }
    }
    out
}

impl Suppressions {
    pub fn parse(lines: &[&str], markers: &[String]) -> Suppressions {
        let mut s = Suppressions::default();
        let mut open: Option<(u32, Vec<String>)> = None;
        for (i, raw) in lines.iter().enumerate() {
            let n = i as u32 + 1;
            if markers.iter().any(|m| raw.contains(m.as_str())) {
                s.marked.push(n);
            }
            // cheap test first: almost no line has a marker
            if !raw.as_bytes().windows(13).any(|w| w.eq_ignore_ascii_case(b"molosk-ignore")) {
                continue;
            }
            let Some(c) = marker_re().captures(raw) else { continue };
            let list = selectors(c.get(2).map_or("", |m| m.as_str()));
            match c.get(1).map(|m| m.as_str().to_ascii_lowercase()).as_deref() {
                Some("-file") => s.file.push(list),
                Some("-next-line") => s.lines.entry(n + 1).or_default().push(list),
                Some("-start") => open = Some((n, list)),
                Some("-end") => {
                    if let Some((from, list)) = open.take() {
                        s.ranges.push((from, n, list));
                    }
                }
                _ => s.lines.entry(n).or_default().push(list),
            }
        }
        // a block that is never closed runs to the end of the file
        if let Some((from, list)) = open {
            s.ranges.push((from, u32::MAX, list));
        }
        s
    }

    pub fn is_empty(&self) -> bool {
        self.file.is_empty() && self.lines.is_empty() && self.ranges.is_empty() && self.marked.is_empty()
    }

    /// Is a finding of this rule on this line silenced by a comment? With `molosk` off,
    /// only the other markers the project listed (`[suppress] markers`) count.
    pub fn silences(&self, rule: &Rule, line: u32, molosk: bool) -> bool {
        let hit = |list: &Vec<String>| list.is_empty() || list.iter().any(|s| rules::selects(s, rule));
        if self.marked.contains(&line) {
            return true;
        }
        molosk && (self.file.iter().any(hit) || self.lines.get(&line).is_some_and(|l| l.iter().any(hit)) || self.ranges.iter().any(|(from, to, list)| line >= *from && line <= *to && hit(list)))
    }
}

/// Can a comment in the code silence this rule? Serious suspicious behavior cannot be
/// hidden by a comment next to it: only `molosk.toml` can leave it out, in one visible place.
pub fn comment_can_silence(rule: &Rule, severity: &str) -> bool {
    !(rule.def.kind == "suspeita" && rules::sev_rank(severity) >= rules::sev_rank("critical"))
}
