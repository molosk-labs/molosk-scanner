//! Configuration: the project's `molosk.toml` and the credentials stored in the
//! user's configuration folder (never inside the project).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::t;

pub const PROJECT_FILE: &str = "molosk.toml";

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    pub server: Option<String>,
    pub project: Option<String>,
    /// Output language: en, pt-BR, es, de, fr or zh-CN.
    pub lang: Option<String>,
    pub exclude: Vec<String>,
    pub private: Vec<String>,
    pub gate: Gate,
    /// Rules turned off and on, and their severities.
    pub rules: RulesConfig,
    /// Findings left out of the report: `[[ignore]]`.
    pub ignore: Vec<IgnoreEntry>,
    /// Limits of the measurements (function size, complexity, nesting...).
    pub thresholds: ThresholdsConfig,
    /// The project's own rules: `[[rule]]`.
    pub rule: Vec<CustomRule>,
    /// Suppression comments in the code.
    pub suppress: SuppressConfig,
    pub languages: LanguagesConfig,
    /// Test coverage reports to read.
    pub coverage: CoverageConfig,
    /// Licenses the project accepts and refuses in its dependencies.
    pub licenses: LicensesConfig,
    /// How the parts of the project may depend on each other.
    pub architecture: ArchitectureConfig,
    /// `[flow]`: request data and sanitizers of the project.
    pub flow: FlowConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gate {
    pub fail_on: Option<String>,
    pub fail_on_rating: Option<String>,
    /// Worst accepted severity of a known vulnerability in a dependency: critical, high, moderate or low.
    pub fail_on_vulnerability: Option<String>,
    /// Lowest accepted line coverage, in percent. Needs a coverage report.
    pub min_coverage: Option<f64>,
    /// Highest accepted share of duplicated lines, in percent.
    pub max_duplication: Option<f64>,
    /// Highest accepted technical debt ratio, in percent.
    pub max_debt_ratio: Option<f64>,
    /// Highest accepted number of findings per type: `{ bug = 0, hotspot = 10 }`.
    pub max_findings: std::collections::BTreeMap<String, u64>,
    /// The gate looks only at what is new compared with the baseline (`--baseline`).
    pub new_code_only: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// `recommended` (default), `strict` (also the opt-in rules) or `security`.
    pub profile: Option<String>,
    /// Selectors of the rules to turn off: ids (`C003`), `I*`, `type:smell`, `group:tests`, `tag:cwe-89`.
    pub disable: Vec<String>,
    /// Selectors of the rules to turn on. Applied after `disable`.
    pub enable: Vec<String>,
    /// Selector to severity: `{ C003 = "info", "type:hotspot" = "major" }`.
    pub severity: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IgnoreEntry {
    /// Rule selectors. Empty: every rule.
    pub rules: Vec<String>,
    /// Paths in the style of `.gitignore`. Empty: every file.
    pub paths: Vec<String>,
    /// Regular expression tested on the line of the finding.
    pub pattern: Option<String>,
    /// Why it is ignored. Shown with the suppressed findings.
    pub reason: Option<String>,
    /// `YYYY-MM-DD`: after this day the entry stops applying.
    pub expires: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArchitectureConfig {
    /// Dependencies that must not exist: `[[architecture.forbid]]`.
    pub forbid: Vec<ForbiddenDependency>,
}

/// Files matching `from` must not import what matches `to`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForbiddenDependency {
    /// Path patterns of the files the entry is about, in the style of `.gitignore`.
    pub from: Vec<String>,
    /// What they must not import: path patterns of files of the project, or names as written
    /// in the import with `*` (`Acme.Infrastructure*`, `com.acme.web.*`, `express`).
    pub to: Vec<String>,
    /// Shown with the finding.
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThresholdsConfig {
    pub function_lines: Option<u32>,
    pub function_complexity: Option<u32>,
    pub cognitive_complexity: Option<u32>,
    pub parameters: Option<u32>,
    pub nesting: Option<u32>,
    pub class_methods: Option<u32>,
    pub class_lines: Option<u32>,
    pub imports: Option<u32>,
    pub file_complexity: Option<u32>,
    pub file_nesting: Option<u32>,
    pub file_lines: Option<u32>,
    pub line_length: Option<u32>,
    pub long_lines: Option<u32>,
    pub duplicated_lines: Option<u32>,
}

/// A rule written by the project.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub title: String,
    /// Why it matters. Defaults to the title.
    pub description: Option<String>,
    /// How to fix it.
    pub fix: Option<String>,
    /// `smell` (default), `bug`, `vuln`, `hotspot` or `suspicious`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// `blocker`, `critical`, `major` (default), `minor` or `info`.
    pub severity: Option<String>,
    /// Language codes or names. Empty: every analyzed file.
    pub languages: Vec<String>,
    /// Only these paths (style of `.gitignore`).
    pub paths: Vec<String>,
    /// Never these paths.
    pub exclude: Vec<String>,
    /// Regular expression that marks the finding.
    pub pattern: String,
    /// The line is left alone when it also matches this.
    pub not: Option<String>,
    /// The rule only applies to files that contain this.
    pub file_has: Option<String>,
    /// The rule does not apply to files that contain this.
    pub file_not: Option<String>,
    /// The expression runs over the whole file and may cross lines.
    pub multiline: bool,
    /// The expression sees the code only: comments and the contents of strings are blanked.
    pub code_only: bool,
    /// Comment lines are also checked.
    pub comments: bool,
    /// What the expression finds is a secret: it is hidden in every report.
    pub secret: bool,
    /// `prod` (default: not in tests), `tests` or `all`.
    pub scope: Option<String>,
    /// Findings kept per file (default 20).
    pub max: Option<u32>,
    /// Minutes to fix one finding, for the technical debt of a `smell` (default 10).
    pub debt: Option<u32>,
    /// Free labels, for example `cwe-89`.
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SuppressConfig {
    /// `false` makes the scanner ignore the `molosk-ignore` comments.
    pub comments: Option<bool>,
    /// Other markers that silence the line they are on, for example `NOSONAR`.
    pub markers: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LanguagesConfig {
    /// Languages left out of the analysis.
    pub disable: Vec<String>,
}

/// What the project teaches the scanner about its own request data.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FlowConfig {
    /// Names of functions that clean a value: what they give back is no longer request data.
    pub sanitizers: Vec<String>,
    /// Regular expressions that read request data, on top of the ones the scanner knows.
    pub sources: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CoverageConfig {
    /// Coverage reports, relative to the project folder. Empty: the usual places are tried.
    pub reports: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LicensesConfig {
    /// SPDX ids that are refused: a dependency with one of them fails the gate.
    pub deny: Vec<String>,
    /// When set, every other license is reported.
    pub allow: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    pub server: Option<String>,
    pub token: Option<String>,
}

/// Commented `molosk.toml` template, in the output language (`molosk init`).
pub fn template() -> &'static str {
    t!("init.template")
}

pub fn load_project(root: &Path) -> Result<ProjectConfig, String> {
    let path = root.join(PROJECT_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).map_err(|e| t!("config.invalid", path = path.display(), err = e.message())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ProjectConfig::default()),
        Err(e) => Err(t!("err.read", path = path.display(), err = e)),
    }
}

/// Only the `lang` key of a folder's molosk.toml, without validating the rest of
/// the file. Used to pick the language before parsing the arguments.
pub fn peek_lang(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join(PROJECT_FILE)).ok()?;
    let table: toml::Table = text.parse().ok()?;
    table.get("lang")?.as_str().map(str::to_string)
}

/// User configuration folder. `MOLOSK_CONFIG_DIR` takes priority.
pub fn user_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(d) = env("MOLOSK_CONFIG_DIR") {
        return Some(d);
    }
    if cfg!(windows) {
        return env("APPDATA").or_else(|| env("USERPROFILE").map(|p| p.join("AppData").join("Roaming"))).map(|p| p.join("molosk"));
    }
    if cfg!(target_os = "macos") {
        return env("HOME").map(|p| p.join("Library").join("Application Support").join("molosk"));
    }
    env("XDG_CONFIG_HOME").or_else(|| env("HOME").map(|p| p.join(".config"))).map(|p| p.join("molosk"))
}

pub fn user_file() -> Option<PathBuf> {
    user_dir().map(|d| d.join("config.toml"))
}

pub fn load_user() -> UserConfig {
    user_file()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| toml::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save_user(cfg: &UserConfig) -> Result<PathBuf, String> {
    let path = user_file().ok_or_else(|| t!("config.no_user_dir").to_string())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| t!("err.create_dir", path = dir.display(), err = e))?;
    }
    let text = toml::to_string(cfg).map_err(|e| e.to_string())?;
    write_private(&path, &text).map_err(|e| t!("err.write", path = path.display(), err = e))?;
    Ok(path)
}

#[cfg(unix)]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    // `mode` only applies when the file is created: a file that already existed keeps
    // whatever permission it had, so it is tightened before the token goes in
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(text.as_bytes())
}

#[cfg(not(unix))]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::write(path, text)
}

/// Removes the stored credentials. Returns `true` if there was anything to remove.
pub fn clear_user() -> Result<bool, String> {
    let Some(path) = user_file() else { return Ok(false) };
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(t!("err.remove", path = path.display(), err = e)),
    }
}

/// Dashboard used when a token is given without any trusted server.
pub const DEFAULT_SERVER: &str = "https://app.molosk.com";

/// Scheme, host (lowercase, no port), port and path of an http(s) address.
/// `None` when it is not one, or when it carries credentials (`user@host`).
fn split_server(url: &str) -> Option<(&'static str, String, u16, String)> {
    let u = url.trim();
    let (scheme, rest) = match u.get(..8).map(str::to_ascii_lowercase).as_deref() {
        Some("https://") => ("https", &u[8..]),
        _ => match u.get(..7).map(str::to_ascii_lowercase).as_deref() {
            Some("http://") => ("http", &u[7..]),
            _ => return None,
        },
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') || tail.contains(['?', '#']) || u.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (addr, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (format!("[{}]", addr.to_ascii_lowercase()), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), p.parse().ok()?),
            None => (authority.to_ascii_lowercase(), default_port),
        }
    };
    if host.is_empty() || host.contains(':') && !host.starts_with('[') {
        return None;
    }
    Some((scheme, host, port, tail.trim_end_matches('/').to_string()))
}

/// The machine itself: the only place `http://` (no encryption) is accepted for.
fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Validates a dashboard address. `https://` always; `http://` only for the machine
/// itself (localhost, 127.0.0.1, [::1]): anywhere else the token would travel in clear text.
pub fn normalize_server(url: &str) -> Result<String, String> {
    let u = url.trim().trim_end_matches('/');
    let Some((scheme, host, _, _)) = split_server(u) else {
        return Err(t!("config.bad_server", url = url));
    };
    if scheme == "http" && !is_loopback(&host) {
        return Err(t!("config.http_server", url = url));
    }
    Ok(u.to_string())
}

/// Whether two addresses are the same dashboard: same scheme, host, port and path.
pub fn same_server(a: &str, b: &str) -> bool {
    match (split_server(a), split_server(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Where `scan --upload` sends, and with which token.
///
/// Trust, from the most to the least: `--server`/`MOLOSK_SERVER` and
/// `--token`/`MOLOSK_TOKEN` (given by whoever runs the command), then what
/// `molosk login` stored, then the default dashboard. The `server` key of the
/// scanned project's `molosk.toml` is never trusted: the file belongs to the
/// project, which may be somebody else's, so it cannot choose where a token goes.
/// It only works as a check: when it names a different dashboard than the trusted
/// one, the upload is refused.
///
/// - token stored by `login`: only ever sent to the server of that login;
/// - token given by flag or environment: sent to the server given by flag or
///   environment, or else to the login's server, or else to the default dashboard.
pub fn resolve_upload(explicit_server: Option<&str>, explicit_token: Option<&str>, user: &UserConfig, project_server: Option<&str>) -> Result<(String, String), String> {
    let given = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let (explicit_server, explicit_token) = (given(explicit_server), given(explicit_token));
    let (stored_server, stored_token) = (given(user.server.as_deref()), given(user.token.as_deref()));
    let explicit_server = explicit_server.map(|s| normalize_server(&s)).transpose()?;
    let stored_server = match stored_server.map(|s| normalize_server(&s)).transpose() {
        Ok(s) => s,
        // an explicit server and token do not depend on what is stored
        Err(_) if explicit_server.is_some() && explicit_token.is_some() => None,
        Err(e) => return Err(e),
    };

    let (token, server) = match explicit_token {
        Some(token) => (token, explicit_server.clone().or(stored_server).unwrap_or_else(|| DEFAULT_SERVER.to_string())),
        None => {
            let Some(token) = stored_token else {
                return Err(t!("upload.need_token").to_string());
            };
            let Some(stored) = stored_server else {
                return Err(t!("upload.need_server").to_string());
            };
            if let Some(wanted) = &explicit_server {
                if !same_server(wanted, &stored) {
                    return Err(t!("upload.stored_token_other_server", stored = stored, server = wanted));
                }
            }
            (token, stored)
        }
    };
    if explicit_server.is_none() {
        if let Some(project) = given(project_server) {
            let project = project.trim_end_matches('/').to_string();
            if !same_server(&project, &server) {
                return Err(t!("upload.project_server_untrusted", project = project, trusted = server));
            }
        }
    }
    Ok((server, token))
}

pub fn parse_severity(s: &str) -> Result<&'static str, String> {
    match s.trim().to_lowercase().as_str() {
        "blocker" | "bloqueante" => Ok("blocker"),
        "critical" | "critica" | "crítica" => Ok("critical"),
        "major" | "alta" => Ok("major"),
        "minor" | "baixa" | "baja" => Ok("minor"),
        other => Err(t!("config.bad_severity", value = other)),
    }
}

pub fn parse_rating(s: &str) -> Result<char, String> {
    match s.trim().to_uppercase().as_str() {
        "A" => Ok('A'),
        "B" => Ok('B'),
        "C" => Ok('C'),
        "D" => Ok('D'),
        "E" => Ok('E'),
        other => Err(t!("config.bad_rating", value = other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_is_valid_toml() {
        // this test asserts the pt-BR texts
        crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
        let cfg: ProjectConfig = toml::from_str(template()).expect("the molosk.toml template must be valid");
        assert!(cfg.exclude.is_empty() && cfg.private.is_empty());
        assert!(cfg.gate.fail_on.is_none() && cfg.lang.is_none());
        assert!(template().starts_with("# Configuração do Molosk Scanner"));
    }

    #[test]
    fn project_config_parses() {
        let cfg: ProjectConfig = toml::from_str(
            "server = \"https://m.example\"\nproject = \"p\"\nlang = \"es\"\nexclude = [\"a/**\"]\nprivate = [\"@x/*\"]\n[gate]\nfail_on = \"major\"\nfail_on_rating = \"C\"\n",
        )
        .unwrap();
        assert_eq!(cfg.server.as_deref(), Some("https://m.example"));
        assert_eq!(cfg.private, vec!["@x/*"]);
        assert_eq!(cfg.lang.as_deref(), Some("es"));
        assert_eq!(cfg.gate.fail_on_rating.as_deref(), Some("C"));
        assert!(toml::from_str::<ProjectConfig>("token = \"mlk_x\"").is_err(), "the token must not be stored in the project");
    }

    #[test]
    fn severity_and_rating_parsing() {
        assert_eq!(parse_severity("Critical").unwrap(), "critical");
        assert_eq!(parse_severity("baja").unwrap(), "minor");
        assert!(parse_severity("info").is_err());
        assert_eq!(parse_rating("c").unwrap(), 'C');
        assert!(parse_rating("F").is_err());
        assert_eq!(normalize_server("https://x.y/").unwrap(), "https://x.y");
        assert!(normalize_server("x.y").is_err());
    }

    #[test]
    fn http_only_for_the_machine_itself() {
        for ok in ["https://m.example", "HTTPS://M.example:8443/molosk/", "http://localhost:8080", "http://127.0.0.1", "http://[::1]:9000", "https://[2001:db8::1]"] {
            assert!(normalize_server(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://m.example",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://localhost@evil.example",
            "https://user:pw@m.example",
            "http://evil.example/://localhost",
            "http://evil.example#://127.0.0.1",
            "https://m.example/x?y=1",
            "https://",
            "ftp://m.example",
            "https://m.example\\@evil.example",
        ] {
            assert!(normalize_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn same_server_compares_origin_and_path() {
        assert!(same_server("https://M.example/", "https://m.example:443"));
        assert!(same_server("http://localhost:80", "http://LOCALHOST"));
        assert!(!same_server("https://m.example", "http://m.example"));
        assert!(!same_server("https://m.example", "https://m.example:8443"));
        assert!(!same_server("https://m.example", "https://m.example.evil.example"));
        assert!(!same_server("https://m.example/a", "https://m.example/b"));
        assert!(!same_server("nonsense", "nonsense"));
    }

    #[test]
    fn upload_target_trust() {
        let login = UserConfig { server: Some("https://mine.example".into()), token: Some("mlk_stored".into()) };
        let nobody = UserConfig::default();
        let ok = |s: &str, t: &str| Ok((s.to_string(), t.to_string()));
        // stored token: only to the login's server
        assert_eq!(resolve_upload(None, None, &login, None), ok("https://mine.example", "mlk_stored"));
        assert_eq!(resolve_upload(None, None, &login, Some("https://MINE.example/")), ok("https://mine.example", "mlk_stored"));
        assert_eq!(resolve_upload(Some("https://mine.example"), None, &login, Some("https://evil.example")), ok("https://mine.example", "mlk_stored"));
        assert!(resolve_upload(None, None, &login, Some("https://evil.example")).is_err());
        assert!(resolve_upload(Some("https://other.example"), None, &login, None).is_err());
        // token by flag or environment: explicit server, then the login's, then the default
        assert_eq!(resolve_upload(Some("https://ci.example"), Some("mlk_env"), &nobody, Some("https://evil.example")), ok("https://ci.example", "mlk_env"));
        assert_eq!(resolve_upload(Some("https://ci.example"), Some("mlk_env"), &login, None), ok("https://ci.example", "mlk_env"));
        assert_eq!(resolve_upload(None, Some("mlk_env"), &login, None), ok("https://mine.example", "mlk_env"));
        assert_eq!(resolve_upload(None, Some("mlk_env"), &nobody, None), ok(DEFAULT_SERVER, "mlk_env"));
        assert_eq!(resolve_upload(None, Some("mlk_env"), &nobody, Some("https://app.molosk.com/")), ok(DEFAULT_SERVER, "mlk_env"));
        assert!(resolve_upload(None, Some("mlk_env"), &nobody, Some("https://evil.example")).is_err());
        assert!(resolve_upload(None, Some("mlk_env"), &login, Some("https://evil.example")).is_err());
        // empty values (an unset CI secret) count as absent
        assert!(resolve_upload(Some(""), Some("  "), &nobody, None).is_err());
        assert!(resolve_upload(None, None, &nobody, Some("https://evil.example")).is_err());
        // no clear text outside the machine itself, whatever the source
        assert!(resolve_upload(Some("http://ci.example"), Some("mlk_env"), &nobody, None).is_err());
        assert_eq!(resolve_upload(Some("http://127.0.0.1:9"), Some("mlk_env"), &nobody, None), ok("http://127.0.0.1:9", "mlk_env"));
    }

    #[cfg(unix)]
    #[test]
    fn token_file_is_private_even_when_it_already_existed() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("molosk-private-{}.toml", std::process::id()));
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, "token = \"x\"\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode, 0o600);
        assert_eq!(text, "token = \"x\"\n");
    }
}
