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
    /// Output language: pt-BR, en or es.
    pub lang: Option<String>,
    pub exclude: Vec<String>,
    pub private: Vec<String>,
    pub gate: Gate,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gate {
    pub fail_on: Option<String>,
    pub fail_on_rating: Option<String>,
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
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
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

pub fn normalize_server(url: &str) -> Result<String, String> {
    let u = url.trim().trim_end_matches('/');
    if !(u.starts_with("https://") || u.starts_with("http://")) {
        return Err(t!("config.bad_server", url = url));
    }
    Ok(u.to_string())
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
}
