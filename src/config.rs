//! Configuração: `molosk.toml` do projeto e as credenciais guardadas na pasta
//! de configuração do usuário (nunca dentro do projeto).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const PROJECT_FILE: &str = "molosk.toml";

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    pub server: Option<String>,
    pub project: Option<String>,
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

pub const TEMPLATE: &str = r#"# Configuração do Molosk Scanner para este projeto.
# Este arquivo pode ir para o repositório. O token NUNCA fica aqui:
# use `molosk login` ou a variável de ambiente MOLOSK_TOKEN.

# Endereço do painel Molosk (usado só com --upload).
# server = "https://molosk.exemplo.com.br"

# Nome do projeto no painel. Padrão: nome da pasta.
# project = "meu-projeto"

# Pastas e arquivos fora da análise (padrões no estilo .gitignore).
# O .gitignore do projeto já é respeitado, e pastas como node_modules,
# target, vendor, dist, build e .venv são sempre ignoradas.
exclude = [
    # "legacy/**",
    # "**/*.generated.cs",
]

# Bibliotecas privadas (internas da empresa). Os nomes que casam com estes
# padrões NUNCA são consultados no OSV nem em outro serviço externo, e
# aparecem marcados como "privada" no relatório. Aceita * e ?.
# Para limitar a um stack, use o prefixo: npm:, pypi:, cargo:, nuget:, php:, go:, maven:, gem:
private = [
    # "@minha-empresa/*",
    # "nuget:MinhaEmpresa.*",
]

# Portão de qualidade para CI: o comando termina com código 1 quando falha.
[gate]
# Falha se houver achado com esta gravidade ou pior: blocker, critical, major, minor.
# fail_on = "critical"
# Falha se alguma nota (suspeita, segurança, confiabilidade, manutenibilidade)
# for esta ou pior: A, B, C, D ou E.
# fail_on_rating = "D"
"#;

pub fn load_project(root: &Path) -> Result<ProjectConfig, String> {
    let path = root.join(PROJECT_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).map_err(|e| format!("{} inválido: {}", path.display(), e.message())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ProjectConfig::default()),
        Err(e) => Err(format!("não foi possível ler {}: {e}", path.display())),
    }
}

/// Pasta de configuração do usuário. `MOLOSK_CONFIG_DIR` tem prioridade.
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
    let path = user_file().ok_or("não foi possível localizar a pasta de configuração do usuário")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("não foi possível criar {}: {e}", dir.display()))?;
    }
    let text = toml::to_string(cfg).map_err(|e| e.to_string())?;
    write_private(&path, &text).map_err(|e| format!("não foi possível gravar {}: {e}", path.display()))?;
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

/// Remove as credenciais guardadas. Devolve `true` se havia algo para remover.
pub fn clear_user() -> Result<bool, String> {
    let Some(path) = user_file() else { return Ok(false) };
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("não foi possível remover {}: {e}", path.display())),
    }
}

pub fn normalize_server(url: &str) -> Result<String, String> {
    let u = url.trim().trim_end_matches('/');
    if !(u.starts_with("https://") || u.starts_with("http://")) {
        return Err(format!("endereço do servidor inválido: \"{url}\" (use https://...)"));
    }
    Ok(u.to_string())
}

pub fn parse_severity(s: &str) -> Result<&'static str, String> {
    match s.trim().to_lowercase().as_str() {
        "blocker" | "bloqueante" => Ok("blocker"),
        "critical" | "critica" | "crítica" => Ok("critical"),
        "major" | "alta" => Ok("major"),
        "minor" | "baixa" => Ok("minor"),
        other => Err(format!("gravidade inválida: \"{other}\" (use blocker, critical, major ou minor)")),
    }
}

pub fn parse_rating(s: &str) -> Result<char, String> {
    match s.trim().to_uppercase().as_str() {
        "A" => Ok('A'),
        "B" => Ok('B'),
        "C" => Ok('C'),
        "D" => Ok('D'),
        "E" => Ok('E'),
        other => Err(format!("nota inválida: \"{other}\" (use A, B, C, D ou E)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_is_valid_toml() {
        let cfg: ProjectConfig = toml::from_str(TEMPLATE).expect("o modelo de molosk.toml precisa ser válido");
        assert!(cfg.exclude.is_empty() && cfg.private.is_empty());
        assert!(cfg.gate.fail_on.is_none());
    }

    #[test]
    fn project_config_parses() {
        let cfg: ProjectConfig = toml::from_str(
            "server = \"https://m.example\"\nproject = \"p\"\nexclude = [\"a/**\"]\nprivate = [\"@x/*\"]\n[gate]\nfail_on = \"major\"\nfail_on_rating = \"C\"\n",
        )
        .unwrap();
        assert_eq!(cfg.server.as_deref(), Some("https://m.example"));
        assert_eq!(cfg.private, vec!["@x/*"]);
        assert_eq!(cfg.gate.fail_on_rating.as_deref(), Some("C"));
        assert!(toml::from_str::<ProjectConfig>("token = \"mlk_x\"").is_err(), "o token não pode ficar no projeto");
    }

    #[test]
    fn severity_and_rating_parsing() {
        assert_eq!(parse_severity("Critical").unwrap(), "critical");
        assert!(parse_severity("info").is_err());
        assert_eq!(parse_rating("c").unwrap(), 'C');
        assert!(parse_rating("F").is_err());
        assert_eq!(normalize_server("https://x.y/").unwrap(), "https://x.y");
        assert!(normalize_server("x.y").is_err());
    }
}
