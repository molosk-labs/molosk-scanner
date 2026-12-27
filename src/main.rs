//! Molosk Scanner (community): análise local de código e dependências.
//!
//! O scanner nunca envia código-fonte, trechos nem conteúdo de arquivos.
//! O envio de métricas ao painel é opcional (`--upload`).

mod analyze;
mod config;
mod engine;
mod http;
mod manifest;
mod osv;
mod report;
mod rules;
mod rules_data;
mod scan;
#[cfg(test)]
mod tests;
mod upload;
mod util;
mod walk;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Arg, ArgAction, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use report::text::Style;

/// Códigos de saída do processo.
mod exit {
    /// Análise concluída; portões de qualidade aprovados (ou não configurados).
    pub const OK: u8 = 0;
    /// Portão de qualidade reprovado (`--fail-on`, `--fail-on-rating`).
    pub const GATE: u8 = 1;
    /// Erro de uso ou de configuração (argumento inválido, molosk.toml inválido).
    pub const USAGE: u8 = 2;
    /// Falha na análise (pasta não encontrada, erro de leitura ou de gravação).
    pub const SCAN: u8 = 3;
    /// Falha no envio ao painel ou na autenticação (`--upload`, `login`).
    pub const UPLOAD: u8 = 4;
}

#[derive(Parser)]
#[command(
    name = "molosk",
    version,
    about = "Molosk Scanner: o cão de guarda das suas bibliotecas.\nAnalisa código e dependências na sua máquina. Nunca envia código-fonte."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analisa uma pasta: código, comportamento suspeito e dependências
    Scan(ScanArgs),
    /// Lista o catálogo de regras
    Rules {
        /// Formato da saída
        #[arg(long, value_enum, default_value = "text")]
        format: RulesFormat,
    },
    /// Cria um molosk.toml comentado na pasta do projeto
    Init {
        /// Pasta do projeto
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Sobrescreve um molosk.toml existente
        #[arg(long)]
        force: bool,
    },
    /// Valida o token e guarda o acesso ao painel na pasta de configuração do usuário
    Login {
        /// Endereço do painel Molosk (ou variável MOLOSK_SERVER)
        #[arg(long, env = "MOLOSK_SERVER")]
        server: String,
        /// Token pessoal do scanner, mlk_... (ou variável MOLOSK_TOKEN)
        #[arg(long, env = "MOLOSK_TOKEN", hide_env_values = true)]
        token: String,
    },
    /// Remove o acesso guardado
    Logout,
    /// Mostra a versão
    Version,
}

#[derive(Clone, Copy, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum Format {
    Text,
    Json,
    Sarif,
    Html,
}

#[derive(Args)]
struct ScanArgs {
    /// Pasta a analisar
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Formato do relatório
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Grava o relatório neste arquivo em vez de mostrar na tela
    #[arg(long, short = 'o', value_name = "ARQUIVO")]
    output: Option<PathBuf>,
    /// Falha (código 1) se houver achado com esta gravidade ou pior: blocker, critical, major, minor
    #[arg(long, value_name = "GRAVIDADE")]
    fail_on: Option<String>,
    /// Falha (código 1) se alguma nota for esta ou pior: A, B, C, D, E
    #[arg(long, value_name = "NOTA")]
    fail_on_rating: Option<String>,
    /// Não faz nenhuma chamada de rede (sem consulta de vulnerabilidades, sem envio)
    #[arg(long, conflicts_with = "upload")]
    offline: bool,
    /// Envia as métricas ao painel Molosk (nunca o código)
    #[arg(long)]
    upload: bool,
    /// Com --upload: inclui regra, arquivo e linha de cada achado (nunca o trecho)
    #[arg(long, requires = "upload")]
    with_locations: bool,
    /// Endereço do painel Molosk (ou MOLOSK_SERVER, molosk.toml, `molosk login`)
    #[arg(long, env = "MOLOSK_SERVER", value_name = "URL")]
    server: Option<String>,
    /// Token pessoal do scanner (ou MOLOSK_TOKEN, `molosk login`)
    #[arg(long, env = "MOLOSK_TOKEN", hide_env_values = true, value_name = "TOKEN")]
    token: Option<String>,
    /// Nome do projeto no relatório e no painel (padrão: molosk.toml ou nome da pasta)
    #[arg(long, value_name = "NOME")]
    project: Option<String>,
    /// Padrão de arquivos fora da análise, estilo .gitignore (pode repetir)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Não lê os arquivos de dependências
    #[arg(long)]
    no_deps: bool,
    /// Não analisa o código (só dependências)
    #[arg(long, conflicts_with = "no_deps")]
    no_code: bool,
    /// Desliga as cores na saída de texto
    #[arg(long)]
    no_color: bool,
}

/// Traduz os textos fixos da ajuda do clap.
fn localize(cmd: Command) -> Command {
    let name = cmd.get_name().to_string();
    let subs: Vec<String> = cmd.get_subcommands().map(|s| s.get_name().to_string()).collect();
    let mut cmd = cmd
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .help_template("{about-with-newline}\nUso: {usage}\n\n{all-args}")
        .subcommand_help_heading("Comandos")
        .arg(Arg::new("help").short('h').long("help").action(ArgAction::Help).help("Mostra esta ajuda").help_heading("Opções"));
    if name == "molosk" {
        cmd = cmd
            .disable_version_flag(true)
            .arg(Arg::new("version").short('V').long("version").action(ArgAction::Version).help("Mostra a versão").help_heading("Opções"));
    }
    let ids: Vec<(String, bool)> = cmd.get_arguments().map(|a| (a.get_id().to_string(), a.is_positional())).collect();
    for (id, positional) in ids {
        cmd = cmd.mut_arg(id, |a| a.help_heading(if positional { "Argumentos" } else { "Opções" }));
    }
    for s in subs {
        cmd = cmd.mut_subcommand(s, localize);
    }
    cmd
}

fn use_color(no_color_flag: bool, to_file: bool) -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if no_color_flag || to_file || set("NO_COLOR") {
        return false;
    }
    if set("FORCE_COLOR") || set("CLICOLOR_FORCE") {
        return true;
    }
    if !std::io::stdout().is_terminal() {
        return false;
    }
    if cfg!(windows) {
        // consoles antigos do Windows não interpretam sequências ANSI
        return set("WT_SESSION") || set("TERM") || set("TERM_PROGRAM") || set("ConEmuANSI") || set("ANSICON");
    }
    std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

fn fail(code: u8, msg: &str) -> ExitCode {
    eprintln!("molosk: erro: {msg}");
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let matches = localize(Cli::command()).get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    match cli.command {
        Cmd::Scan(args) => cmd_scan(args),
        Cmd::Rules { format } => {
            match format {
                RulesFormat::Json => println!("{}", serde_json::to_string_pretty(&rules::catalog_json()).unwrap_or_default()),
                RulesFormat::Text => print!("{}", report::text::render_rules(&Style { color: use_color(false, false) })),
            }
            ExitCode::from(exit::OK)
        }
        Cmd::Init { path, force } => cmd_init(path, force),
        Cmd::Login { server, token } => cmd_login(&server, &token),
        Cmd::Logout => match config::clear_user() {
            Ok(true) => {
                println!("Acesso removido desta máquina.");
                ExitCode::from(exit::OK)
            }
            Ok(false) => {
                println!("Não havia acesso guardado.");
                ExitCode::from(exit::OK)
            }
            Err(e) => fail(exit::SCAN, &e),
        },
        Cmd::Version => {
            println!("molosk {} ({} {})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH);
            ExitCode::from(exit::OK)
        }
    }
}

fn cmd_init(path: PathBuf, force: bool) -> ExitCode {
    if !path.is_dir() {
        return fail(exit::SCAN, &format!("{} não é uma pasta", path.display()));
    }
    let file = path.join(config::PROJECT_FILE);
    if file.exists() && !force {
        return fail(exit::USAGE, &format!("{} já existe. Use --force para sobrescrever.", file.display()));
    }
    match std::fs::write(&file, config::TEMPLATE) {
        Ok(()) => {
            println!("Criado {}. Ajuste as exclusões, as bibliotecas privadas e os portões de qualidade.", file.display());
            ExitCode::from(exit::OK)
        }
        Err(e) => fail(exit::SCAN, &format!("não foi possível gravar {}: {e}", file.display())),
    }
}

fn cmd_login(server: &str, token: &str) -> ExitCode {
    let server = match config::normalize_server(server) {
        Ok(s) => s,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let token = token.trim();
    if !upload::token_looks_valid(token) {
        return fail(exit::USAGE, "token em formato inesperado. O token do scanner começa com mlk_ e tem 44 caracteres.");
    }
    if server.starts_with("http://") && !server.contains("://localhost") && !server.contains("://127.0.0.1") {
        eprintln!("molosk: aviso: o endereço usa http:// (sem criptografia). O token vai trafegar em texto aberto.");
    }
    match upload::whoami(&server, token) {
        Ok(id) => match config::save_user(&config::UserConfig { server: Some(server.clone()), token: Some(token.to_string()) }) {
            Ok(path) => {
                let who = if id.name.is_empty() { id.email } else { format!("{} <{}>", id.name, id.email) };
                println!("Conectado a {server} como {who}.");
                println!("Acesso guardado em {} (fora do projeto).", path.display());
                ExitCode::from(exit::OK)
            }
            Err(e) => fail(exit::SCAN, &e),
        },
        Err(e) => fail(exit::UPLOAD, &format!("não foi possível validar o token em {server}: {e}")),
    }
}

fn cmd_scan(args: ScanArgs) -> ExitCode {
    let project_cfg = match config::load_project(&args.path) {
        Ok(c) => c,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let fail_on = match args.fail_on.as_deref().or(project_cfg.gate.fail_on.as_deref()).map(config::parse_severity).transpose() {
        Ok(v) => v,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let fail_on_rating = match args.fail_on_rating.as_deref().or(project_cfg.gate.fail_on_rating.as_deref()).map(config::parse_rating).transpose() {
        Ok(v) => v,
        Err(e) => return fail(exit::USAGE, &e),
    };

    // destino do envio: resolvido antes da análise, para falhar cedo
    let mut target: Option<(String, String)> = None;
    if args.upload {
        let user = config::load_user();
        let server = args.server.clone().or(project_cfg.server.clone()).or(user.server);
        let token = args.token.clone().or(user.token);
        let Some(server) = server else {
            return fail(exit::USAGE, "--upload precisa do endereço do painel: use --server, MOLOSK_SERVER, molosk.toml ou `molosk login`.");
        };
        let Some(token) = token else {
            return fail(exit::USAGE, "--upload precisa de um token: use `molosk login`, --token ou MOLOSK_TOKEN.");
        };
        match config::normalize_server(&server) {
            Ok(s) => target = Some((s, token.trim().to_string())),
            Err(e) => return fail(exit::USAGE, &e),
        }
    }

    let mut excludes = project_cfg.exclude.clone();
    excludes.extend(args.exclude.iter().cloned());
    let opts = scan::Options {
        root: args.path.clone(),
        project: args.project.clone().or(project_cfg.project.clone()),
        excludes,
        private: project_cfg.private.clone(),
        offline: args.offline,
        no_deps: args.no_deps,
        no_code: args.no_code,
        osv_url: std::env::var("MOLOSK_OSV_URL").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| osv::DEFAULT_URL.to_string()),
    };
    let (mut rep, warnings) = match scan::run(&opts) {
        Ok(r) => r,
        Err(e) => return fail(exit::SCAN, &e),
    };
    for w in &warnings {
        eprintln!("molosk: aviso: {w}");
    }
    rep.gate = report::evaluate_gate(&rep, fail_on, fail_on_rating);

    let body = match args.format {
        Format::Text => report::text::render(&rep, &Style { color: use_color(args.no_color, args.output.is_some()) }),
        Format::Json => rep.to_json() + "\n",
        Format::Sarif => serde_json::to_string_pretty(&report::sarif::render(&rep)).unwrap_or_default() + "\n",
        Format::Html => report::html::render(&rep),
    };
    match &args.output {
        Some(path) => {
            if let Err(e) = std::fs::write(path, body.as_bytes()) {
                return fail(exit::SCAN, &format!("não foi possível gravar {}: {e}", path.display()));
            }
            eprintln!(
                "molosk: relatório gravado em {} · notas: suspeita {}, segurança {}, confiabilidade {}, manutenibilidade {} · {} achado(s), {} vulnerabilidade(s) em dependências",
                path.display(),
                rep.ratings.suspicion,
                rep.ratings.security,
                rep.ratings.reliability,
                rep.ratings.maintainability,
                rep.findings.len(),
                rep.vulnerabilities.total
            );
        }
        None => {
            let mut out = std::io::stdout().lock();
            // um pipe fechado (ex.: `| head`) não é erro
            let _ = out.write_all(body.as_bytes());
            let _ = out.flush();
        }
    }

    let mut code = exit::OK;
    if let Some((server, token)) = target {
        let (payload, dropped) = upload::build_payload(&rep, args.with_locations);
        if dropped > 0 {
            eprintln!("molosk: aviso: {dropped} localização(ões) de achados ficaram de fora do envio para caber nos limites da API.");
        }
        let dropped_deps = upload::dropped_dependencies(&rep, &payload);
        if dropped_deps > 0 {
            eprintln!("molosk: aviso: {dropped_deps} dependência(s) ficaram de fora do envio (nome fora do padrão aceito pela API ou acima do limite de 20.000).");
        }
        match upload::send(&server, &token, &payload) {
            Ok(r) => {
                eprintln!("molosk: métricas enviadas ao painel (análise {}).", if r.id.is_empty() { "registrada" } else { &r.id });
                if let Some(u) = r.url {
                    eprintln!("molosk: veja em {u}");
                }
            }
            Err(e) => {
                eprintln!("molosk: erro: o envio ao painel falhou: {e}");
                code = exit::UPLOAD;
            }
        }
    }
    if rep.gate.failed {
        if args.format != Format::Text || args.output.is_some() {
            eprintln!("molosk: portão de qualidade reprovado: {}", rep.gate.reasons.join("; "));
        }
        code = exit::GATE;
    }
    ExitCode::from(code)
}
