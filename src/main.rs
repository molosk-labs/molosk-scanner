//! Molosk Scanner (community): análise local de código e dependências.
//!
//! O scanner nunca envia código-fonte, trechos nem conteúdo de arquivos.
//! O envio de métricas ao painel é opcional (`--upload`).

mod analyze;
mod banner;
mod config;
mod engine;
mod http;
mod i18n;
mod manifest;
mod osv;
mod readme;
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

use i18n::t;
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
    /// Idioma da saída: pt-BR, en ou es (ou MOLOSK_LANG, molosk.toml, idioma do sistema)
    #[arg(long, global = true, value_name = "IDIOMA")]
    lang: Option<String>,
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
    /// Gera os banners SVG a partir de um relatório JSON do scan
    Banner {
        /// Relatório gerado por `molosk scan --format json`
        #[arg(long, value_name = "ARQUIVO")]
        from: Option<PathBuf>,
        /// Modelos, separados por vírgula, ou `all` (padrão: todos)
        #[arg(long, value_name = "MODELOS")]
        model: Vec<String>,
        /// Pasta onde gravar os SVGs
        #[arg(long, value_name = "PASTA", default_value = banner::DEFAULT_DIR)]
        dir: PathBuf,
        /// Tema: dark, light ou both
        #[arg(long, value_name = "TEMA", default_value = "dark")]
        theme: String,
        /// Não põe a data da análise nos banners
        #[arg(long)]
        no_date: bool,
        /// Grava também o resumo em Markdown, para o resumo da pipeline
        #[arg(long, value_name = "ARQUIVO")]
        summary: Option<PathBuf>,
        /// Lista os modelos disponíveis
        #[arg(long)]
        list: bool,
    },
    /// Põe ou atualiza os banners no README, entre os marcadores do Molosk
    Readme {
        /// Pasta do projeto
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Arquivo README, a partir da pasta do projeto
        #[arg(long, value_name = "ARQUIVO", default_value = "README.md")]
        file: PathBuf,
        /// Pasta dos banners, a partir da pasta do projeto
        #[arg(long, value_name = "PASTA", default_value = banner::DEFAULT_DIR)]
        dir: PathBuf,
        /// Modelos a mostrar, separados por vírgula (padrão: os que estão na pasta)
        #[arg(long, value_name = "MODELOS")]
        model: Vec<String>,
        /// Endereço aberto ao clicar nos banners
        #[arg(long, value_name = "URL")]
        link: Option<String>,
        /// Não grava: sai com código 1 se o README precisar mudar
        #[arg(long)]
        check: bool,
    },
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
    /// Gera banners SVG: modelos separados por vírgula, ou `all`
    #[arg(long, value_name = "MODELOS")]
    banner: Vec<String>,
    /// Pasta dos banners (padrão: .molosk/banners na pasta analisada)
    #[arg(long, value_name = "PASTA", requires = "banner")]
    banner_dir: Option<PathBuf>,
    /// Tema dos banners: dark, light ou both
    #[arg(long, value_name = "TEMA", default_value = "dark", requires = "banner")]
    banner_theme: String,
    /// Não põe a data da análise nos banners
    #[arg(long, requires = "banner")]
    banner_no_date: bool,
    /// Grava o resumo em Markdown, para o resumo da pipeline
    #[arg(long, value_name = "ARQUIVO")]
    summary: Option<PathBuf>,
}

/// Põe a ajuda no idioma da saída: descrições dos comandos e das opções
/// (chaves `cli.<comando>.<opção>` do catálogo), títulos das seções e nomes
/// dos valores. Os textos nos atributos do clap valem como reserva em pt-BR.
fn localize(cmd: Command) -> Command {
    let lang = i18n::current();
    let name = cmd.get_name().to_string();
    let subs: Vec<String> = cmd.get_subcommands().map(|s| s.get_name().to_string()).collect();
    let mut cmd = cmd
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .help_template(format!("{{about-with-newline}}\n{}: {{usage}}\n\n{{all-args}}", t!("cli.usage")))
        .subcommand_help_heading(t!("cli.commands"))
        .arg(Arg::new("help").short('h').long("help").action(ArgAction::Help).help(t!("cli.help")).help_heading(t!("cli.options")));
    if let Some(about) = i18n::lookup(lang, &format!("cli.{name}.about")) {
        cmd = cmd.about(about);
    }
    if name == "molosk" {
        cmd = cmd
            .disable_version_flag(true)
            .arg(Arg::new("version").short('V').long("version").action(ArgAction::Version).help(t!("cli.version")).help_heading(t!("cli.options")));
    }
    let ids: Vec<(String, bool)> = cmd.get_arguments().map(|a| (a.get_id().to_string(), a.is_positional())).collect();
    for (id, positional) in ids {
        let help = i18n::lookup(lang, &format!("cli.{name}.{id}"));
        let value = i18n::lookup(lang, &format!("cli.{name}.{id}.value"));
        cmd = cmd.mut_arg(id, |mut a| {
            if let Some(help) = help {
                a = a.help(help);
            }
            if let Some(value) = value {
                a = a.value_name(value);
            }
            a.help_heading(if positional { t!("cli.arguments") } else { t!("cli.options") })
        });
    }
    for s in subs {
        cmd = cmd.mut_subcommand(s, localize);
    }
    cmd
}

/// Valor de `--lang` lido direto dos argumentos, antes do clap: a ajuda e os
/// erros de uso já precisam sair no idioma pedido.
fn raw_lang_flag(args: &[String]) -> Option<String> {
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        if a == "--lang" {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix("--lang=") {
            return Some(v.to_string());
        }
    }
    None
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
    eprintln!("molosk: {}: {msg}", t!("label.error"));
    ExitCode::from(code)
}

fn warn(msg: &str) {
    eprintln!("molosk: {}: {msg}", t!("label.warning"));
}

/// Define o idioma do processo a partir das fontes dadas. Com um idioma
/// desconhecido, o erro sai no melhor idioma válido que restar.
fn apply_lang(sources: &i18n::Sources) -> Result<(), ExitCode> {
    match i18n::resolve(sources) {
        Ok(lang) => {
            i18n::set(lang);
            Ok(())
        }
        Err(unknown) => {
            i18n::set(i18n::resolve_lenient(sources));
            Err(fail(exit::USAGE, &unknown.message()))
        }
    }
}

fn main() -> ExitCode {
    // idioma: --lang, MOLOSK_LANG, molosk.toml da pasta atual, idioma do sistema, pt-BR.
    // No `scan`, o molosk.toml que vale é o da pasta analisada (ver cmd_scan).
    let args: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut sources = i18n::Sources {
        flag: raw_lang_flag(&args),
        env: std::env::var("MOLOSK_LANG").ok().filter(|v| !v.trim().is_empty()),
        toml: None,
        system: i18n::system_locale(),
    };
    if let Err(code) = apply_lang(&sources) {
        return code;
    }
    // a chave do molosk.toml só é validada depois de saber qual é o comando
    let cwd_lang = config::peek_lang(std::path::Path::new("."));
    if sources.flag.is_none() && sources.env.is_none() {
        if let Some(lang) = cwd_lang.as_deref().and_then(i18n::Lang::parse) {
            i18n::set(lang);
        }
    }

    let matches = localize(Cli::command()).get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    sources.flag = cli.lang.clone();
    if !matches!(cli.command, Cmd::Scan(_)) {
        sources.toml = cwd_lang;
        if let Err(code) = apply_lang(&sources) {
            return code;
        }
    }
    match cli.command {
        Cmd::Scan(args) => cmd_scan(args, sources),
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
                println!("{}", t!("logout.removed"));
                ExitCode::from(exit::OK)
            }
            Ok(false) => {
                println!("{}", t!("logout.none"));
                ExitCode::from(exit::OK)
            }
            Err(e) => fail(exit::SCAN, &e),
        },
        Cmd::Banner { from, model, dir, theme, no_date, summary, list } => cmd_banner(from, &model, &dir, &theme, no_date, summary, list),
        Cmd::Readme { path, file, dir, model, link, check } => cmd_readme(&path, &file, &dir, &model, link.as_deref(), check),
        Cmd::Version => {
            println!("molosk {} ({} {})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH);
            ExitCode::from(exit::OK)
        }
    }
}

/// Grava os banners e o resumo em Markdown de um relatório. Devolve a mensagem de erro.
fn write_banners(report: &serde_json::Value, models: &[banner::Model], dir: &std::path::Path, theme: banner::Theme, with_date: bool, summary: Option<&PathBuf>) -> Result<(), String> {
    let data = banner::Data::from_report(report, with_date)?;
    if !models.is_empty() {
        let (files, changed) = banner::write_all(dir, models, theme, &data)?;
        eprintln!("molosk: {}", t!("banner.written", n = files.len(), dir = dir.display(), changed = changed));
    }
    if let Some(path) = summary {
        std::fs::write(path, banner::summary_markdown(&data)).map_err(|e| t!("err.write", path = path.display(), err = e))?;
        eprintln!("molosk: {}", t!("banner.summary_written", path = path.display()));
    }
    Ok(())
}

fn cmd_banner(from: Option<PathBuf>, model: &[String], dir: &std::path::Path, theme: &str, no_date: bool, summary: Option<PathBuf>, list: bool) -> ExitCode {
    if list {
        for m in banner::MODELS {
            println!("{:<9} {}", m.name(), m.about());
        }
        return ExitCode::from(exit::OK);
    }
    let Some(from) = from else {
        return fail(exit::USAGE, t!("banner.err.from"));
    };
    let models = if model.is_empty() { Ok(banner::MODELS.to_vec()) } else { banner::parse_models(model) };
    let (models, theme) = match (models, banner::Theme::parse(theme)) {
        (Ok(m), Ok(t)) => (m, t),
        (Err(e), _) | (_, Err(e)) => return fail(exit::USAGE, &e),
    };
    let text = match std::fs::read_to_string(&from) {
        Ok(t) => t,
        Err(e) => return fail(exit::SCAN, &t!("err.read", path = from.display(), err = e)),
    };
    let report: serde_json::Value = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(e) => return fail(exit::USAGE, &t!("banner.err.json", path = from.display(), err = e)),
    };
    match write_banners(&report, &models, dir, theme, !no_date, summary.as_ref()) {
        Ok(()) => ExitCode::from(exit::OK),
        Err(e) => fail(if e.contains(report::REPORT_SCHEMA) { exit::USAGE } else { exit::SCAN }, &e),
    }
}

fn cmd_readme(path: &std::path::Path, file: &std::path::Path, dir: &std::path::Path, model: &[String], link: Option<&str>, check: bool) -> ExitCode {
    if !path.is_dir() {
        return fail(exit::SCAN, &t!("err.not_dir", path = path.display()));
    }
    if let Some(Err(e)) = link.map(readme::check_link) {
        return fail(exit::USAGE, &e);
    }
    let wanted = match model.is_empty() {
        true => None,
        false => match banner::parse_models(model) {
            Ok(m) => Some(m),
            Err(e) => return fail(exit::USAGE, &e),
        },
    };
    let target = path.join(file);
    let banners = path.join(dir);
    let mut found = readme::detect(&banners);
    if let Some(wanted) = &wanted {
        if let Some(missing) = wanted.iter().find(|m| !found.iter().any(|(f, _, _)| f == *m)) {
            return fail(exit::SCAN, &t!("readme.err.missing", model = missing.name(), dir = banners.display()));
        }
        found.retain(|(m, _, _)| wanted.contains(m));
    }
    if found.is_empty() {
        return fail(exit::SCAN, &t!("readme.err.empty", dir = banners.display()));
    }
    let base = match readme::relative_dir(file, dir) {
        Ok(b) => b,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let current = match std::fs::read_to_string(&target) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return fail(exit::SCAN, &t!("err.read", path = target.display(), err = e)),
    };
    let project = config::load_project(path).ok().and_then(|c| c.project).or_else(|| std::fs::canonicalize(path).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))).unwrap_or_else(|| "README".into());
    let next = match readme::apply(&current, &readme::block(&base, &found, link), &project) {
        Ok(n) => n,
        Err(e) => return fail(exit::USAGE, &e),
    };
    if next == current {
        println!("{}", t!("readme.unchanged", path = target.display()));
        return ExitCode::from(exit::OK);
    }
    if check {
        println!("{}", t!("readme.outdated", path = target.display()));
        return ExitCode::from(exit::GATE);
    }
    match std::fs::write(&target, next.as_bytes()) {
        Ok(()) => {
            println!("{}", t!("readme.updated", path = target.display(), n = found.len()));
            ExitCode::from(exit::OK)
        }
        Err(e) => fail(exit::SCAN, &t!("err.write", path = target.display(), err = e)),
    }
}

fn cmd_init(path: PathBuf, force: bool) -> ExitCode {
    if !path.is_dir() {
        return fail(exit::SCAN, &t!("err.not_dir", path = path.display()));
    }
    let file = path.join(config::PROJECT_FILE);
    if file.exists() && !force {
        return fail(exit::USAGE, &t!("init.exists", path = file.display()));
    }
    match std::fs::write(&file, config::template()) {
        Ok(()) => {
            println!("{}", t!("init.created", path = file.display()));
            ExitCode::from(exit::OK)
        }
        Err(e) => fail(exit::SCAN, &t!("err.write", path = file.display(), err = e)),
    }
}

fn cmd_login(server: &str, token: &str) -> ExitCode {
    let server = match config::normalize_server(server) {
        Ok(s) => s,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let token = token.trim();
    if !upload::token_looks_valid(token) {
        return fail(exit::USAGE, t!("login.bad_token"));
    }
    if server.starts_with("http://") && !server.contains("://localhost") && !server.contains("://127.0.0.1") {
        warn(t!("login.http_warning"));
    }
    match upload::whoami(&server, token) {
        Ok(id) => match config::save_user(&config::UserConfig { server: Some(server.clone()), token: Some(token.to_string()) }) {
            Ok(path) => {
                let who = if id.name.is_empty() { id.email } else { format!("{} <{}>", id.name, id.email) };
                println!("{}", t!("login.connected", server = server, who = who));
                println!("{}", t!("login.saved", path = path.display()));
                ExitCode::from(exit::OK)
            }
            Err(e) => fail(exit::SCAN, &e),
        },
        Err(e) => fail(exit::UPLOAD, &t!("login.validate_failed", server = server, err = e)),
    }
}

fn cmd_scan(args: ScanArgs, mut lang: i18n::Sources) -> ExitCode {
    let project_cfg = match config::load_project(&args.path) {
        Ok(c) => c,
        Err(e) => return fail(exit::USAGE, &e),
    };
    // o idioma do molosk.toml da pasta analisada vale quando não há --lang nem MOLOSK_LANG
    lang.toml = project_cfg.lang.clone();
    if let Err(code) = apply_lang(&lang) {
        return code;
    }
    let fail_on = match args.fail_on.as_deref().or(project_cfg.gate.fail_on.as_deref()).map(config::parse_severity).transpose() {
        Ok(v) => v,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let fail_on_rating = match args.fail_on_rating.as_deref().or(project_cfg.gate.fail_on_rating.as_deref()).map(config::parse_rating).transpose() {
        Ok(v) => v,
        Err(e) => return fail(exit::USAGE, &e),
    };

    // banners: modelos e tema conferidos antes da análise, para falhar cedo
    let banner_models = match args.banner.is_empty() {
        true => Vec::new(),
        false => match banner::parse_models(&args.banner) {
            Ok(m) => m,
            Err(e) => return fail(exit::USAGE, &e),
        },
    };
    let banner_theme = match banner::Theme::parse(&args.banner_theme) {
        Ok(t) => t,
        Err(e) => return fail(exit::USAGE, &e),
    };

    // destino do envio: resolvido antes da análise, para falhar cedo
    let mut target: Option<(String, String)> = None;
    if args.upload {
        let user = config::load_user();
        let server = args.server.clone().or(project_cfg.server.clone()).or(user.server);
        let token = args.token.clone().or(user.token);
        let Some(server) = server else {
            return fail(exit::USAGE, t!("upload.need_server"));
        };
        let Some(token) = token else {
            return fail(exit::USAGE, t!("upload.need_token"));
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
        warn(w);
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
                return fail(exit::SCAN, &t!("err.write", path = path.display(), err = e));
            }
            eprintln!(
                "molosk: {}",
                t!(
                    "scan.saved",
                    path = path.display(),
                    suspicion = rep.ratings.suspicion,
                    security = rep.ratings.security,
                    reliability = rep.ratings.reliability,
                    maintainability = rep.ratings.maintainability,
                    findings = rep.findings.len(),
                    vulns = rep.vulnerabilities.total
                )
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
    if !banner_models.is_empty() || args.summary.is_some() {
        let dir = args.banner_dir.clone().unwrap_or_else(|| args.path.join(banner::DEFAULT_DIR));
        let value = serde_json::to_value(&rep).unwrap_or_default();
        if let Err(e) = write_banners(&value, &banner_models, &dir, banner_theme, !args.banner_no_date, args.summary.as_ref()) {
            eprintln!("molosk: {}: {e}", t!("label.error"));
            code = exit::SCAN;
        }
    }
    if let Some((server, token)) = target {
        let (payload, dropped) = upload::build_payload(&rep, args.with_locations);
        if dropped > 0 {
            warn(&t!("upload.dropped_locations", n = dropped));
        }
        let dropped_deps = upload::dropped_dependencies(&rep, &payload);
        if dropped_deps > 0 {
            warn(&t!("upload.dropped_deps", n = dropped_deps));
        }
        match upload::send(&server, &token, &payload) {
            Ok(r) => {
                eprintln!("molosk: {}", t!("upload.sent", id = if r.id.is_empty() { t!("upload.registered") } else { r.id.as_str() }));
                if let Some(u) = r.url {
                    eprintln!("molosk: {}", t!("upload.see", url = u));
                }
            }
            Err(e) => {
                eprintln!("molosk: {}: {}", t!("label.error"), t!("upload.failed", err = e));
                code = exit::UPLOAD;
            }
        }
    }
    if rep.gate.failed {
        if args.format != Format::Text || args.output.is_some() {
            eprintln!("molosk: {}", t!("scan.gate_failed", reasons = rep.gate.reasons.join("; ")));
        }
        code = exit::GATE;
    }
    ExitCode::from(code)
}
