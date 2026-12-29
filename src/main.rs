//! Molosk Scanner (community): local analysis of code and dependencies.
//!
//! The scanner never uploads files. Source code only leaves the machine when asked for with
//! `--upload --with-code`: a few lines around each finding, with secrets hidden.
//! What else leaves the machine: dependency names and versions, looked up on OSV
//! (unless `--offline`; private libraries never), and, only with `--upload`, the
//! results sent to the dashboard (see `upload.rs` for the exact list).

mod analyze;
mod architecture;
mod banner;
mod config;
mod coverage;
mod engine;
mod excerpt;
mod flow;
mod governance;
mod http;
mod i18n;
mod iac;
mod lang;
mod manifest;
mod osv;
mod profile;
mod prompt;
mod readme;
mod report;
mod rules;
mod rules_data;
mod rules_extra;
mod sbom;
mod scan;
mod structure;
#[cfg(test)]
mod tests;
mod upload;
mod util;
mod wait;
mod walk;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Arg, ArgAction, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

use i18n::t;
use readme::{Picture, Site, Source};
use report::text::Style;
use upload::Opened;

/// Process exit codes.
mod exit {
    /// Scan finished; quality gates passed (or not configured).
    pub const OK: u8 = 0;
    /// Quality gate failed (`--fail-on`, `--fail-on-rating`).
    pub const GATE: u8 = 1;
    /// Usage or configuration error (invalid argument, invalid molosk.toml).
    pub const USAGE: u8 = 2;
    /// Scan failure (folder not found, read or write error).
    pub const SCAN: u8 = 3;
    /// Upload to the dashboard or authentication failed (`--upload`, `login`), or the platform
    /// did not finish the analysis (it failed, or `--wait-timeout` ran out).
    pub const UPLOAD: u8 = 4;
}

#[derive(Parser)]
#[command(
    name = "molosk",
    version,
    about = "Molosk Scanner: the watchdog for your code, from commit to deploy.\nScans code and dependencies on your machine. Never uploads source code.\nWithout --offline, dependency names and versions are looked up on OSV (api.osv.dev)."
)]
struct Cli {
    /// Output language: en (default), pt-BR, es, de, fr or zh-CN (or MOLOSK_LANG, molosk.toml)
    #[arg(long, global = true, value_name = "LANGUAGE")]
    lang: Option<String>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a folder: code, suspicious behavior and dependencies
    Scan(Box<ScanArgs>),
    /// List the rule catalog
    Rules {
        /// Output format
        #[arg(long, value_enum, default_value = "text")]
        format: RulesFormat,
        /// Only the rules a selector picks: an id (C003), ids with * (B0*), type:bug, group:tests or tag:cwe-89 (repeatable, comma-separated)
        #[arg(long, value_name = "RULES", value_delimiter = ',')]
        select: Vec<String>,
        /// Only the rules of a standard: owasp, cwe, cwe-89, cert, misra, pci-dss, stig, sonar-s2259, coverity-forward_null... (repeatable, comma-separated)
        #[arg(long, value_name = "TAG", value_delimiter = ',')]
        tag: Vec<String>,
        /// Only the rules that look at this language, by name or code (see --languages)
        #[arg(long, value_name = "LANGUAGE")]
        language: Option<String>,
        /// List the languages and file types the scanner reads
        #[arg(long, conflicts_with_all = ["select", "tag", "language"])]
        languages: bool,
    },
    /// Create a commented molosk.toml in the project folder
    Init {
        /// Project folder
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Overwrite an existing molosk.toml
        #[arg(long)]
        force: bool,
    },
    /// Validate the token and store dashboard access in the user's configuration folder
    Login {
        /// Address of the Molosk dashboard (or the MOLOSK_SERVER variable)
        #[arg(long, env = "MOLOSK_SERVER")]
        server: String,
        /// Personal scanner token, mlk_... Prefer leaving it out: the token is then read from MOLOSK_TOKEN, from the standard input, or asked for without echo
        #[arg(long, env = "MOLOSK_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Remove the stored access
    Logout,
    /// Writes the SVG banners from a JSON scan report
    Banner {
        /// Report written by `molosk scan --format json`
        #[arg(long, value_name = "FILE")]
        from: Option<PathBuf>,
        /// Models, comma-separated, or `all` (default: all)
        #[arg(long, value_name = "MODELS")]
        model: Vec<String>,
        /// Folder to write the SVGs to
        #[arg(long, value_name = "DIR", default_value = banner::DEFAULT_DIR)]
        dir: PathBuf,
        /// Theme: dark, light or both
        #[arg(long, value_name = "THEME", default_value = "dark")]
        theme: String,
        /// Leaves the scan date out of the banners
        #[arg(long)]
        no_date: bool,
        /// Also writes the Markdown summary, for the pipeline run summary
        #[arg(long, value_name = "FILE")]
        summary: Option<PathBuf>,
        /// Lists the available models
        #[arg(long)]
        list: bool,
    },
    /// Adds or updates the banners in the README, between the Molosk markers
    Readme {
        /// Project folder
        #[arg(default_value = ".")]
        path: PathBuf,
        /// README file, relative to the project folder
        #[arg(long, value_name = "FILE", default_value = "README.md")]
        file: PathBuf,
        /// Banner folder, relative to the project folder
        #[arg(long, value_name = "DIR", default_value = banner::DEFAULT_DIR)]
        dir: PathBuf,
        /// Folder given to `molosk scan`, relative to the project folder, when it was not the project folder itself
        #[arg(long, value_name = "DIR", default_value = ".")]
        scanned: PathBuf,
        /// Uses the SVG files of the project, with no address of the site
        #[arg(long)]
        local: bool,
        /// Models to show, comma-separated (default: the ones of the last scan, or the ones in the folder)
        #[arg(long, value_name = "MODELS")]
        model: Vec<String>,
        /// Address opened when a banner is clicked (default: the project's public report, when published)
        #[arg(long, value_name = "URL")]
        link: Option<String>,
        /// Does not write: exits with code 1 if the README needs to change
        #[arg(long)]
        check: bool,
    },
    /// Show the version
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
    /// Folder to scan
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Report format
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Write the report to this file instead of printing it
    #[arg(long, short = 'o', value_name = "FILE")]
    output: Option<PathBuf>,
    /// Fail (exit code 1) if there is a finding with this severity or worse: blocker, critical, major, minor
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<String>,
    /// Fail (exit code 1) if any rating is this or worse: A, B, C, D, E
    #[arg(long, value_name = "RATING")]
    fail_on_rating: Option<String>,
    /// Fail (exit code 1) if a dependency has a known vulnerability with this severity or worse: critical, high, moderate, low
    #[arg(long, value_name = "SEVERITY")]
    fail_on_vulnerability: Option<String>,
    /// Earlier report, written with --format json, to compare with: each finding is marked as new or already known
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// With --baseline: the quality gate counts only the new findings
    #[arg(long, requires = "baseline")]
    new_code_only: bool,
    /// Coverage report left by the tests of the project: LCOV, Cobertura, JaCoCo, Clover, OpenCover, Go cover profile or Istanbul JSON (repeatable; default: [coverage] reports of molosk.toml, or the usual places). The scanner runs no test
    #[arg(long, value_name = "FILE")]
    coverage: Vec<PathBuf>,
    /// Do not look for coverage reports
    #[arg(long, conflicts_with = "coverage")]
    no_coverage: bool,
    /// Write the software bill of materials (SBOM) of the dependencies to this file
    #[arg(long, value_name = "FILE", conflicts_with = "no_deps")]
    sbom: Option<PathBuf>,
    /// SBOM format: cyclonedx (CycloneDX 1.5, default) or spdx (SPDX 2.3)
    #[arg(long, value_name = "FORMAT", requires = "sbom")]
    sbom_format: Option<String>,
    /// Make no network calls: no vulnerability lookup (which sends dependency names and versions to OSV) and no upload
    #[arg(long, conflicts_with = "upload")]
    offline: bool,
    /// Send the results to the Molosk dashboard: metrics, project name, repository address, branch, commit and the dependency list with the path of each manifest (source code only with --with-code)
    #[arg(long)]
    upload: bool,
    /// With --upload: include rule, file and line of each finding (never the snippet)
    #[arg(long, requires = "upload")]
    with_locations: bool,
    /// With --upload: also send the lines of code around each finding, with secrets hidden, so that the dashboard can show and explain them (never whole files)
    #[arg(long, requires = "upload")]
    with_code: bool,
    /// With --upload: exit as soon as the results are delivered, without waiting for the platform to finish the analysis
    #[arg(long, requires = "upload", conflicts_with = "wait_timeout")]
    no_wait: bool,
    /// With --upload: how long to wait for the platform analysis, such as 90s, 45m or 2h (default: 30m)
    #[arg(long, value_name = "DURATION", requires = "upload")]
    wait_timeout: Option<String>,
    /// Address of the Molosk dashboard (or MOLOSK_SERVER, `molosk login`; default https://app.molosk.com). The molosk.toml of the project cannot choose it
    #[arg(long, env = "MOLOSK_SERVER", value_name = "URL")]
    server: Option<String>,
    /// Personal scanner token (or MOLOSK_TOKEN, `molosk login`)
    #[arg(long, env = "MOLOSK_TOKEN", hide_env_values = true, value_name = "TOKEN")]
    token: Option<String>,
    /// Project name in the report and on the dashboard (default: molosk.toml or the folder name)
    #[arg(long, value_name = "NAME")]
    project: Option<String>,
    /// Pattern of files left out of the scan, .gitignore style (repeatable)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Rule profile: recommended (default), strict (also the opt-in rules) or security (only security rules)
    #[arg(long, value_name = "PROFILE")]
    profile: Option<String>,
    /// Turn a rule off: an id (C003), ids with * (I*), type:smell, group:tests or tag:owasp-a03 (repeatable, comma-separated)
    #[arg(long, value_name = "RULES", value_delimiter = ',')]
    disable: Vec<String>,
    /// Turn a rule on, with the same selectors as --disable (repeatable, comma-separated)
    #[arg(long, value_name = "RULES", value_delimiter = ',')]
    enable: Vec<String>,
    /// Report every finding: the molosk-ignore comments and the [[ignore]] entries of molosk.toml are not applied
    #[arg(long)]
    no_suppress: bool,
    /// Do not read dependency files
    #[arg(long)]
    no_deps: bool,
    /// Do not analyze the code (dependencies only)
    #[arg(long, conflicts_with = "no_deps")]
    no_code: bool,
    /// Turn off colors in the text output
    #[arg(long)]
    no_color: bool,
    /// README banners: comma-separated models, or `all` (see `molosk banner --list`). With --upload they come from the public report, which is opened
    #[arg(long, value_name = "MODELS")]
    banner: Vec<String>,
    /// Keeps the banners as SVG files of the project and does not open the public report
    #[arg(long, requires = "banner")]
    banner_local: bool,
    /// Banner folder (default: .molosk/banners in the scanned folder)
    #[arg(long, value_name = "DIR", requires = "banner")]
    banner_dir: Option<PathBuf>,
    /// Banner theme: dark, light or both
    #[arg(long, value_name = "THEME", default_value = "dark", requires = "banner")]
    banner_theme: String,
    /// Leaves the scan date out of the banners
    #[arg(long, requires = "banner")]
    banner_no_date: bool,
    /// Writes the Markdown summary, for the pipeline run summary
    #[arg(long, value_name = "FILE")]
    summary: Option<PathBuf>,
}

/// Localizes the help into the output language: command and option descriptions
/// (`cli.<command>.<option>` keys of the catalog), section headings and value
/// names. The texts in the clap attributes are the English fallback.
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

/// Value of `--lang` read straight from the arguments, before clap: the help and
/// usage errors must already come out in the requested language.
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
        // old Windows consoles do not interpret ANSI sequences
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

/// Sets the process language from the given sources. With an unknown
/// language, the error is shown in the best valid language left.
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
    // language: --lang, MOLOSK_LANG, molosk.toml in the current folder, English. The system language is not
    // looked at: the same command writes the same report and the same banners on every machine.
    // For `scan`, the molosk.toml that counts is the one in the scanned folder (see cmd_scan).
    let args: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut sources = i18n::Sources {
        flag: raw_lang_flag(&args),
        env: std::env::var("MOLOSK_LANG").ok().filter(|v| !v.trim().is_empty()),
        toml: None,
    };
    if let Err(code) = apply_lang(&sources) {
        return code;
    }
    // the molosk.toml key is only validated once the command is known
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
        Cmd::Scan(args) => cmd_scan(*args, sources),
        Cmd::Rules { format, select, tag, language, languages } => cmd_rules(format, &select, &tag, language.as_deref(), languages),
        Cmd::Init { path, force } => cmd_init(path, force),
        Cmd::Login { server, token } => {
            // a token typed as an argument stays in the shell history and shows in the process list
            let typed = matches.subcommand_matches("login").and_then(|m| m.value_source("token")) == Some(clap::parser::ValueSource::CommandLine);
            cmd_login(&server, token, typed)
        }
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
        Cmd::Readme { path, file, dir, scanned, local, model, link, check } => {
            // the last upload says whether the banners come from the project's public report
            let source = if local { Some(Source::Local) } else { readme::remembered(&path.join(scanned)) };
            cmd_readme(&path, &file, &dir, source, &model, link.as_deref(), check)
        }
        Cmd::Version => {
            println!("molosk {} ({} {})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH);
            ExitCode::from(exit::OK)
        }
    }
}

/// Writes the banners and the Markdown summary of a report. Returns the error message.
/// `root` is the project folder, which bounds what is written inside it (see `util::guard_write`).
fn write_banners(root: &std::path::Path, report: &serde_json::Value, models: &[banner::Model], dir: &std::path::Path, theme: banner::Theme, with_date: bool, summary: Option<&PathBuf>) -> Result<(), String> {
    let data = banner::Data::from_report(report, with_date)?;
    if !models.is_empty() {
        let (files, changed) = banner::write_all(root, dir, models, theme, &data)?;
        eprintln!("molosk: {}", t!("banner.written", n = files.len(), dir = dir.display(), changed = changed));
    }
    if let Some(path) = summary {
        util::write_guarded(root, path, banner::summary_markdown(&data).as_bytes())?;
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
    // no project folder is given to this command: the current folder plays that part
    match write_banners(std::path::Path::new("."), &report, &models, dir, theme, !no_date, summary.as_ref()) {
        Ok(()) => ExitCode::from(exit::OK),
        Err(e) => fail(if e.contains(report::REPORT_SCHEMA) { exit::USAGE } else { exit::SCAN }, &e),
    }
}

fn cmd_readme(path: &std::path::Path, file: &std::path::Path, dir: &std::path::Path, source: Option<Source>, model: &[String], link: Option<&str>, check: bool) -> ExitCode {
    if !path.is_dir() {
        return fail(exit::SCAN, &t!("err.not_dir", path = path.display()));
    }
    if let Some(Err(e)) = link.map(readme::check_link) {
        return fail(exit::USAGE, &e);
    }
    let (site, asked, theme) = match &source {
        Some(Source::Site { site, models, theme }) => (Some(site), models.as_slice(), *theme),
        _ => (None, &[][..], banner::Theme::Dark),
    };
    let link = link.or(site.map(|s| s.url.as_str()));
    let wanted = match model.is_empty() {
        true => None,
        false => match banner::parse_models(model) {
            Ok(m) => Some(m),
            Err(e) => return fail(exit::USAGE, &e),
        },
    };
    let target = path.join(file);
    let banners = path.join(dir);
    // the README and the banner folder belong to the project: no symbolic links, nothing that leads outside it
    for checked in [&target, &banners] {
        if let Err(e) = util::guard_write(path, checked) {
            return fail(exit::SCAN, &e);
        }
    }
    let current = match std::fs::read_to_string(&target) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return fail(exit::SCAN, &t!("err.read", path = target.display(), err = e)),
    };
    // no news from the dashboard (the upload failed, or there was none): the site banner already there is still right
    if source.is_none() && readme::shows_site(&current) {
        println!("{}", t!("readme.kept", path = target.display()));
        return ExitCode::from(exit::OK);
    }
    let files = readme::detect(&banners);
    let wanted = wanted.unwrap_or_else(|| match (asked, site) {
        ([], Some(s)) if files.is_empty() && s.draws(banner::Model::Vulns) => vec![banner::Model::Vulns],
        ([], _) => files.iter().map(|(m, _, _)| *m).collect(),
        (asked, _) => asked.to_vec(),
    });
    if wanted.is_empty() {
        return fail(exit::SCAN, &t!("readme.err.empty", dir = banners.display()));
    }
    let base = match readme::relative_dir(file, dir) {
        Ok(b) => b,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let mut pictures = Vec::new();
    for model in wanted {
        match (site, files.iter().find(|(m, _, _)| *m == model)) {
            (Some(Site { badge: Some(badge), .. }), _) if site.is_some_and(|s| s.draws(model)) => pictures.push(Picture::from_site(badge, model, theme)),
            (_, Some(file)) => pictures.push(Picture::from_files(&base, file)),
            _ => return fail(exit::SCAN, &t!("readme.err.missing", model = model.name(), dir = banners.display())),
        }
    }
    let project = config::load_project(path)
        .ok()
        .and_then(|c| c.project)
        .or_else(|| std::fs::canonicalize(path).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())))
        .map(|n| util::clean_name(&n))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "README".into());
    let next = match readme::apply(&current, &readme::block(&pictures, link), &project) {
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
    match util::write_guarded(path, &target, next.as_bytes()) {
        Ok(()) => {
            println!("{}", t!("readme.updated", path = target.display(), n = pictures.len()));
            ExitCode::from(exit::OK)
        }
        Err(e) => fail(exit::SCAN, &e),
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
    match util::write_guarded(&path, &file, config::template().as_bytes()) {
        Ok(()) => {
            println!("{}", t!("init.created", path = file.display()));
            ExitCode::from(exit::OK)
        }
        Err(e) => fail(exit::SCAN, &e),
    }
}

/// The token for `molosk login` when it was not given by `--token` or `MOLOSK_TOKEN`:
/// asked for without echo on a terminal, or read from the first line of the standard input
/// (`molosk login --server ... < token.txt`). Neither way leaves it in the shell history
/// or in the process list.
fn read_token() -> Result<String, String> {
    if std::io::stdin().is_terminal() {
        return prompt::secret(t!("login.prompt")).map_err(|e| t!("login.read_failed", err = e));
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| t!("login.read_failed", err = e))?;
    Ok(line)
}

fn cmd_login(server: &str, token: Option<String>, typed: bool) -> ExitCode {
    let server = match config::normalize_server(server) {
        Ok(s) => s,
        Err(e) => return fail(exit::USAGE, &e),
    };
    if typed {
        warn(t!("login.token_flag_warning"));
    }
    let token = match token.filter(|t| !t.trim().is_empty()).map(Ok).unwrap_or_else(read_token) {
        Ok(t) => t,
        Err(e) => return fail(exit::USAGE, &e),
    };
    let token = token.trim();
    if token.is_empty() {
        return fail(exit::USAGE, t!("login.no_token"));
    }
    if !upload::token_looks_valid(token) {
        return fail(exit::USAGE, t!("login.bad_token"));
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

/// `molosk rules`: the catalog, whole or the part a filter picks, or the languages.
fn cmd_rules(format: RulesFormat, select: &[String], tags: &[String], language: Option<&str>, languages: bool) -> ExitCode {
    let style = Style { color: use_color(false, false) };
    if languages {
        match format {
            RulesFormat::Json => println!("{}", serde_json::to_string_pretty(&lang::catalog_json()).unwrap_or_default()),
            RulesFormat::Text => print!("{}", report::text::render_languages(&style)),
        }
        return ExitCode::from(exit::OK);
    }
    let language = match language.map(|l| profile::lang_code(l).and_then(lang::by_id).ok_or(l)) {
        Some(Err(l)) => return fail(exit::USAGE, &t!("config.bad_language", value = l)),
        Some(Ok(l)) => Some(l),
        None => None,
    };
    // the rules of the project in the current folder are part of its catalog
    let project = match config::load_project(std::path::Path::new(".")).and_then(|cfg| profile::Profile::build(&cfg, &profile::Overrides::default())) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("molosk: {e}");
            profile::Profile::default()
        }
    };
    let list: Vec<&rules::Rule> = project
        .rules()
        .filter(|r| select.is_empty() || select.iter().any(|s| rules::selects(s, r)))
        .filter(|r| tags.is_empty() || tags.iter().any(|t| r.has_tag(t)))
        .filter(|r| language.is_none_or(|l| r.covers(l)))
        .collect();
    if list.is_empty() {
        let asked: Vec<&str> = select.iter().chain(tags.iter()).map(String::as_str).chain(language.map(|l| l.name)).collect();
        return fail(exit::USAGE, &t!("rules.no_match", selector = asked.join(", ")));
    }
    match format {
        RulesFormat::Json => println!("{}", serde_json::to_string_pretty(&rules::catalog_of(list)).unwrap_or_default()),
        RulesFormat::Text => print!("{}", report::text::render_rules(&style, &list)),
    }
    ExitCode::from(exit::OK)
}

fn cmd_scan(args: ScanArgs, mut lang: i18n::Sources) -> ExitCode {
    let project_cfg = match config::load_project(&args.path) {
        Ok(c) => c,
        Err(e) => return fail(exit::USAGE, &e),
    };
    // the language in the scanned folder's molosk.toml applies when there is no --lang or MOLOSK_LANG
    lang.toml = project_cfg.lang.clone();
    if let Err(code) = apply_lang(&lang) {
        return code;
    }
    let policy = match governance::Policy::build(&project_cfg.gate, args.fail_on.as_deref(), args.fail_on_rating.as_deref(), args.fail_on_vulnerability.as_deref(), args.new_code_only) {
        Ok(p) => p,
        Err(e) => return fail(exit::USAGE, &e),
    };
    // the SBOM format and the baseline are checked before the scan, to fail early
    let sbom_spdx = match (args.sbom_format.as_deref().map(|f| f.trim().to_ascii_lowercase()), &args.sbom) {
        (Some(f), _) if f == "spdx" => true,
        (Some(f), _) if f == "cyclonedx" || f == "cdx" => false,
        (Some(f), _) => return fail(exit::USAGE, &t!("sbom.bad_format", value = f)),
        (None, Some(path)) => path.to_string_lossy().to_ascii_lowercase().contains("spdx"),
        (None, None) => false,
    };
    let baseline = match &args.baseline {
        Some(path) => match std::fs::read(path) {
            Ok(bytes) => Some((path.to_string_lossy().replace('\\', "/"), String::from_utf8_lossy(&bytes).into_owned())),
            Err(e) => return fail(exit::USAGE, &t!("err.read", path = path.display(), err = e)),
        },
        None => None,
    };

    // banners: models and theme checked before the scan, to fail early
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

    let wait_limit = match args.wait_timeout.as_deref().map(wait::parse_duration).transpose() {
        Ok(v) => v.unwrap_or(wait::DEFAULT_LIMIT),
        Err(e) => return fail(exit::USAGE, &e),
    };

    // upload target: resolved before the scan, to fail early
    let mut target: Option<(String, String)> = None;
    if args.upload {
        // `args.server` and `args.token` come from the flag or the environment, never from the project;
        // the `server` of the project's molosk.toml cannot redirect a token (see `config::resolve_upload`)
        match config::resolve_upload(args.server.as_deref(), args.token.as_deref(), &config::load_user(), project_cfg.server.as_deref()) {
            Ok(t) => target = Some(t),
            Err(e) => return fail(exit::USAGE, &e),
        }
    }

    // what the project changes in the analysis: rules, severities, ignores, thresholds, its own rules
    let overrides = profile::Overrides { profile: args.profile.clone(), disable: args.disable.clone(), enable: args.enable.clone(), show_all: args.no_suppress };
    let profile = match profile::Profile::build(&project_cfg, &overrides) {
        Ok(p) => p,
        Err(e) => return fail(exit::USAGE, &t!("config.invalid", path = args.path.join(config::PROJECT_FILE).display(), err = e)),
    };

    let mut excludes = project_cfg.exclude.clone();
    excludes.extend(args.exclude.iter().cloned());
    let opts = scan::Options {
        profile,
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
    rep.code_shared = args.with_code;
    if !args.no_coverage {
        match governance::load_coverage(&args.path, &args.coverage, &project_cfg.coverage.reports) {
            Ok(found) => rep.coverage = found.as_ref().map(governance::summarize),
            Err(e) => return fail(exit::USAGE, &e),
        }
    }
    rep.licenses = governance::licenses(&rep.dependencies, &project_cfg.licenses);
    if let Some((name, text)) = &baseline {
        match governance::compare(&mut rep.findings, name, text) {
            Ok(b) => rep.baseline = Some(b),
            Err(e) => return fail(exit::USAGE, &e),
        }
    }
    rep.gate = report::evaluate_gate(&rep, &policy);

    let body = match args.format {
        Format::Text => report::text::render(&rep, &Style { color: use_color(args.no_color, args.output.is_some()) }),
        Format::Json => rep.to_json() + "\n",
        Format::Sarif => serde_json::to_string_pretty(&report::sarif::render(&rep)).unwrap_or_default() + "\n",
        Format::Html => report::html::render(&rep),
    };
    match &args.output {
        Some(path) => {
            if let Err(e) = util::write_guarded(&args.path, path, body.as_bytes()) {
                return fail(exit::SCAN, &e);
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
            // a closed pipe (e.g. `| head`) is not an error
            let _ = out.write_all(body.as_bytes());
            let _ = out.flush();
        }
    }

    if let Some(path) = &args.sbom {
        let doc = if sbom_spdx { sbom::spdx(&rep) } else { sbom::cyclonedx(&rep) };
        let body = serde_json::to_string_pretty(&doc).unwrap_or_default() + "\n";
        if let Err(e) = util::write_guarded(&args.path, path, body.as_bytes()) {
            return fail(exit::SCAN, &e);
        }
        eprintln!("molosk: {}", t!("sbom.saved", path = path.display(), format = if sbom_spdx { "SPDX 2.3" } else { "CycloneDX 1.5" }, n = rep.dependencies.len()));
    }

    let mut code = exit::OK;
    // with an upload the banners come from the public report, unless everything is to stay local
    let on_site = target.is_some() && !banner_models.is_empty() && !args.banner_local;
    let banner_files = |models: &[banner::Model], summary: Option<&PathBuf>| -> bool {
        if models.is_empty() && summary.is_none() {
            return true;
        }
        let dir = args.banner_dir.clone().unwrap_or_else(|| args.path.join(banner::DEFAULT_DIR));
        let value = serde_json::to_value(&rep).unwrap_or_default();
        let written = write_banners(&args.path, &value, models, &dir, banner_theme, !args.banner_no_date, summary);
        if let Err(e) = &written {
            eprintln!("molosk: {}: {e}", t!("label.error"));
        }
        written.is_ok()
    };
    if !banner_files(if on_site { &[] } else { &banner_models }, args.summary.as_ref()) {
        code = exit::SCAN;
    }
    if let Some((server, token)) = target {
        let detail = match (args.with_code, args.with_locations) {
            (true, _) => upload::Detail::Code,
            (_, true) => upload::Detail::Locations,
            _ => upload::Detail::Totals,
        };
        let built = upload::build_payload(&rep, detail);
        let payload = built.payload;
        if built.dropped_locations > 0 {
            warn(&t!("upload.dropped_locations", n = built.dropped_locations));
        }
        if built.dropped_excerpts > 0 {
            warn(&t!("upload.code_dropped", n = built.dropped_excerpts));
        }
        let dropped_deps = upload::dropped_dependencies(&rep, &payload);
        if dropped_deps > 0 {
            warn(&t!("upload.dropped_deps", n = dropped_deps));
        }
        match upload::send(&server, &token, &payload) {
            Ok(r) => {
                eprintln!("molosk: {}", t!("upload.sent", id = if r.id.is_empty() { t!("upload.registered") } else { r.id.as_str() }));
                if built.excerpts > 0 {
                    eprintln!("molosk: {}", t!("upload.code_sent", n = built.excerpts));
                }
                if let Some(u) = r.url {
                    eprintln!("molosk: {}", t!("upload.see", url = u));
                }
                // where the README banners come from, for the next `molosk readme`
                let mut site = r.site;
                let mut source = None;
                if on_site {
                    match upload::open_report(&server, &token, &payload.project.name) {
                        Ok(Opened::Public(open)) => {
                            // what the dashboard does not draw stays as a file of the project
                            let own: Vec<_> = banner_models.iter().copied().filter(|m| !open.draws(*m)).collect();
                            if !banner_files(&own, None) {
                                code = exit::SCAN;
                            }
                            source = Some(Source::Site { site: open.clone(), models: banner_models.clone(), theme: banner_theme });
                            site = Some(open);
                        }
                        Ok(refused) => {
                            warn(if matches!(refused, Opened::TurnedOff) { t!("banner.site_off") } else { t!("banner.site_unsupported") });
                            if !banner_files(&banner_models, None) {
                                code = exit::SCAN;
                            }
                            source = Some(match site.clone() {
                                Some(site) => Source::Site { site, models: banner_models.clone(), theme: banner_theme },
                                None => Source::NotPublic,
                            });
                        }
                        Err(e) => {
                            eprintln!("molosk: {}: {}", t!("label.error"), t!("banner.site_failed", err = e));
                            code = exit::UPLOAD;
                        }
                    }
                } else if args.banner_local {
                    source = Some(Source::Local);
                } else {
                    // no banner asked for: the choice made before stays, and a report published or closed since then is noted
                    let before = readme::remembered(&args.path);
                    source = match (&site, before) {
                        (_, Some(Source::Local)) => None,
                        (Some(site), Some(Source::Site { models, theme, .. })) => Some(Source::Site { site: site.clone(), models, theme }),
                        (Some(site), _) => Some(Source::Site { site: site.clone(), models: Vec::new(), theme: banner_theme }),
                        (None, Some(Source::Site { .. })) => Some(Source::NotPublic),
                        (None, _) => None,
                    };
                }
                if let Some(s) = &site {
                    eprintln!("molosk: {}", t!("upload.public", url = s.url));
                }
                if matches!(&source, Some(Source::Site { .. })) && on_site {
                    eprintln!("molosk: {}", t!("banner.site"));
                }
                if let Some(source) = source.filter(|_| args.path.is_dir()) {
                    if let Err(e) = readme::remember(&args.path, &source) {
                        warn(&e);
                    }
                }
                // the scan is only complete when the platform has assessed the libraries: that is the default
                if !args.no_wait {
                    match wait::for_analysis(&server, &token, &r.id, wait_limit) {
                        Ok(wait::Outcome::Done(summary)) => eprintln!("molosk: {summary}"),
                        Ok(wait::Outcome::Unsupported) => warn(t!("wait.unsupported")),
                        Err(e) => {
                            eprintln!("molosk: {}: {e}", t!("label.error"));
                            code = exit::UPLOAD;
                        }
                    }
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
