//! Bloco do Molosk no README: os banners entre dois marcadores.
//!
//! `molosk readme` cria o bloco na primeira vez e, nas seguintes, troca só o
//! que está entre `<!-- molosk:start -->` e `<!-- molosk:end -->`. O resto do
//! arquivo não é tocado, e rodar de novo sem mudança não regrava nada.

use std::path::{Component, Path};

use crate::banner::{self, Model, MODELS};
use crate::i18n::t;
use crate::util::html_escape as esc;

pub const START: &str = "<!-- molosk:start -->";
pub const END: &str = "<!-- molosk:end -->";

/// Modelos que têm arquivo na pasta, na ordem canônica, e se há a versão clara e a escura.
pub fn detect(dir: &Path) -> Vec<(Model, bool, bool)> {
    MODELS
        .iter()
        .map(|&m| (m, dir.join(banner::file_name(m, false)).is_file(), dir.join(banner::file_name(m, true)).is_file()))
        .filter(|(_, dark, light)| *dark || *light)
        .collect()
}

/// Caminho da pasta dos banners visto da pasta do README, com `/`.
pub fn relative_dir(readme: &Path, dir: &Path) -> Result<String, String> {
    let clean = |p: &Path| -> Vec<String> {
        let mut parts: Vec<String> = Vec::new();
        for c in p.components() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => {
                    if parts.last().is_some_and(|l| l != "..") {
                        parts.pop();
                    } else {
                        parts.push("..".into());
                    }
                }
                other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
            }
        }
        parts
    };
    let base = clean(readme.parent().unwrap_or(Path::new("")));
    let target = clean(dir);
    let common = base.iter().zip(&target).take_while(|(a, b)| a == b).count();
    if base[common..].iter().any(|p| p == "..") || dir.is_absolute() != readme.is_absolute() || (dir.is_absolute() && common == 0) {
        return Err(t!("readme.err.outside", dir = dir.display()));
    }
    let mut parts: Vec<String> = base[common..].iter().map(|_| "..".to_string()).collect();
    parts.extend(target[common..].iter().cloned());
    Ok(if parts.is_empty() { ".".into() } else { parts.join("/") })
}

fn image(base: &str, model: Model, dark: bool, light: bool, link: Option<&str>, width: Option<&str>) -> String {
    let src = |l: bool| esc(&format!("{base}/{}", banner::file_name(model, l)).replace(' ', "%20"));
    let width = width.map(|w| format!(r#" width="{w}""#)).unwrap_or_default();
    let alt = esc(model.alt());
    let img = if dark && light {
        format!(r#"<picture><source media="(prefers-color-scheme: light)" srcset="{}"><img src="{}" alt="{alt}"{width}></picture>"#, src(true), src(false))
    } else {
        format!(r#"<img src="{}" alt="{alt}"{width}>"#, src(light))
    };
    match link {
        Some(url) => format!(r#"<a href="{}">{img}</a>"#, esc(url)),
        None => img,
    }
}

/// O bloco inteiro, dos marcadores para dentro. Sem quebra de linha no fim.
pub fn block(base: &str, found: &[(Model, bool, bool)], link: Option<&str>) -> String {
    let mut lines = vec![START.to_string(), format!("<!-- {} -->", t!("readme.note"))];
    for row in 0..3u8 {
        let models: Vec<&(Model, bool, bool)> = found.iter().filter(|(m, _, _)| m.row() == row).collect();
        if models.is_empty() {
            continue;
        }
        match row {
            // modelos largos: um por linha
            0 => {
                for (m, dark, light) in models {
                    lines.push(format!(r#"<p align="center">{}</p>"#, image(base, *m, *dark, *light, link, None)));
                }
            }
            _ => {
                let width = if row == 2 && models.len() > 1 { Some("49%") } else { None };
                lines.push(r#"<p align="center">"#.to_string());
                for (m, dark, light) in models {
                    lines.push(format!("  {}", image(base, *m, *dark, *light, link, width)));
                }
                lines.push("</p>".to_string());
            }
        }
    }
    lines.push(END.to_string());
    lines.join("\n")
}

/// Põe o bloco no texto do README. Com os marcadores, troca o que está entre
/// eles; sem eles, cria o bloco logo depois do título (ou no começo). As
/// quebras de linha seguem as do arquivo.
pub fn apply(content: &str, block: &str, project: &str) -> Result<String, String> {
    let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let block = block.replace('\n', eol);
    match (content.find(START), content.find(END)) {
        (Some(a), Some(b)) if a < b => {
            if content[a + START.len()..b].contains(START) || content[b + END.len()..].contains(END) {
                return Err(t!("readme.err.markers").to_string());
            }
            Ok(format!("{}{}{}", &content[..a], block, &content[b + END.len()..]))
        }
        (None, None) => {
            let (bom, body) = match content.strip_prefix('\u{feff}') {
                Some(rest) => ("\u{feff}", rest),
                None => ("", content),
            };
            if body.trim().is_empty() {
                return Ok(format!("{bom}# {project}{eol}{eol}{block}{eol}"));
            }
            // depois do título de nível 1, quando o arquivo começa por ele
            let mut offset = 0;
            let mut lines = body.split_inclusive('\n');
            let mut after_title = None;
            for line in lines.by_ref() {
                offset += line.len();
                if line.trim().is_empty() {
                    continue;
                }
                if line.starts_with("# ") {
                    after_title = Some(offset);
                } else if let Some(next) = body[offset..].split_inclusive('\n').next() {
                    let next = next.trim();
                    if next.len() >= 3 && next.chars().all(|c| c == '=') {
                        after_title = Some(offset + body[offset..].split_inclusive('\n').next().map_or(0, str::len));
                    }
                }
                break;
            }
            Ok(match after_title {
                Some(at) => {
                    let head = body[..at].trim_end_matches(['\r', '\n']);
                    let tail = body[at..].trim_start_matches(['\r', '\n']);
                    if tail.is_empty() {
                        format!("{bom}{head}{eol}{eol}{block}{eol}")
                    } else {
                        format!("{bom}{head}{eol}{eol}{block}{eol}{eol}{tail}")
                    }
                }
                None => format!("{bom}{block}{eol}{eol}{body}"),
            })
        }
        _ => Err(t!("readme.err.markers").to_string()),
    }
}

/// Aceita só endereços http(s) como destino do clique nos banners.
pub fn check_link(url: &str) -> Result<(), String> {
    let ok = (url.starts_with("https://") || url.starts_with("http://")) && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(t!("readme.err.link", value = url))
    }
}
