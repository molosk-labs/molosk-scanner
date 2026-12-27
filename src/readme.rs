//! Molosk block in the README: the banners between two markers.
//!
//! `molosk readme` creates the block the first time and, after that, replaces only
//! what is between `<!-- molosk:start -->` and `<!-- molosk:end -->`. The rest of
//! the file is left untouched, and running it again with no change rewrites nothing.

use std::path::{Component, Path};

use crate::banner::{self, Model, MODELS};
use crate::i18n::t;
use crate::util::html_escape as esc;

pub const START: &str = "<!-- molosk:start -->";
pub const END: &str = "<!-- molosk:end -->";
/// Where the address of the project's public report is kept between `molosk scan --upload` and `molosk readme`,
/// relative to the project folder. It holds only that address, which is public by definition.
pub const PUBLIC_LINK_FILE: &str = ".molosk/public-report.json";

/// Models that have a file in the folder, in canonical order, and whether the light and dark versions exist.
pub fn detect(dir: &Path) -> Vec<(Model, bool, bool)> {
    MODELS
        .iter()
        .map(|&m| (m, dir.join(banner::file_name(m, false)).is_file(), dir.join(banner::file_name(m, true)).is_file()))
        .filter(|(_, dark, light)| *dark || *light)
        .collect()
}

/// Path of the banner folder as seen from the README's folder, with `/`.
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

/// The whole block, markers included. No trailing line break.
pub fn block(base: &str, found: &[(Model, bool, bool)], link: Option<&str>) -> String {
    let mut lines = vec![START.to_string(), format!("<!-- {} -->", t!("readme.note"))];
    for row in 0..3u8 {
        let models: Vec<&(Model, bool, bool)> = found.iter().filter(|(m, _, _)| m.row() == row).collect();
        if models.is_empty() {
            continue;
        }
        match row {
            // wide models: one per line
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

/// Puts the block into the README text. With the markers, replaces what is between
/// them; without them, creates the block right after the title (or at the top). Line
/// breaks follow the file's.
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
                return Ok(format!("{bom}# {}{eol}{eol}{block}{eol}", crate::util::md_text(project)));
            }
            // after the level 1 title, when the file starts with it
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

/// Only http(s) addresses can be the click target of the banners.
pub fn is_link(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://")) && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Accepts only http(s) addresses as the click target of the banners.
pub fn check_link(url: &str) -> Result<(), String> {
    if is_link(url) {
        Ok(())
    } else {
        Err(t!("readme.err.link", value = url))
    }
}

/// Keeps (or forgets, with `None`) the address of the project's public report after an upload.
/// Nothing is written when the file already says the same; forgetting a file that does not exist is not an error.
pub fn remember_public_link(root: &Path, url: Option<&str>) -> Result<(), String> {
    let file = root.join(PUBLIC_LINK_FILE);
    let failed = |e: std::io::Error| t!("err.write", path = file.display(), err = e);
    match url.filter(|u| is_link(u)) {
        Some(url) => {
            let text = format!("{}\n", serde_json::json!({ "url": url }));
            // never through a symbolic link, never outside the project (see `util::guard_write`)
            crate::util::guard_write(root, &file)?;
            if std::fs::read_to_string(&file).is_ok_and(|current| current == text) {
                return Ok(());
            }
            if let Some(dir) = file.parent() {
                crate::util::guard_write(root, dir)?;
                std::fs::create_dir_all(dir).map_err(failed)?;
            }
            std::fs::write(&file, text).map_err(failed)
        }
        None => {
            if std::fs::symlink_metadata(&file).is_err() {
                return Ok(());
            }
            crate::util::guard_write(root, &file)?;
            match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(failed(e)),
                _ => Ok(()),
            }
        }
    }
}

/// The address kept by `remember_public_link`, if there is one and it is still a valid link.
pub fn public_link(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join(PUBLIC_LINK_FILE)).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value.get("url")?.as_str().filter(|u| is_link(u)).map(str::to_string)
}
