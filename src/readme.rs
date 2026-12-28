//! Molosk block in the README: the banners between two markers.
//!
//! After `molosk scan --upload` the banners come from the project's public report on the
//! dashboard: each image is served by the site and leads to the report. With `--banner-local`
//! (or with no upload) they are SVG files of the project and nothing is made public.
//!
//! `molosk readme` creates the block the first time and, after that, replaces only
//! what is between `<!-- molosk:start -->` and `<!-- molosk:end -->`. The rest of
//! the file is left untouched, and running it again with no change rewrites nothing.

use std::path::{Component, Path};

use serde_json::{json, Value};

use crate::banner::{self, Model, Theme, MODELS};
use crate::i18n::t;
use crate::util::html_escape as esc;

pub const START: &str = "<!-- molosk:start -->";
pub const END: &str = "<!-- molosk:end -->";
/// Where the last upload leaves, for `molosk readme`, where the banners come from, relative to the project
/// folder. It holds only the addresses of the public report, which are public by definition.
pub const STATE_FILE: &str = ".molosk/public-report.json";
/// Part of the address of every badge served by a dashboard.
const BADGE_PATH: &str = "/api/public/reports/";

/// The project's public report, as the dashboard describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The page the banners lead to.
    pub url: String,
    /// Address of the badge image. Older dashboards do not say it: then only the link is used.
    pub badge: Option<String>,
    /// Models the dashboard draws. The others stay as files of the project.
    pub drawn: Vec<Model>,
}

impl Site {
    pub fn draws(&self, model: Model) -> bool {
        self.badge.is_some() && self.drawn.contains(&model)
    }
}

/// Where the README banners come from, decided by the last upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The public report, with the models and the theme asked for in the scan (empty: not asked).
    Site { site: Site, models: Vec<Model>, theme: Theme },
    /// Files, because `--banner-local` asked for it.
    Local,
    /// Files, because the project has no public report.
    NotPublic,
}

/// One banner of the block: the model and the address of its image in each theme.
pub struct Picture {
    model: Model,
    dark: Option<String>,
    light: Option<String>,
}

impl Picture {
    /// Served by the dashboard: `<badge>?model=vulns`. The dark theme is the default and is not written.
    pub fn from_site(badge: &str, model: Model, theme: Theme) -> Picture {
        let src = |light: bool| format!("{badge}?model={}{}", model.name(), if light { "&theme=light" } else { "" });
        Picture { model, dark: (theme != Theme::Light).then(|| src(false)), light: (theme != Theme::Dark).then(|| src(true)) }
    }

    /// Files of the project. `base` is the banner folder as seen from the README.
    pub fn from_files(base: &str, &(model, dark, light): &(Model, bool, bool)) -> Picture {
        let src = |light: bool| format!("{base}/{}", banner::file_name(model, light)).replace(' ', "%20");
        Picture { model, dark: dark.then(|| src(false)), light: light.then(|| src(true)) }
    }
}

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

fn image(picture: &Picture, link: Option<&str>, width: Option<&str>) -> String {
    let width = width.map(|w| format!(r#" width="{w}""#)).unwrap_or_default();
    let alt = esc(picture.model.alt());
    let img = match (&picture.dark, &picture.light) {
        (Some(dark), Some(light)) => {
            format!(r#"<picture><source media="(prefers-color-scheme: light)" srcset="{}"><img src="{}" alt="{alt}"{width}></picture>"#, esc(light), esc(dark))
        }
        (one, other) => format!(r#"<img src="{}" alt="{alt}"{width}>"#, esc(one.as_deref().or(other.as_deref()).unwrap_or(""))),
    };
    match link {
        Some(url) => format!(r#"<a href="{}">{img}</a>"#, esc(url)),
        None => img,
    }
}

/// The whole block, markers included. No trailing line break.
pub fn block(pictures: &[Picture], link: Option<&str>) -> String {
    let mut lines = vec![START.to_string(), format!("<!-- {} -->", t!("readme.note"))];
    for row in 0..3u8 {
        let row_pictures: Vec<&Picture> = pictures.iter().filter(|p| p.model.row() == row).collect();
        if row_pictures.is_empty() {
            continue;
        }
        match row {
            // wide models: one per line
            0 => {
                for p in row_pictures {
                    lines.push(format!(r#"<p align="center">{}</p>"#, image(p, link, None)));
                }
            }
            _ => {
                let width = if row == 2 && row_pictures.len() > 1 { Some("49%") } else { None };
                lines.push(r#"<p align="center">"#.to_string());
                for p in row_pictures {
                    lines.push(format!("  {}", image(p, link, width)));
                }
                lines.push("</p>".to_string());
            }
        }
    }
    lines.push(END.to_string());
    lines.join("\n")
}

/// The block already in the README shows banners served by a dashboard.
pub fn shows_site(content: &str) -> bool {
    match (content.find(START), content.find(END)) {
        (Some(a), Some(b)) if a < b => content[a..b].contains(BADGE_PATH),
        _ => false,
    }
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

/// Keeps where the banners come from, for the next `molosk readme`.
/// Nothing is written when the file already says the same.
pub fn remember(root: &Path, source: &Source) -> Result<(), String> {
    let names = |models: &[Model]| models.iter().map(|m| m.name()).collect::<Vec<_>>();
    let value = match source {
        Source::Local => json!({ "local": true }),
        Source::NotPublic => json!({ "published": false }),
        Source::Site { site, models, theme } => {
            let mut v = json!({ "url": site.url });
            if let Some(badge) = &site.badge {
                v["badge"] = json!(badge);
                v["drawn"] = json!(names(&site.drawn));
            }
            if !models.is_empty() {
                v["models"] = json!(names(models));
                v["theme"] = json!(theme.name());
            }
            v
        }
    };
    let text = format!("{value}\n");
    let file = root.join(STATE_FILE);
    let failed = |e: std::io::Error| t!("err.write", path = file.display(), err = e);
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

/// What the last upload left. `None`: no upload from this folder, or a file with no valid address.
pub fn remembered(root: &Path) -> Option<Source> {
    let text = std::fs::read_to_string(root.join(STATE_FILE)).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    if v["local"] == true {
        return Some(Source::Local);
    }
    if v["published"] == false {
        return Some(Source::NotPublic);
    }
    let link = |k: &str| v[k].as_str().filter(|u| is_link(u)).map(str::to_string);
    Some(Source::Site {
        site: Site { url: link("url")?, badge: link("badge"), drawn: models_in(&v["drawn"]) },
        models: models_in(&v["models"]),
        theme: v["theme"].as_str().and_then(|t| Theme::parse(t).ok()).unwrap_or(Theme::Dark),
    })
}

/// Models listed in a JSON array, in canonical order. Unknown names are left out.
pub fn models_in(list: &Value) -> Vec<Model> {
    let names: Vec<&str> = list.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    MODELS.iter().copied().filter(|m| names.contains(&m.name())).collect()
}
