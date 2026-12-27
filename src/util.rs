//! Small utilities: UTC date, git repository data and escaping.

use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::i18n::t;

/// A name that goes into generated files (README, Markdown summary, SVG, reports):
/// a single line, with no control characters or invisible direction marks.
/// Whatever is removed from the middle becomes one space.
pub fn clean_name(name: &str) -> String {
    let invisible = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
    let spaced: String = name.chars().map(|c| if invisible(c) { ' ' } else { c }).collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A name as plain text inside Markdown: it cannot open a tag, a link, an image or code.
pub fn md_text(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in clean_name(name).chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '[' | ']' | '`' | '\\' | '|' | '!' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Checks a file or folder the scanner is about to write (or remove).
///
/// The project folder may be somebody else's repository, and a repository can
/// carry symbolic links. So whatever lands inside the project is never written
/// through a link, nor to a place that really is outside the project:
///
/// - the target itself must not be a symbolic link;
/// - the real location of the target (links in the way resolved) must be inside `root`.
///
/// A path that does not go through the project at all is the explicit choice of
/// whoever ran the command (`--summary "$RUNNER_TEMP/x.md"`, `-o /dev/stdout`,
/// `--banner-dir ../site/img`) and is written as given.
pub fn guard_write(root: &Path, target: &Path) -> Result<(), String> {
    let outside = || t!("write.err.outside", path = target.display(), root = root.display());
    let Ok(root_real) = std::fs::canonicalize(root) else {
        return Ok(());
    };
    let abs: PathBuf = if target.is_absolute() { target.to_path_buf() } else { std::env::current_dir().map_err(|e| e.to_string())?.join(target) };
    // does the path go through the project? (each existing ancestor, resolved by the system)
    let through_project = abs.ancestors().skip(1).any(|a| std::fs::canonicalize(a).is_ok_and(|real| real.starts_with(&root_real)));
    if !through_project {
        return Ok(());
    }
    if std::fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(t!("write.err.symlink", path = target.display()));
    }
    // nearest ancestor that exists: where the target will really be created
    let mut missing: Vec<Component> = abs.file_name().map(|n| vec![Component::Normal(n)]).unwrap_or_default();
    let mut dir = abs.parent();
    while let Some(d) = dir {
        if let Ok(real) = std::fs::canonicalize(d) {
            // `..` across something that does not exist yet has no single meaning: refused
            if !real.starts_with(&root_real) || missing.iter().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
                return Err(outside());
            }
            return Ok(());
        }
        if let Some(c) = d.components().next_back() {
            missing.push(c);
        }
        dir = d.parent();
    }
    Err(outside())
}

/// `std::fs::write` after `guard_write`. Returns the error message.
pub fn write_guarded(root: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    guard_write(root, target)?;
    std::fs::write(target, bytes).map_err(|e| t!("err.write", path = target.display(), err = e))
}

/// Current date and time in UTC, in ISO 8601 format (`2026-01-31T12:34:56Z`).
pub fn iso_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    iso_from_unix(secs)
}

pub fn iso_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // "civil from days" algorithm (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[derive(Debug, Default, Clone)]
pub struct GitInfo {
    pub repo_url: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
}

/// Strips user and password from a repository address (`https://user:token@host/...`).
pub fn strip_credentials(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if let Some((_, host)) = authority.rsplit_once('@') {
            // ssh://git@host is just the protocol user, no secret
            if scheme == "ssh" && !authority.contains(':') {
                return url.to_string();
            }
            return format!("{scheme}://{host}{path}");
        }
    }
    url.to_string()
}

/// Reads branch, commit and the `origin` address straight from the `.git` folder, without running git.
pub fn git_info(root: &Path) -> GitInfo {
    let mut info = GitInfo::default();
    let mut dir = root.to_path_buf();
    let git = loop {
        let g = dir.join(".git");
        if g.is_dir() {
            break g;
        }
        if !dir.pop() {
            return info;
        }
    };
    if let Ok(head) = std::fs::read_to_string(git.join("HEAD")) {
        let head = head.trim();
        if let Some(reference) = head.strip_prefix("ref: ") {
            info.branch = reference.strip_prefix("refs/heads/").map(str::to_string);
            if let Ok(sha) = std::fs::read_to_string(git.join(reference)) {
                info.commit = Some(sha.trim().to_string());
            } else if let Ok(packed) = std::fs::read_to_string(git.join("packed-refs")) {
                info.commit = packed.lines().find_map(|l| l.strip_suffix(reference).map(|sha| sha.trim().to_string()));
            }
        } else if head.len() >= 40 {
            info.commit = Some(head.to_string());
        }
    }
    info.commit = info.commit.filter(|c| c.len() >= 40 && c.chars().all(|ch| ch.is_ascii_hexdigit()));
    if let Ok(cfg) = std::fs::read_to_string(git.join("config")) {
        let mut in_origin = false;
        for line in cfg.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_origin = t.replace(' ', "") == "[remote\"origin\"]";
            } else if in_origin {
                if let Some((k, v)) = t.split_once('=') {
                    if k.trim() == "url" {
                        info.repo_url = Some(strip_credentials(v.trim()));
                    }
                }
            }
        }
    }
    info
}

/// Columns taken by a character on a terminal: the East Asian wide ones take two.
pub fn char_width(c: char) -> usize {
    match c as u32 {
        0x1100..=0x115f | 0x2e80..=0x303e | 0x3041..=0xa4cf | 0xac00..=0xd7a3 | 0xf900..=0xfaff | 0xfe30..=0xfe6f | 0xff00..=0xff60 | 0xffe0..=0xffe6 | 0x20000..=0x3fffd => 2,
        _ => 1,
    }
}

/// Columns taken by a text on a terminal.
pub fn display_width(s: &str) -> usize {
    s.chars().map(char_width).sum()
}

/// Fills the text with spaces up to `width` columns. `{:<10}` counts characters and would
/// misalign the columns in Chinese.
pub fn pad(s: &str, width: usize) -> String {
    format!("{s}{}", " ".repeat(width.saturating_sub(display_width(s))))
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Compares versions leniently: numeric parts as numbers, the rest as text.
pub fn cmp_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let split = |s: &str| -> (Vec<String>, Option<String>) {
        let s = s.trim().trim_start_matches(['v', 'V', '=']);
        let s = s.split('+').next().unwrap_or("");
        let (main, pre) = match s.split_once('-') {
            Some((m, p)) => (m, Some(p.to_string())),
            None => (s, None),
        };
        (main.split('.').map(str::to_string).collect(), pre)
    };
    let part = |x: &str, y: &str| match (x.parse::<u64>(), y.parse::<u64>()) {
        (Ok(p), Ok(q)) => p.cmp(&q),
        _ => x.cmp(y),
    };
    let (ma, pa) = split(a);
    let (mb, pb) = split(b);
    for i in 0..ma.len().max(mb.len()) {
        let x = ma.get(i).map(String::as_str).unwrap_or("0");
        let y = mb.get(i).map(String::as_str).unwrap_or("0");
        let o = part(x, y);
        if o != Ordering::Equal {
            return o;
        }
    }
    match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater, // 1.0.0 > 1.0.0-rc1
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => {
            let (xs, ys): (Vec<&str>, Vec<&str>) = (x.split('.').collect(), y.split('.').collect());
            for i in 0..xs.len().max(ys.len()) {
                match (xs.get(i), ys.get(i)) {
                    (Some(p), Some(q)) => {
                        let o = part(p, q);
                        if o != Ordering::Equal {
                            return o;
                        }
                    }
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (None, None) => {}
                }
            }
            Ordering::Equal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn width_on_the_terminal() {
        assert_eq!(display_width("Größe"), 5);
        assert_eq!(display_width("安全 A"), 6);
        assert_eq!(pad("ab", 4), "ab  ");
        assert_eq!(pad("严重", 6), "严重  ");
        assert_eq!(pad("longer", 3), "longer");
    }
    use std::cmp::Ordering::*;

    #[test]
    fn iso_dates() {
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_from_unix(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso_from_unix(1_766_793_600 + 3_723), "2025-12-27T01:02:03Z");
    }

    #[test]
    fn credentials_are_removed_from_urls() {
        assert_eq!(strip_credentials("https://user:ghp_abc@github.com/a/b.git"), "https://github.com/a/b.git");
        assert_eq!(strip_credentials("https://github.com/a/b.git"), "https://github.com/a/b.git");
        assert_eq!(strip_credentials("git@github.com:a/b.git"), "git@github.com:a/b.git");
        assert_eq!(strip_credentials("ssh://git@host/a/b"), "ssh://git@host/a/b");
    }

    #[test]
    fn names_are_single_line_plain_text() {
        assert_eq!(clean_name("  my\r\n# injected\tname\u{0} "), "my # injected name");
        assert_eq!(clean_name("a\u{202e}b\u{2028}c"), "a b c");
        assert_eq!(clean_name("ação-项目"), "ação-项目");
        assert_eq!(md_text("x](http://evil) <img src=x> `c` ![a]"), "x\\](http://evil) &lt;img src=x&gt; \\`c\\` \\!\\[a\\]");
        assert_eq!(md_text("my_project-1.0"), "my_project-1.0");
    }

    #[test]
    fn writes_outside_the_project_by_explicit_path_are_allowed() {
        let base = std::env::temp_dir().join(format!("molosk-guard-{}", std::process::id()));
        let project = base.join("project");
        std::fs::create_dir_all(project.join("sub")).unwrap();
        // inside the project, new file and new folders
        assert!(guard_write(&project, &project.join("README.md")).is_ok());
        assert!(guard_write(&project, &project.join(".molosk").join("banners").join("x.svg")).is_ok());
        // explicit path that does not go through the project
        assert!(guard_write(&project, &base.join("summary.md")).is_ok());
        // `..` from inside the project over folders that do not exist
        assert!(guard_write(&project, &project.join("new").join("..").join("..").join("x.md")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn writes_through_links_are_refused() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("molosk-guard-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let project = base.join("project");
        let outside = base.join("outside");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("victim.txt"), "x").unwrap();
        std::fs::write(project.join("real.md"), "x").unwrap();
        symlink(outside.join("victim.txt"), project.join("README.md")).unwrap();
        symlink(project.join("real.md"), project.join("inner-link.md")).unwrap();
        symlink(outside.join("absent.txt"), project.join("dangling.md")).unwrap();
        symlink(&outside, project.join("dir-link")).unwrap();
        // the target is a link: to outside, to inside, or to nothing yet
        assert!(guard_write(&project, &project.join("README.md")).is_err());
        assert!(guard_write(&project, &project.join("inner-link.md")).is_err());
        assert!(guard_write(&project, &project.join("dangling.md")).is_err());
        // a folder in the way is a link to outside
        assert!(guard_write(&project, &project.join("dir-link")).is_err());
        assert!(guard_write(&project, &project.join("dir-link").join("x.svg")).is_err());
        assert!(guard_write(&project, &project.join("dir-link").join("new").join("x.svg")).is_err());
        assert!(guard_write(&project, &project.join("dir-link").join("..").join("x.md")).is_err());
        // the regular file is fine
        assert!(guard_write(&project, &project.join("real.md")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn version_ordering() {
        assert_eq!(cmp_versions("1.2.10", "1.2.9"), Greater);
        assert_eq!(cmp_versions("1.0", "1.0.0"), Equal);
        assert_eq!(cmp_versions("2.0.0-rc1", "2.0.0"), Less);
        assert_eq!(cmp_versions("v1.4.0", "1.5.0"), Less);
        assert_eq!(cmp_versions("4.17.21", "4.17.21"), Equal);
    }
}
