//! Utilidades pequenas: data em UTC, dados do repositório git e escapes.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Data e hora atuais em UTC, no formato ISO 8601 (`2026-01-31T12:34:56Z`).
pub fn iso_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    iso_from_unix(secs)
}

pub fn iso_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // algoritmo "civil from days" (Howard Hinnant)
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

/// Tira usuário e senha de um endereço de repositório (`https://user:token@host/...`).
pub fn strip_credentials(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if let Some((_, host)) = authority.rsplit_once('@') {
            // ssh://git@host é só o usuário do protocolo, sem segredo
            if scheme == "ssh" && !authority.contains(':') {
                return url.to_string();
            }
            return format!("{scheme}://{host}{path}");
        }
    }
    url.to_string()
}

/// Lê branch, commit e endereço do `origin` direto da pasta `.git`, sem executar o git.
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

/// Compara versões de forma tolerante: partes numéricas como número, o resto como texto.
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
    fn version_ordering() {
        assert_eq!(cmp_versions("1.2.10", "1.2.9"), Greater);
        assert_eq!(cmp_versions("1.0", "1.0.0"), Equal);
        assert_eq!(cmp_versions("2.0.0-rc1", "2.0.0"), Less);
        assert_eq!(cmp_versions("v1.4.0", "1.5.0"), Less);
        assert_eq!(cmp_versions("4.17.21", "4.17.21"), Equal);
    }
}
