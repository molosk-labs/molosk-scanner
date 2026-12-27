//! Percorre a pasta do projeto respeitando o .gitignore e as pastas que nunca
//! entram na análise (dependências baixadas, saídas de build, ambientes virtuais).

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use ignore::overrides::OverrideBuilder;
use ignore::WalkBuilder;

use crate::analyze;
use crate::engine::Binary;
use crate::manifest;

/// Pastas sempre ignoradas, em qualquer nível.
pub const SKIP_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "target", "vendor", "dist", "build", "out",
    ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".idea", ".vs", ".next", ".nuxt",
    ".angular", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", "coverage", ".nyc_output", ".terraform", "site-packages", "packages",
];

/// Arquivos de manifesto e de trava maiores que isto não são lidos.
const MAX_MANIFEST: u64 = 32 * 1024 * 1024;

pub struct Tree {
    pub root: PathBuf,
    /// Arquivos de código (caminho relativo com "/").
    pub sources: Vec<String>,
    pub manifests: Vec<String>,
    pub binaries: Vec<Binary>,
    pub all_paths: HashSet<String>,
    pub files_seen: u64,
    pub skipped: u64,
}

fn has_dotnet_project(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().to_lowercase();
                n.ends_with(".csproj") || n.ends_with(".fsproj") || n.ends_with(".vbproj") || n.ends_with(".sln")
            })
        })
        .unwrap_or(false)
}

fn skip_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else { return false };
    if SKIP_DIRS.contains(&name.as_str()) {
        // "packages" só é pasta de dependências baixadas no .NET antigo (ao lado de um .sln)
        if name == "packages" {
            return path.parent().is_some_and(has_dotnet_project);
        }
        return true;
    }
    // bin/ e obj/ são saídas de build quando há um projeto .NET ao lado
    if name.eq_ignore_ascii_case("bin") || name.eq_ignore_ascii_case("obj") {
        return path.parent().is_some_and(has_dotnet_project);
    }
    false
}

pub fn walk(root: &Path, excludes: &[String]) -> Result<Tree, String> {
    let root = root.canonicalize().map_err(|e| format!("pasta não encontrada: {} ({e})", root.display()))?;
    if !root.is_dir() {
        return Err(format!("{} não é uma pasta", root.display()));
    }
    let mut ov = OverrideBuilder::new(&root);
    for g in excludes {
        let g = g.trim();
        if g.is_empty() {
            continue;
        }
        ov.add(&format!("!{g}")).map_err(|e| format!("padrão de exclusão inválido \"{g}\": {e}"))?;
    }
    let overrides = ov.build().map_err(|e| format!("padrões de exclusão inválidos: {e}"))?;

    let mut tree = Tree {
        root: root.clone(),
        sources: Vec::new(),
        manifests: Vec::new(),
        binaries: Vec::new(),
        all_paths: HashSet::new(),
        files_seen: 0,
        skipped: 0,
    };
    let walker = WalkBuilder::new(&root)
        .hidden(false)
        .require_git(false)
        .follow_links(false)
        .overrides(overrides)
        .filter_entry(|e| !(e.file_type().is_some_and(|t| t.is_dir()) && e.depth() > 0 && skip_dir(e.path())))
        .sort_by_file_path(|a, b| a.cmp(b))
        .build();
    for entry in walker {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&root) else { continue };
        let rel = rel.to_string_lossy().replace('\\', "/");
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        tree.files_seen += 1;
        tree.all_paths.insert(rel.clone());

        let ext = analyze::ext_of(&rel);
        let by_name = analyze::is_binary_name(&rel);
        let is_src = analyze::is_source(&rel);
        // assinatura de executável: lê só os 4 primeiros bytes
        let magic = !by_name && !is_src && size >= 4 && {
            let mut head = [0u8; 4];
            std::fs::File::open(entry.path()).and_then(|mut f| f.read_exact(&mut head)).is_ok() && analyze::is_binary_magic(&head)
        };
        if by_name || magic {
            if ext != "wasm" {
                tree.binaries.push(Binary { file: rel, size });
            }
            continue;
        }
        if manifest::is_manifest(&rel) {
            tree.manifests.push(rel.clone());
        }
        if is_src {
            if size > analyze::MAX_FILE {
                tree.skipped += 1;
            } else {
                tree.sources.push(rel);
            }
        }
    }
    Ok(tree)
}

/// Lê um arquivo de código como texto. `Ok(None)` = não é texto ou é grande demais;
/// `Err` = o sistema não deixou ler (permissão, antivírus, arquivo em uso).
pub fn read_source(root: &Path, rel: &str) -> std::io::Result<Option<String>> {
    let bytes = std::fs::read(root.join(rel))?;
    if bytes.len() as u64 > analyze::MAX_FILE || bytes.iter().take(4096).any(|&b| b == 0) {
        return Ok(None);
    }
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    Ok(Some(match text.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_string(),
        None => text,
    }))
}

/// Lê um manifesto ou arquivo de trava (texto), com limite de tamanho.
pub fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Some(text.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(text))
}
