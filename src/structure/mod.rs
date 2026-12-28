//! Checks that need the shape of the code: functions, classes, branches and loops.
//!
//! `parse` finds the blocks of a file; each of the other modules looks at them for one
//! family of problems. The rules themselves (id, type, severity) are declared in
//! `rules_extra/structure.rs` and in `rules_extra/quality.rs`.

use crate::analyze::{Ctx, Hit};
use crate::lang::Blocks;

/// An expression compiled once, where it is used: `rx!(r"\bif\b").is_match(line)`.
macro_rules! rx {
    ($pattern:expr) => {{
        static CELL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        CELL.get_or_init(|| $crate::structure::compile($pattern))
    }};
}

mod control;
mod data;
mod parse;
mod resources;
mod size;

pub use parse::Func;
#[allow(unused_imports)]
pub(crate) use parse::{Block, Kind, Tree};

/// Compiles an expression of `rx!`. They are written in this crate: one that does not compile
/// is a mistake in the code, caught by the tests.
pub(crate) fn compile(pattern: &str) -> regex::Regex {
    let clock = crate::analyze::timing::start();
    let re = regex::Regex::new(pattern).expect("valid expression");
    crate::analyze::timing::compiled(clock);
    re
}

/// Something a file imports, as written in the code.
#[derive(Debug, Clone, Default)]
pub struct Import {
    /// Line, starting at 1.
    pub line: u32,
    pub target: String,
    /// Written as a path relative to the file (`./util`, `"util.h"`, `.models`).
    pub local: bool,
    /// Only types come from it (`import type` in TypeScript): nothing is loaded when the program runs.
    pub type_only: bool,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub hits: Vec<Hit>,
    /// Functions found; `None` when the scanner cannot tell the functions of the language apart.
    pub functions: Option<u64>,
    pub imports: Vec<Import>,
}

/// Bigger files are generated or bundled: they are measured as a whole, not block by block.
const MAX_LINES: usize = 30_000;
const MAX_IMPORTS: usize = 400;

pub fn analyze(ctx: &Ctx) -> Outcome {
    let imports = imports(ctx);
    if ctx.lang.blocks == Blocks::None || ctx.code.len() > MAX_LINES {
        return Outcome { imports, ..Default::default() };
    }
    let tree = parse::tree(ctx);
    let mut hits = Vec::new();
    size::check(&tree, &imports, &mut hits);
    control::check(&tree, &mut hits);
    data::check(&tree, &mut hits);
    resources::check(&tree, &mut hits);
    crate::flow::check(&tree, &mut hits);
    Outcome { hits, functions: Some(tree.funcs.len() as u64), imports }
}

fn imports(ctx: &Ctx) -> Vec<Import> {
    let lang = ctx.lang.id;
    let re = match lang {
        "js" => rx!(r#"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"\s]+)['"]"#),
        "py" => rx!(r"^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w.]+))"),
        "cs" => rx!(r"^\s*(?:global\s+)?using\s+(?:static\s+)?(?:\w+\s*=\s*)?([\w.]+)\s*;"),
        "java" | "kt" | "scala" | "groovy" => rx!(r"^\s*import\s+(?:static\s+)?([\w.]+)"),
        "go" => rx!(r#"^\s*(?:import\s+)?(?:[\w.]+\s+)?"([\w./~\-]+)"\s*$"#),
        "php" => rx!(r#"^\s*(?:use\s+(?:function\s+|const\s+)?([\w\\]+)|(?:require|include)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*)?['"]([^'"]+)['"])"#),
        "rb" => rx!(r#"^\s*require(?:_relative)?\s*\(?\s*['"]([^'"]+)['"]"#),
        "rs" => rx!(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([\w:]+)"),
        "c" | "cpp" | "objc" => rx!(r#"^\s*#\s*(?:include|import)\s*[<"]([^>"]+)[>"]"#),
        "swift" => rx!(r"^\s*(?:@\w+\s+)*import\s+(?:(?:class|struct|enum|protocol|func|var|let|typealias)\s+)?([\w.]+)"),
        "dart" => rx!(r#"^\s*(?:import|export|part)\s+['"]([^'"]+)['"]"#),
        "ex" => rx!(r"^\s*(?:alias|import|use|require)\s+([\w.]+)"),
        "lua" => rx!(r#"\brequire\s*\(?\s*['"]([^'"]+)['"]"#),
        "pl" => rx!(r"^\s*(?:use|require)\s+([A-Z][\w:]+)"),
        "r" => rx!(r#"^\s*(?:library|require)\s*\(\s*['"]?([\w.]+)"#),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    // Go lists its imports inside `import ( ... )`
    let mut go_block = false;
    for (i, raw) in ctx.lines.iter().enumerate() {
        if ctx.comment_only.get(i).copied().unwrap_or(false) || raw.len() > 600 {
            continue;
        }
        if lang == "go" {
            let t = raw.trim();
            if t.starts_with("import (") {
                go_block = true;
                continue;
            }
            if go_block && t.starts_with(')') {
                go_block = false;
                continue;
            }
            if !(go_block || t.starts_with("import ")) {
                continue;
            }
        }
        for c in re.captures_iter(raw) {
            let Some(m) = c.get(1).or_else(|| c.get(2)) else { continue };
            let target = m.as_str();
            let local = match lang {
                "js" | "py" => target.starts_with('.'),
                "rb" => raw.contains("require_relative"),
                "c" | "cpp" | "objc" => raw[..m.start()].ends_with('"'),
                "dart" => !target.contains(':'),
                "php" => c.get(2).is_some(),
                "lua" => target.starts_with('.'),
                _ => false,
            };
            let type_only = lang == "js" && rx!(r"^\s*(?:import|export)\s+type\b").is_match(raw);
            out.push(Import { line: i as u32 + 1, target: target.to_string(), local, type_only });
            if out.len() >= MAX_IMPORTS {
                return out;
            }
        }
    }
    out
}

/// For the tests of this module: the blocks of a piece of code.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::lang;
    use crate::profile::Profile;

    pub fn with_tree<R>(file: &str, text: &str, f: impl FnOnce(&Tree) -> R) -> R {
        let lang = lang::detect(file).and_then(|l| lang::refine(l, file, text)).expect("a known language");
        let masked = lang::mask(text, lang);
        let lines: Vec<&str> = text.split('\n').collect();
        let code: Vec<&str> = masked.code.split('\n').collect();
        let profile = Profile::default();
        let ctx = Ctx { file, lang, text, lines: &lines, code: &code, comment_only: &masked.comment_only, is_test: false, profile: &profile };
        let tree = parse::tree(&ctx);
        f(&tree)
    }

    /// (kind, name) of every block, in the order they open.
    pub fn shape(file: &str, text: &str) -> Vec<(Kind, String)> {
        with_tree(file, text, |t| t.blocks.iter().map(|b| (b.kind, if b.name.is_empty() { b.cond.clone() } else { b.name.clone() })).collect())
    }

    /// (name, parameters, first line, last line) of every function; lines start at 1.
    pub fn functions(file: &str, text: &str) -> Vec<(String, Vec<String>, usize, usize)> {
        with_tree(file, text, |t| t.funcs.iter().map(|f| (f.name.clone(), f.params.clone(), f.start + 1, f.end + 1)).collect())
    }
}
