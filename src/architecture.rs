//! Checks that look at how the files of a project depend on each other: import cycles and
//! the dependencies the project forbids between its layers.
//!
//! An import is tied to a file only when the text says which one it is: a relative path
//! (JavaScript, TypeScript, Python, Dart, PHP, Ruby, C and C++ with quotes) or a qualified name
//! that matches exactly one file of the project (Java, Kotlin, Scala, Groovy, Python). C#, Go,
//! Rust and Swift name namespaces and modules, not files: for them only the layer rule applies,
//! on the name as written.

use std::collections::HashMap;

use crate::manifest::wildcard_match;
use crate::profile::Layer;
use crate::structure::Import;

/// What the analysis of one file left for these checks.
pub struct FileImports {
    pub file: String,
    /// Language code, as the rules use it.
    pub lang: &'static str,
    pub imports: Vec<Import>,
}

/// One file importing another.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    /// Line of the import, starting at 1.
    pub line: u32,
}

/// A group of files that import each other in a circle.
#[derive(Debug, PartialEq)]
pub struct Cycle {
    /// Where it is reported: the first file of the group, by path.
    pub file: usize,
    pub line: u32,
    /// One way around, starting and ending at `file`.
    pub path: Vec<usize>,
    /// Files in the group.
    pub size: usize,
}

/// Limit of cycles reported in one project.
pub const MAX_CYCLES: usize = 25;

const JS_EXT: [&str; 8] = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "vue", "svelte"];

/// Joins a relative path to a folder: `a/b` + `../c` gives `a/c`. `None` when it leaves the project.
fn join(dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for p in rel.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn dir_of(file: &str) -> &str {
    file.rfind('/').map_or("", |i| &file[..i])
}

struct Index<'a> {
    by_path: HashMap<&'a str, usize>,
    /// Files by name without folder, for the qualified names (`com.acme.Foo` to `com/acme/Foo.java`).
    by_name: HashMap<&'a str, Vec<usize>>,
    files: &'a [FileImports],
}

impl<'a> Index<'a> {
    fn new(files: &'a [FileImports]) -> Index<'a> {
        let mut by_path = HashMap::new();
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, f) in files.iter().enumerate() {
            by_path.insert(f.file.as_str(), i);
            by_name.entry(f.file.rsplit('/').next().unwrap_or(&f.file)).or_default().push(i);
        }
        Index { by_path, by_name, files }
    }

    fn get(&self, path: &str) -> Option<usize> {
        self.by_path.get(path).copied()
    }

    /// The only file whose path ends with `suffix` (a whole path, or after a `/`).
    fn ending_with(&self, suffix: &str) -> Option<usize> {
        let name = suffix.rsplit('/').next().unwrap_or(suffix);
        let mut found = None;
        for &i in self.by_name.get(name)? {
            let path = self.files[i].file.as_str();
            if path == suffix || path.strip_suffix(suffix).is_some_and(|head| head.ends_with('/')) {
                if found.is_some() {
                    return None; // more than one: the name does not say which
                }
                found = Some(i);
            }
        }
        found
    }

    fn resolve(&self, from: &FileImports, import: &Import) -> Option<usize> {
        let target = import.target.as_str();
        let dir = dir_of(&from.file);
        match from.lang {
            "js" if import.local => {
                let base = join(dir, target)?;
                if let Some(i) = self.get(&base) {
                    return Some(i);
                }
                // TypeScript imports `./x.js` for what is written in `x.ts`
                let stem = [".js", ".mjs", ".cjs", ".jsx"].iter().find_map(|e| base.strip_suffix(e)).unwrap_or(&base);
                JS_EXT
                    .iter()
                    .find_map(|e| self.get(&format!("{stem}.{e}")))
                    .or_else(|| JS_EXT.iter().find_map(|e| self.get(&format!("{base}/index.{e}"))))
                    .or_else(|| self.get(&format!("{base}.d.ts")))
            }
            "py" => {
                let dots = target.chars().take_while(|c| *c == '.').count();
                let module = target[dots..].replace('.', "/");
                if module.is_empty() {
                    return None; // `from . import x`: the name comes after
                }
                if dots > 0 {
                    let up = "../".repeat(dots - 1);
                    let base = join(dir, &format!("{up}{module}"))?;
                    return self.get(&format!("{base}.py")).or_else(|| self.get(&format!("{base}/__init__.py")));
                }
                // an absolute import with a package says where the file is; a bare name does not
                if !module.contains('/') {
                    return None;
                }
                self.ending_with(&format!("{module}.py")).or_else(|| self.ending_with(&format!("{module}/__init__.py")))
            }
            "java" | "kt" | "scala" | "groovy" => {
                let name = target.trim_end_matches('.');
                if !name.contains('.') || target.ends_with('.') {
                    return None; // `import com.acme.*`
                }
                let path = name.replace('.', "/");
                let find = |p: &str| ["java", "kt", "scala", "groovy"].iter().find_map(|e| self.ending_with(&format!("{p}.{e}")));
                // a static import names a member: the class is one step up
                find(&path).or_else(|| path.rfind('/').and_then(|i| find(&path[..i])))
            }
            "c" | "cpp" | "objc" if import.local => join(dir, target).and_then(|p| self.get(&p)).or_else(|| self.ending_with(target.trim_start_matches("./"))),
            "dart" if import.local => join(dir, target).and_then(|p| self.get(&p)),
            "php" if import.local => join(dir, target.trim_start_matches('/')).and_then(|p| self.get(&p)),
            "rb" if import.local => {
                let base = join(dir, target)?;
                self.get(&format!("{base}.rb")).or_else(|| self.get(&base))
            }
            _ => None,
        }
    }
}

/// The imports that lead to another file of the project. An import of types only (`import type`
/// in TypeScript) is left out: it does not exist when the program runs.
pub fn edges(files: &[FileImports]) -> Vec<Edge> {
    let index = Index::new(files);
    let mut out = Vec::new();
    for (from, f) in files.iter().enumerate() {
        for import in f.imports.iter().filter(|i| !i.type_only) {
            if let Some(to) = index.resolve(f, import).filter(|to| *to != from) {
                if !out.iter().rev().take_while(|e: &&Edge| e.from == from).any(|e| e.to == to) {
                    out.push(Edge { from, to, line: import.line });
                }
            }
        }
    }
    out
}

/// The groups of files that import each other in a circle, one entry per group.
pub fn cycles(files: &[FileImports], edges: &[Edge]) -> Vec<Cycle> {
    let n = files.len();
    let mut next: Vec<Vec<(usize, u32)>> = vec![Vec::new(); n];
    for e in edges {
        next[e.from].push((e.to, e.line));
    }
    // Tarjan, without recursion: a project may have a very long chain of imports
    const NONE: usize = usize::MAX;
    let mut order = vec![NONE; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut group = vec![NONE; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut counter = 0;
    for start in 0..n {
        if order[start] != NONE {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some(&(v, i)) = work.last() {
            if i == 0 {
                order[v] = counter;
                low[v] = counter;
                counter += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if let Some(&(w, _)) = next[v].get(i) {
                if let Some(top) = work.last_mut() {
                    top.1 += 1;
                }
                if order[w] == NONE {
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(order[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[v]);
            }
            if low[v] == order[v] {
                let mut members = Vec::new();
                while let Some(w) = stack.pop() {
                    on_stack[w] = false;
                    members.push(w);
                    if w == v {
                        break;
                    }
                }
                if members.len() > 1 {
                    for &w in &members {
                        group[w] = groups.len();
                    }
                    groups.push(members);
                }
            }
        }
    }

    let mut out = Vec::new();
    for (g, members) in groups.iter().enumerate() {
        let Some(&first) = members.iter().min_by(|a, b| files[**a].file.cmp(&files[**b].file)) else { continue };
        // the shortest way around, from the first file back to it, inside the group
        let mut came_from: HashMap<usize, usize> = HashMap::new();
        let mut queue = std::collections::VecDeque::from([first]);
        let mut last = None;
        'search: while let Some(v) = queue.pop_front() {
            for &(w, _) in &next[v] {
                if group[w] != g {
                    continue;
                }
                if w == first {
                    last = Some(v);
                    break 'search;
                }
                if let std::collections::hash_map::Entry::Vacant(slot) = came_from.entry(w) {
                    slot.insert(v);
                    queue.push_back(w);
                }
            }
        }
        let Some(mut v) = last else { continue };
        let mut path = vec![first];
        while v != first {
            path.push(v);
            v = came_from[&v];
        }
        path.push(first);
        path.reverse();
        let line = next[first].iter().find(|(w, _)| path.get(1) == Some(w)).map_or(1, |(_, line)| *line);
        out.push(Cycle { file: first, line, path, size: members.len() });
    }
    out.sort_by(|a, b| files[a.file].file.cmp(&files[b.file].file));
    out.truncate(MAX_CYCLES);
    out
}

/// An import the project forbids (`[[architecture.forbid]]`).
#[derive(Debug, PartialEq)]
pub struct Violation {
    pub file: usize,
    pub line: u32,
    /// Index of the entry of `molosk.toml` it breaks.
    pub layer: usize,
    /// What was imported: the file of the project, or the name as written.
    pub target: String,
}

/// The imports that cross a line the project drew. `to` is tried as a path pattern on the file
/// the import leads to and as a name with `*` on the text of the import, so that it also works
/// where imports name namespaces and packages (C#, Go, Rust, Java).
pub fn forbidden(files: &[FileImports], layers: &[Layer]) -> Vec<Violation> {
    let mut out = Vec::new();
    if layers.is_empty() {
        return out;
    }
    let index = Index::new(files);
    for (fi, f) in files.iter().enumerate() {
        let applies: Vec<usize> = layers.iter().enumerate().filter(|(_, l)| l.from.matches(&f.file)).map(|(i, _)| i).collect();
        if applies.is_empty() {
            continue;
        }
        for import in &f.imports {
            let resolved = index.resolve(f, import).filter(|to| *to != fi).map(|to| files[to].file.as_str());
            for &layer in &applies {
                let l = &layers[layer];
                let by_path = resolved.filter(|path| l.to.matches(path));
                let by_name = l.to_names.iter().any(|pattern| wildcard_match(pattern, &import.target));
                if by_path.is_some() || by_name {
                    out.push(Violation { file: fi, line: import.line, layer, target: by_path.unwrap_or(&import.target).to_string() });
                    break;
                }
            }
        }
    }
    out
}

/// How a cycle is shown: `a.ts → b.ts → a.ts`, by file name, with the folder when two share a name.
pub fn describe(files: &[FileImports], cycle: &Cycle) -> String {
    let name = |i: usize| files[i].file.rsplit('/').next().unwrap_or(&files[i].file);
    let label = |i: usize| -> &str {
        let unique = cycle.path.iter().filter(|j| name(**j) == name(i)).all(|j| *j == i);
        if unique {
            name(i)
        } else {
            &files[i].file
        }
    };
    const SHOWN: usize = 6;
    let mut parts: Vec<&str> = cycle.path.iter().take(SHOWN).map(|i| label(*i)).collect();
    if cycle.path.len() > SHOWN {
        parts.push("…");
        parts.push(label(cycle.file));
    }
    parts.join(" → ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, lang: &'static str, imports: &[(&str, bool)]) -> FileImports {
        FileImports {
            file: path.into(),
            lang,
            imports: imports.iter().enumerate().map(|(i, (target, local))| Import { line: i as u32 + 1, target: target.to_string(), local: *local, type_only: false }).collect(),
        }
    }

    fn pairs(files: &[FileImports]) -> Vec<(String, String)> {
        edges(files).iter().map(|e| (files[e.from].file.clone(), files[e.to].file.clone())).collect()
    }

    #[test]
    fn relative_paths_and_qualified_names_lead_to_files() {
        let files = [
            file("src/app/a.ts", "js", &[("./b", true), ("../util/index.js", true), ("rxjs", false), ("./missing", true), ("./c.js", true), ("./a", true)]),
            file("src/app/b.ts", "js", &[]),
            file("src/app/c.tsx", "js", &[]),
            file("src/util/index.ts", "js", &[("../../../outside", true)]),
            file("pkg/api/views.py", "py", &[(".models", true), ("..core.db", true), ("pkg.core.db", false), ("os", false), (".", true)]),
            file("pkg/api/models.py", "py", &[]),
            file("pkg/core/db/__init__.py", "py", &[]),
            file("src/main/java/com/acme/App.java", "java", &[("com.acme.svc.Orders", false), ("com.acme.svc.Orders.find", false), ("java.util.List", false), ("com.acme.svc.", false)]),
            file("src/main/java/com/acme/svc/Orders.kt", "kt", &[]),
            file("lib/main.c", "c", &[("util.h", true), ("stdio.h", false)]),
            file("lib/util.h", "c", &[]),
            file("app/boot.rb", "rb", &[("lib/tools", true)]),
            file("app/lib/tools.rb", "rb", &[]),
        ];
        let got = pairs(&files);
        let want = [
            ("src/app/a.ts", "src/app/b.ts"),
            ("src/app/a.ts", "src/util/index.ts"),
            ("src/app/a.ts", "src/app/c.tsx"),
            ("pkg/api/views.py", "pkg/api/models.py"),
            ("pkg/api/views.py", "pkg/core/db/__init__.py"),
            ("src/main/java/com/acme/App.java", "src/main/java/com/acme/svc/Orders.kt"),
            ("lib/main.c", "lib/util.h"),
            ("app/boot.rb", "app/lib/tools.rb"),
        ];
        assert_eq!(got, want.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>());
    }

    #[test]
    fn a_name_that_fits_two_files_leads_nowhere() {
        let files = [file("a/Main.java", "java", &[("com.acme.Util", false)]), file("x/com/acme/Util.java", "java", &[]), file("y/com/acme/Util.java", "java", &[])];
        assert!(edges(&files).is_empty());
        // and a type-only import is not a dependency of the running program
        let mut ts = [file("a.ts", "js", &[("./b", true)]), file("b.ts", "js", &[("./a", true)])];
        ts[1].imports[0].type_only = true;
        assert_eq!(pairs(&ts), [("a.ts".to_string(), "b.ts".to_string())]);
        assert!(cycles(&ts, &edges(&ts)).is_empty());
    }

    #[test]
    fn circles_are_found_once_each() {
        let files = [
            file("src/a.ts", "js", &[("./b", true), ("./lone", true)]),
            file("src/b.ts", "js", &[("./c", true)]),
            file("src/c.ts", "js", &[("./a", true), ("./b", true)]),
            file("src/lone.ts", "js", &[]),
            file("src/x/index.ts", "js", &[("../y/index", true)]),
            file("src/y/index.ts", "js", &[("../x", true)]),
            file("src/self.ts", "js", &[("./self", true)]),
        ];
        let e = edges(&files);
        let found = cycles(&files, &e);
        assert_eq!(found.len(), 2);
        assert_eq!((files[found[0].file].file.as_str(), found[0].line, found[0].size), ("src/a.ts", 1, 3));
        assert_eq!(describe(&files, &found[0]), "a.ts → b.ts → c.ts → a.ts");
        // two files called index.ts: the folder tells them apart
        assert_eq!(describe(&files, &found[1]), "src/x/index.ts → src/y/index.ts → src/x/index.ts");
        assert_eq!(found[1].size, 2);
    }

    #[test]
    fn forbidden_dependencies_by_path_and_by_name() {
        use crate::profile::Globs;
        let layer = |from: &[&str], to: &[&str]| Layer {
            from: Globs::new(&from.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap().unwrap(),
            to: Globs::new(&to.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap().unwrap(),
            to_names: to.iter().map(|s| s.to_string()).collect(),
            reason: None,
        };
        let files = [
            file("src/domain/order.ts", "js", &[("../infra/db", true), ("./money", true), ("express", false), ("lodash", false)]),
            file("src/domain/money.ts", "js", &[]),
            file("src/infra/db.ts", "js", &[("../domain/order", true)]),
            file("src/Domain/Order.cs", "cs", &[("Acme.Infrastructure.Sql", false), ("System.Linq", false)]),
        ];
        let layers = [layer(&["src/domain/**", "src/Domain/**"], &["src/infra/**", "express", "Acme.Infrastructure*"])];
        let found = forbidden(&files, &layers);
        let shown: Vec<(&str, u32, &str)> = found.iter().map(|v| (files[v.file].file.as_str(), v.line, v.target.as_str())).collect();
        assert_eq!(shown, [("src/domain/order.ts", 1, "src/infra/db.ts"), ("src/domain/order.ts", 3, "express"), ("src/Domain/Order.cs", 1, "Acme.Infrastructure.Sql")]);
        // the other direction is allowed, and with no entry nothing is looked at
        assert!(forbidden(&files, &[]).is_empty());
        assert!(forbidden(&files, &[layer(&["src/infra/**"], &["src/web/**"])]).is_empty());
    }

    #[test]
    fn a_long_chain_does_not_overflow_the_stack() {
        let n = 20_000;
        let mut files: Vec<FileImports> = (0..n).map(|i| file(&format!("m{i}.ts"), "js", &[(&format!("./m{}", (i + 1) % n), true)])).collect();
        let found = cycles(&files, &edges(&files));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].size, n);
        assert!(describe(&files, &found[0]).ends_with("… → m0.ts"));
        // without the last link there is no circle
        files[n - 1].imports.clear();
        assert!(cycles(&files, &edges(&files)).is_empty());
    }
}
