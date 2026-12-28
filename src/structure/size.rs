//! Measurements of functions and classes: length, complexity, nesting, parameters,
//! names, and functions that say the same thing twice.

use std::collections::HashMap;

use crate::analyze::Hit;
use crate::i18n::t;

use super::{Func, Import, Kind, Tree};

/// What makes a function harder to test: each one is one more path through it.
fn decisions(lang: &str, code: &str) -> usize {
    let re = match lang {
        "py" => rx!(r"\b(?:if|elif|for|while|except|and|or|case)\b"),
        "rb" => rx!(r"\b(?:if|elsif|unless|while|until|for|when|rescue|and|or)\b|&&|\|\|"),
        "lua" => rx!(r"\b(?:if|elseif|while|for|repeat|and|or)\b"),
        "ex" => rx!(r"\b(?:if|unless|case|cond|for|rescue|and|or)\b|&&|\|\||->"),
        "rs" => rx!(r"\b(?:if|for|while|loop)\b|&&|\|\||=>"),
        "go" => rx!(r"\b(?:if|for|case)\b|&&|\|\|"),
        "kt" | "scala" => rx!(r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?:"),
        _ => rx!(r"\b(?:if|for|foreach|while|case|catch)\b|&&|\|\||\s\?\s"),
    };
    re.find_iter(code).count()
}

/// Words that start a branch or a loop.
fn control_words(lang: &str) -> &'static regex::Regex {
    match lang {
        "py" => rx!(r"\b(?:if|elif|for|while|except|match)\b"),
        "rb" => rx!(r"\b(?:if|elsif|unless|while|until|for|case|rescue)\b"),
        "lua" => rx!(r"\b(?:if|elseif|while|for|repeat)\b"),
        "ex" => rx!(r"\b(?:if|unless|case|cond|for|rescue)\b"),
        "rs" => rx!(r"\b(?:if|for|while|loop|match)\b"),
        "go" => rx!(r"\b(?:if|for|switch|select)\b"),
        _ => rx!(r"\b(?:if|for|foreach|while|switch|catch|when)\b"),
    }
}

struct Measure {
    lines: usize,
    complexity: usize,
    cognitive: usize,
    nesting: u32,
    /// Line of the first block that is too deep.
    deep_at: usize,
}

fn measure(tree: &Tree, block: usize, nesting_limit: u32) -> Measure {
    let lang = tree.ctx.lang.id;
    let own = tree.own_code(block);
    let mut m = Measure { lines: 0, complexity: 1, cognitive: 0, nesting: 0, deep_at: tree.blocks[block].head };
    // nesting of a block inside the function: how many branches and loops are around it
    let level = |b: usize| -> u32 {
        tree.ancestors(b)
            .take_while(|a| *a != block)
            .filter(|a| matches!(tree.blocks[*a].kind, Kind::If | Kind::ElseIf | Kind::Else | Kind::Loop | Kind::Switch | Kind::Catch | Kind::Lambda))
            .count() as u32
    };
    let words = control_words(lang);
    let ternary = !matches!(lang, "py" | "rs" | "go" | "kt" | "scala" | "lua" | "ex");
    for (i, code) in &own {
        let t = code.trim();
        if t.is_empty() {
            continue;
        }
        m.lines += 1;
        m.complexity += decisions(lang, code);
        // how hard it is to follow: each branch costs 1, plus 1 for each level it is nested in
        let nest = tree.block_at(*i).filter(|b| *b != block).map_or(0, &level);
        let after_brace = t.trim_start_matches('}').trim_start();
        let continues = rx!(r"^(?:else\s+if|elif|elsif|elseif|else|catch|except|rescue|finally|ensure)\b").is_match(after_brace);
        let mut n = words.find_iter(code).count();
        if after_brace.starts_with("else") || after_brace.starts_with("elif") || after_brace.starts_with("elsif") {
            // `else` and `else if` cost 1, whatever the nesting; the line starts inside the block it closes
            m.cognitive += 1;
            n = n.saturating_sub(1);
        }
        let around = if continues || t.starts_with('}') { nest.saturating_sub(1) } else { nest };
        m.cognitive += n * (1 + around as usize);
        if ternary {
            m.cognitive += rx!(r"\s\?\s").find_iter(code).count() * (1 + around as usize);
        }
        // a run of the same boolean operator costs 1; each change of operator costs 1 more
        let mut last = "";
        for op in rx!(r"&&|\|\||\band\b|\bor\b").find_iter(code) {
            let op = match op.as_str() {
                "and" => "&&",
                "or" => "||",
                o => o,
            };
            if op != last {
                m.cognitive += 1;
                last = op;
            }
        }
    }
    for b in tree.descendants(block) {
        let k = tree.blocks[b].kind;
        if k == Kind::Func {
            continue;
        }
        if !matches!(k, Kind::If | Kind::Loop | Kind::Switch | Kind::Try) || tree.func_of(b) != Some(block) && tree.blocks[tree.func_of(b).unwrap_or(block)].kind == Kind::Func {
            continue;
        }
        let depth = 1 + tree.ancestors(b).skip(1).take_while(|a| *a != block).filter(|a| matches!(tree.blocks[*a].kind, Kind::If | Kind::ElseIf | Kind::Else | Kind::Loop | Kind::Switch | Kind::Try | Kind::Catch)).count() as u32;
        // the finding goes where the nesting first passes the limit
        if depth > nesting_limit && m.nesting <= nesting_limit {
            m.deep_at = tree.blocks[b].head;
        }
        m.nesting = m.nesting.max(depth);
    }
    m
}

/// Is the name written the way the language writes names of functions?
fn bad_function_name(lang: &str, name: &str, header: &str) -> bool {
    if name.len() < 3 || name.starts_with('_') || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let lower_start = name.starts_with(|c: char| c.is_ascii_lowercase());
    let has_upper = name.chars().any(|c| c.is_ascii_uppercase());
    let snake = name.contains('_');
    match lang {
        // PascalCase; `button1_Click` is how the designer names event handlers
        "cs" => lower_start && !matches!(name, "get" | "set" | "init" | "add" | "remove") && !header.contains("extern "),
        // camelCase
        "java" => (!lower_start || (snake && has_upper)) && !header.contains("native "),
        // snake_case; unittest and a few standard hooks are camelCase by contract
        "py" => has_upper && !snake && !rx!(r"^(?:setUp|tearDown|setUpClass|tearDownClass|setUpModule|tearDownModule|asyncSetUp|asyncTearDown|runTest|addCleanup|maxDiff|do_[A-Z]+|visit_\w+|assert\w+)$").is_match(name),
        "rb" => has_upper && !snake,
        _ => false,
    }
}

/// Is the name written the way the language writes names of types?
fn bad_class_name(lang: &str, name: &str) -> bool {
    let name = name.rsplit(['.', ':']).next().unwrap_or(name);
    if name.len() < 2 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let name = name.trim_start_matches('_');
    match lang {
        "cs" | "java" | "kt" | "js" | "py" | "swift" | "dart" | "php" | "scala" | "rb" => name.starts_with(|c: char| c.is_ascii_lowercase()) || (name.contains('_') && name.chars().any(|c| c.is_ascii_lowercase()) && lang != "php"),
        _ => false,
    }
}

/// Does the body check anything? Any call that looks like an assertion counts.
fn asserts(body: &str) -> bool {
    rx!(r"(?i)\b\w*(?:assert|expect|verify|should|check|ensure|validate|must|require|fail|throws|raises|rejects|panic|snapshot|approve|received|matches|equal)\w*\s*[(!.<]|\bassert\s|\bt\.(?:Error|Fatal|Fail|Log)\w*\(|\.unwrap\(\)|\?;|\bXCT\w+\(|\bdone\s*\(|\.andExpect\(|\bthen\w*\s*\(").is_match(body)
}

/// Is the function a test, by the conventions of the common frameworks?
fn is_test_function(lang: &str, name: &str, header: &str, raw_before: &str) -> bool {
    match lang {
        "cs" => rx!(r"\[\s*(?:Fact|Theory|Test|TestMethod|TestCase|DataTestMethod)\b").is_match(header) || rx!(r"\[\s*(?:Fact|Theory|Test|TestMethod|TestCase|DataTestMethod)\b").is_match(raw_before),
        "java" | "kt" | "scala" | "groovy" => rx!(r"@(?:Test|ParameterizedTest|RepeatedTest)\b").is_match(header) || rx!(r"@(?:Test|ParameterizedTest|RepeatedTest)\b").is_match(raw_before),
        "py" => name.starts_with("test_") || name == "test",
        "rs" => rx!(r"#\[(?:tokio::|async_std::|actix_rt::)?test\b").is_match(header) || rx!(r"#\[(?:tokio::|async_std::|actix_rt::)?test\b").is_match(raw_before),
        "go" => rx!(r"^Test[A-Z_]").is_match(name),
        "php" => name.starts_with("test") || raw_before.contains("@test"),
        "rb" => name.starts_with("test_"),
        "swift" => name.starts_with("test"),
        _ => false,
    }
}

/// A statement that is one call whose only effect is the value it gives back, or whose
/// value says whether it worked: `name.trim();`, `fread(buf, 1, n, f);`, `os.Remove(path)`.
/// The languages where the last expression of a block is its value are left out.
fn ignored_result(lang: &str, line: &str) -> bool {
    match lang {
        "c" | "cpp" | "objc" => rx!(r"^\s*(?:setuid|setgid|seteuid|setegid|chdir|chroot|fread|fwrite|fgets|fscanf|sscanf|scanf|fseek|read|write|recv|remove|rename|realloc|pthread_mutex_lock|pthread_create|posix_memalign|pipe|dup2)\s*\([^;]*\)\s*;\s*$").is_match(line),
        "java" | "groovy" => {
            rx!(r"^\s*[\w.]+\.(?:trim|strip|stripLeading|stripTrailing|toUpperCase|toLowerCase|substring|concat|replaceAll|replaceFirst|intern)\([^()]*\)\s*;\s*$").is_match(line)
                || rx!(r"(?i)^\s*\w*(?:file|dir|path|tmp|temp|folder)\w*\.(?:delete|mkdir|mkdirs|createNewFile|renameTo|setReadOnly|setLastModified|setExecutable|setWritable|setReadable)\([^()]*\)\s*;\s*$").is_match(line)
                || rx!(r"^\s*\w+\.(?:read|skip)\(\s*\w+\s*\)\s*;\s*$").is_match(line)
        }
        "cs" => {
            rx!(r"^\s*[\w.?]+\.(?:Trim|TrimStart|TrimEnd|ToUpper|ToLower|ToUpperInvariant|ToLowerInvariant|Substring|PadLeft|PadRight|Normalize)\([^()]*\)\s*;\s*$").is_match(line)
                || rx!(r"^\s*(?:await\s+)?[\w.]+\.Read(?:Async)?\(\s*\w+\s*,[^()]*\)\s*;\s*$").is_match(line)
        }
        "js" => rx!(r"^\s*[\w.$?]+\.(?:trim|trimStart|trimEnd|toUpperCase|toLowerCase|padStart|padEnd|substring|toFixed|concat|slice)\([^()]*\)\s*;?\s*$").is_match(line),
        "py" => rx!(r"^\s*[\w.]+\.(?:strip|lstrip|rstrip|upper|lower|title|capitalize|swapcase|casefold|zfill)\([^()]*\)\s*$").is_match(line) || rx!(r"^\s*sorted\([^#]*\)\s*$").is_match(line),
        "go" => rx!(r"^\s*(?:os\.(?:Remove|RemoveAll|Mkdir|MkdirAll|Chdir|Rename|Setenv|Unsetenv|Chmod|Chown|WriteFile|Symlink|Truncate)|ioutil\.WriteFile|io\.Copy|io\.ReadFull|(?:json|xml|yaml|toml|proto)\.Unmarshal|\w+\.(?:Unmarshal|Decode|Scan|Commit))\(.*\)\s*$").is_match(line),
        "php" => rx!(r"^\s*(?:str_replace|str_ireplace|trim|ltrim|rtrim|strtolower|strtoupper|ucfirst|substr|sprintf|array_map|array_filter|array_merge|array_values|array_unique|preg_replace|htmlspecialchars|json_encode|implode|explode|nl2br|strip_tags)\s*\([^;]*\)\s*;\s*$").is_match(line),
        _ => false,
    }
}

/// Methods a class needs before its cohesion is looked at, and methods a group needs to count.
const COHESION_METHODS: usize = 6;
const COHESION_GROUP: usize = 3;

/// The name a line of a class body declares as a field: `private readonly IFoo _foo;`,
/// `private val name: String`, `public count = 0`, `protected $items = [];`.
fn field_name(line: &str) -> Option<&str> {
    let t = line.trim();
    let m = rx!(r"^(?:(?:private|protected|public|internal|readonly|static|final|volatile|var|val|let|lateinit|late|mutable|const|pub(?:\([^)]*\))?)\s+)+").find(t)?;
    let rest = &t[m.end()..];
    let decl = rest.split(['=', ';', '{']).next().unwrap_or("").trim_end();
    if decl.contains('(') || decl.is_empty() {
        return None; // a method
    }
    // `name: Type` or `Type name`
    let named = match decl.find(':') {
        Some(i) if !decl[i..].starts_with("::") => decl[..i].trim_end(),
        _ => decl,
    };
    let name = rx!(r"\$?([A-Za-z_]\w*)$").captures(named)?.get(1)?.as_str();
    (!matches!(name, "class" | "struct" | "interface" | "enum" | "fn" | "fun" | "func" | "def" | "function")).then_some(name)
}

/// The groups of methods of a class that share no field and never call each other (LCOM4),
/// as the number of methods of each group, biggest first. `None` when the class holds together,
/// is too small to say, or keeps no state that can be seen.
fn method_groups(tree: &Tree, class: usize) -> Option<Vec<usize>> {
    let lang = tree.ctx.lang.id;
    if !matches!(lang, "cs" | "java" | "kt" | "js" | "py" | "php" | "rb" | "swift" | "dart" | "scala" | "cpp" | "rs" | "groovy") {
        return None;
    }
    let class_name = tree.blocks[class].name.as_str();
    let methods: Vec<&Func> = tree
        .funcs
        .iter()
        .filter(|f| f.class == Some(class) && tree.blocks[f.block].parent.is_some_and(|p| tree.func_of(p).is_none()))
        .filter(|f| !(lang == "cs" && matches!(f.name.as_str(), "get" | "set" | "init" | "add" | "remove")))
        .filter(|f| !f.name.is_empty() && f.name != class_name && !matches!(f.name.as_str(), "constructor" | "init" | "__init__" | "new" | "initialize" | "__construct" | "dispose" | "Dispose" | "toString" | "ToString" | "equals" | "Equals" | "hashCode" | "GetHashCode" | "__repr__" | "__str__" | "__eq__" | "__hash__"))
        .filter(|f| !rx!(r"\bstatic\b").is_match(&tree.blocks[f.block].header))
        .collect();
    if methods.len() < COHESION_METHODS {
        return None;
    }
    // fields declared in the body of the class, outside its methods
    let inner: Vec<(usize, usize)> = tree.descendants(class).into_iter().map(|b| &tree.blocks[b]).filter(|b| matches!(b.kind, Kind::Func | Kind::Lambda)).map(|b| (b.head, b.close)).collect();
    let fields: Vec<&str> = tree.body_code(class).filter(|(i, _)| !inner.iter().any(|(a, z)| i >= a && i <= z)).filter_map(|(_, l)| field_name(l)).collect();
    let implicit = matches!(lang, "cs" | "java" | "kt" | "dart" | "scala" | "cpp" | "swift" | "groovy");
    let word = |text: &str, name: &str| {
        text.match_indices(name).any(|(at, _)| {
            let b = text.as_bytes();
            let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
            (at == 0 || !(ident(b[at - 1]) || b[at - 1] == b'.')) && b.get(at + name.len()).is_none_or(|c| !ident(*c))
        })
    };
    // what each method touches: fields (as `f:name`) and other methods (as their index)
    let n = methods.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    let mut owner: HashMap<String, usize> = HashMap::new();
    let mut touches = vec![false; n];
    for (mi, f) in methods.iter().enumerate() {
        let text = tree.body_text(f.block);
        let mut members: Vec<String> = rx!(r"(?:\bthis\.|\bself\.|\$this->|@)([A-Za-z_]\w*)").captures_iter(&text).map(|c| c[1].to_string()).collect();
        if implicit {
            members.extend(fields.iter().filter(|name| word(&text, name)).map(|name| name.to_string()));
        }
        for (oi, other) in methods.iter().enumerate() {
            let called = members.contains(&other.name) || (implicit && word(&text, &other.name) && text.contains(&format!("{}(", other.name)));
            if oi != mi && called {
                let (a, b) = (root(&mut parent, mi), root(&mut parent, oi));
                parent[a] = b;
                touches[mi] = true;
                touches[oi] = true;
            }
        }
        for member in members {
            if methods.iter().any(|m| m.name == member) {
                continue;
            }
            touches[mi] = true;
            match owner.get(&member) {
                Some(&first) => {
                    let (a, b) = (root(&mut parent, mi), root(&mut parent, first));
                    parent[a] = b;
                }
                None => {
                    owner.insert(member, mi);
                }
            }
        }
    }
    if owner.len() < 2 {
        return None; // one field, or none that can be seen
    }
    let mut sizes: HashMap<usize, usize> = HashMap::new();
    for i in (0..n).filter(|i| touches[*i]) {
        *sizes.entry(root(&mut parent, i)).or_insert(0) += 1;
    }
    let mut groups: Vec<usize> = sizes.into_values().filter(|size| *size >= COHESION_GROUP).collect();
    groups.sort_unstable_by(|a, b| b.cmp(a));
    (groups.len() >= 2).then_some(groups)
}

pub fn check(tree: &Tree, imports: &[Import], hits: &mut Vec<Hit>) {
    let ctx = tree.ctx;
    let lang = ctx.lang.id;
    let th = &ctx.profile.thresholds;
    let col = |line: usize| ctx.lines.get(line).map_or(0, |l| l.len() - l.trim_start().len());

    // ----- functions -----
    // (normalized body) -> first function with it
    let mut bodies: HashMap<String, (String, usize)> = HashMap::new();
    for f in &tree.funcs {
        let b = &tree.blocks[f.block];
        let m = measure(tree, f.block, th.nesting);
        let at = f.start;
        let name = if f.name.is_empty() { "?" } else { f.name.as_str() };
        if m.lines > th.function_lines as usize {
            hits.push(Hit::with("C020", at, col(at), t!("detail.fn_lines", name = name, n = m.lines, max = th.function_lines)));
        }
        if m.complexity > th.function_complexity as usize {
            hits.push(Hit::with("C021", at, col(at), t!("detail.fn_complexity", name = name, n = m.complexity, max = th.function_complexity)));
        }
        if m.cognitive > th.cognitive_complexity as usize {
            hits.push(Hit::with("C022", at, col(at), t!("detail.fn_cognitive", name = name, n = m.cognitive, max = th.cognitive_complexity)));
        }
        if m.nesting > th.nesting {
            hits.push(Hit::with("C023", m.deep_at, col(m.deep_at), t!("detail.fn_nesting", name = name, n = m.nesting, max = th.nesting)));
        }
        if f.params.len() > th.parameters as usize {
            hits.push(Hit::with("C006", at, col(at), t!("detail.fn_params", name = name, n = f.params.len(), max = th.parameters)));
        }
        let accessor = lang == "cs" && matches!(f.name.as_str(), "get" | "set" | "init" | "add" | "remove");
        if !accessor && bad_function_name(lang, &f.name, &b.header) && f.class.is_none_or(|c| tree.blocks[c].name != f.name) {
            hits.push(Hit::with("C050", at, col(at), f.name.clone()));
        }
        // an empty function with no comment that says why
        if tree.is_empty(f.block) && !tree.has_comment(f.block) && !accessor {
            let constructor = f.class.is_some_and(|c| tree.blocks[c].name == f.name) || matches!(f.name.as_str(), "constructor" | "__init__" | "init" | "new" | "initialize" | "__construct");
            let meant = rx!(r"\b(?:override|virtual|abstract|default|protected|open|extern|partial|noop|native)\b").is_match(&b.header) || rx!(r"(?i)^(?:noop|no_op|nop|dispose|close|destroy|ngOn\w+|on[A-Z]\w*|main|run|configure\w*|setup|teardown|register\w*|visit\w*)$").is_match(&f.name);
            // a constructor that only stores its parameters (TypeScript, C#, Kotlin) has nothing to do in the body
            if !constructor && !meant && !f.name.is_empty() {
                hits.push(Hit::new("C026", at, col(at)));
            }
        }
        if lang == "py" && !tree.has_comment(f.block) {
            let body: Vec<&str> = tree.body_code(f.block).map(|(_, l)| l.trim()).filter(|l| !l.is_empty()).collect();
            let abstract_like = (at > 0 && ctx.lines[at - 1].contains("abstractmethod")) || rx!(r"(?i)^(?:noop|no_op|nop|close|setUp|tearDown|setup|teardown|main|run|on_\w+|visit_\w+)$").is_match(&f.name);
            if body == ["pass"] && f.name != "__init__" && !abstract_like {
                hits.push(Hit::new("C026", at, col(at)));
            }
        }
        // two functions with the same body
        let text: String = tree.own_code(f.block).iter().map(|(_, l)| l.split_whitespace().collect::<Vec<_>>().join(" ")).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n");
        if text.lines().count() >= 4 && text.len() >= 120 {
            match bodies.get(&text) {
                Some((first, line)) if *first != f.name => {
                    let rule = if ctx.is_test { "C115" } else { "C047" };
                    hits.push(Hit::with(rule, at, col(at), t!("detail.same_as", name = first, line = line + 1)));
                }
                Some(_) => {}
                None => {
                    bodies.insert(text, (f.name.clone(), at));
                }
            }
        }
        // a test that checks nothing
        if ctx.is_test && !tree.is_empty(f.block) {
            // the attributes and annotations written right above the function
            let before = (0..at).rev().map(|i| ctx.lines[i].trim()).take_while(|l| l.starts_with('[') || l.starts_with('@') || l.starts_with("#[") || l.starts_with("//") || l.starts_with("/*") || l.starts_with('*')).take(8).collect::<Vec<_>>().join(" ");
            if is_test_function(lang, &f.name, &b.header, &before) {
                let raw: String = (b.open..=b.close).map(|i| ctx.lines.get(i).copied().unwrap_or("")).collect::<Vec<_>>().join("\n");
                let expects_throw = rx!(r"(?i)ExpectedException|expected\s*=|should_panic|pytest\.raises|assertRaises|@Test\s*\(\s*expected").is_match(&format!("{before} {}", b.header));
                if !asserts(&raw) && !expects_throw {
                    hits.push(Hit::new("C110", at, col(at)));
                }
            }
        }
    }
    // tests written as callbacks: `it('...', () => { ... })`, `test('...', () { ... })`
    if ctx.is_test && matches!(lang, "js" | "dart") {
        for (i, b) in tree.blocks.iter().enumerate() {
            if b.kind != Kind::Lambda || !rx!(r"^(?:it|test|specify)\s*\(").is_match(&b.header) || tree.is_empty(i) {
                continue;
            }
            let raw: String = (b.head..=b.close).map(|l| ctx.lines.get(l).copied().unwrap_or("")).collect::<Vec<_>>().join("\n");
            if !asserts(&raw) {
                hits.push(Hit::new("C110", b.head, col(b.head)));
            }
        }
    }

    // ----- classes -----
    for (i, b) in tree.blocks.iter().enumerate() {
        if b.kind != Kind::Class {
            continue;
        }
        let methods = tree.funcs.iter().filter(|f| f.class == Some(i) && tree.blocks[f.block].parent.is_some_and(|p| tree.func_of(p).is_none())).filter(|f| !(lang == "cs" && matches!(f.name.as_str(), "get" | "set" | "init" | "add" | "remove"))).count();
        let lines = (b.head..=b.close).filter(|l| !tree.code(*l).trim().is_empty()).count();
        if methods > th.class_methods as usize {
            hits.push(Hit::with("C024", b.head, col(b.head), t!("detail.class_methods", name = b.name, n = methods, max = th.class_methods)));
        } else if lines > th.class_lines as usize {
            hits.push(Hit::with("C024", b.head, col(b.head), t!("detail.class_lines", name = b.name, n = lines, max = th.class_lines)));
        }
        if let Some(groups) = method_groups(tree, i) {
            hits.push(Hit::with("C106", b.head, col(b.head), t!("detail.cohesion", name = b.name, n = groups.len(), sizes = groups.iter().map(usize::to_string).collect::<Vec<_>>().join(" + "))));
        }
        if bad_class_name(lang, &b.name) && !rx!(r"\b(?:impl|extension|object|namespace|module)\b").is_match(&b.header) {
            hits.push(Hit::with("C051", b.head, col(b.head), b.name.clone()));
        }
    }

    // ----- C117: `FirstOrDefault(condition)` on a list or an array, which have `Find` -----
    if lang == "cs" {
        // names declared as a `List<T>` or an array in a piece of code
        let declared = |code: &str, out: &mut Vec<String>| {
            for c in rx!(r"\b(?:List|ImmutableList)<(?:[^<>;=()]|<(?:[^<>;=()]|<[^<>;=()]*>)*>)*>\s+(\w+)\s*(?:[=;,){]|$)").captures_iter(code) {
                out.push(c[1].to_string());
            }
            for c in rx!(r"[\w>]\[\]\s+(\w+)\s*(?:[=;,)]|$)").captures_iter(code) {
                out.push(c[1].to_string());
            }
            for c in rx!(r"\bvar\s+(\w+)\s*=\s*(?:new\s+List<|new\s+[\w.<>]*\[|[^;]*\.To(?:List|Array)(?:Async)?\s*\([^()]*\)\s*;)").captures_iter(code) {
                out.push(c[1].to_string());
            }
        };
        let mut fields: HashMap<usize, Vec<String>> = HashMap::new();
        for f in &tree.funcs {
            let mut names = Vec::new();
            declared(&tree.blocks[f.block].header, &mut names);
            for l in f.body..=f.end {
                declared(tree.code(l), &mut names);
            }
            let of_class: &[String] = match f.class {
                Some(c) => fields.entry(c).or_insert_with(|| {
                    let mut own = Vec::new();
                    for (_, code) in tree.own_code(c) {
                        declared(code, &mut own);
                    }
                    own
                }),
                None => &[],
            };
            for l in f.body..=f.end {
                let code = tree.code(l);
                // a function inside this one is read on its own turn
                if !code.contains(".FirstOrDefault") || tree.block_at(l).and_then(|b| tree.func_of(b)) != Some(f.block) {
                    continue;
                }
                for c in rx!(r"\b(\w+)\.FirstOrDefault\s*\(\s*(?:\w+|\(\s*\w+\s*\))\s*=>").captures_iter(code) {
                    let m = c.get(1).unwrap();
                    let before = &code[..m.start()];
                    // `other.Items.FirstOrDefault(...)`: the list of another object, of a type this file does not show
                    let own = !before.ends_with('.') || before.ends_with("this.");
                    let name = m.as_str();
                    let local = names.iter().any(|n| n == name);
                    if own && (local || of_class.iter().any(|n| n == name)) {
                        hits.push(Hit::new("C117", l, m.start()));
                        break;
                    }
                }
            }
        }
    }

    // ----- statements: a value that is thrown away -----
    if matches!(lang, "c" | "cpp" | "objc" | "java" | "groovy" | "cs" | "js" | "py" | "go" | "php") {
        // the end of the line of code before: a statement that goes on is not a statement of its own
        let mut before = ';';
        for (i, line) in ctx.code.iter().enumerate() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let continues = matches!(before, '=' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '<' | '>' | '!' | '?' | ',' | '(' | '[' | '.' | '\\');
            if !continues && ignored_result(lang, line) {
                hits.push(Hit::new("B029", i, col(i)));
            }
            before = t.chars().last().unwrap_or(';');
        }
    }

    // ----- the file -----
    if imports.len() > th.imports as usize {
        let first = imports[0].line as usize - 1;
        hits.push(Hit::with("C025", first, 0, t!("detail.imports", n = imports.len(), max = th.imports)));
    }
}
