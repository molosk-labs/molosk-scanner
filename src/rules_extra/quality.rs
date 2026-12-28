//! Bugs, code smells, performance and test rules found by an expression.
//!
//! Every expression here looks at one line, or at a few lines in a row with `multi`.
//! None of them knows where a function or a loop starts and ends: the rules that need
//! that are in `structure.rs`. An expression that cannot tell the mistake from correct
//! code stays out, because a rule that fires on ordinary code changes the ratings of
//! every project that uses the scanner.

use super::{ExtraDef, Variant, C_LIKE, DEF, JVM, VAR};
use crate::rules::{Scope, View};

/// Most rules look at the code with comments and the contents of strings blanked.
const Q: ExtraDef = ExtraDef { view: View::Code, ..DEF };
const V: Variant = Variant { view: View::Code, ..VAR };
/// Rules that only run on test files.
const T: ExtraDef = ExtraDef { view: View::Code, scope: Scope::Tests, group: "Tests", min: 5, ..DEF };


// What tells a test file from a script that merely lives in a `scripts/` or `tools/` folder.
const JS_TEST: &str = r"\b(?:describe|it|test)\s*\(";
const PY_TEST: &str = r"\bimport\s+(?:pytest|unittest)\b|\bfrom\s+(?:pytest|unittest)\b|\bdef\s+test_\w+";
const JVM_TEST: &str = r"@(?:Test|ParameterizedTest|RepeatedTest|TestFactory)\b";
const CS_TEST: &str = r"\[\s*(?:Fact|Theory|Test|TestMethod|TestCase|DataTestMethod)\b";
const GO_TEST: &str = r"\*testing\.[TBF]\b";

pub const RULES: &[ExtraDef] = &[
    // ----- arithmetic and conversions -----
    ExtraDef {
        id: "B024",
        kind: "bug",
        sev: "major",
        group: "Arithmetic",
        // C#, Go, Rust and Swift refuse to compile a division by a literal zero
        langs: &["js", "java", "kt", "php", "rb", "c", "cpp", "objc", "dart", "scala", "groovy"],
        re: Some(r"(?:[A-Za-z_]\w*|[)\]])\s*(?:~?/|%)=?\s*0\s*(?:[;,)\]}:]|[-+*<>=!&|?]|$)"),
        tags: &["cwe-369", "cert-int33-c", "cert-num02-j", "sonar-s3518", "coverity-divide_by_zero"],
        ..Q
    },
    ExtraDef {
        id: "B037",
        kind: "bug",
        sev: "major",
        group: "Arithmetic",
        langs: &["java", "cs", "c", "cpp", "objc"],
        // `double half = 1 / 2;`: both operands are integers, the division is done before the conversion
        re: Some(r"\b(?:double|float|decimal|Double|Float)\s+\w+\s*=(?:[^;=]*?[(,+\-])?\s*\d+\s*/\s*\d+\s*(?:[;,)+\-*]|$)"),
        tags: &["cwe-682", "sonar-s2184", "sonar-s2111", "cert-flp06-c", "cert-num50-j", "coverity-unintended_integer_division"],
        ..Q
    },
    ExtraDef {
        id: "C058",
        kind: "smell",
        sev: "minor",
        group: "Arithmetic",
        langs: &["js"],
        re: Some(r"\bparseInt\s*\(\s*(?:[^(),]|\([^()]*\))+\)"),
        opt_in: true,
        min: 5,
        ..Q
    },
    ExtraDef {
        id: "C071",
        kind: "smell",
        sev: "minor",
        group: "Arithmetic",
        langs: &["c", "cpp", "objc", "java", "js", "php", "go", "groovy"],
        re: Some(r"(?:^|[^\w.])0[0-7]+\b"),
        // file permissions are the one place where octal is the readable form
        not: Some(r"(?i)chmod|mkdir|umask|mode|perm|creat|open\s*\("),
        opt_in: true,
        min: 5,
        tags: &["misra-c2012-7.1", "cert-dcl18-c", "sonar-s1314"],
        ..Q
    },
    // ----- comparisons -----
    ExtraDef {
        id: "B030",
        kind: "bug",
        sev: "major",
        group: "Comparações",
        langs: &["js", "py", "cs", "java", "kt", "go", "php", "rb", "swift", "c", "cpp", "objc", "dart", "scala", "groovy", "rs"],
        // the same member on both sides (`a.id == a.id`), or the same name around `<` and `>` (`i < i`).
        // `x != x` and `x == x` on a plain name are how a NaN is tested, and an assertion may compare
        // a value with itself on purpose: left alone
        re: Some(
            r"(?:^|[(,;{}]|&&|\|\||\b(?:return|if|while|and|or|elif|unless|until)\b)\s*(?:([A-Za-z_][\w\x24]*(?:\.[A-Za-z_][\w\x24]*)+)\s*(?:===?|<=?|>=?)\s*\1|([A-Za-z_][\w\x24]*)\s*(?:<=?|>=?)\s*\2)\s*(?:[;)},\]{]|&&|\|\||\?[^.?:]|\b(?:and|or|then)\b|:\s*$|$)",
        ),
        not: Some(r"(?i)\bassert|\bexpect\s*\(|\bnan\b"),
        tags: &["cwe-570", "cwe-571", "cwe-597", "cwe-480", "cwe-783", "sonar-s1764", "sonar-s4973", "sonar-s2757", "cert-exp00-c", "cert-exp50-j", "coverity-constant_expression_result"],
        ..Q
    },
    ExtraDef {
        id: "C064",
        kind: "smell",
        sev: "minor",
        group: "Comparações",
        // not where a value is often "true, false or nothing" (JS, `bool?` in C#, `Boolean?` in Kotlin): there the comparison says something
        langs: &["java", "c", "cpp", "go", "scala", "rs"],
        re: Some(r"[!=]=\s*(?:true|false)\b|\b(?:true|false)\s*[!=]=[^=]"),
        // an indexed value may be a JSON value, which is not a boolean
        not: Some(r"\]\s*[!=]=\s*(?:true|false)\b"),
        min: 5,
        tags: &["sonar-s1125"],
        ..Q
    },
    ExtraDef {
        id: "C096",
        kind: "smell",
        sev: "minor",
        group: "Comparações",
        langs: C_LIKE,
        // `a && a`, `a || a`
        re: Some(r"(?:^|[(,;{}]|[^=!<>]=|&&|\|\||\b(?:return|if|while)\b)\s*([A-Za-z_][\w.]*)\s*(?:&&|\|\|)\s*\1\s*(?:[;),\]}?]|&&|\|\||$)"),
        min: 5,
        tags: &["sonar-s1764", "sonar-s1940", "sonar-s1125"],
        ..Q
    },
    // ----- errors -----
    ExtraDef {
        id: "B041",
        kind: "bug",
        sev: "major",
        group: "Erros",
        // C# does not compile a `return` inside `finally`
        langs: &["js", "java", "kt", "php", "dart", "groovy", "scala"],
        re: Some(r"\bfinally\s*\{(?:[^{}]|\{[^{}]*\})*?(?:\b(?:if|else|for|while|try)\b[^{}]*\{[^{}]*?)?\breturn\b"),
        multi: true,
        tags: &["cwe-584", "sonar-s1143", "cert-err04-j"],
        ..Q
    },
    ExtraDef {
        id: "C057",
        kind: "smell",
        sev: "major",
        group: "Erros",
        langs: &["cs"],
        re: Some(r"\bthrow\s+new\s+(?:System\.)?(?:Exception|ApplicationException|SystemException|NullReferenceException|IndexOutOfRangeException|OutOfMemoryException)\s*\("),
        min: 15,
        tags: &["cwe-397", "sonar-s112"],
        ..Q
    },
    ExtraDef {
        id: "C060",
        kind: "smell",
        sev: "minor",
        group: "Erros",
        langs: &["cs", "cpp"],
        // a `catch` that lets one kind of error through before a wider `catch` is not flagged
        re: Some(r"\bcatch\s*(?:\([^()]*\))?\s*\{\s*throw\s*;\s*\}\s*(?:[^\sc]|c[^a]|ca[^t]|\z)"),
        multi: true,
        min: 5,
        tags: &["sonar-s2737"],
        ..Q
    },
    ExtraDef {
        id: "C061",
        kind: "smell",
        sev: "major",
        group: "Erros",
        langs: &["cs"],
        // `throw ex;` restarts the stack trace at this line
        re: Some(r"\bcatch\s*\(\s*[\w.<>]+\s+(\w+)\s*\)\s*(?:when\s*\([^{}]*\)\s*)?\{(?:[^{}]|\{[^{}]*\})*?(?:\b(?:if|else)\b[^{}]*\{[^{}]*?)?\bthrow\s+\1\s*;"),
        file_has: Some(r"\bcatch\b"),
        multi: true,
        tags: &["sonar-s3445", "sonar-s1166"],
        ..Q
    },
    ExtraDef {
        id: "C104",
        kind: "smell",
        sev: "minor",
        group: "Pendências",
        langs: &["cs", "java", "kt", "groovy", "scala"],
        re: Some(r"\bthrow\s+(?:new\s+)?(?:System\.)?(?:NotImplementedException|NotImplementedError)\s*\("),
        tags: &["sonar-s3717"],
        ..Q
    },
    // ----- concurrency -----
    ExtraDef {
        id: "B062",
        kind: "bug",
        sev: "major",
        group: "Concurrency",
        langs: JVM,
        re: Some(r"\bif\s*\(\s*[\w.]+\s*==\s*null\s*\)\s*\{?\s*synchronized\s*\([^()]*\)\s*\{\s*if\s*\(\s*[\w.]+\s*==\s*null\s*\)"),
        file_not: Some(r"(?i)\bvolatile\b"),
        multi: true,
        tags: &["cwe-609", "sonar-s2168", "cert-lck10-j"],
        ..Q
    },
    ExtraDef {
        id: "B065",
        kind: "bug",
        sev: "major",
        group: "Concurrency",
        langs: &["cs"],
        // a new object locks nothing; a string literal or a boxed value is shared with code that never agreed to it
        re: Some(r#"\block\s*\(\s*(?:new\b|\$?@?"|string\.Empty\b|\(\s*object\s*\))"#),
        tags: &["cwe-667", "sonar-s2551", "sonar-s1860", "sonar-s3067", "cert-lck01-j"],
        ..Q
    },
    ExtraDef {
        id: "C070",
        kind: "smell",
        sev: "minor",
        group: "Concurrency",
        langs: &["cs"],
        re: Some(r"\block\s*\(\s*(?:this\s*\)|typeof\s*\()"),
        tags: &["cwe-412", "sonar-s2551"],
        ..Q
    },
    ExtraDef {
        id: "B066",
        kind: "bug",
        sev: "major",
        group: "Concurrency",
        langs: JVM,
        re: Some(r"\bnew\s+Thread\s*\((?:[^()]|\([^()]*\))*\)\s*\.run\s*\(\s*\)|\b\w*[tT]hread\.run\s*\(\s*\)|\b\w*[tT]hread\.(?:stop|suspend|resume|destroy)\s*\(\s*\)|\bThread\.currentThread\s*\(\s*\)\s*\.(?:stop|suspend|resume)\s*\("),
        tags: &["cwe-572", "sonar-s1217", "sonar-s2274", "cert-thi00-j", "cert-thi03-j", "cert-thi05-j"],
        ..Q
    },
    // ----- database -----
    ExtraDef {
        id: "B070",
        kind: "bug",
        sev: "minor",
        group: "Database",
        langs: &["sql"],
        re: Some(r#"(?i)\bdelete\s+from\s+[\w.\[\]"`]+\s*(?:;|\z)"#),
        multi: true,
        ..Q
    },
    // ----- design -----
    ExtraDef {
        id: "B040",
        kind: "bug",
        sev: "minor",
        group: "Design",
        langs: &["cs"],
        // `[Flags]` on an enum whose members take 0, 1, 2, 3...: combining two of them gives a third
        re: Some(r"\[\s*Flags(?:Attribute)?\s*(?:\(\s*\))?\s*\]\s*(?:\[[^\]]*\]\s*)*(?:public\s+|internal\s+|private\s+|protected\s+)*enum\s+\w+\s*(?::\s*\w+\s*)?\{[^{}=]*\}"),
        multi: true,
        tags: &["sonar-s2345"],
        ..Q
    },
    ExtraDef {
        id: "B071",
        kind: "bug",
        sev: "minor",
        group: "Design",
        langs: &["java", "groovy"],
        re: Some(r"\bboolean\s+equals\s*\(\s*(?:final\s+)?(?:@\w+\s+)?Object\s+\w+\s*\)"),
        // a declaration without a body overrides nothing
        not: Some(r"\)\s*;"),
        // a class with a parent usually inherits the other half from it
        file_not: Some(r"\bint\s+hashCode\s*\(\s*\)|\bclass\s+\w[^{;]*\bextends\b"),
        tags: &["cwe-581", "sonar-s1206", "cert-met09-j"],
        ..Q
    },
    ExtraDef {
        id: "B072",
        kind: "bug",
        sev: "minor",
        group: "Design",
        langs: &["cs"],
        // ISerializable without the constructor that reads the object back
        re: Some(r"\bclass\s+\w+(?:<[^<>]*>)?\s*:[^{]*\bISerializable\b"),
        file_not: Some(r"\b(?:protected|private|public|internal)\s+\w+\s*\(\s*SerializationInfo\b"),
        tags: &["sonar-s3925", "sonar-s2061", "cert-ser01-j"],
        ..Q
    },
    ExtraDef {
        id: "C059",
        kind: "smell",
        sev: "minor",
        group: "Design",
        langs: &["java"],
        re: Some(r"\bclass\s+\w+(?:<[^<>]*>)?[^{;]*\bimplements\b[^{;]*\bSerializable\b"),
        file_not: Some(r"\bserialVersionUID\b"),
        opt_in: true,
        min: 5,
        tags: &["sonar-s2057"],
        ..Q
    },
    ExtraDef {
        id: "C056",
        kind: "smell",
        sev: "minor",
        group: "Design",
        langs: &["cs"],
        // `public Type name;` and nothing else: constants, readonly, static, events and properties have another shape
        re: Some(r"^\s*public\s+(?:volatile\s+)?[\w.]+(?:<[^;=()]*>)?(?:\[\s*\])?\??\s+\w+\s*(?:=[^=>;][^;]*)?;\s*$"),
        not: Some(r"\b(?:event|return|using|namespace|abstract|extern|delegate|operator|const|readonly|static)\b"),
        // structs laid out for native code are made of public fields
        file_not: Some(r"StructLayout|DllImport|FieldOffset|UnityEngine"),
        tags: &["sonar-s1104", "cert-obj01-j"],
        ..Q
    },
    ExtraDef {
        id: "C101",
        kind: "smell",
        sev: "minor",
        group: "Design",
        langs: &["cs"],
        re: Some(r"\boverride\s+[^;{}=()]*?\b(\w+)\s*(?:<[^<>]*>)?\s*\([^()]*\)\s*(?:\{\s*(?:return\s+)?base\.\1\s*(?:<[^<>]*>)?\s*\(\s*(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)?\s*\)\s*;\s*\}|=>\s*base\.\1\s*(?:<[^<>]*>)?\s*\(\s*(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)?\s*\)\s*;)"),
        // `Equals` and `GetHashCode` are written this way to silence a compiler warning
        not: Some(r"\b(?:sealed|new|Equals|GetHashCode)\b"),
        file_has: Some(r"\bbase\."),
        multi: true,
        min: 5,
        tags: &["sonar-s1185"],
        ..Q
    },
    ExtraDef {
        id: "C102",
        kind: "smell",
        sev: "minor",
        group: "Design",
        langs: &["cs", "java", "js", "kt", "php", "dart"],
        re: Some(r"\b(?:interface|class)\s+\w+(?:<[^<>]*>)?\s*\{\s*\}"),
        opt_in: true,
        multi: true,
        min: 5,
        tags: &["sonar-s2094", "sonar-s4023"],
        ..Q
    },
    ExtraDef {
        id: "C103",
        kind: "smell",
        sev: "minor",
        group: "Design",
        langs: &["java", "js", "php", "groovy"],
        // three `instanceof` branches in a row: the type decides what to do
        re: Some(
            r"\bif\s*\([^{};]*?\binstanceof\b[^{};]*?\)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*else\s+if\s*\([^{};]*?\binstanceof\b[^{};]*?\)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*else\s+if\s*\([^{};]*?\binstanceof\b",
        ),
        multi: true,
        min: 20,
        ..Q
    },
    ExtraDef {
        id: "C108",
        kind: "smell",
        sev: "minor",
        group: "Design",
        langs: &["py"],
        re: Some(r"^\s+global\s+[A-Za-z_]\w*"),
        tags: &["cwe-1108", "sonar-s1444", "sonar-s2223"],
        ..Q
    },
    // ----- deprecated -----
    ExtraDef {
        id: "C054",
        kind: "smell",
        sev: "minor",
        group: "Deprecated",
        langs: &["js"],
        re: Some(r"\bnew\s+Buffer\s*\(|\bcomponentWill(?:Mount|ReceiveProps|Update)\s*\(|\.getYear\s*\(\s*\)|\.substr\s*\(|\bfs\.exists\s*\(|\barguments\.callee\b|\b__define[GS]etter__\b"),
        tags: &["cwe-477", "sonar-s1874"],
        ..Q
    },
    // ----- dead code -----
    ExtraDef {
        id: "C062",
        kind: "smell",
        sev: "minor",
        group: "Dead code",
        langs: &["js", "cs", "java", "kt", "go", "php", "swift", "c", "cpp", "objc", "dart", "scala", "groovy", "rs"],
        // two comment lines in a row that are shaped like statements; `///` and `//!` are documentation.
        // The first one starts right after the marker: an example inside an explanation is indented
        re: Some(concat!(
            r"(?m)^[ \t]*//[ \t]?(?:[^/!\s*\-][^\n]*[=(][^\n]*;|(?:return|break|continue|throw)\b[^\n]*;|[^/!\s*\-][^\n]*\)[ \t]*\{|(?:\}[ \t]*)?(?:else|try|do|finally)[ \t]*\{|\}[;,)]*)[ \t]*\r?\n",
            r"[ \t]*//[ \t]*(?:[^/!\s*\-][^\n]*[=(][^\n]*;|(?:return|break|continue|throw)\b[^\n]*;|[^/!\s*\-][^\n]*\)[ \t]*\{|(?:\}[ \t]*)?(?:else|try|do|finally)[ \t]*\{|\}[;,)]*)[ \t]*$"
        )),
        // `// out:  then!(... b);` is a line of an explanation, with its label
        not: Some(r"(?m)^[ \t]*//[ \t]?\w+:[ \t]"),
        view: View::Raw,
        keep_comments: true,
        multi: true,
        min: 5,
        tags: &["sonar-s125"],
        ..DEF
    },
    // ----- style -----
    ExtraDef {
        id: "C063",
        kind: "smell",
        sev: "minor",
        group: "Estilo",
        langs: &["js", "cs", "java", "c", "cpp", "objc", "dart", "groovy"],
        // a `?` that opens a conditional (not `?.`, `??`, `?:`, `x?: T`, `int?`...) with another one in its "else" or in its "then"
        re: Some(
            r"(?:^|[^?])\?[^?.:,)\]>=;\[](?:[^;?,:]|::)*:\s*\(?(?:[^;?,(){}:]|::)*?[^?,(){};:\s]\s*\?[^?.:,)\]>=;\[]|(?:^|[^?])\?[^?.:,)\]>=;\[]\s*\(?(?:[^;?,(){}:]|::)*?[^?,(){};:\s]\s*\?[^?.:,)\]>=;\[](?:[^;?,:]|::)*:(?:[^;?:]|::)*:",
        ),
        // TypeScript conditional types are written with the same characters
        not: Some(r"\bextends\b"),
        min: 5,
        tags: &["sonar-s3358"],
        ..Q
    },
    ExtraDef {
        id: "C065",
        kind: "smell",
        sev: "minor",
        group: "Estilo",
        langs: &["js", "cs", "java", "c", "cpp", "objc", "php", "dart", "groovy"],
        re: Some(
            r"\bif\s*\((?:[^(){};]|\((?:[^(){};]|\([^(){};]*\))*\))*\)\s*(?:\{\s*return\s+(?:true|false)\s*;\s*\}|return\s+(?:true|false)\s*;)\s*else\s*(?:\{\s*)?return\s+(?:true|false)\s*;",
        ),
        multi: true,
        min: 5,
        tags: &["sonar-s1126"],
        ..Q
    },
    ExtraDef {
        id: "C069",
        kind: "smell",
        sev: "minor",
        group: "Estilo",
        langs: &["c", "cpp", "objc", "cs", "php", "go"],
        re: Some(r"\bgoto\s+[A-Za-z_]\w*\s*(?:;|$)"),
        // `goto case` is how C# falls through in a `switch`; a jump forward to the cleanup of a function is how C releases what it took
        not: Some(r"(?i)\bgoto\s+(?:case|default)\b|\bgoto\s+\w*(?:out|err|fail|clean|done|exit|end|bail|unlock|free|release|finish)\w*\s*;"),
        tags: &["misra-c2012-15.1", "sonar-s907"],
        ..Q
    },
    ExtraDef {
        id: "C073",
        kind: "smell",
        sev: "minor",
        group: "Estilo",
        langs: &["java", "kt", "groovy"],
        // `import static ...*` brings in the constants of one type, which is what it is for
        re: Some(r"^\s*import\s+[\w.]+\.\*\s*;?\s*$"),
        min: 5,
        tags: &["sonar-s2208"],
        ..Q
    },
    ExtraDef {
        id: "C074",
        kind: "smell",
        sev: "minor",
        group: "Estilo",
        langs: &["py"],
        // at the top of the module, where it changes the name for every function below
        re: Some(r"^(?:list|dict|set|str|int|float|bool|tuple|type|id|input|max|min|sum|len|map|filter|object|bytes|dir|vars|all|any|next|iter|open|range|format|hash|print|sorted|zip|round|abs)\s*=[^=]"),
        min: 5,
        tags: &["sonar-s5806"],
        ..Q
    },
    ExtraDef {
        id: "C077",
        kind: "smell",
        sev: "minor",
        group: "Python",
        langs: &["py"],
        re: Some(r"[!=]=\s*None\b|\bNone\s*[!=]="),
        // SQLAlchemy builds `IS NULL` from `column == None`
        not: Some(r"\b(?:filter|where|query|select|and_|or_|having|join|loc|iloc)\b"),
        min: 5,
        ..Q
    },
    // ----- resources -----
    ExtraDef {
        id: "C080",
        kind: "smell",
        sev: "minor",
        group: "Resources",
        langs: &["js"],
        // in a component, which comes and goes: a listener that is never removed keeps it alive
        re: Some(r"\.addEventListener\s*\("),
        file_has: Some(r"@Component\b|@Directive\b|\buseEffect\s*\(|\bcomponentDidMount\s*\(|\bconnectedCallback\s*\(|\bonMounted\s*\("),
        file_not: Some(r"removeEventListener|AbortController|\bonce\s*:\s*true|\bsignal\s*[:,}]"),
        min: 15,
        ..Q
    },
    ExtraDef {
        id: "C081",
        kind: "smell",
        sev: "minor",
        group: "Resources",
        langs: &["cs"],
        // a field created here (`= new ...`), so this class is the one that has to release it
        re: Some(
            r"^\s*(?:private\s+|protected\s+|internal\s+)?(?:readonly\s+)?(?:System\.[\w.]+\.)?(?:FileStream|StreamReader|StreamWriter|BinaryReader|BinaryWriter|SqlConnection|SqlCommand|NpgsqlConnection|MySqlConnection|SqliteConnection|TcpClient|UdpClient|TcpListener|Socket|Timer|PeriodicTimer|CancellationTokenSource|ManualResetEvent|AutoResetEvent|Mutex|ReaderWriterLockSlim|FileSystemWatcher)\??\s+\w+\s*=\s*new\b",
        ),
        file_not: Some(r"\bIDisposable\b|\bIAsyncDisposable\b|\bDispose(?:Async)?\s*\(|\bpartial\s+class\b"),
        min: 15,
        tags: &["cwe-404", "sonar-s2931"],
        ..Q
    },
    ExtraDef {
        id: "C082",
        kind: "smell",
        sev: "minor",
        group: "Resources",
        langs: &["cs"],
        // a local `HttpClient`: each one opens its own connections and leaves them to time out
        re: Some(r"(?:\bvar|\bHttpClient)\s+\w+\s*=\s*new\s+HttpClient\s*\(\s*\)"),
        not: Some(r"\b(?:static|readonly|private|protected|public|internal)\b"),
        file_has: Some(r"\bclass\s+\w+"),
        file_not: Some(r"\bstatic\s+(?:async\s+)?[\w<>]+\s+Main\s*\(|\bWebApplication\.Create|\bHost\.Create"),
        // what it takes to keep one instance in a static field
        min: 5,
        ..Q
    },
    // ----- performance -----
    ExtraDef {
        id: "C094",
        kind: "smell",
        sev: "minor",
        group: "Performance",
        langs: &["cs"],
        re: Some(
            r"\.Where\s*\((?:[^()]|\([^()]*\))*\)\s*\.(?:First|FirstOrDefault|Single|SingleOrDefault|Last|LastOrDefault|Any|Count|LongCount)(?:Async)?\s*\(\s*\)|\.To(?:List|Array)\s*\(\s*\)\s*\.(?:Count\b|Length\b|Any\s*\(|First(?:OrDefault)?\s*\()",
        ),
        min: 5,
        tags: &["sonar-s2971"],
        ..Q
    },
    ExtraDef {
        id: "C095",
        kind: "smell",
        sev: "minor",
        group: "Performance",
        langs: &["cs", "java", "kt", "js", "dart"],
        // `.toString()` on what is already a string
        re: Some(r#""\s*\.(?:ToString|toString)\s*\(\s*\)|\.(?:ToString|toString)\s*\(\s*\)\s*\.(?:ToString|toString)\s*\(\s*\)"#),
        min: 5,
        tags: &["sonar-s1858", "sonar-s2129"],
        ..Q
    },
    ExtraDef {
        id: "C116",
        kind: "smell",
        sev: "minor",
        group: "Performance",
        langs: &["java"],
        // a wrapper built by hand, a value boxed only to be unboxed, and a counter or a
        // running total declared with the wrapper type, which is boxed again on every change
        re: Some(
            r"\bnew\s+(?:Integer|Long|Short|Byte|Double|Float|Boolean|Character)\s*\(|\b(?:Integer|Long|Short|Byte|Double|Float|Boolean|Character)\.valueOf\s*\([^()]*\)\s*\.\s*(?:int|long|short|byte|double|float|boolean|char)Value\s*\(\s*\)|\bfor\s*\(\s*(?:Integer|Long|Short|Byte|Double|Float|Character)\s+\w+\s*=|^\s*(?:final\s+)?(?:Integer|Long|Short|Byte|Double|Float)\s+\w+\s*=\s*-?\d[\w.]*\s*;",
        ),
        view: View::Code,
        min: 5,
        tags: &["sonar-s2153", "sonar-s2129", "sonar-s1533"],
        ..Q
    },
    // ----- tests -----
    ExtraDef {
        id: "C111",
        kind: "smell",
        sev: "minor",
        langs: &["js"],
        re: Some(r"\b(?:it|test|describe|context|suite|specify)\.skip\s*\(|(?:^|[^\w.\x24])x(?:it|describe|test|context|specify)\s*\(|\b(?:it|test)\.todo\s*\("),
        file_has: Some(JS_TEST),
        tags: &["sonar-s1607"],
        ..T
    },
    ExtraDef {
        id: "C112",
        kind: "smell",
        sev: "major",
        langs: &["js", "swift"],
        re: Some(r"(?:^|[^\w.\x24])(?:fit|fdescribe|fcontext)\s*\(|\b(?:it|test|describe|context|suite|specify)\.only\s*\("),
        file_has: Some(r"\b(?:describe|it|test|context)\s*\("),
        ..T
    },
    ExtraDef {
        id: "C113",
        kind: "smell",
        sev: "minor",
        langs: &["js"],
        // an assertion on a constant, or on a value against itself
        re: Some(r"\bexpect\s*\(\s*(?:true|false|null|undefined|\d+)\s*\)\s*\.(?:not\.)?(?:toBe|toEqual|toStrictEqual|toBeTruthy|toBeFalsy|toBeNull|toBeDefined|toBeUndefined)\b|\bexpect\s*\(\s*([\w.]+)\s*\)\s*\.(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)|\bassert(?:\.ok|\.isTrue)?\s*\(\s*true\s*\)"),
        tags: &["sonar-s2701", "sonar-s3415", "sonar-s5785"],
        ..T
    },
    ExtraDef {
        id: "C114",
        kind: "smell",
        sev: "minor",
        langs: &["js"],
        // a fixed wait of a tenth of a second or more: slow when the machine is fast, flaky when it is slow.
        // Shorter ones, and the ones inside a loop that checks a condition, are how polling is written
        re: Some(r"\bawait\s+new\s+Promise\s*\(\s*\(?\s*\w+\s*\)?\s*=>\s*setTimeout\s*\(\s*\w+\s*,\s*\d{3,}\s*\)|\bcy\.wait\s*\(\s*\d{3,}\s*\)|\.waitForTimeout\s*\(\s*\d{3,}|\bbrowser\.sleep\s*\(\s*\d{3,}"),
        file_has: Some(JS_TEST),
        min: 10,
        tags: &["sonar-s2925"],
        ..T
    },
    ExtraDef {
        id: "C075",
        kind: "smell",
        sev: "minor",
        langs: &["js"],
        re: Some(r"\bnew\s+Date\s*\(\s*\)|\bDate\.now\s*\(\s*\)"),
        file_has: Some(JS_TEST),
        file_not: Some(r"useFakeTimers|setSystemTime|\bsinon\b|jasmine\.clock|mockdate|timekeeper"),
        opt_in: true,
        min: 10,
        ..T
    },
];

pub const VARIANTS: &[Variant] = &[
    // ----- C116: boxing -----
    // an array of the wrapper type where the language has one of plain values
    Variant { rule: "C116", langs: &["kt"], re: r"\bArray\s*<\s*(?:Int|Long|Short|Byte|Double|Float|Boolean|Char)\s*>", view: View::Code, ..V },
    // `new Number(1)` is an object, not a number: `typeof` says "object" and `===` compares identities
    Variant { rule: "C116", langs: &["js"], re: r"\bnew\s+(?:Number|String|Boolean)\s*\(", view: View::Code, ..V },
    // the collections from before generics keep every number as an object
    Variant { rule: "C116", langs: &["cs", "vb"], re: r"(?i:\bnew\s+)(?:System\.Collections\.)?(?:ArrayList|Hashtable)\s*\(", view: View::Code, ..V },
    // ----- B024: division by zero -----
    // `%` also formats strings in Python: only the two divisions
    Variant { rule: "B024", langs: &["py"], re: r"(?:[A-Za-z_]\w*|[)\]])\s*//?=?\s*0\s*(?:[;,)\]}:]|[-+*<>=!&|]|$)", ..V },
    // ----- B037: misleading conversion -----
    Variant { rule: "B037", langs: &["java", "cs", "c", "cpp", "objc"], re: r"\(\s*double\s*\)\s*\(\s*(?:[A-Za-z_][\w.\[\]]*|\d+)\s*/\s*(?:[A-Za-z_][\w.\[\]]*|\d+)\s*\)", ..V },
    // the length of a collection divided by a whole number is already rounded down when `ceil` sees it
    Variant { rule: "B037", langs: &["java", "cs"], re: r"\bMath\.(?:Ceiling|ceil)\s*\(\s*[\w.]+\.(?:length|Length|Count|size\s*\(\s*\))\s*/\s*(?:\d+|[\w.]+\.(?:length|Length|Count|size\s*\(\s*\)))\s*\)", ..V },
    Variant { rule: "B037", langs: JVM, re: r"\bBigDecimal\s*\(\s*-?\d*\.\d+[dDfF]?\s*\)", ..V },
    Variant { rule: "B037", langs: &["py"], re: r"\bDecimal\s*\(\s*-?\d*\.\d+\s*\)", ..V },
    // a random number between 0 and 1, cut down to 0
    Variant { rule: "B037", langs: &["java", "groovy", "scala"], re: r"\(\s*(?:int|long)\s*\)\s*Math\.random\s*\(\s*\)", ..V },
    Variant { rule: "B037", langs: &["kt"], re: r"\bMath\.random\s*\(\s*\)\s*\.to(?:Int|Long)\s*\(\s*\)", ..V },
    Variant { rule: "B037", langs: &["js"], re: r"\bMath\.(?:floor|trunc)\s*\(\s*Math\.random\s*\(\s*\)\s*\)|\bparseInt\s*\(\s*Math\.random\s*\(\s*\)\s*\)|~~\s*Math\.random\s*\(\s*\)", ..V },
    Variant { rule: "B037", langs: &["py"], re: r"\bint\s*\(\s*random\.random\s*\(\s*\)\s*\)", ..V },
    Variant { rule: "B037", langs: &["cs"], re: r"\(\s*(?:int|long)\s*\)\s*[\w.]+\.NextDouble\s*\(\s*\)", ..V },
    // ----- B030: wrong comparisons -----
    // `==` compares where the two strings are, not what they say
    Variant { rule: "B030", langs: &["java"], re: r#"[!=]=\s*"|"\s*[!=]=[^=]"#, ..V },
    Variant { rule: "B030", langs: &["c"], re: r#"[!=]=\s*"|"\s*[!=]=[^=]"#, file_not: Some(r"\bstd::|\bnamespace\b|\btemplate\s*<|\bclass\s+\w+|\bQString\b"), ..V },
    Variant { rule: "B030", langs: &["objc"], re: r#"[!=]=\s*@""#, ..V },
    // `x =+ 1` assigns +1; `x += 1` was meant
    Variant { rule: "B030", langs: &["js", "py", "cs", "java", "kt", "go", "php", "rb", "c", "cpp", "objc", "dart", "scala", "groovy", "rs"], re: r#"[\w\])]\s*=[+\-!]\s+[\w("'\x24@]"#, ..V },
    // `flags & MASK == 0` is read as `flags & (MASK == 0)` in these languages
    Variant { rule: "B030", langs: &["js", "c", "cpp", "objc", "php"], re: r"(?:\(|&&|\|\|)\s*!?[\w\x24.\[\]]+(?:->\w+)*\s+&\s+[\w\x24.]+\s*[!=]==?\s*-?[\w\x24.]+\s*(?:\)|&&|\|\|)", ..V },
    // Python reads `a == 1 | b == 2` as `a == (1 | b) == 2`
    Variant { rule: "B030", langs: &["py"], re: r#"[!=]=\s*[\w.]+\s[|&]\s+[\w.]+\s*[!=<>]="#, ..V },
    // ----- C064: comparison with a boolean literal -----
    Variant { rule: "C064", langs: &["py"], re: r"[!=]=\s*(?:True|False)\b", not: Some(r"\b(?:filter|where|query|select|and_|or_|having|join|loc|iloc)\b|\[[^\]]*[!=]=\s*(?:True|False)"), ..V },
    Variant { rule: "C064", langs: &["objc"], re: r"[!=]=\s*(?:YES|true)\b", ..V },
    // ----- C096: redundant expressions -----
    Variant { rule: "C096", langs: &["py"], re: r"(?:^|[(,:]|[^=!<>]=|\b(?:return|if|while|elif|and|or)\b)\s*([A-Za-z_][\w.]*)\s+(?:and|or)\s+\1\s*(?:[:),\]}]|\b(?:and|or|else)\b|$)", ..V },
    // `x - x`, `x / x`, `x % x`
    Variant { rule: "C096", langs: &["js", "cs", "java", "kt", "go", "php", "swift", "c", "cpp", "objc", "dart", "scala", "groovy", "rs", "py", "rb"], re: r"(?:^|[(,;{}]|[^=!<>+\-*/%&|^]=|\breturn\b)\s*([A-Za-z_][\w.]*)\s*[-/%]\s*\1\s*(?:[;),\]}]|$)", file_not: Some(r"(?i)\bnan\b"), ..V },
    // `if (!!x)`: the condition already turns the value into true or false
    Variant { rule: "C096", langs: &["js", "c", "cpp", "php", "objc"], re: r"\b(?:if|while)\s*\(\s*!!\s*[\w.\x24>\-\[\]]+\s*\)", ..V },
    // `!(a == b)` for `a != b`; not where `!=` is defined by the programmer, who writes it exactly this way
    Variant {
        rule: "C096",
        langs: &["js", "java", "c", "php", "dart", "kt", "go", "groovy"],
        re: r#"[\s(=,;&|?:{\[]!\s*\(\s*[\w.\x24\[\]]+\s*(?:===?|!==?)\s*(?:[\w.\x24\[\]-]+|"[^"]*"|'[^']*')\s*\)"#,
        ..V
    },
    // adding zero, multiplying by one
    Variant { rule: "C096", langs: &["js", "cs", "java", "kt", "go", "php", "swift", "c", "cpp", "objc", "dart", "scala", "groovy", "rs", "py", "rb"], re: r"[\w\])]\s*(?:[-+]=\s*0|[*/]=\s*1)\s*(?:[;)]|$)", ..V },
    Variant { rule: "C096", langs: &["js", "cs", "java", "kt", "go", "php", "swift", "c", "cpp", "objc", "dart", "scala", "groovy", "rs", "py", "rb"], re: r"\b([A-Za-z_][\w.]*)\s*=\s*\1\s*(?:[-+]\s*0|[*/]\s*1)\s*(?:;|$)", ..V },
    // `x ? true : false`
    Variant { rule: "C096", langs: &["js", "cs", "java", "c", "cpp", "php", "dart", "objc", "groovy", "swift"], re: r"\?\s*(?:true\s*:\s*false|false\s*:\s*true)\b", not: Some(r"\bextends\b|\btype\s+\w+"), ..V },
    Variant { rule: "C096", langs: &["py"], re: r"\bTrue\s+if\s[^\n]*?\selse\s+False\b|\bFalse\s+if\s[^\n]*?\selse\s+True\b", ..V },
    // `c ? a : a`: both answers are the same
    Variant { rule: "C096", langs: &["js", "cs", "java", "c", "cpp", "php", "dart", "objc", "groovy", "swift"], re: r"[^?]\?\s*([\w.\x24]+)\s*:\s*\1\s*(?:[;),\]}]|$)", ..V },
    // ----- B041: return inside finally -----
    Variant {
        rule: "B041",
        langs: &["py"],
        re: r"(?m)^([ \t]*)finally[ \t]*:[ \t]*\r?\n(?:\1[ \t]+[^\n]*\r?\n|[ \t]*\r?\n)*?\1[ \t]+return\b",
        file_has: Some(r"\bfinally\b"),
        multi: true,
        ..V
    },
    // ----- C057: generic exception thrown -----
    Variant { rule: "C057", langs: JVM, re: r"\bthrow\s+(?:new\s+)?(?:java\.lang\.)?(?:Exception|RuntimeException|Throwable|Error)\s*\(", ..V },
    Variant { rule: "C057", langs: &["py"], re: r"\braise\s+(?:Exception|BaseException)\s*(?:\(|$)", ..V },
    Variant { rule: "C057", langs: &["php"], re: r"\bthrow\s+new\s+\\?(?:Exception|ErrorException)\s*\(", ..V },
    Variant { rule: "C057", langs: &["rb"], re: r"\braise\s+Exception\b", ..V },
    Variant { rule: "C057", langs: &["cpp"], re: r"\bthrow\s+std::exception\s*\(", ..V },
    // ----- C060: catch that only rethrows -----
    Variant {
        rule: "C060",
        langs: &["java", "js", "php", "dart", "kt", "scala", "groovy"],
        re: r"\bcatch\s*\(\s*(?:final\s+)?(?:[\w.\x24\\]+(?:\s*\|\s*[\w.\x24\\]+)*\s+)?\x24?\w+\s*(?::\s*[\w.]+\s*)?\)\s*\{\s*(?:throw\s+\x24?\w+|rethrow)\s*;?\s*\}\s*(?:[^\sc]|c[^a]|ca[^t]|\z)",
        multi: true,
        ..V
    },
    Variant { rule: "C060", langs: &["swift"], re: r"\bcatch\s*\{\s*throw\s+error\s*\}", multi: true, ..V },
    Variant {
        rule: "C060",
        langs: &["py"],
        // the only thing the handler does is raise again, and no other handler comes after it
        re: r"(?m)^([ \t]*)except\b[^\n]*:[ \t]*\r?\n\1[ \t]+raise[ \t]*\r?\n(?!(?:[ \t]*\r?\n)*\1[ \t]+\S)(?!(?:[ \t]*\r?\n)*\1except\b)",
        file_has: Some(r"\bexcept\b"),
        multi: true,
        ..V
    },
    // ----- C061: rethrow that loses the stack -----
    // a new exception built from the message alone: the type and the stack of the first one are gone
    Variant {
        rule: "C061",
        langs: &["cs"],
        re: r"\bcatch\s*\(\s*[\w.<>]+\s+(\w+)\s*\)\s*\{[^{}]*?\bthrow\s+new\s+[\w.<>]+\s*\((?![^;{}]*[(,]\s*(?:\w+\s*:\s*)?\1\s*[,)])[^;{}]*\b\1\.Message\b[^;{}]*\)\s*;",
        file_has: Some(r"\.Message\b"),
        multi: true,
        ..V
    },
    Variant {
        rule: "C061",
        langs: &["java", "groovy"],
        re: r"\bcatch\s*\(\s*(?:final\s+)?[\w.|\s]+\s+(\w+)\s*\)\s*\{[^{}]*?\bthrow\s+new\s+[\w.<>]+\s*\((?![^;{}]*[(,]\s*\1\s*[,)])[^;{}]*\b\1\.get(?:Localized)?Message\s*\(\s*\)[^;{}]*\)\s*;",
        file_has: Some(r"\.get(?:Localized)?Message\s*\("),
        multi: true,
        ..V
    },
    // ----- C104: member that is not implemented -----
    Variant { rule: "C104", langs: &["kt"], re: r"\bTODO\s*\(", ..V },
    Variant { rule: "C104", langs: &["scala"], re: r"(?:=|=>)\s*\?\?\?", ..V },
    Variant { rule: "C104", langs: &["rs"], re: r"\b(?:unimplemented|todo)!\s*\(", ..V },
    Variant { rule: "C104", langs: &["dart"], re: r"\bthrow\s+UnimplementedError\s*\(", ..V },
    Variant { rule: "C104", langs: &["js"], re: r#"\bthrow\s+new\s+Error\s*\(\s*['"`](?i:(?:method\s+)?not\s+(?:yet\s+)?implemented|todo\b)"#, ..VAR },
    Variant { rule: "C104", langs: &["java", "kt", "groovy", "scala"], re: r#"\bthrow\s+(?:new\s+)?(?:UnsupportedOperationException|RuntimeException|IllegalStateException|Error)\s*\(\s*"(?i:not\s+(?:yet\s+)?implemented|todo\b|implement\s+me)"#, ..VAR },
    Variant { rule: "C104", langs: &["go"], re: r#"\bpanic\s*\(\s*"(?i:not\s+(?:yet\s+)?implemented|todo\b|unimplemented|implement\s+me)"#, ..VAR },
    Variant { rule: "C104", langs: &["php"], re: r#"\bthrow\s+new\s+\\?\w*Exception\s*\(\s*['"](?i:not\s+(?:yet\s+)?implemented|todo\b)"#, ..VAR },
    Variant { rule: "C104", langs: &["swift"], re: r#"\bfatalError\s*\(\s*"(?i:not\s+(?:yet\s+)?implemented|todo\b|unimplemented)"#, ..VAR },
    // ----- B062: double-checked locking -----
    Variant {
        rule: "B062",
        langs: &["go"],
        re: r"\bif\s+[\w.]+\s*==\s*nil\s*\{\s*[\w.]+\.Lock\s*\(\s*\)\s*(?:defer\s+[\w.]+\.Unlock\s*\(\s*\)\s*)?if\s+[\w.]+\s*==\s*nil\s*\{",
        file_not: Some(r"\bsync\.Once\b|\batomic\."),
        multi: true,
        ..V
    },
    // ----- B065: lock that protects nothing -----
    Variant {
        rule: "B065",
        langs: JVM,
        re: r#"\bsynchronized\s*\(\s*(?:"|new\b|(?:this\.)?getClass\s*\(\s*\)|Boolean\.(?:TRUE|FALSE)\b|(?:Integer|Long|Short|Byte|Character|Boolean)\.valueOf\s*\(|Any\s*\(\s*\)|Object\s*\(\s*\)|[\w.]+(?:\(\s*\))?\.intern\s*\(\s*\)\s*\))"#,
        ..V
    },
    // an interned string is the same object for every piece of code that interns the same text
    Variant { rule: "B065", langs: &["cs"], re: r"\block\s*\(\s*string\.Intern\s*\(", ..V },
    Variant { rule: "B065", langs: &["py"], re: r"\bwith\s+(?:threading\.|multiprocessing\.|asyncio\.)?(?:R?Lock|Semaphore|BoundedSemaphore)\s*\(\s*\d*\s*\)\s*:", ..V },
    // a guard without a name is gone at the end of its own line
    Variant { rule: "B065", langs: &["cpp"], re: r"^\s*(?:std::)?(?:lock_guard|unique_lock|scoped_lock|shared_lock)\s*(?:<[^<>;]*>)?\s*\(\s*[\w.>\-:]+\s*\)\s*;", ..V },
    Variant { rule: "B065", langs: &["rs"], re: r"\blet\s+_\s*=\s*[\w.]+\.(?:lock|read|write)\s*\(\s*\)", ..V },
    // ----- B066: thread misuse -----
    Variant { rule: "B066", langs: &["kt"], re: r"\bThread\s*\{[^{}]*\}\s*\.run\s*\(\s*\)", ..V },
    // `wait()` guarded by `if`: the condition must be checked again after waking up
    Variant { rule: "B066", langs: &["java"], re: r"\bif\s*\((?:[^(){};]|\([^(){};]*\))*\)\s*\{?\s*(?:[\w.]+\.)?wait\s*\(\s*\d*\s*\)\s*;", multi: true, ..V },
    Variant { rule: "B066", langs: &["cs"], re: r"\b\w*[tT]hread\.(?:Abort|Suspend|Resume)\s*\(|\bThread\.CurrentThread\.(?:Abort|Suspend|Resume)\s*\(", ..V },
    Variant { rule: "B066", langs: &["py"], re: r"\bThread\s*\((?:[^()]|\([^()]*\))*\)\s*\.run\s*\(\s*\)|\b\w*[tT]hread\.run\s*\(\s*\)", ..V },
    // ----- B070: UPDATE or DELETE without WHERE -----
    Variant { rule: "B070", langs: &["sql"], re: r#"(?i)\bupdate\s+[\w.\[\]"`]+\s+set\s+[^;]*?(?:;|\z)"#, not: Some(r"(?i)\bwhere\b"), multi: true, ..V },
    // a whole statement in one string, which nothing is appended to
    Variant {
        rule: "B070",
        langs: &["js", "py", "cs", "java", "kt", "go", "php", "rb", "scala", "groovy", "rs", "dart", "swift"],
        re: r#"["'`]\s*(?:DELETE\s+FROM\s+[\w.\[\]]+|UPDATE\s+[\w.\[\]]+\s+SET\s+[\w.\[\]]+\s*=[^"'`]*?)\s*;?\s*["'`]\s*[,;)]"#,
        not: Some(r"(?i)\bwhere\b"),
        ..VAR
    },
    // ----- B071: equals without hashCode -----
    Variant { rule: "B071", langs: &["java", "groovy"], re: r"\bint\s+hashCode\s*\(\s*\)", not: Some(r"\)\s*;"), file_not: Some(r"\bboolean\s+equals\s*\(|\bclass\s+\w[^{;]*\bextends\b"), ..V },
    // in C# a parent class is told from an interface by its name: `IEquatable` is one, `Entity` the other
    Variant { rule: "B071", langs: &["cs"], re: r"\boverride\s+bool\s+Equals\s*\(\s*object\??\s+\w+\s*\)", file_not: Some(r"\boverride\s+int\s+GetHashCode\s*\(|\bpartial\s+(?:class|struct|record)\b|\bclass\s+\w+[^{;\n]*:\s*(?:[A-HJ-Z]\w*|I[a-z_]\w*)"), ..V },
    Variant { rule: "B071", langs: &["cs"], re: r"\boverride\s+int\s+GetHashCode\s*\(\s*\)", file_not: Some(r"\bEquals\s*\(|\bpartial\s+(?:class|struct|record)\b|\bclass\s+\w+[^{;\n]*:\s*(?:[A-HJ-Z]\w*|I[a-z_]\w*)"), ..V },
    Variant { rule: "B071", langs: &["kt"], re: r"\boverride\s+fun\s+equals\s*\(\s*\w+\s*:\s*Any\?\s*\)", file_not: Some(r"\boverride\s+fun\s+hashCode\s*\(|\bclass\s+\w+[^{\n]*:\s*[\w.<>, ]*\w\s*\("), ..V },
    Variant { rule: "B071", langs: &["scala"], re: r"\boverride\s+def\s+equals\s*\(", file_not: Some(r"\boverride\s+(?:def|val|lazy\s+val)\s+hashCode\b|\bclass\s+\w[^{\n]*\bextends\b"), ..V },
    Variant { rule: "B071", langs: &["dart"], re: r"\bbool\s+operator\s*==\s*\(", file_not: Some(r"\bint\s+get\s+hashCode\b|\bclass\s+\w[^{\n]*\bextends\b"), ..V },
    Variant { rule: "B071", langs: &["rb"], re: r"\bdef\s+eql\?", file_not: Some(r"\bdef\s+hash\b|\bclass\s+\w+\s*<"), ..V },
    // ----- B072: serialization implemented wrong -----
    Variant { rule: "B072", langs: &["cs"], re: r"\bclass\s+\w+(?:<[^<>]*>)?\s*:[^{]*\bISerializable\b", file_not: Some(r"\[\s*(?:System\.)?Serializable(?:Attribute)?\s*[\],(]"), ..V },
    // Java only calls these when they are private
    Variant { rule: "B072", langs: &["java"], re: r"\b(?:public|protected)\s+(?:final\s+)?void\s+(?:writeObject|readObject)\s*\(\s*(?:final\s+)?(?:java\.io\.)?Object(?:Out|In)putStream\b", ..V },
    Variant { rule: "B072", langs: &["java"], re: r"\bserialVersionUID\s*=", not: Some(r"\bstatic\b[^=]*\bfinal\b[^=]*\blong\b|\bfinal\b[^=]*\bstatic\b[^=]*\blong\b"), ..V },
    // ----- C056: public field -----
    Variant {
        rule: "C056",
        langs: &["java"],
        re: r"^\s*public\s+(?:volatile\s+|transient\s+)*[\w.]+(?:<[^;=()]*>)?(?:\[\s*\])*\s+\w+(?:\[\s*\])*\s*(?:=[^=;][^;]*)?;\s*$",
        not: Some(r"\b(?:return|abstract|native|default|throws|final|static)\b"),
        // the fields of an interface are constants
        file_not: Some(r"\b(?:interface|record)\s+\w+"),
        ..V
    },
    Variant { rule: "C056", langs: &["objc"], re: r"^\s*@public\b", ..V },
    // ----- C101: override that only calls the parent -----
    Variant {
        rule: "C101",
        langs: &["java", "groovy"],
        re: r"@Override\s+(?:public|protected)\s+[\w<>\[\],.? ]+\s+(\w+)\s*\([^()]*\)\s*(?:throws\s+[\w., ]+)?\s*\{\s*(?:return\s+)?super\.\1\s*\(\s*(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)?\s*\)\s*;\s*\}",
        file_has: Some(r"\bsuper\."),
        not: Some(r"\b(?:final|synchronized)\b|\b(?:clone|equals|hashCode|toString|finalize)\s*\("),
        multi: true,
        ..V
    },
    Variant {
        rule: "C101",
        langs: &["kt"],
        re: r"(?m)\boverride\s+fun\s+(\w+)\s*\([^()]*\)\s*(?::\s*[\w<>?,. ]+)?\s*(?:\{\s*(?:return\s+)?super\.\1\s*\(\s*(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)?\s*\)\s*\}|=\s*super\.\1\s*\(\s*(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)?\s*\)\s*$)",
        file_has: Some(r"\bsuper\."),
        not: Some(r"\bfinal\b"),
        multi: true,
        ..V
    },
    Variant {
        rule: "C101",
        langs: &["py"],
        re: r"(?m)^([ \t]*)def\s+(\w+)\s*\(\s*self\s*,?\s*([^()]*?)\s*\)\s*(?:->\s*[^:\n]+)?:[ \t]*\r?\n\1[ \t]+(?:return\s+)?super\s*\([^()]*\)\s*\.\2\s*\(\s*\3\s*\)[ \t]*\r?(?:\n(?!(?:[ \t]*\r?\n)*\1[ \t]+\S)|\z)",
        file_has: Some(r"\bsuper\s*\("),
        multi: true,
        ..V
    },
    Variant {
        rule: "C101",
        langs: &["js"],
        re: r"\bconstructor\s*\(\s*([^()]*?)\s*\)\s*\{\s*super\s*\(\s*\1\s*\)\s*;?\s*\}|(?:^|[\s;{}])(\w+)\s*\(([^()]*)\)\s*\{\s*(?:return\s+)?super\.\2\s*\(\s*\3\s*\)\s*;?\s*\}",
        file_has: Some(r"\bsuper\b"),
        multi: true,
        ..V
    },
    Variant {
        rule: "C101",
        langs: &["php"],
        re: r"\bfunction\s+(\w+)\s*\(([^()]*)\)\s*(?::\s*\??[\w\\|]+\s*)?\{\s*(?:return\s+)?parent::\1\s*\(\s*\2\s*\)\s*;\s*\}",
        file_has: Some(r"\bparent::"),
        multi: true,
        ..V
    },
    Variant {
        rule: "C101",
        langs: &["swift"],
        re: r"\boverride\s+func\s+(\w+)\s*\([^()]*\)\s*(?:->\s*[\w<>?\[\]. ]+)?\s*\{\s*(?:return\s+)?super\.\1\s*\(\s*(?:(?:\w+\s*:\s*)?[A-Za-z_]\w*(?:\s*,\s*(?:\w+\s*:\s*)?[A-Za-z_]\w*)*)?\s*\)\s*\}",
        file_has: Some(r"\bsuper\."),
        multi: true,
        ..V
    },
    Variant {
        rule: "C101",
        langs: &["dart"],
        re: r"@override\s+[\w<>?]+\s+(\w+)\s*\(([^()]*)\)\s*(?:\{\s*(?:return\s+)?super\.\1\s*\(\s*(?:(?:\w+\s*:\s*)?[A-Za-z_]\w*(?:\s*,\s*(?:\w+\s*:\s*)?[A-Za-z_]\w*)*)?\s*\)\s*;\s*\}|=>\s*super\.\1\s*\(\s*(?:(?:\w+\s*:\s*)?[A-Za-z_]\w*(?:\s*,\s*(?:\w+\s*:\s*)?[A-Za-z_]\w*)*)?\s*\)\s*;)",
        file_has: Some(r"\bsuper\."),
        multi: true,
        ..V
    },
    Variant { rule: "C101", langs: &["rb"], re: r"(?m)^([ \t]*)def\s+\w+[^\n]*\r?\n\1[ \t]+super[ \t]*\r?\n\1end\b", file_has: Some(r"\bsuper\b"), multi: true, ..V },
    // ----- C102: empty interface or class -----
    Variant { rule: "C102", langs: &["go"], re: r"\btype\s+\w+\s+interface\s*\{\s*\}", multi: true, ..V },
    Variant { rule: "C102", langs: &["py"], re: r"(?m)^[ \t]*class\s+\w+\s*(?:\(\s*\))?:[ \t]*(?:\r?\n[ \t]+)?pass\b", multi: true, ..V },
    // ----- C103: chain of type checks -----
    Variant {
        rule: "C103",
        langs: &["cs"],
        re: r"\bif\s*\([^{};]*?\bis\s+[A-Z][\w.<>]*[^{};]*?\)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*else\s+if\s*\([^{};]*?\bis\s+[A-Z][\w.<>]*[^{};]*?\)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*else\s+if\s*\([^{};]*?\bis\s+[A-Z]",
        multi: true,
        ..V
    },
    Variant {
        rule: "C103",
        langs: &["py"],
        re: r"(?m)^([ \t]*)if\s+isinstance\s*\([^\n]*\r?\n(?:\1[ \t]+[^\n]*\r?\n|[ \t]*\r?\n)*?\1elif\s+isinstance\s*\([^\n]*\r?\n(?:\1[ \t]+[^\n]*\r?\n|[ \t]*\r?\n)*?\1elif\s+isinstance\s*\(",
        file_has: Some(r"\belif\s+isinstance\s*\("),
        multi: true,
        ..V
    },
    // ----- C108: mutable global state -----
    Variant { rule: "C108", langs: &["rs"], re: r"\bstatic\s+mut\s+\w+", ..V },
    Variant {
        rule: "C108",
        langs: &["cs"],
        re: r"^\s*(?:public|internal)\s+static\s+(?:volatile\s+)?[\w.]+(?:<[^;=()]*>)?(?:\[\s*\])?\??\s+\w+\s*(?:=[^=>;][^;]*)?;\s*$",
        not: Some(r"\b(?:readonly|const|event|extern|class|delegate|operator)\b"),
        ..V
    },
    Variant {
        rule: "C108",
        langs: &["java"],
        re: r"^\s*public\s+static\s+(?:volatile\s+|transient\s+)*[\w.]+(?:<[^;=()]*>)?(?:\[\s*\])*\s+\w+(?:\[\s*\])*\s*(?:=[^=;][^;]*)?;\s*$",
        not: Some(r"\b(?:final|abstract|native|class|interface)\b"),
        file_not: Some(r"\binterface\s+\w+"),
        ..V
    },
    Variant {
        rule: "C108",
        langs: &["js"],
        re: r"\b(?:window|globalThis|global)\.[A-Za-z_][\w\x24]*\s*=[^=>]|\(\s*(?:window|globalThis)\s+as\s+any\s*\)\.\w+\s*=[^=>]",
        // handlers and the properties the browser itself defines; `__NAME__` is how a deliberate global is spelled
        not: Some(r"\b(?:window|globalThis|global)\.(?:on\w+|location|name|status|opener|document|dataLayer|__\w+|\x24\w*|jQuery|process|console)\s*="),
        file_has: Some(r"(?m)^\s*(?:import|export)\s"),
        ..V
    },
    Variant { rule: "C108", langs: &["php"], re: r"^\s*global\s+\x24\w+|\x24GLOBALS\s*\[[^\]]+\]\s*=[^=]", ..V },
    Variant { rule: "C108", langs: &["rb"], re: r"(?:^|[^\w\x24])\x24[a-z_]\w*\s*=[^=~]", not: Some(r"\x24(?:stdout|stderr|stdin|PROGRAM_NAME)\b"), ..V },
    // ----- C054: deprecated APIs -----
    // `escape()` the global function, not a helper of the same name
    Variant { rule: "C054", langs: &["js"], re: r"(?:^|[^\w.\x24])(?:un)?escape\s*\(", file_not: Some(r"\bimport\b[^\n]*\b(?:un)?escape\b|\b(?:function|const|let|var)\s+(?:un)?escape\b|\b(?:un)?escape\b[^\n=]*\}\s*=\s*require\b"), ..V },
    Variant {
        rule: "C054",
        langs: &["py"],
        re: r"\bos\.popen\s*\(|@asyncio\.coroutine\b|\.utcnow\s*\(\s*\)|\.utcfromtimestamp\s*\(|\binspect\.getargspec\s*\(|\btime\.clock\s*\(\s*\)|\bplatform\.(?:linux_distribution|dist)\s*\(|\bcollections\.(?:Mapping|MutableMapping|Sequence|MutableSequence|Iterable|Iterator|Callable|Hashable|Sized|Container|Set|MutableSet)\b|\b(?:logging|logger|log|LOGGER|LOG)\.warn\s*\(",
        ..V
    },
    // modules that newer versions of Python no longer ship
    Variant {
        rule: "C054",
        langs: &["py"],
        re: r"^\s*(?:import|from)\s+(?:imp|distutils|cgi|cgitb|asynchat|asyncore|smtpd|telnetlib|imghdr|sndhdr|nntplib|pipes|crypt|spwd|nis|ossaudiodev|audioop|aifc|sunau|uu|xdrlib|msilib|mailcap|pkg_resources)\b|^(?:\w+\s*=\s*)?asyncio\.get_event_loop\s*\(\s*\)",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["cs"],
        re: r"\bnew\s+WebClient\s*\(|\b(?:Http)?WebRequest\.Create(?:Http)?\s*\(|\bnew\s+RNGCryptoServiceProvider\s*\(|\bAssembly\.LoadWithPartialName\s*\(|\bConfigurationSettings\.AppSettings\b|\bEncoding\.UTF7\b|\bDns\.(?:GetHostByName|GetHostByAddress|Resolve)\s*\(|\bIHostingEnvironment\b",
        ..V
    },
    Variant {
        rule: "C054",
        langs: JVM,
        re: r"\bprotected\s+void\s+finalize\s*\(\s*\)|\b(?:System|Runtime)\.runFinalizersOnExit\s*\(|\.class\.newInstance\s*\(\s*\)|\bClass\.forName\s*\((?:[^()]|\([^()]*\))*\)\s*\.newInstance\s*\(\s*\)|\b(?:clazz|cls|klass|aClass)\.newInstance\s*\(\s*\)|\bURL(?:En|De)coder\.(?:en|de)code\s*\(\s*[^,()]+\)|\bSystem\.[gs]etSecurityManager\s*\(|\bnew\s+Date\s*\([^()]*\)\s*\.get(?:Year|Month|Day|Date|Hours|Minutes|Seconds)\s*\(\s*\)|\bextends\s+AsyncTask\b|\bCharacter\.isSpace\s*\(",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["kt"],
        re: r"\.(?:toUpperCase|toLowerCase|capitalize|decapitalize)\s*\(\s*\)|\bimport\s+kotlinx\.android\.synthetic\.|\bAsyncTask\s*<[^<>]*>\s*\(\s*\)|\bprotected\s+fun\s+finalize\s*\(\s*\)",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["php"],
        re: r"(?:^|[^\w>\x24:\\])(?:ereg|eregi|ereg_replace|eregi_replace|spliti|sql_regcase|create_function|each|money_format|utf8_encode|utf8_decode|get_magic_quotes_gpc|get_magic_quotes_runtime|set_magic_quotes_runtime|session_register|session_unregister|session_is_registered|call_user_method|call_user_method_array|mcrypt_\w+|mysql_\w+|strftime|gmstrftime|is_real|hebrevc|convert_cyr_string|restore_include_path)\s*\(|\bFILTER_SANITIZE_(?:STRING|STRIPPED|MAGIC_QUOTES)\b",
        not: Some(r"\bfunction\s+\w+\s*\("),
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["rb"],
        re: r"\b(?:File|Dir)\.exists\?|\bURI\.(?:escape|encode|unescape|decode)\b|\b(?:Fixnum|Bignum)\b|\b(?:before|after|around|skip_before|skip_after|skip_around|prepend_before|append_before)_filter\b|\.update_attributes!?[\s(]|\bBigDecimal\.new\s*\(",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["go"],
        re: r"\bioutil\.(?:ReadAll|ReadFile|WriteFile|ReadDir|TempDir|TempFile|NopCloser|Discard)\b|\bstrings\.Title\s*\(|\brand\.Seed\s*\(|\bos\.SEEK_(?:SET|CUR|END)\b|\breflect\.(?:SliceHeader|StringHeader)\b|\bgrpc\.WithInsecure\s*\(",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["swift"],
        re: r"\b(?:UIWebView|NSURLConnection|UIAlertView|UIActionSheet|UISearchDisplayController|ALAssetsLibrary|UIPopoverController|MPMoviePlayerController)\b|\baddingPercentEscapes\s*\(|\bNSKeyedUnarchiver\.unarchiveObject\s*\(|\bUIApplication\.shared\.(?:keyWindow\b|openURL\s*\(|statusBarOrientation\b)",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["objc"],
        re: r"\b(?:UIWebView|NSURLConnection|UIAlertView|UIActionSheet|UISearchDisplayController|ALAssetsLibrary|UIPopoverController|MPMoviePlayerController)\b|\bstringByAddingPercentEscapesUsingEncoding\b|\bunarchiveObjectWith(?:Data|File)\s*:",
        ..V
    },
    Variant {
        rule: "C054",
        langs: &["cpp"],
        re: r"\b(?:std::)?auto_ptr\s*<|\bstd::random_shuffle\s*\(|\bstd::(?:bind1st|bind2nd|ptr_fun|mem_fun|mem_fun_ref|unary_function|binary_function)\b|\bstd::[io]?strstream\b|\)\s*(?:const\s*)?throw\s*\(\s*\)|\bregister\s+(?:unsigned\s+|const\s+)?(?:int|char|long|short|float|double|size_t)\b",
        ..V
    },
    Variant { rule: "C054", langs: &["c", "cpp", "objc"], re: r"\b(?:bzero|bcopy|bcmp|usleep|gethostbyname|gethostbyaddr|getwd|ftime|getpass)\s*\(", ..V },
    Variant {
        rule: "C054",
        langs: &["dart"],
        re: r"\b(?:FlatButton|RaisedButton|OutlineButton|WillPopScope)\s*\(|\bScaffold\.of\s*\([^()]*\)\s*\.(?:showSnackBar|hideCurrentSnackBar|removeCurrentSnackBar)\s*\(|\bnew\s+List\s*\(\s*\)|=\s*List(?:<[^<>]*>)?\s*\(\s*\)|\bMediaQuery\.of\s*\([^()]*\)\s*\.textScaleFactor\b",
        ..V
    },
    Variant { rule: "C054", langs: &["scala"], re: r"\bJavaConversions\b|\bcollection\.JavaConverters\b|\bdef\s+\w+\s*(?:\[[^\]]*\])?\s*(?:\([^()]*\))*\s*\{\s*$", ..V },
    // Gradle configurations that Gradle 7 removed
    Variant {
        rule: "C054",
        langs: &["groovy", "kt"],
        re: r#"^\s*(?:compile|testCompile|runtime|testRuntime|androidTestCompile|provided)\s*[( ]\s*(?:['"]|project\s*\(|files\s*\(|fileTree\s*\()|^\s*jcenter\s*\(\s*\)"#,
        file_has: Some(r"\b(?:dependencies|repositories|plugins|buildscript)\s*\{"),
        ..V
    },
    // ----- C062: commented-out code -----
    // three lines in a row, because a line of Python does not end in a way that prose never does
    Variant {
        rule: "C062",
        langs: &["py"],
        re: concat!(
            r"(?m)^[ \t]*#[ \t]?(?:(?:def|class|if|elif|for|while|with|try|except|else)\b[^\n#]*:|(?:from\s+[\w.]+\s+import\s+[\w., *]+|import\s+[\w.]+(?:\s+as\s+\w+)?)|[\w.\[\]]+\s*(?:[-+*/]?=)\s*[\w.\[({'\x22-][^\n#]*[\w)\]}'\x22]|[\w.]+\((?:[^\n()#]|\([^\n()#]*\))*\))[ \t]*\r?\n",
            r"[ \t]*#[ \t]*(?:(?:def|class|if|elif|for|while|with|try|except|else)\b[^\n#]*:|(?:from\s+[\w.]+\s+import\s+[\w., *]+|import\s+[\w.]+(?:\s+as\s+\w+)?)|[\w.\[\]]+\s*(?:[-+*/]?=)\s*[\w.\[({'\x22-][^\n#]*[\w)\]}'\x22]|[\w.]+\((?:[^\n()#]|\([^\n()#]*\))*\))[ \t]*\r?\n",
            r"[ \t]*#[ \t]*(?:(?:def|class|if|elif|for|while|with|try|except|else)\b[^\n#]*:|(?:from\s+[\w.]+\s+import\s+[\w., *]+|import\s+[\w.]+(?:\s+as\s+\w+)?)|[\w.\[\]]+\s*(?:[-+*/]?=)\s*[\w.\[({'\x22-][^\n#]*[\w)\]}'\x22]|[\w.]+\((?:[^\n()#]|\([^\n()#]*\))*\))[ \t]*$"
        ),
        multi: true,
        ..VAR
    },
    // ----- C063: nested conditional expression -----
    Variant { rule: "C063", langs: &["py"], re: r"\bif\s[^\n,]*\selse\s[^\n,:]*\sif\s[^\n]*\selse\b", not: Some(r"^\s*(?:el)?if\b"), ..V },
    // ----- C065: if that returns true or false -----
    Variant { rule: "C065", langs: &["go", "swift", "rs"], re: r"\bif\s+[^{};\n]+\{\s*return\s+(?:true|false)\s*;?\s*\}\s*else\s*\{\s*return\s+(?:true|false)\b", multi: true, ..V },
    Variant { rule: "C065", langs: &["rs"], re: r"\bif\s+[^{};\n]+\{\s*(?:true|false)\s*\}\s*else\s*\{\s*(?:true|false)\s*\}", multi: true, ..V },
    Variant {
        rule: "C065",
        langs: &["kt", "scala"],
        re: r"\bif\s*\((?:[^(){};\n]|\([^(){};\n]*\))*\)\s*(?:\{\s*)?(?:return\s+)?(?:true|false)\s*(?:\}\s*)?else\s*(?:\{\s*)?(?:return\s+)?(?:true|false)\b",
        multi: true,
        ..V
    },
    Variant {
        rule: "C065",
        langs: &["py"],
        re: r"(?m)^([ \t]*)if\s[^\n]*:[ \t]*\r?\n\1[ \t]+return[ \t]+(?:True|False)[ \t]*\r?\n\1else[ \t]*:[ \t]*\r?\n\1[ \t]+return[ \t]+(?:True|False)\b",
        file_has: Some(r"\breturn\s+(?:True|False)\b"),
        multi: true,
        ..V
    },
    // ----- C073: wildcard import -----
    // `from _heapq import *` and `from .events import *` are how a module re-exports another: left alone
    Variant { rule: "C073", langs: &["py"], re: r"^\s*from\s+[A-Za-z][\w.]*\s+import\s+\*", ..V },
    // Go's "dot import" puts every name of the package in this file
    Variant { rule: "C073", langs: &["go"], re: r#"^\s*(?:import\s+)?\.\s+"[^"]*"\s*$"#, ..V },
    // ----- C074: builtin shadowed -----
    Variant { rule: "C074", langs: &["js"], re: r"^\s*(?:undefined|NaN|Infinity)\s*=[^=>]|\b(?:var|let|const|function)\s+(?:undefined|NaN|Infinity|arguments|eval)\b", ..V },
    Variant { rule: "C074", langs: &["go"], re: r"(?:^|[\s,(])(?:len|cap|new|make|append|copy|delete|close|panic|recover|print|println|string|int|bool|byte|rune|error|true|false|nil|iota)\s*(?:,\s*\w+\s*)*:=", ..V },
    // ----- C080: listener, receiver or timer never released -----
    Variant { rule: "C080", langs: &["js"], re: r"\bsetInterval\s*\(", file_has: Some(r"@Component\b|@Directive\b|\buseEffect\s*\(|\bcomponentDidMount\s*\(|\bconnectedCallback\s*\(|\bonMounted\s*\("), file_not: Some(r"\bclearInterval\b"), ..V },
    Variant { rule: "C080", langs: &["java", "kt"], re: r"\bregisterReceiver\s*\(", file_not: Some(r"\bunregisterReceiver\b"), ..V },
    Variant { rule: "C080", langs: &["java", "kt"], re: r"\.registerListener\s*\(", file_has: Some(r"\bSensorManager\b"), file_not: Some(r"\bunregisterListener\b"), ..V },
    Variant { rule: "C080", langs: &["java", "kt"], re: r"\.requestLocationUpdates\s*\(", file_not: Some(r"\bremove(?:Location)?Updates\b"), ..V },
    Variant { rule: "C080", langs: &["swift"], re: r"\bTimer\.scheduledTimer\s*\(", not: Some(r"repeats\s*:\s*false"), file_not: Some(r"\.invalidate\s*\("), ..V },
    Variant { rule: "C080", langs: &["swift"], re: r"\.addObserver\s*\(\s*forName\b", file_not: Some(r"\bremoveObserver\b"), ..V },
    Variant { rule: "C080", langs: &["go"], re: r"\btime\.NewTicker\s*\(", file_not: Some(r"\.Stop\s*\(\s*\)"), ..V },
    Variant {
        rule: "C080",
        langs: &["dart"],
        re: r"=\s*(?:AnimationController|TextEditingController|ScrollController|PageController|TabController|FocusNode|StreamController(?:<[^<>]*>)?(?:\.broadcast)?)\s*\(",
        file_has: Some(r"\bextends\s+State\s*<"),
        file_not: Some(r"\.dispose\s*\(\s*\)|\.close\s*\(\s*\)"),
        ..V
    },
    Variant { rule: "C080", langs: &["dart"], re: r"\.listen\s*\(|\bTimer\.periodic\s*\(", file_has: Some(r"\bextends\s+State\s*<"), file_not: Some(r"\.cancel\s*\(\s*\)"), ..V },
    // ----- C081: owned resource in a class that cannot release it -----
    Variant {
        rule: "C081",
        langs: &["java"],
        re: r"^\s*private\s+(?:final\s+)?(?:FileInputStream|FileOutputStream|BufferedReader|BufferedWriter|InputStreamReader|OutputStreamWriter|PrintWriter|FileReader|FileWriter|RandomAccessFile|Scanner|Socket|ServerSocket|DatagramSocket|ExecutorService|ScheduledExecutorService)\s+\w+\s*=\s*(?:new\b|Executors\.)",
        file_not: Some(r"\b(?:Auto)?Closeable\b|\bclose\s*\(\s*\)|\bshutdown(?:Now)?\s*\(\s*\)|@PreDestroy\b"),
        ..V
    },
    // ----- C082: object that should be reused -----
    // serializer options built for one call: the cache they hold is thrown away with them
    Variant { rule: "C082", langs: &["cs"], re: r"\bJsonSerializer\.(?:Serialize|Deserialize)(?:Async)?(?:<[^<>]*>)?\s*\([^;]*\bnew\s+JsonSerializerOptions\b", ..V },
    Variant { rule: "C082", langs: &["java"], re: r"(?:\bOkHttpClient|\bvar)\s+\w+\s*=\s*new\s+OkHttpClient\s*\(\s*\)", not: Some(r"\b(?:static|private|protected|public|final)\b"), ..V },
    // ----- C094: pipelines that do more work than they need -----
    Variant {
        rule: "C094",
        langs: &["java"],
        re: r"\.stream\s*\(\s*\)\s*\.(?:forEach\s*\(|collect\s*\(\s*Collectors\.toList\s*\(\s*\)\s*\)|toList\s*\(\s*\))|\.filter\s*\((?:[^()]|\([^()]*\))*\)\s*\.find(?:First|Any)\s*\(\s*\)\s*\.isPresent\s*\(\s*\)|\.count\s*\(\s*\)\s*(?:>\s*0|==\s*0|!=\s*0)\s*[;)&|?:,]|\.collect\s*\(\s*Collectors\.toList\s*\(\s*\)\s*\)\s*\.(?:size|stream|isEmpty)\s*\(\s*\)",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["js"],
        re: r"\.filter\s*\((?:[^()]|\([^()]*\))*\)\s*(?:\[\s*0\s*\]|\.length\s*(?:>\s*0|!==?\s*0|===?\s*0|>=\s*1)\s*[;)&|?:,]|\.(?:shift|pop)\s*\(\s*\))|\.map\s*\((?:[^()]|\([^()]*\))*\)\s*\.flat\s*\(\s*\)|\bJSON\.parse\s*\(\s*JSON\.stringify\s*\(",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["py"],
        re: r"\blen\s*\(\s*list\s*\(\s*filter\s*\(|\bsorted\s*\((?:[^()]|\([^()]*\))*\)\s*\[\s*(?:0|-1)\s*\]|\b(?:any|all|sum|min|max|sorted|tuple|set|frozenset)\s*\(\s*\[[^\[\]]*\bfor\b[^\[\]]*\]\s*[,)]|\bfor\s+\w+\s+in\s+[\w.]+\.readlines\s*\(\s*\)\s*:",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["kt"],
        re: r"\.filter\s*\{[^{}]*\}\s*\.(?:first|firstOrNull|last|lastOrNull|single|singleOrNull|count|any|none|isEmpty|isNotEmpty)\s*\(\s*\)|\.map\s*\{[^{}]*\}\s*\.filterNotNull\s*\(\s*\)",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["swift"],
        re: r"\.filter\s*\{[^{}]*\}\s*\.(?:first\b|isEmpty\b|count\s*(?:>\s*0|==\s*0|!=\s*0))|\.sorted\s*\([^()]*\)\s*\.(?:first|last)\b",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["rb"],
        re: r"\.select\s*\{[^{}]*\}\s*\.(?:first|count|size|length)\b|\.map\s*\{[^{}]*\}\s*\.flatten\b|\.reverse\.each\b|\.shuffle\.first\b|\.sort\.(?:first|last)\b",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["go"],
        re: r"\bstrings\.Index\s*\((?:[^()]|\([^()]*\))*\)\s*(?:!=\s*-1|>=\s*0|>\s*-1|==\s*-1|<\s*0)|\bbytes\.Compare\s*\((?:[^()]|\([^()]*\))*\)\s*[!=]=\s*0|\bstrings\.To(?:Lower|Upper)\s*\([^()]*\)\s*[!=]=\s*strings\.To(?:Lower|Upper)\s*\(",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["dart"],
        re: r"\.where\s*\((?:[^()]|\([^()]*\))*\)\s*\.(?:first|last|single|isEmpty|isNotEmpty|length)\b|\.toList\s*\(\s*\)\s*\.length\b",
        ..V
    },
    Variant {
        rule: "C094",
        langs: &["scala"],
        re: r"\.filter\s*\((?:[^()]|\([^()]*\))*\)\s*\.(?:headOption|size|length|isEmpty|nonEmpty)\b|\.map\s*\((?:[^()]|\([^()]*\))*\)\s*\.flatten\b|\.sort(?:ed|By\s*\((?:[^()]|\([^()]*\))*\))\s*\.(?:head|last)\b",
        ..V
    },
    // ----- C095: conversions and copies that change nothing -----
    Variant { rule: "C095", langs: &["cs"], re: r"\.To(?:List|Array)\s*\(\s*\)\s*\.To(?:List|Array|HashSet)\s*\(\s*\)|\bnameof\s*\([^()]*\)\s*\.ToString\s*\(\s*\)|\.Select\s*\(\s*(\w+)\s*=>\s*\1\s*\)", ..V },
    Variant {
        rule: "C095",
        langs: &["java", "groovy"],
        re: r#"\bnew\s+String\s*\(\s*"[^"]*"\s*\)|\bnew\s+(?:Integer|Long|Double|Float|Short|Byte|Boolean|Character)\s*\((?:[^(),]|\([^()]*\))+\)|\bString\.valueOf\s*\(\s*"[^"]*"\s*\)|\b(?:Integer|Long|Double|Float|Short|Byte|Boolean)\.valueOf\s*\((?:[^()]|\([^()]*\))*\)\s*\.(?:int|long|double|float|short|byte|boolean)Value\s*\(\s*\)|\bOptional\.ofNullable\s*\([^()]*\)\s*\.is(?:Present|Empty)\s*\(\s*\)"#,
        ..V
    },
    Variant { rule: "C095", langs: &["py"], re: r#"\b(str|int|float|list|tuple|set|dict|bool|sorted)\s*\(\s*\1\s*\(|\blist\s*\(\s*sorted\s*\(|\bsorted\s*\(\s*list\s*\(|\b(?:set|tuple)\s*\(\s*list\s*\(|\bstr\s*\(\s*(?:"[^"]*"|'[^']*')\s*\)|\[\s*(\w+)\s+for\s+\2\s+in\s+[\w.()]+\s*\]"#, ..V },
    Variant {
        rule: "C095",
        langs: &["js"],
        re: r"\[\s*\.\.\.\s*[\w.]+\s*\]\s*\.slice\s*\(\s*\)|\.slice\s*\(\s*\)\s*\.(?:map|filter|slice|concat|some|every|find|findIndex|includes|indexOf|join|flat|flatMap)\s*\(|\bBoolean\s*\(\s*!!|!!\s*Boolean\s*\(|\bnew\s+(?:String|Number|Boolean)\s*\(|\bNumber\s*\(\s*parse(?:Int|Float)\s*\(",
        ..V
    },
    Variant { rule: "C095", langs: &["go"], re: r"\bstring\s*\(\s*\[\]byte\s*\(|\[\]byte\s*\(\s*string\s*\(", ..V },
    Variant { rule: "C095", langs: &["php"], re: r"\b(strval|intval|floatval|boolval|array_values)\s*\(\s*\1\s*\(", ..V },
    Variant { rule: "C095", langs: &["rb"], re: r#"\.(to_s|to_a|to_i|to_f|to_sym|to_h)\.\1\b|"\s*\.to_s\b"#, ..V },
    Variant { rule: "C095", langs: &["scala"], re: r"\.(toList|toSeq|toString|toSet|toMap|toArray|toVector)\.\1\b", ..V },
    Variant { rule: "C095", langs: &["cpp"], re: r"\bstd::string\s*\(\s*\w+\.c_str\s*\(\s*\)\s*\)", ..V },
    Variant { rule: "C095", langs: &["dart"], re: r"\.toList\s*\(\s*\)\s*\.toList\s*\(\s*\)", ..V },
    // ----- C111: test skipped without saying why -----
    // read with the comments in place: a reason given in a comment on the same line is a reason
    Variant { rule: "C111", langs: &["cs"], re: r#"\[\s*Ignore\s*(?:\(\s*(?:"")?\s*\))?\s*\]\s*$|\bSkip\s*=\s*"""#, file_has: Some(CS_TEST), ..VAR },
    Variant { rule: "C111", langs: JVM, re: r#"@(?:Ignore|Disabled)\s*(?:\(\s*(?:"")?\s*\))?\s*$"#, file_has: Some(JVM_TEST), ..VAR },
    Variant { rule: "C111", langs: &["py"], re: r"@(?:pytest\.mark\.skip|pytest\.mark\.xfail|unittest\.skip)\s*(?:\(\s*\))?\s*$|\bpytest\.skip\s*\(\s*\)\s*$", ..VAR },
    Variant { rule: "C111", langs: &["rs"], re: r"#\[\s*ignore\s*\]\s*$", ..VAR },
    Variant { rule: "C111", langs: &["go"], re: r"\bt\.Skip(?:Now)?\s*\(\s*\)\s*$", file_has: Some(GO_TEST), ..VAR },
    Variant { rule: "C111", langs: &["php"], re: r"\bmarkTestSkipped\s*\(\s*\)|\bmarkTestIncomplete\s*\(\s*\)", ..V },
    Variant { rule: "C111", langs: &["rb"], re: r"^\s*(?:xit|xdescribe|xcontext|xspecify)\b|^\s*(?:skip|pending)\s*$", ..V },
    Variant { rule: "C111", langs: &["swift"], re: r"\bXCTSkip\s*\(\s*\)|\bfunc\s+(?:x|disabled_?|DISABLED_?)test\w*\s*\(", ..V },
    Variant { rule: "C111", langs: &["dart"], re: r"\bskip\s*:\s*true\b", file_has: Some(r"\btest(?:Widgets)?\s*\("), ..V },
    Variant { rule: "C111", langs: &["cpp"], re: r"\bTEST(?:_F|_P)?\s*\(\s*\w+\s*,\s*DISABLED_\w+", ..V },
    // ----- C112: only one test is run -----
    Variant { rule: "C112", langs: &["rb"], re: r"^\s*(?:fit|fdescribe|fcontext)\b|\bfocus:\s*true\b|,\s*:focus\b", ..V },
    Variant { rule: "C112", langs: &["dart"], re: r"\bsolo\s*:\s*true\b", file_has: Some(r"\btest(?:Widgets)?\s*\("), ..V },
    Variant { rule: "C112", langs: &["php"], re: r"\)\s*->only\s*\(\s*\)", file_has: Some(r"\b(?:it|test)\s*\("), ..V },
    // ----- C113: assertion that checks nothing, or says less than it could -----
    Variant {
        rule: "C113",
        langs: JVM,
        re: r"\bassertTrue\s*\(\s*true\s*\)|\bassertFalse\s*\(\s*false\s*\)|\bassert(?:Equals|Same)\s*\(\s*([\w.]+)\s*,\s*\1\s*\)|\bassertTrue\s*\(\s*[^(),]+\s*==\s*[^(),]+\)|\bassert(?:True|False)\s*\(\s*[\w.]+\.equals\s*\(",
        file_has: Some(JVM_TEST),
        ..V
    },
    // JUnit and kotlin.test take the expected value first (TestNG does not)
    Variant {
        rule: "C113",
        langs: JVM,
        re: r#"\bassertEquals\s*\(\s*[a-z][\w.]*(?:\([^()]*\))?\s*,\s*(?:-?\d[\w.]*|"[^"]*"|true|false|null)\s*\)"#,
        not: Some(r"\(\s*expect"),
        file_has: Some(JVM_TEST),
        file_not: Some(r"org\.testng"),
        ..V
    },
    Variant {
        rule: "C113",
        langs: &["cs"],
        re: r"\bAssert\.(?:True|IsTrue)\s*\(\s*true\s*\)|\bAssert\.(?:False|IsFalse)\s*\(\s*false\s*\)|\bAssert\.(?:Equal|AreEqual|AreSame|Same)\s*\(\s*([\w.]+)\s*,\s*\1\s*\)|\bAssert\.(?:True|IsTrue)\s*\(\s*[^(),]+\s*==\s*[^(),]+\)|\bAssert\.(?:True|IsTrue)\s*\(\s*[\w.]+\.Equals\s*\(",
        file_has: Some(CS_TEST),
        ..V
    },
    Variant {
        rule: "C113",
        langs: &["cs"],
        re: r#"\bAssert\.(?:Equal|AreEqual)\s*\(\s*[a-z][\w.]*(?:\([^()]*\))?\s*,\s*(?:-?\d[\w.]*|"[^"]*"|true|false|null)\s*\)"#,
        not: Some(r"\(\s*expect"),
        file_has: Some(CS_TEST),
        ..V
    },
    Variant {
        rule: "C113",
        langs: &["py"],
        re: r"^\s*assert\s+True\s*(?:,|$)|\bself\.assertTrue\s*\(\s*True\s*\)|\bself\.assertFalse\s*\(\s*False\s*\)|\bself\.assertEqual\s*\(\s*([\w.]+)\s*,\s*\1\s*\)|^\s*assert\s+([\w.]+)\s*==\s*\2\s*$|\bself\.assertTrue\s*\(\s*[^(),]+\s*==\s*[^(),]+\)",
        ..V
    },
    Variant {
        rule: "C113",
        langs: &["go"],
        re: r"\b(?:assert|require)\.True\s*\(\s*t\s*,\s*true\s*\)|\b(?:assert|require)\.Equal\s*\(\s*t\s*,\s*([\w.]+)\s*,\s*\1\s*\)|\b(?:assert|require)\.True\s*\(\s*t\s*,\s*[^(),]+\s*==\s*[^(),]+\)",
        file_has: Some(GO_TEST),
        ..V
    },
    Variant { rule: "C113", langs: &["rs"], re: r"\bassert!\s*\(\s*true\s*\)|\bassert_eq!\s*\(\s*([\w.]+)\s*,\s*\1\s*\)", ..V },
    Variant { rule: "C113", langs: &["php"], re: r"\bassertTrue\s*\(\s*true\s*\)|\bassertFalse\s*\(\s*false\s*\)|\bassert(?:Equals|Same)\s*\(\s*(\x24[\w>-]+)\s*,\s*\1\s*\)", ..V },
    Variant { rule: "C113", langs: &["rb"], re: r"\bexpect\s*\(\s*true\s*\)\s*\.to\s+(?:be|eq)\b|\bassert\s+true\s*$|\bassert_equal\s+true\s*,\s*true\b", ..V },
    Variant { rule: "C113", langs: &["swift"], re: r"\bXCTAssert(?:True)?\s*\(\s*true\s*\)|\bXCTAssertEqual\s*\(\s*([\w.]+)\s*,\s*\1\s*\)", ..V },
    Variant { rule: "C113", langs: &["dart"], re: r"\bexpect\s*\(\s*true\s*,\s*(?:true|isTrue)\s*\)|\bexpect\s*\(\s*([\w.]+)\s*,\s*\1\s*\)", file_has: Some(r"\btest(?:Widgets)?\s*\("), ..V },
    Variant { rule: "C113", langs: &["cpp"], re: r"\b(?:ASSERT|EXPECT)_TRUE\s*\(\s*true\s*\)|\b(?:ASSERT|EXPECT)_EQ\s*\(\s*([\w.]+)\s*,\s*\1\s*\)", ..V },
    // ----- C114: habits that make tests slow, flaky or blind -----
    Variant { rule: "C114", langs: JVM, re: r"^\s*(?:Thread\.sleep\s*\(\s*\d{3,}|TimeUnit\.(?:SECONDS|MINUTES)\.sleep\s*\(\s*\d)", file_has: Some(JVM_TEST), ..V },
    Variant { rule: "C114", langs: &["cs"], re: r"^\s*(?:Thread\.Sleep|await\s+Task\.Delay)\s*\(\s*(?:\d{3,}|TimeSpan\.From(?:Seconds|Minutes)\s*\()", file_has: Some(CS_TEST), ..V },
    Variant { rule: "C114", langs: &["py"], re: r"^\s*(?:time\.sleep|await\s+asyncio\.sleep)\s*\(\s*(?:[1-9]\d*(?:\.\d+)?|0?\.[1-9]\d*)\s*\)", file_has: Some(PY_TEST), ..V },
    Variant { rule: "C114", langs: &["go"], re: r"^\s*time\.Sleep\s*\(\s*(?:(?:\d+\s*\*\s*)?time\.(?:Second|Minute)|\d{3,}\s*\*\s*time\.Millisecond)", file_has: Some(GO_TEST), ..V },
    Variant { rule: "C114", langs: &["rb"], re: r"^\s*sleep[\s(]\s*(?:[1-9]|0?\.[1-9])", file_has: Some(r"\b(?:describe|it|context)\s|RSpec|Minitest"), ..V },
    Variant { rule: "C114", langs: &["rs"], re: r"^\s*(?:std::)?thread::sleep\s*\(\s*(?:std::time::)?Duration::from_(?:secs\s*\(\s*[1-9]|millis\s*\(\s*\d{3,})", file_has: Some(r"#\[(?:tokio::)?test\b"), ..V },
    Variant { rule: "C114", langs: &["swift"], re: r"^\s*(?:Thread\.sleep\s*\(|sleep\s*\(\s*[1-9]|usleep\s*\(\s*\d{6,})", file_has: Some(r"\bXCTestCase\b|@Test\b"), ..V },
    Variant { rule: "C114", langs: &["php"], re: r"^\s*(?:sleep\s*\(\s*[1-9]|usleep\s*\(\s*\d{6,})", file_has: Some(r"\bTestCase\b"), ..V },
    Variant {
        rule: "C114",
        langs: &["dart"],
        re: r"^\s*(?:sleep|await\s+Future\.delayed)\s*\(\s*(?:const\s+)?Duration\s*\(\s*(?:seconds\s*:\s*[1-9]|milliseconds\s*:\s*\d{3,})",
        file_has: Some(r"\btest(?:Widgets)?\s*\("),
        ..V
    },
    // every error is caught and the test goes on as if nothing had happened
    Variant {
        rule: "C114",
        langs: &["java", "kt", "groovy"],
        re: r"\bcatch\s*\(\s*(?:final\s+)?(?:(?:Exception|Throwable)\s+\w+|\w+\s*:\s*(?:Exception|Throwable))\s*\)\s*\{\s*(?:\w+\.printStackTrace\s*\(\s*\)\s*;?\s*)?\}",
        file_has: Some(JVM_TEST),
        multi: true,
        ..V
    },
    Variant { rule: "C114", langs: &["cs"], re: r"\bcatch\s*(?:\(\s*(?:System\.)?Exception(?:\s+\w+)?\s*\))?\s*\{\s*\}", file_has: Some(CS_TEST), multi: true, ..V },
    Variant { rule: "C114", langs: &["py"], re: r"\bexcept\s*(?:(?:Exception|BaseException)(?:\s+as\s+\w+)?\s*)?:[ \t]*(?:\r?\n[ \t]+)?pass\b", file_has: Some(PY_TEST), multi: true, ..V },
    // catching the exception only to fail by hand hides where it came from
    Variant { rule: "C114", langs: &["java", "kt", "groovy", "cs"], re: r"\bcatch\s*\([^()]*\)\s*\{\s*(?:Assert\.Fail|Assert\.fail|Assertions\.fail|fail)\s*\(", multi: true, ..V },
    // any exception at all makes the test pass
    Variant { rule: "C114", langs: &["java"], re: r"@Test\s*\(\s*expected\s*=\s*(?:Exception|RuntimeException|Throwable)\.class", ..V },
    Variant { rule: "C114", langs: &["cs"], re: r"\[\s*ExpectedException\s*\(\s*typeof\s*\(\s*(?:System\.)?Exception\s*\)", ..V },
    Variant { rule: "C114", langs: &["py"], re: r"\bpytest\.raises\s*\(\s*(?:Exception|BaseException)\s*\)|\bself\.assertRaises\s*\(\s*(?:Exception|BaseException)\s*[,)]", ..V },
    // a path that only exists on the machine of whoever wrote the test
    Variant {
        rule: "C114",
        langs: &["js", "py", "cs", "java", "kt", "go", "php", "rb", "swift", "dart", "scala", "groovy", "rs", "cpp"],
        re: r#"(?:\b(?:open|File|FileReader|FileInputStream|FileStream|Paths?\.(?:get|of)|Path|read\w*|Read\w*|load\w*|Load\w*|Open\w*|fopen|file_get_contents|require|import)\s*\(\s*r?@?)["'](?:[A-Za-z]:\\\\?Users\\|[A-Za-z]:/Users/|/home/[a-z][\w.-]*/|/Users/[A-Za-z][\w.-]*/)"#,
        ..VAR
    },
    // ----- C075: test that depends on the current date -----
    Variant { rule: "C075", langs: &["cs"], re: r"\bDateTime(?:Offset)?\.(?:Now|UtcNow|Today)\b", file_has: Some(CS_TEST), ..V },
    Variant { rule: "C075", langs: JVM, re: r"\b(?:LocalDate|LocalDateTime|ZonedDateTime|OffsetDateTime|Instant)\.now\s*\(\s*\)|\bnew\s+Date\s*\(\s*\)|\bSystem\.currentTimeMillis\s*\(\s*\)", file_has: Some(JVM_TEST), ..V },
    Variant { rule: "C075", langs: &["py"], re: r"\bdatetime\.(?:now|utcnow|today)\s*\(|\bdate\.today\s*\(|\btime\.time\s*\(\s*\)", file_has: Some(PY_TEST), file_not: Some(r"freezegun|freeze_time|time_machine|monkeypatch"), ..V },
    Variant { rule: "C075", langs: &["go"], re: r"\btime\.Now\s*\(\s*\)", file_has: Some(GO_TEST), ..V },
];
