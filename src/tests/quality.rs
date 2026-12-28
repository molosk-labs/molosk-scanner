//! Tests for the quality rules found by an expression.
//!
//! One case per expression: code that must trigger the rule, and similar code that must not.

use super::{check, ids};
use crate::config::ProjectConfig;
use crate::engine::analyze_with;
use crate::profile::{Overrides, Profile};

/// (rule, file, code that must trigger it, similar code that must not)
type Case = (&'static str, &'static str, &'static str, &'static str);

fn run(cases: &[Case]) {
    for (rule, file, yes, no) in cases {
        check(rule, file, yes, no);
    }
}

/// The same for rules that only run when the project turns them on.
fn run_opt_in(cases: &[Case]) {
    for (rule, file, yes, no) in cases {
        assert!(!ids(file, yes).contains(rule), "{rule} is opt-in: it should not run by default on {file}");
        let cfg: ProjectConfig = toml::from_str(&format!("[rules]\nenable = [\"{rule}\"]")).expect("valid molosk.toml");
        let profile = Profile::build(&cfg, &Overrides::default()).expect("valid profile");
        let found = |text: &str| analyze_with(&[(file, text)], &profile).findings.iter().any(|f| f.rule == *rule);
        assert!(found(yes), "{rule} should trigger on {file}: {yes:?}");
        assert!(!found(no), "{rule} should not trigger on {file}: {no:?}");
    }
}

// Files that the scanner takes for tests.
const JS_T: &str = "src/cart.spec.ts";
const CS_T: &str = "src/CartTests.cs";
const JAVA_T: &str = "src/test/java/CartTest.java";
const KT_T: &str = "src/test/kotlin/CartTest.kt";
const PY_T: &str = "tests/test_cart.py";
const GO_T: &str = "pkg/cart_test.go";
const RS_T: &str = "tests/cart.rs";
const PHP_T: &str = "tests/CartTest.php";
const RB_T: &str = "spec/cart_spec.rb";
const SWIFT_T: &str = "Tests/CartTests.swift";
const DART_T: &str = "test/cart_test.dart";
const CPP_T: &str = "tests/cart_test.cpp";

#[test]
fn arithmetic_and_conversions() {
    run(&[
        ("B024", "src/a.js", "const r = total / 0;\n", "const r = total / 0.5;\n"),
        ("B024", "src/A.java", "int r = total % 0;\n", "int r = total % 10;\n"),
        ("B024", "src/a.c", "int r = n / 0;\n", "int r = n / 0x10;\n"),
        ("B024", "src/a.py", "ratio = total // 0\n", "label = fmt % 0\n"),
        ("B037", "src/A.java", "double half = 1 / 2;\n", "double half = 1.0 / 2;\n"),
        ("B037", "src/a.c", "float ratio = 16 / 9;\n", "float ratio = 16.0f / 9;\n"),
        // `count * 100` is evaluated first: what it is divided by says nothing about the type
        ("B037", "src/A.cs", "double third = 1 / 3;\n", "double pct = count * 100 / 3;\n"),
        ("B037", "src/A.cs", "var avg = (double)(sum / count);\n", "var avg = (double)sum / count;\n"),
        ("B037", "src/A.java", "int pages = (int) Math.ceil(items.size() / 10);\n", "int pages = (int) Math.ceil(items.size() / 10.0);\n"),
        ("B037", "src/A.java", "BigDecimal tax = new BigDecimal(0.1);\n", "BigDecimal tax = new BigDecimal(\"0.1\");\n"),
        ("B037", "src/a.py", "tax = Decimal(0.1)\n", "tax = Decimal('0.1')\n"),
        ("B037", "src/A.java", "int pick = (int) Math.random() * 10;\n", "int pick = (int) (Math.random() * 10);\n"),
        ("B037", "src/A.kt", "val pick = Math.random().toInt() * 10\n", "val pick = (Math.random() * 10).toInt()\n"),
        ("B037", "src/a.js", "const pick = Math.floor(Math.random()) * 10;\n", "const pick = Math.floor(Math.random() * 10);\n"),
        ("B037", "src/a.py", "pick = int(random.random()) * 10\n", "pick = int(random.random() * 10)\n"),
        ("B037", "src/A.cs", "var pick = (int)rng.NextDouble() * 10;\n", "var pick = (int)(rng.NextDouble() * 10);\n"),
    ]);
    run_opt_in(&[
        ("C058", "src/a.js", "const n = parseInt(text);\n", "const n = parseInt(text, 10);\n"),
        ("C071", "src/a.c", "int limit = 010;\n", "int limit = 10;\n"),
        ("C071", "src/a.c", "int day = 07;\n", "chmod(path, 0644);\n"),
    ]);
}

#[test]
fn comparisons() {
    run(&[
        ("B030", "src/a.js", "if (a.id === a.id) { same(); }\n", "if (a.id === b.id) { same(); }\n"),
        ("B030", "src/a.py", "if left.id == left.id:\n    pass\n", "if left.id == right.id:\n    pass\n"),
        ("B030", "src/A.java", "return x >= x;\n", "class Box implements Comparable<Box> { }\n"),
        ("B030", "src/A.cs", "for (var i = 0; i < i; i++) { }\n", "for (var i = 0; i < items.Count; i++) { }\n"),
        // `x != x` and `x == x` are how a NaN is tested, and a test may compare a value with itself
        ("B030", "src/a.rs", "if a.len == a.len { same(); }\n", "if x != x || !(x == x) { nan(); }\ndebug_assert!(min == min);\nassert!(a.id == a.id);\n"),
        ("B030", "src/A.java", "if (name == \"admin\") { allow(); }\n", "if (\"admin\".equals(name)) { allow(); }\n"),
        ("B030", "src/a.c", "if (name == \"admin\") { allow(); }\n", "if (strcmp(name, \"admin\") == 0) { allow(); }\n"),
        ("B030", "src/a.m", "#import \"A.h\"\nif (name == @\"admin\") { [self allow]; }\n", "#import \"A.h\"\nif ([name isEqualToString:@\"admin\"]) { [self allow]; }\n"),
        ("B030", "src/a.js", "total =+ price;\n", "total += price;\n"),
        ("B030", "src/a.py", "count =- 1\n", "count = -1\n"),
        ("B030", "src/a.c", "if (flags & MASK == 0) { run(); }\n", "if ((flags & MASK) == 0) { run(); }\n"),
        ("B030", "src/a.py", "if kind == 1 | kind == 2:\n    pass\n", "if (kind == 1) | (kind == 2):\n    pass\n"),
        ("C064", "src/A.java", "if (ready == true) { go(); }\n", "if (ready) { go(); }\n"),
        ("C064", "src/a.go", "if ok == false {\n}\n", "if !ok {\n}\n"),
        // a JSON value is not a boolean, and in C# `bool?` is compared this way on purpose
        ("C064", "src/a.rs", "if ready == true { go(); }\n", "if v[\"local\"] == true { go(); }\n"),
        ("C064", "src/a.c", "if (ready == true) { go(); }\n", "if (ready) { go(); }\n"),
        ("C064", "src/a.py", "if ready == True:\n    go()\n", "if ready:\n    go()\n"),
        ("C064", "src/a.m", "#import \"A.h\"\nif (ready == YES) { [self go]; }\n", "#import \"A.h\"\nif (ready) { [self go]; }\n"),
        ("C096", "src/a.js", "if (ready && ready) { go(); }\n", "if (ready && done) { go(); }\n"),
        ("C096", "src/a.js", "const any = left || left;\n", "cb && cb();\n"),
        ("C096", "src/a.py", "if ready and ready:\n    go()\n", "if ready and done:\n    go()\n"),
        ("C096", "src/A.java", "int gap = width - width;\n", "int gap = width - height;\n"),
        ("C096", "src/a.js", "if (!!user) { go(); }\n", "const has = !!user;\n"),
        ("C096", "src/A.java", "if (!(a == b)) { go(); }\n", "if (!(a == b && c)) { go(); }\n"),
        // where `!=` is written by the programmer, this is how
        ("C096", "src/a.go", "if !(a == b) {\n}\n", "if a != b {\n}\n"),
        ("C096", "src/a.js", "const gap = width - width;\n", "// NaN for an infinity\nreturn x - x;\n"),
        ("C096", "src/a.js", "total += 0;\n", "total += 0.5;\n"),
        ("C096", "src/a.py", "total = total + 0\n", "total = total + 10\n"),
        ("C096", "src/a.js", "const ok = ready ? true : false;\n", "const ok = ready ? yes : no;\n"),
        ("C096", "src/a.py", "ok = True if ready else False\n", "ok = bool(ready)\n"),
        ("C096", "src/A.java", "int size = big ? width : width;\n", "int size = big ? width : height;\n"),
    ]);
}

#[test]
fn errors() {
    run(&[
        ("B041", "src/A.java", "try { run(); } finally { return 1; }\n", "try { run(); } finally { close(); }\nreturn 1;\n"),
        (
            "B041",
            "src/a.js",
            "try { run(); } finally {\n  if (bad) {\n    return 1;\n  }\n}\n",
            // the `return` of a function written inside `finally` is not a `return` of `finally`
            "try { run(); } finally {\n  items.forEach(x => { return x; });\n}\n",
        ),
        ("B041", "src/a.py", "def f():\n    try:\n        run()\n    finally:\n        return 1\n", "def f():\n    try:\n        run()\n    finally:\n        close()\n    return 1\n"),
        ("C057", "src/A.cs", "throw new Exception(\"boom\");\n", "throw new InvalidOperationException(\"boom\");\n"),
        ("C057", "src/A.java", "throw new RuntimeException(\"boom\");\n", "throw new IllegalStateException(\"boom\");\n"),
        ("C057", "src/A.kt", "throw Exception(\"boom\")\n", "throw IllegalStateException(\"boom\")\n"),
        ("C057", "src/a.py", "raise Exception('boom')\n", "raise ValueError('boom')\n"),
        ("C057", "src/a.php", "<?php\nthrow new Exception('boom');\n", "<?php\nthrow new InvalidArgumentException('boom');\n"),
        ("C057", "src/a.rb", "raise Exception, 'boom'\n", "raise ArgumentError, 'boom'\n"),
        ("C057", "src/a.cpp", "throw std::exception();\n", "throw std::runtime_error(\"boom\");\n"),
        ("C060", "src/A.cs", "try { Run(); } catch (Exception) { throw; }\n", "try { Run(); } catch (Exception e) { Log(e); throw; }\n"),
        // a `catch` that lets one kind of error through, before a wider one, does something
        ("C060", "src/A.cs", "try { Run(); } catch { throw; }\n", "try { Run(); } catch (IOException) { throw; } catch (Exception e) { Log(e); }\n"),
        ("C060", "src/A.java", "try { run(); } catch (IOException e) { throw e; }\n", "try { run(); } catch (IOException e) { log(e); throw e; }\n"),
        ("C060", "src/a.js", "try { run(); } catch (e) { throw e; }\n", "try { run(); } catch (e) { report(e); throw e; }\n"),
        ("C060", "src/a.dart", "try { run(); } catch (e) { rethrow; }\n", "try { run(); } catch (e) { log(e); rethrow; }\n"),
        ("C060", "src/a.swift", "do { try run() } catch { throw error }\n", "do { try run() } catch { log(error); throw error }\n"),
        ("C060", "src/a.py", "try:\n    run()\nexcept ValueError:\n    raise\n", "try:\n    run()\nexcept ValueError:\n    log()\n    raise\n"),
        ("C060", "src/a.py", "try:\n    run()\nexcept (KeyError, ValueError):\n    raise\nfinish()\n", "try:\n    run()\nexcept KeyError:\n    raise\nexcept Exception:\n    log()\n"),
        ("C061", "src/A.cs", "try { Run(); } catch (Exception ex) { Log(ex); throw ex; }\n", "try { Run(); } catch (Exception ex) { Log(ex); throw; }\n"),
        (
            "C061",
            "src/A.cs",
            "try { Run(); } catch (Exception ex) { throw new AppException(\"failed: \" + ex.Message); }\n",
            "try { Run(); } catch (Exception ex) { throw new AppException(\"failed: \" + ex.Message, ex); }\n",
        ),
        (
            "C061",
            "src/A.java",
            "try { run(); } catch (IOException e) { throw new AppException(\"failed: \" + e.getMessage()); }\n",
            "try { run(); } catch (IOException e) { throw new AppException(\"failed: \" + e.getMessage(), e); }\n",
        ),
        (
            "C061",
            "src/A.java",
            "try { run(); } catch (URISyntaxException x) { throw new IllegalArgumentException(x.getMessage()); }\n",
            "try { run(); } catch (URISyntaxException x) { throw new IllegalArgumentException(x.getMessage(), x); }\n",
        ),
        (
            "C061",
            "src/A.cs",
            "try { Run(); } catch (IOException io) { throw new AppException(io.Message); }\n",
            "try { Run(); } catch (IOException io) { throw new AppException(io.Message, innerException: io); }\n",
        ),
        ("C104", "src/A.cs", "public void Save() { throw new NotImplementedException(); }\n", "public void Save() { throw new InvalidOperationException(); }\n"),
        ("C104", "src/A.kt", "fun save() { TODO(\"later\") }\n", "fun save() { store() }\n"),
        ("C104", "src/A.scala", "def save(): Unit = ???\n", "def save(): Unit = store()\n"),
        ("C104", "src/a.rs", "fn save() { unimplemented!() }\n", "fn save() { store() }\n"),
        ("C104", "src/a.dart", "void save() { throw UnimplementedError(); }\n", "void save() { store(); }\n"),
        ("C104", "src/a.js", "function save() { throw new Error('Not implemented'); }\n", "function save() { throw new Error('Disk is full'); }\n"),
        (
            "C104",
            "src/A.java",
            "void save() { throw new UnsupportedOperationException(\"Not implemented yet\"); }\n",
            "void save() { throw new UnsupportedOperationException(\"read-only list\"); }\n",
        ),
        ("C104", "src/a.go", "func save() { panic(\"not implemented\") }\n", "func save() { panic(\"disk is full\") }\n"),
        ("C104", "src/a.php", "<?php\nfunction save() { throw new RuntimeException('Not implemented'); }\n", "<?php\nfunction save() { throw new RuntimeException('Disk is full'); }\n"),
        ("C104", "src/a.swift", "func save() { fatalError(\"not implemented\") }\n", "func save() { fatalError(\"disk is full\") }\n"),
    ]);
}

#[test]
fn concurrency() {
    const DCL: &str = "if (instance == null) {\n  synchronized (Foo.class) {\n    if (instance == null) { instance = new Foo(); }\n  }\n}\n";
    const DCL_GO: &str = "if cache == nil {\n\tmu.Lock()\n\tdefer mu.Unlock()\n\tif cache == nil {\n\t\tcache = load()\n\t}\n}\n";
    let volatile = format!("private static volatile Foo instance;\n{DCL}");
    let once = format!("var once sync.Once\n{DCL_GO}");
    check("B062", "src/Foo.java", DCL, &volatile);
    check("B062", "src/foo.go", DCL_GO, &once);
    run(&[
        ("B065", "src/A.cs", "lock (new object()) { Run(); }\n", "lock (_gate) { Run(); }\n"),
        ("B065", "src/A.cs", "lock (\"cache\") { Run(); }\n", "lock (this) { Run(); }\n"),
        ("C070", "src/A.cs", "lock (this) { Run(); }\n", "lock (_gate) { Run(); }\n"),
        ("C070", "src/A.cs", "lock (typeof(Cache)) { Run(); }\n", "lock (Gate) { Run(); }\n"),
        ("B065", "src/A.java", "synchronized (\"cache\") { run(); }\n", "synchronized (gate) { run(); }\n"),
        ("B065", "src/A.java", "synchronized (getClass()) { run(); }\n", "synchronized (this) { run(); }\n"),
        ("B065", "src/A.java", "synchronized (key.intern()) { run(); }\n", "synchronized (locks.get(key)) { run(); }\n"),
        ("B065", "src/A.cs", "lock (string.Intern(key)) { Run(); }\n", "lock (_locks[key]) { Run(); }\n"),
        ("B065", "src/a.py", "with threading.Lock():\n    run()\n", "with self._lock:\n    run()\n"),
        ("B065", "src/a.cpp", "std::lock_guard<std::mutex>(mutex_);\n", "std::lock_guard<std::mutex> guard(mutex_);\n"),
        ("B065", "src/a.rs", "let _ = state.lock();\n", "let _guard = state.lock();\n"),
        ("B066", "src/A.java", "new Thread(task).run();\n", "new Thread(task).start();\n"),
        ("B066", "src/A.java", "workerThread.stop();\n", "workerThread.interrupt();\n"),
        ("B066", "src/A.kt", "Thread { work() }.run()\n", "Thread { work() }.start()\n"),
        (
            "B066",
            "src/A.java",
            "synchronized (lock) {\n  if (!ready) {\n    lock.wait();\n  }\n}\n",
            "synchronized (lock) {\n  while (!ready) {\n    lock.wait();\n  }\n}\n",
        ),
        ("B066", "src/A.cs", "workerThread.Abort();\n", "workerThread.Join();\n"),
        ("B066", "src/a.py", "threading.Thread(target=work).run()\n", "threading.Thread(target=work).start()\n"),
    ]);
}

#[test]
fn database() {
    run(&[
        ("B070", "db/clean.sql", "DELETE FROM sessions;\n", "DELETE FROM sessions WHERE expires < now();\n"),
        ("B070", "db/clean.sql", "UPDATE users SET active = 0;\n", "UPDATE users\nSET active = 0\nWHERE id = 7;\n"),
        ("B070", "src/a.js", "await db.query('DELETE FROM sessions');\n", "await db.query('DELETE FROM sessions WHERE user_id = ?', [id]);\n"),
        ("B070", "src/a.py", "cur.execute(\"UPDATE users SET active = 0\")\n", "cur.execute(\"UPDATE users SET active = 0 WHERE id = %s\", (uid,))\n"),
        // the rest of the statement is on the next line
        ("B070", "src/A.java", "run(\"DELETE FROM sessions\");\n", "String sql = \"DELETE FROM sessions\"\n    + \" WHERE user_id = ?\";\n"),
    ]);
}

#[test]
fn design() {
    const BOTH_JAVA: &str = "class P {\n  @Override public boolean equals(Object o) { return true; }\n  @Override public int hashCode() { return 1; }\n}\n";
    const BOTH_CS: &str = "class P {\n  public override bool Equals(object obj) => true;\n  public override int GetHashCode() => 1;\n}\n";
    const SERIAL_CS: &str =
        "[Serializable]\npublic class Bag : ISerializable {\n  protected Bag(SerializationInfo info, StreamingContext ctx) { }\n  public void GetObjectData(SerializationInfo info, StreamingContext ctx) { }\n}\n";
    run(&[
        ("B040", "src/A.cs", "[Flags]\npublic enum Access { Read, Write, Admin }\n", "[Flags]\npublic enum Access { None = 0, Read = 1, Write = 2 }\n"),
        ("B040", "src/A.cs", "[Flags]\npublic enum Access\n{\n    Read,\n    Write,\n}\n", "public enum Access\n{\n    Read,\n    Write,\n}\n"),
        ("B071", "src/P.java", "class P {\n  @Override public boolean equals(Object o) { return true; }\n}\n", BOTH_JAVA),
        ("B071", "src/P.java", "class P {\n  @Override public int hashCode() { return 1; }\n}\n", BOTH_JAVA),
        // the parent has the other half; an interface that repeats the declaration overrides nothing
        ("B071", "src/P.java", "final class P implements Shape {\n  @Override public boolean equals(Object o) { return true; }\n}\n", "class P extends Point2D {\n  @Override public boolean equals(Object o) { return true; }\n}\n"),
        ("B071", "src/P.java", "class P {\n  public boolean equals(Object o) { return true; }\n}\n", "interface Shape {\n  boolean equals(Object o);\n}\n"),
        ("B071", "src/P.cs", "class P : IEquatable<P> {\n  public override bool Equals(object obj) => true;\n}\n", "class P : Entity {\n  public override bool Equals(object obj) => true;\n}\n"),
        ("B071", "src/P.cs", "class P {\n  public override bool Equals(object obj) => true;\n}\n", BOTH_CS),
        ("B071", "src/P.cs", "class P {\n  public override int GetHashCode() => 1;\n}\n", BOTH_CS),
        (
            "B071",
            "src/P.kt",
            "class P {\n  override fun equals(other: Any?): Boolean = true\n}\n",
            "class P {\n  override fun equals(other: Any?): Boolean = true\n  override fun hashCode(): Int = 1\n}\n",
        ),
        (
            "B071",
            "src/P.scala",
            "class P {\n  override def equals(o: Any): Boolean = true\n}\n",
            "class P {\n  override def equals(o: Any): Boolean = true\n  override def hashCode: Int = 1\n}\n",
        ),
        (
            "B071",
            "src/p.dart",
            "class P {\n  @override\n  bool operator ==(Object other) => true;\n}\n",
            "class P {\n  @override\n  bool operator ==(Object other) => true;\n  @override\n  int get hashCode => 1;\n}\n",
        ),
        ("B071", "src/p.rb", "class P\n  def eql?(other)\n    true\n  end\nend\n", "class P\n  def eql?(other)\n    true\n  end\n  def hash\n    1\n  end\nend\n"),
        (
            "B072",
            "src/Bag.cs",
            "[Serializable]\npublic class Bag : ISerializable {\n  public void GetObjectData(SerializationInfo info, StreamingContext ctx) { }\n}\n",
            SERIAL_CS,
        ),
        ("B072", "src/Bag.cs", "public class Bag : ISerializable {\n  protected Bag(SerializationInfo info, StreamingContext ctx) { }\n}\n", SERIAL_CS),
        (
            "B072",
            "src/Bag.java",
            "public void writeObject(ObjectOutputStream out) throws IOException { }\n",
            "private void writeObject(ObjectOutputStream out) throws IOException { }\n",
        ),
        ("B072", "src/Bag.java", "private long serialVersionUID = 1L;\n", "private static final long serialVersionUID = 1L;\n"),
        (
            "C056",
            "src/P.cs",
            "public class P {\n    public int Count;\n}\n",
            "public class P {\n    public int Count { get; set; }\n    public const int Max = 3;\n    public static readonly int Min = 1;\n    public string Name => _name;\n}\n",
        ),
        ("C056", "src/P.java", "public class P {\n    public int count;\n}\n", "public class P {\n    public static final int MAX = 3;\n    private int count;\n}\n"),
        ("C056", "src/P.m", "@interface P : NSObject {\n@public\n  int count;\n}\n@end\n", "@interface P : NSObject\n@property int count;\n@end\n"),
        ("C101", "src/A.cs", "public override void Save() { base.Save(); }\n", "public override void Save() { base.Save(); Log(); }\n"),
        // another argument is another behaviour
        ("C101", "src/A.cs", "public override int Size(int unit) => base.Size(unit);\n", "public override int Size(int unit) => base.Size(unit * 2);\n"),
        ("C101", "src/A.java", "@Override\npublic void save() {\n  super.save();\n}\n", "@Override\npublic void save() {\n  super.save();\n  log();\n}\n"),
        ("C101", "src/A.java", "@Override\npublic int size(int unit) {\n  return super.size(unit);\n}\n", "@Override\npublic boolean equals(Object o) {\n  return super.equals(o);\n}\n"),
        ("C101", "src/A.kt", "override fun save() {\n  super.save()\n}\n", "override fun save() {\n  super.save()\n  log()\n}\n"),
        ("C101", "src/a.py", "class A(B):\n    def save(self):\n        super().save()\n", "class A(B):\n    def save(self):\n        super().save()\n\n        log()\n"),
        (
            "C101",
            "src/a.py",
            "class A(B):\n    def __init__(self, name):\n        super().__init__(name)\n",
            "class A(B):\n    def __init__(self, name):\n        super().__init__(name, 5)\n",
        ),
        (
            "C101",
            "src/a.js",
            "class A extends B {\n  constructor(a, b) {\n    super(a, b);\n  }\n}\n",
            "class A extends B {\n  constructor(a, b) {\n    super(a, b);\n    this.c = 1;\n  }\n}\n",
        ),
        // a parameter with `private` declares a field: the constructor does something
        (
            "C101",
            "src/a.ts",
            "class A extends B {\n  save(a) {\n    return super.save(a);\n  }\n}\n",
            "class A extends B {\n  constructor(private readonly http: Http) {\n    super(http);\n  }\n}\n",
        ),
        (
            "C101",
            "src/a.php",
            "<?php\nclass A extends B {\n  public function save($a) {\n    return parent::save($a);\n  }\n}\n",
            "<?php\nclass A extends B {\n  public function save($a) {\n    return parent::save($a + 1);\n  }\n}\n",
        ),
        ("C101", "src/a.swift", "override func viewDidLoad() {\n  super.viewDidLoad()\n}\n", "override func viewDidLoad() {\n  super.viewDidLoad()\n  setUp()\n}\n"),
        ("C101", "src/a.dart", "@override\nvoid initState() {\n  super.initState();\n}\n", "@override\nvoid initState() {\n  super.initState();\n  load();\n}\n"),
        ("C101", "src/a.rb", "class A < B\n  def save\n    super\n  end\nend\n", "class A < B\n  def save\n    super\n    log\n  end\nend\n"),
        (
            "C103",
            "src/A.java",
            "if (s instanceof Circle) {\n  a();\n} else if (s instanceof Square) {\n  b();\n} else if (s instanceof Line) {\n  c();\n}\n",
            "if (s instanceof Circle) {\n  a();\n} else if (s instanceof Square) {\n  b();\n} else {\n  c();\n}\n",
        ),
        (
            "C103",
            "src/A.cs",
            "if (s is Circle) {\n  A();\n} else if (s is Square) {\n  B();\n} else if (s is Line) {\n  C();\n}\n",
            "if (s is null) {\n  A();\n} else if (s is not null) {\n  B();\n} else if (s is Line) {\n  C();\n}\n",
        ),
        (
            "C103",
            "src/a.py",
            "if isinstance(s, A):\n    a()\nelif isinstance(s, B):\n    b()\nelif isinstance(s, C):\n    c()\n",
            "if isinstance(s, A):\n    a()\nelif isinstance(s, B):\n    b()\nelse:\n    c()\n",
        ),
        ("C108", "src/a.py", "def bump():\n    global counter\n    counter += 1\n", "def bump(counter):\n    return counter + 1\n"),
        ("C108", "src/a.rs", "static mut COUNTER: u32 = 0;\n", "static COUNTER: AtomicU32 = AtomicU32::new(0);\n"),
        ("C108", "src/S.cs", "public class S {\n    public static int Count;\n}\n", "public class S {\n    public static readonly int Count = 1;\n    public static int Size { get; set; }\n}\n"),
        ("C108", "src/S.java", "public class S {\n    public static int count;\n}\n", "public class S {\n    public static final int COUNT = 1;\n}\n"),
        ("C108", "src/a.ts", "import { a } from './a';\nwindow.appState = {};\n", "import { a } from './a';\nwindow.onresize = handler;\n"),
        ("C108", "src/a.php", "<?php\nfunction bump() {\n    global $counter;\n}\n", "<?php\nfunction bump($counter) {\n    return $counter + 1;\n}\n"),
        ("C108", "src/a.rb", "$counter = 0\n", "counter = 0\n"),
    ]);
    run_opt_in(&[
        (
            "C059",
            "src/Bag.java",
            "public class Bag implements Serializable {\n}\n",
            "public class Bag implements Serializable {\n  private static final long serialVersionUID = 1L;\n}\n",
        ),
        ("C102", "src/A.cs", "public interface IMarker { }\n", "public interface IMarker { void Run(); }\n"),
        ("C102", "src/a.go", "type Marker interface{}\n", "type Marker interface { Run() }\n"),
        ("C102", "src/a.py", "class Marker:\n    pass\n", "class Marker:\n    limit = 1\n"),
    ]);
}

#[test]
fn deprecated_apis() {
    run(&[
        ("C054", "src/a.js", "const b = new Buffer(10);\n", "const b = Buffer.alloc(10);\n"),
        ("C054", "src/a.js", "const s = name.substr(1);\n", "const s = name.substring(1);\n"),
        // a helper of the same name is not the global function
        ("C054", "src/a.js", "const q = escape(text);\n", "import { escape } from 'lodash';\nconst q = escape(text);\n"),
        ("C054", "src/a.py", "out = os.popen('ls').read()\n", "out = subprocess.run(['ls'], capture_output=True)\n"),
        ("C054", "src/a.py", "import imp\n", "import importlib\n"),
        ("C054", "src/A.cs", "var client = new WebClient();\n", "var text = await http.GetStringAsync(url);\n"),
        ("C054", "src/A.java", "Object o = Foo.class.newInstance();\n", "Object o = Foo.class.getDeclaredConstructor().newInstance();\n"),
        ("C054", "src/A.kt", "val up = name.toUpperCase()\n", "val up = name.uppercase()\n"),
        ("C054", "src/a.php", "<?php\n$r = mysql_query($sql);\n", "<?php\n$r = $pdo->query($sql);\n"),
        ("C054", "src/a.php", "<?php\nwhile (list($k, $v) = each($items)) { }\n", "<?php\n$items->each(function ($v) { });\n"),
        ("C054", "src/a.rb", "ok = File.exists?(path)\n", "ok = File.exist?(path)\n"),
        ("C054", "src/a.go", "data, err := ioutil.ReadAll(r)\n", "data, err := io.ReadAll(r)\n"),
        ("C054", "src/a.swift", "let view = UIWebView()\n", "let view = WKWebView()\n"),
        ("C054", "src/a.m", "#import \"A.h\"\nUIWebView *view = [[UIWebView alloc] init];\n", "#import \"A.h\"\nWKWebView *view = [[WKWebView alloc] init];\n"),
        ("C054", "src/a.cpp", "std::auto_ptr<Foo> p(new Foo);\n", "std::unique_ptr<Foo> p(new Foo);\n"),
        ("C054", "src/a.c", "bzero(buf, sizeof buf);\n", "memset(buf, 0, sizeof buf);\n"),
        ("C054", "src/a.dart", "final b = FlatButton(onPressed: go, child: label);\n", "final b = TextButton(onPressed: go, child: label);\n"),
        ("C054", "src/A.scala", "import scala.collection.JavaConversions._\n", "import scala.jdk.CollectionConverters._\n"),
        ("C054", "app/build.gradle", "dependencies {\n    compile 'com.acme:lib:1.0'\n}\n", "dependencies {\n    implementation 'com.acme:lib:1.0'\n}\n"),
    ]);
}

#[test]
fn commented_out_code() {
    run(&[
        (
            "C062",
            "src/a.js",
            "// const total = compute(a, b);\n// save(total);\nrun();\n",
            "// Computes the total of the order;\n// the result is saved by the caller.\nrun();\n",
        ),
        // one line alone, a list in prose and documentation are not code
        ("C062", "src/A.cs", "// if (ready) {\n//     Save(total);\n// }\nRun();\n", "// Save(total);\nRun();\n"),
        ("C062", "src/a.rs", "// let total = compute(a, b);\n// save(total);\nrun();\n", "/// let total = compute(a, b);\n/// save(total);\nfn run() {}\n"),
        ("C062", "src/a.js", "//const total = compute(a, b);\n//save(total);\nrun();\n", "// in:   names(then(a, b));\n// out:  then(a);\n//       then(b);\nrun();\n"),
        // an example inside an explanation is indented under it
        ("C062", "src/a.rs", "// fn total() {\n//     compute(a, b);\n// }\nrun();\n", "// For the following function:\n//      fn init() -> usize {\n//          a();\n//      }\nrun();\n"),
        ("C062", "src/A.java", "// return total;\n// }\nrun();\n", "// - reads the file;\n// - saves the total;\nrun();\n"),
        (
            "C062",
            "src/a.py",
            "# total = compute(a, b)\n# save(total)\n# print(total)\nrun()\n",
            "# Computes the total of the order,\n# then saves it,\n# and prints it.\nrun()\n",
        ),
    ]);
}

#[test]
fn style() {
    run(&[
        ("C063", "src/a.js", "const size = big ? 3 : medium ? 2 : 1;\n", "const size = big ? 3 : 1;\n"),
        ("C063", "src/a.js", "const size = big ? medium ? 3 : 2 : 1;\n", "const o = { a: x ? 1 : 2, b: y ? 3 : 4 };\n"),
        // `?` also marks what may be missing
        ("C063", "src/A.cs", "var size = big ? 3 : medium ? 2 : 1;\n", "int? size = big ? user?.Size ?? 3 : 1;\n"),
        ("C063", "src/a.ts", "const size = big ? 3 : medium ? 2 : 1;\n", "function f(a?: string, b?: number) { return a ? b : 0; }\n"),
        ("C063", "src/a.ts", "return big ? 3 : medium ? 2 : 1;\n", "type Size<T> = T extends string ? 1 : T extends number ? 2 : 3;\n"),
        ("C063", "src/a.py", "size = 3 if big else 2 if medium else 1\n", "size = 3 if big else 1\n"),
        (
            "C065",
            "src/a.js",
            "function f(a) {\n  if (a > 1) {\n    return true;\n  } else {\n    return false;\n  }\n}\n",
            "function f(a) {\n  if (a > 1) {\n    return true;\n  }\n  return false;\n}\n",
        ),
        ("C065", "src/A.java", "if (a.size() > limit(1)) return false; else return true;\n", "if (a.size() > 1) return false; else return compute(a);\n"),
        (
            "C065",
            "src/a.go",
            "func f(a int) bool {\n\tif a > 1 {\n\t\treturn true\n\t} else {\n\t\treturn false\n\t}\n}\n",
            "func f(a int) bool {\n\tif a > 1 {\n\t\treturn true\n\t}\n\treturn check(a)\n}\n",
        ),
        ("C065", "src/a.rs", "fn f(a: i32) -> bool {\n    if a > 1 { true } else { false }\n}\n", "fn f(a: i32) -> bool {\n    a > 1\n}\n"),
        ("C065", "src/A.kt", "fun f(a: Int): Boolean {\n  return if (a > 1) true else false\n}\n", "fun f(a: Int): Boolean {\n  return a > 1\n}\n"),
        (
            "C065",
            "src/a.py",
            "def f(a):\n    if a > 1:\n        return True\n    else:\n        return False\n",
            "def f(items):\n    for a in items:\n        if a > 1:\n            return True\n    return False\n",
        ),
        // the jump forward to the cleanup of a C function is left alone
        ("C069", "src/a.c", "goto retry;\n", "goto cleanup;\n"),
        ("C069", "src/a.go", "goto again\n", "return -1\n"),
        ("C069", "src/A.cs", "goto retry;\n", "goto case 2;\n"),
        ("C073", "src/A.java", "import java.util.*;\n", "import java.util.List;\nimport static java.util.Calendar.*;\n"),
        ("C073", "src/a.py", "from os.path import *\n", "from os.path import join\nfrom _heapq import *\nfrom .events import *\n"),
        ("C073", "src/a.go", "import (\n\t. \"fmt\"\n)\n", "import (\n\t\"fmt\"\n)\n"),
        ("C074", "src/a.py", "list = load()\n", "def load(items):\n    list = items\n"),
        ("C074", "src/a.js", "var undefined = 1;\n", "var missing = undefined;\n"),
        ("C074", "src/a.go", "len := count(items)\n", "n := len(items)\n"),
        ("C077", "src/a.py", "if value == None:\n    pass\n", "if value is None:\n    pass\n"),
        ("C077", "src/a.py", "if None != value:\n    pass\n", "rows = session.query(User).filter(User.deleted_at == None)\n"),
    ]);
}

#[test]
fn resources() {
    const COMPONENT: &str = "@Component({ selector: 'x' })\nexport class X {\n";
    let listener = format!("{COMPONENT}  ngOnInit() {{ window.addEventListener('resize', this.onResize); }}\n}}\n");
    let released = format!("{COMPONENT}  ngOnInit() {{ window.addEventListener('resize', this.onResize); }}\n  ngOnDestroy() {{ window.removeEventListener('resize', this.onResize); }}\n}}\n");
    check("C080", "src/x.component.ts", &listener, &released);
    // outside a component the page lives as long as the listener
    assert!(!ids("src/main.ts", "window.addEventListener('resize', onResize);\n").contains(&"C080"));
    let timer = format!("{COMPONENT}  ngOnInit() {{ this.t = setInterval(() => this.tick(), 1000); }}\n}}\n");
    let cleared = format!("{COMPONENT}  ngOnInit() {{ this.t = setInterval(() => this.tick(), 1000); }}\n  ngOnDestroy() {{ clearInterval(this.t); }}\n}}\n");
    check("C080", "src/x.component.ts", &timer, &cleared);
    run(&[
        (
            "C080",
            "src/A.java",
            "class A extends Activity {\n  void onStart() { registerReceiver(receiver, filter); }\n}\n",
            "class A extends Activity {\n  void onStart() { registerReceiver(receiver, filter); }\n  void onStop() { unregisterReceiver(receiver); }\n}\n",
        ),
        (
            "C080",
            "src/A.kt",
            "class A(val sensors: SensorManager) {\n  fun start() { sensors.registerListener(this, s, 1) }\n}\n",
            "class A(val sensors: SensorManager) {\n  fun start() { sensors.registerListener(this, s, 1) }\n  fun stop() { sensors.unregisterListener(this) }\n}\n",
        ),
        (
            "C080",
            "src/A.java",
            "void start() { manager.requestLocationUpdates(provider, 1000, 1, this); }\n",
            "void start() { manager.requestLocationUpdates(provider, 1000, 1, this); }\nvoid stop() { manager.removeUpdates(this); }\n",
        ),
        (
            "C080",
            "src/a.swift",
            "func start() { timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in self.tick() } }\n",
            "func start() { timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in self.tick() } }\nfunc stop() { timer.invalidate() }\n",
        ),
        (
            "C080",
            "src/a.swift",
            "func start() { token = center.addObserver(forName: name, object: nil, queue: nil) { _ in } }\n",
            "func start() { token = center.addObserver(forName: name, object: nil, queue: nil) { _ in } }\nfunc stop() { center.removeObserver(token) }\n",
        ),
        (
            "C080",
            "src/a.go",
            "func run() {\n\tt := time.NewTicker(time.Second)\n\tfor range t.C {\n\t}\n}\n",
            "func run() {\n\tt := time.NewTicker(time.Second)\n\tdefer t.Stop()\n\tfor range t.C {\n\t}\n}\n",
        ),
        (
            "C080",
            "lib/a.dart",
            "class _S extends State<W> {\n  final c = TextEditingController();\n}\n",
            "class _S extends State<W> {\n  final c = TextEditingController();\n  void dispose() { c.dispose(); super.dispose(); }\n}\n",
        ),
        (
            "C080",
            "lib/a.dart",
            "class _S extends State<W> {\n  void initState() { sub = stream.listen(onData); }\n}\n",
            "class _S extends State<W> {\n  void initState() { sub = stream.listen(onData); }\n  void dispose() { sub.cancel(); }\n}\n",
        ),
        (
            "C081",
            "src/Store.cs",
            "public class Store {\n    private readonly FileStream _file = new FileStream(\"a\", FileMode.Open);\n}\n",
            "public class Store : IDisposable {\n    private readonly FileStream _file = new FileStream(\"a\", FileMode.Open);\n    public void Dispose() { _file.Dispose(); }\n}\n",
        ),
        // a field received from outside belongs to whoever created it
        (
            "C081",
            "src/Store.cs",
            "public class Store {\n    private Timer _timer = new Timer(Tick, null, 0, 1000);\n}\n",
            "public class Store {\n    private readonly FileStream _file;\n    public Store(FileStream file) { _file = file; }\n}\n",
        ),
        (
            "C081",
            "src/Store.java",
            "public class Store {\n    private final ExecutorService pool = Executors.newFixedThreadPool(2);\n}\n",
            "public class Store {\n    private final ExecutorService pool = Executors.newFixedThreadPool(2);\n    public void close() { pool.shutdown(); }\n}\n",
        ),
        (
            "C082",
            "src/Api.cs",
            "public class Api {\n    public async Task<string> Get(string url) {\n        var client = new HttpClient();\n        return await client.GetStringAsync(url);\n    }\n}\n",
            "public class Api {\n    private static readonly HttpClient Client = new HttpClient();\n}\n",
        ),
        (
            "C082",
            "src/Api.cs",
            "public class Api {\n    string Save(object o) {\n        return JsonSerializer.Serialize(o, new JsonSerializerOptions { WriteIndented = true });\n    }\n}\n",
            // a program that starts, makes one request and ends
            "public class Program {\n    public static async Task Main(string[] args) {\n        var client = new HttpClient();\n    }\n}\n",
        ),
        ("C082", "src/Api.java", "void call() {\n    OkHttpClient client = new OkHttpClient();\n}\n", "private static final OkHttpClient CLIENT = new OkHttpClient();\n"),
    ]);
}

#[test]
fn performance() {
    run(&[
        ("C094", "src/A.cs", "var first = items.Where(x => x.Ok).First();\n", "var first = items.First(x => x.Ok);\n"),
        ("C094", "src/A.cs", "var n = items.Where(x => x.Ok).Count();\n", "if (items.Count() > 0) { Go(); }\n"),
        ("C094", "src/A.cs", "var n = query.ToList().Count;\n", "var n = query.Count();\n"),
        ("C094", "src/A.java", "boolean any = list.stream().filter(x -> x.ok()).findFirst().isPresent();\n", "boolean any = list.stream().anyMatch(x -> x.ok());\n"),
        ("C094", "src/a.js", "const first = items.filter(x => x.ok)[0];\n", "const first = items.find(x => x.ok);\n"),
        ("C094", "src/a.js", "const any = items.filter(x => x.ok).length > 0;\n", "const good = items.map(x => x.id).filter(Boolean);\n"),
        ("C094", "src/a.py", "n = len(list(filter(is_ok, items)))\n", "n = sum(1 for x in items if is_ok(x))\n"),
        ("C094", "src/A.kt", "val first = items.filter { it.ok }.first()\n", "val first = items.first { it.ok }\n"),
        ("C094", "src/a.swift", "let first = items.filter { $0.ok }.first\n", "let first = items.first { $0.ok }\n"),
        ("C094", "src/a.rb", "first = items.select { |x| x.ok? }.first\n", "first = items.find { |x| x.ok? }\n"),
        ("C094", "src/a.go", "if strings.Index(name, \"x\") != -1 {\n}\n", "if strings.Contains(name, \"x\") {\n}\n"),
        ("C094", "lib/a.dart", "final first = items.where((x) => x.ok).first;\n", "final first = items.firstWhere((x) => x.ok);\n"),
        ("C094", "src/A.scala", "val first = items.filter(_.ok).headOption\n", "val first = items.find(_.ok)\n"),
        ("C116", "src/A.java", "Integer total = new Integer(5);\n", "Integer total = Integer.valueOf(text);\n"),
        ("C116", "src/A.java", "int n = Integer.valueOf(text).intValue();\n", "int n = Integer.parseInt(text);\n"),
        ("C116", "src/A.java", "for (Integer i = 0; i < n; i++) { use(i); }\n", "for (int i = 0; i < n; i++) { use(i); }\n"),
        ("C116", "src/A.java", "class A {\n  long sum(List<Integer> xs) {\n    Long sum = 0L;\n    for (int x : xs) { sum += x; }\n    return sum;\n  }\n}\n", "class A {\n  private Long id;\n  private Integer retries = 3;\n  long sum(List<Integer> xs) {\n    long sum = 0L;\n    for (int x : xs) { sum += x; }\n    return sum;\n  }\n}\n"),
        ("C116", "src/A.java", "final Double rate = 0.5;\n", "Double rate = null;\n"),
        ("C116", "src/a.kt", "val sizes: Array<Int> = load()\n", "val sizes: IntArray = load()\n"),
        ("C116", "src/a.kt", "fun sum(xs: Array<Double>): Double = xs.sum()\n", "fun names(xs: Array<String>): Int = xs.size\n"),
        ("C116", "src/a.js", "const limit = new Number(10);\n", "const limit = Number(text);\n"),
        ("C116", "src/a.ts", "const flag = new Boolean(false);\n", "const props = { visible: Boolean, title: String };\n"),
        ("C116", "src/A.cs", "var items = new ArrayList();\n", "var items = new List<int>();\n"),
        ("C116", "src/A.cs", "var map = new System.Collections.Hashtable();\n", "var map = new Dictionary<string, int>();\n"),
        ("C116", "src/A.vb", "Dim items As New ArrayList()\n", "Dim items As New List(Of Integer)()\n"),
        ("C095", "src/A.cs", "var s = \"abc\".ToString();\n", "var s = count.ToString();\n"),
        ("C095", "src/A.cs", "var all = items.ToList().ToList();\n", "var all = items.ToList();\n"),
        ("C095", "src/A.java", "String s = new String(\"abc\");\n", "String s = new String(bytes, UTF_8);\n"),
        ("C095", "src/A.java", "int n = Integer.valueOf(text).intValue();\n", "int n = Integer.parseInt(text);\n"),
        // with several arguments it is somebody's own class of the same name
        ("C095", "src/A.java", "Integer n = new Integer(Math.max(a, b));\n", "return new Byte(raster, model, transform, width);\n"),
        ("C095", "src/a.py", "name = str(str(value))\n", "name = str(value)\n"),
        ("C095", "src/a.py", "items = [x for x in rows]\n", "items = [x.id for x in rows]\n"),
        ("C095", "src/a.js", "const copy = [...items].slice();\n", "const copy = [...items];\n"),
        ("C095", "src/a.go", "b := []byte(string(data))\n", "b := []byte(text)\n"),
        ("C095", "src/a.php", "<?php\n$n = intval(intval($x));\n", "<?php\n$n = intval($x);\n"),
        ("C095", "src/a.rb", "name = value.to_s.to_s\n", "name = value.to_s\n"),
        ("C095", "src/A.scala", "val all = items.toList.toList\n", "val all = items.toList\n"),
        ("C095", "src/a.cpp", "std::string copy = std::string(name.c_str());\n", "std::string copy = name;\n"),
        ("C095", "lib/a.dart", "final all = items.toList().toList();\n", "final all = items.toList();\n"),
    ]);
}

#[test]
fn skipped_and_focused_tests() {
    run(&[
        ("C111", JS_T, "describe('a', () => {\n  it.skip('works', () => {});\n});\n", "describe('a', () => {\n  it('works', () => {});\n});\n"),
        ("C111", JS_T, "describe('a', () => {\n  xit('works', () => {});\n});\n", "describe('a', () => {\n  exit('works');\n});\n"),
        ("C111", CS_T, "[Fact(Skip = \"\")]\npublic void Works() { }\n", "[Fact(Skip = \"waiting for MOL-12\")]\npublic void Works() { }\n"),
        ("C111", CS_T, "[Test]\n[Ignore]\npublic void Works() { }\n", "[Test]\n[Ignore(\"waiting for MOL-12\")]\npublic void Works() { }\n"),
        ("C111", JAVA_T, "@Test\n@Disabled\nvoid works() { }\n", "@Test\n@Disabled(\"waiting for MOL-12\")\nvoid works() { }\n"),
        ("C111", KT_T, "@Test\n@Ignore\nfun works() { }\n", "@Test\n@Ignore(\"waiting for MOL-12\")\nfun works() { }\n"),
        ("C111", PY_T, "@pytest.mark.skip\ndef test_a():\n    pass\n", "@pytest.mark.skip(reason='waiting for MOL-12')\ndef test_a():\n    pass\n"),
        ("C111", RS_T, "#[test]\n#[ignore]\nfn works() {}\n", "#[test]\n#[ignore = \"needs the database\"]\nfn works() {}\n"),
        // a reason in a comment on the same line is a reason
        ("C111", RS_T, "#[test]\n#[ignore]\nfn slow() {}\n", "#[test]\n#[ignore] // takes an hour: run with --ignored\nfn slow() {}\n"),
        ("C111", GO_T, "func TestA(t *testing.T) {\n\tt.Skip()\n}\n", "func TestA(t *testing.T) {\n\tt.Skip(\"needs the database\")\n}\n"),
        (
            "C111",
            PHP_T,
            "<?php\nclass CartTest extends TestCase {\n  function testA() { $this->markTestSkipped(); }\n}\n",
            "<?php\nclass CartTest extends TestCase {\n  function testA() { $this->markTestSkipped('needs the database'); }\n}\n",
        ),
        ("C111", RB_T, "describe 'a' do\n  xit 'works' do\n  end\nend\n", "describe 'a' do\n  it 'works' do\n  end\nend\n"),
        ("C111", SWIFT_T, "func testA() throws {\n  throw XCTSkip()\n}\n", "func testA() throws {\n  throw XCTSkip(\"needs the database\")\n}\n"),
        ("C111", DART_T, "test('works', () {}, skip: true);\n", "test('works', () {}, skip: 'needs the database');\n"),
        ("C111", CPP_T, "TEST(Cart, DISABLED_Works) {}\n", "TEST(Cart, Works) {}\n"),
        ("C112", JS_T, "describe('a', () => {\n  fit('works', () => {});\n});\n", "describe('a', () => {\n  it('works', () => { model.fit(data); });\n});\n"),
        ("C112", JS_T, "describe.only('a', () => {\n  it('works', () => {});\n});\n", "describe('a', () => {\n  it('works', () => {});\n});\n"),
        ("C112", RB_T, "describe 'a' do\n  fit 'works' do\n  end\nend\n", "describe 'a' do\n  it 'works' do\n  end\nend\n"),
        ("C112", DART_T, "test('works', () {}, solo: true);\n", "test('works', () {});\n"),
        ("C112", PHP_T, "<?php\nit('works', function () { expect(run())->toBeTrue(); })->only();\n", "<?php\nit('works', function () { expect(run())->toBeTrue(); });\n"),
    ]);
    // the same code outside a test file is not a test
    assert!(!ids("src/cart.ts", "describe.only('a', () => {\n  it('works', () => {});\n});\n").contains(&"C112"));
}

#[test]
fn assertions() {
    run(&[
        ("C113", JS_T, "it('works', () => { expect(true).toBe(true); });\n", "it('works', () => { expect(run()).toBe(true); });\n"),
        ("C113", JS_T, "it('works', () => { expect(result).toEqual(result); });\n", "it('works', () => { expect(result).toEqual(expected); });\n"),
        ("C113", JAVA_T, "@Test\nvoid works() { assertTrue(true); }\n", "@Test\nvoid works() { assertTrue(run()); }\n"),
        ("C113", JAVA_T, "@Test\nvoid works() { assertTrue(total == 5); }\n", "@Test\nvoid works() { assertEquals(5, total); }\n"),
        ("C113", JAVA_T, "@Test\nvoid works() { assertEquals(result, 5); }\n", "@Test\nvoid works() { assertEquals(expectedTotal, 5); }\n"),
        ("C113", CS_T, "[Fact]\npublic void Works() { Assert.True(true); }\n", "[Fact]\npublic void Works() { Assert.True(Run()); }\n"),
        ("C113", CS_T, "[Fact]\npublic void Works() { Assert.Equal(result, 5); }\n", "[Fact]\npublic void Works() { Assert.Equal(5, result); }\n"),
        ("C113", PY_T, "def test_a():\n    assert True\n", "def test_a():\n    assert run()\n"),
        ("C113", PY_T, "def test_a(self):\n    self.assertEqual(total, total)\n", "def test_a(self):\n    self.assertEqual(total, 5)\n"),
        ("C113", GO_T, "func TestA(t *testing.T) {\n\tassert.True(t, true)\n}\n", "func TestA(t *testing.T) {\n\tassert.True(t, run())\n}\n"),
        ("C113", RS_T, "#[test]\nfn works() { assert!(true); }\n", "#[test]\nfn works() { assert!(run()); }\n"),
        (
            "C113",
            PHP_T,
            "<?php\nclass CartTest extends TestCase {\n  function testA() { $this->assertTrue(true); }\n}\n",
            "<?php\nclass CartTest extends TestCase {\n  function testA() { $this->assertTrue($this->cart->ok()); }\n}\n",
        ),
        ("C113", RB_T, "it 'works' do\n  expect(true).to be true\nend\n", "it 'works' do\n  expect(run).to be true\nend\n"),
        ("C113", SWIFT_T, "func testA() {\n  XCTAssertTrue(true)\n}\n", "func testA() {\n  XCTAssertTrue(run())\n}\n"),
        ("C113", DART_T, "test('works', () { expect(true, isTrue); });\n", "test('works', () { expect(run(), isTrue); });\n"),
        ("C113", CPP_T, "TEST(Cart, Works) { EXPECT_TRUE(true); }\n", "TEST(Cart, Works) { EXPECT_TRUE(run()); }\n"),
    ]);
}

#[test]
fn test_habits() {
    run(&[
        ("C114", JS_T, "it('works', async () => {\n  await new Promise(r => setTimeout(r, 500));\n});\n", "it('works', async () => {\n  while (!done) await new Promise(r => setTimeout(r, 5));\n});\n"),
        ("C114", JAVA_T, "@Test\nvoid works() throws Exception {\n  Thread.sleep(500);\n}\n", "@Test\nvoid works() throws Exception {\n  while (!done) Thread.sleep(5);\n}\n"),
        ("C114", CS_T, "[Fact]\npublic async Task Works() {\n  await Task.Delay(500);\n}\n", "[Fact]\npublic async Task Works() {\n  while (!done) await Task.Delay(5);\n  await Task.WhenAny(call, Task.Delay(3000));\n  await Task.Delay(Timeout.Infinite, ct);\n}\n"),
        ("C114", PY_T, "def test_a():\n    time.sleep(2)\n", "def test_a():\n    while not done:\n        time.sleep(0.01)\n"),
        ("C114", GO_T, "func TestA(t *testing.T) {\n\ttime.Sleep(time.Second)\n}\n", "func TestA(t *testing.T) {\n\t<-done\n}\n"),
        ("C114", RB_T, "describe 'a' do\n  it 'works' do\n    sleep 2\n  end\nend\n", "describe 'a' do\n  it 'works' do\n    wait_for(done)\n  end\nend\n"),
        ("C114", RS_T, "#[test]\nfn works() {\n    std::thread::sleep(Duration::from_secs(2));\n}\n", "#[test]\nfn works() {\n    rx.recv().unwrap();\n}\n"),
        ("C114", SWIFT_T, "class CartTests: XCTestCase {\n  func testA() {\n    sleep(2)\n  }\n}\n", "class CartTests: XCTestCase {\n  func testA() {\n    wait(for: [done], timeout: 2)\n  }\n}\n"),
        (
            "C114",
            PHP_T,
            "<?php\nclass CartTest extends TestCase {\n  function testA() {\n    sleep(2);\n  }\n}\n",
            "<?php\nclass CartTest extends TestCase {\n  function testA() {\n    $this->waitFor($done);\n  }\n}\n",
        ),
        ("C114", DART_T, "test('works', () async {\n  await Future.delayed(Duration(seconds: 2));\n});\n", "test('works', () async {\n  await tester.pumpAndSettle();\n});\n"),
        // every error is caught and the test goes on; one kind of error that the test expects is another matter
        (
            "C114",
            JAVA_T,
            "@Test\nvoid works() {\n  try { run(); } catch (Exception e) { }\n}\n",
            "@Test\nvoid works() {\n  try { run(); } catch (NotFoundException e) { }\n}\n",
        ),
        ("C114", CS_T, "[Fact]\npublic void Works() {\n  try { Run(); } catch { }\n}\n", "[Fact]\npublic void Works() {\n  try { Run(); } catch (NotFoundException) { /* already there */ }\n}\n"),
        (
            "C114",
            PY_T,
            "def test_a():\n    try:\n        run()\n    except Exception:\n        pass\n",
            "def test_a():\n    try:\n        run()\n    except KeyError:\n        pass\n",
        ),
        ("C114", JAVA_T, "@Test\nvoid works() {\n  try { run(); } catch (Exception e) { fail(); }\n}\n", "@Test\nvoid works() throws Exception { run(); }\n"),
        // any exception at all makes the test pass
        (
            "C114",
            JAVA_T,
            "@Test(expected = Exception.class)\npublic void works() { run(); }\n",
            "@Test(expected = IllegalStateException.class)\npublic void works() { run(); }\n",
        ),
        (
            "C114",
            CS_T,
            "[TestMethod]\n[ExpectedException(typeof(Exception))]\npublic void Works() { Run(); }\n",
            "[TestMethod]\n[ExpectedException(typeof(InvalidOperationException))]\npublic void Works() { Run(); }\n",
        ),
        ("C114", PY_T, "def test_a():\n    with pytest.raises(Exception):\n        run()\n", "def test_a():\n    with pytest.raises(ValueError):\n        run()\n"),
        // a path of the machine where the test was written; the same text as plain data is not opened
        (
            "C114",
            PY_T,
            "def test_a():\n    data = open('/home/maria/data.csv').read()\n",
            "def test_a(tmp_path):\n    assert normalize('/home/maria/data.csv') == 'data.csv'\n",
        ),
    ]);
    // a script that waits is not a test that waits
    assert!(!ids("scripts/deploy.py", "import time\ntime.sleep(2)\n").contains(&"C114"));
    assert!(!ids("src/worker.py", "import time\ntime.sleep(2)\n").contains(&"C114"));
    run_opt_in(&[
        ("C075", JS_T, "it('works', () => { expect(age(new Date())).toBe(3); });\n", "it('works', () => { expect(age(new Date('2024-01-01'))).toBe(3); });\n"),
        ("C075", CS_T, "[Fact]\npublic void Works() { var now = DateTime.Now; }\n", "[Fact]\npublic void Works() { var now = clock.Now; }\n"),
        ("C075", JAVA_T, "@Test\nvoid works() { var now = LocalDate.now(); }\n", "@Test\nvoid works() { var now = LocalDate.of(2024, 1, 1); }\n"),
        ("C075", PY_T, "def test_a():\n    now = datetime.now()\n", "def test_a():\n    now = datetime(2024, 1, 1)\n"),
        ("C075", GO_T, "func TestA(t *testing.T) {\n\tnow := time.Now()\n}\n", "func TestA(t *testing.T) {\n\tnow := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)\n}\n"),
    ]);
}

#[test]
fn every_quality_rule_has_a_case() {
    // the cases above are written by hand: this keeps the list honest when a rule is added
    let rules = include_str!("../rules_extra/quality.rs");
    let cases = include_str!("quality.rs");
    let mut seen = 0;
    for line in rules.lines() {
        let Some(id) = line.trim().strip_prefix("id: \"").and_then(|l| l.strip_suffix("\",")) else { continue };
        seen += 1;
        assert!(cases.contains(&format!("\"{id}\",")), "no test case for {id}");
    }
    assert!(seen > 40, "the rule ids were not found in the file ({seen})");
}
