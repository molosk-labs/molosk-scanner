//! Tests for the rules that need the shape of the code.

use super::{analyze_texts, check, ids};
use crate::config::ProjectConfig;
use crate::engine::analyze_with;
use crate::profile::{Overrides, Profile};

fn with(toml_text: &str, file: &str, text: &str) -> Vec<&'static str> {
    let cfg: ProjectConfig = toml::from_str(toml_text).expect("valid molosk.toml");
    let profile = Profile::build(&cfg, &Overrides::default()).expect("valid profile");
    analyze_with(&[(file, text)], &profile).findings.iter().map(|f| f.rule).collect()
}

#[test]
fn long_functions() {
    let body = "    total += 1;\n".repeat(101);
    let long = format!("public class A {{\n  public int Run() {{\n    int total = 0;\n{body}    return total;\n  }}\n}}\n");
    let short = format!("public class A {{\n  public int Run() {{\n    int total = 0;\n{}    return total;\n  }}\n}}\n", "    total += 1;\n".repeat(20));
    check("C020", "src/A.cs", &long, &short);
    let r = analyze_texts(&[("src/A.cs", &long)]);
    let f = r.findings.iter().find(|f| f.rule == "C020").unwrap();
    assert_eq!(f.line, 2);
    assert_eq!(f.detail.as_deref(), Some("Run: 103 lines of code (limit: 100)"));
    // the limit is the project's to set
    assert!(with("[thresholds]\nfunction_lines = 10", "src/A.cs", &short).contains(&"C020"));
    assert!(!with("[thresholds]\nfunction_lines = 500", "src/A.cs", &long).contains(&"C020"));
    // Python, by indentation; comments and blank lines do not count
    let py = format!("def run(items):\n    total = 0\n{}    return total\n", "    total += 1\n".repeat(101));
    let padded = format!("def run(items):\n    total = 0\n{}{}    return total\n", "    # note\n\n".repeat(200), "    total += 1\n".repeat(20));
    check("C020", "src/a.py", &py, &padded);
}

#[test]
fn complex_functions() {
    let branches: String = (0..21).map(|i| format!("  if (a === {i}) {{ n += {i}; }}\n")).collect();
    let complex = format!("function pick(a) {{\n  let n = 0;\n{branches}  return n;\n}}\n");
    let simple = "function pick(a) {\n  let n = 0;\n  if (a === 1) { n += 1; }\n  return n;\n}\n";
    check("C021", "src/a.js", &complex, simple);
    // nesting weighs on the cognitive complexity: the same number of branches, nested
    let nested = "func walk(xs [][]int) int {\n\tn := 0\n\tfor _, row := range xs {\n\t\tfor _, x := range row {\n\t\t\tif x > 0 {\n\t\t\t\tif x%2 == 0 {\n\t\t\t\t\tfor i := 0; i < x; i++ {\n\t\t\t\t\t\tif i > 3 && n > 2 || x > 9 {\n\t\t\t\t\t\t\tn++\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\treturn n\n}\n";
    let flat = "func walk(xs []int) int {\n\tn := 0\n\tfor _, x := range xs {\n\t\tn += x\n\t}\n\tif n > 3 {\n\t\tn--\n\t}\n\tif n > 9 {\n\t\tn = 9\n\t}\n\treturn n\n}\n";
    check("C022", "src/a.go", nested, flat);
    check("C023", "src/a.go", nested, flat);
    assert!(!ids("src/a.go", nested).contains(&"C021"), "six branches are few paths");
    let r = analyze_texts(&[("src/a.go", nested)]);
    assert_eq!(r.findings.iter().find(|f| f.rule == "C023").map(|f| f.line), Some(7));
}

#[test]
fn too_many_parameters_on_several_lines() {
    let many = "public class A {\n  public void Send(\n      string a,\n      string b,\n      string c,\n      int d,\n      int e,\n      int f,\n      bool g,\n      bool h,\n      CancellationToken ct)\n  {\n    Go();\n  }\n}\n";
    let few = "public class A {\n  public void Send(\n      string a,\n      CancellationToken ct)\n  {\n    Go();\n  }\n}\n";
    check("C006", "src/A.cs", many, few);
    assert!(with("[thresholds]\nparameters = 1", "src/A.cs", few).contains(&"C006"));
}

#[test]
fn large_classes_and_many_imports() {
    let methods: String = (0..36).map(|i| format!("  m{i}() {{ return {i}; }}\n")).collect();
    let big = format!("export class Everything {{\n{methods}}}\n");
    let small = "export class Small {\n  a() { return 1; }\n  b() { return 2; }\n}\n";
    check("C024", "src/a.ts", &big, small);
    let imports: String = (0..41).map(|i| format!("import {{ x{i} }} from './m{i}';\n")).collect();
    let r = analyze_texts(&[("src/a.ts", &format!("{imports}export const a = 1;\n"))]);
    assert_eq!(r.findings.iter().find(|f| f.rule == "C025").and_then(|f| f.detail.clone()).as_deref(), Some("41 imports (limit: 40)"));
    assert!(!ids("src/a.ts", "import { a } from './a';\nimport b from 'b';\nexport const c = a + b;\n").contains(&"C025"));
}

#[test]
fn empty_functions() {
    check("C026", "src/A.java", "class A {\n  void save(Order o) {\n  }\n}\n", "class A {\n  void save(Order o) {\n    // nothing to save: orders are immutable\n  }\n}\n");
    check("C026", "src/a.py", "def save(order):\n    pass\n", "def save(order):\n    pass  # orders are immutable\n");
    check("C026", "src/a.go", "func Save(o Order) {\n}\n", "func Save(o Order) {\n\tstore(o)\n}\n");
    // constructors that only store their parameters, overrides and hooks are empty on purpose
    for ok in [
        "export class A {\n  constructor(private readonly http: HttpClient) {}\n}\n",
        "export class A {\n  ngOnInit(): void {}\n}\n",
        "export const noop = () => {};\n",
    ] {
        assert!(!ids("src/a.ts", ok).contains(&"C026"), "{ok}");
    }
    assert!(!ids("src/A.cs", "class A : B {\n  public A(int x) : base(x) { }\n  protected override void OnStart() { }\n  public string Name { get; set; }\n}\n").contains(&"C026"));
}

#[test]
fn identical_functions() {
    let body = "    var total = 0;\n    foreach (var item in items) { total += item.Price * item.Quantity; }\n    if (total > 100) { total -= 10; }\n    return total + shipping;\n";
    let twice = format!("class A {{\n  int First(List<Item> items, int shipping) {{\n{body}  }}\n  int Second(List<Item> items, int shipping) {{\n{body}  }}\n}}\n");
    let once = format!("class A {{\n  int First(List<Item> items, int shipping) {{\n{body}  }}\n  int Second(List<Item> items, int shipping) {{\n    return First(items, shipping) + 1;\n  }}\n}}\n");
    check("C047", "src/A.cs", &twice, &once);
    let r = analyze_texts(&[("src/A.cs", &twice)]);
    let f = r.findings.iter().find(|f| f.rule == "C047").unwrap();
    assert_eq!((f.line, f.detail.as_deref()), (8, Some("same body as First (line 2)")));
    // in tests the rule has another name, and the first one stays out
    let got = ids("tests/ATests.cs", &twice);
    assert!(got.contains(&"C115") && !got.contains(&"C047"), "{got:?}");
}

#[test]
fn naming_conventions() {
    check("C050", "src/A.cs", "class A {\n  public void saveOrder() { Go(); }\n}\n", "class A {\n  public void SaveOrder() { Go(); }\n}\n");
    check("C050", "src/A.java", "class A {\n  void SaveOrder() { go(); }\n}\n", "class A {\n  void saveOrder() { go(); }\n}\n");
    check("C050", "src/a.py", "def saveOrder(o):\n    return o\n", "def save_order(o):\n    return o\n");
    check("C051", "src/a.py", "class order_service:\n    limit = 1\n", "class OrderService:\n    limit = 1\n");
    check("C051", "src/a.ts", "export class orderService {\n  a() { return 1; }\n}\n", "export class OrderService {\n  a() { return 1; }\n}\n");
    // unittest hooks and visitors are named by contract
    assert!(!ids("src/a.py", "class T:\n    def setUp(self):\n        self.x = 1\n    def visit_Name(self, node):\n        return node\n").contains(&"C050"));
}

#[test]
fn tests_without_assertions() {
    check("C110", "tests/OrderTests.cs", "public class OrderTests {\n  [Fact]\n  public void Saves() {\n    var o = new Order();\n    o.Save();\n  }\n}\n", "public class OrderTests {\n  [Fact]\n  public void Saves() {\n    var o = new Order();\n    Assert.True(o.Save());\n  }\n}\n");
    check("C110", "src/app.spec.ts", "describe('cart', () => {\n  it('adds', () => {\n    const c = new Cart();\n    c.add(1);\n  });\n});\n", "describe('cart', () => {\n  it('adds', () => {\n    const c = new Cart();\n    expect(c.add(1)).toBe(1);\n  });\n});\n");
    check("C110", "tests/test_cart.py", "def test_adds():\n    c = Cart()\n    c.add(1)\n", "def test_adds():\n    c = Cart()\n    assert c.add(1) == 1\n");
    check("C110", "src/cart_test.go", "func TestAdds(t *testing.T) {\n\tc := NewCart()\n\tc.Add(1)\n}\n", "func TestAdds(t *testing.T) {\n\tc := NewCart()\n\tif c.Add(1) != 1 {\n\t\tt.Fatal(\"wrong\")\n\t}\n}\n");
    check("C110", "tests/cart.rs", "#[test]\nfn adds() {\n    let c = Cart::new();\n    c.add(1);\n}\n", "#[test]\nfn adds() {\n    let c = Cart::new();\n    assert_eq!(c.add(1), 1);\n}\n");
    check("C110", "src/test/java/CartTest.java", "class CartTest {\n  @Test\n  void adds() {\n    Cart c = new Cart();\n    c.add(1);\n  }\n}\n", "class CartTest {\n  @Test\n  void adds() {\n    Cart c = new Cart();\n    assertEquals(1, c.add(1));\n  }\n}\n");
    // a test that states the exception it expects, and the same code outside the tests
    assert!(!ids("tests/OrderTests.cs", "public class OrderTests {\n  [Fact]\n  public void Saves() {\n    var act = () => new Order().Save();\n    act.Should().Throw<Exception>();\n  }\n}\n").contains(&"C110"));
    // a helper written inside a test is not a test
    assert!(!ids("tests/OrderTests.cs", "public class OrderTests {\n  [Fact]\n  public void Saves() {\n    byte[] Entry(string name)\n    {\n      return Encode(name);\n    }\n    Assert.NotNull(Entry(\"a\"));\n  }\n}\n").contains(&"C110"));
    assert!(!ids("src/Order.cs", "public class Orders {\n  [Fact]\n  public void Saves() {\n    var o = new Order();\n    o.Save();\n  }\n}\n").contains(&"C110"));
}

#[test]
fn a_result_that_is_thrown_away() {
    let cases: &[(&str, &str, &str)] = &[
        ("src/a.js", "function f(name) {\n  name.trim();\n  return name;\n}\n", "function f(name) {\n  name = name.trim();\n  this.open.set(name.trim().length > 0);\n  return name\n    .toLowerCase();\n}\n"),
        ("src/a.ts", "export function f(list: string[]) {\n  list.concat(['x']);\n}\n", "export function f(list: string[]) {\n  const all =\n    list.concat(['x']);\n  return all;\n}\n"),
        ("src/A.java", "class A {\n  void f(String s, File tmpFile) {\n    s.toUpperCase();\n  }\n}\n", "class A {\n  String f(String s) {\n    return s.toUpperCase();\n  }\n}\n"),
        ("src/A.java", "class A {\n  void f(File tmpFile) {\n    tmpFile.delete();\n  }\n}\n", "class A {\n  void f(Repo repo, Item item) {\n    repo.delete(item);\n    if (!tmpFile.delete()) { log(); }\n  }\n}\n"),
        ("src/A.cs", "class A {\n    void F(string s, Stream input, byte[] buffer) {\n        s.Trim();\n    }\n}\n", "class A {\n    string F(string s, StringBuilder sb) {\n        sb.Replace(\"a\", \"b\");\n        return s.Trim();\n    }\n}\n"),
        ("src/A.cs", "class A {\n    void F(Stream input, byte[] buffer) {\n        input.Read(buffer, 0, buffer.Length);\n    }\n}\n", "class A {\n    void F(Stream input, byte[] buffer) {\n        var n = input.Read(buffer, 0, buffer.Length);\n        input.ReadExactly(buffer);\n    }\n}\n"),
        ("app/a.py", "def f(name):\n    name.strip()\n    return name\n", "def f(name):\n    name = name.strip()\n    items.sort()\n    return (\n        name.upper()\n    )\n"),
        ("pkg/a.go", "func f(path string) {\n\tos.Remove(path)\n}\n", "func f(path string) error {\n\tdefer os.Remove(path)\n\tif err := os.Remove(path); err != nil {\n\t\treturn err\n\t}\n\t_ = os.Remove(path)\n\treturn nil\n}\n"),
        ("src/a.c", "void f(int fd, char *buf) {\n    read(fd, buf, 10);\n}\n", "void f(int fd, char *buf) {\n    if (read(fd, buf, 10) < 0) return;\n    ssize_t n = read(fd, buf, 10);\n    close(fd);\n}\n"),
        ("src/a.php", "<?php\nfunction f($s) {\n    trim($s);\n}\n", "<?php\nfunction f($s) {\n    $s = trim($s);\n    return strtolower($s);\n}\n"),
    ];
    for (file, bad, good) in cases {
        let got = ids(file, bad);
        assert!(got.contains(&"B029"), "{file}: {bad:?} (findings: {got:?})");
        assert!(!ids(file, good).contains(&"B029"), "{file}: {good:?}");
    }
    // Ruby, Kotlin and Rust give back the last expression of a block: nothing is said there
    assert!(!ids("app/a.rb", "def f(name)\n  name.strip\nend\n").contains(&"B029"));
}

#[test]
fn find_on_a_list_or_an_array() {
    // a parameter
    check(
        "C117",
        "src/A.cs",
        "public class A {\n  public User One(List<User> users, int id) {\n    return users.FirstOrDefault(u => u.Id == id);\n  }\n}\n",
        // without a condition there is nothing to search; a sequence of unknown kind has no `Find`
        "public class A {\n  public User One(List<User> users, IEnumerable<User> more, int id) {\n    var first = users.FirstOrDefault();\n    return users.Find(u => u.Id == id) ?? more.FirstOrDefault(u => u.Id == id) ?? first;\n  }\n}\n",
    );
    // a local list, a list read from the database, an array
    check(
        "C117",
        "src/B.cs",
        "public class B {\n  public async Task<Row> One(Db db, int id) {\n    var rows = await db.Rows.ToListAsync();\n    return rows.FirstOrDefault(r => r.Id == id);\n  }\n}\n",
        // the query itself is translated by the database: it stays as it is
        "public class B {\n  public async Task<Row> One(Db db, int id) {\n    return await db.Rows.FirstOrDefaultAsync(r => r.Id == id);\n  }\n  public Row Two(IQueryable<Row> rows, int id) {\n    return rows.FirstOrDefault(r => r.Id == id);\n  }\n}\n",
    );
    check(
        "C117",
        "src/C.cs",
        "public class C {\n  public string Flag(string[] args) {\n    return args.FirstOrDefault(a => a.StartsWith(\"--\"));\n  }\n}\n",
        "public class C {\n  public string Flag(string[] args) {\n    return Array.Find(args, a => a.StartsWith(\"--\"));\n  }\n}\n",
    );
    // a field of the class, with and without `this`; the list of another object is not known
    check(
        "C117",
        "src/D.cs",
        "public class D {\n  private readonly List<Item> _items = new();\n  public Item One(int id) {\n    return this._items.FirstOrDefault(i => i.Id == id);\n  }\n}\n",
        "public class D {\n  private readonly List<Item> _items = new();\n  public Item One(Other other, int id) {\n    return other._items.FirstOrDefault(i => i.Id == id) ?? _items.Find(i => i.Id == id);\n  }\n}\n",
    );
    let r = analyze_texts(&[("src/A.cs", "public class A {\n  public User One(List<User> users, int id) {\n    return users.FirstOrDefault(u => u.Id == id);\n  }\n}\n")]);
    assert_eq!(r.findings.iter().find(|f| f.rule == "C117").map(|f| f.line), Some(3));
}
