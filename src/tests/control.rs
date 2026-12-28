//! Tests for the checks of `structure/control.rs`.

use super::{analyze_texts, check, ids};
use crate::config::ProjectConfig;
use crate::engine::analyze_with;
use crate::profile::{Overrides, Profile};

/// The lines where a rule is found.
fn at(rule: &str, file: &str, text: &str) -> Vec<u32> {
    analyze_texts(&[(file, text)]).findings.iter().filter(|f| f.rule == rule).map(|f| f.line).collect()
}

/// The rules found with a `molosk.toml`.
fn with(toml_text: &str, file: &str, text: &str) -> Vec<&'static str> {
    let cfg: ProjectConfig = toml::from_str(toml_text).expect("valid molosk.toml");
    let profile = Profile::build(&cfg, &Overrides::default()).expect("valid profile");
    analyze_with(&[(file, text)], &profile).findings.iter().map(|f| f.rule).collect()
}

fn none(rule: &str, file: &str, text: &str) {
    let got = ids(file, text);
    assert!(!got.contains(&rule), "{rule} should not trigger on {file}: {text:?}");
}

#[test]
fn code_after_a_statement_that_leaves() {
    let cs = "public class A {\n  public int Run(int n) {\n    if (n > 0) {\n      return 1;\n      n++;\n    }\n    throw new Exception(\"x\");\n  }\n}\n";
    assert_eq!(at("B027", "src/A.cs", cs), vec![5]);
    // an `if` without braces, the cases of a `switch`, `??` over two lines, a local function
    let fine = "public class A {\n  public int Run(int n) {\n    if (n > 0)\n      return 1;\n    n++;\n    switch (n) {\n      case 1:\n        return 2;\n      case 2:\n        return 3;\n      default:\n        break;\n    }\n    string s = Name ??\n      throw new Exception(\"x\");\n    Log(s);\n    return Local(n);\n    int Local(int k) => k + 1;\n  }\n}\n";
    none("B027", "src/A.cs", fine);
    // no `;`: the statement ends with the line, unless the next line carries it on
    assert_eq!(at("B027", "src/a.js", "function f(a) {\n  return a\n  console.log(a)\n}\n"), vec![3]);
    // a text that goes on in the next lines
    none("B027", "src/c.js", "function f(a, frame) {\n  return `${a}${frame ? `\n\n${frame}\n` : \"\"}`;\n}\n");
    // the body of an `if` whose condition takes two lines
    none("B027", "src/a.js", "function f(a, b) {\n  if (typeof a === 'string' ||\n      typeof b === 'string')\n    return '' + a;\n  if (!a) return '';\n  return b;\n}\n");
    none("B027", "src/a.js", "function f(a) {\n  if (a)\n    return 1\n  return a\n    ? 1\n    : 2\n}\nfunction g() {\n  return helper();\n  function helper() { return 1; }\n}\nfunction h() {\n  return (\n    1\n  );\n}\n");
    assert_eq!(at("B027", "src/a.py", "def f(a):\n    raise ValueError(a)\n    print(a)\n"), vec![3]);
    none("B027", "src/a.py", "def f(a):\n    if a:\n        return 1\n    print(a)\n    return \"\"\"\n    text\n    \"\"\"\n\ndef g(a):\n    try:\n        return a\n    finally:\n        done()\n");
    assert_eq!(at("B027", "src/a.go", "func f(a int) int {\n\tpanic(\"x\")\n\tfmt.Println(a)\n}\n"), vec![3]);
    none("B027", "src/a.swift", "func value() -> Int {\n    return\n        items.count + 1\n}\n");
    assert_eq!(at("B027", "src/a.swift", "func value() -> Int {\n    return 1\n    print(\"x\")\n}\n"), vec![3]);
    none("B027", "src/a.go", "func f(a int) int {\n\tswitch a {\n\tcase 1:\n\t\treturn 1\n\tcase 2:\n\t\treturn 2\n\t}\n\treturn 0\n}\n");
    assert_eq!(at("B027", "src/lib.rs", "fn f(a: i32) -> i32 {\n    return a;\n    let b = 1;\n}\n"), vec![3]);
    none("B027", "src/lib.rs", "fn f(a: i32) -> i32 {\n    if a > 0 {\n        return a;\n    }\n    #[cfg(windows)]\n    return 1;\n    #[cfg(not(windows))]\n    return 2;\n}\n");
    // `break` after `return` in a case, and `return` after `exit`, keep habits and compilers happy
    none("B027", "src/a.c", "int f(int a) {\n  switch (a) {\n    case 1:\n      return 1;\n      break;\n  }\n  exit(1);\n  return 0;\n}\n");
    assert_eq!(at("B027", "src/a.c", "int f(int a) {\n  exit(1);\n  a++;\n  return a;\n}\n"), vec![3]);
    // a macro that closes what another opened, and a `return` only one build has
    none("B027", "src/c.h", "static inline int size(PyObject *op)\n{\n    _Py_COMP_DIAG_PUSH\n    return length(op);\n    _Py_COMP_DIAG_POP\n}\n");
    none("B027", "src/b.c", "int f(int a) {\n  DIAG_PUSH\n  return a;\n  DIAG_POP\n}\nint g(int a) {\n#ifdef FAST\n  return a;\n#endif\n  return slow(a);\n}\n");
}

#[test]
fn loops_that_never_end() {
    // the counter goes the wrong way
    check("B025", "src/a.c", "int f(int n) {\n  int t = 0;\n  for (int i = 0; i < n; i--) {\n    t += i;\n  }\n  return t;\n}\n", "int f(int n) {\n  int t = 0;\n  for (int i = 0; i < n; i++) {\n    t += i;\n  }\n  return t;\n}\n");
    // with an unsigned counter, going down under a limit stops at zero
    none("B025", "src/a.c", "int f(size_t n) {\n  int t = 0;\n  for (size_t i = n - 1; i < n; i--) {\n    t += i;\n  }\n  return t;\n}\n");
    check("B025", "src/A.cs", "public class A {\n  public void Run() {\n    for (int i = 10; i >= 0; i++) {\n      Use(i);\n    }\n  }\n}\n", "public class A {\n  public void Run() {\n    for (int i = 10; i >= 0; i--) {\n      Use(i);\n    }\n  }\n}\n");
    assert_eq!(at("B025", "src/a.go", "func f(n int) int {\n\tt := 0\n\tfor i := 0; i < n; i-- {\n\t\tt += i\n\t}\n\treturn t\n}\n"), vec![3]);
    // nothing in the loop writes to what the condition reads
    let js = "function f(xs, n) {\n  let i = 0;\n  let total = 0;\n  while (i < n) {\n    total += xs[i];\n  }\n  return total;\n}\n";
    assert_eq!(at("B025", "src/a.js", js), vec![4]);
    none("B025", "src/a.js", &js.replace("total += xs[i];", "total += xs[i];\n    i++;"));
    // a function written before the loop changes it; a variable of the module is not the function's
    none("B025", "src/a.js", "function wait(emitter) {\n  let done = false;\n  emitter.on('end', () => { done = true; });\n  while (!done) {\n    tick();\n  }\n}\nlet running = true;\nfunction serve() {\n  while (running) {\n    step();\n  }\n}\n");
    let py = "def f(xs, n):\n    i = 0\n    total = 0\n    while i < n:\n        total += xs[i]\n    return total\n";
    assert_eq!(at("B025", "src/a.py", py), vec![4]);
    none("B025", "src/a.py", &py.replace("total += xs[i]\n", "total += xs[i]\n        i += 1\n"));
    // a flag nobody sets; and what looks like one but is an object, that the call it is given to empties
    assert_eq!(at("B025", "src/b.py", "def f():\n    done = False\n    while not done:\n        step()\n"), vec![3]);
    none("B025", "src/b.py", "def loop(timeout, map=None):\n    if map is None:\n        map = socket_map\n    while map:\n        poll(timeout, map)\n\ndef drain(items):\n    pending = list(items)\n    while pending:\n        pending.pop()\n");
    none("B025", "src/a.py", "def serve():\n    while running:\n        step()\n\ndef read(q):\n    item = q.get()\n    while item is not None:\n        item = q.get()\n");
    let go = "func f(xs []int, n int) int {\n\ti := 0\n\ttotal := 0\n\tfor i < n {\n\t\ttotal += xs[i]\n\t}\n\treturn total\n}\n";
    check("B025", "src/a.go", go, &go.replace("total += xs[i]\n", "total += xs[i]\n\t\ti++\n"));
    let rs = "fn f(xs: &[i32], n: usize) -> i32 {\n    let mut i = 0;\n    let mut total = 0;\n    while i < n {\n        total += xs[i];\n    }\n    total\n}\n";
    check("B025", "src/lib.rs", rs, &rs.replace("total += xs[i];", "total += xs[i];\n        i += 1;"));
    // `i < i` is a comparison of a value with itself: another rule (B030)
    none("B025", "src/f.js", "function f(n) {\n  let i = 0;\n  while (i < i) {\n    use(n);\n  }\n}\n");
    // the limit is the size of a collection that nothing in the loop changes
    assert_eq!(at("B025", "src/B.java", "public class B {\n  public int sum(int[] prices) {\n    int sum = 0;\n    int i = 0;\n    while (i < prices.length) {\n      sum += prices[i];\n    }\n    return sum;\n  }\n}\n"), vec![5]);
    assert_eq!(at("B025", "src/c.py", "def total(xs):\n    i = 0\n    t = 0\n    while i < len(xs):\n        t += xs[i]\n    return t\n"), vec![4]);
    assert_eq!(at("B025", "src/c.go", "func Sum(xs []int) int {\n\ttotal := 0\n\ti := 0\n\tfor i < len(xs) {\n\t\ttotal += xs[0]\n\t}\n\treturn total\n}\n"), vec![4]);
    // the loop takes items out of it, hands it to somebody, or is how a queue is emptied
    none("B025", "src/c.js", "function f(list, queue) {\n  let i = 0;\n  while (i < list.length) {\n    list.splice(i, 1);\n  }\n  while (i < list.length) {\n    prune(list);\n  }\n  while (queue.length > 0) {\n    step();\n  }\n  while (i < this.items.length) {\n    step();\n  }\n}\n");
    // it has another name, or somebody else was given it, before the loop
    none("B025", "src/d.js", "function f(list) {\n  const rest = list;\n  let i = 0;\n  while (i < list.length) {\n    rest.pop();\n  }\n}\n");
    none("B025", "src/e.js", "function g(list) {\n  const feed = watch(list);\n  let i = 0;\n  while (i < list.length) {\n    feed.poll();\n  }\n}\n");
    none("B025", "src/c.py", "def f(xs):\n    i = 0\n    while i < len(xs):\n        xs[i] = None\n        i += 1\n    while i < len(xs):\n        del xs[0]\n");
    // a field may be changed by any call, or by another thread
    none("B025", "src/A.java", "public class A {\n  private boolean running = true;\n  public void run() {\n    while (running) {\n      step();\n    }\n  }\n  public void read(int n) {\n    int i = 0;\n    while (i < n) {\n      if (done()) { break; }\n    }\n  }\n  public void fill(int[] xs, int n) {\n    int i = 0;\n    while (i < n) {\n      i = next(xs, i);\n    }\n  }\n}\n");
    check("B025", "src/A.java", "public class A {\n  public int sum(int[] xs, int n) {\n    int i = 0;\n    int total = 0;\n    while (i < n) {\n      total += xs[i];\n    }\n    return total;\n  }\n}\n", "public class A {\n  public int sum(int[] xs, int n) {\n    int i = 0;\n    int total = 0;\n    while (i < n) {\n      total += xs[i++];\n    }\n    return total;\n  }\n}\n");
    // in C a call may change what it is given, and an address may be kept
    none("B025", "src/a.c", "int f(int n) {\n  int i = 0;\n  while (i < n) {\n    advance(&i);\n  }\n  int stop = 0;\n  watch(&stop);\n  while (!stop) {\n    work();\n  }\n  return i;\n}\n");
}

#[test]
fn recursion_that_never_ends() {
    let cs = "public class A {\n  private int size;\n  public int Size {\n    get { return Size; }\n    set { size = value; }\n  }\n  public void Close() {\n    Close();\n  }\n  public string Name => Name;\n}\n";
    assert_eq!(at("B026", "src/A.cs", cs), vec![4, 7, 10]);
    // (a rule keeps three findings for a file: the other forms go in a file of their own)
    assert_eq!(at("B026", "src/B.cs", "public class B {\n  public int Count {\n    get => Count;\n    set => Count = value;\n  }\n}\n"), vec![3, 4]);
    none("B026", "src/B.cs", "public class B {\n  private int count;\n  public int Count {\n    get => count;\n    set => count = value;\n  }\n  public int Total => Count;\n}\n");
    // the field, another object, another function of the same name
    let fine = "public class A {\n  private int size;\n  public int Size {\n    get { return size; }\n    set { size = value; }\n  }\n  public void Close() {\n    inner.Close();\n  }\n  public void Add(int value) {\n    Add((long)value);\n  }\n  public string Name => name;\n  public int Depth(Node n) {\n    if (n == null) { return 0; }\n    return 1 + Depth(n.Next);\n  }\n  void IDisposable.Dispose() {\n    Dispose();\n  }\n}\n";
    none("B026", "src/A.cs", fine);
    let ts = "class A {\n  get size() {\n    return this.size;\n  }\n  set size(v) {\n    this.size = v;\n  }\n  close() {\n    this.close();\n  }\n}\n";
    assert_eq!(at("B026", "src/a.ts", ts), vec![2, 5, 8]);
    assert_eq!(at("B026", "src/b.ts", "function walk(node) {\n  return walk(node.next);\n}\n"), vec![1]);
    // a function declared inside a method has a name of its own
    none("B026", "src/c.ts", "class Session {\n  constructor() {\n    const event = (body, name) => {\n      this.event(body, name);\n    };\n    start(event);\n  }\n}\n");
    // inside a class, `close()` is another function; a call handed to a timer is not made now
    none("B026", "src/a.ts", "class A {\n  get size() {\n    return this._size;\n  }\n  close() {\n    close();\n  }\n}\nfunction walk(node) {\n  if (!node) { return 0; }\n  return 1 + walk(node.next);\n}\nfunction poll() {\n  setTimeout(() => poll(), 100);\n}\nasync function tick() {\n  await work();\n  tick();\n}\n");
    let py = "class A:\n    @property\n    def size(self):\n        return self.size\n\n    def close(self):\n        self.close()\n\ndef fact(n):\n    return n * fact(n - 1)\n";
    assert_eq!(at("B026", "src/a.py", py), vec![3, 6, 9]);
    none("B026", "src/a.py", "class A:\n    @property\n    def size(self):\n        return self._size\n\n    def close(self):\n        close(self.handle)\n\ndef fact(n):\n    return 1 if n < 2 else n * fact(n - 1)\n");
    assert_eq!(at("B026", "src/a.go", "func (s *Server) Close() error {\n\treturn s.Close()\n}\n\nfunc Walk(n int) int {\n\treturn Walk(n - 1)\n}\n"), vec![1, 5]);
    none("B026", "src/a.go", "func (s *Server) Close() error {\n\treturn s.conn.Close()\n}\n\nfunc (s *Server) Len() int {\n\treturn Len(s.items)\n}\n\nfunc Walk(n int) int {\n\tif n == 0 {\n\t\treturn 0\n\t}\n\treturn Walk(n - 1)\n}\n");
    assert_eq!(at("B026", "src/lib.rs", "impl Config {\n    fn new() -> Self {\n        Self::new()\n    }\n}\nfn depth(n: u32) -> u32 {\n    depth(n - 1) + 1\n}\n"), vec![2, 6]);
    // the name is given to another function inside this one
    none("B026", "src/b.rs", "fn symlink(src: &Path, dst: &Path) {\n    use std::os::unix::fs::symlink;\n    symlink(src, dst).unwrap();\n}\n");
    // a trait implemented with the method the type already has
    none("B026", "src/lib.rs", "impl Default for Config {\n    fn default() -> Self {\n        Self::new()\n    }\n}\nimpl Named for Config {\n    fn name(&self) -> &str {\n        self.name()\n    }\n}\nfn depth(n: u32) -> u32 {\n    if n == 0 { 0 } else { depth(n - 1) + 1 }\n}\n");
    check("B026", "src/a.kt", "class A {\n    val size: Int\n        get() = size\n}\n", "class A {\n    val size: Int = 0\n        get() = field\n}\n");
    check("B026", "src/A.java", "public class A {\n  public void close() {\n    close();\n  }\n}\n", "public class A {\n  public void close() {\n    super.close();\n  }\n  public void log(int value) {\n    log(String.valueOf(value));\n  }\n}\n");
}

#[test]
fn conditions_with_one_answer() {
    let js = "function f(a, s, xs) {\n  if (a && !a) {\n    go();\n  }\n  if (s === \"x\" && s === \"y\") {\n    go();\n  }\n  if (a !== 1 || a !== 2) {\n    go();\n  }\n  if (xs.length < 0) {\n    go();\n  }\n  if (a > 0) {\n    if (a > 0) {\n      go();\n    }\n  }\n}\n";
    assert_eq!(at("B028", "src/a.js", js), vec![2, 5, 8]);
    // B028 keeps three findings for a file: the others are found on their own
    assert_eq!(at("B028", "src/a.js", "function f(a, xs) {\n  if (a > 0) {\n    if (a > 0) {\n      go();\n    }\n  } else {\n    if (a > 0) {\n      go();\n    }\n  }\n}\n"), vec![3, 7]);
    // a field called `length` may hold a number read from a request, negative included
    none("B028", "src/a.js", "function f(range, xs) {\n  if (range.length < 0) {\n    go();\n  }\n  if (xs.length >= 0) {\n    go();\n  }\n}\n");
    // a size, or a number without a sign, below zero is another rule (B080): the line is left to it
    none("B028", "src/A.java", "public class A {\n  void run(List<String> xs) {\n    if (xs.size() < 0) {\n      if (xs.size() < 0) {\n        go();\n      }\n    }\n  }\n}\n");
    none("B028", "src/a.c", "int f(unsigned int n) {\n  if (n < 0) {\n    if (n < 0) {\n      return 1;\n    }\n  }\n  return 0;\n}\n");
    assert_eq!(at("B028", "src/a.c", "int f(int n) {\n  if (n < 0) {\n    if (n < 0) {\n      return 1;\n    }\n  }\n  return 0;\n}\n"), vec![3]);
    // so is a comparison with `true` (C064), where that rule looks; elsewhere the contradiction is told
    none("B028", "src/B.java", "public class B {\n  void run(boolean ok) {\n    if (ok == true && ok == false) {\n      go();\n    }\n  }\n}\n");
    assert_eq!(at("B028", "src/c.js", "function f(ok) {\n  if (ok === true && ok === false) {\n    go();\n  }\n}\n"), vec![2]);
    // a constant asked twice is still a constant: one finding for the line, C084
    none("B028", "src/d.js", "function f() {\n  if (true) {\n    if (true) {\n      go();\n    }\n  }\n}\n");
    assert_eq!(at("C084", "src/d.js", "function f() {\n  if (true) {\n    if (true) {\n      go();\n    }\n  }\n}\n"), vec![2, 3]);
    let fine = "function f(a, s, xs, box) {\n  if (a && !s) {\n    go();\n  }\n  if (s === \"x\" || s === \"y\") {\n    go();\n  }\n  if (a !== 1 && a !== 2) {\n    go();\n  }\n  if (xs.length <= 0) {\n    go();\n  }\n  if (box.length < 0 || box.width < 0) {\n    go();\n  }\n  if (a) {\n    a = next();\n    if (a) {\n      go();\n    }\n  }\n  if (s == 1 && s == \"1\") {\n    go();\n  }\n}\n";
    none("B028", "src/a.js", fine);
    // `==` converts in JavaScript: a number equals both "" and "0"
    none("B028", "src/b.js", "function f(x) {\n  if (x == \"\" && x == \"0\") {\n    go();\n  }\n}\n");
    assert_eq!(at("B028", "src/b.js", "function f(x) {\n  if (x === \"\" && x === \"0\") {\n    go();\n  }\n  if (x == \"a\" && x == \"b\") {\n    go();\n  }\n}\n"), vec![2, 5]);
    assert_eq!(at("B028", "src/a.py", "def f(a, xs):\n    if a and not a:\n        go()\n    if len(xs) < 0:\n        go()\n    if a == 1 and a == 2:\n        go()\n"), vec![2, 6]);
    none("B028", "src/a.py", "def f(a, b, xs):\n    if a or not b:\n        go()\n    if len(xs) == 0:\n        go()\n    if a == 1 or a == 2:\n        go()\n    if a:\n        if b:\n            go()\n");
    check("B028", "src/A.cs", "public class A {\n  public void Run(string name) {\n    if (name == \"a\" && name == \"b\") {\n      Go();\n    }\n  }\n}\n", "public class A {\n  public void Run(string name) {\n    if (name == \"a\" || name == \"b\") {\n      Go();\n    }\n  }\n}\n");
    // asking again inside a lock is the point of asking twice
    none("B028", "src/A.cs", "public class A {\n  public A Get() {\n    if (instance == null) {\n      lock (gate) {\n        if (instance == null) {\n          instance = new A();\n        }\n      }\n    }\n    return instance;\n  }\n}\n");
    check("B028", "src/a.go", "func f(x int, xs []int) {\n\tif x == 1 && x == 2 {\n\t\trun()\n\t}\n}\n", "func f(x int, xs []int) {\n\tif x == 1 || x == 2 {\n\t\trun()\n\t}\n}\n");
    none("B028", "src/a.go", "func f(xs []int) {\n\tif len(xs) < 0 {\n\t\trun()\n\t}\n}\n");
    check("B028", "src/lib.rs", "fn f(a: bool, b: bool) {\n    if a && !a {\n        run();\n    }\n}\n", "fn f(a: bool, b: bool) {\n    if a && !b {\n        run();\n    }\n}\n");
}

#[test]
fn the_same_condition_twice_in_a_chain() {
    let cs = "public class A {\n  public void Run(string kind) {\n    if (kind == \"a\") {\n      One();\n    } else if (kind == \"b\") {\n      Two();\n    } else if (kind == \"a\") {\n      Three();\n    }\n  }\n}\n";
    assert_eq!(at("B031", "src/A.cs", cs), vec![7]);
    // conditions that differ only inside a string are not the same condition
    none("B031", "src/A.cs", &cs.replace("} else if (kind == \"a\")", "} else if (kind == \"c\")"));
    let js = "function f(k, it) {\n  if (k === 'a') {\n    one();\n  } else if (k === 'b') {\n    two();\n  } else if (k === 'a') {\n    three();\n  }\n}\n";
    assert_eq!(at("B031", "src/a.js", js), vec![6]);
    none("B031", "src/a.js", &js.replace("} else if (k === 'a')", "} else if (k === 'c')"));
    // regular expressions are part of the condition too
    none("B031", "src/a.js", "function f(v) {\n  if (/^(yes|on)$/i.test(v)) {\n    one();\n  } else if (/^(no|off)$/i.test(v)) {\n    two();\n  }\n}\n");
    assert_eq!(at("B031", "src/a.js", "function f(v) {\n  if (/^yes$/i.test(v)) {\n    one();\n  } else if (/^yes$/i.test(v)) {\n    two();\n  }\n}\n"), vec![4]);
    // each call takes the next item: the same call is another question
    none("B031", "src/a.js", "function f(it) {\n  if (it.next()) {\n    one();\n  } else if (it.next()) {\n    two();\n  }\n}\n");
    // an `else if` that belongs to another `if`, written without braces in between
    none("B031", "src/a.js", "function f(a, b) {\n  if (a) {\n    one();\n  }\n  if (b) two();\n  else if (a) {\n    three();\n  }\n}\n");
    let py = "def f(k):\n    if k == \"a\":\n        one()\n    elif k == \"b\":\n        two()\n    elif k == \"a\":\n        three()\n";
    assert_eq!(at("B031", "src/a.py", py), vec![6]);
    none("B031", "src/a.py", &py.replace("elif k == \"a\"", "elif k == \"c\""));
    let go = "func f(k int) {\n\tif k == 1 {\n\t\tone()\n\t} else if k == 2 {\n\t\ttwo()\n\t} else if k == 1 {\n\t\tthree()\n\t}\n}\n";
    check("B031", "src/a.go", go, &go.replace("} else if k == 1 {", "} else if k == 3 {"));
    let rs = "fn f(k: i32) {\n    if k == 1 {\n        one();\n    } else if k == 2 {\n        two();\n    } else if k == 1 {\n        three();\n    }\n}\n";
    check("B031", "src/lib.rs", rs, &rs.replace("} else if k == 1 {", "} else if k == 3 {"));
}

#[test]
fn the_same_case_twice() {
    let js = "function f(k) {\n  switch (k) {\n    case \"a\":\n      one();\n      break;\n    case \"b\":\n      two();\n      break;\n    case \"a\":\n      three();\n      break;\n  }\n}\n";
    assert_eq!(at("B032", "src/a.js", js), vec![9]);
    none("B032", "src/a.js", &js.replace("    case \"a\":\n      three", "    case \"c\":\n      three"));
    let py = "def f(k):\n    match k:\n        case \"a\":\n            one()\n        case \"b\":\n            two()\n        case \"a\":\n            three()\n";
    assert_eq!(at("B032", "src/a.py", py), vec![7]);
    none("B032", "src/a.py", &py.replace("        case \"a\":\n            three", "        case \"c\":\n            three"));
    let php = "<?php\nfunction f($k) {\n  switch ($k) {\n    case 1:\n      one();\n      break;\n    case 1:\n      two();\n      break;\n  }\n}\n";
    check("B032", "src/a.php", php, &php.replace("    case 1:\n      two", "    case 2:\n      two"));
}

#[test]
fn a_case_that_runs_into_the_next() {
    let js = "function f(k) {\n  switch (k) {\n    case 1:\n      one();\n    case 2:\n      two();\n      break;\n    default:\n      three();\n  }\n}\n";
    assert_eq!(at("B033", "src/a.js", js), vec![3]);
    // it ends, it says it is meant, or it has nothing of its own
    none("B033", "src/a.js", &js.replace("      one();\n", "      one();\n      break;\n"));
    none("B033", "src/a.js", &js.replace("      one();\n", "      one();\n      // falls through\n"));
    none("B033", "src/a.js", &js.replace("      one();\n", ""));
    none("B033", "src/a.js", &js.replace("      one();\n", "      if (k) { return 1; }\n      one();\n"));
    // `default:` as the key of an object is not a label
    none("B033", "src/b.js", "async function f(d, answers) {\n  switch (d.type) {\n    case 'confirmation':\n      answers[d.id] = await confirm({\n        message: d.message,\n        default: d.default,\n      });\n      break;\n    case 'list':\n      answers[d.id] = await select(d);\n      break;\n  }\n}\n");
    assert_eq!(at("B033", "src/b.js", "function f(k) {\n  switch (k) {\n    case 1: one();\n    case 2: two(); break;\n    case 3: three();\n    default: four();\n  }\n}\n"), vec![3, 5]);
    let java = "public class A {\n  void run(int k) {\n    switch (k) {\n      case 1:\n        one();\n      case 2:\n        two();\n        break;\n    }\n  }\n}\n";
    check("B033", "src/A.java", java, &java.replace("        one();\n", "        one();\n        break;\n"));
    // each case of the arrow form is one expression
    none("B033", "src/A.java", "public class A {\n  void run(int k) {\n    switch (k) {\n      case 1 -> one();\n      case 2 -> two();\n      default -> three();\n    }\n  }\n}\n");
    let c = "void run(int k) {\n  switch (k) {\n    case 1:\n      one();\n    case 2:\n      two();\n      break;\n  }\n}\n";
    check("B033", "src/a.c", c, &c.replace("      one();\n", "      one();\n      /* FALLTHRU */\n"));
    let php = "<?php\nfunction run($k) {\n  switch ($k) {\n    case 1:\n      one();\n    case 2:\n      two();\n      break;\n  }\n}\n";
    check("B033", "src/a.php", php, &php.replace("      one();\n", "      return one();\n"));
    // where the language does not let a case run into the next, there is nothing to find
    none("B033", "src/a.go", "func run(k int) {\n\tswitch k {\n\tcase 1:\n\t\tone()\n\tcase 2:\n\t\ttwo()\n\t}\n}\n");
    none("B033", "src/A.cs", "public class A {\n  void Run(int k) {\n    switch (k) {\n      case 1:\n        One();\n        goto case 2;\n      case 2:\n        Two();\n        break;\n    }\n  }\n}\n");
}

#[test]
fn branches_without_braces_that_mislead() {
    let c = "int f(int a) {\n  if (a)\n    a++;\n    a--;\n  return a;\n}\n";
    assert_eq!(at("B042", "src/a.c", c), vec![4]);
    none("B042", "src/a.c", "int f(int a) {\n  if (a)\n    a++;\n  a--;\n  if (a)\n    a++;\n  else\n    a--;\n  for (int i = 0; i < a; i++)\n    for (int j = 0; j < a; j++)\n      a += j;\n  return a;\n}\n");
    let cs = "public class A {\n  public void Run(bool ok) {\n    if (ok)\n      One();\n      Two();\n  }\n}\n";
    check("B042", "src/A.cs", cs, &cs.replace("    if (ok)\n", "    if (ok)\n    {\n").replace("      Two();\n", "      Two();\n    }\n"));
    check("B042", "src/a.js", "function f(a) {\n  for (const x of a)\n    one(x);\n    two(x);\n}\n", "function f(a) {\n  for (const x of a)\n    one(x);\n  two(a);\n}\n");
    // the `else` is lined up with the first `if` and belongs to the second
    let wrong = "int f(int a, int b) {\n  if (a)\n    if (b)\n      one();\n  else\n    two();\n  return 0;\n}\n";
    assert_eq!(at("B043", "src/a.c", wrong), vec![5]);
    none("B043", "src/a.c", "int f(int a, int b) {\n  if (a)\n    if (b)\n      one();\n    else\n      two();\n  if (a) {\n    if (b)\n      one();\n  } else\n    two();\n  if (a)\n    if (b) one(); else two();\n  else\n    three();\n  return 0;\n}\n");
    check("B043", "src/A.java", "public class A {\n  void run(boolean a, boolean b) {\n    if (a)\n      if (b) one();\n    else\n      two();\n  }\n}\n", "public class A {\n  void run(boolean a, boolean b) {\n    if (a)\n      one();\n    else\n      two();\n  }\n}\n");
}

#[test]
fn empty_blocks() {
    let cs = "public class A {\n  public void Run(bool ok) {\n    if (ok) {\n    }\n    Go();\n  }\n}\n";
    assert_eq!(at("C027", "src/A.cs", cs), vec![3]);
    // a comment says why; an empty `catch` is another rule; the header of a loop may do all the work
    none("C027", "src/A.cs", "public class A {\n  public void Run(bool ok) {\n    if (ok) {\n      // nothing to do: the caller logs it\n    }\n    try { Go(); } catch (Exception) { }\n    while (reader.Read()) { }\n    for (var p = head; p != null; p = p.Next) { }\n  }\n}\n");
    // a loop over a collection with nothing inside runs an iterator, or a generator, to its end
    check("C027", "src/a.js", "function f(a, xs) {\n  while (a) {}\n}\n", "function f(a, xs) {\n  for (const x of xs) { use(x); }\n  for (const x of xs) {}\n  while (i--) {}\n}\n");
    none("C027", "src/g.py", "def drain(steps):\n    for step in steps:\n        pass\n");
    // the comment that says why comes after `pass`
    none("C027", "src/h.py", "def f(a):\n    if a:\n        go()\n    else:\n        pass\n        # TODO: it depends on the target\n    done()\n");
    assert_eq!(at("C027", "src/h.py", "def f(a):\n    if a:\n        go()\n    else:\n        pass\n    # then the rest\n    done()\n"), vec![4]);
    check("C027", "src/a.py", "def f(a):\n    if a:\n        pass\n    go()\n", "def f(a):\n    if a:\n        pass  # not handled yet\n    go()\n");
    // `pass` before an `elif` says "nothing for this case"; after the last one it says nothing
    none("C027", "src/a.py", "def f(a, b):\n    if a:\n        pass\n    elif b:\n        go()\n");
    assert_eq!(at("C027", "src/a.py", "def f(a, b):\n    if a:\n        go()\n    else:\n        pass\n"), vec![4]);
    // braces that are not the body of the `if`, and a comment between them
    none("C027", "src/B.cs", "public class B {\n  public string Run(object o) {\n    if (o is string { } s) return s;\n    if (Find(o) is not { } found) return null;\n    if (o == null) { /* nothing to do */ }\n    return found;\n  }\n}\n");
    none("C027", "src/b.js", "function f(a) {\n  if (a) return {};\n  if (a.b) a.c().then(done, function () {});\n}\n");
    none("C027", "src/b.rs", "fn f(never: Never, rest: std::vec::IntoIter<u8>) -> u8 {\n    for _ in rest {}\n    match never {}\n}\n");
    // the text of a macro is not code yet
    none("C027", "src/b.c", "#define SET(a, b) do { \\\n  a = b; \\\n} while (0)\n\n#define NOTHING(x)  do {} while (0)\nint f(int k) {\n  switch (k) {\n#define ONE(n) case n: return n;\n    LIST(ONE)\n#undef ONE\n    default:\n      break;\n  }\n  return 0;\n}\n");
    none("C085", "src/b.c", "int f(int k) {\n  switch (k) {\n#define ONE(n) case n: return n;\n    LIST(ONE)\n#undef ONE\n    default:\n      break;\n  }\n  return 0;\n}\n");
    check("C027", "src/a.go", "func f(err error) {\n\tif err != nil {\n\t}\n}\n", "func f(err error) {\n\tif err != nil {\n\t\treturn\n\t}\n\tfor {\n\t}\n}\nfunc g() {\n\tselect {}\n}\n");
    check("C027", "src/lib.rs", "fn f(a: bool) {\n    if a {\n    } else {\n        run();\n    }\n}\n", "fn f(a: bool) {\n    if a {\n        run();\n    }\n    loop {}\n}\n");
}

#[test]
fn branches_with_the_same_code() {
    let cs = "public class A {\n  public int Run(bool ok) {\n    int x;\n    if (ok) {\n      x = 1;\n    } else {\n      x = 1;\n    }\n    return x;\n  }\n}\n";
    assert_eq!(at("C028", "src/A.cs", cs), vec![4]);
    none("C028", "src/A.cs", &cs.replace("    } else {\n      x = 1;", "    } else {\n      x = 2;"));
    // the same code with another text in a string is not the same code
    none("C028", "src/A.cs", "public class A {\n  public string Run(bool ok) {\n    string s;\n    if (ok) {\n      s = \"yes\";\n    } else {\n      s = \"no\";\n    }\n    return ok ? \"yes\" : \"no\";\n  }\n}\n");
    // two branches of several: the copy has more than one line
    let chain = "function f(a, b, c) {\n  if (a) {\n    x = 1;\n    y = 2;\n  } else if (b) {\n    x = 3;\n  } else if (c) {\n    x = 1;\n    y = 2;\n  }\n}\n";
    assert_eq!(at("C028", "src/a.js", chain), vec![7]);
    none("C028", "src/a.js", "function f(a, b, c) {\n  if (a) {\n    x = 1;\n  } else if (b) {\n    x = 3;\n  } else if (c) {\n    x = 1;\n  }\n}\n");
    // a text that runs over several lines is part of what the branch does
    none("C028", "src/a.js", "function f(a) {\n  let q;\n  if (a) {\n    q = `SELECT *\n         FROM users`;\n  } else {\n    q = `SELECT *\n         FROM orders`;\n  }\n  return q;\n}\n");
    check("C028", "src/a.ts", "function f(a: boolean, b: number) {\n  const v = a ? load(b) : load(b);\n  return v;\n}\n", "function f(a: boolean, b?: number, c?: number) {\n  const v = a ? b : c;\n  const w = a?.x ?? b;\n  return v ? [w, 1] : [w, 2];\n}\n");
    // what other rules report is left to them: `a ? b : b` (C096), the `if` that returns true or false (C065)
    none("C028", "src/b.ts", "function f(a: boolean, b: number) {\n  const v = a ? b : b;\n  return v;\n}\n");
    none("C028", "src/B.java", "public class B {\n  boolean ok(int a) {\n    if (a > 1) {\n      return true;\n    } else {\n      return true;\n    }\n  }\n}\n");
    none("C028", "src/b.py", "def ok(a):\n    if a:\n        return True\n    else:\n        return True\n");
    let sw = "function f(k) {\n  switch (k) {\n    case 1:\n      go();\n      break;\n    case 2:\n      go();\n      break;\n    default:\n      go();\n      break;\n  }\n}\n";
    assert_eq!(at("C028", "src/a.js", sw), vec![2]);
    none("C028", "src/a.js", &sw.replace("    default:\n      go();", "    default:\n      stop();"));
    check("C028", "src/a.py", "def f(a):\n    if a:\n        x = 1\n    else:\n        x = 1\n    return x\n", "def f(a):\n    if a:\n        x = 1\n    else:\n        x = 2\n    return x\n");
    check("C028", "src/a.py", "def f(a):\n    return 1 if a else 1\n", "def f(a, xs):\n    y = [1 if a else 2 for x in xs]\n    return 1 if a else 2\n");
    let go = "func f(a bool) int {\n\tx := 0\n\tif a {\n\t\tx = 1\n\t} else {\n\t\tx = 1\n\t}\n\treturn x\n}\n";
    check("C028", "src/a.go", go, &go.replace("} else {\n\t\tx = 1", "} else {\n\t\tx = 2"));
    let rs = "fn f(a: bool) -> i32 {\n    let x;\n    if a {\n        x = 1;\n    } else {\n        x = 1;\n    }\n    x\n}\n";
    check("C028", "src/lib.rs", rs, &rs.replace("} else {\n        x = 1;", "} else {\n        x = 2;"));
}

#[test]
fn switch_shapes() {
    let js = "function f(k) {\n  switch (k) {\n    case 1:\n      one();\n      break;\n    case 2:\n      two();\n      break;\n  }\n}\n";
    let on = "[rules]\nenable = [\"C040\"]";
    // off until the project asks for it
    assert!(!ids("src/a.js", js).contains(&"C040"));
    assert!(with(on, "src/a.js", js).contains(&"C040"));
    assert!(!with(on, "src/a.js", &js.replace("  }\n}\n", "    default:\n      three();\n  }\n}\n")).contains(&"C040"));
    assert!(with(on, "src/a.py", "def f(k):\n    match k:\n        case 1:\n            one()\n        case 2:\n            two()\n").contains(&"C040"));
    assert!(!with(on, "src/a.py", "def f(k):\n    match k:\n        case 1:\n            one()\n        case _:\n            two()\n").contains(&"C040"));
    assert!(with(on, "src/A.cs", "public class A {\n  void Run(int k) {\n    switch (k) {\n      case 1:\n        One();\n        break;\n      case 2:\n        Two();\n        break;\n    }\n  }\n}\n").contains(&"C040"));
    assert!(with(on, "src/a.go", "func f(k int) {\n\tswitch k {\n\tcase 1:\n\t\tone()\n\tcase 2:\n\t\ttwo()\n\t}\n}\n").contains(&"C040"));
    assert!(!with(on, "src/a.go", "func f(k int) {\n\tswitch k {\n\tcase 1:\n\t\tone()\n\tdefault:\n\t\ttwo()\n\t}\n}\n").contains(&"C040"));
    // one case is an `if`
    let single = "function f(k) {\n  switch (k) {\n    case 1:\n      one();\n      break;\n    default:\n      two();\n  }\n}\n";
    assert_eq!(at("C085", "src/a.js", single), vec![2]);
    none("C085", "src/a.js", js);
    check("C085", "src/a.go", "func f(k int) {\n\tswitch k {\n\tcase 1:\n\t\tone()\n\t}\n}\n", "func f(k int, x any) {\n\tswitch k {\n\tcase 1, 2:\n\t\tone()\n\t}\n\tswitch v := x.(type) {\n\tcase int:\n\t\tuse(v)\n\t}\n}\n");
    check("C085", "src/A.cs", "public class A {\n  void Run(int k) {\n    switch (k) {\n      case 1:\n        One();\n        break;\n    }\n  }\n}\n", "public class A {\n  string Name(int k) {\n    return k switch {\n      1 => \"one\",\n      _ => \"other\",\n    };\n  }\n}\n");
}

#[test]
fn an_if_that_holds_only_another_if() {
    let cs = "public class A {\n  public void Run(bool a, bool b) {\n    if (a) {\n      if (b) {\n        Go();\n      }\n    }\n  }\n}\n";
    assert_eq!(at("C066", "src/A.cs", cs), vec![4]);
    // an `else` on either, or anything else in the outer one, and the two are not one
    none("C066", "src/A.cs", &cs.replace("        Go();\n      }\n", "        Go();\n      } else {\n        Stop();\n      }\n"));
    none("C066", "src/A.cs", &cs.replace("      }\n    }\n", "      }\n      Stop();\n    }\n"));
    none("C066", "src/A.cs", &cs.replace("      }\n    }\n", "      }\n    } else {\n      Stop();\n    }\n"));
    check("C066", "src/a.js", "function f(a, b) {\n  if (a) {\n    if (b) {\n      go();\n    }\n  }\n}\n", "function f(a, b) {\n  if (a) {\n    if (b) {\n      go();\n    }\n  } else stop();\n}\n");
    check("C066", "src/a.py", "def f(a, b):\n    if a:\n        if b:\n            go()\n", "def f(a, b):\n    if a:\n        if b:\n            go()\n        stop()\n    if a:\n        if b:\n            go()\n    else:\n        stop()\n");
    check("C066", "src/a.go", "func f(a, b bool) {\n\tif a {\n\t\tif b {\n\t\t\trun()\n\t\t}\n\t}\n}\n", "func f(a bool) {\n\tif a {\n\t\tif x := next(); x {\n\t\t\trun()\n\t\t}\n\t}\n}\n");
    check("C066", "src/lib.rs", "fn f(a: bool, b: bool) {\n    if a {\n        if b {\n            run();\n        }\n    }\n}\n", "fn f(a: bool, b: Option<i32>) {\n    if a {\n        if let Some(x) = b {\n            run(x);\n        }\n    }\n}\n");
}

#[test]
fn branches_without_braces() {
    let on = "[rules]\nenable = [\"C068\"]";
    let cs = "public class A {\n  public int Run(bool ok) {\n    if (ok) return 1;\n    return 0;\n  }\n}\n";
    assert!(!ids("src/A.cs", cs).contains(&"C068"));
    assert!(with(on, "src/A.cs", cs).contains(&"C068"));
    assert!(with(on, "src/A.cs", "public class A {\n  public int Run(bool ok) {\n    if (ok)\n      return 1;\n    return 0;\n  }\n}\n").contains(&"C068"));
    // the brace on the next line, and the end of a `do`
    assert!(!with(on, "src/A.cs", "public class A {\n  public int Run(bool ok) {\n    if (ok)\n    {\n      return 1;\n    }\n    do {\n      Step();\n    } while (ok);\n    return 0;\n  }\n}\n").contains(&"C068"));
    assert!(with(on, "src/a.js", "function f(xs) {\n  for (const x of xs) use(x);\n}\n").contains(&"C068"));
    assert!(!with(on, "src/a.js", "function f(xs) {\n  for (const x of xs) {\n    use(x);\n  }\n}\n").contains(&"C068"));
    assert!(with(on, "src/a.c", "int f(int a) {\n  if (a) {\n    a++;\n  } else\n    a--;\n  return a;\n}\n").contains(&"C068"));
}

#[test]
fn one_finding_for_a_line() {
    // an empty `if (true)`, a `switch` with one case and no default: the line is reported once
    let got = with("[rules]\nenable = [\"C040\"]", "src/a.js", "function f(k) {\n  if (true) {}\n  switch (k) {\n    case 1:\n      go();\n      break;\n  }\n}\n");
    let mine: Vec<&str> = got.into_iter().filter(|r| ["C084", "C027", "C085", "C040"].contains(r)).collect();
    assert_eq!(mine, vec!["C084", "C085"]);
    // a condition that another rule reports (a size below zero, `a && a`, `i < i`, `!!a`) is
    // left to it: nothing here is said about the empty block, the nesting or the repeated branch
    let js = "function f(xs, a, i) {\n  if (xs.length < 0) {\n    if (xs.length < 0) {\n      go();\n    }\n  }\n  if (a && a) {}\n  if (i < i) {}\n  if (!!a) {}\n  if (a.id === a.id) {\n    one();\n  } else if (a.id === a.id) {\n    two();\n  }\n}\n";
    for rule in ["B028", "B031", "C027", "C066"] {
        none(rule, "src/b.js", js);
    }
    // a line where nesting gets too deep already has its finding: merging the `if` is not added to it
    let deep = "export function f(a, b, c, e, g) {\n  for (const x of a) {\n    while (b) {\n      for (const y of c) {\n        if (e) {\n          if (g) {\n            go(x, y);\n          }\n        }\n      }\n    }\n  }\n}\n";
    assert_eq!(at("C023", "src/d.js", deep), vec![6]);
    none("C066", "src/d.js", deep);
    assert_eq!(at("C066", "src/d.js", &deep.replace("    while (b) {\n", "    {\n")), vec![6]);
    // the same shapes with conditions of their own are reported
    let js = "function f(xs, a, i) {\n  if (xs.length < 1) {\n    if (a) {\n      go();\n    }\n  }\n  if (a && i) {}\n  if (a.id === i) {\n    one();\n  } else if (a.id === i) {\n    two();\n  }\n}\n";
    assert_eq!(at("C066", "src/c.js", js), vec![3]);
    assert_eq!(at("C027", "src/c.js", js), vec![7]);
    assert_eq!(at("B031", "src/c.js", js), vec![10]);
}

#[test]
fn conditions_that_are_a_value() {
    check("C084", "src/a.js", "function f() {\n  if (true) {\n    go();\n  }\n}\n", "function f(ready) {\n  if (ready) {\n    go();\n  }\n  while (true) {\n    step();\n  }\n}\n");
    check("C084", "src/A.cs", "public class A {\n  void Run() {\n    if (false) {\n      Go();\n    }\n  }\n}\n", "public class A {\n  void Run() {\n    if (Enabled) {\n      Go();\n    }\n  }\n}\n");
    check("C084", "src/a.py", "def f():\n    if True:\n        go()\n", "def f():\n    if __name__ == \"__main__\":\n        go()\n    while True:\n        step()\n");
    check("C084", "src/a.go", "func f() {\n\tif false {\n\t\trun()\n\t}\n}\n", "func f(ok bool) {\n\tif ok {\n\t\trun()\n\t}\n\tfor {\n\t\tstep()\n\t}\n}\n");
    check("C084", "src/lib.rs", "fn f() {\n    if 1 == 1 {\n        run();\n    }\n}\n", "fn f(ok: bool) {\n    if ok {\n        run();\n    }\n}\n");
}

#[test]
fn jumps_that_change_nothing() {
    let js = "function f(xs) {\n  for (const x of xs) {\n    use(x);\n    continue;\n  }\n  done();\n  return;\n}\n";
    assert_eq!(at("C086", "src/a.js", js), vec![4, 7]);
    // a function that returns values elsewhere says "and here, nothing"
    none("C086", "src/b.ts", "function join(a: string, b: unknown): string | undefined {\n  if (typeof b == \"string\") return a + b\n  log(a)\n  return\n}\n");
    none("C086", "src/a.js", "function f(xs) {\n  for (const x of xs) {\n    if (!x) continue;\n    use(x);\n    if (x.last)\n      continue;\n  }\n  return xs;\n}\nfunction g() {\n  return;\n}\n");
    assert_eq!(at("C086", "src/a.py", "def f(xs):\n    for x in xs:\n        use(x)\n        continue\n    done()\n    return\n"), vec![4, 6]);
    // a function that returns values says `return` for `None`
    none("C086", "src/a.py", "def f(a):\n    if a:\n        return 1\n    done()\n    return\n");
    check("C086", "src/a.go", "func f() {\n\twork()\n\treturn\n}\n", "func f() (n int, err error) {\n\tn = 1\n\treturn\n}\n");
    // the arm of a `match` is not a function: its `return` leaves the function early
    check("C086", "src/lib.rs", "fn f() {\n    work();\n    return;\n}\n", "fn f(k: i32) {\n    match k {\n        1 => {\n            work();\n            return;\n        }\n        _ => {}\n    }\n    more();\n}\n");
    check("C086", "src/A.cs", "public class A {\n  void Run() {\n    Work();\n    return;\n  }\n}\n", "public class A {\n  int Run() {\n    Work();\n    return 1;\n  }\n}\n");
}

#[test]
fn loops_that_never_run_twice() {
    let cs = "public class A {\n  string First(Reader reader) {\n    while (reader.Read()) {\n      return reader.GetString(0);\n    }\n    return null;\n  }\n  void Scan(int n) {\n    for (int i = 0; i < n; i++) {\n      Use(i);\n      break;\n    }\n  }\n}\n";
    assert_eq!(at("C087", "src/A.cs", cs), vec![3, 9]);
    // the first item of a collection; a loop that may go round again; a jump under a condition
    none("C087", "src/A.cs", "public class A {\n  string First(List<string> xs, bool a, bool b) {\n    foreach (var x in xs) {\n      return x;\n    }\n    while (a) {\n      if (b) { continue; }\n      break;\n    }\n    while (a) {\n      Step();\n      if (b)\n        break;\n    }\n    return null;\n  }\n}\n");
    check("C087", "src/a.py", "def f(x):\n    while x:\n        go()\n        break\n", "def f(xs):\n    for x in xs:\n        return x\n    return None\n");
    check("C087", "src/a.go", "func f(n int) {\n\tfor n > 0 {\n\t\twork()\n\t\tbreak\n\t}\n}\n", "func f(m map[string]int) int {\n\tfor _, v := range m {\n\t\treturn v\n\t}\n\treturn 0\n}\n");
    check("C087", "src/lib.rs", "fn f(n: i32) {\n    while n > 0 {\n        work();\n        break;\n    }\n}\n", "fn f(xs: &[i32]) -> i32 {\n    for x in xs {\n        return *x;\n    }\n    0\n}\n");
    check("C087", "src/a.js", "function f(n) {\n  while (n > 0) {\n    work();\n    return n;\n  }\n}\n", "function f(obj) {\n  for (const k in obj) {\n    return false;\n  }\n  return true;\n}\n");
}

#[test]
fn odd_code_does_not_break_the_checks() {
    let samples: &[(&str, &str)] = &[
        ("src/a.js", "function f(a) {\n  switch (a) { case 1: case : : ? ? : default\n  if (((a) else if (é == \"ç\") { } else if (é == \"ã\") {\n  for (;;;;) { return a ? : ; } while (\n  x = a ? b : b ? c\n}}}} else { `text\n ${a} more` ? 1 : 1;\n"),
        ("src/A.cs", "class A { int P { get => P; set => P = value; } int Q => ; void M() { M( ; if (x) if (y) z(); else\n else w(); switch (k) { case 1 when k > 0: goto case 1; case } } while (x); for (int i = 0; i < ; i--) { }\n"),
        ("src/a.py", "def f(a):\n    if a and not\n        pass\n  elif:\n    return \"\"\"\n text\n    while a < :\n  match a:\n   case\n        case 1: x = 1 if a else\n@property\ndef\n    return self.\n"),
        ("src/a.go", "func (s) Close() {\n\treturn s.Close(\n}\nfunc f() (\n\tfor i := 0; i < n; i-- {\n\tswitch x.(type) { case :\n\tfor {\n\t\tbreak\n"),
        ("src/lib.rs", "impl X for { fn a(&self) { self.a() } }\nfn f<'a>(x: &'a str) -> &'a str { if x == \"é\" { return x; } else if { loop { break 'a; } }\n    while i < { i }\n"),
        ("src/a.c", "int f(int a) {\n  if (a)\n    if (a)\n      a++;\n  else\n  for (i = 0; i < n; )\n    a++;\n    a--;\n  switch (a) { case 1: a++; case 2: default: ; }\n  return a\n#if X\n  return 1;\n#endif\n"),
        ("src/a.kt", "class A {\n    val size: Int\n        get() = size\n    var n: Int = 0\n        set(v) { n = v }\n        get() {\n    fun f() { f() }\n"),
    ];
    for (file, text) in samples {
        // every prefix of the sample: code cut anywhere is still code somebody will scan
        for end in (0..=text.len()).filter(|i| text.is_char_boundary(*i)).step_by(3) {
            let _ = ids(file, &text[..end]);
        }
        let _ = ids(file, &text.replace('\n', "\r\n"));
        let _ = ids(file, &text.replace(' ', "\t"));
    }
}
