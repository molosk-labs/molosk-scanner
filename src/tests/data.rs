//! Tests for the checks of `structure/data.rs`.

use super::{analyze_texts, check, ids};
use crate::config::ProjectConfig;
use crate::engine::analyze_with;
use crate::profile::{Overrides, Profile};

fn with(toml_text: &str, file: &str, text: &str) -> Vec<&'static str> {
    let cfg: ProjectConfig = toml::from_str(toml_text).expect("valid molosk.toml");
    let profile = Profile::build(&cfg, &Overrides::default()).expect("valid profile");
    analyze_with(&[(file, text)], &profile).findings.iter().map(|f| f.rule).collect()
}

/// (line, detail) of the findings of one rule.
fn found(rule: &str, file: &str, text: &str) -> Vec<(u32, String)> {
    analyze_texts(&[(file, text)]).findings.iter().filter(|f| f.rule == rule).map(|f| (f.line, f.detail.clone().unwrap_or_default())).collect()
}

fn none(rule: &str, file: &str, text: &str) {
    let got = ids(file, text);
    assert!(!got.contains(&rule), "{rule} should not trigger on {file}: {text:?}");
}

// ---------- null ----------

#[test]
fn used_inside_the_branch_that_found_it_null() {
    // JavaScript and TypeScript
    check(
        "B020",
        "src/a.js",
        "function show(user) {\n  if (user == null) {\n    console.log(user.name);\n  }\n}\n",
        "function show(user) {\n  if (user == null) {\n    user = load();\n    console.log(user.name);\n  }\n}\n",
    );
    assert_eq!(found("B020", "src/a.js", "function show(user) {\n  if (user == null) {\n    console.log(user.name);\n  }\n}\n"), vec![(3, "user".to_string())]);
    none("B020", "src/a.ts", "function show(user?: User) {\n  if (user === undefined) {\n    console.log(user?.name);\n    return typeof user.name;\n  }\n}\n");
    none("B020", "src/a.js", "function show(user) {\n  if (user == null) {\n    if (retry) {\n      user = load();\n    }\n    console.log(user.name);\n  }\n}\n");
    // the `else` of a test for not null
    check(
        "B020",
        "src/a.js",
        "function close(conn) {\n  if (conn !== null) {\n    conn.end();\n  } else {\n    conn.destroy();\n  }\n}\n",
        "function close(conn) {\n  if (conn !== null && conn.open) {\n    conn.end();\n  } else {\n    conn.destroy();\n  }\n}\n",
    );
    // C#
    check(
        "B020",
        "src/A.cs",
        "class A {\n  int Size(string s) {\n    if (s is null) {\n      return s.Length;\n    }\n    return 1;\n  }\n}\n",
        "class A {\n  int Size(string s) {\n    if (s is null) {\n      throw new ArgumentNullException(nameof(s));\n    }\n    return s.Length;\n  }\n}\n",
    );
    // Java
    check(
        "B020",
        "src/A.java",
        "class A {\n  void log(User user) {\n    if (user == null) {\n      LOG.warn(user.getName());\n    }\n  }\n}\n",
        "class A {\n  void log(User user) {\n    if (user == null) {\n      LOG.warn(fallback.getName());\n    }\n  }\n}\n",
    );
    // Python
    check("B020", "src/a.py", "def name(user):\n    if user is None:\n        return user.name\n    return ''\n", "def name(user):\n    if user is None:\n        user = load()\n        return user.name\n    return ''\n");
    check("B020", "src/a.py", "def name(user):\n    if user is not None:\n        return 'x'\n    else:\n        return user.name\n", "def name(user):\n    if user is not None:\n        return 'x'\n    else:\n        return fallback.name\n");
    // Go: a field of a nil pointer; a method may be called on one
    check("B020", "src/a.go", "func size(p *Page) int {\n\tif p == nil {\n\t\treturn p.count\n\t}\n\treturn 0\n}\n", "func size(p *Page) int {\n\tif p == nil {\n\t\treturn p.Size()\n\t}\n\treturn 0\n}\n");
    // PHP
    check("B020", "src/a.php", "<?php\nfunction id($row) {\n  if ($row === null) {\n    return $row->id;\n  }\n  return 0;\n}\n", "<?php\nfunction id($row) {\n  if ($row === null) {\n    return $row?->id;\n  }\n  return 0;\n}\n");
    // C and C++
    check("B020", "src/a.c", "void link(struct node *p) {\n  if (!p) {\n    p->next = 0;\n  }\n}\n", "void link(struct node *p) {\n  if (!p) {\n    return;\n  }\n  p->next = 0;\n}\n");
    check("B020", "src/a.cpp", "void link(Node *p) {\n  if (p == nullptr) {\n    p->next = nullptr;\n  }\n}\n", "void link(std::unique_ptr<Node> &p) {\n  if (p == nullptr) {\n    p.reset(new Node());\n  }\n}\n");
}

#[test]
fn used_in_the_condition_that_found_it_null() {
    check(
        "B020",
        "src/A.cs",
        "class A {\n  bool Empty(string s) {\n    return s == null && s.Length == 0;\n  }\n}\n",
        "class A {\n  bool Empty(string s) {\n    return s == null || s.Length == 0;\n  }\n}\n",
    );
    check(
        "B020",
        "src/A.java",
        "class A {\n  boolean has(List<String> list) {\n    if (list != null || list.isEmpty()) {\n      return false;\n    }\n    return true;\n  }\n}\n",
        "class A {\n  boolean has(List<String> list) {\n    if (list != null && list.isEmpty()) {\n      return false;\n    }\n    return true;\n  }\n}\n",
    );
    check("B020", "src/a.js", "const ok = (this.form === null && this.form.valid);\n", "const ok = (this.form !== null && this.form.valid);\n");
    check("B020", "src/a.py", "def ok(m):\n    return m is None and m.group(1)\n", "def ok(m):\n    return m is not None and m.group(1)\n");
    check("B020", "src/a.c", "int ok(struct s *p) {\n  return p != NULL || p->ready;\n}\n", "int ok(struct s *p) {\n  return p != NULL && p->ready;\n}\n");
    check("B020", "src/a.go", "func ok(p *T) bool {\n\treturn p == nil && p.ready\n}\n", "func ok(p *T) bool {\n\treturn p != nil && p.ready\n}\n");
    // another value in the second half is not the one that is null
    none("B020", "src/a.js", "const ok = (a.b === null && a.c.d);\n");
}

#[test]
fn something_else_may_fill_the_value_first() {
    // a function with the same name is defined in the branch
    none("B020", "src/a.py", "def indent(text, predicate=None):\n    if predicate is None:\n        def predicate(line):\n            return line.strip()\n    return predicate(text)\n");
    // a call made before the use fills the member
    none("B020", "src/a.py", "class Z:\n    def compress(self, data):\n        if self._comp is None:\n            return self._init() + self._comp.compress(data)\n        return self._comp.compress(data)\n");
    none("B020", "src/a.js", "let conn = null;\nfunction send(data) {\n  if (conn === null) {\n    connect();\n    conn.write(data);\n  }\n}\n");
    none("B020", "src/A.java", "class A {\n  void send(byte[] data) {\n    if (this.conn == null) {\n      open();\n      this.conn.write(data);\n    }\n  }\n}\n");
    // nothing else can reach a parameter
    check(
        "B020",
        "src/A.java",
        "class A {\n  void send(Conn conn, byte[] data) {\n    if (conn == null) {\n      log();\n      conn.write(data);\n    }\n  }\n}\n",
        "class A {\n  void send(Conn conn, byte[] data) {\n    if (conn == null) {\n      conn = open();\n      conn.write(data);\n    }\n  }\n}\n",
    );
}

#[test]
fn used_right_after_null_was_assigned() {
    check("B020", "src/a.py", "class Pool:\n    def close(self):\n        self.conn = None\n        self.conn.close()\n", "class Pool:\n    def close(self):\n        self.conn.close()\n        self.conn = None\n");
    check(
        "B020",
        "src/A.java",
        "class A {\n  void run() {\n    StringBuilder sb = null;\n    sb.append(1);\n  }\n}\n",
        "class A {\n  void run() {\n    StringBuilder sb = null;\n    sb = new StringBuilder();\n    sb.append(1);\n  }\n}\n",
    );
    check("B020", "src/a.js", "function stop() {\n  this.timer = null;\n  this.timer.unref();\n}\n", "function stop() {\n  this.timer = null;\n  this.timer?.unref();\n}\n");
    // an assignment that depends on a condition says nothing about the next line
    none("B020", "src/A.java", "class A {\n  void run(boolean c, Foo x) {\n    if (c)\n      x = null;\n    x.go();\n  }\n}\n");
}

#[test]
fn null_check_after_the_use() {
    check(
        "B021",
        "src/a.js",
        "function focus(el) {\n  el.focus();\n  if (el == null) {\n    return;\n  }\n}\n",
        "function focus(el) {\n  el.focus();\n  el = next(el);\n  if (el == null) {\n    return;\n  }\n}\n",
    );
    assert_eq!(found("B021", "src/a.js", "function focus(el) {\n  el.focus();\n  if (el == null) {\n    return;\n  }\n}\n"), vec![(3, "el".to_string())]);
    none("B021", "src/a.js", "function focus(el) {\n  el?.focus();\n  if (el == null) {\n    return;\n  }\n}\n");
    none("B021", "src/a.js", "function focus(el) {\n  items.forEach(i => el.add(i));\n  if (el == null) {\n    return;\n  }\n}\n");
    none("B021", "src/a.js", "function focus(el, ok) {\n  if (ok) {\n    el = find();\n  }\n  if (el == null) {\n    return;\n  }\n}\n");
    // the use is guarded on its own line
    none("B021", "src/A.cs", "class A {\n  void Run(Item v3, double? cvss) {\n    if (v3 is not null) cvss = Score(v3.At(\"score\"));\n    if (v3 is null && cvss != 0) cvss = 1;\n  }\n}\n");
    check(
        "B021",
        "src/A.cs",
        "class A {\n  void Run(Order order) {\n    var total = order.Total();\n    if (order == null) {\n      return;\n    }\n  }\n}\n",
        "class A {\n  void Run(Order order) {\n    var total = order?.Total();\n    if (order == null) {\n      return;\n    }\n  }\n}\n",
    );
    check(
        "B021",
        "src/A.java",
        "class A {\n  void run(Order order) {\n    order.validate();\n    if (order != null) {\n      save(order);\n    }\n  }\n}\n",
        "class A {\n  void run(Order order) {\n    validate(order);\n    if (order != null) {\n      save(order);\n    }\n  }\n}\n",
    );
    check("B021", "src/a.py", "def first(m):\n    text = m.group(1)\n    if m is None:\n        return ''\n    return text\n", "def first(m):\n    if m is None:\n        return ''\n    return m.group(1)\n");
    check("B021", "src/a.go", "func size(p *Page) int {\n\tn := p.count\n\tif p == nil {\n\t\treturn 0\n\t}\n\treturn n\n}\n", "func size(p *Page) int {\n\tif p == nil {\n\t\treturn 0\n\t}\n\treturn p.count\n}\n");
    check("B021", "src/a.c", "int size(struct page *p) {\n  int n = p->count;\n  if (p == NULL) {\n    return 0;\n  }\n  return n;\n}\n", "int size(struct page *p) {\n  int n = other->count;\n  if (p == NULL) {\n    return 0;\n  }\n  return n;\n}\n");
    check("B021", "src/a.php", "<?php\nfunction id($row) {\n  $id = $row->id;\n  if ($row === null) {\n    return 0;\n  }\n  return $id;\n}\n", "<?php\nfunction id($row) {\n  if ($row === null) {\n    return 0;\n  }\n  return $row->id;\n}\n");
    // the member that is tested was assigned above: nothing to say
    none("B021", "src/a.js", "function f(o) {\n  o.next = load();\n  if (o.next == null) {\n    return;\n  }\n}\n");
    // another case of the switch does not run before this one; a declaration is not a use
    none("B021", "src/A.java", "class A {\n  String f(String key, String type) {\n    switch (key) {\n    case \"cu\":\n      name = type.toLowerCase();\n      break;\n    case \"rg\":\n      if (type != null) {\n        name = type;\n      }\n    }\n    return name;\n  }\n}\n");
    none("B021", "src/A.java", "class A {\n  String f(Record record) {\n    Object parameters[] = record.getParameters();\n    if (parameters == null) {\n      return null;\n    }\n    return \"x\";\n  }\n}\n");
}

#[test]
fn allocation_used_without_a_check() {
    check(
        "B022",
        "src/a.c",
        "void fill(size_t n) {\n  char *buf = malloc(n);\n  memset(buf, 0, n);\n}\n",
        "void fill(size_t n) {\n  char *buf = malloc(n);\n  if (!buf) {\n    return;\n  }\n  memset(buf, 0, n);\n}\n",
    );
    check(
        "B022",
        "src/a.c",
        "void load(const char *path) {\n  FILE *fp = fopen(path, \"r\");\n  fread(data, 1, 10, fp);\n}\n",
        "void load(const char *path) {\n  FILE *fp = fopen(path, \"r\");\n  if (fp == NULL) return;\n  fread(data, 1, 10, fp);\n}\n",
    );
    check("B022", "src/a.cpp", "void make() {\n  node *n = (node *)calloc(1, sizeof(node));\n  n->next = nullptr;\n}\n", "void make() {\n  node *n = (node *)calloc(1, sizeof(node));\n  assert(n);\n  n->next = nullptr;\n}\n");
    // handed to someone else, or tested where it is assigned
    none("B022", "src/a.c", "char *make(size_t n) {\n  char *buf = malloc(n);\n  return buf;\n}\n");
    none("B022", "src/a.c", "void make(size_t n) {\n  char *buf;\n  if ((buf = malloc(n)) == NULL) return;\n  buf[0] = 0;\n}\n");
    none("B022", "src/a.c", "void make(size_t n) {\n  char *buf = xmalloc(n);\n  buf[0] = 0;\n}\n");
}

#[test]
fn result_that_may_be_null_used_right_away() {
    check(
        "B023",
        "src/A.cs",
        "class A {\n  string Name(List<User> users, int id) {\n    return users.FirstOrDefault(u => u.Id == id).Name;\n  }\n}\n",
        "class A {\n  string Name(List<User> users, int id) {\n    return users.FirstOrDefault(u => u.Id == id)?.Name;\n  }\n}\n",
    );
    check(
        "B023",
        "src/A.cs",
        "class A {\n  async Task<string> Name(int id) {\n    return (await db.Users.FirstOrDefaultAsync(u => u.Id == id)).Name;\n  }\n}\n",
        "class A {\n  async Task<string> Name(int id) {\n    return (await db.Users.FirstAsync(u => u.Id == id)).Name;\n  }\n}\n",
    );
    // inside a query the provider turns it into SQL; a pair is a struct
    none("B023", "src/A.cs", "class A {\n  object Q() {\n    return db.Orders.Select(o => o.Items.FirstOrDefault().Name);\n  }\n}\n");
    none("B023", "src/A.cs", "class A {\n  string K(Dictionary<string, int> d) {\n    return d.FirstOrDefault().Key;\n  }\n}\n");
    // a method may be an extension that accepts what is not there
    none("B023", "src/A.cs", "class A {\n  string S(List<JsonElement> items) {\n    return items.FirstOrDefault(s => s.Ok()).At(\"score\").Str();\n  }\n}\n");
    // the page is written together with its script
    none("B023", "src/a.js", "function read() {\n  return document.getElementById('name').value;\n}\n");
    check("B023", "src/a.ts", "function pick(items: Item[], id: number) {\n  return items.find(i => i.id === id).name;\n}\n", "function pick(items: Item[], id: number) {\n  return items.find(i => i.id === id)!.name;\n}\n");
    check("B023", "src/a.js", "function year(text) {\n  return text.match(/(\\d{4})/)[1];\n}\n", "function year(text) {\n  const m = text.match(/(\\d{4})/);\n  return m ? m[1] : null;\n}\n");
    // jQuery's find returns a collection, never null
    none("B023", "src/a.js", "function hide(el) {\n  $(el).find('.row').addClass('off');\n}\n");
    check("B023", "src/a.py", "import os\n\ndef home():\n    return os.environ.get('HOME').lower()\n", "import os\n\ndef home():\n    return os.environ.get('HOME', '').lower()\n");
    check("B023", "src/a.py", "import re\n\ndef year(text):\n    return re.match(r'(\\d{4})', text).group(1)\n", "import re\n\ndef year(text):\n    m = re.match(r'(\\d{4})', text)\n    return m.group(1) if m else None\n");
    none("B023", "src/a.py", "import requests\n\ndef load(url):\n    return requests.get(url).json()\n");
    // the same search was tested right above
    none("B023", "src/a.py", "import re\n\ndef bad(value):\n    if BAD.search(value):\n        fail('bad char: %r' % BAD.search(value).group(0))\n");
    // a pattern that matches any text
    none("B023", "src/a.py", "import re\n\ndef lead(line):\n    return re.match(r'^([ \\t]*)', line).group()\n");
    none("B023", "src/a.js", "function lead(line) {\n  return line.match(/^\\s*/)[0];\n}\n");
    check("B023", "src/A.java", "class A {\n  String home() {\n    return System.getenv(\"HOME\").trim();\n  }\n}\n", "class A {\n  String home() {\n    return System.getProperty(\"home\", \"\").trim();\n  }\n}\n");
    check("B023", "src/A.java", "class A {\n  String mode() {\n    return System.getProperty(\"app.mode\").trim();\n  }\n}\n", "class A {\n  boolean win() {\n    return System.getProperty(\"os.name\").contains(\"Windows\");\n  }\n}\n");
}

// ---------- memory ----------

#[test]
fn read_before_it_has_a_value() {
    check("B034", "src/a.c", "int total(void) {\n  int sum;\n  sum += 5;\n  return sum;\n}\n", "int total(void) {\n  int sum = 0;\n  sum += 5;\n  return sum;\n}\n");
    assert_eq!(found("B034", "src/a.c", "int total(void) {\n  int sum;\n  sum += 5;\n  return sum;\n}\n"), vec![(3, "sum".to_string())]);
    check("B034", "src/a.c", "int get(void) {\n  int n;\n  if (n > 0) {\n    return 1;\n  }\n  return 0;\n}\n", "int get(void) {\n  int n;\n  scanf(\"%d\", &n);\n  if (n > 0) {\n    return 1;\n  }\n  return 0;\n}\n");
    check("B034", "src/a.c", "char first(void) {\n  char *p;\n  return *p;\n}\n", "char first(void) {\n  char *p;\n  p = buffer();\n  return *p;\n}\n");
    check("B034", "src/a.cpp", "int get() {\n  int count;\n  return count;\n}\n", "int get() {\n  int count;\n  std::cin >> count;\n  return count;\n}\n");
    // an argument may be an output; a branch may or may not run; a struct is filled by others
    none("B034", "src/a.c", "int get(void) {\n  int n;\n  READ_INT(n);\n  return n;\n}\n");
    none("B034", "src/a.c", "int get(int c) {\n  int n;\n  if (c) {\n    n = 1;\n  } else {\n    n = 2;\n  }\n  return n;\n}\n");
    none("B034", "src/a.c", "int get(void) {\n  struct stat st;\n  return st.st_size;\n}\n");
    none("B034", "src/a.c", "int get(void) {\n  int i;\n  for (i = 0; i < 3; i++) {\n    run(i);\n  }\n  return i;\n}\n");
    none("B034", "src/a.c", "int get(void) {\n  static int calls;\n  return calls++;\n}\n");
}

#[test]
fn index_past_the_end() {
    check("B035", "src/a.js", "function last(items) {\n  return items[items.length];\n}\n", "function last(items) {\n  return items[items.length - 1];\n}\n");
    // in JavaScript, writing at the length appends
    none("B035", "src/a.js", "function push(items, x) {\n  items[items.length] = x;\n}\n");
    check("B035", "src/A.cs", "class A {\n  int Last(int[] items) {\n    return items[items.Length];\n  }\n}\n", "class A {\n  int Last(int[] items) {\n    return items[items.Length - 1];\n  }\n}\n");
    check("B035", "src/a.py", "def last(xs):\n    return xs[len(xs)]\n", "def last(xs):\n    return xs[len(xs) - 1]\n");
    none("B035", "src/a.py", "def tail(xs, ys):\n    return xs[len(xs):] + ys[len(xs)]\n");
    // a dictionary takes a new key
    none("B035", "src/a.py", "def memoize(memo, value):\n    memo[len(memo)] = value\n");
    check("B035", "src/A.java", "class A {\n  void add(int[] items, int x) {\n    items[items.length] = x;\n  }\n}\n", "class A {\n  void add(int[] items, int x) {\n    items[items.length - 1] = x;\n  }\n}\n");
    check("B035", "src/a.go", "func last(a []int) int {\n\treturn a[len(a)]\n}\n", "func rest(a []int) []int {\n\treturn a[len(a):]\n}\n");
    check("B035", "src/a.rs", "fn last(v: &[u8]) -> u8 {\n    v[v.len()]\n}\n", "fn last(v: &[u8]) -> u8 {\n    v[v.len() - 1]\n}\n");
    // a loop that takes one step too many
    check(
        "B035",
        "src/A.java",
        "class A {\n  int sum(int[] values) {\n    int sum = 0;\n    for (int i = 0; i <= values.length; i++) {\n      sum += values[i];\n    }\n    return sum;\n  }\n}\n",
        "class A {\n  int sum(int[] values) {\n    int sum = 0;\n    for (int i = 1; i <= values.length; i++) {\n      sum += values[i - 1];\n    }\n    return sum;\n  }\n}\n",
    );
    // in JavaScript the item past the end is `undefined`: using it fails, reading it may be meant
    check(
        "B035",
        "src/a.js",
        "function names(users) {\n  const out = [];\n  for (let i = 0; i <= users.length; i++) {\n    out.push(users[i].name);\n  }\n  return out;\n}\n",
        "function flush(stages) {\n  for (var i = 0; i <= stages.length; ++i) {\n    var stage = stages[i];\n    if (stage) run(stage);\n  }\n}\n",
    );
    check("B035", "src/a.py", "def total(xs):\n    t = 0\n    for i in range(len(xs) + 1):\n        t += xs[i]\n    return t\n", "def total(xs):\n    t = 0\n    for i in range(len(xs)):\n        t += xs[i]\n    return t\n");
    check("B035", "src/a.go", "func total(a []int) int {\n\tt := 0\n\tfor i := 0; i <= len(a); i++ {\n\t\tt += a[i]\n\t}\n\treturn t\n}\n", "func total(a []int) int {\n\tt := 0\n\tfor i := 0; i < len(a); i++ {\n\t\tt += a[i]\n\t}\n\treturn t\n}\n");
    // a size and an index written in the same function
    check("B035", "src/a.c", "void fill(void) {\n  int slots[4];\n  slots[4] = 1;\n}\n", "void fill(void) {\n  int slots[4];\n  slots[3] = 1;\n}\n");
    check("B035", "src/A.java", "class A {\n  void fill() {\n    int[] slots = new int[3];\n    slots[3] = 1;\n  }\n}\n", "class A {\n  void fill() {\n    int[] slots = new int[3];\n    slots = new int[8];\n    slots[3] = 1;\n  }\n}\n");
}

// ---------- numbers ----------

#[test]
fn overflow_before_the_value_is_stored() {
    check("B036", "src/A.java", "class A {\n  long year() {\n    long ms = 1000 * 60 * 60 * 24 * 365;\n    return ms;\n  }\n}\n", "class A {\n  long year() {\n    long ms = 1000L * 60 * 60 * 24 * 365;\n    return ms;\n  }\n}\n");
    none("B036", "src/A.java", "class A {\n  long hour() {\n    long ms = 1000 * 60 * 60;\n    return ms;\n  }\n}\n");
    check("B036", "src/A.java", "class A {\n  static final long LIMIT = 1_000_000 * 5_000;\n}\n", "class A {\n  static final long LIMIT = 5_000_000_000L;\n}\n");
    check("B036", "src/a.c", "long long size(void) {\n  long long big = 1024 * 1024 * 1024 * 4;\n  return big;\n}\n", "long long size(void) {\n  long long big = 1024LL * 1024 * 1024 * 4;\n  return big;\n}\n");
    check("B036", "src/a.scala", "object A {\n  val year: Long = 1000 * 60 * 60 * 24 * 365\n}\n", "object A {\n  val day: Long = 1000 * 60 * 60 * 24\n}\n");
}

#[test]
fn comparison_with_zero_that_never_changes() {
    check("B080", "src/a.js", "function empty(items) {\n  return items.length < 0;\n}\n", "function empty(items) {\n  return items.length === 0;\n}\n");
    none("B080", "src/a.js", "function fits(a, items) {\n  return a - items.length < 0 || items.length < 0.5;\n}\n");
    check("B080", "src/A.cs", "class A {\n  bool Any(List<int> items) {\n    return items.Count >= 0;\n  }\n}\n", "class A {\n  bool Any(List<int> items) {\n    return items.Count > 0;\n  }\n}\n");
    check("B080", "src/A.java", "class A {\n  boolean empty(List<String> items) {\n    return items.size() < 0;\n  }\n}\n", "class A {\n  boolean empty(List<String> items) {\n    return items.size() < 1;\n  }\n}\n");
    check("B080", "src/a.py", "def empty(xs):\n    return len(xs) < 0\n", "def empty(xs):\n    return len(xs) <= 0\n");
    check("B080", "src/a.go", "func empty(a []int) bool {\n\treturn len(a) < 0\n}\n", "func empty(a []int) bool {\n\treturn len(a) < 1\n}\n");
    check("B080", "src/a.php", "<?php\nfunction any($items) {\n  return count($items) >= 0;\n}\n", "<?php\nfunction any($items) {\n  return count($items) > 0;\n}\n");
    // unsigned variables
    check("B080", "src/a.c", "void down(size_t n) {\n  for (size_t i = n; i >= 0; i--) {\n    step(i);\n  }\n}\n", "void down(int n) {\n  for (int i = n; i >= 0; i--) {\n    step(i);\n  }\n}\n");
    check("B080", "src/a.c", "int bad(unsigned int len) {\n  if (len < 0) {\n    return 1;\n  }\n  return 0;\n}\n", "int bad(unsigned int len) {\n  if (len << 0) {\n    return 1;\n  }\n  return len <= 0;\n}\n");
    check("B080", "src/a.go", "func bad(n uint32) bool {\n\treturn n < 0\n}\n", "func bad(n int32) bool {\n\treturn n < 0\n}\n");
    check("B080", "src/a.rs", "fn bad(n: usize) -> bool {\n    n < 0\n}\n", "fn bad(n: isize) -> bool {\n    n < 0\n}\n");
    check("B080", "src/A.cs", "class A {\n  bool Bad(uint n) {\n    return n < 0;\n  }\n}\n", "class A {\n  bool Bad(int n) {\n    return n < 0;\n  }\n}\n");
}

#[test]
fn floating_point_compared_for_equality() {
    check("B081", "src/a.js", "function tenth(ratio) {\n  return ratio === 0.1;\n}\n", "function tenth(ratio) {\n  return Math.abs(ratio - 0.1) < 1e-9;\n}\n");
    // a half is exact in binary; `<=` is not an equality
    none("B081", "src/a.js", "function half(ratio) {\n  return ratio === 0.5 || ratio <= 0.1;\n}\n");
    check("B081", "src/a.py", "def tenth(x):\n    return x == 0.1\n", "def tenth(x):\n    return abs(x - 0.1) < 1e-9\n");
    check("B081", "src/A.cs", "class A {\n  bool Tenth(double x) {\n    return x != 0.3;\n  }\n}\n", "class A {\n  bool Tenth(decimal x) {\n    return x != 0.3m;\n  }\n}\n");
    check("B081", "src/a.c", "int tenth(double x) {\n  return 1.1 == x;\n}\n", "int tenth(double x) {\n  return 1.0 == x;\n}\n");
    check("B081", "src/a.go", "func tenth(x float64) bool {\n\treturn x == 0.7\n}\n", "func tenth(x float64) bool {\n\treturn x >= 0.7\n}\n");
}

#[test]
fn boxed_numbers_compared_as_objects() {
    check(
        "B082",
        "src/A.java",
        "class A {\n  boolean same(Integer left, Integer right) {\n    return left == right;\n  }\n}\n",
        "class A {\n  boolean same(Integer left, Integer right) {\n    return left.equals(right);\n  }\n}\n",
    );
    // a method of a class written inside the method: one finding, not two
    assert_eq!(found("B082", "src/A.java", "class A {\n  Runnable make() {\n    return new Runnable() {\n      public void run() {\n        Integer left = load();\n        Integer right = load();\n        if (left == right) {\n          go();\n        }\n      }\n    };\n  }\n}\n").len(), 1);
    none("B082", "src/A.java", "class A {\n  boolean same(int left, int right, Integer boxed) {\n    return left == right && boxed == null;\n  }\n}\n");
    check("B082", "src/A.java", "class A {\n  boolean diff(BigDecimal a, long n) {\n    BigDecimal b = load(n);\n    return a != b;\n  }\n}\n", "class A {\n  boolean diff(BigDecimal a, long n) {\n    BigDecimal b = load(n);\n    return a.compareTo(b) != 0;\n  }\n}\n");
}

#[test]
fn opt_in_rules_about_numbers() {
    let on = "[rules]\nenable = [\"C048\", \"C053\"]";
    let money = "class A {\n  double price = 9.99;\n}\n";
    assert!(with(on, "src/A.java", money).contains(&"C048"));
    assert!(!ids("src/A.java", money).contains(&"C048"), "off unless the project turns it on");
    assert!(!with(on, "src/A.java", "class A {\n  double ratio = 9.99;\n  BigDecimal price;\n}\n").contains(&"C048"));
    assert!(with(on, "src/a.kt", "class A {\n  val totalAmount: Double = 0.0\n}\n").contains(&"C048"));
    assert!(with(on, "src/a.go", "type Order struct {\n\tAmount float64\n}\n").contains(&"C048"));
    assert!(with(on, "src/a.py", "class Order:\n    price: float = 0.0\n").contains(&"C048"));
    let magic = "function retry(n) {\n  if (n > 37) {\n    wait(4500);\n  }\n}\n";
    assert!(with(on, "src/a.js", magic).contains(&"C053"));
    assert!(!ids("src/a.js", magic).contains(&"C053"));
    assert!(!with(on, "src/a.js", "function retry(n) {\n  const LIMIT = 37;\n  if (n > 1) {\n    wait(100);\n    return rows[37];\n  }\n}\n").contains(&"C053"));
    assert!(with(on, "src/a.py", "def retry(n):\n    if n > 37:\n        wait(1)\n").contains(&"C053"));
    assert!(!with(on, "src/a.py", "def retry(n):\n    wait(n, timeout=30)\n").contains(&"C053"));
}

// ---------- arguments ----------

#[test]
fn arguments_in_another_order() {
    check(
        "B038",
        "src/a.js",
        "function resize(width, height) {\n  return [width, height];\n}\nfunction fit(width, height) {\n  return resize(height, width);\n}\n",
        "function resize(width, height) {\n  return [width, height];\n}\nfunction fit(width, height) {\n  return resize(width, height);\n}\n",
    );
    check(
        "B038",
        "src/a.py",
        "class Box:\n    def resize(self, width, height):\n        return (width, height)\n\n    def fit(self, width, height):\n        return self.resize(height, width)\n",
        "class Box:\n    def resize(self, width, height):\n        return (width, height)\n\n    def fit(self, width, height):\n        return self.resize(width=width, height=height)\n",
    );
    check(
        "B038",
        "src/A.java",
        "class A {\n  static int area(int width, int height) {\n    return width * height;\n  }\n  int fit(int width, int height) {\n    return area(height, width);\n  }\n}\n",
        "class A {\n  static int area(int width, int height) {\n    return width * height;\n  }\n  int fit(int width, int height) {\n    return other.area(height, width);\n  }\n}\n",
    );
    check(
        "B038",
        "src/a.c",
        "static int copy(char *target, char *source) {\n  return run(target, source);\n}\nint main(void) {\n  char *source = a();\n  char *target = b();\n  return copy(source, target);\n}\n",
        "static int copy(char *target, char *source) {\n  return run(target, source);\n}\nint main(void) {\n  char *source = a();\n  char *target = b();\n  return copy(target, source);\n}\n",
    );
    // a function that calls itself the other way around means it; `a` and `b` say nothing
    none("B038", "src/a.js", "function gcd(small, large) {\n  if (small > large) {\n    return gcd(large, small);\n  }\n  return small;\n}\n");
    none("B038", "src/a.js", "function cmp(a, b) {\n  return a - b;\n}\nconst desc = (a, b) => cmp(b, a);\n");
    // two functions with the same name: which one is called is not known
    none("B038", "src/a.js", "class A {\n  move(left2, top2) {}\n}\nclass B {\n  move(top2, left2) {}\n}\nfunction f(left2, top2) {\n  move(top2, left2);\n}\n");
}

// ---------- values that are not used ----------

#[test]
fn replaced_before_it_is_used() {
    check(
        "B039",
        "src/a.js",
        "function total(a, b) {\n  let sum = price(a);\n  sum = price(b);\n  return sum;\n}\n",
        "function total(a, b) {\n  let sum = price(a);\n  sum = sum + price(b);\n  return sum;\n}\n",
    );
    assert_eq!(found("B039", "src/a.js", "function total(a, b) {\n  let sum = price(a);\n  sum = price(b);\n  return sum;\n}\n"), vec![(3, "sum".to_string())]);
    // a first value that only says "nothing yet" is a habit
    none("B039", "src/a.js", "function total(b) {\n  let sum = 0;\n  sum = price(b);\n  return sum;\n}\n");
    none("B039", "src/a.js", "function show(el) {\n  el.style.display = 'none';\n  el.style.display = 'block';\n}\n");
    check("B039", "src/a.py", "def load(a, b):\n    rows = fetch(a)\n    rows = fetch(b)\n    return rows\n", "def load(a, b):\n    rows = fetch(a)\n    rows = rows + fetch(b)\n    return rows\n");
    none("B039", "src/a.py", "def label(name):\n    text = name.strip()\n    text = f'{text}!'\n    return text\n");
    none("B039", "src/a.py", "class H:\n    def reopen(self):\n        self.stream = None  # _open() may fail\n        self.stream = self._open()\n");
    check("B039", "src/a.go", "func load(a, b string) int {\n\tcount := size(a)\n\tcount = size(b)\n\treturn count\n}\n", "func load(a, b string) int {\n\tcount := size(a)\n\tcount += size(b)\n\treturn count\n}\n");
    check("B039", "src/a.php", "<?php\nfunction load($a, $b) {\n  $rows = fetch($a);\n  $rows = fetch($b);\n  return $rows;\n}\n", "<?php\nfunction load($a, $b) {\n  $rows = fetch($a);\n  $rows[] = fetch($b);\n  return $rows;\n}\n");
    check("B039", "src/a.c", "int load(int a, int b) {\n  int count = size(a);\n  count = size(b);\n  return count;\n}\n", "int load(int a, int b) {\n  int count = size(a);\n  count += size(b);\n  return count;\n}\n");
    // the same key twice
    check(
        "B039",
        "src/A.cs",
        "class A {\n  void Fill(Dictionary<string, int> map) {\n    map[\"first\"] = 1;\n    map[\"first\"] = 2;\n  }\n}\n",
        "class A {\n  void Fill(Dictionary<string, int> map) {\n    map[\"first\"] = 1;\n    map[\"second\"] = 2;\n  }\n}\n",
    );
    check(
        "B039",
        "src/A.java",
        "class A {\n  void fill(Map<String, Integer> map) {\n    map.put(\"first\", 1);\n    map.put(\"first\", 2);\n  }\n}\n",
        "class A {\n  void fill(Map<String, Integer> map) {\n    map.put(\"first\", 1);\n    map.put(\"second\", 2);\n  }\n}\n",
    );
    check("B039", "src/a.py", "def fill(d):\n    d['a'] = 1\n    d['a'] = 2\n", "def fill(d):\n    d['a'] = 1\n    d['b'] = 2\n");
    // reading twice to skip one; letting go of a value; several variables in one declaration
    none("B039", "src/A.java", "class A {\n  void read(In in) {\n    Object tmp = in.next();\n    tmp = in.next();\n    use(tmp);\n  }\n}\n");
    none("B039", "src/A.java", "class A {\n  void run() {\n    Segment segment = allocate(100);\n    segment = null;\n  }\n}\n");
    none("B039", "src/A.java", "class A {\n  int run(byte[] sa) {\n    int byte1 = 5 , byte2 = 0;\n    byte1 = sa[0] & 0xFF;\n    return byte1 + byte2;\n  }\n}\n");
    none("B039", "src/A.java", "class A {\n  int run() {\n    int state = YY_NONE;\n    state = next();\n    return state;\n  }\n}\n");
    // a C# property may do work each time it is set
    none("B039", "src/A.cs", "class A {\n  void Reset() {\n    SelectedIndex = Find();\n    SelectedIndex = Other();\n  }\n}\n");
}

#[test]
fn parameter_replaced_before_it_is_read() {
    check("B039", "src/a.js", "function wait(limit) {\n  limit = 10;\n  return limit;\n}\n", "function wait(limit) {\n  limit = limit || 10;\n  return limit;\n}\n");
    check("B039", "src/a.py", "def wait(limit):\n    limit = 10\n    return limit\n", "def wait(limit=None):\n    if limit is None:\n        limit = 10\n    return limit\n");
    check("B039", "src/A.java", "class A {\n  int wait(int limit) {\n    limit = 10;\n    return limit;\n  }\n}\n", "class A {\n  int wait(int limit) {\n    this.limit = limit;\n    return limit;\n  }\n}\n");
    // an `out` parameter is there to be assigned
    none("B039", "src/A.cs", "class A {\n  bool TryGet(out int value) {\n    value = 10;\n    return true;\n  }\n}\n");
    none("B039", "src/a.cpp", "void get(int &value) {\n  value = 10;\n}\n");
}

#[test]
fn value_assigned_and_never_read() {
    check(
        "C041",
        "src/a.js",
        "function run(a) {\n  let total = a * 2;\n  send(total);\n  total = a * 3;\n}\n",
        "function run(a) {\n  let total = a * 2;\n  send(total);\n  total = a * 3;\n  send(total);\n}\n",
    );
    assert_eq!(found("C041", "src/a.js", "function run(a) {\n  let total = a * 2;\n  send(total);\n  total = a * 3;\n}\n"), vec![(4, "total".to_string())]);
    // read in the next turn of a loop; read by a function that runs later; set to null to let go of it
    none("C041", "src/a.js", "function run(items) {\n  let prev = first();\n  for (const item of items) {\n    link(prev, item);\n    prev = item;\n  }\n}\n");
    none("C041", "src/a.js", "function run(a) {\n  let total = a * 2;\n  const show = () => send(total);\n  total = a * 3;\n  show();\n}\n");
    none("C041", "src/a.js", "function run(a) {\n  let conn = open(a);\n  send(conn);\n  conn = null;\n}\n");
    check("C041", "src/a.py", "def run(a):\n    total = a * 2\n    send(total)\n    total = a * 3\n", "def run(a):\n    total = a * 2\n    send(total)\n    total = a * 3\n    return total\n");
    // the header of the loop takes two lines
    none("C041", "src/a.py", "def run(text, n):\n    line = text.get(n)\n    while n > 0 and \\\n            ok(line):\n        n = n - 1\n        line = text.get(n)\n    return n\n");
    check(
        "C041",
        "src/A.cs",
        "class A {\n  void Run(int a) {\n    var total = a * 2;\n    Send(total);\n    total = a * 3;\n  }\n}\n",
        "class A {\n  int total;\n  void Run(int a) {\n    Send(total);\n    total = a * 3;\n  }\n}\n",
    );
    check("C041", "src/A.java", "class A {\n  void run(int a) {\n    int total = a * 2;\n    send(total);\n    total = a * 3;\n  }\n}\n", "class A {\n  void run(int a) {\n    int total = a * 2;\n    send(total);\n  }\n}\n");
    check("C041", "src/a.go", "func run(a int) {\n\ttotal := a * 2\n\tsend(total)\n\ttotal = a * 3\n}\n", "func run(a int) {\n\ttotal := a * 2\n\tp := &total\n\ttotal = a * 3\n\tsend(*p)\n}\n");
    check("C041", "src/a.php", "<?php\nfunction run($a) {\n  $total = $a * 2;\n  send($total);\n  $total = $a * 3;\n}\n", "<?php\nfunction run($a) {\n  $total = $a * 2;\n  send($total);\n  $total = $a * 3;\n  return $total;\n}\n");
    check("C041", "src/a.c", "void run(int a) {\n  int total = a * 2;\n  send(total);\n  total = a * 3;\n}\n", "void run(int a) {\n  static int total;\n  send(total);\n  total = a * 3;\n}\n");
}

#[test]
fn unused_local_variable() {
    check("C042", "src/a.js", "function run() {\n  const rows = load();\n  return 1;\n}\n", "function run() {\n  const rows = load();\n  return `${rows}`;\n}\n");
    assert_eq!(found("C042", "src/a.js", "function run() {\n  const rows = load();\n  return 1;\n}\n"), vec![(2, "rows".to_string())]);
    // the file that is included reads the variable
    none("C042", "src/a.php", "<?php\nfunction render() {\n  $title = load();\n  include 'view.php';\n}\n");
    none("C042", "src/a.js", "function run(user) {\n  const _ignored = load();\n  const { password, ...rest } = user;\n  return rest;\n}\n");
    check("C042", "src/a.ts", "function run(props: Props) {\n  const { title, size } = props;\n  return title;\n}\n", "function run(props: Props) {\n  const { title, size } = props;\n  return title + size;\n}\n");
    none("C042", "src/a.js", "function run(items) {\n  for (const item of items) {\n    count();\n  }\n  call({\n    retries: 3,\n  });\n}\n");
    check("C042", "src/a.py", "def run():\n    rows = load()\n    return 1\n", "def run():\n    rows = load()\n    return f'{rows}'\n");
    // a string of several lines written at the margin does not end the function
    none("C042", "src/a.py", "def run():\n    code = \"\"\"\nimport sys\n\"\"\"\n    return code\n");
    // found once, in the function where it is
    assert_eq!(found("C042", "src/a.py", "def outer():\n    def inner():\n        rows = load()\n    return inner\n").len(), 1);
    // an argument with a name on its own line is not a variable; neither is an attribute of a class
    none("C042", "src/a.py", "def run():\n    send(\n        retries = 3,\n    )\n    class Meta:\n        ordering = 1\n    a, b = pair()\n    return Meta\n");
    check("C042", "src/A.cs", "class A {\n  int Run() {\n    var rows = Load();\n    return 1;\n  }\n}\n", "class A {\n  int Run() {\n    using var scope = Open();\n    var rows = Load();\n    return rows.Count;\n  }\n}\n");
    // a name of a query and a member of an initializer are not variables left unused
    none("C042", "src/A.cs", "class A {\n  object Run() {\n    var q = from row in rows\n            let total = row.A + row.B\n            select total;\n    return new Dto {\n      Name = \"x\",\n      Rows = q,\n    };\n  }\n}\n");
    // the query itself is one, when nothing reads it
    assert_eq!(found("C042", "src/A.cs", "class A {\n  object Run() {\n    var q = from row in rows\n            let total = row.A + row.B\n            select total;\n    return new Dto {\n      Name = \"x\",\n    };\n  }\n}\n").len(), 1);
    check("C042", "src/A.java", "class A {\n  int run() {\n    int count = load();\n    return 1;\n  }\n}\n", "class A {\n  int run() {\n    int count = load();\n    return count;\n  }\n}\n");
    check("C042", "src/a.kt", "fun run(): Int {\n    val rows = load()\n    return 1\n}\n", "fun run(): Int {\n    val rows = load()\n    return rows.size\n}\n");
    check("C042", "src/a.scala", "object A {\n  def run(): Int = {\n    val rows = load()\n    1\n  }\n}\n", "object A {\n  def run(): Int = {\n    val rows = load()\n    rows.size\n  }\n}\n");
    check("C042", "src/a.groovy", "class A {\n  def run() {\n    def rows = load()\n    return 1\n  }\n}\n", "class A {\n  def run() {\n    def rows = load()\n    return \"${rows}\"\n  }\n}\n");
    check("C042", "src/a.php", "<?php\nfunction run() {\n  $rows = load();\n  return 1;\n}\n", "<?php\nfunction run() {\n  $rows = load();\n  return \"got $rows\";\n}\n");
    check("C042", "src/a.swift", "func run() -> Int {\n    let rows = load()\n    return 1\n}\n", "func run() -> Int {\n    let rows = load()\n    return rows.count\n}\n");
    check("C042", "src/a.c", "int run(void) {\n  int rc = start();\n  return 1;\n}\n", "int run(void) {\n  int rc = start();\n  (void)rc;\n  return 1;\n}\n");
    check("C042", "src/a.dart", "int run() {\n  final rows = load();\n  return 1;\n}\n", "int run() {\n  final rows = load();\n  return rows.length;\n}\n");
    // an object in C++ may be there for what it does when the scope ends
    check("C042", "src/a.cpp", "int run() {\n  int spare = 5;\n  return 1;\n}\n", "int run() {\n  std::lock_guard<std::mutex> guard(mutex_);\n  ScopedTimer timer;\n  auto lock = acquire();\n  return 1;\n}\n");
}

#[test]
fn unused_private_function() {
    check(
        "C043",
        "src/A.cs",
        "class A {\n  public void Run() {\n    Go();\n  }\n  private void Helper() {\n    Go();\n  }\n}\n",
        "class A {\n  public void Run() {\n    Helper();\n  }\n  private void Helper() {\n    Go();\n  }\n}\n",
    );
    assert_eq!(found("C043", "src/A.cs", "class A {\n  public void Run() {\n    Go();\n  }\n  private void Helper() {\n    Go();\n  }\n}\n"), vec![(5, "Helper".to_string())]);
    // called by a framework, wired to an event, or with the rest of the class in another file
    none("C043", "src/A.cs", "class A {\n  [OnDeserialized]\n  private void Restore(StreamingContext c) {\n    Go();\n  }\n  private void Save_Click(object sender, EventArgs e) {\n    Go();\n  }\n}\n");
    none("C043", "src/A.cs", "partial class A {\n  private void Helper() {\n    Go();\n  }\n}\n");
    check(
        "C043",
        "src/A.java",
        "class A {\n  public void run() {\n    go();\n  }\n  private void helper() {\n    go();\n  }\n}\n",
        "class A {\n  public void run() {\n    list.forEach(this::helper);\n  }\n  private void helper() {\n    go();\n  }\n}\n",
    );
    none("C043", "src/A.java", "class A {\n  private void readObject(ObjectInputStream in) {\n    go();\n  }\n  @PostConstruct\n  private void init2() {\n    go();\n  }\n}\n");
    check(
        "C043",
        "src/a.ts",
        "export class A {\n  run() {\n    go();\n  }\n  private helper() {\n    go();\n  }\n}\n",
        "export class A {\n  run() {\n    this.helper();\n  }\n  private helper() {\n    go();\n  }\n}\n",
    );
    // a function of a module that is not exported
    check("C043", "src/a.js", "import { go } from './go';\n\nfunction helper() {\n  go();\n}\n\nexport function run() {\n  go();\n}\n", "import { go } from './go';\n\nfunction helper() {\n  go();\n}\n\nexport function run() {\n  helper();\n}\n");
    // a script of a page: the page may call it
    none("C043", "src/a.js", "function helper() {\n  go();\n}\n");
    none("C043", "src/a.js", "var utils = require('./utils');\n\nvar parseValues = function parseQueryStringValues(str) {\n  return utils.split(str);\n};\n\nmodule.exports = function (str) {\n  return parseValues(str);\n};\n");
    // a function with a name, written as a value
    none("C043", "src/a.ts", "export const EmptyError = createErrorClass(\n  (_super) =>\n    function EmptyErrorImpl(this: any) {\n      _super(this);\n    }\n);\n");
    check(
        "C043",
        "src/a.py",
        "class A:\n    def run(self):\n        go()\n\n    def __helper(self):\n        go()\n",
        "class A:\n    def run(self):\n        self.__helper()\n\n    def __helper(self):\n        go()\n",
    );
    check("C043", "src/a.c", "static int helper(void) {\n  return 1;\n}\nint run(void) {\n  return 2;\n}\n", "static int helper(void) {\n  return 1;\n}\nint run(void) {\n  return helper();\n}\n");
    none("C043", "src/a.h", "static int helper(void) {\n  return 1;\n}\n");
    // the code that uses it is included from another file
    none("C043", "src/a.c", "static int helper(void) {\n  return 1;\n}\n#include \"rest.inl\"\n");
    check("C043", "src/a.kt", "class A {\n    fun run() {\n        go()\n    }\n    private fun helper() {\n        go()\n    }\n}\n", "class A {\n    fun run() {\n        helper()\n    }\n    private fun helper() {\n        go()\n    }\n}\n");
    check(
        "C043",
        "src/a.php",
        "<?php\nclass A {\n  public function run() {\n    go();\n  }\n  private function helper() {\n    go();\n  }\n}\n",
        "<?php\nclass A {\n  public function run() {\n    return array_map([$this, 'helper'], []);\n  }\n  private function helper() {\n    go();\n  }\n}\n",
    );
    check("C043", "src/a.swift", "class A {\n    func run() {\n        go()\n    }\n    private func helper() {\n        go()\n    }\n}\n", "class A {\n    func run() {\n        helper()\n    }\n    private func helper() {\n        go()\n    }\n}\n");
    check("C043", "src/a.dart", "void run() {\n  go();\n}\nvoid _helper() {\n  go();\n}\n", "void run() {\n  _helper();\n}\nvoid _helper() {\n  go();\n}\n");
}

#[test]
fn unused_parameter() {
    check(
        "C044",
        "src/A.cs",
        "class A {\n  public int Run() {\n    return Add(1, 2);\n  }\n  private int Add(int first, int extra) {\n    return first + 1;\n  }\n}\n",
        "class A {\n  public int Run() {\n    return Add(1, 2);\n  }\n  private int Add(int first, int extra) {\n    return first + extra;\n  }\n}\n",
    );
    assert_eq!(found("C044", "src/A.cs", "class A {\n  public int Run() {\n    return Add(1, 2);\n  }\n  private int Add(int first, int extra) {\n    return first + 1;\n  }\n}\n"), vec![(5, "extra".to_string())]);
    // handed over as a value, it has to keep its shape; a public one answers to its callers
    none("C044", "src/A.cs", "class A {\n  public void Run() {\n    button.Click += Add;\n    Add(1, 2);\n  }\n  private int Add(int first, int extra) {\n    return first + 1;\n  }\n}\n");
    none("C044", "src/A.cs", "class A {\n  public int Add(int first, int extra) {\n    return first + 1;\n  }\n  private int Later(int first, int extra) {\n    throw new NotImplementedException();\n  }\n  int Go() { return Later(1, 2) + Add(1, 2); }\n}\n");
    check(
        "C044",
        "src/A.java",
        "class A {\n  public int run() {\n    return add(1, 2);\n  }\n  private int add(int first, int extra) {\n    return first + 1;\n  }\n}\n",
        "class A {\n  public int run() {\n    return add(1, 2);\n  }\n  private int add(int first, int _extra) {\n    return first + 1;\n  }\n}\n",
    );
    check(
        "C044",
        "src/a.ts",
        "import { go } from './go';\n\nfunction add(first: number, extra: number) {\n  return first + 1;\n}\n\nexport const run = () => add(1, 2);\n",
        "import { go } from './go';\n\nfunction add(first: number, extra: number) {\n  return first + 1;\n}\n\nexport const run = () => [1, 2].reduce(add);\n",
    );
    check("C044", "src/a.py", "def _add(first, extra):\n    return first + 1\n\ndef run():\n    return _add(1, 2)\n", "def _add(first, extra):\n    return first + extra\n\ndef run():\n    return _add(1, 2)\n");
    check("C044", "src/a.c", "static int add(int first, int extra) {\n  return first + 1;\n}\nint run(void) {\n  return add(1, 2);\n}\n", "static int add(int first, int extra) {\n  (void)extra;\n  return first + 1;\n}\nint run(void) {\n  return add(1, 2);\n}\n");
    none("C044", "src/a.c", "static int on_signal(int signo) {\n  return 1;\n}\nint run(void) {\n  signal(2, on_signal);\n  return on_signal(2);\n}\n");
    // the size of an array is not a parameter
    none("C044", "src/a.c", "static int first(const int in[BLOCK_WORDS], int i) {\n  return in[i];\n}\nint run(void) {\n  return first(0, 1);\n}\n");
    check("C044", "src/a.kt", "class A {\n    fun run() = add(1, 2)\n    private fun add(first: Int, extra: Int): Int {\n        return first + 1\n    }\n}\n", "class A {\n    fun run() = add(1, 2)\n    private fun add(first: Int, extra: Int): Int {\n        return first + extra\n    }\n}\n");
    check(
        "C044",
        "src/a.php",
        "<?php\nclass A {\n  public function run() {\n    return $this->add(1, 2);\n  }\n  private function add($first, $extra) {\n    return $first + 1;\n  }\n}\n",
        "<?php\nclass A {\n  public function run() {\n    return $this->add(1, 2);\n  }\n  private function add($first, $extra) {\n    return $first + $extra;\n  }\n}\n",
    );
}

#[test]
fn unused_import() {
    check("C045", "src/a.js", "import { read, write } from './io';\n\nexport const run = () => read();\n", "import { read, write } from './io';\n\nexport const run = () => write(read());\n");
    assert_eq!(found("C045", "src/a.js", "import { read, write } from './io';\n\nexport const run = () => read();\n"), vec![(1, "write".to_string())]);
    check("C045", "src/a.ts", "import fs from 'fs';\nimport * as path from 'path';\n\nexport const run = () => fs.readFileSync('a');\n", "import fs from 'fs';\nimport * as path from 'path';\n\nexport const run = () => fs.readFileSync(path.join('a'));\n");
    check(
        "C045",
        "src/a.ts",
        "import {\n  Component,\n  Input,\n} from '@angular/core';\n\n@Component({})\nexport class A {}\n",
        "import {\n  Component,\n  Input,\n} from '@angular/core';\n\n@Component({})\nexport class A {\n  @Input() name = '';\n}\n",
    );
    // imported for what it does, used as a type, used only in a comment, or under another name
    none("C045", "src/a.ts", "import './polyfill';\nimport type { User } from './user';\nimport { old as fresh } from './m';\n/** @see Helper */\nimport { Helper } from './helper';\n\nexport const run = (u: User) => fresh(u);\n");
    check("C045", "src/a.py", "import os\nimport sys\n\nprint(sys.argv)\n", "import os\nimport sys\n\nprint(sys.argv, os.sep)\n");
    check("C045", "src/a.py", "from pathlib import (\n    Path,\n    PurePath,\n)\n\nprint(Path('.'))\n", "from pathlib import (\n    Path,\n    PurePath,\n)\n\nprint(Path('.'), PurePath('.'))\n");
    none("C045", "src/a.py", "import os  # noqa: F401\nfrom typing import TYPE_CHECKING\nfrom .models import User as User\ntry:\n    import ujson\nexcept ImportError:\n    pass\n\nif TYPE_CHECKING:\n    x: 'os.PathLike'\n");
    none("C045", "src/__init__.py", "from .models import User\n");
    none("C045", "src/a.py", "from .models import User\n\n__all__ = ['User']\n");
    none("C045", "src/a.py", "from ._bootstrap import ModuleSpec\nfrom _ssl import OPENSSL_VERSION\n\ndef run():\n    return 1\n");
    check("C045", "src/A.java", "import java.util.List;\nimport java.util.Map;\n\nclass A {\n  List<String> names;\n}\n", "import java.util.List;\nimport java.util.*;\n\nclass A {\n  List<String> names;\n}\n");
    // Javadoc counts as a use
    none("C045", "src/A.java", "import java.util.Map;\n\n/** Like a {@link Map}. */\nclass A {\n}\n");
    check("C045", "src/a.php", "<?php\nuse App\\Models\\User;\nuse App\\Models\\Post;\n\nclass A {\n  function run() {\n    return new User();\n  }\n}\n", "<?php\nuse App\\Models\\User;\nuse App\\Models\\Post as Article;\n\nclass A {\n  use Loggable;\n  function run() {\n    return [new User(), new Article()];\n  }\n}\n");
    // a component written with dashes in the template of a Vue file
    none("C045", "src/A.vue", "<template>\n  <my-button />\n</template>\n<script setup>\nimport MyButton from './MyButton.vue';\n</script>\n");
}

#[test]
fn unused_private_field() {
    check(
        "C046",
        "src/A.cs",
        "class A {\n  private int _count;\n  private readonly ILogger _log = Make();\n  public void Run() {\n    _log.Info(\"x\");\n  }\n}\n",
        "class A {\n  private int _count;\n  private readonly ILogger _log = Make();\n  public void Run() {\n    _log.Info(_count);\n  }\n}\n",
    );
    assert_eq!(found("C046", "src/A.cs", "class A {\n  private int _count;\n  public void Run() {\n  }\n}\n"), vec![(2, "_count".to_string())]);
    // filled by a framework, or declared in the other half of the class
    none("C046", "src/A.cs", "class A {\n  [Inject]\n  private IService _service;\n  private int Total { get; set; }\n  private event EventHandler Changed;\n}\npartial class B {\n  private int _count;\n}\n");
    check("C046", "src/A.java", "class A {\n  private int count;\n  private static final long serialVersionUID = 1L;\n  int next() {\n    return 1;\n  }\n}\n", "class A {\n  private int count;\n  int next() {\n    return count++;\n  }\n}\n");
    // a class with only fields: a library fills them by their names
    none("C046", "src/A.java", "class LoginRequest {\n  private String username;\n  private String password;\n}\n");
    none("C046", "src/A.java", "import lombok.Data;\n\n@Data\nclass A {\n  private int count;\n}\n");
    check("C046", "src/a.ts", "export class A {\n  private cache = new Map();\n  run() {\n    return 1;\n  }\n}\n", "export class A {\n  private cache = new Map();\n  run() {\n    return this.cache.size;\n  }\n}\n");
    // a field declared in the parameters of the constructor
    check(
        "C046",
        "src/a.ts",
        "export class A {\n  constructor(private http: HttpClient, private store: Store) {}\n  run() {\n    return this.http.get('/');\n  }\n}\n",
        "export class A {\n  constructor(private http: HttpClient, private store: Store) {}\n  run() {\n    return this.http.get(this.store.url);\n  }\n}\n",
    );
    check("C046", "src/a.kt", "class A {\n    private val cache = HashMap<String, Int>()\n    fun run(): Int {\n        return 1\n    }\n}\n", "class A {\n    private val cache = HashMap<String, Int>()\n    fun run(): Int {\n        return cache.size\n    }\n}\n");
    check("C046", "src/a.php", "<?php\nclass A {\n  private $cache;\n  public function run() {\n    return 1;\n  }\n}\n", "<?php\nclass A {\n  private $cache;\n  public function run() {\n    return $this->cache;\n  }\n}\n");
}

#[test]
fn used_after_it_was_deleted() {
    check("B083", "src/a.py", "def run(cache):\n    del cache\n    return cache.size\n", "def run(cache):\n    del cache\n    cache = load()\n    return cache.size\n");
    none("B083", "src/a.py", "def run(cache, key):\n    del cache[key]\n    return cache.size\n");
    check("B083", "src/a.js", "function run(obj) {\n  delete obj.meta;\n  return obj.meta.id;\n}\n", "function run(obj) {\n  delete obj.meta;\n  obj.meta = {};\n  return obj.meta.id;\n}\n");
    none("B083", "src/a.js", "function run(obj) {\n  delete obj.meta;\n  return obj.meta;\n}\n");
}

// ---------- odd input ----------

#[test]
fn odd_input_does_not_break_the_checks() {
    let pieces = [
        "}}}{{{(((",
        "if (x == null && x.",
        "x = null\nx.",
        "função = None\nfunção.ação()\n",
        "变量 = null;\n变量.值();\n",
        "def é(ç):\n    if ç is None:\n        return ç.ã\n",
        "function f(ñ) {\n  if (ñ == null) {\n    ñ.x\n",
        "import {\n",
        "from x import (\n",
        "int a[",
        "long x = 1000 * * ;",
        "private",
        "a[a.length",
        "for (i = 0; i <= a.length; i++",
        "\u{feff}let 𝓍 = 1;\n𝓍 = 2;\n",
        "char *p = malloc(\np->",
        "del\ndelete\n",
        "\t\t\t\n\r\n\r",
        "x == 0.\n0. == x\n== 0.1\n",
        "class {\n  private ;\n  constructor(private) {}\n}\n",
        "resize(,)\nfunction resize(é, è) {}\nresize(è, é)\n",
        "map.put(\nmap.put(\n",
        "é.length < 0\nlen() < 0\n",
        "const {} = x;\nconst { , } = y;\n",
    ];
    let files = ["src/a.js", "src/a.ts", "src/a.py", "src/A.cs", "src/A.java", "src/a.go", "src/a.php", "src/a.c", "src/a.cpp", "src/a.kt", "src/a.swift", "src/a.rs", "src/a.dart", "src/a.scala", "src/a.groovy", "src/a.m", "src/A.vue"];
    for file in files {
        for piece in pieces {
            ids(file, piece);
            // the same text inside a function, and after a line that is not ASCII
            ids(file, &format!("function f() {{\n{piece}\n}}\n"));
            ids(file, &format!("def f():\n    {}\n", piece.replace('\n', "\n    ")));
            ids(file, &format!("// ação — ñ\n{piece}"));
        }
        let all = pieces.join("\n");
        ids(file, &all);
    }
}
