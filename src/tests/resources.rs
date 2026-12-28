//! Tests for the checks of `structure/resources.rs`.

use std::collections::HashSet;

use super::ids;
use crate::config::ProjectConfig;
use crate::engine::analyze_with;
use crate::profile::{Overrides, Profile};

/// The rules a text triggers with the opt-in rules of this area turned on.
fn all_on(file: &str, text: &str) -> Vec<&'static str> {
    let cfg: ProjectConfig = toml::from_str("[rules]\nenable = [\"C099\"]").expect("valid molosk.toml");
    let profile = Profile::build(&cfg, &Overrides::default()).expect("valid profile");
    analyze_with(&[(file, text)], &profile).findings.iter().map(|f| f.rule).collect()
}

fn lang_of(file: &str, text: &str) -> &'static str {
    crate::lang::detect(file).and_then(|l| crate::lang::refine(l, file, text)).unwrap_or_else(|| panic!("no language for {file}")).id
}

/// (rule, file, code that must trigger it, similar code that must not)
type Case = (&'static str, &'static str, &'static str, &'static str);

fn run(cases: &[Case]) {
    let mut wrong = Vec::new();
    for (rule, file, positive, negative) in cases {
        let got = all_on(file, positive);
        if !got.contains(rule) {
            wrong.push(format!("{rule} should trigger on {file} (findings: {got:?}):\n{positive}"));
        }
        if all_on(file, negative).contains(rule) {
            wrong.push(format!("{rule} should not trigger on {file}:\n{negative}"));
        }
    }
    assert!(wrong.is_empty(), "{} of {} cases are wrong\n\n{}", wrong.len(), cases.len(), wrong.join("\n"));
}

const RESOURCES: &[Case] = &[
    // ----- B050: opened and never released -----
    (
        "B050",
        "src/A.cs",
        "public class A {\n  public int First(string path) {\n    var fs = new FileStream(path, FileMode.Open);\n    var b = fs.ReadByte();\n    return b;\n  }\n}\n",
        "public class A {\n  public int First(string path) {\n    using var fs = new FileStream(path, FileMode.Open);\n    var b = fs.ReadByte();\n    return b;\n  }\n  public Stream Open(string path) {\n    var fs = new FileStream(path, FileMode.Open);\n    return fs;\n  }\n  public void Keep(string path) {\n    var fs = new FileStream(path, FileMode.Open);\n    _streams.Add(fs);\n  }\n}\n",
    ),
    (
        "B050",
        "src/A.java",
        "public class A {\n  int first(String path) throws IOException {\n    FileInputStream in = new FileInputStream(path);\n    int b = in.read();\n    return b;\n  }\n}\n",
        "public class A {\n  int first(String path) throws IOException {\n    try (FileInputStream in = new FileInputStream(path);\n         FileOutputStream out = new FileOutputStream(path + \".bak\")) {\n      return in.read();\n    }\n  }\n  Reader wrap(Socket socket) throws IOException {\n    BufferedReader r = new BufferedReader(new InputStreamReader(socket.getInputStream()));\n    String line = r.readLine();\n    return null;\n  }\n}\n",
    ),
    (
        "B050",
        "src/a.kt",
        "fun first(path: String): Int {\n    val input = FileInputStream(path)\n    val b = input.read()\n    return b\n}\n",
        "fun first(path: String): Int {\n    val input = FileInputStream(path)\n    input.use {\n        return it.read()\n    }\n}\n",
    ),
    (
        "B050",
        "src/a.py",
        "def load(path):\n    f = open(path)\n    data = f.read()\n    return data\n",
        "def load(path):\n    with open(path) as f:\n        data = f.read()\n    text = open(path).read()\n    g = open(path)\n    self.handle = g\n    return data + text\n",
    ),
    (
        "B050",
        "src/a.go",
        "package a\n\nfunc load(path string) ([]byte, error) {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tbuf := make([]byte, 10)\n\tf.Read(buf)\n\treturn buf, nil\n}\n",
        "package a\n\nfunc load(path string) ([]byte, error) {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tdefer f.Close()\n\tbuf := make([]byte, 10)\n\tf.Read(buf)\n\treturn buf, nil\n}\n\nfunc open(path string) (*os.File, error) {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn f, nil\n}\n",
    ),
    (
        "B050",
        "src/a.c",
        "int count(const char *path) {\n    FILE *f = fopen(path, \"r\");\n    if (!f) {\n        return -1;\n    }\n    int n = 0;\n    while (fgetc(f) != EOF) n++;\n    return n;\n}\n",
        "int count(const char *path) {\n    FILE *f = fopen(path, \"r\");\n    if (!f) {\n        return -1;\n    }\n    int n = 0;\n    while (fgetc(f) != EOF) n++;\n    fclose(f);\n    return n;\n}\n\nvoid keep(struct ctx *c, const char *path) {\n    FILE *f = fopen(path, \"r\");\n    c->file = f;\n}\n",
    ),
    (
        "B050",
        "src/b.c",
        "int copy(const char *path, char *out) {\n    FILE *f = fopen(path, \"r\");\n    if (!f) {\n        return -1;\n    }\n    if (fgets(out, 10, f) == NULL) {\n        return -2;\n    }\n    fclose(f);\n    return 0;\n}\n",
        "int copy(const char *path, char *out) {\n    FILE *f = fopen(path, \"r\");\n    if (!f) {\n        return -1;\n    }\n    if (fgets(out, 10, f) == NULL) {\n        fclose(f);\n        return -2;\n    }\n    fclose(f);\n    return 0;\n}\n",
    ),
    (
        "B050",
        "src/a.cpp",
        "char *dup(const char *s, int n) {\n    char *p = (char *)malloc(n);\n    if (p == NULL) return NULL;\n    if (n > 100) {\n        return NULL;\n    }\n    memcpy(p, s, n);\n    return p;\n}\n",
        "char *dup(const char *s, int n) {\n    char *p = (char *)malloc(n);\n    if (p == NULL) return NULL;\n    if (n > 100) {\n        free(p);\n        return NULL;\n    }\n    memcpy(p, s, n);\n    return p;\n}\n",
    ),
    (
        "B050",
        "src/a.m",
        "#import <Foundation/Foundation.h>\n\nint count(const char *path) {\n    FILE *f = fopen(path, \"r\");\n    if (!f) {\n        return -1;\n    }\n    int n = fgetc(f);\n    return n;\n}\n",
        "#import <Foundation/Foundation.h>\n\nint count(const char *path) {\n    FILE *f = fopen(path, \"r\");\n    if (!f) {\n        return -1;\n    }\n    int n = fgetc(f);\n    fclose(f);\n    return n;\n}\n",
    ),
    (
        "B050",
        "src/a.php",
        "<?php\nfunction first_line($path) {\n    $f = fopen($path, 'r');\n    $line = fgets($f);\n    return $line;\n}\n",
        "<?php\nfunction first_line($path) {\n    $f = fopen($path, 'r');\n    $line = fgets($f);\n    fclose($f);\n    return $line;\n}\n",
    ),
    (
        "B050",
        "src/a.js",
        "function size(path) {\n  const fd = fs.openSync(path, 'r');\n  const st = fs.fstatSync(fd);\n  return st.size;\n}\n",
        "function size(path) {\n  const fd = fs.openSync(path, 'r');\n  const st = fs.fstatSync(fd);\n  fs.closeSync(fd);\n  return st.size;\n}\n",
    ),
    ("B050", "src/a.rb", "def load(path)\n  f = File.open(path)\n  data = f.read\n  data\nend\n", "def load(path)\n  f = File.open(path)\n  data = f.read\n  f.close\n  data\nend\n"),
    // ----- B051: released only when nothing fails -----
    (
        "B051",
        "src/A.cs",
        "public class A {\n  public int Count(string cs) {\n    var conn = new SqlConnection(cs);\n    conn.Open();\n    var n = Run(cs);\n    conn.Close();\n    return n;\n  }\n}\n",
        "public class A {\n  public int Count(string cs) {\n    var conn = new SqlConnection(cs);\n    try {\n      conn.Open();\n      return Run(cs);\n    } finally {\n      conn.Close();\n    }\n  }\n}\n",
    ),
    (
        "B051",
        "src/A.java",
        "public class A {\n  int first(String path) throws IOException {\n    FileInputStream in = new FileInputStream(path);\n    int b = in.read();\n    in.close();\n    return b;\n  }\n}\n",
        "public class A {\n  int first(String path) throws IOException {\n    FileInputStream in = new FileInputStream(path);\n    try {\n      return in.read();\n    } finally {\n      in.close();\n    }\n  }\n}\n",
    ),
    (
        "B051",
        "src/a.kt",
        "fun first(path: String): Int {\n    val input = FileInputStream(path)\n    val b = input.read()\n    input.close()\n    return b\n}\n",
        "fun first(path: String): Int {\n    val input = FileInputStream(path)\n    try {\n        return input.read()\n    } finally {\n        input.close()\n    }\n}\n",
    ),
    (
        "B051",
        "src/a.py",
        "def load(path):\n    f = open(path)\n    data = f.read()\n    f.close()\n    return data\n",
        "def load(path):\n    f = open(path)\n    try:\n        return f.read()\n    finally:\n        f.close()\n",
    ),
    (
        "B051",
        "src/a.go",
        "package a\n\nfunc load(path string) ([]byte, error) {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tdata, err := io.ReadAll(f)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tf.Close()\n\treturn data, nil\n}\n",
        "package a\n\nfunc load(path string) ([]byte, error) {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tdata, err := io.ReadAll(f)\n\tf.Close()\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn data, nil\n}\n",
    ),
    // ----- B054: used after it was closed -----
    (
        "B054",
        "src/A.cs",
        "public class A {\n  public string Two(StreamReader r) {\n    var a = r.ReadLine();\n    r.Close();\n    var b = r.ReadLine();\n    return a + b;\n  }\n}\n",
        "public class A {\n  public string Two(StreamReader r, SqlConnection conn) {\n    var a = r.ReadLine();\n    var b = r.ReadLine();\n    r.Close();\n    conn.Close();\n    conn.Open();\n    return a + b + r.ToString();\n  }\n}\n",
    ),
    (
        "B054",
        "src/A.java",
        "public class A {\n  int two(InputStream in) throws IOException {\n    int a = in.read();\n    in.close();\n    int b = in.read();\n    return a + b;\n  }\n}\n",
        "public class A {\n  int two(InputStream in) throws IOException {\n    int a = in.read();\n    int b = in.read();\n    in.close();\n    return a + b;\n  }\n}\n",
    ),
    (
        "B054",
        "src/a.kt",
        "fun two(input: InputStream): Int {\n    val a = input.read()\n    input.close()\n    val b = input.read()\n    return a + b\n}\n",
        "fun two(input: InputStream): Int {\n    val a = input.read()\n    val b = input.read()\n    input.close()\n    return a + b\n}\n",
    ),
    (
        "B054",
        "src/a.py",
        "def load(path):\n    with open(path) as f:\n        a = f.readline()\n    b = f.readline()\n    return a + b\n",
        "def load(path):\n    with open(path) as f:\n        a = f.readline()\n        b = f.readline()\n    with open(path) as f:\n        c = f.read()\n    return a + b + c + f.name\n",
    ),
    ("B054", "src/a.js", "function bye(ws, msg) {\n  ws.close();\n  ws.send(msg);\n}\n", "function bye(ws, msg, dialog) {\n  ws.send(msg);\n  ws.close();\n  dialog.close();\n  dialog.remove();\n}\n"),
    (
        "B054",
        "src/a.go",
        "package a\n\nfunc save(f *os.File, data []byte) {\n\tf.Close()\n\tf.Write(data)\n}\n",
        "package a\n\nfunc save(f *os.File, data []byte) {\n\tdefer f.Close()\n\tf.Write(data)\n}\n",
    ),
    (
        "B054",
        "src/a.php",
        "<?php\nfunction two($f) {\n    $a = fgets($f);\n    fclose($f);\n    $b = fgets($f);\n    return $a . $b;\n}\n",
        "<?php\nfunction two($f) {\n    $a = fgets($f);\n    $b = fgets($f);\n    fclose($f);\n    return $a . $b;\n}\n",
    ),
    (
        "B054",
        "src/a.c",
        "void done(FILE *f) {\n    fclose(f);\n    fputs(\"bye\", f);\n}\n",
        "void done(FILE *f) {\n    fputs(\"bye\", f);\n    fclose(f);\n    f = fopen(\"x\", \"r\");\n    fgetc(f);\n}\n",
    ),
    ("B054", "src/a.cpp", "void done(int fd, char *buf) {\n    close(fd);\n    read(fd, buf, 10);\n}\n", "void done(int fd, char *buf) {\n    read(fd, buf, 10);\n    close(fd);\n}\n"),
];

const MEMORY: &[Case] = &[
    // ----- B052: use after free -----
    (
        "B052",
        "src/a.c",
        "void run(int n) {\n    char *p = malloc(n);\n    p[0] = 1;\n    free(p);\n    printf(\"%d\", p[0]);\n}\n",
        "void run(int n, struct node *head) {\n    char *p = malloc(n);\n    p[0] = 1;\n    printf(\"%d\", p[0]);\n    free(p);\n    p = NULL;\n    while (head) {\n        struct node *next = head->next;\n        free(head);\n        head = next;\n    }\n    if (n > 3)\n        free(p);\n    else\n        use(p);\n}\n",
    ),
    ("B052", "src/a.cpp", "void run(Job *job) {\n    delete job;\n    job->start();\n}\n", "void run(Job *job) {\n    job->start();\n    delete job;\n    job = nullptr;\n}\n"),
    ("B052", "src/a.mm", "void run(struct item *it) {\n    free(it);\n    it->count = 0;\n}\n", "void run(struct item *it) {\n    it->count = 0;\n    free(it);\n}\n"),
    // a function that returns a struct is a function, not a type
    (
        "B052",
        "src/b.c",
        "struct node *pop(struct list *l) {\n    struct node *n = l->head;\n    l->head = n->next;\n    free(n);\n    return n->next;\n}\n",
        "struct node *pop(struct list *l) {\n    struct node *n = l->head;\n    struct node *next = n->next;\n    l->head = next;\n    free(n);\n    return next;\n}\n",
    ),
    // ----- B053: double free, free of what was not allocated -----
    ("B053", "src/a.c", "void run(char *p) {\n    free(p);\n    free(p);\n}\n", "void run(char *p, char *q) {\n    free(p);\n    free(q);\n    p = malloc(4);\n    free(p);\n}\n"),
    ("B053", "src/a.cpp", "void run() {\n    Job job;\n    job.start();\n    delete &job;\n}\n", "void run() {\n    Job *job = new Job();\n    job->start();\n    delete job;\n}\n"),
    ("B053", "src/a.mm", "void run(void) {\n    char buf[16];\n    fill(buf);\n    free(buf);\n}\n", "void run(void) {\n    char *buf = malloc(16);\n    fill(buf);\n    free(buf);\n}\n"),
    // ----- B055: address of a local returned -----
    ("B055", "src/a.c", "int *get(void) {\n    int x = 5;\n    return &x;\n}\n", "int *get(struct box *b) {\n    static int x = 5;\n    if (b) {\n        return &b->value;\n    }\n    return &x;\n}\n"),
    (
        "B055",
        "src/a.cpp",
        "char *name() {\n    char buf[32];\n    fill(buf);\n    return buf;\n}\n",
        "std::string name() {\n    char buf[32];\n    fill(buf);\n    return buf;\n}\n\nint &pick(int &a) {\n    int &r = a;\n    return *&r;\n}\n",
    ),
    ("B055", "src/a.mm", "int *get(void) {\n    int values[4];\n    return &values[0];\n}\n", "int *get(int *values) {\n    return &values[0];\n}\n"),
    // ----- B056: stack at risk -----
    (
        "B056",
        "src/a.c",
        "void run(void) {\n    char big[1024 * 1024];\n    big[0] = 0;\n}\n",
        "void run(void) {\n    char small[256];\n    static char table[1024 * 1024];\n    small[0] = table[0];\n}\n",
    ),
    ("B056", "src/b.c", "void run(int n) {\n    char buf[n];\n    buf[0] = 0;\n}\n", "#define N 64\nvoid run(int n) {\n    char buf[N];\n    buf[0] = (char)n;\n}\n"),
    ("B056", "src/a.cpp", "void run(size_t n) {\n    char *p = (char *)alloca(n);\n    p[0] = 0;\n}\n", "void run(size_t n) {\n    char *p = (char *)alloca(64);\n    p[0] = (char)n;\n}\n"),
    ("B056", "src/a.mm", "void run(void) {\n    double grid[512][512];\n    grid[0][0] = 0;\n}\n", "void run(void) {\n    double grid[8][8];\n    grid[0][0] = 0;\n}\n"),
    (
        "B056",
        "src/A.cs",
        "public class A {\n  public void Run(int len) {\n    Span<byte> buf = stackalloc byte[len];\n    buf[0] = 1;\n  }\n}\n",
        "public class A {\n  private const int Max = 256;\n  public void Run(int len) {\n    Span<byte> buf = len <= Max ? stackalloc byte[len] : new byte[len];\n    Span<byte> small = stackalloc byte[Max];\n    buf[0] = small[0];\n  }\n}\n",
    ),
    // ----- B094: `p = realloc(p, n)` -----
    ("B094", "src/a.c", "void grow(struct buf *b) {\n    b->data = realloc(b->data, b->cap * 2);\n}\n", "void grow(struct buf *b) {\n    char *bigger = realloc(b->data, b->cap * 2);\n    if (bigger) {\n        b->data = bigger;\n    }\n}\n"),
    (
        "B094",
        "src/a.cpp",
        "void fill(int n) {\n    char *p = (char *)malloc(n);\n    p = (char *)realloc(p, n * 2);\n    p[0] = 0;\n    free(p);\n}\n",
        // the caller still holds `*idp`: the copy can be overwritten
        "int grow(long **idp, int num) {\n    long *idn = *idp - 1;\n    idn = (long *)realloc(idn, (*idn + num + 2) * sizeof(long));\n    if (!idn)\n        return ENOMEM;\n    *idp = idn + 1;\n    return 0;\n}\n",
    ),
    (
        "B094",
        "src/a.mm",
        "static char *line;\n\nvoid grow(int n) {\n    line = realloc(line, n * 2);\n    line[0] = 0;\n}\n",
        "void grow(char *p, int n) {\n    char *q = realloc(p, n * 2);\n    if (q) q[0] = 0;\n}\n",
    ),
    // ----- B095: allocated one way, released another -----
    (
        "B095",
        "src/a.cpp",
        "void run(int n) {\n    int *a = new int[n];\n    a[0] = 1;\n    delete a;\n}\n",
        "void run(int n) {\n    int *a = new int[n];\n    a[0] = 1;\n    delete[] a;\n    Job *j = new Job();\n    delete j;\n    char *m = (char *)malloc(n);\n    free(m);\n}\n",
    ),
];

const LOCKS: &[Case] = &[
    // ----- B060: not released on every path -----
    (
        "B060",
        "src/A.cs",
        "public class A {\n  private readonly SemaphoreSlim _gate = new SemaphoreSlim(1);\n  public async Task Run() {\n    await _gate.WaitAsync();\n    await Work();\n    _gate.Release();\n  }\n}\n",
        "public class A {\n  private readonly SemaphoreSlim _gate = new SemaphoreSlim(1);\n  public async Task Run(Task task) {\n    await _gate.WaitAsync();\n    try {\n      await Work();\n    } finally {\n      _gate.Release();\n    }\n    await task.WaitAsync(TimeSpan.FromSeconds(1));\n  }\n}\n",
    ),
    (
        "B060",
        "src/A.java",
        "public class A {\n  private final Lock lock = new ReentrantLock();\n  void run() {\n    lock.lock();\n    work();\n    lock.unlock();\n  }\n}\n",
        "public class A {\n  private final Lock lock = new ReentrantLock();\n  void run() {\n    lock.lock();\n    try {\n      work();\n    } finally {\n      lock.unlock();\n    }\n  }\n}\n",
    ),
    (
        "B060",
        "src/a.kt",
        "class A {\n    private val lock = ReentrantLock()\n    fun run() {\n        lock.lock()\n        work()\n        lock.unlock()\n    }\n}\n",
        "class A {\n    private val lock = ReentrantLock()\n    fun run() {\n        lock.lock()\n        try {\n            work()\n        } finally {\n            lock.unlock()\n        }\n    }\n}\n",
    ),
    (
        "B060",
        "src/a.go",
        "package a\n\nfunc (s *Store) Get(k string) int {\n\ts.mu.Lock()\n\tif k == \"\" {\n\t\treturn 0\n\t}\n\tv := s.m[k]\n\ts.mu.Unlock()\n\treturn v\n}\n",
        "package a\n\nfunc (s *Store) Get(k string) int {\n\ts.mu.Lock()\n\tdefer s.mu.Unlock()\n\tif k == \"\" {\n\t\treturn 0\n\t}\n\treturn s.m[k]\n}\n\nfunc (s *Store) Peek(k string) int {\n\ts.mu.Lock()\n\tif k == \"\" {\n\t\ts.mu.Unlock()\n\t\treturn 0\n\t}\n\tv := s.m[k]\n\ts.mu.Unlock()\n\treturn v\n}\n",
    ),
    (
        "B060",
        "src/a.c",
        "int get(struct store *s, int k) {\n    pthread_mutex_lock(&s->mu);\n    if (k < 0) {\n        return -1;\n    }\n    int v = s->items[k];\n    pthread_mutex_unlock(&s->mu);\n    return v;\n}\n",
        "int get(struct store *s, int k) {\n    pthread_mutex_lock(&s->mu);\n    if (k < 0) {\n        pthread_mutex_unlock(&s->mu);\n        return -1;\n    }\n    int v = s->items[k];\n    pthread_mutex_unlock(&s->mu);\n    return v;\n}\n",
    ),
    (
        "B060",
        "src/a.cpp",
        "int Store::get(int k) {\n    mu_.lock();\n    if (k < 0) {\n        return -1;\n    }\n    int v = items_[k];\n    mu_.unlock();\n    return v;\n}\n",
        "int Store::get(int k) {\n    std::lock_guard<std::mutex> guard(mu_);\n    if (k < 0) {\n        return -1;\n    }\n    return items_[k];\n}\n",
    ),
    (
        "B060",
        "src/a.py",
        "class A:\n    def bump(self):\n        self._lock.acquire()\n        self.count = compute(self.count)\n        self._lock.release()\n",
        "class A:\n    def bump(self):\n        self._lock.acquire()\n        try:\n            self.count = compute(self.count)\n        finally:\n            self._lock.release()\n",
    ),
    // ----- B061: two locks in opposite orders -----
    (
        "B061",
        "src/A.cs",
        "public class A {\n  public void One() {\n    lock (_a) {\n      lock (_b) {\n        n++;\n      }\n    }\n  }\n  public void Two() {\n    lock (_b) {\n      lock (_a) {\n        n--;\n      }\n    }\n  }\n}\n",
        "public class A {\n  public void One() {\n    lock (_a) {\n      lock (_b) {\n        n++;\n      }\n    }\n  }\n  public void Two() {\n    lock (_a) {\n      lock (_b) {\n        n--;\n      }\n    }\n  }\n}\n",
    ),
    (
        "B061",
        "src/A.java",
        "public class A {\n  void one() {\n    synchronized (a) {\n      synchronized (b) {\n        n++;\n      }\n    }\n  }\n  void two() {\n    synchronized (b) {\n      synchronized (a) {\n        n--;\n      }\n    }\n  }\n}\n",
        "public class A {\n  void one() {\n    synchronized (a) {\n      synchronized (b) {\n        n++;\n      }\n    }\n  }\n  void two() {\n    synchronized (a) {\n      synchronized (b) {\n        n--;\n      }\n    }\n  }\n}\n",
    ),
    (
        "B061",
        "src/a.kt",
        "class A {\n    fun one() {\n        synchronized(a) {\n            synchronized(b) {\n                n++\n            }\n        }\n    }\n    fun two() {\n        synchronized(b) {\n            synchronized(a) {\n                n--\n            }\n        }\n    }\n}\n",
        "class A {\n    fun one() {\n        synchronized(a) {\n            synchronized(b) {\n                n++\n            }\n        }\n    }\n    fun two() {\n        synchronized(a) {\n            n--\n        }\n        synchronized(b) {\n            n--\n        }\n    }\n}\n",
    ),
    (
        "B061",
        "src/a.go",
        "package a\n\nfunc (s *Store) One() {\n\ts.a.Lock()\n\ts.b.Lock()\n\ts.n++\n\ts.b.Unlock()\n\ts.a.Unlock()\n}\n\nfunc (s *Store) Two() {\n\ts.b.Lock()\n\ts.a.Lock()\n\ts.n--\n\ts.a.Unlock()\n\ts.b.Unlock()\n}\n",
        "package a\n\nfunc (s *Store) One() {\n\ts.a.Lock()\n\ts.b.Lock()\n\ts.n++\n\ts.b.Unlock()\n\ts.a.Unlock()\n}\n\nfunc (s *Store) Two() {\n\ts.a.Lock()\n\ts.a.Unlock()\n\ts.b.Lock()\n\ts.n--\n\ts.b.Unlock()\n}\n",
    ),
    (
        "B061",
        "src/a.c",
        "void one(void) {\n    pthread_mutex_lock(&a);\n    pthread_mutex_lock(&b);\n    n++;\n    pthread_mutex_unlock(&b);\n    pthread_mutex_unlock(&a);\n}\n\nvoid two(void) {\n    pthread_mutex_lock(&b);\n    pthread_mutex_lock(&a);\n    n--;\n    pthread_mutex_unlock(&a);\n    pthread_mutex_unlock(&b);\n}\n",
        "void one(void) {\n    pthread_mutex_lock(&a);\n    pthread_mutex_lock(&b);\n    n++;\n    pthread_mutex_unlock(&b);\n    pthread_mutex_unlock(&a);\n}\n\nvoid two(void) {\n    pthread_mutex_lock(&a);\n    pthread_mutex_lock(&b);\n    n--;\n    pthread_mutex_unlock(&b);\n    pthread_mutex_unlock(&a);\n}\n",
    ),
    (
        "B061",
        "src/a.cpp",
        "void one() {\n    std::lock_guard<std::mutex> g1(a_);\n    std::lock_guard<std::mutex> g2(b_);\n    n++;\n}\n\nvoid two() {\n    std::lock_guard<std::mutex> g1(b_);\n    std::lock_guard<std::mutex> g2(a_);\n    n--;\n}\n",
        "void one() {\n    std::scoped_lock both(a_, b_);\n    n++;\n}\n\nvoid two() {\n    std::scoped_lock both(b_, a_);\n    n--;\n}\n",
    ),
    (
        "B061",
        "src/a.py",
        "class A:\n    def one(self):\n        with self._a:\n            with self._lock_b:\n                self.n += 1\n\n    def two(self):\n        with self._lock_b:\n            with self._a_lock:\n                self.n -= 1\n\n    def three(self):\n        with self._a_lock:\n            with self._lock_b:\n                self.n -= 1\n",
        "class A:\n    def one(self):\n        with self._a_lock:\n            with self._lock_b:\n                self.n += 1\n\n    def two(self):\n        with self._a_lock:\n            with self._lock_b:\n                self.n -= 1\n",
    ),
    (
        "B061",
        "src/a.rs",
        "impl Bank {\n    fn one(&self) {\n        let a = self.a.lock().unwrap();\n        let b = self.b.lock().unwrap();\n        move_money(&a, &b);\n    }\n\n    fn two(&self) {\n        let b = self.b.lock().unwrap();\n        let a = self.a.lock().unwrap();\n        move_money(&a, &b);\n    }\n}\n",
        "impl Bank {\n    fn one(&self) {\n        let a = self.a.lock().unwrap();\n        let b = self.b.lock().unwrap();\n        move_money(&a, &b);\n    }\n\n    fn two(&self) {\n        let b = self.b.lock().unwrap();\n        drop(b);\n        let a = self.a.lock().unwrap();\n        touch(&a);\n    }\n}\n",
    ),
    // ----- B063: written with and without the lock -----
    (
        "B063",
        "src/Counter.cs",
        "public class Counter {\n  private readonly object _sync = new object();\n  private int _count;\n  public void Add() {\n    lock (_sync) {\n      _count++;\n    }\n  }\n  public void Zero() {\n    _count = 0;\n  }\n}\n",
        "public class Counter {\n  private readonly object _sync = new object();\n  private int _count;\n  public Counter() {\n    _count = 1;\n  }\n  public void Add() {\n    lock (_sync) {\n      _count++;\n    }\n  }\n  public void Zero() {\n    lock (_sync) {\n      _count = 0;\n    }\n    var count = 3;\n    count = 4;\n  }\n}\n",
    ),
    (
        "B063",
        "src/Counter.java",
        "public class Counter {\n  private int count;\n  public void add() {\n    synchronized (this) {\n      count++;\n    }\n  }\n  public void zero() {\n    count = 0;\n  }\n}\n",
        "public class Counter {\n  private int count;\n  public void add() {\n    synchronized (this) {\n      count++;\n    }\n  }\n  public synchronized void zero() {\n    count = 0;\n  }\n}\n",
    ),
    (
        "B063",
        "src/Counter.kt",
        "class Counter {\n    private val lock = Any()\n    private var count = 0\n    fun add() {\n        synchronized(lock) {\n            count++\n        }\n    }\n    fun zero() {\n        count = 0\n    }\n}\n",
        "class Counter {\n    private val lock = Any()\n    private var count = 0\n    fun add() {\n        synchronized(lock) {\n            count++\n        }\n    }\n    fun zero() {\n        synchronized(lock) {\n            count = 0\n        }\n    }\n}\n",
    ),
    (
        "B063",
        "src/a.go",
        "package a\n\ntype Store struct {\n\tmu sync.Mutex\n\tn  int\n}\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n}\n\nfunc (s *Store) Zero() {\n\ts.n = 0\n}\n",
        "package a\n\ntype Store struct {\n\tmu sync.Mutex\n\tn  int\n}\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n}\n\nfunc (s *Store) Zero() {\n\ts.mu.Lock()\n\tdefer s.mu.Unlock()\n\ts.n = 0\n}\n",
    ),
    (
        "B063",
        "src/a.py",
        "class Counter:\n    def __init__(self):\n        self._lock = threading.Lock()\n        self.count = 0\n\n    def add(self):\n        with self._lock:\n            self.count += 1\n\n    def zero(self):\n        self.count = 0\n",
        "class Counter:\n    def __init__(self):\n        self._lock = threading.Lock()\n        self.count = 0\n\n    def add(self):\n        with self._lock:\n            self.count += 1\n\n    def zero(self):\n        with self._lock:\n            self.count = 0\n",
    ),
    // ----- B064: guarded field used without its lock -----
    (
        "B064",
        "src/Counter.java",
        "public class Counter {\n  private final Object lock = new Object();\n  @GuardedBy(\"lock\")\n  private int count;\n  public void add() {\n    synchronized (lock) {\n      count++;\n    }\n  }\n  public int peek() {\n    return count;\n  }\n}\n",
        "public class Counter {\n  private final Object lock = new Object();\n  @GuardedBy(\"lock\")\n  private int count;\n  public void add() {\n    synchronized (lock) {\n      count++;\n    }\n  }\n  public int peek() {\n    synchronized (lock) {\n      return count;\n    }\n  }\n  public int other(int count) {\n    return count + 1;\n  }\n}\n",
    ),
    (
        "B064",
        "src/Counter.cs",
        "public class Counter {\n  private readonly object _sync = new object();\n  [GuardedBy(\"_sync\")]\n  private int _count;\n  public void Add() {\n    lock (_sync) {\n      _count++;\n    }\n  }\n  public int Peek() {\n    return _count;\n  }\n}\n",
        "public class Counter {\n  private readonly object _sync = new object();\n  [GuardedBy(\"_sync\")]\n  private int _count;\n  public void Add() {\n    lock (_sync) {\n      _count++;\n    }\n  }\n  public int Peek() {\n    lock (_sync) {\n      return _count;\n    }\n  }\n}\n",
    ),
    (
        "B064",
        "src/Counter.kt",
        "class Counter {\n    private val lock = Any()\n    @GuardedBy(\"lock\")\n    private var count = 0\n    fun add() {\n        synchronized(lock) {\n            count++\n        }\n    }\n    fun peek(): Int {\n        return count\n    }\n}\n",
        "class Counter {\n    private val lock = Any()\n    @GuardedBy(\"lock\")\n    private var count = 0\n    fun add() {\n        synchronized(lock) {\n            count++\n        }\n    }\n    fun peek(): Int {\n        synchronized(lock) {\n            return count\n        }\n    }\n}\n",
    ),
    (
        "B064",
        "src/a.go",
        "package a\n\ntype Store struct {\n\tmu sync.Mutex\n\tn  int // guarded by mu\n}\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n}\n\nfunc (s *Store) Peek() int {\n\treturn s.n\n}\n",
        "package a\n\ntype Store struct {\n\tmu sync.Mutex\n\tn  int // guarded by mu\n}\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n}\n\nfunc (s *Store) Peek() int {\n\ts.mu.Lock()\n\tdefer s.mu.Unlock()\n\treturn s.n\n}\n",
    ),
    (
        "B064",
        "src/a.cpp",
        "class Counter {\n public:\n  void Add() {\n    std::lock_guard<std::mutex> g(mu_);\n    count_++;\n  }\n  int Peek() {\n    return count_;\n  }\n private:\n  std::mutex mu_;\n  int count_ GUARDED_BY(mu_);\n};\n",
        "class Counter {\n public:\n  void Add() {\n    std::lock_guard<std::mutex> g(mu_);\n    count_++;\n  }\n  int Peek() {\n    std::lock_guard<std::mutex> g(mu_);\n    return count_;\n  }\n private:\n  std::mutex mu_;\n  int count_ GUARDED_BY(mu_);\n};\n",
    ),
    (
        "B064",
        "src/a.py",
        "class Counter:\n    def __init__(self):\n        self._lock = threading.Lock()\n        self.count = 0  # guarded by self._lock\n\n    def add(self):\n        with self._lock:\n            self.count += 1\n\n    def peek(self):\n        return self.count\n",
        "class Counter:\n    def __init__(self):\n        self._lock = threading.Lock()\n        self.count = 0  # guarded by self._lock\n\n    def add(self):\n        with self._lock:\n            self.count += 1\n\n    def peek(self):\n        with self._lock:\n            return self.count\n",
    ),
    // ----- B069: read, changed and written back -----
    (
        "B069",
        "src/Svc.cs",
        "public class Svc {\n  public async Task Hit(int id) {\n    var item = await _db.Items.FindAsync(id);\n    item.Views = item.Views + 1;\n    await _db.SaveChangesAsync();\n  }\n}\n",
        "public class Svc {\n  public async Task Rename(int id, string name) {\n    var item = await _db.Items.FindAsync(id);\n    item.Name = name;\n    await _db.SaveChangesAsync();\n  }\n  public async Task Hit(int id) {\n    await using var tx = await _db.Database.BeginTransactionAsync();\n    var item = await _db.Items.FindAsync(id);\n    item.Views += 1;\n    await _db.SaveChangesAsync();\n  }\n}\n",
    ),
    (
        "B069",
        "src/Stats.cs",
        "public class Stats {\n  private static int _hits;\n  public void Hit() {\n    _hits++;\n  }\n}\n",
        "public class Stats {\n  private static int _hits;\n  private static readonly object Sync = new object();\n  public void Hit() {\n    Interlocked.Increment(ref _hits);\n  }\n  public void Slow() {\n    lock (Sync) {\n      _hits++;\n    }\n  }\n}\n",
    ),
    (
        "B069",
        "src/Svc.java",
        "public class Svc {\n  void hit(long id) {\n    Item item = repo.findById(id);\n    item.setViews(item.getViews() + 1);\n    repo.save(item);\n  }\n}\n",
        "public class Svc {\n  void rename(long id, String name) {\n    Item item = repo.findById(id);\n    item.setName(name);\n    repo.save(item);\n  }\n}\n",
    ),
    (
        "B069",
        "src/a.go",
        "package a\n\nvar hits int\n\nfunc handle(w http.ResponseWriter, r *http.Request) {\n\thits++\n}\n\nfunc main() {\n\thttp.HandleFunc(\"/\", handle)\n}\n",
        "package a\n\nvar hits int64\n\nfunc handle(w http.ResponseWriter, r *http.Request) {\n\tatomic.AddInt64(&hits, 1)\n}\n\nfunc main() {\n\thttp.HandleFunc(\"/\", handle)\n}\n",
    ),
    (
        "B069",
        "src/a.py",
        "import threading\n\ncounter = 0\n\ndef work():\n    global counter\n    counter += 1\n",
        "import threading\n\ncounter = 0\nlock = threading.Lock()\n\ndef work():\n    global counter\n    with lock:\n        counter += 1\n",
    ),
    // ----- B090: taken again while held -----
    (
        "B090",
        "src/a.go",
        "package a\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n}\n",
        "package a\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n}\n\nfunc (s *Store) Get(fast bool) int {\n\tif fast {\n\t\ts.mu.RLock()\n\t} else {\n\t\ts.mu.RLock()\n\t}\n\tdefer s.mu.RUnlock()\n\treturn s.n\n}\n",
    ),
    (
        "B090",
        "src/a.c",
        "void add(void) {\n    pthread_mutex_lock(&mu);\n    n++;\n    pthread_mutex_lock(&mu);\n    n++;\n    pthread_mutex_unlock(&mu);\n}\n",
        "void add(void) {\n    pthread_mutex_lock(&mu);\n    n++;\n    pthread_mutex_unlock(&mu);\n    pthread_mutex_lock(&mu);\n    n++;\n    pthread_mutex_unlock(&mu);\n}\n",
    ),
    (
        "B090",
        "src/a.cpp",
        "void add() {\n    std::lock_guard<std::mutex> a(mu_);\n    n++;\n    std::lock_guard<std::mutex> b(mu_);\n    n++;\n}\n",
        "void add() {\n    {\n        std::lock_guard<std::mutex> a(mu_);\n        n++;\n    }\n    std::lock_guard<std::mutex> b(mu_);\n    n++;\n}\n",
    ),
    (
        "B090",
        "src/a.rs",
        "impl Store {\n    fn add(&self) {\n        let mut a = self.items.lock().unwrap();\n        a.push(1);\n        let b = self.items.lock().unwrap();\n        log(b.len());\n    }\n}\n",
        "impl Store {\n    fn add(&self) {\n        let mut a = self.items.lock().unwrap();\n        a.push(1);\n        drop(a);\n        let b = self.items.lock().unwrap();\n        log(b.len());\n        let n = self.items.lock().unwrap().len();\n        let r1 = self.table.read().unwrap();\n        let r2 = self.table.read().unwrap();\n    }\n}\n",
    ),
    (
        "B090",
        "src/a.py",
        "class A:\n    def add(self):\n        with self._lock:\n            self.n += 1\n            with self._lock:\n                self.n += 1\n",
        "class A:\n    def __init__(self):\n        self._lock = threading.RLock()\n\n    def add(self):\n        with self._lock:\n            self.n += 1\n            with self._lock:\n                self.n += 1\n",
    ),
    // ----- B091: lock on a local object that no other thread can reach -----
    (
        "B091",
        "src/A.cs",
        "public class A {\n  public void Add() {\n    var gate = new object();\n    lock (gate) {\n      n++;\n    }\n  }\n}\n",
        // the callback runs on other threads, and they all see the same object
        "public class A {\n  public void Add(List<int> items) {\n    var gate = new object();\n    Parallel.ForEach(items, item => {\n      lock (gate) {\n        n += item;\n      }\n    });\n  }\n}\n",
    ),
    (
        "B091",
        "src/A.java",
        "public class A {\n  void add() {\n    Object lock = new Object();\n    synchronized (lock) {\n      n++;\n    }\n  }\n}\n",
        // handed to a worker
        "public class A {\n  void add() {\n    Object lock = new Object();\n    new Worker(lock).start();\n    synchronized (lock) {\n      n++;\n    }\n  }\n}\n",
    ),
    (
        "B091",
        "src/a.kt",
        "class A {\n    fun add() {\n        val lock = Any()\n        synchronized(lock) {\n            n++\n        }\n    }\n}\n",
        "class A {\n    private val lock = Any()\n    fun add() {\n        synchronized(lock) {\n            n++\n        }\n    }\n}\n",
    ),
    (
        "B091",
        "src/a.py",
        "class A:\n    def add(self):\n        lock = threading.Lock()\n        with lock:\n            self.n += 1\n",
        // the function written inside shares it with the threads that run it
        "def run(items):\n    lock = threading.Lock()\n    def work(item):\n        with lock:\n            total.append(item)\n    with lock:\n        total.clear()\n    return [threading.Thread(target=work, args=(i,)) for i in items]\n",
    ),
    // ----- B092: wait outside a loop -----
    (
        "B092",
        "src/A.java",
        // (`if (...) wait();` is the finding of B066, which reads the two together)
        "public class A {\n  public Object take() throws InterruptedException {\n    lock.lock();\n    try {\n      if (queue.isEmpty()) {\n        notEmpty.await();\n      }\n      return queue.remove();\n    } finally {\n      lock.unlock();\n    }\n  }\n}\n",
        "public class A {\n  public synchronized Object take() throws InterruptedException {\n    while (queue.isEmpty()) {\n      wait();\n    }\n    return queue.remove();\n  }\n  public void stop() throws InterruptedException {\n    latch.await();\n  }\n}\n",
    ),
    (
        "B092",
        "src/A.cs",
        "public class A {\n  public object Take() {\n    lock (_sync) {\n      if (_queue.Count == 0) {\n        Monitor.Wait(_sync);\n      }\n      return _queue.Dequeue();\n    }\n  }\n}\n",
        "public class A {\n  public object Take() {\n    lock (_sync) {\n      while (_queue.Count == 0) {\n        Monitor.Wait(_sync);\n      }\n      return _queue.Dequeue();\n    }\n  }\n}\n",
    ),
    (
        "B092",
        "src/a.py",
        "class A:\n    def take(self):\n        with self._cond:\n            if not self.items:\n                self._cond.wait()\n            return self.items.pop()\n",
        "class A:\n    def take(self):\n        with self._cond:\n            while not self.items:\n                self._cond.wait()\n            return self.items.pop()\n",
    ),
    (
        "B092",
        "src/a.go",
        "package a\n\nfunc (q *Queue) Take() int {\n\tq.cond.L.Lock()\n\tdefer q.cond.L.Unlock()\n\tif len(q.items) == 0 {\n\t\tq.cond.Wait()\n\t}\n\treturn q.items[0]\n}\n",
        "package a\n\nfunc (q *Queue) Take() int {\n\tq.cond.L.Lock()\n\tdefer q.cond.L.Unlock()\n\tfor len(q.items) == 0 {\n\t\tq.cond.Wait()\n\t}\n\tq.wg.Wait()\n\treturn q.items[0]\n}\n",
    ),
    (
        "B092",
        "src/a.c",
        "int take(void) {\n    pthread_mutex_lock(&mu);\n    if (count == 0) {\n        pthread_cond_wait(&cv, &mu);\n    }\n    int v = items[--count];\n    pthread_mutex_unlock(&mu);\n    return v;\n}\n",
        "int take(void) {\n    pthread_mutex_lock(&mu);\n    while (count == 0) {\n        pthread_cond_wait(&cv, &mu);\n    }\n    int v = items[--count];\n    pthread_mutex_unlock(&mu);\n    return v;\n}\n",
    ),
    (
        "B092",
        "src/a.cpp",
        "int Queue::take() {\n    std::unique_lock<std::mutex> lk(mu_);\n    if (items_.empty()) {\n        cv_.wait(lk);\n    }\n    return items_.front();\n}\n",
        "int Queue::take() {\n    std::unique_lock<std::mutex> lk(mu_);\n    cv_.wait(lk, [this] { return !items_.empty(); });\n    return items_.front();\n}\n",
    ),
    // a method that returns `object` is a method, not a type
    (
        "B092",
        "src/B.cs",
        "public class A {\n  public object Take() {\n    lock (_sync) {\n      if (_queue.Count == 0) {\n        Monitor.Wait(_sync);\n      }\n      return _queue.Dequeue();\n    }\n  }\n}\n",
        "public class A {\n  public object Take() {\n    lock (_sync) {\n      while (_queue.Count == 0) {\n        Monitor.Wait(_sync);\n      }\n      return _queue.Dequeue();\n    }\n  }\n}\n",
    ),
    // ----- B093: sleep while holding a lock -----
    ("B093", "src/A.cs", "public class A {\n  public void Run() {\n    lock (_sync) {\n      Thread.Sleep(100);\n    }\n  }\n}\n", "public class A {\n  public void Run() {\n    lock (_sync) {\n      n++;\n    }\n    Thread.Sleep(100);\n  }\n}\n"),
    (
        "B093",
        "src/A.java",
        "public class A {\n  void run() throws InterruptedException {\n    synchronized (lock) {\n      Thread.sleep(100);\n    }\n  }\n}\n",
        "public class A {\n  void run() throws InterruptedException {\n    synchronized (lock) {\n      n++;\n    }\n    Thread.sleep(100);\n  }\n}\n",
    ),
    ("B093", "src/a.kt", "class A {\n    fun run() {\n        synchronized(lock) {\n            Thread.sleep(100)\n        }\n    }\n}\n", "class A {\n    fun run() {\n        synchronized(lock) {\n            n++\n        }\n        Thread.sleep(100)\n    }\n}\n"),
    (
        "B093",
        "src/a.go",
        "package a\n\nfunc (s *Store) Run() {\n\ts.mu.Lock()\n\ttime.Sleep(time.Second)\n\ts.mu.Unlock()\n}\n",
        "package a\n\nfunc (s *Store) Run() {\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n\ttime.Sleep(time.Second)\n}\n",
    ),
    ("B093", "src/a.py", "class A:\n    def run(self):\n        with self._lock:\n            time.sleep(1)\n", "class A:\n    def run(self):\n        with self._lock:\n            self.n += 1\n        time.sleep(1)\n"),
    (
        "B093",
        "src/a.rs",
        "impl Store {\n    fn run(&self) {\n        let guard = self.items.lock().unwrap();\n        thread::sleep(DELAY);\n        log(guard.len());\n    }\n}\n",
        "impl Store {\n    fn run(&self) {\n        let guard = self.items.lock().unwrap();\n        log(guard.len());\n        drop(guard);\n        thread::sleep(DELAY);\n    }\n}\n",
    ),
    (
        "B093",
        "src/a.c",
        "void run(void) {\n    pthread_mutex_lock(&mu);\n    sleep(1);\n    pthread_mutex_unlock(&mu);\n}\n",
        "void run(void) {\n    pthread_mutex_lock(&mu);\n    n++;\n    pthread_mutex_unlock(&mu);\n    sleep(1);\n}\n",
    ),
    (
        "B093",
        "src/a.cpp",
        "void run() {\n    std::lock_guard<std::mutex> g(mu_);\n    std::this_thread::sleep_for(delay);\n}\n",
        "void run() {\n    {\n        std::lock_guard<std::mutex> g(mu_);\n        n++;\n    }\n    std::this_thread::sleep_for(delay);\n}\n",
    ),
    // ----- C097: nested lock on the same object -----
    ("C097", "src/A.cs", "public class A {\n  public void Add() {\n    lock (_sync) {\n      lock (_sync) {\n        n++;\n      }\n    }\n  }\n}\n", "public class A {\n  public void Add() {\n    lock (_sync) {\n      lock (_other) {\n        n++;\n      }\n    }\n  }\n}\n"),
    (
        "C097",
        "src/A.java",
        "public class A {\n  void add() {\n    synchronized (lock) {\n      synchronized (lock) {\n        n++;\n      }\n    }\n  }\n}\n",
        "public class A {\n  void add() {\n    synchronized (lock) {\n      n++;\n    }\n    synchronized (lock) {\n      n++;\n    }\n  }\n}\n",
    ),
    ("C097", "src/a.kt", "class A {\n    fun add() {\n        synchronized(lock) {\n            synchronized(lock) {\n                n++\n            }\n        }\n    }\n}\n", "class A {\n    fun add() {\n        synchronized(lock) {\n            n++\n        }\n    }\n}\n"),
];

const ASYNC: &[Case] = &[
    // ----- B067: blocking call inside an async function -----
    (
        "B067",
        "src/Svc.cs",
        "public class Svc {\n  public async Task<int> Load() {\n    var n = _repo.CountAsync().Result;\n    await Task.Delay(1);\n    return n;\n  }\n}\n",
        "public class Svc {\n  public async Task<int> Load() {\n    var n = await _repo.CountAsync();\n    var a = _repo.CountAsync();\n    var b = _repo.OtherAsync();\n    await Task.WhenAll(a, b);\n    return n + a.Result + options.Result;\n  }\n  public int Sync() {\n    Thread.Sleep(10);\n    return _repo.CountAsync().Result;\n  }\n}\n",
    ),
    (
        "B067",
        "src/Poll.cs",
        "public class Poll {\n  public async Task Run() {\n    Thread.Sleep(1000);\n    await Tick();\n  }\n}\n",
        "public class Poll {\n  public async Task Run() {\n    await Task.Delay(1000);\n    await Tick();\n  }\n}\n",
    ),
    (
        "B067",
        "src/a.py",
        "async def fetch(url):\n    time.sleep(1)\n    return await get(url)\n",
        "async def fetch(url):\n    await asyncio.sleep(1)\n    data = await asyncio.to_thread(requests.get, url)\n    return data\n\ndef plain(url):\n    time.sleep(1)\n    return requests.get(url)\n",
    ),
    (
        "B067",
        "src/a.py",
        "async def fetch(url):\n    r = requests.get(url)\n    await log(r)\n    return r\n",
        "async def fetch(url, client):\n    r = await client.get(url)\n    await log(r)\n    return r\n",
    ),
    (
        "B067",
        "src/server/a.js",
        "const app = require('express')();\n\nasync function load(path) {\n  const text = fs.readFileSync(path, 'utf8');\n  await save(text);\n  return text;\n}\n\napp.get('/file', (req, res) => load(req.query.path).then((t) => res.send(t)));\n",
        "const app = require('express')();\n\nasync function load(path) {\n  const text = await fs.promises.readFile(path, 'utf8');\n  await save(text);\n  return text;\n}\n\nfunction boot(path) {\n  return fs.readFileSync(path, 'utf8');\n}\n\napp.get('/file', (req, res) => load(req.query.path).then((t) => res.send(t)));\n",
    ),
    (
        "B067",
        "src/a.ts",
        "@Injectable()\nexport class Svc {\n  async load(path: string): Promise<string> {\n    const text = fs.readFileSync(path, 'utf8');\n    await this.save(text);\n    return text;\n  }\n}\n",
        // a tool that runs from the command line may block: nothing else is waiting
        "export class Builder {\n  async load(path: string): Promise<string> {\n    const text = fs.readFileSync(path, 'utf8');\n    await this.save(text);\n    return text;\n  }\n}\n",
    ),
    (
        "B067",
        "src/a.rs",
        "async fn poll(client: &Client) {\n    std::thread::sleep(DELAY);\n    client.tick().await;\n}\n",
        "async fn poll(client: &Client) {\n    tokio::time::sleep(DELAY).await;\n    client.tick().await;\n}\n\nfn wait() {\n    std::thread::sleep(DELAY);\n}\n",
    ),
    (
        "B067",
        "src/a.kt",
        "suspend fun poll(client: Client) {\n    Thread.sleep(1000)\n    client.tick()\n}\n",
        "suspend fun poll(client: Client) {\n    delay(1000)\n    client.tick()\n}\n\nfun wait() {\n    Thread.sleep(1000)\n}\n",
    ),
    // ----- B068: async call whose result is dropped -----
    (
        "B068",
        "src/Svc.cs",
        "public class Svc {\n  public async Task Run(Order order) {\n    _mail.SendAsync(order);\n    await _repo.SaveAsync(order);\n  }\n}\n",
        "public class Svc {\n  public async Task Run(Order order) {\n    await _mail.SendAsync(order);\n    var pending = _repo.SaveAsync(order);\n    _ = _log.WriteAsync(order);\n    await pending;\n    await _bus\n      .PublishAsync(order);\n  }\n  public void Sync(Order order) {\n    _mail.SendAsync(order);\n  }\n}\n",
    ),
    (
        "B068",
        "src/Form.cs",
        "public class Form {\n  public async void Refresh() {\n    await Load();\n  }\n}\n",
        "public class Form {\n  public async Task Refresh() {\n    await Load();\n  }\n  private async void OnClick(object sender, EventArgs e) {\n    await Load();\n  }\n  protected override async void OnAppearing() {\n    await Load();\n  }\n}\n",
    ),
    (
        "B068",
        "src/server/a.js",
        "async function save(item) {\n  await db.put(item);\n}\n\nasync function run(item) {\n  save(item);\n  await notify(item);\n}\n",
        "async function save(item) {\n  await db.put(item);\n}\n\nasync function run(item) {\n  await save(item);\n  void save(item);\n  save(item).catch(report);\n  const p = save(item);\n  await p;\n}\n",
    ),
    (
        "B068",
        "src/a.py",
        "async def save(item):\n    await db.put(item)\n\nasync def run(item):\n    save(item)\n    await notify(item)\n",
        "async def save(item):\n    await db.put(item)\n\nasync def run(item):\n    await save(item)\n    task = asyncio.create_task(save(item))\n    await task\n",
    ),
    // ----- C083: async function that never awaits -----
    (
        "C083",
        "src/Svc.cs",
        "public class Svc {\n  public async Task<int> Count() {\n    return _items.Count;\n  }\n}\n",
        "public class Svc {\n  public async Task<int> Count() {\n    return await _repo.CountAsync();\n  }\n  public Task<int> Fast() {\n    return Task.FromResult(_items.Count);\n  }\n  public async Task Todo() {\n    throw new NotImplementedException();\n  }\n  public async IAsyncEnumerable<int> All() {\n    foreach (var i in _items) {\n      yield return i;\n    }\n  }\n}\n",
    ),
    (
        "C083",
        "src/a.py",
        "async def count(items):\n    return len(items)\n",
        "async def count(repo):\n    return await repo.count()\n\nasync def todo():\n    raise NotImplementedError()\n\n@router.get('/health')\nasync def health():\n    return {'ok': True}\n\nclass Handler(Base):\n    async def handle(self, event):\n        return event.name\n\nasync def stream(items):\n    for i in items:\n        yield i\n",
    ),
    // ----- C099: await in a loop over independent items (opt-in) -----
    (
        "C099",
        "src/Svc.cs",
        "public class Svc {\n  public async Task Send(List<User> users) {\n    foreach (var user in users) {\n      await _mail.SendAsync(user);\n    }\n  }\n}\n",
        "public class Svc {\n  public async Task Send(List<User> users) {\n    await Task.WhenAll(users.Select(u => _mail.SendAsync(u)));\n    foreach (var user in users) {\n      if (await _mail.TryAsync(user)) {\n        break;\n      }\n    }\n    while (await reader.ReadAsync()) {\n      Use(reader);\n    }\n  }\n}\n",
    ),
    (
        "C099",
        "src/server/a.js",
        "async function send(users) {\n  for (const user of users) {\n    await mail.send(user);\n  }\n}\n",
        "async function send(users) {\n  await Promise.all(users.map((u) => mail.send(u)));\n  for (let attempt = 0; attempt < 3; attempt++) {\n    await mail.flush();\n  }\n}\n",
    ),
    ("C099", "src/a.py", "async def send(users):\n    for user in users:\n        await mail.send(user)\n", "async def send(users):\n    await asyncio.gather(*(mail.send(u) for u in users))\n    for user in users:\n        log(user)\n"),
    (
        "C099",
        "src/a.rs",
        "async fn send(users: &[User], mail: &Mail) {\n    for user in users {\n        mail.send(user).await;\n    }\n}\n",
        "async fn send(users: &[User], mail: &Mail) {\n    join_all(users.iter().map(|u| mail.send(u))).await;\n    for user in users {\n        log(user);\n    }\n}\n",
    ),
];

const LOOPS: &[Case] = &[
    // ----- C090: string built by concatenation in a loop -----
    (
        "C090",
        "src/A.cs",
        "public class A {\n  public string Join(List<string> items) {\n    string text = \"\";\n    foreach (var item in items) {\n      text += item;\n    }\n    return text;\n  }\n}\n",
        "public class A {\n  public string Join(List<string> items) {\n    var sb = new StringBuilder();\n    int total = 0;\n    foreach (var item in items) {\n      sb.Append(item);\n      total += item.Length;\n    }\n    string text = \"\";\n    text += sb.ToString();\n    return text + total;\n  }\n}\n",
    ),
    (
        "C090",
        "src/A.java",
        "public class A {\n  String join(List<String> items) {\n    String text = \"\";\n    for (String item : items) {\n      text = text + item;\n    }\n    return text;\n  }\n}\n",
        "public class A {\n  String join(List<String> items) {\n    StringBuilder sb = new StringBuilder();\n    int total = 0;\n    for (String item : items) {\n      sb.append(item);\n      total += item.length();\n    }\n    return sb.toString() + total;\n  }\n}\n",
    ),
    (
        "C090",
        "src/a.kt",
        "fun join(items: List<String>): String {\n    var text = \"\"\n    for (item in items) {\n        text += item\n    }\n    return text\n}\n",
        "fun join(items: List<String>): String {\n    val sb = StringBuilder()\n    var total = 0\n    for (item in items) {\n        sb.append(item)\n        total += item.length\n    }\n    return sb.toString() + total\n}\n",
    ),
    (
        "C090",
        "src/a.go",
        "package a\n\nfunc join(items []string) string {\n\ttext := \"\"\n\tfor _, item := range items {\n\t\ttext += item\n\t}\n\treturn text\n}\n",
        "package a\n\nfunc join(items []string) string {\n\tvar sb strings.Builder\n\ttotal := 0\n\tfor _, item := range items {\n\t\tsb.WriteString(item)\n\t\ttotal += len(item)\n\t}\n\treturn sb.String()\n}\n",
    ),
    // ----- C091: query or remote call in a loop -----
    (
        "C091",
        "src/Svc.cs",
        "public class Svc {\n  public async Task Load(List<Order> orders) {\n    foreach (var order in orders) {\n      order.User = await _db.Users.FindAsync(order.UserId);\n    }\n  }\n}\n",
        "public class Svc {\n  public async Task Load(List<Order> orders) {\n    var ids = orders.Select(o => o.UserId).ToList();\n    var users = await _db.Users.Where(u => ids.Contains(u.Id)).ToListAsync();\n    foreach (var order in orders) {\n      order.User = users.First(u => u.Id == order.UserId);\n    }\n    for (var attempt = 0; attempt < 3; attempt++) {\n      await _db.SaveChangesAsync();\n    }\n  }\n}\n",
    ),
    (
        "C091",
        "src/a.py",
        "def load(orders):\n    for order in orders:\n        order.user = session.query(User).get(order.user_id)\n",
        "def load(orders):\n    users = session.query(User).all()\n    for order in orders:\n        order.user = users[order.user_id]\n    while True:\n        requests.get(URL)\n        break\n",
    ),
    (
        "C091",
        "src/A.java",
        "public class A {\n  void load(List<Order> orders) {\n    for (Order order : orders) {\n      order.setUser(userRepository.findById(order.getUserId()));\n    }\n  }\n}\n",
        "public class A {\n  void load(List<Order> orders) {\n    Map<Long, User> users = userRepository.findAllById(ids(orders));\n    for (Order order : orders) {\n      order.setUser(users.get(order.getUserId()));\n    }\n  }\n}\n",
    ),
    (
        "C091",
        "src/a.kt",
        "fun load(orders: List<Order>) {\n    for (order in orders) {\n        order.user = userRepository.findById(order.userId)\n    }\n}\n",
        "fun load(orders: List<Order>) {\n    val users = userRepository.findAllById(orders.map { it.userId })\n    for (order in orders) {\n        order.user = users[order.userId]\n    }\n}\n",
    ),
    (
        "C091",
        "src/server/a.js",
        "async function load(orders) {\n  for (const order of orders) {\n    order.user = await User.findById(order.userId);\n  }\n}\n",
        "async function load(orders) {\n  const users = await User.find({ _id: { $in: orders.map((o) => o.userId) } });\n  for (const order of orders) {\n    order.user = users.get(order.userId);\n  }\n}\n",
    ),
    (
        "C091",
        "src/a.go",
        "package a\n\nfunc load(db *sql.DB, orders []Order) {\n\tfor _, o := range orders {\n\t\trow := db.QueryRow(q, o.UserID)\n\t\trow.Scan(&o.User)\n\t}\n}\n",
        "package a\n\nfunc load(db *sql.DB, orders []Order) {\n\trows, _ := db.Query(q)\n\tdefer rows.Close()\n\tfor rows.Next() {\n\t\trows.Scan(&orders[0].User)\n\t}\n}\n",
    ),
    (
        "C091",
        "src/a.php",
        "<?php\nfunction load($pdo, $orders) {\n    foreach ($orders as $order) {\n        $rows = $pdo->query(user_sql($order));\n        use_rows($rows);\n    }\n}\n",
        "<?php\nfunction load($pdo, $orders) {\n    $rows = $pdo->query(all_users_sql($orders));\n    foreach ($orders as $order) {\n        use_rows($rows, $order);\n    }\n}\n",
    ),
    (
        "C091",
        "src/a.rs",
        "async fn load(pool: &Pool, orders: &mut [Order]) {\n    for order in orders.iter_mut() {\n        order.user = query(SQL).bind(order.user_id).fetch_one(pool).await.ok();\n    }\n}\n",
        "async fn load(pool: &Pool, orders: &mut [Order]) {\n    let users = query(SQL).fetch_all(pool).await.unwrap_or_default();\n    for order in orders.iter_mut() {\n        order.user = users.get(order.user_id).cloned();\n    }\n}\n",
    ),
    // ----- C092: expensive object built on every turn -----
    (
        "C092",
        "src/A.cs",
        "public class A {\n  public int Count(List<string> lines) {\n    var n = 0;\n    foreach (var line in lines) {\n      var re = new Regex(\"^[a-z]+$\");\n      if (re.IsMatch(line)) n++;\n    }\n    return n;\n  }\n}\n",
        "public class A {\n  private static readonly Regex Word = new Regex(\"^[a-z]+$\");\n  public int Count(List<string> lines, List<string> patterns) {\n    var n = 0;\n    foreach (var line in lines) {\n      if (Word.IsMatch(line)) n++;\n    }\n    foreach (var pattern in patterns) {\n      var re = new Regex(pattern);\n      n += re.GetGroupNumbers().Length;\n    }\n    return n;\n  }\n}\n",
    ),
    (
        "C092",
        "src/A.java",
        "public class A {\n  int count(List<String> lines) {\n    int n = 0;\n    for (String line : lines) {\n      Pattern p = Pattern.compile(\"^[a-z]+$\");\n      if (p.matcher(line).matches()) n++;\n    }\n    return n;\n  }\n}\n",
        "public class A {\n  private static final Pattern WORD = Pattern.compile(\"^[a-z]+$\");\n  int count(List<String> lines) {\n    int n = 0;\n    for (String line : lines) {\n      if (WORD.matcher(line).matches()) n++;\n    }\n    return n;\n  }\n}\n",
    ),
    (
        "C092",
        "src/a.kt",
        "fun count(lines: List<String>): Int {\n    var n = 0\n    for (line in lines) {\n        val re = Regex(\"^[a-z]+$\")\n        if (re.matches(line)) n++\n    }\n    return n\n}\n",
        "val WORD = Regex(\"^[a-z]+$\")\n\nfun count(lines: List<String>): Int {\n    var n = 0\n    for (line in lines) {\n        if (WORD.matches(line)) n++\n    }\n    return n\n}\n",
    ),
    (
        "C092",
        "src/a.py",
        "def count(lines):\n    n = 0\n    for line in lines:\n        word = re.compile(r'^[a-z]+$')\n        if word.match(line):\n            n += 1\n    return n\n",
        "WORD = re.compile(r'^[a-z]+$')\n\ndef count(lines, patterns):\n    n = 0\n    for line in lines:\n        if WORD.match(line):\n            n += 1\n    for pattern in patterns:\n        n += len(re.compile(pattern).pattern)\n    return n\n",
    ),
    (
        "C092",
        "src/a.go",
        "package a\n\nfunc count(lines []string) int {\n\tn := 0\n\tfor _, line := range lines {\n\t\tre := regexp.MustCompile(\"^[a-z]+$\")\n\t\tif re.MatchString(line) {\n\t\t\tn++\n\t\t}\n\t}\n\treturn n\n}\n",
        "package a\n\nvar word = regexp.MustCompile(\"^[a-z]+$\")\n\nfunc count(lines []string) int {\n\tn := 0\n\tfor _, line := range lines {\n\t\tif word.MatchString(line) {\n\t\t\tn++\n\t\t}\n\t}\n\treturn n\n}\n",
    ),
    (
        "C092",
        "src/a.js",
        "function count(lines) {\n  let n = 0;\n  for (const line of lines) {\n    const re = new RegExp('^[a-z]+$');\n    if (re.test(line)) n++;\n  }\n  return n;\n}\n",
        "const WORD = new RegExp('^[a-z]+$');\n\nfunction count(lines, patterns) {\n  let n = 0;\n  for (const line of lines) {\n    if (WORD.test(line)) n++;\n  }\n  for (const pattern of patterns) {\n    n += new RegExp(pattern).source.length;\n  }\n  return n;\n}\n",
    ),
    (
        "C092",
        "src/a.rs",
        "fn count(lines: &[String]) -> usize {\n    let mut n = 0;\n    for line in lines {\n        let re = Regex::new(\"^[a-z]+$\").unwrap();\n        if re.is_match(line) {\n            n += 1;\n        }\n    }\n    n\n}\n",
        "fn count(lines: &[String], patterns: &[String]) -> usize {\n    let re = Regex::new(\"^[a-z]+$\").unwrap();\n    let mut n = 0;\n    for line in lines {\n        if re.is_match(line) {\n            n += 1;\n        }\n    }\n    for pattern in patterns {\n        n += Regex::new(pattern).map_or(0, |r| r.as_str().len());\n    }\n    n\n}\n",
    ),
    // ----- C093: slow list operation in a loop -----
    (
        "C093",
        "src/A.cs",
        "public class A {\n  public int Count(IEnumerable<int> all, IEnumerable<int> wanted) {\n    var known = wanted.ToList();\n    var n = 0;\n    foreach (var x in all) {\n      if (known.Contains(x)) n++;\n    }\n    return n;\n  }\n}\n",
        "public class A {\n  public int Count(IEnumerable<int> all, IEnumerable<int> wanted) {\n    var known = new HashSet<int>(wanted);\n    var n = 0;\n    foreach (var x in all) {\n      if (known.Contains(x)) n++;\n      if (name.Contains(\"x\")) n++;\n    }\n    return n;\n  }\n}\n",
    ),
    (
        "C093",
        "src/Q.cs",
        "public class Q {\n  public void Drain(List<int> queue) {\n    while (queue.Count > 0) {\n      Use(queue[0]);\n      queue.RemoveAt(0);\n    }\n  }\n}\n",
        "public class Q {\n  public void Drain(Queue<int> queue) {\n    while (queue.Count > 0) {\n      Use(queue.Dequeue());\n    }\n  }\n}\n",
    ),
    (
        "C093",
        "src/Dict.cs",
        "public class D {\n  public int Sum(Dictionary<string, int> map) {\n    var n = 0;\n    foreach (var key in map.Keys) {\n      n += map[key];\n    }\n    return n;\n  }\n}\n",
        "public class D {\n  public int Sum(Dictionary<string, int> map) {\n    var n = 0;\n    foreach (var pair in map) {\n      n += pair.Value;\n    }\n    foreach (var key in map.Keys) {\n      n += key.Length;\n    }\n    return n;\n  }\n}\n",
    ),
    (
        "C093",
        "src/A.java",
        "public class A {\n  int count(List<Integer> all, Collection<Integer> wanted) {\n    List<Integer> known = new ArrayList<>(wanted);\n    int n = 0;\n    for (Integer x : all) {\n      if (known.contains(x)) n++;\n    }\n    return n;\n  }\n}\n",
        "public class A {\n  int count(List<Integer> all, Collection<Integer> wanted) {\n    Set<Integer> known = new HashSet<>(wanted);\n    int n = 0;\n    for (Integer x : all) {\n      if (known.contains(x)) n++;\n    }\n    return n;\n  }\n}\n",
    ),
    (
        "C093",
        "src/a.kt",
        "fun sum(map: Map<String, Int>): Int {\n    var n = 0\n    for (key in map.keys) {\n        n += map[key] ?: 0\n    }\n    return n\n}\n",
        "fun sum(map: Map<String, Int>): Int {\n    var n = 0\n    for ((key, value) in map) {\n        n += value + key.length\n    }\n    return n\n}\n",
    ),
    (
        "C093",
        "src/a.js",
        "function count(rows, wanted) {\n  const known = wanted.map((w) => w.id);\n  let n = 0;\n  for (const row of rows) {\n    if (known.includes(row.id)) n++;\n  }\n  return n;\n}\n",
        "function count(rows, wanted, queue) {\n  const known = new Set(wanted.map((w) => w.id));\n  const flags = ['a', 'b'];\n  let n = 0;\n  for (const row of rows) {\n    if (known.has(row.id)) n++;\n    if (flags.includes(row.kind)) n++;\n  }\n  while (queue.length > 0) {\n    use(queue.shift());\n  }\n  return n;\n}\n",
    ),
    (
        "C093",
        "src/a.py",
        "def count(rows, wanted):\n    known = [w.id for w in wanted]\n    n = 0\n    for row in rows:\n        if row.id in known:\n            n += 1\n    return n\n",
        "def count(rows, wanted):\n    known = {w.id for w in wanted}\n    n = 0\n    for row in rows:\n        if row.id in known:\n            n += 1\n        if row.kind in ('a', 'b'):\n            n += 1\n    return n\n",
    ),
    // ----- C098: loop that sleeps until a value changes -----
    (
        "C098",
        "src/A.cs",
        "public class A {\n  public void Wait() {\n    while (!_done) {\n      Thread.Sleep(100);\n    }\n  }\n}\n",
        "public class A {\n  public void Wait() {\n    _signal.Wait();\n    while (!_done) {\n      Step();\n      Check();\n      Thread.Sleep(100);\n      Log();\n    }\n    while (count < 3) {\n      Thread.Sleep(100);\n    }\n  }\n}\n",
    ),
    (
        "C098",
        "src/A.java",
        "public class A {\n  void await() throws InterruptedException {\n    while (!done) {\n      Thread.sleep(100);\n    }\n  }\n}\n",
        "public class A {\n  void await() throws InterruptedException {\n    latch.await();\n    while (running) {\n      Thread.sleep(100);\n    }\n  }\n}\n",
    ),
    ("C098", "src/a.kt", "fun await() {\n    while (!done) {\n        Thread.sleep(100)\n    }\n}\n", "fun await() {\n    latch.await()\n    while (pending > 0) {\n        Thread.sleep(100)\n    }\n}\n"),
    ("C098", "src/a.py", "def wait(job):\n    while not job.done:\n        time.sleep(1)\n", "def wait(job):\n    job.event.wait()\n    while job.left > 0:\n        time.sleep(1)\n"),
    (
        "C098",
        "src/a.go",
        "package a\n\nfunc wait(j *Job) {\n\tfor !j.done {\n\t\ttime.Sleep(time.Second)\n\t}\n}\n",
        "package a\n\nfunc wait(j *Job) {\n\t<-j.finished\n\tfor i := 0; i < 3; i++ {\n\t\ttime.Sleep(time.Second)\n\t}\n}\n",
    ),
    (
        "C098",
        "src/a.js",
        "async function wait(job) {\n  while (!job.done) {\n    await sleep(100);\n  }\n}\n",
        "async function wait(job) {\n  await job.finished;\n  while (job.left > 0) {\n    await sleep(100);\n  }\n}\n",
    ),
    (
        "C098",
        "src/a.rs",
        "fn wait(job: &Job) {\n    while !job.is_done() {\n        thread::sleep(DELAY);\n    }\n}\n",
        "fn wait(job: &Job) {\n    job.finished.recv().ok();\n    while job.left() > 0 {\n        thread::sleep(DELAY);\n    }\n}\n",
    ),
    (
        "C098",
        "src/a.php",
        "<?php\nfunction wait_for($job) {\n    while (!$job->done) {\n        sleep(1);\n    }\n}\n",
        "<?php\nfunction wait_for($job) {\n    while ($job->left > 0) {\n        sleep(1);\n    }\n}\n",
    ),
    ("C098", "src/a.c", "void wait_done(void) {\n    while (!done) {\n        usleep(1000);\n    }\n}\n", "void wait_done(void) {\n    while (left > 0) {\n        usleep(1000);\n    }\n}\n"),
    ("C098", "src/a.cpp", "void wait_done() {\n    while (!done_) {\n        std::this_thread::sleep_for(delay);\n    }\n}\n", "void wait_done() {\n    std::unique_lock<std::mutex> lk(mu_);\n    cv_.wait(lk, [this] { return done_; });\n}\n"),
];

#[test]
fn resources_are_released() {
    run(RESOURCES);
}

#[test]
fn memory_is_used_safely() {
    run(MEMORY);
}

#[test]
fn locks_are_used_safely() {
    run(LOCKS);
}

#[test]
fn async_code_does_not_block_or_drop_results() {
    run(ASYNC);
}

#[test]
fn loops_do_not_repeat_expensive_work() {
    run(LOOPS);
}

/// Every rule has at least one case for every language it says it runs on.
#[test]
fn every_rule_is_tested_in_each_of_its_languages() {
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    for (rule, file, text, _) in [RESOURCES, MEMORY, LOCKS, ASYNC, LOOPS].concat() {
        seen.insert((rule, lang_of(file, text)));
    }
    let mine: Vec<_> = crate::rules_extra::rules().iter().filter(|d| crate::rules_extra::area_of(d.id) == Some("resources")).collect();
    assert_eq!(mine.len(), 28);
    for def in &mine {
        for lang in def.langs {
            assert!(seen.contains(&(def.id, *lang)), "{} has no test for {lang}", def.id);
        }
    }
    let known: HashSet<&str> = mine.iter().map(|d| d.id).collect();
    for (rule, lang) in &seen {
        assert!(known.contains(rule), "{rule} ({lang}) is tested but not defined");
    }
}

#[test]
fn the_opt_in_rule_is_off_by_default() {
    let code = "async function send(users) {\n  for (const user of users) {\n    await mail.send(user);\n  }\n}\n";
    assert!(!ids("src/server/a.js", code).contains(&"C099"));
    assert!(all_on("src/server/a.js", code).contains(&"C099"));
}

#[test]
fn details_name_the_two_locks() {
    let code = "public class A {\n  public void One() {\n    lock (_a) {\n      lock (_b) {\n        n++;\n      }\n    }\n  }\n  public void Two() {\n    lock (_b) {\n      lock (_a) {\n        n--;\n      }\n    }\n  }\n}\n";
    let r = super::analyze_texts(&[("src/A.cs", code)]);
    let f = r.findings.iter().find(|f| f.rule == "B061").expect("B061");
    let detail = f.detail.as_deref().unwrap_or("");
    assert!(detail.contains("_a") && detail.contains("_b"), "{detail}");
}

/// Half-written code, odd characters, unbalanced braces: nothing to say, and above all no panic.
#[test]
fn odd_input_does_not_panic() {
    let pieces = [
        "}}}}\n",
        "{{{{\n",
        "lock (\n",
        "using (var x = new FileStream(\n",
        "free(\n",
        "free(p);\nfree(p)",
        "void f() { char *p = malloc(4); free(p); p[0] = 1; }\n",
        "public async Task Ação(Usuário usuário) {\n  var arquivo = new FileStream(caminho, FileMode.Open);\n  lock (_trava) { _número++; }\n  foreach (var ç in itens) { texto += ç; await Enviar(ç); }\n",
        "async def função(ação):\n\tf = open(ação)\n    with self.trava:\n\t\tself.número += 1\n  for é in ação:\n        await enviar(é)\n",
        "func (s *Store) Açaí() {\n\ts.mu.Lock()\n\tdefer func() {\n\ts.mu.Unlock()\n",
        "fn f() { let a = self.a.lock().unwrap(); let b = self.b.lock().unwrap();\n",
        "while (!\n  Thread.Sleep(\n",
        "for (;;) { x = new Regex(\n",
        "\u{feff}\u{0}\u{1}\t\r\n日本語 { 한국어 ( العربية [ 🙂 } ) ]\n",
        "int *f(void) { int x; return &",
        "@GuardedBy(\"\")\nprivate int x;\n@GuardedBy(\nint y GUARDED_BY();\n// guarded by\n",
        "p = realloc(p, ; char buf[; char big[99999999999999999999999]; alloca(\n",
        "synchronized (\"\") { synchronized ( { wait(); Thread.sleep(\n",
    ];
    let files = ["a.cs", "a.java", "a.kt", "a.py", "a.go", "a.c", "a.cpp", "a.m", "a.php", "a.js", "a.ts", "a.rb", "a.rs", "a.swift", "a.scala"];
    for file in files {
        for piece in pieces {
            let _ = all_on(file, piece);
            let _ = all_on(file, &piece.repeat(3));
        }
        let all: String = pieces.concat();
        let _ = all_on(file, &all);
        // every prefix that ends at a character boundary, of one text that has a bit of everything
        let text = "public class A {\n  async Task Ação() {\n    var f = new FileStream(p, FileMode.Open);\n    lock (_a) { lock (_b) { _n++; Thread.Sleep(1); } }\n    foreach (var x in xs) { s += x; await _db.Users.FindAsync(x); }\n    free(p); free(p); return &x;\n  }\n}\n";
        for (at, _) in text.char_indices().step_by(7) {
            let _ = all_on(file, &text[..at]);
        }
    }
}

/// Code that looks like a problem and is not: each of these came out of a scan of real code.
#[test]
fn code_that_only_looks_wrong_is_left_alone() {
    let cases: &[(&str, &str, &str)] = &[
        // a rate limiter and an event are waited for, not locked
        (
            "B060",
            "src/Http.cs",
            "public class Http {\n  private readonly Throttle _throttle = new Throttle();\n  private readonly ManualResetEventSlim _gate = new ManualResetEventSlim();\n  public async Task<int> Get(string url, CancellationToken ct) {\n    await _throttle.WaitAsync(url, ct);\n    _gate.Wait();\n    var res = await _client.GetAsync(url, ct);\n    return (int)res.StatusCode;\n  }\n}\n",
        ),
        // nothing between the two can throw
        ("B060", "src/A.java", "public class A {\n  void add(Node[] qs, Node w) {\n    lock.lock();\n    if (qs != null && qs.length > 0 && qs[0] == w)\n      qs[0] = null;\n    lock.unlock();\n  }\n}\n"),
        // a batch per turn is the cure, and three tries are not a list of items
        (
            "C091",
            "src/Store.cs",
            "public class Store {\n  public async Task Load(List<string> ids, CancellationToken ct) {\n    for (var i = 0; i < ids.Count; i += 500) {\n      var chunk = ids.Skip(i).Take(500).ToList();\n      foreach (var d in await _db.Reports.Find(F.In(\"_id\", chunk)).ToListAsync(ct)) Keep(d);\n    }\n    for (var i = 0; i < 3; i++) {\n      try {\n        using var res = await _client.GetAsync(url, ct);\n        return;\n      } catch (HttpRequestException) { }\n    }\n    foreach (var row in rows) {\n      row.Repos = usedBy.Select(r => r.Repo).ToList();\n      row.Path = row.Paths.FirstOrDefault();\n    }\n  }\n}\n",
        ),
        // a list kept small on purpose, a linked list, a list that is new on every turn
        (
            "C093",
            "src/Index.cs",
            "public class Index {\n  public List<string> Deps(IEnumerable<string> all) {\n    var deps = new List<string>();\n    foreach (var dep in all) {\n      if (!deps.Contains(dep) && deps.Count < 200) deps.Add(dep);\n    }\n    return deps;\n  }\n}\n",
        ),
        (
            "C093",
            "src/Events.java",
            "public class Events {\n  private final List<Event> queue = new LinkedList<>();\n  void run() throws InterruptedException {\n    while (true) {\n      Event event = queue.remove(0);\n      handle(event);\n    }\n  }\n}\n",
        ),
        (
            "C093",
            "src/a.py",
            "def safe(args, mods):\n    chars = []\n    chars.append('./-')\n    chars = ''.join(chars)\n    for arg in args:\n        for ch in arg:\n            if ch not in chars:\n                return False\n    for mod in mods:\n        sys.path.insert(0, mod)\n        load(mod)\n        del sys.path[0]\n    data = []\n    for i in range(4):\n        data.insert(0, i)\n    return True\n",
        ),
        // the loop is there, without braces; and a wait with a time limit is a pause
        (
            "B092",
            "src/Q.java",
            "public class Q {\n  public Object take() throws InterruptedException {\n    lock.lock();\n    try {\n      while (count == 0)\n        notEmpty.await();\n      return dequeue();\n    } finally {\n      lock.unlock();\n    }\n  }\n  public synchronized void pause() throws InterruptedException {\n    if (!ready) {\n      wait(1000);\n    }\n  }\n}\n",
        ),
        ("B092", "src/a.py", "class Future:\n    def result(self, timeout=None):\n        with self._condition:\n            if self._state == FINISHED:\n                return self._result\n            self._condition.wait(timeout)\n            return self._result\n"),
        // a private helper runs with the lock of its caller; an iterator takes the lock of its collection
        (
            "B063",
            "src/Out.java",
            "public class Out {\n  private long written;\n  public synchronized void put(int v) {\n    written = 0;\n    writeByte(v);\n  }\n  private void writeByte(int v) {\n    out.write(v);\n    written += 1;\n  }\n  void reset() {\n    written = 0;\n  }\n}\n",
        ),
        (
            "B063",
            "src/Deque.java",
            "public class Deque {\n  final ReentrantLock lock = new ReentrantLock();\n  private class Itr {\n    Node lastRet;\n    Node next;\n    public Object next() {\n      lastRet = next;\n      final ReentrantLock lock = Deque.this.lock;\n      lock.lock();\n      try {\n        next = succ(next);\n      } finally {\n        lock.unlock();\n      }\n      return lastRet;\n    }\n    public void skip() {\n      next = null;\n    }\n  }\n}\n",
        ),
        (
            "B063",
            "src/a.py",
            "class Popen:\n    if windows:\n        def terminate(self):\n            self.returncode = 1\n    else:\n        def wait(self):\n            with self._waitpid_lock:\n                self.returncode = 0\n\nclass Policy:\n    def init(self):\n        with events._lock:\n            self._watcher = make()\n\n    def set(self, watcher):\n        self._watcher = watcher\n",
        ),
        // a method of the same object opened it again
        ("B054", "src/a.py", "class Handler:\n    def emit(self, msg):\n        try:\n            self.socket.send(msg)\n        except OSError:\n            self.socket.close()\n            self._connect(self.address)\n            self.socket.send(msg)\n"),
        (
            "B054",
            "src/Conn.java",
            "public class Conn {\n  private Socket socket;\n  void retry(byte[] msg) throws IOException {\n    socket.close();\n    reconnect();\n    socket.getOutputStream().write(msg);\n    out.close();\n    openAgain();\n    out.write(msg);\n  }\n}\n",
        ),
        // a retry written with `goto` tests the condition again
        (
            "B092",
            "src/writer.cpp",
            "int Writer::begin() {\n    pthread_mutex_lock(lock);\nretry:\n    if (status == WAITING) {\n        pthread_cond_wait(cond, lock);\n        if (status != READY)\n            goto retry;\n    }\n    pthread_mutex_unlock(lock);\n    return 0;\n}\n",
        ),
        // a local lock that a callback on the same line shares with other threads
        ("B091", "src/A.java", "public class A {\n  void add(ExecutorService pool) {\n    Object lock = new Object();\n    pool.submit(() -> { synchronized (lock) { n++; } });\n    synchronized (lock) {\n      n++;\n    }\n  }\n}\n"),
        // handed to a thread, waited on, or a copy of a field
        ("B091", "src/a.py", "def run(items):\n    lock = threading.Lock()\n    threads = [threading.Thread(target=work, args=(lock, i)) for i in items]\n    with lock:\n        total.clear()\n    return threads\n"),
        ("B091", "src/A.cs", "public class A {\n  public void Pause() {\n    var gate = new object();\n    lock (gate) {\n      Monitor.Wait(gate, 100);\n    }\n  }\n}\n"),
        ("B091", "src/A.cs", "public class A {\n  public void Add() {\n    var gate = _gate;\n    lock (gate) {\n      n++;\n    }\n  }\n}\n"),
        ("B091", "src/A.cs", "public class A {\n  public void Add(List<int> items) {\n    var gate = new object();\n    var tasks = items.Select(i => Task.Run(() => { lock (gate) { n += i; } })).ToArray();\n    Task.WaitAll(tasks);\n  }\n}\n"),
        // a size in capitals is a constant of the build
        ("B056", "src/p256.c", "static void mul(P256_POINT *r, const BN_ULONG p_scalar[P256_LIMBS], const BN_ULONG p_x[P256_LIMBS]) {\n    BN_ULONG tmp[P256_LIMBS];\n    use(tmp, p_scalar, p_x, r);\n}\n"),
        // a queue drained with `shift()` is how JavaScript does it
        ("C093", "src/pool.js", "function drain(queue, done) {\n  while (queue.length > 0) {\n    const task = queue.shift();\n    done(task);\n  }\n  for (const box of boxes) {\n    const ids = read(box);\n    if (!ids.includes(box.id)) ids.unshift(box.id);\n  }\n}\n"),
    ];
    let mut wrong = Vec::new();
    for (rule, file, code) in cases {
        if all_on(file, code).contains(rule) {
            wrong.push(format!("{rule} should not trigger on {file}:\n{code}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One finding per loop is enough to send somebody there.
#[test]
fn a_loop_is_reported_once() {
    let cs = "public class A {\n  public async Task<string> Run(List<Order> orders) {\n    string text = \"\";\n    foreach (var order in orders) {\n      text += order.Id;\n      text += \",\";\n      order.User = await _db.Users.FindAsync(order.UserId);\n      order.Shop = await _db.Shops.FindAsync(order.ShopId);\n    }\n    return text;\n  }\n}\n";
    let found = all_on("src/A.cs", cs);
    for rule in ["C090", "C091", "C099"] {
        assert_eq!(found.iter().filter(|r| **r == rule).count(), 1, "{rule}: {found:?}");
    }
}

/// Rules of other areas read some of the same lines: what they report is left to them, so no line gets
/// the same finding twice.
#[test]
fn what_another_rule_reports_is_left_to_it() {
    let cases: &[(&str, &str, &str)] = &[
        // B065: a lock on a new object, on a literal, on a boxed value
        ("B091", "src/A.cs", "public class A {\n  public void Add() {\n    lock (new object()) {\n      n++;\n    }\n  }\n}\n"),
        ("B091", "src/A.cs", "public class A {\n  public void Add() {\n    lock (\"cache\") {\n      n++;\n    }\n  }\n}\n"),
        ("B091", "src/A.java", "public class A {\n  void add() {\n    synchronized (\"cache\") {\n      n++;\n    }\n  }\n}\n"),
        ("B091", "src/A.java", "public class A {\n  void add() {\n    synchronized (Integer.valueOf(1)) {\n      n++;\n    }\n  }\n}\n"),
        ("B091", "src/a.kt", "class A {\n    fun add() {\n        synchronized(Any()) {\n            n++\n        }\n    }\n}\n"),
        ("B091", "src/a.py", "class A:\n    def add(self):\n        with threading.Lock():\n            self.n += 1\n"),
        // C070: a lock on `this` or on a type
        ("B091", "src/A.cs", "public class A {\n  public void Add() {\n    lock (this) {\n      n++;\n    }\n  }\n}\n"),
        ("B091", "src/A.cs", "public class A {\n  public void Add() {\n    lock (typeof(A)) {\n      n++;\n    }\n  }\n}\n"),
        // B066: a wait that is the first thing under an `if`
        ("B092", "src/A.java", "public class A {\n  synchronized Object take() throws InterruptedException {\n    if (queue.isEmpty()) wait();\n    return queue.remove();\n  }\n}\n"),
        ("B092", "src/A.java", "public class A {\n  synchronized Object take() throws InterruptedException {\n    if (queue.isEmpty()) {\n      wait();\n    }\n    return queue.remove();\n  }\n}\n"),
    ];
    let wrong: Vec<String> = cases.iter().filter(|(rule, file, text)| all_on(file, text).contains(rule)).map(|(rule, file, text)| format!("{rule} should not trigger on {file}:\n{text}")).collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // a wait with no test at all is still found
    let bare = "public class A {\n  synchronized Object take() throws InterruptedException {\n    wait();\n    return queue.remove();\n  }\n}\n";
    assert!(all_on("src/A.java", bare).contains(&"B092"));
}

/// A lock taken again is one finding on its line, however many locks of the same name are around it.
#[test]
fn a_lock_taken_again_is_reported_once_per_line() {
    let cfg: ProjectConfig = toml::from_str("").expect("valid molosk.toml");
    let profile = Profile::build(&cfg, &Overrides::default()).expect("valid profile");
    let lines = |file: &str, text: &str| -> Vec<(&'static str, u32)> {
        analyze_with(&[(file, text)], &profile).findings.iter().filter(|f| matches!(f.rule, "C097" | "B090")).map(|f| (f.rule, f.line)).collect()
    };
    let cs = "public class A {\n  public void Add() {\n    lock (_sync) {\n      lock (_sync) {\n        lock (_sync) {\n          n++;\n        }\n      }\n    }\n  }\n}\n";
    assert_eq!(lines("src/A.cs", cs), vec![("C097", 4), ("C097", 5)]);
    let go = "package a\n\nfunc (s *Store) Add() {\n\ts.mu.Lock()\n\ts.mu.Lock()\n\ts.mu.Lock()\n\ts.n++\n\ts.mu.Unlock()\n\ts.mu.Unlock()\n\ts.mu.Unlock()\n}\n";
    let found = lines("src/a.go", go);
    let distinct: HashSet<u32> = found.iter().map(|(_, line)| *line).collect();
    assert!(!found.is_empty() && found.len() == distinct.len() && found.iter().all(|(rule, _)| *rule == "B090"), "{found:?}");
}
