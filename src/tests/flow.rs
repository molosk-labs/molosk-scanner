//! Request data followed through the variables of a function, to the places the rules watch.

use crate::engine::analyze_texts;

/// The findings of one file: (rule, line).
fn found(file: &str, text: &str) -> Vec<(&'static str, u32)> {
    analyze_texts(&[(file, text)]).findings.iter().map(|f| (f.rule, f.line)).collect()
}

fn has(file: &str, text: &str, rule: &str, line: u32) -> bool {
    found(file, text).contains(&(rule, line))
}

fn none(file: &str, text: &str, rule: &str) -> bool {
    !found(file, text).iter().any(|(r, _)| *r == rule)
}

#[test]
fn a_variable_carries_request_data_to_the_place_it_is_used() {
    // JavaScript: an Express handler
    let js = "app.get('/go', (req, res) => {\n  const target = req.query.next;\n  log(target);\n  res.redirect(target);\n});\n";
    assert!(has("src/a.js", js, "V015", 4), "{:?}", found("src/a.js", js));
    let r = analyze_texts(&[("src/a.js", js)]);
    let f = r.findings.iter().find(|f| f.rule == "V015").expect("the redirect");
    assert_eq!(f.detail.as_deref(), Some("target holds request data read on line 2"));

    // through another variable and a destructuring
    let js = "router.post('/x', async (req, res) => {\n  const { url, name } = req.body;\n  const address = url.trim();\n  const page = await fetch(address);\n  res.json(await page.json());\n});\n";
    assert!(has("src/a.js", js, "V014", 4), "{:?}", found("src/a.js", js));

    // Python: Flask
    let py = "@app.route('/go')\ndef go():\n    target = request.args.get('next')\n    return redirect(target)\n";
    assert!(has("app/a.py", py, "V015", 4), "{:?}", found("app/a.py", py));

    // PHP: the script itself
    let php = "<?php\n$page = $_GET['page'];\n$xml = simplexml_load_file('u.xml');\n$r = $xml->xpath(\"//u[@n='\" . $page . \"']\");\n";
    assert!(has("src/a.php", php, "V012", 4), "{:?}", found("src/a.php", php));

    // Java: a servlet
    let java = "public class A extends HttpServlet {\n  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {\n    String next = request.getParameter(\"next\");\n    response.sendRedirect(next);\n  }\n}\n";
    assert!(has("src/A.java", java, "V015", 4), "{:?}", found("src/A.java", java));

    // Go
    let go = "func handler(w http.ResponseWriter, r *http.Request) {\n\ttarget := r.URL.Query().Get(\"next\")\n\thttp.Redirect(w, r, target, http.StatusFound)\n}\n";
    assert!(has("pkg/a.go", go, "V015", 3), "{:?}", found("pkg/a.go", go));
}

#[test]
fn a_check_or_a_conversion_ends_the_trail() {
    let wrap = |body: &str| format!("app.get('/go', (req, res) => {{\n{body}\n}});\n");
    // converted to a number, escaped, assigned again
    assert!(none("src/a.js", &wrap("  const n = parseInt(req.query.n, 10);\n  res.redirect(n);"), "V015"));
    assert!(none("src/a.js", &wrap("  const t = encodeURIComponent(req.query.t);\n  res.redirect(t);"), "V015"));
    assert!(none("src/a.js", &wrap("  let t = req.query.t;\n  t = '/home';\n  res.redirect(t);"), "V015"));
    // checked against a list, by an expression, by a function
    assert!(none("src/a.js", &wrap("  const t = req.query.t;\n  if (!ALLOWED.includes(t)) return res.sendStatus(400);\n  res.redirect(t);"), "V015"));
    assert!(none("src/a.js", &wrap("  const t = req.query.t;\n  if (!/^\\/[a-z]+$/.test(t)) return res.sendStatus(400);\n  res.redirect(t);"), "V015"));
    assert!(none("src/a.js", &wrap("  const t = req.query.t;\n  validateTarget(t);\n  res.redirect(t);"), "V015"));
    // what a call gives back is not the request data
    assert!(none("src/a.js", &wrap("  const user = await findUser(req.query.id);\n  res.redirect(user.home);"), "V015"));
    // a field with the same name, a key, another variable
    assert!(none("src/a.js", &wrap("  const next = req.query.next;\n  res.redirect(config.next);"), "V015"));
    assert!(none("src/a.js", &wrap("  const next = req.query.next;\n  res.redirect(nextPage);"), "V015"));
    // before it is read from the request, the name holds something else
    assert!(none("src/a.js", &wrap("  let t = '/home';\n  res.redirect(t);\n  t = req.query.t;"), "V015"));
    // another function of the file does not see the variable
    let two = "app.get('/a', (req, res) => {\n  const t = req.query.t;\n  res.json({ t });\n});\napp.get('/b', (req, res) => {\n  const t = '/home';\n  res.redirect(t);\n});\n";
    assert!(none("src/a.js", two, "V015"), "{:?}", found("src/a.js", two));
    // and the line that already reads the request is reported once
    let direct = wrap("  const t = req.query.t;\n  res.redirect(req.query.t);");
    assert_eq!(found("src/a.js", &direct).iter().filter(|(r, _)| *r == "V015").count(), 1);
}

#[test]
fn parameters_filled_by_the_framework() {
    // ASP.NET: the attribute of the method, or of the parameter
    let cs = "public class GoController : Controller {\n    [HttpGet(\"go\")]\n    public IActionResult Go(string next, int page, CancellationToken ct) {\n        return Redirect(next);\n    }\n}\n";
    assert!(has("src/GoController.cs", cs, "V015", 4), "{:?}", found("src/GoController.cs", cs));
    let r = analyze_texts(&[("src/GoController.cs", cs)]);
    assert_eq!(r.findings.iter().find(|f| f.rule == "V015").and_then(|f| f.detail.clone()).as_deref(), Some("next is filled by the framework with request data"));
    // a number cannot carry an address
    let cs = "public class GoController : Controller {\n    [HttpGet(\"go\")]\n    public IActionResult Go(int next) {\n        return Redirect(next);\n    }\n}\n";
    assert!(none("src/GoController.cs", cs, "V015"));
    // not a handler: nothing is assumed about the parameter
    let cs = "public class Links {\n    public IActionResult Go(string next) {\n        return Redirect(next);\n    }\n}\n";
    assert!(none("src/Links.cs", cs, "V015"));

    // Spring
    let java = "@RestController\npublic class Go {\n  @GetMapping(\"/go\")\n  public void leave(@RequestParam String next, HttpServletResponse response) throws IOException {\n    response.sendRedirect(next);\n  }\n}\n";
    assert!(has("src/Go.java", java, "V015", 5), "{:?}", found("src/Go.java", java));

    // FastAPI: the path and the query string
    let py = "@app.get(\"/go\")\ndef go(next: str, page: int = 1):\n    return RedirectResponse(next)\n";
    assert!(has("app/a.py", py, "V015", 3), "{:?}", found("app/a.py", py));
    // a test with a patch is not a handler
    let py = "@mock.patch('app.views.fetch')\ndef test_go(fetch):\n    return redirect(fetch)\n";
    assert!(none("app/a.py", py, "V015"));
}

#[test]
fn one_call_away_in_the_same_file() {
    let js = "function leave(res, where) {\n  res.redirect(where);\n}\n\napp.get('/go', (req, res) => {\n  const next = req.query.next;\n  leave(res, next);\n});\n";
    assert!(has("src/a.js", js, "V015", 2), "{:?}", found("src/a.js", js));
    let r = analyze_texts(&[("src/a.js", js)]);
    assert_eq!(r.findings.iter().find(|f| f.rule == "V015").and_then(|f| f.detail.clone()).as_deref(), Some("where receives request data in the call on line 7"));
    // called with the request data itself
    let js = "function leave(res, where) {\n  res.redirect(where);\n}\napp.get('/go', (req, res) => leave(res, req.query.next));\n";
    assert!(has("src/a.js", js, "V015", 2), "{:?}", found("src/a.js", js));
    // called with something else: the function is not reported
    let js = "function leave(res, where) {\n  res.redirect(where);\n}\napp.get('/go', (req, res) => {\n  const id = req.query.id;\n  leave(res, '/home');\n});\n";
    assert!(none("src/a.js", js, "V015"), "{:?}", found("src/a.js", js));
    // the other argument
    let js = "function leave(res, where, why) {\n  res.redirect(where);\n}\napp.get('/go', (req, res) => {\n  const why = req.query.why;\n  leave(res, '/home', why);\n});\n";
    assert!(none("src/a.js", js, "V015"), "{:?}", found("src/a.js", js));
    // Python: a method, called through self
    let py = "class Views:\n    def leave(self, where):\n        return redirect(where)\n\n    def go(self):\n        target = request.args.get('next')\n        return self.leave(target)\n";
    assert!(has("app/a.py", py, "V015", 3), "{:?}", found("app/a.py", py));
}
