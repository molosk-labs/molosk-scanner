//! Tests for the security rules of the scanner.

use super::{check, ids};

/// (rule, file, code that must trigger it, similar code that must not).
type Case = (&'static str, &'static str, &'static str, &'static str);

fn run(cases: &[Case]) {
    for (rule, file, positive, negative) in cases {
        check(rule, file, positive, negative);
    }
}

const NOSQL_LDAP_AND_XPATH_INJECTION: &[Case] = &[
    ("V010", "src/a.js", "const u = await User.findOne(req.body);", "const u = await User.findOne({ _id: id });"),
    ("V010", "src/a.ts", "const n = await this.users.countDocuments(req.query);", "const n = await this.users.countDocuments({ active: true });"),
    ("V010", "src/a.js", r#"db.users.find({ $where: "this.name == '" + req.query.name + "'" });"#, r#"db.users.find({ $where: "this.age > 18" });"#),
    ("V010", "src/A.java", r#"Document q = Document.parse(request.getParameter("q"));"#, "Document q = Document.parse(json);"),
    ("V010", "src/A.cs", r#"var d = BsonDocument.Parse(Request.Query["q"]);"#, "var d = BsonDocument.Parse(text);"),
    ("V010", "app/a.py", "doc = db.users.find_one(request.json)", r#"doc = db.users.find_one({"name": name})"#),
    ("V010", "src/a.php", "$c = (new MongoDB\\Client)->app->users;\n$r = $c->findOne($_POST);", "$c = (new MongoDB\\Client)->app->users;\n$r = $c->findOne(['name' => $name]);"),
    ("V010", "src/a.php", "// MongoDB\n$r = $c->find(['user' => $_GET['user']]);", "// MongoDB\n$r = $c->find(['user' => (string) $name]);"),
    ("V011", "src/A.java", r#"String f = "(uid=" + request.getParameter("user") + ")";"#, r#"String f = "(uid=" + LdapEncoder.filterEncode(request.getParameter("user")) + ")";"#),
    ("V011", "app/a.py", r#"flt = f"(&(objectClass=person)(uid={request.args['u']}))""#, r#"flt = f"(uid={escape_filter_chars(request.args['u'])})""#),
    ("V011", "src/a.php", r#"$f = "(uid=" . $_GET['u'] . ")";"#, r#"$f = "(uid=" . ldap_escape($_GET['u'], '', LDAP_ESCAPE_FILTER) . ")";"#),
    ("V011", "src/A.cs", r#"searcher.Filter = "(sAMAccountName=" + Request.Query["u"] + ")";"#, r#"searcher.Filter = "(sAMAccountName=" + safeName + ")";"#),
    ("V012", "app/a.py", r#"nodes = tree.xpath("//user[name='" + request.args["n"] + "']")"#, r#"nodes = tree.xpath("//user[name=$n]", n=request.args["n"])"#),
    ("V012", "src/A.cs", r#"var n = doc.SelectSingleNode("//user[@id='" + Request.Query["id"] + "']");"#, r#"var n = doc.SelectSingleNode("//user[@id='1']");"#),
    ("V012", "src/A.java", r#"Object l = xpath.evaluate("//u[@n='" + request.getParameter("n") + "']", doc, XPathConstants.NODESET);"#, r#"Object l = xpath.evaluate("//u[@n=$n]", doc, XPathConstants.NODESET);"#),
    ("V012", "src/a.js", r#"const r = xpath.select("//u[@n='" + req.query.n + "']", doc);"#, r#"const r = xpath.select("//u", doc);"#),
    ("V012", "src/a.php", r#"$r = $xml->xpath("//u[@n='" . $_GET['n'] . "']");"#, r#"$r = $xml->xpath("//u");"#),
    ("V012", "src/a.php", "$xp = new DOMXPath($doc);\n$r = $xp->query(\"//u[@n='\" . $_GET['n'] . \"']\");", "$xp = new DOMXPath($doc);\n$r = $xp->query(\"//u\");"),
    ("V012", "pkg/a.go", r#"nodes := xmlquery.Find(doc, "//u[@n='"+r.URL.Query().Get("n")+"']")"#, r#"nodes := xmlquery.Find(doc, "//u")"#),
    ("H051", "src/A.java", r#"String f = "(uid=" + user + ")";"#, r#"String f = "(uid=" + LdapEncoder.filterEncode(user) + ")";"#),
    ("H051", "app/a.py", r#"flt = f"(&(objectClass=user)(cn={name}))""#, r#"flt = "(cn=admin)""#),
    ("H051", "src/A.cs", r#"var f = $"(sAMAccountName={user})";"#, r#"var f = "(sAMAccountName={0})";"#),
    ("H052", "src/A.java", r#"String e = "//user[@name='" + name + "']";"#, r#"String e = "//user[@name='admin']";"#),
    ("H052", "src/a.js", "const e = `//user[@id='${id}']`;", "const e = `input[name=\"${field}\"]`;"),
    ("H052", "app/a.py", r#"expr = f"/users/user[@id='{uid}']""#, r#"el = driver.find_element(By.XPATH, f"//div[@id='{uid}']")"#),
];

#[test]
fn nosql_ldap_and_xpath_injection() {
    run(NOSQL_LDAP_AND_XPATH_INJECTION);
    // with request data on the line the vulnerability is reported, not the hotspot as well
    let got = ids("src/A.java", r#"String f = "(uid=" + request.getParameter("user") + ")";"#);
    assert!(got.contains(&"V011") && !got.contains(&"H051"), "{got:?}");
    let got = ids("src/a.js", r#"const r = xpath.select("//u[@n='" + req.query.n + "']", doc);"#);
    assert!(got.contains(&"V012") && !got.contains(&"H052"), "{got:?}");

}

const REQUEST_DATA_IN_THE_OUTPUT: &[Case] = &[
    ("V013", "src/a.js", r#"res.send("<div>" + req.query.name + "</div>");"#, r#"res.send("<div>" + escapeHtml(req.query.name) + "</div>");"#),
    ("V013", "src/a.js", "const html = `<p>${req.query.name}</p>`;", "const html = `<p>${name}</p>`;"),
    ("V013", "app/a.py", r#"html = "<p>Hello " + request.args.get("name") + "</p>""#, r#"html = "<p>Hello " + escape(request.args.get("name")) + "</p>""#),
    ("V013", "src/a.php", r#"echo "<h1>" . $_GET['t'] . "</h1>";"#, r#"echo "<h1>" . htmlspecialchars($_GET['t']) . "</h1>";"#),
    ("V013", "src/A.java", r#"String xml = "<user><name>" + request.getParameter("name") + "</name></user>";"#, r#"String xml = "<user><name>" + StringEscapeUtils.escapeXml11(request.getParameter("name")) + "</name></user>";"#),
    ("V013", "src/a.js", "res.send(req.query.msg);", "res.send(message);"),
    ("V013", "app/a.py", r#"return HttpResponse(request.GET["msg"])"#, r#"return HttpResponse(escape(request.GET["msg"]))"#),
    ("V013", "src/A.java", r#"response.getWriter().println(request.getParameter("q"));"#, r#"response.getWriter().println(Encode.forHtml(request.getParameter("q")));"#),
    ("V013", "src/A.cs", r#"Response.Write(Request.QueryString["q"]);"#, r#"Response.Write(HttpUtility.HtmlEncode(Request.QueryString["q"]));"#),
    ("V013", "src/a.php", "echo $_GET['q'];", "echo htmlspecialchars($_GET['q']);"),
    ("V013", "pkg/a.go", r#"fmt.Fprintf(w, r.URL.Query().Get("q"))"#, r#"fmt.Fprintf(w, "%s", html.EscapeString(r.URL.Query().Get("q")))"#),
    ("V013", "web/a.jsp", r#"<p><%= request.getParameter("q") %></p>"#, r#"<p><c:out value="${param.q}"/></p>"#),
    ("H022", "src/a.js", r#"console.log("login " + req.body.user);"#, r#"console.log("login", JSON.stringify(req.body.user));"#),
    ("H022", "src/A.java", r#"log.info("q=" + request.getParameter("q"));"#, r#"log.info("q={}", q);"#),
    ("H022", "src/A.cs", r#"_logger.LogInformation("User " + Request.Query["u"]);"#, r#"_logger.LogInformation("User {User}", user);"#),
    ("H022", "app/a.py", r#"logging.info("user %s", request.args.get("u"))"#, r#"logging.info("user %s", user_id)"#),
    ("H022", "pkg/a.go", r#"log.Printf("q=%s", r.URL.Query().Get("q"))"#, r#"log.Printf("q=%s", strings.ReplaceAll(r.URL.Query().Get("q"), "\n", ""))"#),
    ("H022", "app/a.rb", "Rails.logger.info \"q=#{params[:q]}\"", "Rails.logger.info \"search done\""),
    ("H022", "src/a.php", r#"error_log("bad value " . $_GET['q']);"#, r#"error_log("bad value " . json_encode($_GET['q']));"#),
    ("H023", "src/a.js", r#"res.setHeader("X-User", req.query.user);"#, r#"res.setHeader("X-User", "anonymous");"#),
    ("H023", "src/A.java", r#"response.addHeader("X-Q", request.getParameter("q"));"#, r#"response.addHeader("X-Q", "1");"#),
    ("H023", "app/a.py", r#"resp.headers["X-Q"] = request.args.get("q")"#, r#"resp.headers["X-Q"] = "1""#),
    ("H023", "pkg/a.go", r#"w.Header().Set("X-Q", r.URL.Query().Get("q"))"#, r#"w.Header().Set("X-Q", "1")"#),
    ("H023", "src/A.cs", r#"Response.Headers.Add("X-Q", Request.Query["q"]);"#, r#"Response.Headers.Add("X-Q", "1");"#),
    ("H023", "src/a.php", r#"header("X-Q: " . $_GET['q']);"#, r#"header("X-Q: fixed");"#),
    ("H030", "src/a.js", "res.status(500).send(err.stack);", r#"res.status(500).json({ error: "Internal error" });"#),
    ("H030", "src/a.js", "res.status(500).json(err);", "res.status(500).json(result);"),
    ("H030", "app/a.py", "from flask import jsonify\n\ndef h():\n    return jsonify(error=str(e)), 500", "from flask import jsonify\n\ndef h():\n    return jsonify(error=\"internal error\"), 500"),
    ("H030", "src/A.java", "e.printStackTrace(response.getWriter());", "log.error(\"failed\", e);"),
    ("H030", "src/A.cs", "return StatusCode(500, ex.ToString());", r#"return StatusCode(500, "Internal error");"#),
    ("H030", "src/a.php", "echo $e->getMessage();", r#"echo "Something went wrong";"#),
    ("H030", "src/a.php", "ini_set('display_errors', 1);", "ini_set('display_errors', 0);"),
    ("H030", "pkg/a.go", "http.Error(w, string(debug.Stack()), 500)", r#"http.Error(w, "internal error", 500)"#),
    ("H030", "app/a.rb", r#"render plain: e.backtrace.join("\n"), status: 500"#, r#"render plain: "internal error", status: 500"#),
];

#[test]
fn request_data_in_the_output() {
    run(REQUEST_DATA_IN_THE_OUTPUT);
}

const ADDRESSES_AND_CODE_CHOSEN_BY_THE_CLIENT: &[Case] = &[
    ("V014", "src/a.js", "const r = await fetch(req.query.url);", r#"const r = await fetch(API_URL + "/items");"#),
    ("V014", "src/a.ts", "const r = await axios.get(req.body.url);", "const r = await axios.get(this.baseUrl);"),
    ("V014", "src/a.js", r#"request({ url: req.query.u, method: "GET" }, cb);"#, r#"request({ url: SERVICE_URL, method: "GET" }, cb);"#),
    ("V014", "app/a.py", r#"r = requests.get(request.args.get("url"))"#, "r = requests.get(settings.API_URL)"),
    ("V014", "src/A.java", r#"InputStream in = new URL(request.getParameter("u")).openStream();"#, "InputStream in = new URL(config.getUrl()).openStream();"),
    ("V014", "src/A.kt", r#"val body = URL(request.getParameter("u")).readText()"#, "val body = URL(config.url).readText()"),
    ("V014", "src/A.cs", r#"var s = await client.GetStringAsync(Request.Query["u"]);"#, "var s = await client.GetStringAsync(_options.Url);"),
    ("V014", "pkg/a.go", r#"resp, err := http.Get(r.URL.Query().Get("u"))"#, "resp, err := http.Get(cfg.URL)"),
    ("V014", "src/a.php", "$ch = curl_init($_GET['u']);", "$ch = curl_init($config['url']);"),
    ("V014", "src/a.php", "$client = new GuzzleHttp\\Client();\n$res = $client->get($_GET['u']);", "$client = new GuzzleHttp\\Client();\n$res = $client->get($url);"),
    ("V014", "app/a.rb", "body = Net::HTTP.get(URI(params[:url]))", "body = Net::HTTP.get(URI(SERVICE_URL))"),
    ("V015", "src/a.js", "res.redirect(req.query.next);", r#"res.redirect("/home");"#),
    ("V015", "app/a.py", r#"return redirect(request.args.get("next"))"#, r#"return redirect(url_for("home"))"#),
    ("V015", "src/A.java", r#"response.sendRedirect(request.getParameter("u"));"#, r#"response.sendRedirect("/home");"#),
    ("V015", "src/A.java", r#"return "redirect:" + request.getParameter("u");"#, r#"return "redirect:/home";"#),
    ("V015", "src/A.cs", r#"return Redirect(Request.Query["returnUrl"]);"#, r#"return LocalRedirect(Request.Query["returnUrl"]);"#),
    ("V015", "pkg/a.go", r#"http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)"#, r#"http.Redirect(w, r, "/home", http.StatusFound)"#),
    ("V015", "app/a.rb", "redirect_to params[:next]", "redirect_to root_path"),
    ("V015", "src/a.php", r#"header("Location: " . $_GET['u']);"#, r#"header("Location: /home");"#),
    ("V016", "src/a.js", "const v = eval(req.query.expr);", "const v = JSON.parse(req.query.expr);"),
    ("V016", "src/a.js", "const m = require(req.params.module);", r#"const m = require("./modules/report");"#),
    ("V016", "src/a.js", "vm.runInNewContext(req.body.code, sandbox);", "vm.runInNewContext(SCRIPT, { input: req.body.value });"),
    ("V016", "app/a.py", r#"value = eval(request.args.get("e"))"#, r#"value = ast.literal_eval(request.args.get("e"))"#),
    ("V016", "app/a.py", r#"mod = importlib.import_module(request.args["m"])"#, r#"mod = importlib.import_module("plugins." + name)"#),
    ("V016", "src/a.php", "eval($_POST['code']);", "$v = intval($_POST['code']);"),
    ("V016", "src/a.php", "include $_GET['page'] . '.php';", "include 'pages/home.php';"),
    ("V016", "src/a.php", "$_GET['f']($arg);", "call_user_func('trim', $_GET['f']);"),
    ("V016", "app/a.rb", "klass = params[:type].constantize", "klass = ALLOWED.fetch(type)"),
    ("V016", "app/a.rb", "record.send(params[:method])", "record.public_send(:save)"),
    ("V016", "src/A.java", r#"Class<?> c = Class.forName(request.getParameter("type"));"#, r#"Class<?> c = Class.forName("com.acme.Report");"#),
    ("V016", "src/A.java", r#"Object v = engine.eval(request.getParameter("script"));"#, "Object v = engine.eval(script);"),
    ("V016", "src/A.cs", r#"var t = Type.GetType(Request.Query["type"]);"#, r#"var o = Activator.CreateInstance(typeof(Report), Request.Query["name"]);"#),
    ("V016", "pkg/a.go", r#"p, err := plugin.Open(r.URL.Query().Get("p"))"#, r#"p, err := plugin.Open("plugins/report.so")"#),
    ("V017", "app/a.py", r#"return render_template_string(request.args.get("t"))"#, r#"return render_template_string(TEMPLATE, name=request.args.get("n"))"#),
    ("V017", "app/a.py", r#"t = Template(request.form["body"])"#, "t = Template(BODY)"),
    ("V017", "src/a.js", "const html = ejs.render(req.body.template, data);", "const html = ejs.render(template, { name: req.body.name });"),
    ("V017", "src/A.java", r#"Velocity.evaluate(ctx, out, "t", request.getParameter("tpl"));"#, r#"Velocity.evaluate(ctx, out, "t", TEMPLATE);"#),
    ("V017", "src/a.php", "$t = $twig->createTemplate($_POST['tpl']);", "$t = $twig->createTemplate($stored);"),
    ("V017", "src/a.php", "$smarty->display('string:' . $_POST['tpl']);", "$smarty->display('page.tpl');"),
    ("V017", "app/a.rb", "html = ERB.new(params[:tpl]).result(binding)", r#"html = ERB.new(File.read("t.erb")).result(binding)"#),
    ("V017", "pkg/a.go", "import \"html/template\"\n\nfunc h() {\n\tt, err := template.New(\"x\").Parse(r.FormValue(\"tpl\"))\n}", "import \"html/template\"\n\nfunc h() {\n\tt, err := template.New(\"x\").Parse(pageTemplate)\n}"),
    ("V017", "src/A.cs", r#"var html = Engine.Razor.RunCompile(Request.Form["tpl"], "key", null, model);"#, r#"var html = Engine.Razor.RunCompile(template, "key", null, new { Name = Request.Form["n"] });"#),
    ("H049", "src/a.js", "const re = new RegExp(req.query.q);", "const re = new RegExp(escapeRegExp(req.query.q));"),
    ("H049", "app/a.py", r#"m = re.search(request.args["q"], text)"#, r#"m = re.search(re.escape(request.args["q"]), text)"#),
    ("H049", "src/A.java", r#"Pattern p = Pattern.compile(request.getParameter("q"));"#, r#"boolean ok = encoder.matches(request.getParameter("password"), hash);"#),
    ("H049", "src/A.cs", r#"var re = new Regex(Request.Query["q"]);"#, r#"var re = new Regex(Regex.Escape(Request.Query["q"]));"#),
    ("H049", "src/a.php", "preg_match($_GET['re'], $text);", "preg_match('/' . preg_quote($_GET['re'], '/') . '/', $text);"),
    ("H049", "app/a.rb", "re = Regexp.new(params[:q])", "re = Regexp.new(Regexp.escape(params[:q]))"),
];

#[test]
fn addresses_and_code_chosen_by_the_client() {
    run(ADDRESSES_AND_CODE_CHOSEN_BY_THE_CLIENT);
}

const TOKENS_COOKIES_AND_ACCESS: &[Case] = &[
    ("V020", "src/a.js", "const jwt = require(\"jsonwebtoken\");\njwt.verify(token, key, { algorithms: [\"none\"] });", "const jwt = require(\"jsonwebtoken\");\njwt.verify(token, key, { algorithms: [\"RS256\"] });"),
    ("V020", "app/a.py", "import jwt\npayload = jwt.decode(token, key, algorithms=[\"none\"])", "import jwt\npayload = jwt.decode(token, key, algorithms=[\"HS256\"])"),
    ("V020", "app/a.py", "import jwt\ndata = jwt.decode(token, verify=False)", "import jwt\ndata = jwt.decode(token, key, algorithms=[\"HS256\"])"),
    ("V020", "app/a.py", r#"data = jwt.decode(token, key, options={"verify_signature": False})"#, r#"data = jwt.decode(token, key, options={"verify_signature": True})"#),
    ("V020", "src/A.java", "Claims c = Jwts.parser().setSigningKey(key).parseClaimsJwt(token).getBody();", "Claims c = Jwts.parser().setSigningKey(key).parseClaimsJws(token).getBody();"),
    ("V020", "src/A.cs", "var p = new TokenValidationParameters { RequireSignedTokens = false };", "var p = new TokenValidationParameters { RequireSignedTokens = true };"),
    ("V020", "src/A.cs", "p.SignatureValidator = (token, parameters) => new JwtSecurityToken(token);", "p.IssuerSigningKey = key;"),
    ("V020", "pkg/a.go", "token, err := jwt.Parse(s, func(t *jwt.Token) (interface{}, error) { return jwt.UnsafeAllowNoneSignatureType, nil })", "token, err := jwt.Parse(s, keyFunc)"),
    ("V020", "app/a.rb", "payload = JWT.decode(token, nil, false)", r#"payload = JWT.decode(token, key, true, { algorithm: "HS256" })"#),
    ("V020", "src/a.js", "const payload = jwt.decode(token, secret, true);", "const payload = jwt.decode(token, secret);"),
    ("H028", "src/A.cs", "ValidateIssuer = false,", "ValidateIssuer = true,"),
    ("H028", "src/A.cs", "options.RequireHttpsMetadata = false;", "options.RequireHttpsMetadata = true;"),
    ("H028", "src/a.js", "const p = jwt.verify(t, key, { ignoreExpiration: true });", "const p = jwt.verify(t, key, { ignoreExpiration: false });"),
    ("H028", "src/a.js", "const p = jwt.decode(token);", "jwt.verify(token, key);\nconst p = jwt.decode(token);"),
    ("H028", "app/a.py", r#"data = jwt.decode(t, key, algorithms=["HS256"], options={"verify_exp": False})"#, r#"data = jwt.decode(t, key, algorithms=["HS256"], options={"verify_exp": True})"#),
    ("H028", "pkg/a.go", "token, _, err := parser.ParseUnverified(tokenString, claims)", "token, err := parser.ParseWithClaims(tokenString, claims, keyFunc)"),
    ("H028", "src/A.java", "import com.auth0.jwt.JWT;\nclass A { String s(String t) { return JWT.decode(t).getSubject(); } }", "import com.auth0.jwt.JWT;\nclass A { String s(String t) { verifier.verify(t); return JWT.decode(t).getSubject(); } }"),
    ("H028", "appsettings.json", r#"  "ValidateLifetime": false,"#, r#"  "ValidateLifetime": true,"#),
    ("H024", "app/a.py", "@csrf_exempt\ndef hook(request):\n    pass", "@csrf_protect\ndef hook(request):\n    pass"),
    ("H024", "src/A.java", "http.csrf().disable();", "http.csrf().csrfTokenRepository(repo);"),
    ("H024", "src/A.java", "http.csrf(csrf -> csrf.disable());", "http.csrf(Customizer.withDefaults());"),
    ("H024", "src/A.java", "http.csrf(AbstractHttpConfigurer::disable);", "http.cors(AbstractHttpConfigurer::disable);"),
    ("H024", "src/A.kt", "http { csrf { disable() } }", "http { cors { disable() } }"),
    ("H024", "app/a.rb", "skip_before_action :verify_authenticity_token", "protect_from_forgery with: :exception"),
    ("H024", "src/a.php", "'csrf_protection' => false,", "'csrf_protection' => true,"),
    ("H024", "src/a.php", "class VerifyCsrfToken extends Middleware {\n    protected $except = ['*'];\n}", "class VerifyCsrfToken extends Middleware {\n    protected $except = ['webhooks/stripe'];\n}"),
    ("H024", "src/A.cs", "[IgnoreAntiforgeryToken]", "[ValidateAntiForgeryToken]"),
    ("H024", "src/a.ts", "provideHttpClient(withNoXsrfProtection())", "provideHttpClient(withXsrfConfiguration({}))"),
    ("H024", "config/framework.yml", "framework:\n    csrf_protection: false", "framework:\n    csrf_protection: true"),
    ("H025", "src/a.js", r#"res.setHeader("Access-Control-Allow-Origin", "*");"#, r#"res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");"#),
    ("H025", "nginx.conf", "add_header Access-Control-Allow-Origin *;", "add_header Access-Control-Allow-Origin https://app.example.com;"),
    ("H025", "src/a.php", r#"header("Access-Control-Allow-Origin: *");"#, r#"header("Access-Control-Allow-Origin: https://app.example.com");"#),
    ("H025", "src/a.js", r#"res.setHeader("Access-Control-Allow-Origin", req.headers.origin);"#, r#"res.setHeader("Access-Control-Allow-Origin", allowed);"#),
    ("H025", "src/a.js", "app.use(cors());", "app.use(cors({ origin: allowed }));"),
    ("H025", "src/a.js", "app.use(cors({ origin: true }));", "app.use(cors({ origin: [\"https://app.example.com\"] }));"),
    ("H025", "app/a.py", "CORS(app)", r#"CORS(app, origins=["https://app.example.com"])"#),
    ("H025", "app/a.py", r#"app.add_middleware(CORSMiddleware, allow_origins=["*"])"#, r#"app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"])"#),
    ("H025", "src/A.cs", "policy.AllowAnyOrigin().AllowAnyHeader();", r#"policy.WithOrigins("https://app.example.com").AllowAnyHeader();"#),
    ("H025", "src/A.java", r#"@CrossOrigin(origins = "*")"#, r#"@CrossOrigin(origins = "https://app.example.com")"#),
    ("H025", "src/A.java", "@CrossOrigin\npublic class A {}", "@RestController\npublic class A {}"),
    ("H025", "pkg/a.go", "AllowAllOrigins: true,", r#"AllowOrigins: []string{"https://app.example.com"},"#),
    ("H025", "src/a.php", "'allowed_origins' => ['*'],", "'allowed_origins' => ['https://app.example.com'],"),
    ("H025", "app/a.rb", "origins '*'", "origins 'app.example.com'"),
    ("H025", "application.properties", "app.cors.allowed-origins=*", "app.cors.allowed-origins=https://app.example.com"),
    ("H026", "src/a.js", r#"res.cookie("sid", id, { httpOnly: false });"#, r#"res.cookie("sid", id, { httpOnly: true, secure: true });"#),
    ("H026", "src/a.js", "app.use(session({ cookie: { secure: false } }));", "app.use(session({ cookie: { secure: true } }));"),
    ("H026", "app/settings.py", "SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True"),
    ("H026", "src/A.java", "cookie.setSecure(false);", "cookie.setSecure(true);"),
    ("H026", "src/A.java", "Cookie c = new Cookie(\"sid\", id);\nresponse.addCookie(c);", "Cookie c = new Cookie(\"sid\", id);\nc.setSecure(true);\nresponse.addCookie(c);"),
    ("H026", "src/A.cs", "options.Cookie.SecurePolicy = CookieSecurePolicy.None;", "options.Cookie.SecurePolicy = CookieSecurePolicy.Always;"),
    ("H026", "src/A.cs", "var o = new CookieOptions { Secure = false };", "var o = new CookieOptions { Secure = true };"),
    ("H026", "pkg/a.go", "c := http.Cookie{Name: \"sid\", Value: v, Secure: false}", "c := http.Cookie{Name: \"sid\", Value: v, Secure: true, HttpOnly: true}"),
    ("H026", "app/a.py", "resp.set_cookie(\"sid\", sid)", "resp.set_cookie(\"sid\", sid, secure=True, httponly=True)"),
    ("H026", "src/a.php", "ini_set('session.cookie_httponly', 0);", "ini_set('session.cookie_httponly', 1);"),
    ("H026", "src/a.php", "setcookie('sid', $id, ['httponly' => false]);", "setcookie('sid', $id, ['httponly' => true, 'secure' => true]);"),
    ("H026", "web.config", r#"<httpCookies httpOnlyCookies="false" />"#, r#"<httpCookies httpOnlyCookies="true" requireSSL="true" />"#),
    ("H027", "src/A.java", "http.authorizeRequests().anyRequest().permitAll();", "http.authorizeRequests().anyRequest().authenticated();"),
    ("H027", "src/A.java", "http.authorizeHttpRequests(a -> a.requestMatchers(\"/**\").permitAll());", "http.authorizeHttpRequests(a -> a.requestMatchers(\"/public/**\").permitAll());"),
    ("H027", "src/A.cs", "[AllowAnonymous]\n[HttpPost(\"import\")]\npublic IActionResult Import() { return Ok(); }", "[AllowAnonymous]\n[HttpPost(\"login\")]\npublic IActionResult Login() { return Ok(); }"),
    ("H027", "src/A.cs", "[HttpDelete(\"{id}\")]\n[AllowAnonymous]\npublic IActionResult Remove(int id) { return Ok(); }", "[HttpDelete(\"{id}\")]\n[Authorize]\npublic IActionResult Remove(int id) { return Ok(); }"),
    ("H027", "app/a.py", "permission_classes = [AllowAny]", "permission_classes = [IsAuthenticated]"),
    ("H027", "app/a.rb", "skip_before_action :authenticate_user!", "skip_before_action :authenticate_user!, only: [:index]"),
    ("H027", "src/a.php", "Route::post('/import', $h)->withoutMiddleware('auth');", "Route::post('/import', $h)->middleware('auth');"),
    ("H039", "src/a.js", "const user = await User.create(req.body);", "const user = await User.create({ name: req.body.name });"),
    ("H039", "src/a.js", "await User.findByIdAndUpdate(id, req.body);", "await User.findByIdAndUpdate(id, { name: req.body.name });"),
    ("H039", "src/a.js", "Object.assign(user, req.body);", "const sig = crypto.createHmac(\"sha256\", key).update(req.body).digest(\"hex\");"),
    ("H039", "app/a.py", "user = User(**request.json)", "user = User(name=data[\"name\"])"),
    ("H039", "app/a.rb", "user = User.create(params[:user])", "user = User.create(user_params)"),
    ("H039", "app/a.rb", "attrs = params.permit!", "attrs = params.require(:user).permit(:name)"),
    ("H039", "src/a.php", "$user = User::create($request->all());", "$user = User::create($request->validated());"),
    ("H021", "src/a.js", "const u = await User.findOne({ email: req.body.email });", "const u = await User.findOne({ email: String(req.body.email) });"),
    ("H021", "src/a.js", "const u = await User.findOne({ email: req.body.email, active: true });", "const u = await User.findOne({ where: { email: req.body.email } });"),
    ("H021", "app/a.py", r#"doc = db.users.find_one({"email": request.json["email"]})"#, r#"doc = db.users.find_one({"email": str(email)})"#),
];

#[test]
fn tokens_cookies_and_access() {
    run(TOKENS_COOKIES_AND_ACCESS);
}

const SECRETS_AND_WHAT_IS_WRITTEN_OUT: &[Case] = &[
    ("V021", "app/a.py", r#"DB = "postgres://admin:S3cretPass99@db.internal:5432/app""#, r#"DB = "postgres://user:password@localhost:5432/app""#),
    ("V021", "src/a.js", r#"const url = "mongodb://svc:Xk29dkPq@mongo.internal:27017/app";"#, "const url = `mongodb://${user}:${pass}@${host}:27017/app`;"),
    ("V021", "config/app.yml", "url: amqp://worker:Qm9xLz77@rabbit.internal:5672", "url: amqp://guest:guest@rabbit:5672"),
    ("V021", "config/app.yml", "url: redis://:Qm9xLz77Pq@cache.internal:6379", "url: redis://:${REDIS_PASSWORD}@cache.internal:6379"),
    ("V021", "src/A.cs", r#"var cs = "Server=db.internal;Database=app;User Id=sa;Password=Sup3rS3cret!;";"#, r#"var cs = "Server=db.internal;Database=app;User Id=sa;Password=" + pwd + ";";"#),
    ("V021", "appsettings.json", r#""Default": "Host=db.internal;Username=app;Password=Zx81kLmn""#, r#""Default": "Host=localhost;Username=postgres;Password=postgres""#),
    ("V021", "src/A.java", r#"String u = "jdbc:mysql://db.internal:3306/app?user=root&password=Zx81kLmn";"#, r#"String u = "jdbc:mysql://db.internal:3306/app?user=" + user + "&password=" + pass;"#),
    ("V026", ".env", "DB_PASSWORD=Sup3rS3cretValue", "DB_PASSWORD=changeme"),
    ("V026", ".env", "export STRIPE_SECRET_KEY=\"k_8f7d6s5a4f3g2h1j\"", "PASSWORD_MIN_LENGTH=12"),
    ("V026", "application.properties", "spring.datasource.password=Pr0dPassw0rd!", "spring.datasource.password=${DB_PASSWORD}"),
    ("V026", "application.properties", "api.secret=9f8e7d6c5b4a3928", "password.reset.subject=Reset your password"),
    ("V026", "appsettings.json", r#"  "ClientSecret": "9f8e7d6c5b4a39281706","#, r#"  "TokenEndpoint": "https://login.example.com/token","#),
    ("V026", "appsettings.json", r#"  "Password": "Pr0dPassw0rd!","#, r#"  "Password": "","#),
    ("V026", "web.config", r#"<add key="ApiSecret" value="abcd1234efgh5678" />"#, r#"<add key="ApiSecretName" value="payments-api" />"#),
    ("V026", "settings.xml", "<password>Zx81kLmnPq</password>", "<password>${env.REPO_PASSWORD}</password>"),
    ("H029", "src/a.js", r#"console.log("pwd", password);"#, r#"console.log("password updated");"#),
    ("H029", "src/a.ts", "this.logger.debug(`sent`, user.accessToken);", "this.logger.debug(`sent`, user.id);"),
    ("H029", "app/a.py", r#"print("pw: " + password)"#, r#"print("pw length", len(password))"#),
    ("H029", "src/A.java", r#"log.debug("pw=" + password);"#, r#"log.debug("pw hash=" + passwordHash);"#),
    ("H029", "src/A.cs", r#"_logger.LogInformation("pw {P}", request.Password);"#, r#"_logger.LogInformation("user {U}", request.UserName);"#),
    ("H029", "pkg/a.go", r#"log.Printf("key %s", apiKey)"#, r#"log.Printf("key id %s", apiKeyID)"#),
    ("H029", "src/a.php", "error_log($password);", "error_log($username);"),
    ("H029", "app/a.rb", "puts password", "puts username"),
    ("H029", "src/a.c", r#"printf("%s\n", password);"#, r#"printf("%s\n", username);"#),
    ("H029", "deploy/run.sh", r#"echo "Password: $DB_PASSWORD""#, r#"echo "$DB_PASSWORD" | docker login -u ci --password-stdin registry.local"#),
    ("H029", "deploy/run.ps1", r#"Write-Host "Token: $env:API_TOKEN""#, r#"Write-Host "Deploying to $env:TARGET""#),
    ("H035", "src/a.js", r#"localStorage.setItem("access_token", token);"#, r#"localStorage.setItem("theme", theme);"#),
    ("H035", "src/a.js", r#"document.cookie = "token=" + t;"#, r#"document.cookie = "lang=" + lang;"#),
    ("H035", "src/A.java", "SharedPreferences prefs = ctx.getSharedPreferences(\"p\", 0);\nprefs.edit().putString(\"auth_token\", token).apply();", "SharedPreferences prefs = ctx.getSharedPreferences(\"p\", 0);\nprefs.edit().putString(\"theme\", theme).apply();"),
    ("H035", "src/A.swift", r#"UserDefaults.standard.set(token, forKey: "authToken")"#, r#"UserDefaults.standard.set(true, forKey: "hasSeenIntro")"#),
    ("H035", "src/a.m", "#import <Foundation/Foundation.h>\n[[NSUserDefaults standardUserDefaults] setObject:token forKey:@\"authToken\"];", "#import <Foundation/Foundation.h>\n[[NSUserDefaults standardUserDefaults] setObject:name forKey:@\"displayName\"];"),
    ("H035", "lib/a.dart", "final prefs = await SharedPreferences.getInstance();\nprefs.setString('auth_token', token);", "final prefs = await SharedPreferences.getInstance();\nprefs.setString('theme', theme);"),
    ("H035", "src/A.cs", r#"Preferences.Set("auth_token", token);"#, r#"Preferences.Set("theme", theme);"#),
    ("H053", "src/a.js", r#"const url = base + "/login?user=" + u + "&password=" + password;"#, r#"const url = base + "/login?next=" + next;"#),
    ("H053", "app/a.py", r#"url = f"{base}/data?api_key={key}""#, r#"url = f"{base}/data?page={page}""#),
    ("H053", "src/a.php", r#"$url = $base . "/data?apikey=$key";"#, r#"$url = $base . "/data?page=$page";"#),
    ("H045", "src/a.js", r#"const host = "192.168.1.20";"#, r#"const host = "127.0.0.1";"#),
    ("H045", "app/a.py", r#"API = "http://10.1.2.3:8080/api""#, r#"VERSION = "1.2.3.4""#),
    ("H045", "src/A.cs", r#"var dns = "200.150.10.7";"#, r#"[assembly: AssemblyVersion("10.20.30.40")]"#),
];

#[test]
fn secrets_and_what_is_written_out() {
    run(SECRETS_AND_WHAT_IS_WRITTEN_OUT);
}

const CRYPTOGRAPHY_AND_TRANSPORT: &[Case] = &[
    ("V024", "src/A.cs", "handler.SslProtocols = SslProtocols.Tls11;", "handler.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;"),
    ("V024", "pkg/a.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}", "cfg := &tls.Config{MinVersion: tls.VersionTLS12}"),
    ("V024", "app/a.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)"),
    ("V024", "src/a.js", r#"https.createServer({ minVersion: "TLSv1" }, app);"#, r#"https.createServer({ minVersion: "TLSv1.2" }, app);"#),
    ("V024", "src/A.java", r#"SSLContext ctx = SSLContext.getInstance("TLSv1");"#, r#"SSLContext ctx = SSLContext.getInstance("TLSv1.2");"#),
    ("V024", "src/A.java", "SSLSocket s = (SSLSocket) f.createSocket();\ns.setEnabledProtocols(new String[] {\"TLSv1\", \"TLSv1.1\"});", "SSLSocket s = (SSLSocket) f.createSocket();\ns.setEnabledProtocols(new String[] {\"TLSv1.2\", \"TLSv1.3\"});"),
    ("V024", "src/A.kt", "val spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_0).build()", "val spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2).build()"),
    ("V024", "src/a.c", "SSL_CTX *ctx = SSL_CTX_new(TLSv1_method());", "SSL_CTX *ctx = SSL_CTX_new(TLS_method());"),
    ("V024", "src/a.php", "curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);", "curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);"),
    ("V024", "app/a.rb", "ctx.ssl_version = :TLSv1", "ctx.ssl_version = :TLSv1_2"),
    ("V024", "deploy/run.sh", "curl --tlsv1.0 https://api.internal/health", "curl --tlsv1.2 https://api.internal/health"),
    ("V024", "nginx.conf", "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "    ssl_protocols TLSv1.2 TLSv1.3;"),
    ("V025", "src/a.js", r#"crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });"#, r#"crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });"#),
    ("V025", "app/a.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=1024)", "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)"),
    ("V025", "app/a.py", "key = RSA.generate(1024)", "key = RSA.generate(2048)"),
    ("V025", "src/A.java", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(1024);", "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(2048);"),
    ("V025", "src/A.cs", "var rsa = new RSACryptoServiceProvider(1024);", "var rsa = new RSACryptoServiceProvider(2048);"),
    ("V025", "src/A.cs", "using var rsa = RSA.Create();\nrsa.KeySize = 1024;", "using var aes = Aes.Create();\naes.KeySize = 256;"),
    ("V025", "pkg/a.go", "key, err := rsa.GenerateKey(rand.Reader, 1024)", "key, err := rsa.GenerateKey(rand.Reader, 2048)"),
    ("V025", "src/a.php", "$k = openssl_pkey_new(['private_key_bits' => 1024]);", "$k = openssl_pkey_new(['private_key_bits' => 2048]);"),
    ("V025", "app/a.rb", "key = OpenSSL::PKey::RSA.new(1024)", "key = OpenSSL::PKey::RSA.new(2048)"),
    ("V025", "src/a.c", "RSA_generate_key_ex(rsa, 1024, e, NULL);", "RSA_generate_key_ex(rsa, 2048, e, NULL);"),
    ("V025", "deploy/run.sh", "openssl genrsa -out key.pem 1024", "openssl genrsa -out key.pem 4096"),
    ("H034", "app/a.py", "h = hashlib.sha256(password.encode()).hexdigest()", "h = hashlib.sha256(payload.encode()).hexdigest()"),
    ("H034", "src/a.php", "$h = md5($password);", "$h = password_hash($password, PASSWORD_DEFAULT);"),
    ("H034", "pkg/a.go", "sum := sha256.Sum256([]byte(password))", "sum := sha256.Sum256([]byte(body))"),
    ("H034", "src/A.java", "String h = DigestUtils.sha256Hex(password);", "String h = DigestUtils.sha256Hex(fileContent);"),
    ("H034", "app/a.rb", "h = Digest::SHA256.hexdigest(password)", "h = Digest::SHA256.hexdigest(body)"),
    ("H034", "src/a.js", r#"const h = crypto.createHash("sha256").update(password).digest("hex");"#, r#"const h = crypto.createHash("sha256").update(body).digest("hex");"#),
    ("H034", "src/A.java", "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\nbyte[] h = md.digest(password.getBytes());", "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\nbyte[] h = md.digest(content);"),
    ("H034", "src/A.java", "return NoOpPasswordEncoder.getInstance();", "return new BCryptPasswordEncoder();"),
    ("H034", "src/A.cs", "using var sha = SHA256.Create();\nvar h = sha.ComputeHash(Encoding.UTF8.GetBytes(password));", "using var sha = SHA256.Create();\nvar h = sha.ComputeHash(Encoding.UTF8.GetBytes(body));"),
    ("H034", "app/settings.py", r#"PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]"#, r#"PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]"#),
    ("H034", "src/a.php", "$h = hash('sha256', $password);", "$h = hash('sha256', $body);"),
    ("H034", "src/a.js", "const h = await bcrypt.hash(password, 8);", "const h = await bcrypt.hash(password, 12);"),
    ("H034", "src/a.php", "$h = password_hash($p, PASSWORD_BCRYPT, ['cost' => 8]);", "$item = ['name' => 'Widget', 'cost' => 5];"),
    ("H034", "src/a.js", r#"crypto.pbkdf2Sync(password, salt, 1000, 64, "sha512");"#, r#"crypto.pbkdf2Sync(password, salt, 600000, 64, "sha512");"#),
    ("H034", "app/a.py", r#"dk = hashlib.pbkdf2_hmac("sha256", pw, salt, 10000)"#, r#"dk = hashlib.pbkdf2_hmac("sha256", pw, salt, 600000)"#),
    ("H034", "src/A.cs", "var kdf = new Rfc2898DeriveBytes(pw, salt, 1000);", "var kdf = new Rfc2898DeriveBytes(pw, salt, 600000, HashAlgorithmName.SHA256);"),
    ("H034", "pkg/a.go", "dk := pbkdf2.Key(pw, salt, 4096, 32, sha256.New)", "dk := pbkdf2.Key(pw, salt, 600000, 32, sha256.New)"),
    ("H048", "app/a.py", r#"salt = "abc123""#, "salt = os.urandom(16)"),
    ("H048", "src/A.java", "IvParameterSpec spec = new IvParameterSpec(new byte[16]);", "IvParameterSpec spec = new IvParameterSpec(iv);"),
    ("H048", "src/A.cs", "aes.IV = new byte[16];", "aes.GenerateIV();"),
    ("H048", "src/a.js", r#"const iv = Buffer.from("0123456789abcdef");"#, "const iv = crypto.randomBytes(16);"),
    ("H048", "pkg/a.go", r#"iv := []byte("1234567890123456")"#, "iv := make([]byte, aes.BlockSize)"),
    ("H054", "app/a.py", r#"ftp = ftplib.FTP("files.internal")"#, r#"ftp = ftplib.FTP_TLS("files.internal")"#),
    ("H054", "app/a.py", "s = smtplib.SMTP(\"mail.internal\", 25)\ns.sendmail(a, b, m)", "s = smtplib.SMTP(\"mail.internal\", 587)\ns.starttls()\ns.sendmail(a, b, m)"),
    ("H054", "src/A.java", "FTPClient ftp = new FTPClient();", "FTPSClient ftp = new FTPSClient();"),
    ("H054", "src/A.cs", "client.EnableSsl = false;", "client.EnableSsl = true;"),
    ("H054", "src/a.php", "$c = ftp_connect($host);", "$c = ftp_ssl_connect($host);"),
    ("H054", "app/a.rb", "ftp = Net::FTP.new(host)", "sftp = Net::SFTP.start(host, user)"),
    ("H054", "src/a.js", r#"const Client = require("ftp");"#, r#"const Client = require("ssh2-sftp-client");"#),
    ("H054", "pkg/a.go", r#"import "github.com/jlaffaye/ftp""#, r#"import "github.com/pkg/sftp""#),
    ("H054", "src/A.kt", r#"val url = "ftp://files.internal/report.csv""#, r#"val url = "sftp://files.internal/report.csv""#),
];

#[test]
fn cryptography_and_transport() {
    run(CRYPTOGRAPHY_AND_TRANSPORT);
}

const MEMORY_AND_FILES: &[Case] = &[
    ("V022", "src/a.c", "gets(buf);", "fgets(buf, sizeof buf, stdin);"),
    ("V022", "src/a.c", r#"scanf("%s", name);"#, r#"scanf("%63s", name);"#),
    ("V022", "src/a.cpp", r#"sscanf(line, "%d %s", &n, word);"#, r#"sscanf(line, "%d %31s", &n, word);"#),
    ("V023", "src/a.c", "printf(argv[1]);", r#"printf("%s", argv[1]);"#),
    ("V023", "src/a.c", r#"fprintf(stderr, getenv("MSG"));"#, r#"fprintf(stderr, "%s", getenv("MSG"));"#),
    ("H057", "src/a.c", "printf(msg);", r#"printf("%s", msg);"#),
    ("H057", "src/a.c", "syslog(LOG_ERR, msg);", r#"syslog(LOG_ERR, "%s", msg);"#),
    ("H057", "src/a.c", "snprintf(buf, sizeof(buf), fmt);", "snprintf(buf, sizeof(buf), USAGE_TEXT);"),
    ("H057", "src/a.m", "#import <Foundation/Foundation.h>\nNSLog(message);", "#import <Foundation/Foundation.h>\nNSLog(@\"%@\", message);"),
    ("H032", "src/a.c", "strcpy(dst, src);", r#"strcpy(dst, "fixed");"#),
    ("H032", "src/a.c", r#"sprintf(buf, "%s/%s", dir, name);"#, r#"snprintf(buf, sizeof buf, "%s/%s", dir, name);"#),
    ("H032", "src/a.cpp", "memcpy(dst, src, strlen(src));", "memcpy(dst, src, sizeof dst);"),
    ("H033", "src/a.c", "char *name = mktemp(tpl);", "int fd = mkstemp(tpl);"),
    ("H033", "app/a.py", "path = tempfile.mktemp()", "fd, path = tempfile.mkstemp()"),
    ("H033", "app/a.py", r#"f = open("/tmp/app.log", "w")"#, r#"f = open("/tmp/app.log")"#),
    ("H033", "src/a.js", r#"fs.writeFileSync("/tmp/out.json", data);"#, "fs.writeFileSync(path.join(dir, name), data);"),
    ("H033", "src/A.java", r#"File f = new File("/tmp/data.txt");"#, r#"File f = File.createTempFile("data", ".txt");"#),
    ("H033", "pkg/a.go", r#"f, err := os.Create("/tmp/out")"#, r#"f, err := os.CreateTemp("", "out")"#),
    ("H033", "app/a.rb", r#"File.open("/tmp/out", "w") { |f| f.write(data) }"#, r#"Tempfile.create("out") { |f| f.write(data) }"#),
    ("H033", "src/a.php", r#"$f = fopen("/tmp/out", "w");"#, "$f = tmpfile();"),
    ("H044", "src/a.c", "if (access(path, W_OK) == 0) {\n    f = fopen(path, \"w\");\n}", "fd = open(path, O_WRONLY | O_NOFOLLOW);\nif (fstat(fd, &st) == 0) { use(fd); }"),
    ("H044", "src/a.c", "if (stat(name, &st) == 0) {\n    fd = open(name, O_RDONLY);\n}", "if (stat(name, &st) == 0) {\n    fd = open(other, O_RDONLY);\n}"),
    ("H031", "src/a.js", "file.mv(path.join(dir, file.name));", "file.mv(path.join(dir, id + ext));"),
    ("H031", "src/a.js", "cb(null, file.originalname);", "cb(null, crypto.randomUUID());"),
    ("H031", "app/a.py", "f = request.files[\"f\"]\nf.save(os.path.join(UPLOAD, f.filename))", "f = request.files[\"f\"]\nf.save(os.path.join(UPLOAD, secure_filename(f.filename)))"),
    ("H031", "src/A.java", "Path dest = Paths.get(dir, file.getOriginalFilename());", "Path dest = Paths.get(dir, UUID.randomUUID().toString());"),
    ("H031", "src/A.cs", "public async Task Save(IFormFile file) {\n    var path = Path.Combine(dir, file.FileName);\n}", "public async Task Save(IFormFile file) {\n    var path = Path.Combine(dir, Guid.NewGuid() + Path.GetExtension(file.FileName));\n}"),
    ("H031", "src/a.php", "move_uploaded_file($_FILES['f']['tmp_name'], $dir . $_FILES['f']['name']);", "move_uploaded_file($_FILES['f']['tmp_name'], $dir . $newName);"),
    ("H031", "pkg/a.go", "dst, err := os.Create(filepath.Join(dir, header.Filename))", "dst, err := os.Create(filepath.Join(dir, filepath.Base(header.Filename)))"),
    ("H031", "app/a.rb", r#"File.open(Rails.root.join("uploads", file.original_filename), "wb")"#, r#"File.open(Rails.root.join("uploads", SecureRandom.uuid), "wb")"#),
    ("H050", "src/A.java", "ZipEntry entry = zis.getNextEntry();\nFile out = new File(destDir, entry.getName());", "ZipEntry entry = zis.getNextEntry();\nFile out = new File(destDir, entry.getName());\nif (!out.getCanonicalPath().startsWith(base)) throw new IOException();"),
    ("H050", "src/a.js", "zip.extractAllTo(dest, true);", "zip.getEntries().forEach(check);"),
    ("H050", "app/a.py", "shutil.unpack_archive(path, dest)", "shutil.copytree(path, dest)"),
    ("H050", "src/A.cs", "ZipFile.ExtractToDirectory(zip, dest);", "ZipFile.CreateFromDirectory(src, zip);"),
    ("H050", "pkg/a.go", "import \"archive/zip\"\n\nfunc x() {\n\tp := filepath.Join(dest, f.Name)\n}", "import \"archive/zip\"\n\nfunc x() {\n\tp := filepath.Join(dest, f.Name)\n\tif !strings.HasPrefix(p, dest) { return }\n}"),
    ("H050", "src/a.php", "$zip->extractTo($dest);", "$zip->addFile($path);"),
    ("H050", "app/a.rb", "Zip::File.open(path) { |z| z.each { |e| e.extract(File.join(dest, e.name)) } }", "Zip::File.open(path) { |z| z.each { |e| puts e.size } }"),
];

#[test]
fn memory_and_files() {
    run(MEMORY_AND_FILES);
}

const CONFIGURATION_FILES_AND_MOBILE_APPS: &[Case] = &[
    ("H036", "AndroidManifest.xml", r#"<application android:usesCleartextTraffic="true">"#, r#"<application android:usesCleartextTraffic="false">"#),
    ("H036", "Info.plist", "<key>NSAllowsArbitraryLoads</key>\n<true/>", "<key>NSAllowsArbitraryLoads</key>\n<false/>"),
    ("H037", "AndroidManifest.xml", r#"<application android:debuggable="true">"#, r#"<application android:debuggable="false">"#),
    ("H037", "AndroidManifest.xml", r#"<service android:name=".Sync" android:exported="true" />"#, r#"<service android:name=".Sync" android:exported="true" android:permission="com.acme.SYNC" />"#),
    ("H038", "web.config", r#"<customErrors mode="Off" />"#, r#"<customErrors mode="RemoteOnly" />"#),
    ("H038", "web.config", r#"<pages validateRequest="false" />"#, r#"<pages validateRequest="true" />"#),
    ("H038", ".env", "NODE_TLS_REJECT_UNAUTHORIZED=0", "NODE_TLS_REJECT_UNAUTHORIZED=1"),
    ("H038", ".npmrc", "strict-ssl=false", "strict-ssl=true"),
    ("H038", "application.properties", "management.endpoints.web.exposure.include=*", "management.endpoints.web.exposure.include=health,info"),
    ("H038", "php.ini", "display_errors = On", "display_errors = Off"),
    ("H038", "nginx.conf", "    autoindex on;", "    autoindex off;"),
    ("H038", "redis.conf", "protected-mode no", "protected-mode yes"),
    ("H038", "pg_hba.conf", "host all all 0.0.0.0/0 trust", "host all all 0.0.0.0/0 scram-sha-256"),
    ("H038", "apache.conf", "Options Indexes FollowSymLinks", "Options -Indexes +FollowSymLinks"),
    ("H038", "appsettings.json", r#""Db": "Server=db.internal;Database=app;TrustServerCertificate=True""#, r#""Db": "Server=db.internal;Database=app;Encrypt=True""#),
    ("H038", "config/application.yml", "management:\n  endpoints:\n    web:\n      exposure:\n        include: \"*\"", "management:\n  endpoints:\n    web:\n      exposure:\n        include: health"),
    ("H043", "src/A.java", r#"webView.addJavascriptInterface(new Bridge(), "bridge");"#, "webView.getSettings().setJavaScriptEnabled(false);"),
    ("H043", "src/A.kt", "settings.allowFileAccessFromFileURLs = true", "settings.allowFileAccessFromFileURLs = false"),
    ("H043", "src/main.js", "const w = new BrowserWindow({ webPreferences: { nodeIntegration: true } });", "const w = new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true } });"),
    ("H043", "src/A.swift", r#"webView.configuration.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")"#, r#"webView.configuration.preferences.setValue(true, forKey: "developerExtrasEnabled")"#),
    ("H056", "app/a.py", "env = Environment(loader=loader, autoescape=False)", "env = Environment(loader=loader, autoescape=select_autoescape())"),
    ("H056", "app/a.py", "import jinja2\nenv = jinja2.Environment(loader=jinja2.FileSystemLoader(\"t\"))", "import jinja2\nenv = jinja2.Environment(loader=jinja2.FileSystemLoader(\"t\"), autoescape=True)"),
    ("H056", "src/A.cs", "[ValidateInput(false)]", "[ValidateInput(true)]"),
    ("H056", "web/a.aspx", r#"<%@ Page Language="C#" ValidateRequest="false" %>"#, r#"<%@ Page Language="C#" ValidateRequest="true" %>"#),
    ("H056", "src/a.js", "const t = Handlebars.compile(src, { noEscape: true });", "const t = Handlebars.compile(src);"),
    ("H056", "src/a.php", "$twig = new Environment($loader, ['autoescape' => false]);", "$twig = new Environment($loader, ['autoescape' => 'html']);"),
    ("H056", "pkg/a.go", "import \"text/template\"\n\nfunc h(w http.ResponseWriter) {}", "import \"html/template\"\n\nfunc h(w http.ResponseWriter) {}"),
];

#[test]
fn configuration_files_and_mobile_apps() {
    run(CONFIGURATION_FILES_AND_MOBILE_APPS);
}

const PAGES_AND_THE_BROWSER: &[Case] = &[
    ("H040", "src/a.js", r#"parent.postMessage(data, "*");"#, r#"parent.postMessage(data, "https://app.example.com");"#),
    ("H040", "src/a.js", r#"window.addEventListener("message", (e) => handle(e.data));"#, "window.addEventListener(\"message\", (e) => {\n  if (e.origin !== ORIGIN) return;\n  handle(e.data);\n});"),
    ("H041", "web/index.html", r#"<a href="https://x.example" target="_blank">x</a>"#, r#"<a href="https://x.example" target="_blank" rel="noopener noreferrer">x</a>"#),
    ("H041", "web/index.html", "<a href=\"https://x.example\"\n   target=\"_blank\">x</a>", "<a href=\"https://x.example\"\n   rel=\"noopener\"\n   target=\"_blank\">x</a>"),
    ("H041", "src/a.jsx", r#"const l = <a href={url} target="_blank">x</a>;"#, r#"const l = <a href={url} target="_blank" rel="noreferrer">x</a>;"#),
    ("H042", "web/index.html", r#"<script src="https://cdn.example.com/lib.js"></script>"#, r#"<script src="https://cdn.example.com/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>"#),
    ("H042", "web/index.html", r#"<script src="//cdn.example.com/lib.js"></script>"#, r#"<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>"#),
];

#[test]
fn pages_and_the_browser() {
    run(PAGES_AND_THE_BROWSER);
    // a script of the site itself needs no integrity attribute
    assert!(!ids("web/index.html", r#"<script src="/assets/app.js"></script>"#).contains(&"H042"));

}

/// The other forms each expression knows.
const OTHER_FORMS: &[Case] = &[
    ("V013", "pkg/a.go", r#"w.Write([]byte(r.FormValue("q")))"#, r#"w.Write([]byte(html.EscapeString(r.FormValue("q"))))"#),
    ("V013", "views/a.ejs", "<p><%- req.query.q %></p>", "<p><%= q %></p>"),
    ("V013", "app/a.py", r#"return Markup(request.args["note"])"#, r#"return Markup.escape(request.args["note"])"#),
    ("V014", "src/a.js", "http.get(req.query.u, onResponse);", "http.get(SERVICE_URL, onResponse);"),
    ("V014", "app/a.py", r#"body = urlopen(request.args["u"]).read()"#, "body = urlopen(FEED_URL).read()"),
    ("V014", "src/A.java", r#"String s = restTemplate.getForObject(request.getParameter("u"), String.class);"#, r#"String s = restTemplate.getForObject(baseUrl + "/items", String.class);"#),
    ("V014", "src/A.cs", r#"var req = WebRequest.Create(Request.Query["u"]);"#, "var req = WebRequest.Create(_options.Url);"),
    ("V014", "pkg/a.go", r#"req, err := http.NewRequest("GET", r.FormValue("u"), nil)"#, r#"req, err := http.NewRequest("GET", cfg.URL, nil)"#),
    ("V014", "src/a.php", "curl_setopt($ch, CURLOPT_URL, $_GET['u']);", "curl_setopt($ch, CURLOPT_URL, $endpoint);"),
    ("V014", "app/a.rb", "res = HTTParty.get(params[:url])", "res = HTTParty.get(ENDPOINT)"),
    ("V015", "app/a.py", r#"return HttpResponseRedirect(request.GET["next"])"#, r#"return HttpResponseRedirect(reverse("home"))"#),
    ("V015", "src/A.kt", r#"return RedirectView(request.getParameter("u"))"#, r#"return RedirectView("/home")"#),
    ("V016", "src/a.js", "const fn = new Function(req.body.code);", r#"const fn = new Function("a", "b", "return a + b");"#),
    ("V016", "src/a.js", "setTimeout(req.query.cb, 10);", "setTimeout(() => done(req.query.cb), 10);"),
    ("V016", "src/a.php", "$out = preg_replace('/(.*)/e', $replacement, $subject);", "$out = preg_replace('/(.*)/i', $replacement, $subject);"),
    ("V016", "app/a.rb", "result = eval(params[:code])", "result = Integer(params[:code])"),
    ("V016", "src/A.cs", r#"var r = await CSharpScript.EvaluateAsync(Request.Form["code"]);"#, "var r = await CSharpScript.EvaluateAsync(Formula);"),
    ("V017", "app/a.py", r#"t = env.from_string(request.form["t"])"#, r#"t = env.get_template("page.html")"#),
    ("V017", "src/a.js", "const out = nunjucks.renderString(req.body.tpl, ctx);", r#"const out = nunjucks.render("page.njk", { name: req.body.name });"#),
    ("V017", "src/A.java", r#"String html = templateEngine.process(request.getParameter("view"), ctx);"#, r#"String html = templateEngine.process("page", ctx);"#),
    ("V017", "app/a.rb", "render inline: params[:tpl]", "render :show"),
    ("V020", "src/A.java", "import com.auth0.jwt.JWT;\nclass A { String t() { return JWT.create().sign(Algorithm.none()); } }", "import com.auth0.jwt.JWT;\nclass A { String t() { return JWT.create().sign(Algorithm.RSA256(pub, priv)); } }"),
    ("V020", "src/a.js", "const t = new UnsecuredJWT(payload).encode();", "const t = await new SignJWT(payload).setProtectedHeader({ alg: \"ES256\" }).sign(key);"),
    ("V021", "web.config", r#"<add name="Db" connectionString="Data Source=db.internal;Initial Catalog=app;User ID=svc;Password=Zx81kLmn" />"#, r#"<add name="Db" connectionString="Data Source=db.internal;Initial Catalog=app;Integrated Security=True" />"#),
    ("V021", ".env", "DATABASE=Server=db.internal;Database=app;User Id=svc;Password=Zx81kLmn", "DATABASE=Server=db.internal;Database=app;User Id=svc;Password=${DB_PASSWORD}"),
    ("V022", "src/a.c", r#"scanf("%[^\n]", line);"#, r#"scanf("%79[^\n]", line);"#),
    ("V024", "src/A.cs", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;"),
    ("V024", "app/a.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2"),
    ("V024", "src/A.java", r#"SSLContext ctx = SSLContext.getInstance("SSL");"#, r#"SSLContext ctx = SSLContext.getInstance("TLS");"#),
    ("V024", "src/A.swift", "SSLSetProtocolVersionMin(ctx, kTLSProtocol1)", "SSLSetProtocolVersionMin(ctx, kTLSProtocol12)"),
    ("V024", "src/a.cpp", "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);", "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);"),
    ("V024", "apache.conf", "SSLProtocol +TLSv1 +TLSv1.2", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"),
    ("V025", "deploy/run.sh", "ssh-keygen -t rsa -b 1024 -f id_rsa", "ssh-keygen -t ed25519 -f id_ed25519"),
    ("V025", "deploy/run.sh", "openssl req -x509 -newkey rsa:1024 -keyout k.pem -out c.pem", "openssl req -x509 -newkey rsa:4096 -keyout k.pem -out c.pem"),
    ("V025", "src/A.java", "AlgorithmParameterSpec spec = new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4);", "AlgorithmParameterSpec spec = new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);"),
    ("V025", "src/a.c", "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);", "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);"),
    ("H024", "app/a.py", "WTF_CSRF_ENABLED = False", "WTF_CSRF_ENABLED = True"),
    ("H024", "app/a.rb", "skip_forgery_protection", "protect_from_forgery"),
    ("H024", "src/A.cs", r#"app.MapPost("/import", Import).DisableAntiforgery();"#, r#"app.MapPost("/import", Import).RequireAuthorization();"#),
    ("H024", "src/a.js", "const config = { csrf: false };", "const config = { csrf: true };"),
    ("H025", "src/A.cs", "policy.SetIsOriginAllowed(_ => true).AllowCredentials();", "policy.SetIsOriginAllowed(origin => allowed.Contains(origin)).AllowCredentials();"),
    ("H025", "pkg/a.go", r#"c := cors.New(cors.Options{AllowedOrigins: []string{"*"}})"#, r#"c := cors.New(cors.Options{AllowedOrigins: []string{"https://app.example.com"}})"#),
    ("H025", "src/a.js", r#"app.use(cors({ origin: "*" }));"#, r#"app.use(cors({ origin: "https://app.example.com" }));"#),
    ("H026", "app/settings.py", "CSRF_COOKIE_SECURE = False", "CSRF_COOKIE_SECURE = True"),
    ("H026", "src/a.php", "setcookie('sid', $id, ['secure' => false]);", "setcookie('sid', $id, ['secure' => true]);"),
    ("H027", "app/a.py", "authentication_classes = []", "authentication_classes = [TokenAuthentication]"),
    ("H027", "src/A.java", "return web -> web.ignoring().requestMatchers(\"/**\");", "return web -> web.ignoring().requestMatchers(\"/assets/**\");"),
    ("H027", "src/A.cs", r#"app.MapPost("/import", Import).AllowAnonymous();"#, r#"app.MapPost("/login", Login).AllowAnonymous();"#),
    ("H028", "app/a.py", "claims = jwt.get_unverified_claims(token)", "claims = jwt.decode(token, key, algorithms=[\"RS256\"])"),
    ("H028", "pkg/a.go", "parser := jwt.NewParser(jwt.WithoutClaimsValidation())", "parser := jwt.NewParser(jwt.WithValidMethods([]string{\"RS256\"}))"),
    ("H030", "src/A.java", "response.getWriter().println(e.getMessage());", r#"response.getWriter().println("internal error");"#),
    ("H030", "src/A.cs", "return Problem(ex.StackTrace);", r#"return Problem("internal error");"#),
    ("H033", "src/a.c", "char *name = tmpnam(NULL);", "FILE *f = tmpfile();"),
    ("H034", "src/a.js", "const salt = await bcrypt.genSalt(8);", "const salt = await bcrypt.genSalt(12);"),
    ("H034", "src/A.java", "String h = BCrypt.hashpw(pw, BCrypt.gensalt(4));", "String h = BCrypt.hashpw(pw, BCrypt.gensalt(12));"),
    ("H034", "pkg/a.go", "h, err := bcrypt.GenerateFromPassword(pw, bcrypt.MinCost)", "h, err := bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)"),
    ("H034", "app/a.rb", "h = BCrypt::Password.create(pw, cost: 4)", "h = BCrypt::Password.create(pw, cost: 12)"),
    ("H034", "src/A.java", "KeySpec spec = new PBEKeySpec(chars, salt, 1000, 256);", "KeySpec spec = new PBEKeySpec(chars, salt, 600000, 256);"),
    ("H034", "src/a.php", r#"$dk = hash_pbkdf2("sha256", $pw, $salt, 1000, 32);"#, r#"$dk = hash_pbkdf2("sha256", $pw, $salt, 600000, 32);"#),
    ("H035", "src/a.ts", "sessionStorage.setItem('jwt', token);", "sessionStorage.setItem('tab', tab);"),
    ("H037", "AndroidManifest.xml", r#"<application android:allowBackup="true">"#, r#"<application android:allowBackup="false">"#),
    ("H038", "web.config", r#"<compilation debug="true" targetFramework="4.8" />"#, r#"<compilation debug="false" targetFramework="4.8" />"#),
    ("H038", "web.config", r#"<pages enableViewStateMac="false" />"#, r#"<pages enableViewStateMac="true" />"#),
    ("H038", "web.config", r#"<trace enabled="true" localOnly="false" />"#, r#"<trace enabled="false" />"#),
    ("H038", ".env", "PYTHONHTTPSVERIFY=0", "PYTHONHTTPSVERIFY=1"),
    ("H038", ".env", "DB_SSL_VERIFY=false", "DB_SSL_VERIFY=true"),
    ("H038", "application.properties", "spring.h2.console.enabled=true", "spring.h2.console.enabled=false"),
    ("H038", "application.properties", "server.error.include-stacktrace=always", "server.error.include-stacktrace=never"),
    ("H038", "php.ini", "allow_url_include = On", "allow_url_include = Off"),
    ("H038", "my.ini", "skip-grant-tables", "skip-name-resolve"),
    ("H038", "appsettings.json", r#"  "DetailedErrors": true,"#, r#"  "DetailedErrors": false,"#),
    ("H038", "appsettings.json", r#""Db": "Server=db.internal;Database=app;Encrypt=False;""#, r#""Db": "Server=db.internal;Database=app;Encrypt=True;""#),
    ("H039", "src/a.js", "await new User(req.body).save();", "await new User({ name: req.body.name }).save();"),
    ("H039", "src/a.php", "protected $guarded = [];", "protected $fillable = ['name', 'email'];"),
    ("H039", "src/a.php", "extract($_POST);", "$name = $_POST['name'] ?? '';"),
    ("H039", "app/a.py", "user = User.objects.create(**request.POST)", "user = User.objects.create(**form.cleaned_data)"),
    ("H043", "src/A.java", "settings.setAllowUniversalAccessFromFileURLs(true);", "settings.setAllowUniversalAccessFromFileURLs(false);"),
    ("H043", "src/main.js", "const w = new BrowserWindow({ webPreferences: { contextIsolation: false } });", "const w = new BrowserWindow({ webPreferences: { contextIsolation: true } });"),
    ("H043", "src/main.js", "const w = new BrowserWindow({ webPreferences: { webSecurity: false } });", "const w = new BrowserWindow({ webPreferences: { sandbox: true } });"),
    ("H048", "src/A.java", r#"IvParameterSpec spec = new IvParameterSpec("1234567890123456".getBytes());"#, "IvParameterSpec spec = new IvParameterSpec(randomIv());"),
    ("H048", "src/A.cs", r#"aes.IV = Encoding.UTF8.GetBytes("1234567890123456");"#, "aes.IV = RandomNumberGenerator.GetBytes(16);"),
    ("H048", "app/a.py", r#"iv = b"0000000000000000""#, "iv = os.urandom(16)"),
    ("H048", "src/A.kt", r#"val passwordSalt = "s4lt-v4lue""#, "val passwordSalt = ByteArray(16).also { SecureRandom().nextBytes(it) }"),
    ("H050", "src/a.js", "await tar.x({ file: archive, cwd: dest });", "await tar.c({ file: archive }, [src]);"),
    ("H050", "src/A.cs", "entry.ExtractToFile(Path.Combine(dest, entry.FullName));", "entry.Open().CopyTo(stream);"),
    ("H054", "app/a.py", r#"t = telnetlib.Telnet("router.internal")"#, r#"c = paramiko.SSHClient()"#),
    ("H054", "src/A.cs", "await client.ConnectAsync(host, 25, SecureSocketOptions.None);", "await client.ConnectAsync(host, 587, SecureSocketOptions.StartTls);"),
    ("H054", "src/a.js", "const t = nodemailer.createTransport({ host, port: 25, ignoreTLS: true });", "const t = nodemailer.createTransport({ host, port: 465, secure: true });"),
    ("H056", "src/A.cs", "[AllowHtml]\npublic string Body { get; set; }", "[Required]\npublic string Body { get; set; }"),
    ("H056", "src/A.java", "cfg.setAutoEscapingPolicy(Configuration.DISABLE_AUTO_ESCAPING_POLICY);", "cfg.setAutoEscapingPolicy(Configuration.ENABLE_IF_DEFAULT_AUTO_ESCAPING_POLICY);"),
    ("H032", "src/a.c", "strcat(dst, src);", "strncat(dst, src, sizeof dst - strlen(dst) - 1);"),
    ("H045", "pkg/a.go", r#"const upstream = "172.16.4.9:9000""#, r#"const upstream = "0.0.0.0:9000""#),
    ("H053", "app/a.rb", "url = \"#{base}/data?client_secret=#{secret}\"", "url = \"#{base}/data?client_id=#{id}\""),
];

#[test]
fn other_forms() {
    run(OTHER_FORMS);
}

/// Every expression of every security rule is exercised by at least one case above.
#[test]
fn every_expression_has_a_case() {
    let tables: [&[Case]; 10] = [OTHER_FORMS, NOSQL_LDAP_AND_XPATH_INJECTION, REQUEST_DATA_IN_THE_OUTPUT, ADDRESSES_AND_CODE_CHOSEN_BY_THE_CLIENT, TOKENS_COOKIES_AND_ACCESS, SECRETS_AND_WHAT_IS_WRITTEN_OUT, CRYPTOGRAPHY_AND_TRANSPORT, MEMORY_AND_FILES, CONFIGURATION_FILES_AND_MOBILE_APPS, PAGES_AND_THE_BROWSER];
    let cases: Vec<&Case> = tables.iter().flat_map(|t| t.iter()).collect();
    let mut rules = 0;
    for rule in crate::rules::compiled() {
        if crate::rules_extra::area_of(rule.def.id) != Some("security") {
            continue;
        }
        rules += 1;
        for (n, pat) in rule.patterns.iter().enumerate() {
            let hit = cases.iter().any(|(id, file, positive, _)| {
                let lang = crate::lang::detect(file).and_then(|l| crate::lang::refine(l, file, positive));
                *id == rule.def.id
                    && lang.is_some_and(|l| crate::lang::covers(pat.langs, l))
                    && (pat.matcher().is_match(positive) || positive.lines().any(|line| pat.matcher().is_match(line)))
            });
            assert!(hit, "{}: expression {} has no case: {}", rule.def.id, n + 1, pat.source);
        }
    }
    assert!(rules >= 49, "only {rules} security rules were checked");
}

/// Code that is right and looks like what the rules are after.
#[test]
fn ordinary_code_is_left_alone() {
    let clean: &[(&str, &str)] = &[
        ("src/a.js", "const u = await User.findOne({ _id: new ObjectId(req.params.id) });"),
        ("src/a.js", "const items = list.find((x) => x.id === req.params.id);"),
        ("src/a.js", "res.json({ name: req.body.name });"),
        ("src/a.js", "res.send(req.body);"),
        ("src/a.js", "const r = await fetch(`${API}/users/${encodeURIComponent(req.params.id)}`);"),
        ("src/a.js", "res.redirect(`/users/${user.id}`);"),
        ("src/a.ts", "const el = <div className=\"x\">{props.name}</div>;"),
        ("src/a.ts", "const url = \"https://example.com/docs\";"),
        ("src/a.ts", "const repo = \"git@github.com:acme/app.git\";"),
        ("src/a.rs", "assert_eq!(strip(\"https://user:ghp_abc@github.com/a/b.git\"), \"https://github.com/a/b.git\");"),
        ("mock/server.mjs", "// fake jwt\nconst fake = (claims) => `${b64({ alg: 'none', typ: 'JWT' })}.${b64(claims)}.x`;"),
        ("themes/login/theme.properties", "kcFormPasswordVisibilityButtonClass=mk-icon-btn"),
        ("app/a.py", "user = User.objects.create(name=name, password=make_password(password))"),
        ("src/A.kt", "prefs.edit().putString(\"refresh_token\", session.refreshToken).apply()"),
        ("pkg/a.go", "log.Info(\"creating secret\", \"name\", secret.Name)"),
        ("application.properties", "spring.security.oauth2.client.registration.app.client-secret-file=/run/secrets/app"),
        ("app/a.py", "return render_template(\"page.html\", name=request.args.get(\"name\"))"),
        ("app/a.py", "rows = session.exec(select(User).where(User.name == request.args[\"n\"]))"),
        ("app/a.py", "resp.set_cookie(\"sid\", sid, secure=True, httponly=True, samesite=\"Lax\")"),
        ("src/A.cs", "return Ok(new { name = Request.Query[\"name\"].ToString() });"),
        ("src/A.cs", "var url = $\"{_options.BaseUrl}/users/{id}\";"),
        ("src/A.cs", "var p = new TokenValidationParameters { ValidateIssuer = true, ValidateAudience = true };"),
        ("src/A.java", "String name = request.getParameter(\"name\");"),
        ("src/A.java", "http.authorizeHttpRequests(a -> a.anyRequest().authenticated());"),
        ("pkg/a.go", "name := r.URL.Query().Get(\"name\")"),
        ("src/a.c", "snprintf(buf, sizeof buf, \"%s\", name);"),
        ("src/a.c", "printf(\"done\\n\");"),
        ("web/index.html", "<a href=\"/docs\">docs</a>"),
        (".env", "LOG_LEVEL=debug"),
        ("appsettings.json", "\"AllowedHosts\": \"*\""),
        ("application.properties", "server.port=8080"),
    ];
    for (file, text) in clean {
        let got: Vec<_> = ids(file, text).into_iter().filter(|id| crate::rules_extra::area_of(id) == Some("security")).collect();
        assert!(got.is_empty(), "{file}: {text:?} -> {got:?}");
    }
}
