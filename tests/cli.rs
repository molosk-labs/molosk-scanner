//! Testes de ponta a ponta: rodam o binário `molosk` contra os projetos de
//! `tests/fixtures/` e contra um servidor HTTP local de mentira (OSV + painel).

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

/// O binário com um ambiente limpo: sem proxy, sem credenciais herdadas.
fn molosk(config_dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_molosk"));
    for k in ["MOLOSK_SERVER", "MOLOSK_TOKEN", "MOLOSK_OSV_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "FORCE_COLOR", "CLICOLOR_FORCE"] {
        c.env_remove(k);
    }
    c.env("NO_PROXY", "127.0.0.1,localhost").env("MOLOSK_CONFIG_DIR", config_dir).env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String, String) {
    let Output { status, stdout, stderr } = c.output().expect("não foi possível rodar o binário");
    (status.code().unwrap_or(-1), String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
}

fn token() -> String {
    format!("mlk_{}", "Ab3dEf6hIj".repeat(4))
}

// ---------- servidor de mentira ----------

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
        ("POST", "/api/v1/ingest") if authorized => respond(stream, "201 Created", &json!({ "id": "66f0c0ffee0000000000abcd", "url": "/painel/analises/66f0c0ffee0000000000abcd" })),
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

// ---------- testes ----------

#[test]
fn clean_project_gets_all_a() {
    let cfg = tmp("limpo");
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--fail-on", "minor", "--fail-on-rating", "B"]).arg(fixture("limpo")));
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["schema"], "molosk.report/1");
    assert_eq!(r["ratings"], json!({ "suspicion": "A", "security": "A", "reliability": "A", "maintainability": "A" }));
    assert_eq!(r["findings"].as_array().unwrap().len(), 0);
    assert_eq!(r["metrics"]["files"], 2);
    assert_eq!(r["dependencies"].as_array().unwrap().len(), 2);
    assert_eq!(r["vulnerabilities"]["checked"], false);
    assert_eq!(r["gate"]["failed"], false);
    assert_eq!(r["project"]["name"], "limpo");
}

#[test]
fn suspicious_project_fails_the_gates() {
    let cfg = tmp("suspeito");
    let dir = fixture("node-suspeito");
    // sem portão: código 0 mesmo com achados
    let (code, out, _) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&dir));
    assert_eq!(code, 0);
    for needle in ["S061", "S060", "S052", "V002", "V004", "B001", "scripts/setup.js", "privada"] {
        assert!(out.contains(needle), "faltou {needle} em:\n{out}");
    }
    assert!(!out.contains('\x1b'));
    assert!(!out.contains("Tr0ub4dor"), "a senha do exemplo não aparece nem no relatório local");

    let (code, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "critical"]).arg(&dir));
    assert_eq!(code, 1);
    assert!(out.contains("REPROVADO"));
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "blocker"]).arg(&dir));
    assert_eq!(code, 0, "não há achado bloqueante");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on-rating", "D", "--format", "json", "--output"]).arg(cfg.join("r.json")).arg(&dir));
    assert_eq!(code, 1);
    assert!(err.contains("portão de qualidade reprovado"), "{err}");
    let r: Value = serde_json::from_str(&std::fs::read_to_string(cfg.join("r.json")).unwrap()).unwrap();
    assert_eq!(r["ratings"]["suspicion"], "D");
    assert_eq!(r["gate"]["failed"], true);
    assert_eq!(r["installFiles"], json!(["scripts/setup.js"]));

    // só dependências / só código
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--no-code", "--format", "json"]).arg(&dir));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["findings"].as_array().unwrap().len(), 0);
    assert_eq!(r["dependencies"].as_array().unwrap().len(), 6);
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--no-deps", "--format", "json"]).arg(&dir));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["dependencies"].as_array().unwrap().len(), 0);
    assert!(!r["findings"].as_array().unwrap().is_empty());

    // --exclude tira o script de instalação da análise
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--exclude", "scripts/**"]).arg(&dir));
    let r: Value = serde_json::from_str(&out).unwrap();
    assert!(!r["findings"].as_array().unwrap().iter().any(|f| f["file"] == "scripts/setup.js"));
}

#[test]
fn sarif_and_html_outputs() {
    let cfg = tmp("saidas");
    let dir = fixture("node-suspeito");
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
    assert_eq!(code, 0, "portão do molosk.toml (blocker) não reprova: {err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["project"]["name"], "exemplo-multi", "nome vem do molosk.toml");
    let deps = r["dependencies"].as_array().unwrap();
    let get = |name: &str| deps.iter().find(|d| d["name"] == name).unwrap_or_else(|| panic!("sem {name}"));
    let ecos: std::collections::BTreeSet<&str> = deps.iter().map(|d| d["eco"].as_str().unwrap()).collect();
    assert_eq!(ecos.into_iter().collect::<Vec<_>>(), ["cargo", "gem", "go", "maven", "nuget", "php", "pypi"]);
    assert_eq!(get("serde")["version"], "1.0.197");
    assert_eq!(get("serde")["locked"], true);
    assert_eq!(get("libc")["direct"], false);
    assert_eq!(get("tempfile")["scope"], "dev");
    assert_eq!(get("local")["local"], true);
    assert_eq!(get("org.apache.logging.log4j:log4j-core")["version"], "2.14.1");
    assert_eq!(get("golang.org/x/text")["direct"], false);
    for private in ["Acme.Faturamento", "interna-util", "interna-comum"] {
        assert_eq!(get(private)["private"], true, "{private}");
    }
    assert_eq!(get("Newtonsoft.Json")["private"], false);
    assert!(r["findings"].as_array().unwrap().iter().any(|f| f["rule"] == "B010" && f["file"] == "rust/src/main.rs"));
}

#[test]
fn offline_makes_no_network_calls() {
    let cfg = tmp("offline");
    let m = mock();
    let (code, _, _) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).env("MOLOSK_SERVER", &m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--offline"]).arg(fixture("node-suspeito")));
    assert_eq!(code, 0);
    assert!(m.seen().is_empty(), "com --offline não pode haver nenhuma requisição: {:?}", m.seen());
    // --offline e --upload não combinam
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--upload"]).arg(fixture("limpo")));
    assert_eq!(code, 2);
}

#[test]
fn vulnerabilities_upload_and_privacy() {
    let cfg = tmp("envio");
    let m = mock();
    let dir = fixture("node-suspeito");

    // 1. sem --upload: consulta o OSV, não fala com o painel
    let (code, out, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).env("MOLOSK_SERVER", &m.url).env("MOLOSK_TOKEN", token()).args(["scan", "--format", "json"]).arg(&dir));
    assert_eq!(code, 0, "{err}");
    let r: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["vulnerabilities"]["checked"], true);
    assert_eq!(r["vulnerabilities"]["total"], 1);
    let lodash = r["dependencies"].as_array().unwrap().iter().find(|d| d["name"] == "lodash").unwrap();
    assert_eq!(lodash["vulns"][0]["cve"], "CVE-2099-0001");
    assert_eq!(lodash["vulns"][0]["severity"], "HIGH");
    assert_eq!(lodash["vulns"][0]["fixed"], "4.17.21");
    assert_eq!(m.count("POST", "/api/"), 0, "sem --upload nada vai ao painel");
    assert_eq!(m.count("POST", "/v1/querybatch"), 1);

    // o OSV recebe só ecossistema, nome e versão; nunca a biblioteca privada nem a local
    let batch = m.seen().into_iter().find(|r| r.path == "/v1/querybatch").unwrap();
    assert!(batch.auth.is_none(), "o token do painel não vai para o OSV");
    let q: Value = serde_json::from_str(&batch.body).unwrap();
    let names: Vec<&str> = q["queries"].as_array().unwrap().iter().map(|x| x["package"]["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["lodash", "minimist", "left-pad", "ms"]);
    assert!(!batch.body.contains("acme") && !batch.body.contains("vizinho"));
    for x in q["queries"].as_array().unwrap() {
        let keys: Vec<&String> = x.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["package", "version"]);
        assert_eq!(x["package"]["ecosystem"], "npm");
    }

    // 2. com --upload: corpo molosk.scan/1, sem trechos
    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--server", &m.url, "--token", &token(), "--project", "meu-projeto"]).arg(&dir));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("métricas enviadas") && err.contains("/painel/analises/66f0c0ffee0000000000abcd"), "{err}");
    let ingest = m.seen().into_iter().find(|r| r.path == "/api/v1/ingest").unwrap();
    assert_eq!(ingest.auth.as_deref(), Some(format!("Bearer {}", token()).as_str()));
    let p: Value = serde_json::from_str(&ingest.body).unwrap();
    assert_eq!(p["schema"], "molosk.scan/1");
    assert_eq!(p["project"]["name"], "meu-projeto");
    assert!(p["findings"].is_null());
    assert_eq!(p["ratings"]["suspicion"], "D");
    assert_eq!(p["dependencies"].as_array().unwrap().len(), 5, "a dependência local não é enviada");
    assert!(p["rules"].as_array().unwrap().iter().any(|r| r["id"] == "S061" && r["count"] == 1 && r["files"] == 1));
    for leaked in ["snippet", "Tr0ub4dor", "execSync", "os.hostname", "require(", "CVE-2099"] {
        assert!(!ingest.body.contains(leaked), "vazou {leaked} no envio");
    }
    let root = dir.to_string_lossy().replace('\\', "/");
    assert!(!ingest.body.replace("\\\\", "/").contains(&root), "o caminho local não é enviado");

    // 3. --with-locations: regra, arquivo e linha
    let (code, _, _) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--with-locations", "--server", &m.url, "--token", &token()]).arg(&dir));
    assert_eq!(code, 0);
    let last = m.seen().into_iter().rfind(|r| r.path == "/api/v1/ingest").unwrap();
    let p: Value = serde_json::from_str(&last.body).unwrap();
    let findings = p["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f == &json!({ "rule": "V004", "file": "src/index.js", "line": 10 })));
    assert!(!last.body.contains("snippet") && !last.body.contains("execSync"));

    // 4. token errado: o relatório sai, o código de saída é 4
    let (code, out, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload", "--server", &m.url, "--token", "mlk_errado"]).arg(&dir));
    assert_eq!(code, 4);
    assert!(out.contains("VEREDITO") && err.contains("401") && err.contains("Token inválido"), "{err}");

    // 5. sem servidor configurado: erro de uso, antes de analisar
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--upload"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("--upload precisa"), "{err}");
}

#[test]
fn login_stores_credentials_outside_the_project() {
    let cfg = tmp("login");
    let m = mock();
    let (code, _, err) = run(molosk(&cfg).args(["login", "--server", &m.url, "--token", &format!("mlk_{}", "x".repeat(40))]));
    assert_eq!(code, 4, "token recusado pelo servidor");
    assert!(err.contains("401"), "{err}");
    assert!(!cfg.join("config.toml").exists());
    let (code, _, _) = run(molosk(&cfg).args(["login", "--server", &m.url, "--token", "abc"]));
    assert_eq!(code, 2, "formato de token inválido");

    let (code, out, err) = run(molosk(&cfg).args(["login", "--server", &m.url, "--token", &token()]));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Ana <ana@example.com>"), "{out}");
    let saved = std::fs::read_to_string(cfg.join("config.toml")).unwrap();
    assert!(saved.contains(&token()) && saved.contains(&m.url));

    // o envio passa a usar o acesso guardado
    let (code, _, err) = run(molosk(&cfg).env("MOLOSK_OSV_URL", &m.url).args(["scan", "--upload"]).arg(fixture("limpo")));
    assert_eq!(code, 0, "{err}");
    assert_eq!(m.count("POST", "/api/v1/ingest"), 1);
    assert!(!fixture("limpo").join("molosk.toml").exists(), "nada é gravado no projeto");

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
    // o modelo gerado é aceito pelo scan
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&cfg));
    assert_eq!(code, 0, "{err}");

    let (code, out, _) = run(molosk(&cfg).args(["rules", "--format", "json"]));
    assert_eq!(code, 0);
    let cat: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(cat["rules"].as_array().unwrap().len(), 84);
    let (_, out, _) = run(molosk(&cfg).arg("rules"));
    assert!(out.contains("84 regras") && out.contains("S001") && out.contains("C014"));

    let (code, out, _) = run(molosk(&cfg).arg("version"));
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("molosk {}", env!("CARGO_PKG_VERSION"))));
    let (code, out, _) = run(molosk(&cfg).arg("--help"));
    assert_eq!(code, 0);
    assert!(out.contains("Uso:") && out.contains("Comandos") && out.contains("scan"));

    // erros de uso e de análise
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "gravissimo"]).arg(&cfg));
    assert_eq!(code, 2);
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(cfg.join("nao-existe")));
    assert_eq!(code, 3);
    assert!(err.contains("pasta não encontrada"), "{err}");
    std::fs::write(cfg.join("molosk.toml"), "token = \"mlk_x\"\n").unwrap();
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline"]).arg(&cfg));
    assert_eq!(code, 2, "molosk.toml com campo desconhecido é erro de configuração: {err}");
}
