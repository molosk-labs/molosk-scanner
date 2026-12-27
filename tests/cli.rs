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
    for k in ["MOLOSK_SERVER", "MOLOSK_TOKEN", "MOLOSK_OSV_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "FORCE_COLOR", "CLICOLOR_FORCE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        c.env_remove(k);
    }
    // idioma fixo: os testes não podem depender do idioma da máquina que os roda
    c.env("NO_PROXY", "127.0.0.1,localhost").env("MOLOSK_CONFIG_DIR", config_dir).env("NO_COLOR", "1").env("MOLOSK_LANG", "pt-BR");
    c
}

/// Como `molosk`, mas sem `MOLOSK_LANG`: o idioma vem das outras fontes.
fn molosk_no_lang(config_dir: &Path) -> Command {
    let mut c = molosk(config_dir);
    c.env_remove("MOLOSK_LANG");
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

// ---------- idiomas ----------

/// Palavra do título do veredito no relatório de texto: identifica o idioma da saída.
const VERDICT: [(&str, &str); 3] = [("pt-BR", "VEREDITO"), ("en", "VERDICT"), ("es", "VEREDICTO")];

fn verdict_lang(out: &str) -> &'static str {
    let found: Vec<&str> = VERDICT.iter().filter(|(_, word)| out.lines().any(|l| l.trim() == *word)).map(|(code, _)| *code).collect();
    assert_eq!(found.len(), 1, "idioma da saída indefinido ({found:?}):\n{out}");
    found[0]
}

#[test]
fn language_selection_order() {
    let cfg = tmp("idioma");
    let dir = fixture("limpo");
    let scan = |c: &mut Command| {
        let (code, out, err) = run(c.args(["scan", "--offline"]).arg(&dir));
        assert_eq!(code, 0, "{err}");
        verdict_lang(&out)
    };

    // --lang, em qualquer posição e nas grafias aceitas
    assert_eq!(scan(molosk_no_lang(&cfg).args(["--lang", "en"])), "en");
    for (value, want) in [("pt-BR", "pt-BR"), ("pt", "pt-BR"), ("pt_BR", "pt-BR"), ("en", "en"), ("en-US", "en"), ("EN_us", "en"), ("es", "es"), ("es-ES", "es"), ("es_MX.UTF-8", "es")] {
        let (code, out, err) = run(molosk_no_lang(&cfg).args(["scan", "--offline", "--lang", value]).arg(&dir));
        assert_eq!(code, 0, "--lang {value}: {err}");
        assert_eq!(verdict_lang(&out), want, "--lang {value}");
    }
    let (_, out, _) = run(molosk_no_lang(&cfg).args(["scan", "--offline", "--lang=es"]).arg(&dir));
    assert_eq!(verdict_lang(&out), "es");

    // MOLOSK_LANG; a opção ganha da variável
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es")), "es");
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "en_US")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es").args(["--lang", "en"])), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "en").args(["--lang", "pt-BR"])), "pt-BR");

    // idioma do sistema: LC_ALL, LC_MESSAGES e LANG, nessa ordem; perde para a variável
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8")), "es");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "en_US.UTF-8")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "pt_BR.UTF-8")), "pt-BR");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8").env("LC_MESSAGES", "en_US.UTF-8")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8").env("LC_MESSAGES", "pt_BR").env("LC_ALL", "en_GB.UTF-8")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8").env("MOLOSK_LANG", "en")), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "en_US.UTF-8").env("MOLOSK_LANG", "")), "en", "variável vazia é como ausente");
    // sem tradução para o idioma do sistema: pt-BR (no Windows, a língua do usuário decide)
    #[cfg(not(windows))]
    {
        assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "fr_FR.UTF-8")), "pt-BR");
        assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "C.UTF-8")), "pt-BR");
        assert_eq!(scan(&mut molosk_no_lang(&cfg)), "pt-BR");
    }
}

#[test]
fn language_from_molosk_toml() {
    let cfg = tmp("idioma-toml");
    let proj = cfg.join("projeto");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("app.py"), "def soma(a, b):\n    return a + b\n").unwrap();
    std::fs::write(proj.join("molosk.toml"), "lang = \"en\"\n").unwrap();
    let scan = |c: &mut Command| {
        let (code, out, err) = run(c.args(["scan", "--offline"]).arg(&proj));
        assert_eq!(code, 0, "{err}");
        verdict_lang(&out)
    };
    // vale o molosk.toml da pasta analisada, acima do idioma do sistema
    assert_eq!(scan(&mut molosk_no_lang(&cfg)), "en");
    assert_eq!(scan(molosk_no_lang(&cfg).env("LANG", "es_ES.UTF-8")), "en");
    // a variável e a opção ganham do arquivo
    assert_eq!(scan(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es")), "es");
    assert_eq!(scan(molosk_no_lang(&cfg).args(["--lang", "pt"])), "pt-BR");
    assert_eq!(scan(&mut molosk(&cfg)), "pt-BR");

    // nos outros comandos vale o molosk.toml da pasta atual
    let (code, out, _) = run(molosk_no_lang(&cfg).current_dir(&proj).arg("rules"));
    assert_eq!(code, 0);
    assert!(out.contains("84 rules"), "{}", &out[..out.len().min(200)]);
    let (_, out, _) = run(molosk_no_lang(&cfg).current_dir(&proj).arg("--help"));
    assert!(out.contains("Usage:") && out.contains("Commands"), "{out}");
    let (_, out, _) = run(molosk_no_lang(&cfg).current_dir(&proj).args(["--lang", "es", "rules"]));
    assert!(out.contains("84 reglas"));

    // idioma desconhecido no arquivo: erro de uso, com o motivo
    std::fs::write(proj.join("molosk.toml"), "lang = \"de\"\n").unwrap();
    let (code, out, err) = run(molosk_no_lang(&cfg).env("LANG", "en_US.UTF-8").args(["scan", "--offline"]).arg(&proj));
    assert_eq!(code, 2, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("unknown language: \"de\" in molosk.toml") && err.contains("pt-BR, en or es"), "{err}");
    let (code, _, err) = run(molosk_no_lang(&cfg).current_dir(&proj).arg("rules"));
    assert_eq!(code, 2);
    assert!(err.contains("\"de\"") && err.contains("molosk.toml"), "{err}");
    // com a opção ou a variável, o valor do arquivo nem é consultado
    let (code, out, _) = run(molosk_no_lang(&cfg).args(["scan", "--offline", "--lang", "es"]).arg(&proj));
    assert_eq!(code, 0);
    assert_eq!(verdict_lang(&out), "es");
    let (code, _, _) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "en").current_dir(&proj).arg("rules"));
    assert_eq!(code, 0);
}

#[test]
fn unknown_language_is_a_usage_error() {
    let cfg = tmp("idioma-invalido");
    let dir = fixture("limpo");
    let (code, out, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "fr"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(out.is_empty(), "nada é analisado: {out}");
    assert!(err.contains("molosk: erro: idioma inválido: \"fr\" em --lang (use pt-BR, en ou es)"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["--lang=klingon", "rules"]));
    assert_eq!(code, 2);
    assert!(err.contains("\"klingon\"") && err.contains("--lang"), "{err}");

    let (code, out, err) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "xx").args(["scan", "--offline"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(err.contains("\"xx\"") && err.contains("MOLOSK_LANG"), "{err}");
    // o erro sai no melhor idioma válido que restar
    let (code, _, err) = run(molosk_no_lang(&cfg).env("MOLOSK_LANG", "es").args(["scan", "--offline", "--lang", "fr"]).arg(&dir));
    assert_eq!(code, 2);
    assert!(err.contains("molosk: error: idioma no válido: \"fr\" en --lang"), "{err}");
    let (code, _, err) = run(molosk_no_lang(&cfg).env("LANG", "en_US.UTF-8").env("MOLOSK_LANG", "xx").arg("version"));
    assert_eq!(code, 2);
    assert!(err.contains("molosk: error: unknown language: \"xx\" in MOLOSK_LANG"), "{err}");
    // --lang sem valor é erro de uso do próprio clap
    let (code, _, _) = run(molosk(&cfg).args(["rules", "--lang"]));
    assert_eq!(code, 2);
}

/// Tira do JSON os campos de texto livre, que seguem o idioma; o que sobra é o contrato de máquina.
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
    let dir = fixture("node-suspeito");
    let scan = |lang: &str, extra: &[&str]| run(molosk(&cfg).args(["scan", "--offline", "--lang", lang]).args(extra).arg(&dir));

    // ----- texto -----
    let (code, pt, _) = scan("pt-BR", &[]);
    assert_eq!(code, 0);
    for needle in ["NOTAS (A é a melhor, E a pior)", "MÉTRICAS", "ACHADOS (", "Comportamentos suspeitos", "Script de instalação usa rede, shell ou execução dinâmica", "DEPENDÊNCIAS (", "privada (não consultada)", "modo offline", "VEREDITO", "sinal(is) suspeito(s)"] {
        assert!(pt.contains(needle), "pt-BR: faltou {needle:?} em:\n{pt}");
    }
    let (code, en, _) = scan("en", &[]);
    assert_eq!(code, 0);
    for needle in [
        "the watchdog for your libraries",
        "Project:  node-suspeito",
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
        assert!(en.contains(needle), "en: faltou {needle:?} em:\n{en}");
    }
    let (code, es, _) = scan("es", &[]);
    assert_eq!(code, 0);
    for needle in [
        "el perro guardián de sus bibliotecas",
        "Proyecto: node-suspeito",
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
        assert!(es.contains(needle), "es: faltou {needle:?} em:\n{es}");
    }
    // nada de português sobrando nas traduções; ids, arquivos e linhas são os mesmos
    for (lang, out) in [("en", &en), ("es", &es)] {
        for leftover in ["VEREDITO", "ACHADOS", "Nenhum", "não", "Gravidade", "Segurança", "Dependência", "biblioteca(s) privada(s): nunca consultadas fora desta"] {
            assert!(!out.contains(leftover), "{lang}: sobrou {leftover:?} em:\n{out}");
        }
        for same in ["S061", "S060", "S052", "V002", "V004", "B001", "scripts/setup.js:", "src/index.js:10", "lodash", "@acme/"] {
            assert!(out.contains(same), "{lang}: faltou {same:?}");
        }
        assert!(!out.contains("Tr0ub4dor"));
    }
    assert!(!en.contains("Proyecto") && !es.contains("Project:"));

    // ----- portões: mesmos códigos de saída, mensagens traduzidas -----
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

    // ----- JSON: contrato de máquina igual; só o texto livre muda -----
    let json_in = |lang: &str| -> Value {
        let (code, out, err) = scan(lang, &["--format", "json"]);
        assert_eq!(code, 0, "{err}");
        serde_json::from_str(&out).unwrap()
    };
    let (jp, je, js) = (json_in("pt-BR"), json_in("en"), json_in("es"));
    for (lang, j) in [("en", &je), ("es", &js)] {
        assert_eq!(j["schema"], "molosk.report/1");
        assert_eq!(keys(j), keys(&jp), "{lang}: chaves do relatório");
        assert_eq!(machine_part(j), machine_part(&jp), "{lang}: o contrato de máquina mudou com o idioma");
        let (fp, fj) = (jp["findings"].as_array().unwrap(), j["findings"].as_array().unwrap());
        assert_eq!(fp.len(), fj.len());
        for (a, b) in fp.iter().zip(fj) {
            assert_eq!(keys(a), keys(b), "{lang}: chaves do achado");
            assert_ne!(a["title"], b["title"], "{lang}: título de {} não foi traduzido", a["rule"]);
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
        ("pt-BR", "<html lang=\"pt-BR\">", vec!["<h2>Notas</h2>", "<th>Gravidade</th>", "Portão de qualidade: reprovado", "Gerado pelo Molosk Scanner"]),
        ("en", "<html lang=\"en\">", vec!["<h2>Ratings</h2>", "<h2>Metrics</h2>", "<th>Severity</th>", "<th>Library</th>", "Quality gate: failed", "Install script uses network", "Generated by Molosk Scanner", ">install</span>"]),
        ("es", "<html lang=\"es\">", vec!["<h2>Notas</h2>", "<h2>Métricas</h2>", "<th>Gravedad</th>", "<th>Estado</th>", "Puerta de calidad: no superada", "El script de instalación usa red", "Generado por Molosk Scanner"]),
    ] {
        let file = cfg.join(format!("r-{lang}.html"));
        let (code, out, err) = scan(lang, &["--format", "html", "--fail-on", "critical", "-o", file.to_str().unwrap()]);
        assert_eq!(code, 1, "{err}");
        assert!(out.is_empty());
        let html = std::fs::read_to_string(&file).unwrap();
        assert!(html.starts_with("<!DOCTYPE html>") && html.contains(attr), "{lang}: atributo lang");
        for n in needles {
            assert!(html.contains(n), "{lang}: faltou {n:?} no HTML");
        }
        assert!(html.contains("S061") && html.contains("data-t=\"suspeita\"") && html.contains("class=\"sev s-critical\""), "{lang}: ids e classes não mudam");
        if lang != "pt-BR" {
            assert!(!html.contains("Achados") && !html.contains("Gravidade") && !html.contains("Gerado pelo"), "{lang}: sobrou português no HTML");
        }
    }
}

#[test]
fn rules_help_and_messages_in_each_language() {
    let cfg = tmp("idiomas-cli");
    // catálogo: mesmos ids, tipos e gravidades; textos no idioma
    let catalog = |lang: &str| -> Value {
        let (code, out, _) = run(molosk(&cfg).args(["rules", "--format", "json", "--lang", lang]));
        assert_eq!(code, 0);
        serde_json::from_str(&out).unwrap()
    };
    let (cp, ce, cs) = (catalog("pt-BR"), catalog("en"), catalog("es"));
    for (lang, c) in [("en", &ce), ("es", &cs)] {
        let (a, b) = (cp["rules"].as_array().unwrap(), c["rules"].as_array().unwrap());
        assert_eq!(b.len(), 84);
        for (x, y) in a.iter().zip(b) {
            for same in ["id", "type", "sev", "langs", "scope"] {
                assert_eq!(x[same], y[same], "{lang}: {same} de {}", x["id"]);
            }
            assert_ne!(x["why"], y["why"], "{lang}: {} sem tradução", x["id"]);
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
    assert!(out.contains("Molosk rule catalog (84 rules)") && out.contains("S001") && out.contains("Severities") && out.contains("Dynamic execution") && !out.contains("Gravidades"), "{}", &out[..300]);
    let (_, out, _) = run(molosk(&cfg).args(["rules", "--lang", "es"]));
    assert!(out.contains("Catálogo de reglas de Molosk (84 reglas)") && out.contains("Gravedades") && out.contains("Ejecución dinámica"));

    // ajuda
    let (code, out, _) = run(molosk(&cfg).args(["--lang", "en", "--help"]));
    assert_eq!(code, 0);
    assert!(out.contains("Usage:") && out.contains("Commands:") && out.contains("Options:") && out.contains("the watchdog for your libraries") && out.contains("List the rule catalog") && out.contains("--lang <LANGUAGE>"), "{out}");
    let (code, out, _) = run(molosk(&cfg).args(["scan", "--help", "--lang", "es"]));
    assert_eq!(code, 0);
    assert!(out.contains("Uso:") && out.contains("Opciones:") && out.contains("Argumentos:") && out.contains("Carpeta a analizar") && out.contains("--output <ARCHIVO>") && out.contains("--fail-on <GRAVEDAD>") && out.contains("Idioma de la salida"), "{out}");
    let (_, out, _) = run(molosk(&cfg).args(["scan", "--help"]));
    assert!(out.contains("Uso:") && out.contains("Opções:") && out.contains("Pasta a analisar") && out.contains("--output <ARQUIVO>") && out.contains("--lang <IDIOMA>"), "{out}");

    // init, erros e avisos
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
    assert_eq!(code, 0, "o modelo em espanhol é aceito pelo scan: {err}");

    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "en"]).arg(cfg.join("nope")));
    assert_eq!(code, 3);
    assert!(err.contains("molosk: error: folder not found:"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--lang", "es", "--fail-on", "gravísimo"]).arg(&proj));
    assert_eq!(code, 2);
    assert!(err.contains("gravedad no válida"), "{err}");
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--upload", "--lang", "en"]).arg(&proj));
    assert_eq!(code, 2);
    assert!(err.contains("--upload needs the dashboard address"), "{err}");
    let (code, out, _) = run(molosk(&cfg).args(["logout", "--lang", "en"]));
    assert_eq!(code, 0);
    assert!(out.contains("There was no stored access."));
}

#[test]
fn upload_payload_does_not_depend_on_language() {
    let cfg = tmp("idiomas-envio");
    let m = mock();
    let dir = fixture("node-suspeito");
    let mut bodies = Vec::new();
    for (lang, sent) in [("pt-BR", "métricas enviadas ao painel"), ("en", "metrics sent to the dashboard"), ("es", "métricas enviadas al panel")] {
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
    assert_eq!(bodies[0], bodies[1], "o envio molosk.scan/1 não pode mudar com o idioma (en)");
    assert_eq!(bodies[0], bodies[2], "o envio molosk.scan/1 não pode mudar com o idioma (es)");
    assert!(bodies[0]["counts"]["byType"]["suspeita"].as_u64().unwrap() > 0);
    assert!(!bodies[0]["findings"].as_array().unwrap().is_empty());
}

// ---------- banners e README ----------

#[test]
fn banners_and_readme_block() {
    let cfg = tmp("banners");
    let project = cfg.join("projeto");
    std::fs::create_dir_all(&project).unwrap();
    let dir = project.join(".molosk").join("banners");
    let summary = cfg.join("resumo.md");
    let report = cfg.join("molosk.json");

    // o scan grava os banners e o resumo, além do relatório
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--format", "json", "--banner", "summary,vulns", "--banner", "code", "--banner-theme", "both"]).arg("--banner-dir").arg(&dir).arg("--summary").arg(&summary).arg("-o").arg(&report).arg(fixture("node-suspeito")));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("6 banner(s)"), "{err}");
    let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["molosk-code-light.svg", "molosk-code.svg", "molosk-summary-light.svg", "molosk-summary.svg", "molosk-vulns-light.svg", "molosk-vulns.svg"]);
    let card = std::fs::read_to_string(dir.join("molosk-summary.svg")).unwrap();
    assert!(card.starts_with("<svg ") && card.contains("node-suspeito") && card.contains("Suspeita") && !card.contains("<script"));
    // os banners não levam nada do código: nem nome de arquivo, nem de biblioteca, nem trecho
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    for svg in names.iter().map(|n| std::fs::read_to_string(dir.join(n)).unwrap()) {
        for f in r["findings"].as_array().unwrap() {
            assert!(!svg.contains(f["file"].as_str().unwrap()), "arquivo do projeto no banner");
        }
        for d in r["dependencies"].as_array().unwrap() {
            assert!(!svg.contains(&format!(">{}<", d["name"].as_str().unwrap())), "nome de biblioteca no banner");
        }
    }
    let md = std::fs::read_to_string(&summary).unwrap();
    assert!(md.starts_with("## Molosk · node-suspeito") && md.contains("| Suspeita |"), "{md}");
    // o portão reprovado não impede os banners: eles mostram o resultado como está
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--fail-on", "minor", "--banner", "grade"]).arg("--banner-dir").arg(cfg.join("gate")).arg(fixture("node-suspeito")));
    assert_eq!(code, 1);
    assert!(cfg.join("gate").join("molosk-grade.svg").is_file());

    // README: a primeira execução cria o bloco, a segunda não muda nada
    std::fs::write(project.join("README.md"), "# Projeto\n\nTexto que já existia.\n").unwrap();
    let (code, out, err) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("bloco do Molosk atualizado (3 banner(s))"), "{out}");
    let first = std::fs::read_to_string(project.join("README.md")).unwrap();
    assert!(first.starts_with("# Projeto\n\n<!-- molosk:start -->\n") && first.ends_with("<!-- molosk:end -->\n\nTexto que já existia.\n"), "{first}");
    assert!(first.contains(r#"<source media="(prefers-color-scheme: light)" srcset=".molosk/banners/molosk-summary-light.svg"><img src=".molosk/banners/molosk-summary.svg""#), "{first}");
    assert!(!first.contains('\\'), "caminho com barra invertida no README");
    let stamp = std::fs::metadata(project.join("README.md")).unwrap().modified().unwrap();
    let (code, out, _) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0);
    assert!(out.contains("nada a gravar"), "{out}");
    assert_eq!(std::fs::read_to_string(project.join("README.md")).unwrap(), first);
    assert_eq!(std::fs::metadata(project.join("README.md")).unwrap().modified().unwrap(), stamp, "o arquivo foi regravado sem mudança");
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project).arg("--check"));
    assert_eq!(code, 0);

    // escolher modelos e o endereço do clique muda só o bloco; --check avisa sem gravar
    let (code, out, _) = run(molosk(&cfg).arg("readme").arg(&project).args(["--model", "vulns", "--link", "https://app.molosk.com/painel", "--check"]));
    assert_eq!(code, 1, "{out}");
    assert_eq!(std::fs::read_to_string(project.join("README.md")).unwrap(), first);
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project).args(["--model", "vulns", "--link", "https://app.molosk.com/painel"]));
    assert_eq!(code, 0);
    let second = std::fs::read_to_string(project.join("README.md")).unwrap();
    assert!(second.contains(r#"<a href="https://app.molosk.com/painel">"#) && !second.contains("molosk-summary") && second.ends_with("\n\nTexto que já existia.\n"));
    // sem README, ele é criado
    std::fs::remove_file(project.join("README.md")).unwrap();
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project));
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(project.join("README.md")).unwrap().starts_with("# projeto\n\n<!-- molosk:start -->"));

    // erros de uso
    let (code, _, err) = run(molosk(&cfg).arg("readme").arg(&project).args(["--model", "hero"]));
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("hero"));
    let (code, _, _) = run(molosk(&cfg).arg("readme").arg(&project).args(["--link", "javascript:alert(1)"]));
    assert_eq!(code, 2);
    let (code, _, err) = run(molosk(&cfg).args(["scan", "--offline", "--banner", "reputacao"]).arg(fixture("limpo")));
    assert_eq!(code, 2);
    assert!(err.contains("modelo de banner desconhecido"), "{err}");
    let (code, _, _) = run(molosk(&cfg).args(["scan", "--offline", "--banner", "grade", "--banner-theme", "rosa"]).arg(fixture("limpo")));
    assert_eq!(code, 2);

    // molosk banner: os mesmos banners a partir do relatório JSON, em outro idioma
    let again = cfg.join("de-novo");
    let (code, _, err) = run(molosk(&cfg).args(["--lang", "en", "banner", "--model", "all", "--no-date"]).arg("--from").arg(&report).arg("--dir").arg(&again));
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("7 banner(s)"), "{err}");
    let en = std::fs::read_to_string(again.join("molosk-vulns.svg")).unwrap();
    assert!(en.contains("Vulnerabilities") && en.contains("not checked"), "{en}");
    let hero = std::fs::read_to_string(again.join("molosk-hero.svg")).unwrap();
    let day: String = r["scannedAt"].as_str().unwrap().chars().take(10).collect();
    assert!(hero.contains("GUARDED BY MOLOSK") && !hero.contains(&day), "sem data com --no-date");
    assert!(std::fs::read_to_string(dir.join("molosk-summary.svg")).unwrap().contains(&format!("{}/{}/{}", &day[8..], &day[5..7], &day[..4])), "com data por padrão");
    // o mesmo relatório dá os mesmos arquivos: nada é regravado
    let (_, _, err) = run(molosk(&cfg).args(["--lang", "en", "banner", "--no-date"]).arg("--from").arg(&report).arg("--dir").arg(&again));
    assert!(err.contains("(0 changed)"), "{err}");
    let (code, _, _) = run(molosk(&cfg).args(["--lang", "es", "banner", "--model", "libs"]).arg("--from").arg(&report).arg("--dir").arg(&again));
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(again.join("molosk-libs.svg")).unwrap().contains("Bibliotecas"));
    let (code, out, _) = run(molosk(&cfg).args(["banner", "--list"]));
    assert_eq!(code, 0);
    for name in ["hero", "summary", "grade", "ratings", "vulns", "libs", "code"] {
        assert!(out.lines().any(|l| l.starts_with(name)), "{name} fora da lista");
    }
    let (code, _, _) = run(molosk(&cfg).arg("banner"));
    assert_eq!(code, 2);
    std::fs::write(cfg.join("outro.json"), "{\"schema\":\"x\"}").unwrap();
    let (code, _, _) = run(molosk(&cfg).arg("banner").arg("--from").arg(cfg.join("outro.json")));
    assert_eq!(code, 2);
}
