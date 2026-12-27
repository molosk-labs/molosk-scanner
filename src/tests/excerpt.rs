//! Every secret here is invented. They live in this folder because the scanner leaves it out when it scans itself.

use super::*;

fn line(s: &str) -> String {
    build(&[s], 0, 0).lines.remove(0)
}

#[test]
fn secrets_never_get_into_an_excerpt() {
    // (line, what must not be in the excerpt)
    let digits = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";
    let cases: Vec<(String, &str)> = vec![
        (r#"const password = "Tr0ub4dor-Harbor-2024";"#.into(), "Tr0ub4dor"),
        (r#"const password = "correct horse battery staple";"#.into(), "horse"),
        (r#"password: 'abc','#"#.into(), "abc"),
        (r#"const p = process.env.DB_PASSWORD || "fallback-1";"#.into(), "fallback-1"),
        (r#"{ "token": "short1" }"#.into(), "short1"),
        (r#"login("admin", "Sup3rSecret!");"#.into(), "Sup3rSecret"),
        (r#"if (user.password === "hunter2") return true;"#.into(), "hunter2"),
        (r#"client.auth("robot", "hunter2")"#.into(), "hunter2"),
        (r#"let senha = `minha senha`;"#.into(), "minha"),
        (r#"var secret = "unterminated value"#.into(), "unterminated"),
        (r#"password = "with \" quote inside""#.into(), "inside"),
        (format!("const k = '{}{}';", "AKIA", "ABCDEFGHIJKLMNOP"), "ABCDEFGH"),
        (format!("x = \"{}_{}\"", "ghp", "abcdefghijklmnopqrstuvwxyz0123456789"), "abcdefgh"),
        (format!("send('{}')", digits), "9f8e7d6c"),
        (format!("# {digits}"), "9f8e7d6c"),
        ("mongodb://root:s3cr3t@db.example.com/app".into(), "s3cr3t"),
        (r#"const url = "postgres://app:pw@db/app";"#.into(), ":pw@"),
        (r#"fetch(u, { headers: { Authorization: "Bearer abc.def.ghi" } })"#.into(), "abc.def"),
        ("curl -u robot:hunter2 https://example.com".into(), "hunter2"),
        (r#"exec("mysql --password=hunter2 -h db")"#.into(), "hunter2"),
        (r#"exec("tool --token hunter2 run")"#.into(), "hunter2"),
        (r#"var c = "Server=db;User Id=sa;Password=hunter2;";"#.into(), "hunter2"),
        (r#"get("https://example.com/x?token=hunter2&a=1")"#.into(), "hunter2"),
        ("export API_TOKEN=hunter2".into(), "hunter2"),
        ("DB_PASSWORD=hunter".into(), "=hunter"),
        ("// token: abc123def456".into(), "abc123"),
        (r#"post("https://hooks.slack.com/services/T000/B000/XYZ")"#.into(), "B000"),
        ("const pin = 1; /* senha do banco: abacaxi */".into(), "abacaxi"),
        ("# db password: pineapple".into(), "pineapple"),
        (r#"SqlMapper.GetConnection(url, "root", "hunter22");"#.into(), "hunter22"),
        (r#"mysql.createConnection("db", "root", "hunter22")"#.into(), "hunter22"),
        (r#"$c = ConvertTo-SecureString "hunter22" -AsPlainText -Force"#.into(), "hunter22"),
        ("mysql -u root -phunter2 app".into(), "hunter2"),
        ("sshpass -p 'hunter2' ssh host".into(), "hunter2"),
        ("docker login -u bot -p hunter2 ghcr.io".into(), "hunter2"),
        ("  password: pineapple".into(), "pineapple"),
        (r#"crypto.createHmac("sha256", "hunter22");"#.into(), "hunter22"),
        (r#"jwt.sign(payload, "hunter2");"#.into(), "hunter2"),
        (r#"post("https://discord.com/api/webhooks/123/abc")"#.into(), "123/abc"),
    ];
    for (text, secret) in cases {
        assert!(text.contains(secret), "bad case: {text}");
        let shown = line(&text);
        assert!(!shown.contains(secret), "leaked {secret:?}: {shown}");
        assert!(shown.contains(MASK), "no mark in: {shown}");
    }
}

#[test]
fn ordinary_code_stays_readable() {
    for text in [
        r#"const { execSync } = require('child_process');"#,
        r#"import { AuthService } from "./core/auth.service";"#,
        r#"const token = process.env.API_TOKEN;"#,
        r#"const token = os.getenv("API_TOKEN");"#,
        r#"<input type="password" name="password">"#,
        r#"const password = readPassword(prompt);"#,
        "docker run -p 8080:80 nginx",
        r#"app.post("/login", handler);"#,
        r#"crypto.createCipheriv("des-ecb", key, null);"#,
        r#"Cipher.getInstance("AES/ECB/PKCS5Padding");"#,
        "password: string;",
        "token: str","secret: Option<String>",
        r#"throw new Error("the password is not valid");"#,
        "return execSync(`git rev-parse ${branch}`).toString();",
        r#"el.innerHTML = "<b>" + name + "</b>";"#,
        "fn upload_payload_follows_the_contract_and_has_no_code() {",
        r#"fetch("https://example.com/api/v1/token")"#,
        "for (let i = 0; i < list.length; i++) total += list[i].price;",
    ] {
        assert_eq!(line(text), text);
    }
}

#[test]
fn a_private_key_is_hidden_line_by_line() {
    let begin = format!("-----BEGIN RSA {} KEY-----", "PRIVATE");
    let end = format!("-----END RSA {} KEY-----", "PRIVATE");
    let body = "MIIEowIBAAKCAQEAwJ7zQm0kq9Yd3Fh2sV8xLpT5uNcRbEaGiHoKjMlPnQrStUvW";
    let all = ["key = '''", &begin, body, body, "kJ8=", &end, "'''"];
    for hit in 0..all.len() {
        let shown = build(&all, hit, 0).lines.join("\n");
        assert!(!shown.contains("MIIE") && !shown.contains("kJ8"), "hit {hit}: {shown}");
    }
    // code that only mentions the markers is not a key
    let code = ["k = k.replace('-----BEGIN PRIVATE KEY-----', '')", "go(k);", "done();"];
    assert_eq!(build(&code, 1, 0).lines[1..], ["go(k);", "done();"]);
    // neither the beginning nor the end in sight
    let shown = build(&[body, body, body, "kJ8=", "x", "y", "z", "w"], 6, 0).lines.join("\n");
    assert!(!shown.contains("kJ8"), "{shown}");
}

#[test]
fn the_lines_around_come_with_their_numbers() {
    let src = ["a", "", "    if (x) {", "\t\tone();", "        two();", "        three();", "    }", "", "end"];
    let e = build(&src, 4, 0);
    assert_eq!((e.start, e.lines.len()), (3, 5), "blank lines at the ends are left out");
    assert_eq!(e.lines, ["if (x) {", "    one();", "    two();", "    three();", "}"]);
    assert_eq!(build(&src, 0, 0).start, 1);
    assert_eq!(build(&["only"], 0, 0), Excerpt { start: 1, lines: vec!["only".into()] });
}

#[test]
fn long_lines_and_invisible_characters_are_tamed() {
    let far = format!("ok();{}steal(data);{}", " ".repeat(500), "x();".repeat(20_000));
    let shown = build(&[&far], 0, 505).lines.remove(0);
    assert!(shown.starts_with('…') && shown.ends_with('…') && shown.contains("steal(data);"), "{shown}");
    assert!(shown.chars().count() <= MAX_LINE + 2);
    // the secret of a long line is hidden even when the window starts in the middle of it
    let long = format!("{}const password = \"{}\";{}", "a();".repeat(200), "hunter2 ".repeat(20), "b();".repeat(200));
    for at in (700..1100).step_by(7) {
        let shown = build(&[&long], 0, at).lines.remove(0);
        assert!(!shown.contains("hunter2"), "at {at}: {shown}");
    }
    assert_eq!(line("a\u{202e}b\u{200b}c\u{7}"), "a⟨U+202E⟩b⟨U+200B⟩c⟨U+0007⟩");
    assert!(line(&"ç".repeat(5_000)).chars().count() <= MAX_LINE + 1);
}
