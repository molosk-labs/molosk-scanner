//! Security rules of the scanner: injection, cryptography, configuration.
//!
//! How the expressions are written:
//!
//! - a `vuln` shows the problem in the expression itself: request data (`{{SRC}}`)
//!   reaching the dangerous call on the same line, or a setting that has only one
//!   meaning. Everything that needs a person to look at it is a `hotspot`;
//! - `View::Raw` when the expression needs what is inside a string (an LDAP filter, a
//!   URL, an interpolated value), `View::Code` when a string or a comment that merely
//!   mentions the call must not count;
//! - the first expression of a rule is in `RULES`; its other expressions, mostly the
//!   same problem in other languages, are in `VARIANTS`. Both lists follow the ids;
//! - request data is only known for the web frameworks `{{SRC}}` describes (`WEB`
//!   below), so the rules that need it stay within those languages.

use super::{ExtraDef, Variant, ALL, CODE, CONFIG, C_FAMILY, DEF, JVM, VAR};
use crate::rules::View;

// ----- language sets -----

/// Languages where `{{SRC}}` knows how request data looks.
const WEB: &[&str] = &["js", "py", "cs", "java", "kt", "scala", "groovy", "go", "php", "rb"];
const JS: &[&str] = &["js"];
const PY: &[&str] = &["py"];
const CS: &[&str] = &["cs"];
const GO: &[&str] = &["go"];
const PHP: &[&str] = &["php"];
const RB: &[&str] = &["rb"];
const CONF: &[&str] = &["conf"];
const CONF_YAML: &[&str] = &["conf", "yaml"];
const HTML: &[&str] = &["html"];
const HTML_JS: &[&str] = &["html", "js"];
const SWIFT: &[&str] = &["swift"];
const OBJC: &[&str] = &["objc"];
const DART: &[&str] = &["dart"];

// ----- groups -----

const INJECTION: &str = "Injeção";
const CRYPTO: &str = "Criptografia e transporte";
const SECRETS: &str = "Segredos no código";
const MEMORY: &str = "Memória";
const ACCESS: &str = "Access control";
const AUTH: &str = "Authentication";
const EXPOSURE: &str = "Data exposure";
const FILES: &str = "Files";
const SETTINGS: &str = "Configuration";
const BROWSER: &str = "Browser";

/// The value went through something that neutralizes it before the dangerous call.
const SANITIZED: &str = r"(?i)escape|sanitiz|encode|purify|allow_?list|whitelist";

pub const RULES: &[ExtraDef] = &[
    // ---------- injection ----------
    ExtraDef {
        id: "V010",
        kind: "vuln",
        sev: "critical",
        group: INJECTION,
        langs: JS,
        re: Some(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|replaceOne)\(\s*(?:req|request|ctx\.request)\.(?:body|query)\s*[,)]"),
        tags: &["cwe-943", "owasp-a03", "pci-6.2.4", "sonar-s5147"],
        ..DEF
    },
    ExtraDef {
        id: "V011",
        kind: "vuln",
        sev: "critical",
        group: INJECTION,
        langs: WEB,
        re: Some(r#"["'`()&|!]\((?:uid|cn|sn|sAMAccountName|mail|userPrincipalName|memberOf|member|givenName|displayName|userid|ou)=[^)\n]{0,60}?{{SRC}}"#),
        not: Some(r"(?i)escape|sanitiz|encode|filter_format|quote"),
        tags: &["cwe-90", "owasp-a03", "pci-6.2.4", "sonar-s2078"],
        ..DEF
    },
    ExtraDef {
        id: "V012",
        kind: "vuln",
        sev: "critical",
        group: INJECTION,
        langs: WEB,
        re: Some(r"\.xpath\(\s*[^)\n]*{{SRC}}"),
        not: Some(r"(?i)escape|sanitiz|quote|,\s*\w+\s*=\s*{{SRC}}"),
        tags: &["cwe-643", "owasp-a03", "pci-6.2.4", "sonar-s2091"],
        ..DEF
    },
    ExtraDef {
        id: "V013",
        kind: "vuln",
        sev: "major",
        group: INJECTION,
        langs: WEB,
        // markup inside a string, then request data concatenated or interpolated into it
        re: Some(r#"["'`][^"'`(){}=;\n]{0,60}</?(?:html|body|div|span|p|a|b|i|u|h[1-6]|td|tr|th|li|ul|ol|table|script|img|input|form|label|option|select|strong|em|pre|code|title|br|button|textarea|iframe|style|font|center|small)\b[^"'`\n]*(?:["'`]{1,2}\s*[+.,]\s*\(?\s*(?:[\w.]+\()?)?{{SRC}}"#),
        not: Some(r"(?i)escape|sanitiz|encode|purify|htmlspecialchars|htmlentities|strip_tags|bleach|parseInt|parseFloat|Number\(|Integer\.|intval|\bint\(|\bfloat\("),
        tags: &["cwe-79", "cwe-91", "owasp-a03", "pci-6.2.4", "sonar-s5131", "coverity-xss", "coverity-xml_injection"],
        ..DEF
    },
    ExtraDef {
        id: "V014",
        kind: "vuln",
        sev: "major",
        group: ACCESS,
        langs: JS,
        re: Some(r"(?:\bfetch|\baxios(?:\.(?:get|post|put|delete|head|patch|request))?|\bgot(?:\.(?:get|post|put|delete|stream))?|\bneedle(?:\.(?:get|post))?|\bsuperagent\.(?:get|post|put|del)|\bhttps?\.(?:get|request)|\bundici\.(?:request|fetch)|\brequest(?:\.(?:get|post))?)\(\s*(?:`\$\{\s*)?{{SRC}}"),
        not: Some(r"(?i)allow_?list|whitelist|is_?safe|sanitiz|trusted"),
        tags: &["cwe-918", "owasp-a10", "pci-6.2.4", "sonar-s5144"],
        ..DEF
    },
    ExtraDef {
        id: "V015",
        kind: "vuln",
        sev: "major",
        group: ACCESS,
        langs: WEB,
        re: Some(r#"(?:\b(?:redirect|Redirect|RedirectPermanent|sendRedirect|redirect_to|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectView|RedirectResponse)\s*\(?\s*(?:\d{3}\s*,\s*|\w+\s*,\s*\w+\s*,\s*|[\w.]+\s*,\s*)?|["']redirect:["']\s*\+\s*){{SRC}}"#),
        not: Some(r#"(?i)is_safe_url|url_has_allowed_host|IsLocalUrl|allow_?list|whitelist|is_?safe|sanitiz|startsWith\(\s*["']/"#),
        tags: &["cwe-601", "owasp-a01", "pci-6.2.4", "sonar-s5146"],
        ..DEF
    },
    ExtraDef {
        id: "V016",
        kind: "vuln",
        sev: "critical",
        group: INJECTION,
        langs: JS,
        re: Some(r"(?:\beval\(|\bnew\s+Function\()\s*[^)\n]*{{SRC}}|(?:\bvm\.(?:runInThisContext|runInNewContext|runInContext|compileFunction)\(|\bnew\s+vm\.Script\(|\b(?:require|import)\()\s*[^,)\n]*{{SRC}}|\bset(?:Timeout|Interval)\(\s*{{SRC}}"),
        not: Some(r"(?i)allow_?list|whitelist|sanitiz|JSON\.parse"),
        tags: &["cwe-94", "cwe-95", "owasp-a03", "pci-6.2.4", "sonar-s5334"],
        ..DEF
    },
    ExtraDef {
        id: "V017",
        kind: "vuln",
        sev: "critical",
        group: INJECTION,
        langs: PY,
        re: Some(r"\brender_template_string\(\s*[^,)\n]*{{SRC}}|\b(?:jinja2\.)?Template\(\s*{{SRC}}|\.from_string\(\s*{{SRC}}"),
        tags: &["cwe-1336", "cwe-94", "owasp-a03", "pci-6.2.4"],
        ..DEF
    },
    // ---------- authentication ----------
    ExtraDef {
        id: "V020",
        kind: "vuln",
        sev: "critical",
        group: AUTH,
        langs: CODE,
        re: Some(r#"(?i)\balgorithms?["']?\s*(?:=>|[:=])\s*[\[({]?\s*["']none["']"#),
        file_has: Some(r"(?i)jwt|jose|jsonwebtoken"),
        tags: &["cwe-347", "owasp-a02", "sonar-s5659"],
        ..DEF
    },
    // ---------- secrets ----------
    ExtraDef {
        id: "V021",
        kind: "vuln",
        sev: "critical",
        group: SECRETS,
        langs: ALL,
        // starts at "://" so that the search can jump from one address to the next
        re: Some(r#"://[^\s/:@'"`<>{}\$%\\]{0,64}:[^\s/:@'"`<>{}\$%\\*]{3,64}@[A-Za-z0-9\[]"#),
        // placeholders, the same word as user and password (default accounts of a local database), and this machine
        not: Some(r"(?i)://[^:/@\s]*:(?:pass(?:word|wd)?|pwd|pw|secret|senha|token|changeme|change-me|example|sample|dummy|x{3,}|your[_-]?\w*|my[_-]?\w*|test\w*|foo|bar|redacted|placeholder)@|://(?:user(?:name)?|usuario|login|foo|bar|test\w*|example|sample|name|[a-z]):[^@\s]*@|://([^:/@\s]+):\1@|@(?:example\.|localhost\b|127\.0\.0\.1|\[::1\]|host\b|hostname\b|server\b)"),
        secret: true,
        tags: &["cwe-798", "cwe-259", "owasp-a07", "pci-8.6.2", "sonar-s2068", "coverity-hardcoded_credentials"],
        ..DEF
    },
    // ---------- memory ----------
    ExtraDef {
        id: "V022",
        kind: "vuln",
        sev: "critical",
        group: MEMORY,
        langs: C_FAMILY,
        re: Some(r"\bgets\s*\("),
        view: View::Code,
        tags: &["cwe-242", "cwe-120", "cert-msc24-c", "cert-str31-c", "misra-c2012-21.6"],
        ..DEF
    },
    ExtraDef {
        id: "V023",
        kind: "vuln",
        sev: "major",
        group: MEMORY,
        langs: C_FAMILY,
        // the format comes straight from the command line or from the environment
        re: Some(r"\b(?:printf|vprintf|wprintf|NSLog)\s*\(\s*(?:argv\s*\[|optarg\b|getenv\s*\(|envp\s*\[)|\b(?:fprintf|dprintf|vfprintf|syslog|sprintf)\s*\(\s*[^,()\n]+,\s*(?:argv\s*\[|optarg\b|getenv\s*\(|envp\s*\[)|\bsnprintf\s*\(\s*[^,()\n]+,\s*(?:[^,()\n]|\([^()\n]*\))+,\s*(?:argv\s*\[|optarg\b|getenv\s*\(|envp\s*\[)"),
        view: View::Code,
        tags: &["cwe-134", "cert-fio30-c", "iso17961-usrfmt"],
        ..DEF
    },
    // ---------- cryptography and transport ----------
    ExtraDef {
        id: "V024",
        kind: "vuln",
        sev: "major",
        group: CRYPTO,
        langs: CODE,
        re: Some(r#"\bSslProtocols\.(?:Ssl2|Ssl3|Tls|Tls11)\b|\bSecurityProtocolType\.(?:Ssl3|Tls|Tls11)\b|\b(?:Min|Max)Version\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b|\bssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b|=\s*ssl\.TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)\b|\bTlsVersion\.(?:SSL_3_0|TLS_1_0|TLS_1_1)\b|\b(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\b|_(?:min|max)_proto_version\(\s*\w+\s*,\s*(?:SSL3|TLS1|TLS1_1)_VERSION\b|\bCURL_SSLVERSION_(?:SSLv2|SSLv3|TLSv1_0|TLSv1_1)\b|\bSTREAM_CRYPTO_METHOD_(?:SSLv2|SSLv3|TLSv1_0|TLSv1_1)_(?:CLIENT|SERVER)\b|\bOpenSSL::SSL::(?:SSL2|SSL3|TLS1|TLS1_1)_VERSION\b|\bkTLSProtocol11?\b|\bkSSLProtocol(?:2|3)\b|\btls_protocol_version_t\.TLSv1[01]\b|\bminVersion\s*:\s*["']TLSv1(?:\.1)?["']|\bsecureProtocol\s*:\s*["'](?:SSLv2|SSLv3|TLSv1|TLSv1_1)_method["']|\bSSLContext\.getInstance\(\s*"(?:SSL|SSLv2|SSLv3|TLSv1|TLSv1\.1)"\s*\)|\bssl_version\s*[:=]\s*:?["']?(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b|\s--(?:sslv2|sslv3|tlsv1\.0|tlsv1\.1)\b"#),
        tags: &["cwe-326", "cwe-327", "owasp-a02", "owasp-m5", "pci-4.2.1", "sonar-s4423"],
        ..DEF
    },
    ExtraDef {
        id: "V025",
        kind: "vuln",
        sev: "major",
        group: CRYPTO,
        langs: CODE,
        re: Some(r#"\bmodulusLength\s*:\s*(?:512|768|1024|1536)\b|\b(?:RSA|DSA)\.generate\(\s*(?:bits\s*=\s*)?(?:512|768|1024|1536)\b|\bnew\s+RSAKeyGenParameterSpec\(\s*(?:512|768|1024|1536)\b|\bnew\s+(?:RSA|DSA)CryptoServiceProvider\(\s*(?:512|768|1024|1536)\s*\)|\b(?:RSA|DSA)\.Create\(\s*(?:512|768|1024|1536)\s*\)|\brsa\.GenerateKey\(\s*[^,\n]+,\s*(?:512|768|1024|1536)\s*\)|["']private_key_bits["']\s*=>\s*(?:512|768|1024|1536)\b|\bOpenSSL::PKey::(?:RSA|DSA|DH)\.(?:new|generate)\(\s*(?:512|768|1024|1536)\b|\bRSA_generate_key(?:_ex)?\(\s*(?:\w+\s*,\s*)?(?:512|768|1024|1536)\s*,|\bEVP_PKEY_CTX_set_(?:rsa_keygen_bits|dsa_paramgen_bits|dh_paramgen_prime_len)\(\s*\w+\s*,\s*(?:512|768|1024|1536)\s*\)|\bopenssl\s+(?:genrsa|dhparam|dsaparam)\b[^\n|;&]*\s(?:512|768|1024|1536)\b|\bssh-keygen\b[^\n|;&]*\s-b\s*(?:512|768|1024|1536)\b|\bopenssl\s+req\b[^\n|;&]*\brsa:(?:512|768|1024|1536)\b"#),
        tags: &["cwe-326", "owasp-a02", "sonar-s4426"],
        ..DEF
    },
    ExtraDef {
        id: "V026",
        kind: "vuln",
        sev: "critical",
        group: SECRETS,
        langs: CONF,
        // KEY=value of .env, .properties, .ini and the like; the name ends with the word,
        // which leaves out the settings about a secret (its policy, its file, its page)
        re: Some(r##"(?i)^\s*(?:export\s+)?[\w.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key)\s*[=:]\s*["']?[^\s'"#${}<>%]{8,}["']?\s*$"##),
        not: Some(CONFIG_PLACEHOLDER),
        secret: true,
        tags: &["cwe-798", "cwe-260", "owasp-a07", "pci-8.6.2", "sonar-s2068", "coverity-hardcoded_credentials"],
        ..DEF
    },
    // ---------- hotspots: injection ----------
    ExtraDef {
        id: "H021",
        kind: "hotspot",
        sev: "major",
        group: INJECTION,
        langs: JS,
        re: Some(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndRemove|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists)\(\s*\{[^\n]*:\s*(?:req|request)\.(?:body|query)\.\w+"),
        not: Some(r"(?i)\bwhere\s*:|String\(|Number\(|parseInt|parseFloat|ObjectId|sanitiz|toString\(\)|\$eq"),
        tags: &["cwe-943", "owasp-a03", "sonar-s5147"],
        ..DEF
    },
    ExtraDef {
        id: "H022",
        kind: "hotspot",
        sev: "minor",
        group: INJECTION,
        langs: WEB,
        re: Some(r"\b(?:console|logger|log|logging|Log|LOG|LOGGER|_logger|_log|slog|logrus|zap|winston|pino|Rails\.logger|Logger|app\.logger|current_app\.logger)\.(?:trace|debug|info|warn|warning|error|fatal|critical|exception|log|Trace|Debug|Info|Warn|Warning|Error|Fatal|Print|Printf|Println|Infof|Warnf|Errorf|Debugf|Fatalf|LogTrace|LogDebug|LogInformation|LogWarning|LogError|LogCritical|Information|Verbose)[ (]\s*[^;\n]*{{SRC}}"),
        not: Some(r"(?i)JSON\.stringify|json\.dumps|replace|sanitiz|escape|encode|strip|\(\s*\{"),
        tags: &["cwe-117", "owasp-a09", "sonar-s5145"],
        ..DEF
    },
    ExtraDef {
        id: "H023",
        kind: "hotspot",
        sev: "minor",
        group: INJECTION,
        langs: WEB,
        re: Some(r"(?:\b(?:setHeader|addHeader|set_header|add_header|AppendHeader|AddHeader)\(|\bres(?:ponse)?\.(?:header|set|append)\(|\.[hH]eaders\.(?:set|append|add|Add|Append)\(|\.Header\(\)\.(?:Set|Add)\(|\b(?:resp|response|res|rv)\.headers\[[^\]\n]+\]\s*=)\s*[^;\n]*{{SRC}}"),
        not: Some(r"(?i)location|Access-Control|encodeURI|escape|sanitiz|replace\("),
        tags: &["cwe-113", "owasp-a03", "sonar-s5167"],
        ..DEF
    },
    // ---------- hotspots: access control ----------
    ExtraDef {
        id: "H024",
        kind: "hotspot",
        sev: "major",
        group: ACCESS,
        langs: PY,
        re: Some(r#"@csrf_exempt\b|\bWTF_CSRF_(?:ENABLED|CHECK_DEFAULT)["']?\s*\]?\s*=\s*False\b|\bcsrf\.exempt\b|\bCSRF_ENABLED\s*=\s*False\b"#),
        tags: &["cwe-352", "owasp-a01", "pci-6.2.4", "sonar-s4502"],
        ..DEF
    },
    ExtraDef {
        id: "H025",
        kind: "hotspot",
        sev: "minor",
        group: ACCESS,
        langs: ALL,
        re: Some(r#"(?i)Access-Control-Allow-Origin["']?\s*[,:=)]?\s*["']?\s*\*"#),
        tags: &["cwe-942", "cwe-346", "owasp-a05", "sonar-s5122"],
        ..DEF
    },
    ExtraDef {
        id: "H026",
        kind: "hotspot",
        sev: "minor",
        group: AUTH,
        langs: CODE,
        re: Some(r#"(?i:\bhttp_?only)["']?\s*(?:=>|[:=])\s*(?:false|False|0)\b|(?i:cookie)[^\n]*\b(?i:secure)["']?\s*(?:=>|[:=])\s*(?:false|False|0)\b|\b(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE)\s*=\s*False\b|\.set(?:Secure|HttpOnly)\(\s*false\s*\)|\bCookieSecurePolicy\.None\b"#),
        tags: &["cwe-614", "cwe-1004", "owasp-a05", "sonar-s2092", "sonar-s3330", "coverity-insecure_cookie"],
        ..DEF
    },
    ExtraDef {
        id: "H027",
        kind: "hotspot",
        sev: "minor",
        group: ACCESS,
        langs: JVM,
        re: Some(r#"\.anyRequest\(\)\s*\.permitAll\(\)|\b(?:antMatchers|mvcMatchers|requestMatchers)\(\s*"/\*\*"\s*\)\s*\.permitAll\(\)|\.ignoring\(\)\s*\.(?:antMatchers|mvcMatchers|requestMatchers)\(\s*"/\*\*""#),
        multi: true,
        tags: &["cwe-306", "cwe-862", "owasp-a01"],
        ..DEF
    },
    ExtraDef {
        id: "H028",
        kind: "hotspot",
        sev: "major",
        group: AUTH,
        langs: CS,
        re: Some(r"\bValidate(?:Issuer|Audience|Lifetime)\s*=\s*false\b|\bRequire(?:ExpirationTime|HttpsMetadata|Audience)\s*=\s*false\b"),
        view: View::Code,
        tags: &["cwe-287", "cwe-345", "owasp-a07"],
        ..DEF
    },
    // ---------- hotspots: data exposure ----------
    ExtraDef {
        id: "H029",
        kind: "hotspot",
        sev: "major",
        group: EXPOSURE,
        langs: CODE,
        // on the code view: a message that only mentions the word "password" does not count
        re: Some(r"(?i)\b(?:console\.(?:log|info|debug|warn|error|trace)|print(?:ln|f)?|System\.(?:out|err)\.print(?:ln|f)?|Console\.(?:Error\.)?Write(?:Line)?|Debug\.(?:Write(?:Line)?|Log(?:Error|Warning)?|Print)|Trace\.Write(?:Line)?|NSLog|os_log|Log\.[dievw]|Timber\.[dievw]|(?:\w*log(?:ger|ging)?|Rails\.logger)\.(?:trace|debug|info|warn(?:ing)?|error|fatal|critical|exception|log|printf?|println|infof|warnf|errorf|debugf|log(?:trace|debug|information|warning|error|critical)|information|verbose)|fmt\.f?print(?:ln|f)?|error_log|var_dump|print_r|debugPrint|puts)\b\s*\(?[^;\n]*[\s(,+&.\$@:{\[]\$?(?:password|passwd|senha|passphrase|secret(?:[_-]?key)?|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|bearer[_-]?token|private[_-]?key|credit[_-]?card|card[_-]?number|cvv|cvc|ssn)\b"),
        not: Some(r"(?i)mask|redact|obfuscat|\.(?:length|size|count|len|name|id|kind|type|namespace|metadata|expir\w*)\b|\blen\(|hash|encrypt|is(?:null|empty|blank|valid|set|present)|typeof|required|missing|invalid|expired|policy|strength"),
        view: View::Code,
        tags: &["cwe-532", "owasp-a09", "coverity-sensitive_data_leak"],
        ..DEF
    },
    ExtraDef {
        id: "H030",
        kind: "hotspot",
        sev: "minor",
        group: EXPOSURE,
        langs: JS,
        re: Some(r"\bres\.(?:status\(\s*\w+\s*\)\.)?(?:send|json|end|write)\(\s*(?:err|error|e|ex|exception)\s*\)|\bres\.(?:status\(\s*\w+\s*\)\.)?(?:send|json|end|write|render)\([^;\n]*\b(?:err|error|e|ex|exception)\.stack\b"),
        view: View::Code,
        tags: &["cwe-209"],
        ..DEF
    },
    // ---------- hotspots: files ----------
    ExtraDef {
        id: "H031",
        kind: "hotspot",
        sev: "major",
        group: FILES,
        langs: JS,
        re: Some(r"\.mv\(\s*[^;\n]*\.name\b|\bcb\(\s*null\s*,\s*[^;\n]*\.originalname\b|\b(?:fs\.\w+|path\.(?:join|resolve)|createWriteStream)\(\s*[^;\n]*\.(?:originalname|originalFilename)\b"),
        not: Some(r"(?i)basename|sanitiz|extname"),
        view: View::Code,
        tags: &["cwe-434", "cwe-73", "owasp-a04"],
        ..DEF
    },
    ExtraDef {
        id: "H032",
        kind: "hotspot",
        sev: "major",
        group: MEMORY,
        langs: C_FAMILY,
        re: Some(r"\b(?:strcpy|strcat|wcscpy|wcscat|stpcpy|lstrcpy[AW]?|lstrcat[AW]?|_tcscpy|_tcscat|_mbscpy|_mbscat|sprintf|vsprintf|wsprintf[AW]?)\s*\(|\b(?:memcpy|strncpy)\s*\([^;\n]*\bstrlen\s*\("),
        // copying a literal into a buffer is the one case that is easy to get right
        not: Some(r#"\b(?:strcpy|strcat|wcscpy|wcscat)\s*\(\s*[^,\n]+,\s*L?"[^"\n]*"\s*\)"#),
        view: View::Code,
        tags: &["cwe-120", "cwe-676", "cert-str31-c", "cert-str07-c"],
        ..DEF
    },
    ExtraDef {
        id: "H033",
        kind: "hotspot",
        sev: "minor",
        group: FILES,
        langs: C_FAMILY,
        re: Some(r"\b(?:mktemp|tmpnam|tempnam|tmpnam_r|_mktemp|_tempnam|_tmpnam)\s*\("),
        view: View::Code,
        tags: &["cwe-377", "sonar-s5443"],
        ..DEF
    },
    // ---------- hotspots: authentication ----------
    ExtraDef {
        id: "H034",
        kind: "hotspot",
        sev: "major",
        group: AUTH,
        langs: CODE,
        // a fast hash applied to something named password
        re: Some(r"(?i)\b(?:md5|sha1|sha224|sha256|sha384|sha512)(?:\.\w+|::\w+|\w*)?\s*\(\s*(?:[^;\n)]*[\s(,.\$@&*+\[])?\$?(?:password|passwd|senha|passphrase|pwd)\b"),
        not: Some(r"(?i)hmac|pbkdf2|bcrypt|scrypt|argon|hkdf"),
        view: View::Code,
        tags: &["cwe-916", "cwe-328", "owasp-a02", "owasp-m10", "pci-8.3.2", "sonar-s5344", "coverity-weak_password_hash"],
        ..DEF
    },
    ExtraDef {
        id: "H035",
        kind: "hotspot",
        sev: "minor",
        group: EXPOSURE,
        langs: JS,
        re: Some(r#"(?i)\b(?:localStorage|sessionStorage|AsyncStorage)\.setItem\(\s*["'`][^"'`\n]*(?:token|password|passwd|secret|jwt|credential|api[_-]?key|senha)[^"'`\n]*["'`]|\bdocument\.cookie\s*=\s*[^;\n]*(?:token|password|jwt|secret)"#),
        tags: &["cwe-312", "cwe-922", "owasp-m9", "coverity-unencrypted_sensitive_data"],
        ..DEF
    },
    // ---------- hotspots: configuration ----------
    ExtraDef {
        id: "H036",
        kind: "hotspot",
        sev: "major",
        group: CRYPTO,
        langs: CONF,
        re: Some(r#"\bandroid:usesCleartextTraffic\s*=\s*"true"|\bcleartextTrafficPermitted\s*=\s*"true""#),
        tags: &["cwe-319", "owasp-m5", "pci-4.2.1", "sonar-s5332"],
        ..DEF
    },
    ExtraDef {
        id: "H037",
        kind: "hotspot",
        sev: "minor",
        group: SETTINGS,
        langs: CONF,
        re: Some(r#"\bandroid:(?:debuggable|allowBackup)\s*=\s*"true""#),
        tags: &["cwe-489", "cwe-926", "owasp-m8"],
        ..DEF
    },
    ExtraDef {
        id: "H038",
        kind: "hotspot",
        sev: "major",
        group: SETTINGS,
        langs: CONF,
        // web.config
        re: Some(r#"(?i)<customErrors\b[^>\n]*\bmode\s*=\s*"Off"|<compilation\b[^>\n]*\bdebug\s*=\s*"true"|\bvalidateRequest\s*=\s*"false"|\benableViewStateMac\s*=\s*"false"|\benableEventValidation\s*=\s*"false"|\bviewStateEncryptionMode\s*=\s*"Never"|<trace\b[^>\n]*\benabled\s*=\s*"true"|<authentication\b[^>\n]*\bmode\s*=\s*"None"|<forms\b[^>\n]*\bprotection\s*=\s*"None"|<directoryBrowse\b[^>\n]*\benabled\s*=\s*"true""#),
        tags: &["owasp-a05"],
        ..DEF
    },
    ExtraDef {
        id: "H039",
        kind: "hotspot",
        sev: "major",
        group: INJECTION,
        langs: JS,
        re: Some(r"\.(?:create|insertMany|bulkCreate|build|insertOne|upsert)\(\s*(?:req|request)\.body\s*[,)]|\.(?:update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|findOneAndReplace|replaceOne)\(\s*[^,\n]+,\s*(?:\{\s*\$set\s*:\s*)?(?:req|request)\.body\s*[,})]|\bnew\s+[A-Z]\w*\(\s*(?:req|request)\.body\s*\)\s*\.save\(|\bObject\.assign\(\s*[\w.]+\s*,\s*(?:req|request)\.body\s*\)|\.(?:update|set|assign|merge)\(\s*(?:req|request)\.body\s*\)"),
        not: Some(r"(?i)\bres\.set\(|pick\(|omit\(|sanitiz|validat|hmac|hash|digest|signature"),
        tags: &["cwe-915", "owasp-a08"],
        ..DEF
    },
    // ---------- hotspots: browser ----------
    ExtraDef {
        id: "H040",
        kind: "hotspot",
        sev: "major",
        group: BROWSER,
        langs: HTML_JS,
        re: Some(r#"\.postMessage\(\s*[^;\n]*,\s*["']\*["']\s*[,)]"#),
        tags: &["cwe-345", "cwe-346", "sonar-s2819"],
        ..DEF
    },
    ExtraDef {
        id: "H041",
        kind: "hotspot",
        sev: "minor",
        group: BROWSER,
        langs: HTML_JS,
        re: Some(r#"<a\b[^<>]*\btarget\s*=\s*["']_blank["'][^<>]*>"#),
        not: Some(r#"(?i)\brel\s*=\s*["'{][^"'}\n]*no(?:opener|referrer)"#),
        multi: true,
        tags: &["cwe-1022", "sonar-s5148"],
        ..DEF
    },
    ExtraDef {
        id: "H042",
        kind: "hotspot",
        sev: "minor",
        group: BROWSER,
        langs: HTML_JS,
        re: Some(r#"<script\b[^<>]*\bsrc\s*=\s*["'](?:https?:)?//[^"'\s<>]+["'][^<>]*>"#),
        // services that change the file behind the same address cannot be pinned
        not: Some(r"(?i)\bintegrity\s*=|googletagmanager\.com|google-analytics\.com|maps\.googleapis\.com|google\.com/recaptcha|gstatic\.com/recaptcha|js\.stripe\.com|clarity\.ms|connect\.facebook\.net|platform\.twitter\.com|hcaptcha\.com|challenges\.cloudflare\.com|paypal\.com/sdk|apis\.google\.com|accounts\.google\.com|//localhost|//127\.0\.0\.1"),
        multi: true,
        tags: &["cwe-353", "owasp-a08", "sonar-s5725"],
        ..DEF
    },
    ExtraDef {
        id: "H043",
        kind: "hotspot",
        sev: "major",
        group: SETTINGS,
        langs: JVM,
        re: Some(r"\.addJavascriptInterface\s*\(|\bsetAllow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)\(\s*true\s*\)|\ballow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*=\s*true\b|\bsetWebContentsDebuggingEnabled\(\s*true\s*\)"),
        view: View::Code,
        tags: &["cwe-749", "owasp-m8"],
        ..DEF
    },
    ExtraDef {
        id: "H044",
        kind: "hotspot",
        sev: "minor",
        group: FILES,
        langs: C_FAMILY,
        // the same name checked and then used: the file may have been swapped in between
        re: Some(r"\b(?:access|stat|lstat)\s*\(\s*(\w+)\s*,[^;{}]*\)[^;]*[;{][^}]{0,400}?\b(?:fopen|open|chmod|chown|unlink|rename|remove|mkdir)\s*\(\s*\1\s*[,)]"),
        file_has: Some(r"\b(?:access|stat|lstat)\s*\("),
        view: View::Code,
        multi: true,
        tags: &["cwe-367", "cert-fio45-c", "coverity-toctou"],
        ..DEF
    },
    ExtraDef {
        id: "H045",
        kind: "hotspot",
        sev: "minor",
        group: SETTINGS,
        langs: CODE,
        re: Some(r#"["'`](?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{1,5})?["'`]|["'`][a-z][a-z0-9+.-]*://(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}(?::\d{1,5})?[/"'`]"#),
        // this machine, masks, documentation ranges, and four numbers that are a version
        not: Some(r#"(?i)["'`/](?:127\.|0\.0\.0\.0|255\.|169\.254\.|22[4-9]\.|23\d\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)|["'`]\d\.\d\.\d\.\d["'`]|\.0(?::\d+)?["'`]|version|assembly|culture|mask|subnet|cidr"#),
        max: 2,
        tags: &["sonar-s1313"],
        ..DEF
    },
    ExtraDef {
        id: "H057",
        kind: "hotspot",
        sev: "major",
        group: MEMORY,
        langs: C_FAMILY,
        // the format is a variable; constants written in capitals are left alone
        re: Some(r"\b(?:printf|vprintf|wprintf)\s*\(\s*[a-z_]\w*(?:\.c_str\(\))?\s*\)|\b(?:fprintf|dprintf|vfprintf|syslog|sprintf)\s*\(\s*[^,()\n]+,\s*[a-z_]\w*(?:\.c_str\(\))?\s*\)|\bsnprintf\s*\(\s*[^,()\n]+,\s*(?:[^,()\n]|\([^()\n]*\))+,\s*[a-z_]\w*(?:\.c_str\(\))?\s*\)|\bNSLog\s*\(\s*[a-z_]\w*\s*\)"),
        // straight from the command line or the environment it is V023
        not: Some(r"\(\s*(?:[^,()\n]+,\s*){0,2}(?:optarg\b)"),
        view: View::Code,
        tags: &["cwe-134", "cert-fio30-c", "iso17961-usrfmt"],
        ..DEF
    },
    // ---------- hotspots: cryptography ----------
    ExtraDef {
        id: "H048",
        kind: "hotspot",
        sev: "major",
        group: CRYPTO,
        langs: CODE,
        re: Some(r#"(?i)\b\w*salt\s*(?::=|=|:)\s*(?:b|@)?["'][^"'\n{}\$<%]{2,}["']|\bnew\s+IvParameterSpec\(\s*(?:new\s+byte\[\s*\d+\s*\]\s*\)|"[^"\n]+"\.getBytes|\w+\.getBytes\()|\.IV\s*=\s*(?:new\s+byte\[\s*\d+\s*\]\s*;|Encoding\.\w+\.GetBytes\(\s*")|\b(?:iv|nonce)\s*(?::=|=)\s*(?:Buffer\.from\(\s*["'][^"'\n]+["']|b?["'][^"'\n{}\$<%]{8,}["']|\[\]byte\(\s*"[^"\n]+"\s*\))"#),
        not: Some(r"(?i)getenv|environ|process\.env|config\.|example|placeholder"),
        tags: &["cwe-329", "cwe-760", "cwe-1204", "owasp-a02", "sonar-s3329", "sonar-s2053"],
        ..DEF
    },
    ExtraDef {
        id: "H049",
        kind: "hotspot",
        sev: "major",
        group: INJECTION,
        langs: JS,
        re: Some(r"\bnew\s+RegExp\(\s*[^)\n]*{{SRC}}"),
        not: Some(r"(?i)escape|quote"),
        tags: &["cwe-1333", "cwe-400", "sonar-s2631"],
        ..DEF
    },
    ExtraDef {
        id: "H050",
        kind: "hotspot",
        sev: "major",
        group: FILES,
        langs: JVM,
        // the name inside the archive decides where the file is written
        re: Some(r"\b(?:new\s+File|Paths\.get|Path\.of)\(\s*[^;\n]*\b\w*[eE]ntry\w*\.(?:getName\(\)|name\b)|\.resolve\(\s*\w*[eE]ntry\w*\.(?:getName\(\)|name\b)"),
        file_has: Some(r"Zip(?:Entry|InputStream|File)|TarArchive|JarEntry|ArchiveEntry"),
        file_not: Some(r"getCanonicalPath|getCanonicalFile|canonicalPath|\.normalize\(\)|toRealPath"),
        view: View::Code,
        tags: &["cwe-22", "cwe-409", "sonar-s5042"],
        ..DEF
    },
    ExtraDef {
        id: "H051",
        kind: "hotspot",
        sev: "major",
        group: INJECTION,
        langs: CODE,
        re: Some(r#"["'`()&|!]\((?:uid|cn|sn|sAMAccountName|mail|userPrincipalName|memberOf|member|givenName|userid)=(?:["'`]\s*(?:\+|\.)\s*[A-Za-z_\$@]|\$\{|#\{|\{[A-Za-z_]|\$[A-Za-z_])"#),
        // with request data on the line it is V011
        not: Some(r"(?i)escape|sanitiz|encode|filter_format|quote|{{SRC}}"),
        tags: &["cwe-90", "owasp-a03", "pci-6.2.4", "sonar-s2078"],
        ..DEF
    },
    ExtraDef {
        id: "H052",
        kind: "hotspot",
        sev: "major",
        group: INJECTION,
        langs: CODE,
        re: Some(r#"["'`][^"'`\n]*/[\w:*@.-]+\[[^\]"'`\n]*[=,]\s*['"]?(?:["'`]\s*(?:\+|\.)\s*[A-Za-z_\$@]|\$\{|#\{|\{[A-Za-z_]|\$[A-Za-z_])"#),
        // browser automation builds locators this way and nobody else writes the page; with request data it is V012
        not: Some(r"(?i)escape|sanitiz|quote|By\.xpath|find_elements?|driver\.|selenium|\bcy\.|\$x\(|locator\(|{{SRC}}"),
        tags: &["cwe-643", "owasp-a03", "pci-6.2.4", "sonar-s2091"],
        ..DEF
    },
    ExtraDef {
        id: "H053",
        kind: "hotspot",
        sev: "minor",
        group: EXPOSURE,
        langs: CODE,
        re: Some(r#"(?i)(?:\w\?(?:[^\n]*&)?|\?)(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret)=(?:["'`]\s*(?:\+|\.)\s*[A-Za-z_\$@]|\$\{|#\{|\{[A-Za-z_]|\$[A-Za-z_]|%s|%@)"#),
        tags: &["cwe-598"],
        ..DEF
    },
    ExtraDef {
        id: "H054",
        kind: "hotspot",
        sev: "minor",
        group: CRYPTO,
        langs: PY,
        re: Some(r"\bftplib\.FTP\(|\btelnetlib\.Telnet\(|\bpoplib\.POP3\(|\bimaplib\.IMAP4\("),
        view: View::Code,
        tags: &["cwe-319", "owasp-a02", "owasp-m5", "pci-4.2.1", "sonar-s5332"],
        ..DEF
    },
    ExtraDef {
        id: "H056",
        kind: "hotspot",
        sev: "major",
        group: INJECTION,
        langs: PY,
        re: Some(r"\bautoescape\s*=\s*False\b"),
        view: View::Code,
        tags: &["cwe-79", "owasp-a03", "sonar-s5247"],
        ..DEF
    },
];

/// Values that are not a secret: placeholders, paths, addresses, numbers, and keys
/// that only describe a secret (its name, its file, how long it lives).
const CONFIG_PLACEHOLDER: &str = r#"(?i)[=:]\s*["']?(?:changeme|change[_-]me|example|sample|dummy|placeholder|your|my[_-]|xxx|\*|todo|none\b|null\b|true\b|false\b|test|secret\b|password\b|default|redacted|fake|replace|insert|enter|<|/|\.{1,2}/|~|https?://|[a-z]:\\|\d+["']?\s*$)|(?:file|path|url|uri|name|header|prefix|ttl|expir\w*|lifetime|timeout|duration|length|rounds|algorithm|type|endpoint|field|param|key[_-]?id|id|issuer|audience|scheme|enabled?|required)\s*[=:]"#;

pub const VARIANTS: &[Variant] = &[
    // ----- V010: NoSQL injection -----
    Variant { rule: "V010", langs: WEB, re: r#"\$where["']?\s*(?:=>|[:=,])\s*[^\n]*{{SRC}}"#, ..VAR },
    Variant { rule: "V010", langs: &["java", "kt", "scala", "groovy", "cs"], re: r"\b(?:BasicDBObject|Document|BsonDocument)\.(?:parse|Parse)\(\s*[^)\n]*{{SRC}}|\bnew\s+BasicQuery\(\s*[^)\n]*{{SRC}}", ..VAR },
    Variant {
        rule: "V010",
        langs: PY,
        re: r"\.(?:find|find_one|find_one_and_update|find_one_and_delete|update_one|update_many|delete_one|delete_many|count_documents)\(\s*(?:request\.(?:json|args|form|values)\s*[,)]|request\.get_json\(\)\s*[,)]|json\.loads\(\s*request\.)",
        ..VAR
    },
    Variant {
        rule: "V010",
        langs: PHP,
        // in PHP a request field can arrive as an array, operators included
        re: r"->(?:find|findOne|updateOne|updateMany|deleteOne|deleteMany|count|countDocuments|findOneAndUpdate)\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*[,)]|\[[^\]\n]*=>\s*\$_(?:GET|POST|REQUEST|COOKIE)\[)",
        file_has: Some(r"(?i)mongo"),
        ..VAR
    },
    // ----- V012: XPath injection -----
    Variant { rule: "V012", langs: CS, re: r"(?:\.(?:SelectNodes|SelectSingleNode|XPathSelectElements?|XPathEvaluate)|\bXPathExpression\.Compile)\(\s*[^)\n]*{{SRC}}", not: Some(r"(?i)escape|sanitiz|quote"), ..VAR },
    Variant { rule: "V012", langs: JVM, re: r"(?i:xpath)\w*\.(?:evaluate|compile)\(\s*[^)\n]*{{SRC}}", not: Some(r"(?i)escape|sanitiz|quote"), ..VAR },
    Variant { rule: "V012", langs: JS, re: r"\bxpath\.(?:select1?|evaluate|parse)\(\s*[^)\n]*{{SRC}}", not: Some(r"(?i)escape|sanitiz|quote"), ..VAR },
    Variant { rule: "V012", langs: PHP, re: r"->xpath\(\s*[^)\n]*{{SRC}}", not: Some(r"(?i)escape|sanitiz|quote"), ..VAR },
    Variant { rule: "V012", langs: PHP, re: r"->(?:query|evaluate)\(\s*[^)\n]*{{SRC}}", not: Some(r"(?i)escape|sanitiz|quote"), file_has: Some(r"DOMXPath"), ..VAR },
    Variant { rule: "V012", langs: GO, re: r"\b(?:xpath\.(?:Compile|MustCompile)|xmlquery\.(?:Find|FindOne|Query|QueryAll)|htmlquery\.(?:Find|FindOne|Query|QueryAll))\(\s*[^\n]*{{SRC}}", not: Some(r"(?i)escape|sanitiz|quote"), ..VAR },
    // ----- V013: page or XML built with request data -----
    Variant {
        rule: "V013",
        langs: WEB,
        // any element, when the closing tag is on the same line
        re: r#"["'`][^"'`(){}=;\n]{0,60}<[A-Za-z_][\w:.-]*>[^"'`\n<]*(?:["'`]{1,2}\s*[+.]\s*\(?\s*(?:[\w.]+\()?)?{{SRC}}[^\n]*</[A-Za-z_][\w:.-]*>"#,
        not: Some(r"(?i)escape|sanitiz|encode|purify|htmlspecialchars|htmlentities|strip_tags|bleach|parseInt|parseFloat|Number\(|Integer\.|intval|\bint\(|\bfloat\("),
        ..VAR
    },
    // request data written straight to the response; the whole body sent back is JSON, a field of it is a page
    Variant { rule: "V013", langs: JS, re: r"\bres\.(?:send|write|end)\(\s*{{SRC}}\s*(?:\.\w|\[)", not: Some(SANITIZED), ..VAR },
    Variant { rule: "V013", langs: PY, re: r"\b(?:HttpResponse|make_response|Markup|mark_safe)\(\s*{{SRC}}", not: Some(SANITIZED), ..VAR },
    Variant { rule: "V013", langs: JVM, re: r"\.getWriter\(\)\s*\.(?:print|println|write|append)\(\s*{{SRC}}", not: Some(SANITIZED), ..VAR },
    Variant { rule: "V013", langs: CS, re: r"\bResponse\.Write(?:Async)?\(\s*{{SRC}}", not: Some(r"(?i)escape|sanitiz|encode|purify"), ..VAR },
    Variant { rule: "V013", langs: PHP, re: r"(?:\b(?:echo|print)\b\s*\(?|<\?=)\s*\$_(?:GET|POST|REQUEST|COOKIE)\[", ..VAR },
    Variant { rule: "V013", langs: GO, re: r"(?:\bfmt\.Fprint(?:f|ln)?\(\s*w\s*,|\bw\.Write\(\s*\[\]byte\(|\bio\.WriteString\(\s*w\s*,)\s*{{SRC}}", not: Some(SANITIZED), ..VAR },
    Variant { rule: "V013", langs: HTML, re: r"<%=\s*request\.getParameter\(|<%-\s*[^%\n]*{{SRC}}", not: Some(SANITIZED), ..VAR },
    // ----- V014: request to an address chosen by the client -----
    Variant { rule: "V014", langs: JS, re: r"\b(?:axios|got|request|needle)\(\s*\{[^\n]*\b(?:url|uri|baseURL)\s*:\s*{{SRC}}", ..VAR },
    Variant {
        rule: "V014",
        langs: PY,
        re: r#"\b(?:requests|httpx|urllib\.request|urllib2|urllib3)\.(?:get|post|put|delete|head|patch|options|request|urlopen|urlretrieve)\(\s*(?:["'][A-Za-z]+["']\s*,\s*)?(?:url\s*=\s*)?(?:f["']\{\s*)?{{SRC}}|\burlopen\(\s*{{SRC}}"#,
        not: Some(r"(?i)allow_?list|whitelist|is_?safe|sanitiz|trusted"),
        ..VAR
    },
    Variant {
        rule: "V014",
        langs: JVM,
        re: r"(?:new\s+)?\bURL\(\s*{{SRC}}[^\n]*\)\s*\.(?:openStream|openConnection|readText|readBytes)\(|\bURI\.create\(\s*{{SRC}}|\b(?i:restTemplate)\w*\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange|execute)\(\s*{{SRC}}|\bnew\s+Http(?:Get|Post|Put|Delete)\(\s*{{SRC}}|\.(?:url|uri)\(\s*{{SRC}}|\bJsoup\.connect\(\s*{{SRC}}",
        not: Some(r"(?i)allow_?list|whitelist|is_?safe|sanitiz|trusted"),
        ..VAR
    },
    Variant {
        rule: "V014",
        langs: CS,
        re: r"\.(?:GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|PostAsync|PutAsync|DeleteAsync|PatchAsync|DownloadString(?:Async|TaskAsync)?|DownloadData(?:Async|TaskAsync)?|DownloadFile(?:Async|TaskAsync)?|OpenRead(?:Async|TaskAsync)?|GetFromJsonAsync(?:<[^>\n]+>)?)\(\s*{{SRC}}|\bWebRequest\.Create(?:Http)?\(\s*{{SRC}}|\bnew\s+HttpRequestMessage\(\s*[^,\n]+,\s*{{SRC}}",
        not: Some(r"(?i)allow_?list|whitelist|is_?safe|sanitiz|trusted"),
        ..VAR
    },
    Variant {
        rule: "V014",
        langs: GO,
        re: r"\bhttp\.(?:Get|Head|Post|PostForm)\(\s*{{SRC}}|\bhttp\.NewRequest\(\s*[^,\n]+,\s*{{SRC}}|\bhttp\.NewRequestWithContext\(\s*[^,\n]+,\s*[^,\n]+,\s*{{SRC}}|\b(?i:client)\w*\.(?:Get|Head|Post)\(\s*{{SRC}}",
        not: Some(r"(?i)allow_?list|whitelist|is_?safe|sanitiz|trusted"),
        ..VAR
    },
    Variant { rule: "V014", langs: PHP, re: r"\bcurl_init\(\s*{{SRC}}|\bcurl_setopt\(\s*[^,\n]+,\s*CURLOPT_URL\s*,\s*{{SRC}}|\bget_headers\(\s*{{SRC}}", ..VAR },
    Variant { rule: "V014", langs: PHP, re: r#"->(?:get|post|put|delete|request)\(\s*(?:["'][A-Z]+["']\s*,\s*)?{{SRC}}"#, file_has: Some(r"GuzzleHttp|HttpClient"), ..VAR },
    Variant {
        rule: "V014",
        langs: RB,
        re: r"(?:\bNet::HTTP\.(?:get|get_response|post_form)\(\s*(?:URI(?:\.parse)?\(\s*)?|\bURI\.open\(\s*|\bHTTParty\.(?:get|post|put|delete)\(\s*|\bFaraday\.(?:get|post)\(\s*|\bRestClient\.(?:get|post)\(\s*|\bExcon\.(?:get|post)\(\s*|\bTyphoeus\.(?:get|post)\(\s*|(?:^|[^.\w])open\(\s*)params\[",
        ..VAR
    },
    // ----- V015: open redirect -----
    Variant { rule: "V015", langs: PHP, re: r#"\bheader\(\s*["']Location:\s*["']?\s*\.?\s*\{?\s*{{SRC}}"#, ..VAR },
    // ----- V016: code built from request data -----
    Variant { rule: "V016", langs: PY, re: r"(?:^|[^.\w])(?:eval|exec)\(\s*[^,)\n]*{{SRC}}|\b(?:importlib\.import_module|__import__)\(\s*[^,)\n]*{{SRC}}", not: Some(r"(?i)allow_?list|whitelist|sanitiz|literal_eval"), ..VAR },
    Variant {
        rule: "V016",
        langs: PHP,
        re: r#"(?:^|[^.\w>:\$])(?:(?:eval|assert|create_function)\(\s*[^)\n]*|call_user_func(?:_array)?\(\s*){{SRC}}|\b(?:include|include_once|require|require_once)\b\s*\(?\s*[^;\n]*{{SRC}}|\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]\n]+\]\s*\(|\bnew\s+\$_(?:GET|POST|REQUEST|COOKIE)\[|\bpreg_replace\(\s*["'][/#~|@!%][^"'\n]*[/#~|@!%][a-df-zA-Z]*e[a-zA-Z]*["']"#,
        not: Some(r"(?i)allow_?list|whitelist|in_array|basename"),
        ..VAR
    },
    Variant {
        rule: "V016",
        langs: RB,
        re: r"(?:^|[^.\w])(?:eval|instance_eval|class_eval|module_eval)\s*\(?\s*[^\n]*params\[|\bparams\[[^\]\n]+\]\.(?:constantize|safe_constantize)\b|\.(?:send|public_send|__send__)\(\s*params\[|\bObject\.const_get\(\s*params\[",
        ..VAR
    },
    Variant {
        rule: "V016",
        langs: JVM,
        re: r"\bClass\.forName\(\s*[^,)\n]*{{SRC}}|\.(?:eval|evaluate)\(\s*[^,)\n]*{{SRC}}|\.parseExpression\(\s*[^,)\n]*{{SRC}}|\bOgnl\.(?:getValue|parseExpression)\(\s*[^,)\n]*{{SRC}}|\.loadClass\(\s*[^,)\n]*{{SRC}}|\.getMethod\(\s*{{SRC}}",
        // an XPath evaluated with request data is V012
        not: Some(r"(?i)xpath|allow_?list|whitelist"),
        ..VAR
    },
    Variant {
        rule: "V016",
        langs: CS,
        re: r"\bType\.GetType\(\s*[^,)\n]*{{SRC}}|\bActivator\.CreateInstance\(\s*(?:Type\.GetType\(\s*)?{{SRC}}|\bCSharpScript\.(?:EvaluateAsync|RunAsync|Create)(?:<[^>\n]+>)?\(\s*[^,)\n]*{{SRC}}|\bAssembly\.Load(?:From|File)?\(\s*[^,)\n]*{{SRC}}|\.(?:GetMethod|InvokeMember)\(\s*{{SRC}}",
        not: Some(r"(?i)allow_?list|whitelist"),
        ..VAR
    },
    Variant { rule: "V016", langs: GO, re: r"\bplugin\.Open\(\s*{{SRC}}", ..VAR },
    // ----- V017: template written by the client -----
    Variant {
        rule: "V017",
        langs: JS,
        re: r#"\b(?:ejs|pug|jade|[hH]andlebars|nunjucks|[mM]ustache|doT|swig|[tT]wig|[hH]ogan|_|lodash|eta)\.(?:render|renderString|compile|template)\(\s*(?:`[^`\n]*\$\{\s*|["'][^"'\n]*["']\s*\+\s*)?{{SRC}}"#,
        ..VAR
    },
    Variant {
        rule: "V017",
        langs: JVM,
        re: r"\bVelocity\.evaluate\([^\n]*{{SRC}}|\bnew\s+Template\(\s*[^,\n]+,\s*(?:new\s+StringReader\(\s*)?{{SRC}}|\b(?i:templateEngine)\.process\(\s*{{SRC}}|\bnew\s+(?:SimpleTemplateEngine|GStringTemplateEngine)\(\)\.createTemplate\(\s*{{SRC}}",
        ..VAR
    },
    Variant { rule: "V017", langs: PHP, re: r#"->(?:createTemplate|renderString)\(\s*[^,)\n]*{{SRC}}|->(?:display|fetch)\(\s*["'](?:string|eval):["']\s*\.\s*{{SRC}}"#, ..VAR },
    Variant { rule: "V017", langs: RB, re: r"\bERB\.new\(\s*[^)\n]*params\[|\brender\s*\(?\s*inline:\s*[^\n]*params\[|\bLiquid::Template\.parse\(\s*[^)\n]*params\[|\b(?:Slim|Haml)::(?:Template|Engine)\.new\(\s*[^)\n]*params\[", ..VAR },
    Variant { rule: "V017", langs: GO, re: r"\.Parse\(\s*[^)\n]*{{SRC}}", file_has: Some(r#""(?:text|html)/template""#), ..VAR },
    Variant { rule: "V017", langs: CS, re: r"\b(?:Razor\.Parse|Engine\.Razor\.(?:RunCompile|Compile)|RazorEngine\w*\.(?:RunCompile|Compile|CompileRenderStringAsync|Parse)|Template\.Parse)\(\s*[^,)\n]*{{SRC}}", ..VAR },
    // ----- V020: token accepted without checking the signature -----
    Variant { rule: "V020", langs: PY, re: r#"\bjwt\.decode\([^\n]*\bverify\s*=\s*False\b|["']verify_signature["']\s*:\s*False\b"#, ..VAR },
    Variant { rule: "V020", langs: JVM, re: r"\.parseClaimsJwt\(|\.parsePlaintextJwt\(|\.parseUnsecuredClaims\(|\bAlgorithm\.none\(\)|\bJwts\.parser\(\)[^\n]*\.parse\(", file_has: Some(r"(?i)jwt"), view: View::Code, ..VAR },
    Variant { rule: "V020", langs: CS, re: r"\bRequireSignedTokens\s*=\s*false\b|\bSignatureValidator\s*=[^\n]*\bnew\s+(?:JwtSecurityToken|JsonWebToken)\(", view: View::Code, ..VAR },
    Variant { rule: "V020", langs: GO, re: r"\bjwt\.UnsafeAllowNoneSignatureType\b", view: View::Code, ..VAR },
    Variant { rule: "V020", langs: RB, re: r"\bJWT\.decode\(\s*[^,\n]+,\s*[^,\n]+,\s*false\b", view: View::Code, ..VAR },
    Variant { rule: "V020", langs: JS, re: r"\bnew\s+UnsecuredJWT\b|\bUnsecuredJWT\.decode\(|\bjwt\.decode\(\s*[^,\n]+,\s*[^,\n]+,\s*true\b", view: View::Code, ..VAR },
    // ----- V021: password inside a connection string -----
    Variant {
        rule: "V021",
        langs: ALL,
        // key=value pairs joined by ";" or "&", with no spaces around "=": the text of a
        // connection string, not an assignment in the code
        re: r#"(?i)\b(?:server|data source|host|user id|uid|user|database|initial catalog|username)=[^;&'"\n]*[;&][^\n]*?\b(?:password|pwd)=[^;&'"\s\${}<>%*(),]{4,}[;&'"`]|\b(?:password|pwd)=[^;&'"\s\${}<>%*(),]{4,};[^\n]*?\b(?:server|data source|host|user id|uid|database|initial catalog)=[^;&'"\n]"#,
        not: Some(r"(?i)\b(?:password|pwd)\s*=\s*(?:x{3,}|changeme|change[_-]me|your|my[_-]|secret\b|password\b|example|placeholder|test|dummy|redacted|\.\.\.)|\b(?:user id|uid|user|username)\s*=\s*(\w+)\s*[;&][^\n]*\b(?:password|pwd)\s*=\s*\1\b|\b(?:server|data source|host)\s*=\s*(?:localhost|127\.0\.0\.1|\(local\)|\.)\s*[;,:\\]"),
        ..VAR
    },
    Variant {
        rule: "V021",
        langs: CONFIG,
        // in a configuration file the text may simply end with the line
        re: r#"(?i)\b(?:server|data source|host|user id|uid|user|database|initial catalog|username)=[^;&'"\n]*[;&][^\n]*?\b(?:password|pwd)=[^;&'"\s\${}<>%*(),]{4,}\s*$"#,
        not: Some(r"(?i)\b(?:password|pwd)\s*=\s*(?:x{3,}|changeme|change[_-]me|your|my[_-]|secret\b|password\b|example|placeholder|test|dummy|redacted|\.\.\.)|\b(?:user id|uid|user|username)\s*=\s*(\w+)\s*[;&][^\n]*\b(?:password|pwd)\s*=\s*\1\b|\b(?:server|data source|host)\s*=\s*(?:localhost|127\.0\.0\.1|\(local\)|\.)\s*[;,:\\]"),
        ..VAR
    },
    // ----- V022: input read without a limit -----
    Variant { rule: "V022", langs: C_FAMILY, re: r#"\b(?:scanf|fscanf|sscanf|vscanf|vfscanf|vsscanf)\s*\([^\n]*"[^"\n]*%(?:l?s|\[)"#, ..VAR },
    // ----- V024: old SSL/TLS version -----
    Variant { rule: "V024", langs: JVM, re: r#""(?:SSLv2Hello|SSLv3|TLSv1|TLSv1\.1)""#, file_has: Some(r"SSLContext|setEnabledProtocols|SSLSocket|SSLEngine|SSLParameters|ConnectionSpec|HttpsURLConnection|https\.protocols"), ..VAR },
    Variant {
        rule: "V024",
        langs: CONF,
        re: r"(?i)^\s*ssl_protocols\s[^;#\n]*\b(?:SSLv2|SSLv3|TLSv1(?:\.1)?)(?:\s|;)|^\s*SSLProtocol\s[^#\n]*[+\s](?:SSLv2|SSLv3|TLSv1(?:\.1)?)(?:\s|$)|^\s*MinProtocol\s*=\s*(?:SSLv3|TLSv1(?:\.1)?)\s*$",
        ..VAR
    },
    // ----- V025: key too short -----
    Variant { rule: "V025", langs: JVM, re: r"\.initialize\(\s*(?:512|768|1024|1536)\s*[,)]", file_has: Some(r"KeyPairGenerator"), view: View::Code, ..VAR },
    Variant { rule: "V025", langs: PY, re: r"\bkey_size\s*=\s*(?:512|768|1024|1536)\b", file_has: Some(r"\bcryptography\b|\bCrypto(?:dome)?\b"), view: View::Code, ..VAR },
    Variant { rule: "V025", langs: CS, re: r"\bKeySize\s*=\s*(?:512|768|1024|1536)\b", file_has: Some(r"\b(?:RSA|DSA)"), view: View::Code, ..VAR },
    // ----- V026: secret in a configuration file -----
    Variant { rule: "V026", langs: CONF, re: r#"(?i)"[\w.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key)"\s*:\s*"[^"\s\${}<>%]{8,}""#, not: Some(CONFIG_JSON_PLACEHOLDER), ..VAR },
    Variant {
        rule: "V026",
        langs: CONF,
        re: r#"(?i)<(?:password|passphrase|privateKey)>[^<\s\${}]{4,}</|<add\s+key\s*=\s*"[^"\n]*(?:password|secret|token|apikey|api_key|secretkey|secret_key)"\s+value\s*=\s*"[^"\s\${}]{8,}""#,
        not: Some(r#"(?i)>(?:changeme|example|sample|dummy|placeholder|your|xxx|\*|test|fake|secret<|password<)|value\s*=\s*"(?:changeme|example|sample|dummy|placeholder|your|xxx|\*|test|fake|https?://|\d+")|key\s*=\s*"[^"\n]*(?:file|path|url|uri|name|header|prefix|ttl|expir\w*|lifetime|timeout|duration|length|rounds|algorithm|type|endpoint|field|param|id|issuer|audience|scheme|enabled?|required)""#),
        ..VAR
    },
    // ----- H021: request data in a database filter -----
    Variant { rule: "H021", langs: PY, re: r"\.(?:find|find_one|update_one|update_many|delete_one|delete_many|count_documents)\(\s*\{[^\n]*:\s*request\.(?:json|get_json\(\))\s*[\[.]", ..VAR },
    // ----- H022: request data written to the log -----
    Variant { rule: "H022", langs: PHP, re: r"\b(?:error_log|syslog)\(\s*[^;\n]*{{SRC}}", not: Some(r"(?i)json_encode|replace|sanitiz|escape|strip"), ..VAR },
    // ----- H023: request data in a response header -----
    Variant { rule: "H023", langs: PHP, re: r#"\bheader\(\s*["'][^"'\n:]+:\s*[^;\n]*{{SRC}}"#, not: Some(r"(?i)location|Access-Control|urlencode|escape|sanitiz|replace\("), ..VAR },
    // ----- H024: CSRF protection turned off -----
    Variant {
        rule: "H024",
        langs: JVM,
        re: r"\.csrf\(\)\s*\.disable\(\)|\.csrf\(\s*(?:\w+\s*->\s*\w+\.disable\(\)|\w+::disable)\s*\)|\bcsrf\s*\{\s*(?:it\.)?disable\(\)\s*\}",
        view: View::Code,
        multi: true,
        ..VAR
    },
    Variant { rule: "H024", langs: RB, re: r"\bskip_before_action\s*\(?\s*:verify_authenticity_token\b|\bskip_forgery_protection\b|\ballow_forgery_protection\s*=\s*false\b", view: View::Code, ..VAR },
    Variant { rule: "H024", langs: PHP, re: r#"["']csrf_protection["']\s*=>\s*false\b"#, ..VAR },
    Variant { rule: "H024", langs: PHP, re: r#"\$except\s*=\s*\[\s*["']\*["']"#, file_has: Some(r"VerifyCsrfToken"), ..VAR },
    Variant { rule: "H024", langs: CS, re: r"\[IgnoreAntiforgeryToken\b|\.DisableAntiforgery\(\)", view: View::Code, ..VAR },
    Variant { rule: "H024", langs: JS, re: r"\bcsrf(?:Protection)?\s*:\s*false\b|\bwithNoXsrfProtection\(\)", view: View::Code, ..VAR },
    Variant { rule: "H024", langs: CONF_YAML, re: r"(?i)^\s*(?:csrf_protection\s*:\s*false\b|security\.enable-csrf\s*[=:]\s*false\b)", ..VAR },
    // ----- H025: CORS open to any site -----
    Variant { rule: "H025", langs: WEB, re: r#"(?i)Access-Control-Allow-Origin["']?\s*,\s*{{SRC}}"#, ..VAR },
    Variant { rule: "H025", langs: JS, re: r"\bcors\(\s*\)", view: View::Code, ..VAR },
    Variant { rule: "H025", langs: JS, re: r#"\borigin\s*:\s*(?:["']\*["']|true\b)"#, file_has: Some(r"\bcors\b"), ..VAR },
    Variant {
        rule: "H025",
        langs: PY,
        re: r#"\bCORS\(\s*\w+\s*\)|\bCORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True\b|\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]|\borigins\s*=\s*["']\*["']|["']origins["']\s*:\s*["']\*["']|\ballow_origin_regex\s*=\s*r?["']\.\*["']"#,
        ..VAR
    },
    Variant { rule: "H025", langs: CS, re: r#"\.AllowAnyOrigin\(\)|\.SetIsOriginAllowed\(\s*\(?\s*_?\w*\s*\)?\s*=>\s*true\s*\)|\.WithOrigins\(\s*"\*"\s*\)"#, ..VAR },
    Variant {
        rule: "H025",
        langs: JVM,
        re: r#"@CrossOrigin\s*(?:\(\s*\)|\(\s*"\*"\s*\)|\([^)\n]*(?:origins|value)\s*=\s*[\[{]?\s*"\*")|\.(?:allowedOrigins|allowedOriginPatterns|addAllowedOrigin|addAllowedOriginPattern)\(\s*"\*"|\bsetAllowedOrigins\(\s*(?:Arrays\.asList|List\.of|Collections\.singletonList|listOf)\(\s*"\*"|\bCorsConfiguration\.ALL\b"#,
        ..VAR
    },
    Variant { rule: "H025", langs: JVM, re: r"@CrossOrigin\s*$", ..VAR },
    Variant { rule: "H025", langs: GO, re: r#"\bAllowAllOrigins\s*:\s*true\b|\bAllow(?:ed)?Origins\s*:\s*\[\]string\{\s*"\*""#, ..VAR },
    Variant { rule: "H025", langs: PHP, re: r#"["']allowed_origins["']\s*=>\s*\[\s*["']\*["']"#, ..VAR },
    Variant { rule: "H025", langs: RB, re: r#"\borigins\s*\(?\s*["']\*["']"#, ..VAR },
    Variant { rule: "H025", langs: CONF_YAML, re: r#"(?i)\bcors[\w.-]*allow[\w.-]*origins?[\w.-]*\s*[=:]\s*["']?\*"#, ..VAR },
    // ----- H026: cookie without Secure or HttpOnly -----
    Variant { rule: "H026", langs: CS, re: r"\bSecure\s*=\s*false\b", file_has: Some(r"Cookie"), view: View::Code, ..VAR },
    Variant { rule: "H026", langs: GO, re: r"\bSecure:\s*false\b", file_has: Some(r"http\.Cookie|sessions\.Options"), view: View::Code, ..VAR },
    Variant { rule: "H026", langs: JVM, re: r"\bnew\s+Cookie\(", file_not: Some(r"\.setSecure\(\s*true\s*\)|\bsecure\s*=\s*true|\bisSecure\s*=\s*true"), view: View::Code, ..VAR },
    Variant { rule: "H026", langs: PY, re: r"\.set_cookie\((?:[^()]|\([^()]*\))*\)", not: Some(r"(?i)\bsecure\s*=\s*[a-z_]|\*\*\w"), view: View::Code, multi: true, ..VAR },
    Variant { rule: "H026", langs: PHP, re: r#"\bini_set\(\s*["']session\.cookie_(?:secure|httponly)["']\s*,\s*(?:0|false|["'](?:0|off|false)["'])"#, ..VAR },
    Variant { rule: "H026", langs: CONF, re: r#"(?i)\bhttpOnlyCookies\s*=\s*"false"|\brequireSSL\s*=\s*"false"|^\s*session\.cookie_(?:secure|httponly)\s*=\s*(?:0|off|false)\b"#, ..VAR },
    // ----- H027: endpoint open to everyone -----
    Variant {
        rule: "H027",
        langs: CS,
        // anonymous access together with a verb that changes data
        re: r"\[AllowAnonymous\][^\n]*\r?\n?\s*(?:\[[^\]\n]*\]\s*\r?\n?\s*)?\[Http(?:Post|Put|Delete|Patch)\b[^\n]*(?:\n[^\n]*){0,2}|\[Http(?:Post|Put|Delete|Patch)\b[^\n]*\]\s*\r?\n?\s*\[AllowAnonymous\][^\n]*(?:\n[^\n]*){0,2}|\.Map(?:Post|Put|Delete|Patch)\([^\n]*\)\s*\.AllowAnonymous\(\)",
        // the endpoints that have to be open
        not: Some(r"(?i)login|log-in|signin|sign-in|logout|register|signup|sign-up|token|refresh|forgot|reset|confirm|verify|webhook|callback|health|contact"),
        multi: true,
        ..VAR
    },
    Variant {
        rule: "H027",
        langs: PY,
        re: r#"\bpermission_classes\s*=\s*[\[(]\s*(?:permissions\.)?AllowAny\b|@permission_classes\(\s*[\[(]\s*(?:permissions\.)?AllowAny\b|\bauthentication_classes\s*=\s*[\[(]\s*[\])]|["']DEFAULT_PERMISSION_CLASSES["']\s*:\s*[\[(]\s*["']rest_framework\.permissions\.AllowAny["']"#,
        ..VAR
    },
    Variant { rule: "H027", langs: RB, re: r"\bskip_before_action\s*\(?\s*:(?:authenticate\w*|require_login|authorize\w*|login_required|verify_authorized)\b", not: Some(r"\bonly:"), view: View::Code, ..VAR },
    Variant { rule: "H027", langs: PHP, re: r#"->withoutMiddleware\(\s*\[?\s*["']auth"#, ..VAR },
    // ----- H028: token validation relaxed -----
    Variant { rule: "H028", langs: JS, re: r"\bignore(?:Expiration|NotBefore)\s*:\s*true\b", view: View::Code, ..VAR },
    Variant { rule: "H028", langs: JS, re: r"\bjwt\.decode\(", file_not: Some(r"\.verify\(|jwtVerify|\bverify\w*\("), view: View::Code, ..VAR },
    Variant { rule: "H028", langs: PY, re: r#"["']verify_(?:exp|aud|iss|nbf|iat)["']\s*:\s*False\b|\bverify_expiration\s*=\s*False\b|\bjwt\.get_unverified_claims\("#, ..VAR },
    Variant { rule: "H028", langs: GO, re: r"\.ParseUnverified\(|\bjwt\.WithoutClaimsValidation\(\)|\bSkipClaimsValidation\s*[:=]\s*true\b", view: View::Code, ..VAR },
    Variant { rule: "H028", langs: JVM, re: r"\bJWT\.decode\(", file_has: Some(r"com\.auth0\.jwt"), file_not: Some(r"\.verify\(|JWTVerifier"), view: View::Code, ..VAR },
    Variant { rule: "H028", langs: CONF, re: r#"(?i)"(?:ValidateIssuer|ValidateAudience|ValidateLifetime|RequireHttpsMetadata|RequireExpirationTime)"\s*:\s*false\b"#, ..VAR },
    // ----- H029: secret written to the output -----
    Variant {
        rule: "H029",
        langs: &["sh", "ps"],
        re: r"(?i)\b(?:echo|printf|Write-Host|Write-Output)\s+[^\n|>]*\$\{?(?:env:)?\w*(?:password|passwd|secret|token|api_?key|private_?key)\w*\}?",
        // sent to another program or to a file, or hidden from the log on purpose
        not: Some(r"\|\s*\S|>\s*\S|add-mask|(?i)\b(?:is|not|missing|empty|unset|required|must|should|please)\b|-[nz]\s"),
        ..VAR
    },
    // ----- H030: error details sent to the client -----
    Variant {
        rule: "H030",
        langs: PY,
        re: r"(?:\breturn\b|\bjsonify\(|\bResponse\(|\bHttpResponse\(|\bJsonResponse\(|\bmake_response\(|\bHTTPException\(|\babort\()[^\n]*(?:\btraceback\.format_exc\(\)|\b(?:str|repr)\(\s*(?:e|ex|err|exc|error|exception)\s*\))",
        file_has: Some(r"(?i)\b(?:flask|django|fastapi|starlette|aiohttp|bottle|tornado|sanic|falcon|pyramid)\b"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H030",
        langs: JVM,
        re: r"\.printStackTrace\(\s*(?:response|resp|res)\.getWriter\(\)\s*\)|\.getWriter\(\)\s*\.(?:print|println|write|append)\([^;\n]*(?:getStackTrace\(\)|ExceptionUtils\.getStackTrace|\b(?:e|ex|exception)\.(?:getMessage|toString)\(\))|\.body\([^;\n]*(?:getStackTrace\(\)|ExceptionUtils\.getStackTrace)|\bsendError\(\s*[^,\n]+,\s*[^;\n]*(?:getStackTrace\(\)|\b(?:e|ex|exception)\.(?:getMessage|toString)\(\))",
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H030",
        langs: CS,
        re: r"\b(?:Content|Ok|BadRequest|StatusCode|Json|Problem|ObjectResult|Results\.\w+|WriteAsync|Write|WriteAsJsonAsync)\([^;\n]*\b(?:ex|e|exception|exc)\.(?:StackTrace\b|ToString\(\))",
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H030",
        langs: PHP,
        re: r#"\b(?:echo|print|die|exit|print_r|var_dump)\b\s*\(?[^;\n]*\$\w+->(?:getTraceAsString|getMessage|getTrace|__toString)\(\)|\bini_set\(\s*["']display_errors["']\s*,\s*["']?(?:1|on|true|stdout)\b|\bdebug_print_backtrace\("#,
        ..VAR
    },
    Variant { rule: "H030", langs: GO, re: r"\b(?:w\.Write\(|fmt\.Fprint\w*\(\s*w\b|http\.Error\(|c\.(?:JSON|String)\()[^;\n]*\bdebug\.Stack\(\)", view: View::Code, ..VAR },
    Variant { rule: "H030", langs: RB, re: r"\brender\b[^\n]*\b(?:e|ex|exception|error|err)\.(?:backtrace|full_message)\b", view: View::Code, ..VAR },
    // ----- H031: upload saved under the name the client sent -----
    Variant {
        rule: "H031",
        langs: PY,
        re: r"\.save\(\s*[^;\n]*\.filename\b|\bos\.path\.join\(\s*[^;\n]*\.filename\b|\bopen\(\s*[^;\n]*\.filename\b",
        not: Some(r"(?i)secure_filename|basename|sanitiz"),
        file_has: Some(r"(?i)request\.files|UploadFile|FileStorage|request\.FILES"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H031",
        langs: JVM,
        re: r"\b(?:new\s+File|Paths\.get|Path\.of|new\s+FileOutputStream|Files\.(?:copy|write|newOutputStream))\(\s*[^;\n]*(?:getOriginalFilename|getSubmittedFileName)\(\)|\.resolve\(\s*[^;\n]*(?:getOriginalFilename|getSubmittedFileName)\(\)|\.transferTo\(\s*[^;\n]*getOriginalFilename\(\)",
        not: Some(r"(?i)cleanPath|FilenameUtils|sanitiz|basename"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H031",
        langs: CS,
        re: r"(?:\bPath\.Combine|\bnew\s+FileStream|\bFile\.(?:Create|OpenWrite|WriteAllBytes(?:Async)?)|\.SaveAs)\(\s*[^;\n]*\.FileName\b",
        not: Some(r"(?i)GetFileName\(|GetRandomFileName|Guid|GetExtension"),
        file_has: Some(r"IFormFile|HttpPostedFile|IBrowserFile"),
        view: View::Code,
        ..VAR
    },
    // basename() stops the path but not the extension: a script can still be uploaded
    Variant { rule: "H031", langs: PHP, re: r#"\bmove_uploaded_file\(\s*[^;\n]*\$_FILES\[[^\]\n]+\]\[\s*["']name["']\s*\]"#, ..VAR },
    Variant {
        rule: "H031",
        langs: GO,
        re: r"(?:\bos\.Create|\bos\.OpenFile|\bfilepath\.Join|\.SaveUploadedFile|\bioutil\.WriteFile|\bos\.WriteFile)\(\s*[^;\n]*\.Filename\b",
        not: Some(r"(?i)filepath\.Base|sanitiz"),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "H031", langs: RB, re: r"(?:\bFile\.(?:open|write|join|binwrite)|\bRails\.root\.join|\bPathname\.new)\(\s*[^\n]*\.original_filename\b", not: Some(r"(?i)basename|sanitiz"), view: View::Code, ..VAR },
    // ----- H033: temporary file with a name anyone can guess -----
    Variant { rule: "H033", langs: PY, re: r#"\btempfile\.mktemp\(|\bos\.(?:tempnam|tmpnam)\(|\bopen\(\s*["']/tmp/[^"'\n{}\$%]+["']\s*,\s*["'][wax]"#, ..VAR },
    Variant { rule: "H033", langs: JS, re: r#"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|openSync)\(\s*["'`]/tmp/[^"'`\n\$]+["'`]"#, ..VAR },
    Variant { rule: "H033", langs: JVM, re: r#"\bnew\s+File(?:Writer|OutputStream)?\(\s*"/tmp/[^"\n\$]+""#, ..VAR },
    Variant { rule: "H033", langs: GO, re: r#"\b(?:os\.(?:Create|OpenFile|WriteFile)|ioutil\.WriteFile)\(\s*"/tmp/[^"\n]+""#, ..VAR },
    Variant { rule: "H033", langs: RB, re: r#"\bFile\.(?:open|new)\(\s*["']/tmp/[^"'\n#]+["']\s*,\s*["'][wa]|\bFile\.write\(\s*["']/tmp/[^"'\n#]+["']"#, ..VAR },
    Variant { rule: "H033", langs: PHP, re: r#"\b(?:fopen\(\s*["']/tmp/[^"'\n\$]+["']\s*,\s*["'][wax]|file_put_contents\(\s*["']/tmp/[^"'\n\$]+["'])"#, ..VAR },
    // ----- H034: password protected by a fast hash -----
    Variant { rule: "H034", langs: JS, re: r"\bcreateHash\(\s*[^)\n]*\)\s*\.update\(\s*[^;\n)]*\b(?i:password|passwd|senha|pwd)\b", not: Some(r"(?i)hmac|pbkdf2|bcrypt|scrypt|argon"), view: View::Code, ..VAR },
    Variant { rule: "H034", langs: JVM, re: r"\.digest\(\s*[^;\n)]*\b(?i:password|passwd|senha|pwd)\b", file_has: Some(r"MessageDigest"), view: View::Code, ..VAR },
    Variant { rule: "H034", langs: JVM, re: r"\b(?:new\s+|::)?(?:NoOpPasswordEncoder|Md5PasswordEncoder|ShaPasswordEncoder|MessageDigestPasswordEncoder|StandardPasswordEncoder|Md4PasswordEncoder|LdapShaPasswordEncoder)\b\s*[.(]", view: View::Code, ..VAR },
    Variant { rule: "H034", langs: CS, re: r"\.ComputeHash\(\s*[^;\n)]*\b(?i:password|senha|pwd)\b", file_has: Some(r"\b(?:SHA(?:1|256|384|512)|MD5)\b"), view: View::Code, ..VAR },
    Variant { rule: "H034", langs: PY, re: r#"["']django\.contrib\.auth\.hashers\.(?:MD5|SHA1|UnsaltedMD5|UnsaltedSHA1|Crypt)PasswordHasher["']"#, ..VAR },
    Variant { rule: "H034", langs: PHP, re: r#"\bhash\(\s*["'](?:md5|sha1|sha256|sha384|sha512)["']\s*,\s*[^;\n)]*\$(?i:password|passwd|senha|pwd|pass)\b"#, ..VAR },
    Variant {
        rule: "H034",
        langs: &["js", "py", "java", "kt", "scala", "groovy", "go", "rb", "php", "cs"],
        // bcrypt with a cost below 10
        re: r#"\bbcrypt\.(?:hash|hashSync)\(\s*[^,\n]+,\s*[1-9]\s*[,)]|\bgenSalt(?:Sync)?\(\s*[1-9]\s*\)|\bbcrypt\.gensalt\(\s*(?:rounds\s*=\s*)?[1-9]\s*\)|\bBCrypt\.gensalt\(\s*[1-9]\s*\)|\bnew\s+BCryptPasswordEncoder\(\s*[4-9]\s*\)|\bbcrypt\.GenerateFromPassword\(\s*[^,\n]+,\s*(?:[1-9]|bcrypt\.MinCost)\s*\)|\bBCrypt::Password\.create\([^\n]*\bcost:\s*[1-9]\b|\bpassword_hash\([^\n]*["']cost["']\s*=>\s*[1-9]\b|\bBCrypt\.(?:HashPassword|EnhancedHashPassword)\(\s*[^,\n]+,\s*(?:workFactor\s*:\s*)?[1-9]\s*\)"#,
        ..VAR
    },
    Variant {
        rule: "H034",
        langs: &["js", "py", "java", "kt", "scala", "groovy", "go", "php", "cs"],
        // PBKDF2 with fewer than 100,000 rounds
        re: r"\bpbkdf2(?:Sync)?\(\s*[^,\n]+,\s*[^,\n]+,\s*\d{1,5}\s*,|\bpbkdf2_hmac\(\s*[^,\n]+,\s*[^,\n]+,\s*[^,\n]+,\s*\d{1,5}\s*[,)]|\bnew\s+Rfc2898DeriveBytes\(\s*[^,()\n]+,\s*[^,()\n]+,\s*\d{1,5}\s*[,)]|\bRfc2898DeriveBytes\.Pbkdf2\(\s*[^,\n]+,\s*[^,\n]+,\s*\d{1,5}\s*,|\bnew\s+PBEKeySpec\(\s*[^,\n]+,\s*[^,\n]+,\s*\d{1,5}\s*,|\bpbkdf2\.Key\(\s*[^,\n]+,\s*[^,\n]+,\s*\d{1,5}\s*,|\bhash_pbkdf2\(\s*[^,\n]+,\s*[^,\n]+,\s*[^,\n]+,\s*\d{1,5}\s*[,)]",
        view: View::Code,
        ..VAR
    },
    // ----- H035: secret kept where any program can read it -----
    Variant {
        rule: "H035",
        langs: JVM,
        re: r#"(?i)\.put(?:String)?\(\s*"[^"\n]*(?:password|passwd|token|secret|credential|senha)[^"\n]*""#,
        file_has: Some(r"SharedPreferences"),
        file_not: Some(r"EncryptedSharedPreferences|SQLCipher|KeyStore"),
        ..VAR
    },
    Variant { rule: "H035", langs: SWIFT, re: r#"(?i)\bUserDefaults\.standard\.set(?:Value)?\(\s*[^;\n]*forKey:\s*"[^"\n]*(?:password|passwd|token|secret|credential)[^"\n]*""#, ..VAR },
    Variant { rule: "H035", langs: OBJC, re: r#"(?i)NSUserDefaults\s+standardUserDefaults\]\s*set(?:Object|Value):[^;\n]*forKey:\s*@"[^"\n]*(?:password|passwd|token|secret|credential)"#, ..VAR },
    Variant {
        rule: "H035",
        langs: DART,
        re: r#"(?i)\.setString\(\s*["'][^"'\n]*(?:password|passwd|token|secret|credential)[^"'\n]*["']"#,
        file_has: Some(r"SharedPreferences"),
        file_not: Some(r"(?i)FlutterSecureStorage|flutter_secure_storage"),
        ..VAR
    },
    Variant { rule: "H035", langs: CS, re: r#"(?i)\bPreferences\.(?:Default\.)?Set\(\s*"[^"\n]*(?:password|passwd|token|secret|credential)[^"\n]*""#, ..VAR },
    // ----- H036: app accepts connections without encryption -----
    Variant { rule: "H036", langs: CONF, re: r"<key>\s*NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?\s*</key>\s*<true\s*/>|<key>\s*NSExceptionAllowsInsecureHTTPLoads\s*</key>\s*<true\s*/>", multi: true, ..VAR },
    // ----- H037: component of the app open to other apps -----
    Variant {
        rule: "H037",
        langs: CONF,
        re: r#"<(?:provider|service|receiver)\b[^<>]*\bandroid:exported\s*=\s*"true"[^<>]*>"#,
        not: Some(r"android:(?:permission|readPermission|writePermission)\s*="),
        multi: true,
        ..VAR
    },
    // ----- H038: protection turned off in a configuration file -----
    Variant {
        rule: "H038",
        langs: CONF,
        // .env, .npmrc and .properties: certificate checks
        re: r#"(?i)^\s*(?:export\s+)?(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0\b|PYTHONHTTPSVERIFY\s*=\s*["']?0\b|GIT_SSL_NO_VERIFY\s*=\s*["']?(?:1|true)\b|strict-ssl\s*=\s*false\b|[\w.-]*(?:ssl|tls|cert\w*)[\w.-]*verif\w*\s*[=:]\s*["']?(?:false|0|no|off|none)\b|[\w.-]*verify[\w.-]*(?:ssl|tls|cert)\w*\s*[=:]\s*["']?(?:false|0|no|off|none)\b|[\w.-]*insecure[\w.-]*\s*[=:]\s*["']?(?:true|1|yes|on)\b)"#,
        ..VAR
    },
    Variant {
        rule: "H038",
        langs: CONF,
        // Spring Boot, PHP, web servers and databases
        re: r"(?i)^\s*(?:management\.endpoints\.web\.exposure\.include\s*[=:]\s*\*|management\.security\.enabled\s*[=:]\s*false\b|security\.basic\.enabled\s*[=:]\s*false\b|spring\.h2\.console\.enabled\s*[=:]\s*true\b|server\.error\.include-stacktrace\s*[=:]\s*always\b|server\.ssl\.enabled\s*[=:]\s*false\b|display_errors\s*=\s*(?:on|1|stdout)\b|allow_url_include\s*=\s*(?:on|1)\b|register_globals\s*=\s*(?:on|1)\b|autoindex\s+on\b|TraceEnable\s+On\b|protected-mode\s+no\b|skip-grant-tables\b|local[-_]infile\s*=\s*(?:1|on)\b|ssl\s*=\s*off\b|xpack\.security\.enabled\s*[:=]\s*false\b|host\s+all\s+all\s+(?:0\.0\.0\.0/0|all)\s+trust\b|Options\s+(?:[^\n#-]*\s)?\+?Indexes\b)",
        ..VAR
    },
    Variant {
        rule: "H038",
        langs: CONF,
        // connection strings and appsettings.json
        re: r#"(?i)\bTrustServerCertificate\s*=\s*(?:true|yes)\b|\bEncrypt\s*=\s*(?:false|no)\s*[;"']|"(?:DetailedErrors|TrustServerCertificate)"\s*:\s*true\b"#,
        ..VAR
    },
    Variant { rule: "H038", langs: &["yaml"], re: r#"(?i)^\s*(?:include-stacktrace\s*:\s*always\b|xpack\.security\.enabled\s*:\s*false\b)|\bexposure\s*:\s*\r?\n\s*include\s*:\s*["']?\*"#, multi: true, ..VAR },
    // ----- H039: request data bound to an object as a whole -----
    Variant {
        rule: "H039",
        langs: PY,
        re: r"\b[A-Z]\w*\(\s*\*\*\s*request\.(?:json|form|data|POST|GET|args|get_json\(\))|\.(?:create|update)\(\s*\*\*\s*request\.(?:json|form|data|POST|GET|args|get_json\(\))|\.__dict__\.update\(\s*request\.",
        not: Some(r"(?i)schema|form\(|dto|serializer|validator"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H039",
        langs: RB,
        re: r"\.(?:new|create!?|update!?|update_attributes!?|assign_attributes|insert!?|upsert)\(\s*params(?:\[:\w+\])?\s*\)|\bparams(?:\[:\w+\])?\.permit!|\.to_unsafe_h\b",
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H039",
        langs: PHP,
        re: r"::create\(\s*\$request->all\(\)\s*\)|->(?:update|fill|forceFill|forceCreate)\(\s*\$request->all\(\)\s*\)|\bprotected\s+\$guarded\s*=\s*\[\s*\]\s*;|\bextract\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b|->(?:fill|update)\(\s*\$_(?:POST|GET|REQUEST)\s*\)",
        view: View::Code,
        ..VAR
    },
    // ----- H040: message accepted from any window -----
    Variant { rule: "H040", langs: HTML_JS, re: r#"\bwindow\.addEventListener\(\s*["']message["']|\bwindow\.onmessage\s*="#, file_not: Some(r"\.origin\b"), ..VAR },
    // ----- H043: web view with access to files or to the app -----
    Variant {
        rule: "H043",
        langs: JS,
        re: r"\bnodeIntegration(?:InWorker|InSubFrames)?\s*:\s*true\b|\bcontextIsolation\s*:\s*false\b|\bwebSecurity\s*:\s*false\b|\ballowRunningInsecureContent\s*:\s*true\b|\benableRemoteModule\s*:\s*true\b|\ballow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*=\s*\{?\s*true\b",
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H043",
        langs: &["swift", "objc"],
        re: r#"\bsetValue\(\s*true\s*,\s*forKey:\s*"allow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)"|\bsetValue:\s*@(?:YES|\(YES\)|1)\s+forKey:\s*@"allow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)""#,
        ..VAR
    },
    // ----- H049: regular expression written by the client -----
    Variant { rule: "H049", langs: PY, re: r#"\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|subn|split)\(\s*(?:f?["'][^"'\n]*\{\s*)?{{SRC}}"#, not: Some(r"(?i)escape|quote"), ..VAR },
    Variant { rule: "H049", langs: JVM, re: r"\bPattern\.(?:compile|matches)\(\s*[^,)\n]*{{SRC}}|\.(?:replaceAll|replaceFirst|split)\(\s*{{SRC}}", not: Some(r"(?i)escape|quote"), ..VAR },
    Variant { rule: "H049", langs: CS, re: r"\bnew\s+Regex\(\s*[^,)\n]*{{SRC}}|\bRegex\.(?:IsMatch|Match|Matches|Replace|Split)\(\s*[^,\n]+,\s*{{SRC}}", not: Some(r"(?i)escape|quote"), ..VAR },
    Variant { rule: "H049", langs: PHP, re: r"\bpreg_(?:match|match_all|replace|replace_callback|split|grep)\(\s*[^,\n]*{{SRC}}", not: Some(r"(?i)escape|quote"), ..VAR },
    Variant { rule: "H049", langs: RB, re: r"\bRegexp\.(?:new|compile)\(\s*[^)\n]*params\[|/[^/\n]*#\{\s*params\[", not: Some(r"(?i)escape|quote"), ..VAR },
    // ----- H050: archive unpacked without checking what is inside -----
    Variant { rule: "H050", langs: JS, re: r"\.extractAllTo(?:Async)?\(|\bunzipper\.Extract\(|\btar\.(?:x|extract)\(\s*\{|\bextract\(\s*\w+\s*,\s*\{\s*dir\b", view: View::Code, ..VAR },
    Variant { rule: "H050", langs: PY, re: r"\bshutil\.unpack_archive\(", view: View::Code, ..VAR },
    Variant { rule: "H050", langs: CS, re: r"\.ExtractToDirectory\(|\.ExtractToFile\(\s*Path\.Combine\(\s*[^;\n]*\.(?:FullName|Name)\b", view: View::Code, ..VAR },
    Variant {
        rule: "H050",
        langs: GO,
        re: r"\bfilepath\.Join\(\s*[^;\n]*\b\w+\.Name\b",
        file_has: Some(r#""archive/(?:zip|tar)""#),
        file_not: Some(r"filepath\.Clean|strings\.HasPrefix|filepath\.Rel|filepath\.IsLocal|SecureJoin"),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "H050", langs: PHP, re: r"->extractTo\(", view: View::Code, ..VAR },
    Variant { rule: "H050", langs: RB, re: r"\.extract\(\s*[^;\n]*\.name\b", file_has: Some(r"(?i)zip|tar|archive"), view: View::Code, ..VAR },
    // ----- H054: protocol without encryption -----
    Variant { rule: "H054", langs: PY, re: r"\bsmtplib\.SMTP\(", file_not: Some(r"\.starttls\(|SMTP_SSL"), view: View::Code, ..VAR },
    Variant { rule: "H054", langs: JVM, re: r"\bnew\s+(?:FTPClient|TelnetClient|FTPHTTPClient)\(", view: View::Code, ..VAR },
    Variant { rule: "H054", langs: CS, re: r"\bEnableSsl\s*=\s*false\b|\bSecureSocketOptions\.None\b", view: View::Code, ..VAR },
    Variant { rule: "H054", langs: PHP, re: r"\bftp_connect\(", view: View::Code, ..VAR },
    Variant { rule: "H054", langs: RB, re: r"\bNet::(?:FTP|Telnet)\.(?:new|open)\b", view: View::Code, ..VAR },
    Variant { rule: "H054", langs: JS, re: r#"\brequire\(\s*["'](?:ftp|jsftp|telnet-client)["']\s*\)|\bfrom\s+["'](?:ftp|jsftp|telnet-client)["']|\bignoreTLS\s*:\s*true\b|\brequireTLS\s*:\s*false\b"#, ..VAR },
    Variant { rule: "H054", langs: GO, re: r#""github\.com/jlaffaye/ftp"|"github\.com/reiver/go-telnet""#, ..VAR },
    Variant { rule: "H054", langs: CODE, re: r#"["'`](?:ftp|telnet)://[\w.-]+"#, not: Some(r"(?i)://(?:localhost|127\.|example\.|\[::1\])"), ..VAR },
    // ----- H056: escaping of templates turned off -----
    Variant { rule: "H056", langs: PY, re: r"\b(?:jinja2\.)?Environment\((?:[^()]|\([^()]*\))*\)", not: Some(r"autoescape"), file_has: Some(r"\bjinja2\b"), view: View::Code, multi: true, ..VAR },
    Variant { rule: "H056", langs: CS, re: r"\[ValidateInput\(\s*false\s*\)\]|\[AllowHtml\]", view: View::Code, ..VAR },
    Variant { rule: "H056", langs: HTML, re: r#"(?i)<%@\s*Page\b[^>\n]*\bValidateRequest\s*=\s*"false""#, ..VAR },
    Variant { rule: "H056", langs: JS, re: r"\bnoEscape\s*:\s*true\b|\bautoescape\s*:\s*false\b", view: View::Code, ..VAR },
    Variant { rule: "H056", langs: PHP, re: r#"["']autoescape["']\s*=>\s*false\b"#, ..VAR },
    Variant { rule: "H056", langs: GO, re: r#""text/template""#, file_has: Some(r"http\.ResponseWriter|<html|<body|<div"), ..VAR },
    Variant { rule: "H056", langs: JVM, re: r"\bDISABLE_AUTO_ESCAPING_POLICY\b", view: View::Code, ..VAR },
];

/// The same as `CONFIG_PLACEHOLDER`, for `"Key": "value"`.
const CONFIG_JSON_PLACEHOLDER: &str = r#"(?i):\s*"(?:changeme|change[_-]me|example|sample|dummy|placeholder|your|my[_-]|xxx|\*|todo|none"|null"|true"|false"|test|secret"|password"|default|redacted|fake|replace|insert|enter|<|/|\.{1,2}/|~|https?://|[a-z]:\\|\d+")|(?:file|path|url|uri|name|header|prefix|ttl|expir\w*|lifetime|timeout|duration|length|rounds|algorithm|type|endpoint|field|param|key[_-]?id|id|issuer|audience|scheme|enabled?|required|validation\w*)"\s*:"#;
