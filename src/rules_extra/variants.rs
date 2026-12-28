//! More expressions for the rules of the platform catalog: the same rule in the
//! languages added later.
//!
//! A `Variant` adds one expression to a rule that already exists, for the languages it
//! lists. It keeps the type and the severity of its rule, so an expression only comes
//! here when it is as certain as the original one: when in doubt, it stays out.
//!
//! `NOT_IN` does the opposite: it keeps the expression of the platform out of a
//! language where it means something else. The rule usually comes back for that
//! language with an expression of its own, further down.
//!
//! Word boundaries are written `(?-u:\b)` (ASCII), as in the platform catalog.

use crate::rules_extra::{Variant, CODE, C_FAMILY, JVM, VAR};
use crate::rules::View;

/// The general-purpose languages added after the first six.
const LATER: &[&str] = &["java", "kt", "scala", "groovy", "go", "php", "rb", "swift", "objc", "c", "cpp", "dart", "lua", "pl", "r", "ex", "vb", "sql"];
const C_CPP: &[&str] = &["c", "cpp"];
const DOTNET: &[&str] = &["cs", "vb"];
const APPLE: &[&str] = &["swift", "objc"];

/// (rule, languages): the expression of the platform rule is not tried on these
/// languages. For a rule that lists every first language and so reaches the ones added
/// later, where its expression means something else.
pub const NOT_IN: &[(&str, &[&str])] = &[
    // a dump holds data, not code: long encoded values and padded columns are expected
    ("S013", &["sql"]),
    ("S017", &["sql"]),
    // `fetch("...")` is JavaScript's network call; here it reads a hash, a row or a map
    ("S021", &["php", "rb", "ex"]),
    // a line that starts with `env |` is a shell command; here it is a variable in a pipeline
    ("S050", &["ex", "r"]),
    // GetAsyncKeyState is how a game reads its input
    ("S054", C_CPP),
    // `>> x.profile` and `open(x.profile)` read a property, not a shell profile file
    ("S062", LATER),
    // constants in upper case (table and column names) are concatenated everywhere
    ("V003", JVM),
    // `db.Exec("..." + x)`, `conn.exec(...)`, `exec(...)` of a database library and `EXEC(...)` run SQL, not a system command
    ("V004", &["go", "rb", "sql", "kt"]),
    // `InsecureSkipVerify: false` and `verify = False` (a Visual Basic boolean) are not the problem
    ("V005", &["go", "vb"]),
    // `unserialize(` and `yaml.load(` are names of harmless functions in most languages
    ("V006", LATER),
    // identifiers of XML features and namespaces start with http:// and are never fetched
    ("H002", JVM),
    // `name = name` on its own line is a named argument or a table field
    ("B004", &["kt", "scala", "r", "lua"]),
];

/// Exceptions of V002, as in the platform catalog.
const V002_NOT: &str = r#"(?i)(?:example|sample|dummy|placeholder|changeme|your[_-]|xxx|\*\*\*|test|fake|<|env|process|os\.|config|password['"]|secret['"]|token['"])"#;
/// Values that went through a function that escapes or converts them.
const SQL_SAFE: &str = r"(?i)intval|floatval|\(int\)|\(float\)|escape|quote|sanitiz|to_i(?-u:\b)|parseInt|Number\(";
/// Exceptions of H011, as in the platform catalog.
const H011_NOT: &str = r"\\\(|\[[^\]]*\([^\]]*\]";

/// Start of a SQL statement inside a string.
macro_rules! kw {
    () => {
        r"(?i:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s"
    };
}

/// The place of a value in a SQL statement, right before something is put into the text.
macro_rules! val {
    () => {
        r"(?i:[=<>]|(?-u:\b)LIKE(?-u:\b)|(?-u:\b)IN(?-u:\b)|(?-u:\b)VALUES(?-u:\b))\s*\(?\s*'?%?\s*"
    };
}

/// Names that hold a secret.
macro_rules! secret_name {
    () => {
        r"(?i:token|secret|password|passwd|nonce|salt|session|api_?key|otp|csrf)"
    };
}

/// A group repeated with another repetition inside: `(a+)+`.
macro_rules! nested {
    () => {
        r"\((?:[^()\n]*[+*])\)[+*]"
    };
}

pub const VARIANTS: &[Variant] = &[
    // ===================================================================
    // Suspicious behavior. These move the Suspicion rating: only what is
    // the same behavior, written in another language.
    // ===================================================================

    // ----- S001: runs code decoded at run time -----
    Variant { rule: "S001", langs: &["php"], re: r#"(?i)(?:^|[^\w>:$])(?:eval|assert|create_function)\s*\(\s*@?\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode|convert_uudecode)\s*\("#, ..VAR },
    Variant { rule: "S001", langs: &["rb"], re: r#"(?:^|[^\w.])(?:eval|instance_eval|class_eval|module_eval)\s*\(?\s*(?:Base64\.(?:strict_|urlsafe_)?decode64|Zlib::Inflate\.inflate|Zlib\.inflate)\s*\(|(?:^|[^\w.])eval\s*\(?[^\n#]*\.unpack1?\s*\(\s*['"]m0?['"]\s*\)"#, ..VAR },
    Variant { rule: "S001", langs: &["pl"], re: r#"(?-u:\b)eval\s*\(?\s*(?:decode_base64|MIME::Base64::decode\w*)\s*\(|(?-u:\b)eval\s*\(?\s*pack\s*\(?\s*['"][Hu]\*?['"]"#, ..VAR },
    Variant { rule: "S001", langs: &["lua"], re: r"(?-u:\b)(?:loadstring|load)\s*\(\s*[\w.:]*(?i:base64|b64)[\w.:]*\s*\(", ..VAR },
    Variant {
        rule: "S001",
        langs: JVM,
        re: r"\.eval\s*\(\s*(?:new\s+)?String\s*\(\s*(?:Base64\.getDecoder\s*\(\s*\)\.decode|Base64\.decode\w*|DatatypeConverter\.parseBase64Binary)\s*\(|(?-u:\b)defineClass\s*\([^;\n]*(?-u:\b)Base64(?-u:\b)|(?:(?-u:\b)Eval\.me|\.evaluate)\s*\(\s*new\s+String\s*\([^;\n]*\.decodeBase64\s*\(",
        ..VAR
    },
    Variant { rule: "S001", langs: &["r"], re: r"(?-u:\b)eval\s*\(\s*parse\s*\(\s*text\s*=\s*(?:rawToChar\s*\(\s*)?(?:[\w.]+::)?base64[\w.]*\s*\(", ..VAR },
    Variant { rule: "S001", langs: &["ex"], re: r"(?-u:\b)Code\.eval_string\s*\(\s*Base\.(?:url_)?decode(?:64|32|16)!?\s*\(", ..VAR },
    Variant { rule: "S001", langs: &["sh"], re: r#"(?-u:\b)eval\s+["']?\$\([^)\n]*(?-u:\b)base64\s+(?:-d|-D|--decode)(?-u:\b)"#, ..VAR },
    Variant { rule: "S001", langs: DOTNET, re: r"(?-u:\b)CSharpScript\.\w+\s*(?:<[^>\n]*>)?\s*\(\s*(?:Encoding\.\w+\.GetString\s*\(\s*)?Convert\.FromBase64String(?-u:\b)", ..VAR },
    // ----- S002: builds and runs code from text -----
    Variant {
        rule: "S002",
        langs: &["php"],
        re: r#"(?i)(?:^|[^\w>:$])eval\s*\(\s*(?:\$|['"][^'"\n]*['"]\s*\.)|(?:^|[^\w>:$])create_function\s*\(|(?:^|[^\w>:$])assert\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)|['"][^'"\n]*\$)|(?-u:\b)preg_replace\s*\(\s*['"]/[^'"\n]*/[a-z]*e[a-z]*['"]\s*,|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]+\]\s*\(|(?-u:\b)call_user_func(?:_array)?\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)"#,
        ..VAR
    },
    Variant { rule: "S002", langs: &["rb"], re: r#"(?:^|[^\w.:])eval\s*\(\s*(?:[a-z_@$][\w.@]*\s*[),]|"[^"\n]*#\{)|(?:^|[^\w.:])eval\s+[a-z_@$][\w.@]*\s*$|(?-u:\b)(?:Kernel|binding)\.eval\s*\("#, ..VAR },
    // `eval "use $module"` loads a module by name: that is S004, not this rule
    Variant { rule: "S002", langs: &["pl"], re: r#"(?-u:\b)eval\s+(?:\$[a-z_]|"[^"\n]*[$@][a-z_])|(?-u:\b)eval\s*\(\s*(?:\$[a-z_]|"[^"\n]*\$[a-z_])"#, not: Some(r#"(?-u:\b)eval\s*\(?\s*"\s*(?:use|require|no)\s"#), ..VAR },
    Variant { rule: "S002", langs: &["lua"], re: r#"(?:^|[^\w.:])(?:loadstring|load)\s*\(\s*(?:[a-z_][\w.]*\s*[),]|['"][^'"\n]*['"]\s*\.\.)"#, not: Some(r"(?-u:\b)function\s+(?:loadstring|load)(?-u:\b)"), ..VAR },
    Variant { rule: "S002", langs: &["r"], re: r"(?-u:\b)eval\s*\(\s*parse\s*\(\s*(?:text|file)\s*=", ..VAR },
    Variant { rule: "S002", langs: &["ex"], re: r"(?-u:\b)Code\.(?:eval_string|eval_file|compile_string)\s*\(", ..VAR },
    Variant { rule: "S002", langs: JVM, re: r"(?-u:\b)(?:new\s+)?ScriptEngineManager\s*\(|(?-u:\b)(?:new\s+)?GroovyShell\s*\(|(?-u:\b)Eval\.(?:me|x|xy|xyz)\s*\(|(?-u:\b)ToolProvider\.getSystemJavaCompiler\s*\(|(?-u:\b)(?:new\s+)?GroovyClassLoader\s*\(", ..VAR },
    Variant { rule: "S002", langs: DOTNET, re: r"(?-u:\b)CSharpScript\.(?:EvaluateAsync|RunAsync|Create)\s*(?:<[^>\n]*>)?\s*\(|(?-u:\b)(?i:new)\s+(?:CSharpCodeProvider|VBCodeProvider)(?-u:\b)|(?-u:\b)CodeDomProvider\.CreateProvider\s*\(|\.CompileAssemblyFromSource\s*\(", ..VAR },
    // ----- S004: loads a module by computed name -----
    Variant { rule: "S004", langs: JVM, re: r#"(?-u:\b)Class\.forName\s*\(\s*(?:"[^"\n]*"\s*\+\s*[a-z_]|[a-z_]\w*\s*\+\s*")"#, ..VAR },
    Variant {
        rule: "S004",
        langs: &["rb"],
        re: r#"(?:^|[^\w.])(?:require|load|require_relative)\s*\(?\s*(?:"[^"\n]*#\{|['"][^'"\n]*['"]\s*\+\s*[a-z_]|[a-z_]\w*\s*\+\s*['"])"#,
        not: Some(r"__FILE__|__dir__|File\.(?:join|dirname|expand_path)|Rails\.root|Dir\.pwd"),
        ..VAR
    },
    Variant { rule: "S004", langs: &["lua"], re: r#"(?-u:\b)require\s*\(?\s*(?:[a-z_][\w.]*\s*\.\.\s*['"]|['"][^'"\n]*['"]\s*\.\.\s*[a-z_])"#, ..VAR },
    // the file name itself comes from a variable (a path that only starts with one is not flagged)
    Variant { rule: "S004", langs: &["php"], re: r#"(?i)(?:^|[^\w>:$])(?:include|require)(?:_once)?\s*\(?\s*(?:[^;\n]*\.\s*)?\$[a-z_]\w*(?:\[[^\]\n]*\])?\s*(?:\.\s*['"]\.\w+['"]\s*)?\)?\s*;"#, ..VAR },
    Variant { rule: "S004", langs: &["go"], re: r"(?-u:\b)plugin\.Open\s*\(\s*[a-z_]", ..VAR },
    // ----- S005: loads native code from data -----
    Variant { rule: "S005", langs: &["go"], re: r#"(?-u:\b)NewProc\s*\(\s*"(?:VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|WriteProcessMemory|CreateRemoteThread(?:Ex)?|RtlMoveMemory|RtlCopyMemory|NtCreateThreadEx|NtAllocateVirtualMemory|QueueUserAPC)""#, ..VAR },
    Variant { rule: "S005", langs: JVM, re: r"(?-u:\b)(?:WriteProcessMemory|CreateRemoteThread|VirtualAllocEx|NtCreateThreadEx)(?-u:\b)", ..VAR },
    Variant { rule: "S005", langs: &["vb"], re: r"(?i)(?-u:\b)Declare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+(?:VirtualAlloc\w*|WriteProcessMemory|CreateRemoteThread|RtlMoveMemory|CreateThread)(?-u:\b)", ..VAR },
    // ----- S010 to S012: obfuscation -----
    Variant { rule: "S010", langs: &["php"], re: r"(?:\$[O0]{6,}(?-u:\b)[^\n]{0,200}){3}", ..VAR },
    Variant { rule: "S011", langs: &["php"], re: r"(?i)(?:\\x[0-9a-f]{2}){12,}|(?:\\[0-7]{3}){12,}", ..VAR },
    Variant { rule: "S011", langs: &["lua"], re: r"(?:\\[0-9]{1,3}){16,}", ..VAR },
    Variant { rule: "S011", langs: JVM, re: r"(?i)(?:\\u00[0-9a-f]{2}){12,}", ..VAR },
    Variant { rule: "S012", langs: &["php", "pl"], re: r"(?:(?-u:\b)chr\s*\(\s*[0-9]+\s*\)\s*\.\s*){5,}", ..VAR },
    Variant { rule: "S012", langs: &["vb"], re: r"(?i)(?:(?-u:\b)ChrW?\$?\s*\(\s*[0-9]+\s*\)\s*[&+]\s*){5,}", ..VAR },
    Variant { rule: "S012", langs: &["lua"], re: r"(?-u:\b)string\.char\s*\((?:\s*[0-9]+\s*,){8,}", ..VAR },
    Variant { rule: "S012", langs: &["java", "groovy", "scala", "cs"], re: r"(?:\(char\)\s*\(?\s*[0-9]+\s*\)?\s*\+\s*){5,}", ..VAR },
    Variant { rule: "S012", langs: &["kt"], re: r"(?:[0-9]+\.toChar\s*\(\s*\)\s*\+\s*){5,}", ..VAR },
    Variant { rule: "S012", langs: &["go"], re: r"(?:(?-u:\b)string\s*\(\s*(?:rune\s*\(\s*)?[0-9]+\s*\)?\s*\)\s*\+\s*){5,}", ..VAR },
    Variant { rule: "S012", langs: &["dart"], re: r"(?-u:\b)String\.fromCharCodes?\s*\(\s*\[?(?:\s*(?:0x)?[0-9a-fA-F]+\s*,){8,}", ..VAR },
    Variant { rule: "S012", langs: &["rb"], re: r#"(?:[0-9]+\.chr\s*\+\s*){5,}|\[(?:\s*[0-9]+\s*,){8,}[^\]\n]*\]\.pack\s*\(\s*['"][cCU]\*['"]\s*\)"#, ..VAR },
    Variant { rule: "S012", langs: &["r"], re: r"(?-u:\b)(?:rawToChar\s*\(\s*as\.raw|intToUtf8)\s*\(\s*c\s*\((?:\s*[0-9]+\s*,){8,}", ..VAR },
    // ----- S020: downloads and runs content from the network -----
    Variant {
        rule: "S020",
        langs: &["php"],
        re: r#"(?i)(?:^|[^\w>:$])(?:eval|assert)\s*\(\s*@?\s*(?:file_get_contents\s*\(\s*['"](?:https?|ftp)://|curl_exec\s*\()|(?:^|[^\w>:$])(?:include|require)(?:_once)?\s*\(?\s*['"](?:https?|ftp)://"#,
        ..VAR
    },
    Variant { rule: "S020", langs: &["rb"], re: r#"(?:^|[^\w.:])eval\s*\(?\s*(?:(?:URI\.)?open\s*\(\s*['"]https?://|Net::HTTP\.get(?-u:\b))"#, ..VAR },
    Variant { rule: "S020", langs: &["pl"], re: r#"(?-u:\b)eval\s*\(?\s*(?:LWP::Simple::)?get\s*\(\s*['"]https?://|(?-u:\b)eval\s*\(?\s*`[^`\n]*(?-u:\b)(?:curl|wget)(?-u:\b)"#, ..VAR },
    Variant { rule: "S020", langs: &["lua"], re: r"(?-u:\b)(?:loadstring|load)\s*\(\s*[\w.:]*(?i:http)[\w.:]*\s*\(", ..VAR },
    Variant { rule: "S020", langs: &["r"], re: r#"(?-u:\b)source\s*\(\s*(?:url\s*\(\s*)?['"]https?://|(?-u:\b)eval\s*\(\s*parse\s*\(\s*text\s*=\s*(?:readLines|getURL|RCurl::getURL|httr::content)\s*\("#, ..VAR },
    Variant { rule: "S020", langs: &["ex"], re: r"(?-u:\b)Code\.eval_string\s*\(\s*(?:HTTPoison|Req|Tesla|Finch|:httpc)\.", ..VAR },
    Variant {
        rule: "S020",
        langs: JVM,
        re: r#"(?-u:\b)(?:new\s+)?URLClassLoader\s*\(\s*(?:new\s+URL\s*\[\s*\]\s*\{|arrayOf\s*\()\s*(?:new\s+)?URL\s*\(\s*"(?:https?|ftp)://|\.(?:evaluate|eval)\s*\(\s*new\s+URL\s*\(\s*["'](?:https?|ftp)://"#,
        ..VAR
    },
    // ----- S021: makes network requests (informative; feeds the combined rules) -----
    Variant {
        rule: "S021",
        langs: JVM,
        re: r"(?-u:\b)(?:HttpURLConnection|HttpsURLConnection|OkHttpClient|CloseableHttpClient|RestTemplate)(?-u:\b)|(?-u:\b)HttpClient\.new\w*\s*\(|(?-u:\b)HttpClients\.\w+\s*\(|(?-u:\b)WebClient\.(?:create|builder)\s*\(|(?-u:\b)Jsoup\.connect\s*\(|(?-u:\b)HttpRequest\.newBuilder\s*\(|\.openConnection\s*\(|(?-u:\b)URL\s*\([^)\n]*\)\s*\.(?:openStream|readText|readBytes)\s*\(|(?-u:\b)(?:new\s+)?(?:Socket|DatagramSocket)\s*\(\s*[^)\s]|(?-u:\b)HttpClient\s*\(\s*(?:CIO|OkHttp|Apache|Android|Java)(?-u:\b)",
        ..VAR
    },
    Variant {
        rule: "S021",
        langs: &["go"],
        re: r"(?-u:\b)http\.(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext|DefaultClient)(?-u:\b)|(?-u:\b)net\.Dial\w*\s*\(|(?-u:\b)(?:tls|websocket)\.Dial\w*\s*\(|&http\.Client\s*\{|(?-u:\b)resty\.New\s*\(|(?-u:\b)grpc\.(?:Dial|NewClient)\w*\s*\(",
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "S021",
        langs: &["php"],
        re: r#"(?i)(?-u:\b)(?:curl_init|curl_exec|fsockopen|pfsockopen|stream_socket_client|socket_connect)\s*\(|(?-u:\b)(?:file_get_contents|fopen)\s*\(\s*['"](?:https?|ftp)://|(?-u:\b)GuzzleHttp\\Client(?-u:\b)|(?-u:\b)Http::(?:get|post|put|delete|withHeaders|withToken)\s*\(|(?-u:\b)wp_remote_(?:get|post|request)\s*\(|(?-u:\b)(?:curl|wget)\s+(?:-[0-9A-Za-z_]+\s+)*['"]?https?:"#,
        ..VAR
    },
    Variant {
        rule: "S021",
        langs: &["rb"],
        re: r#"(?-u:\b)Net::(?:HTTP|FTP|SMTP|SSH)(?-u:\b)|(?-u:\b)URI\.open\s*\(|(?-u:\b)require\s+['"](?:open-uri|net/http|faraday|httparty|rest-client|typhoeus|excon|socket)['"]|(?-u:\b)(?:Faraday|HTTParty|RestClient|Typhoeus|Excon)\.\w+|(?-u:\b)HTTP\.(?:get|post|put)\s*\(|(?-u:\b)(?:TCPSocket|UDPSocket)\.(?:new|open)(?-u:\b)|(?-u:\b)(?:curl|wget)\s+(?:-[0-9A-Za-z_]+\s+)*['"]?https?:"#,
        ..VAR
    },
    Variant { rule: "S021", langs: &["swift"], re: r#"(?-u:\b)(?:URLSession|URLRequest|NSURLConnection|Alamofire|NWConnection)(?-u:\b)|(?-u:\b)AF\.request\s*\(|(?-u:\b)Data\s*\(\s*contentsOf:\s*URL\s*\(\s*string:\s*"https?:"#, ..VAR },
    Variant { rule: "S021", langs: &["objc"], re: r"(?-u:\b)(?:NSURLSession|NSURLConnection|NSURLRequest|NSMutableURLRequest|AFHTTPSessionManager|CFSocketCreate|CFStreamCreatePairWithSocketToHost)(?-u:\b)", view: View::Code, ..VAR },
    Variant {
        rule: "S021",
        langs: C_CPP,
        re: r"(?-u:\b)curl_easy_(?:init|perform)\s*\(|(?-u:\b)(?:gethostbyname|getaddrinfo|WSAStartup|InternetOpen[AW]?|InternetOpenUrl[AW]?|WinHttpOpen|WinHttpConnect|URLDownloadToFile[AW]?|HttpSendRequest[AW]?)\s*\(|(?-u:\b)socket\s*\(\s*(?:AF|PF)_INET6?(?-u:\b)|(?-u:\b)QNetworkAccessManager(?-u:\b)|(?-u:\b)boost::asio::ip::tcp(?-u:\b)|(?-u:\b)cpr::(?:Get|Post)\s*\(|(?-u:\b)httplib::(?:SSL)?Client(?-u:\b)",
        view: View::Code,
        ..VAR
    },
    Variant { rule: "S021", langs: &["dart"], re: r"(?-u:\b)http\.(?:get|post|put|delete|patch|head|read|Client)\s*\(|(?-u:\b)(?:HttpClient|Dio)\s*\(|(?-u:\b)(?:WebSocket|Socket|RawSocket|SecureSocket|IOWebSocketChannel|WebSocketChannel)\.connect\s*\(", view: View::Code, ..VAR },
    Variant {
        rule: "S021",
        langs: &["lua"],
        re: r#"(?-u:\b)require\s*\(?\s*['"](?:socket(?:\.http|\.tcp)?|ssl\.https|resty\.http|http\.request|cURL|lcurl)['"]|(?-u:\b)ngx\.(?:socket\.tcp|location\.capture)(?-u:\b)|(?-u:\b)game:(?:HttpGet|HttpPost)\w*\s*\(|(?-u:\b)http\.(?:request|get|post)\s*\(|(?-u:\b)socket\.(?:tcp|connect|udp)\s*\("#,
        ..VAR
    },
    Variant { rule: "S021", langs: &["pl"], re: r"(?-u:\b)(?:LWP::UserAgent|LWP::Simple|HTTP::Tiny|HTTP::Request|IO::Socket::(?:INET|SSL|IP)|Net::(?:HTTP|FTP|SMTP)|Mojo::UserAgent|WWW::Mechanize|Furl)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "S021", langs: &["r"], re: r#"(?-u:\b)(?:httr2?|RCurl|curl)::\w+|(?-u:\b)download\.file\s*\(|(?-u:\b)(?:url|GET|POST|readLines|read\.csv|getURL)\s*\(\s*['"]https?:|(?-u:\b)socketConnection\s*\("#, ..VAR },
    Variant {
        rule: "S021",
        langs: &["ex"],
        re: r#"(?:(?-u:\b)(?:HTTPoison|Finch|Tesla|Mint\.HTTP|Req|Hackney)|:(?:hackney|httpc|gen_tcp|ssl|gen_udp))\.(?:get|post|put|delete|request|build|connect|new|open|send)(?-u:\b)|(?-u:\b)(?:curl|wget)\s+(?:-[0-9A-Za-z_]+\s+)*['"]?https?:"#,
        ..VAR
    },
    Variant {
        rule: "S021",
        langs: &["vb"],
        re: r#"(?i)(?-u:\b)New\s+(?:HttpClient|WebClient|TcpClient|UdpClient)(?-u:\b)|(?-u:\b)WebRequest\.Create(?-u:\b)|(?-u:\b)CreateObject\s*\(\s*"(?:MSXML2\.(?:Server)?XMLHTTP[.0-9]*|WinHttp\.WinHttpRequest[.0-9]*|Microsoft\.XMLHTTP)""#,
        ..VAR
    },
    // ----- S022: makes a file executable -----
    Variant { rule: "S022", langs: &["go"], re: r"(?-u:\b)os\.Chmod\s*\([^)\n]*(?-u:\b)0o?7[0-7]{2}(?-u:\b)|\.Chmod\s*\(\s*0o?7[0-7]{2}\s*\)", ..VAR },
    Variant { rule: "S022", langs: JVM, re: r"\.setExecutable\s*\(\s*true(?-u:\b)", ..VAR },
    Variant { rule: "S022", langs: &["rb", "pl"], re: r#"(?-u:\b)chmod(?:_R)?\s+0o?7[0-7]{2}(?-u:\b)|(?-u:\b)chmod(?:_R)?\s*\(?\s*['"](?:[ugoa]*\+x|7[0-7]{2})['"]"#, ..VAR },
    Variant { rule: "S022", langs: APPLE, re: r"(?-u:\b)posixPermissions\s*:\s*0o7[0-7]{2}(?-u:\b)|(?-u:\b)NSFilePosixPermissions\s*:\s*@?\(?\s*0?7[0-7]{2}(?-u:\b)", ..VAR },
    Variant { rule: "S022", langs: &["cs"], re: r"(?-u:\b)UnixFileMode\.(?:User|Group|Other)Execute(?-u:\b)", ..VAR },
    // `chmod` started as a program, with the mode as an argument
    Variant { rule: "S022", langs: CODE, re: r#"['"]chmod['"]\s*,\s*\[?\s*['"](?:[ugoa]*\+x|0?7[0-7]{2})['"]"#, ..VAR },
    // ----- S040: runs system commands (informative; feeds the combined rules) -----
    Variant { rule: "S040", langs: JVM, re: r#"(?-u:\b)Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|(?-u:\b)(?:new\s+)?ProcessBuilder\s*\(|"[^"\n]*"\.execute\s*\(\s*\)|(?-u:\b)CommandLine\.parse\s*\("#, view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["go"], re: r"(?-u:\b)exec\.Command(?:Context)?\s*\(|(?-u:\b)syscall\.(?:Exec|ForkExec|StartProcess)\s*\(|(?-u:\b)os\.StartProcess\s*\(", view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["php"], re: r"(?:^|[^\w>:$])(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\(|(?:=|(?-u:\b)return|(?-u:\b)echo|(?-u:\b)print)\s*`[^`\n]+`\s*;", view: View::Code, ..VAR },
    Variant {
        rule: "S040",
        langs: &["rb"],
        re: r#"(?:^|[^\w.:])(?:system|exec|spawn)\s*\(?\s*['"]|%x[\[({!|/]|(?-u:\b)(?:IO\.popen|Open3\.(?:capture2e?|capture3|popen2e?|popen3|pipeline\w*)|Kernel\.(?:system|exec|spawn)|Process\.spawn|PTY\.spawn)(?-u:\b)|(?:=|(?-u:\b)puts|(?-u:\b)return)\s*`[^`\n]+`"#,
        view: View::Code,
        ..VAR
    },
    Variant { rule: "S040", langs: &["swift"], re: r"(?-u:\b)Process\s*\(\s*\)|(?-u:\b)NSTask(?-u:\b)|(?-u:\b)Process\.launchedProcess(?-u:\b)|(?-u:\b)posix_spawnp?\s*\(|(?:^|[^\w.])system\s*\(", view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["objc"], re: r"(?-u:\b)NSTask(?-u:\b)|(?:^|[^\w.])(?:system|popen)\s*\(|(?-u:\b)posix_spawnp?\s*\(|(?-u:\b)exec(?:l|lp|le|v|vp|ve)\s*\(", view: View::Code, ..VAR },
    Variant {
        rule: "S040",
        langs: C_CPP,
        re: r"(?:^|[^\w.:>]|(?-u:\b)std::)(?:system|_?popen|_wsystem)\s*\(|(?-u:\b)exec(?:l|lp|le|v|vp|ve|vpe)\s*\(|(?-u:\b)posix_spawnp?\s*\(|(?-u:\b)(?:CreateProcess|ShellExecute(?:Ex)?|WinExec)[AW]?\s*\(|(?-u:\b)QProcess(?-u:\b)|(?-u:\b)boost::process::",
        view: View::Code,
        ..VAR
    },
    Variant { rule: "S040", langs: &["dart"], re: r"(?-u:\b)Process\.(?:run|runSync|start)\s*\(", view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["lua"], re: r"(?-u:\b)os\.execute\s*\(|(?-u:\b)io\.popen\s*\(", view: View::Code, ..VAR },
    Variant {
        rule: "S040",
        langs: &["pl"],
        re: r#"(?:^|[^\w$@%>:.])(?:system|exec)\s*\(?\s*(?:['"$@]|qw(?-u:\b))|(?-u:\b)qx\s*[\[({/!|]|(?:=|(?-u:\b)print|(?-u:\b)return)\s*`[^`\n]+`|(?-u:\b)IPC::(?:Open[23]|Run|Cmd)(?-u:\b)"#,
        view: View::Code,
        ..VAR
    },
    Variant { rule: "S040", langs: &["pl"], re: r#"(?-u:\b)open\s*\(?\s*(?:my\s+)?\$?\w+\s*,\s*['"](?:-\||\|-)['"]"#, ..VAR },
    Variant { rule: "S040", langs: &["r"], re: r"(?:^|[^\w.])(?:system2?|shell|shell\.exec)\s*\(|(?-u:\b)(?:processx::run|sys::exec_\w+)\s*\(", view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["ex"], re: r"(?-u:\b)System\.(?:cmd|shell)\s*\(|:os\.cmd\s*\(|(?-u:\b)Port\.open\s*\(\s*\{\s*:spawn(?:_executable)?(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["vb"], re: r"(?i)(?:^|[^\w.])Shell\s*\(|(?-u:\b)New\s+ProcessStartInfo(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "S040", langs: &["vb"], re: r#"(?i)(?-u:\b)CreateObject\s*\(\s*"(?:WScript\.Shell|Shell\.Application)"\s*\)"#, ..VAR },
    Variant { rule: "S040", langs: &["sql"], re: r"(?i)(?-u:\b)xp_cmdshell(?-u:\b)", ..VAR },
    // ----- S042: reverse shell -----
    // an interactive shell with its input and output tied to a descriptor
    Variant { rule: "S042", langs: CODE, re: r#"(?:^|['"\s;|&(])(?:/bin/)?(?:ba|z|da|k)?sh\s+-i\s[^'"\n]{0,24}[<>]&\s*[0-9%$]"#, ..VAR },
    Variant { rule: "S042", langs: &["php"], re: r"(?i)(?-u:\b)fsockopen\s*\([^;\n]*\)\s*;[^\n]*(?:^|[^\w>:$])(?:exec|shell_exec|system|passthru|proc_open|popen)\s*\(", ..VAR },
    // the socket becomes the standard input and output, and a shell with no command is started
    Variant {
        rule: "S042",
        langs: C_CPP,
        re: r#"(?-u:\b)dup2\s*\(\s*\w+\s*,\s*[012]\s*\)[\s\S]{0,240}?(?-u:\b)exec(?:l|lp|le)\s*\(\s*"/bin/(?:ba|da|z)?sh"\s*,\s*(?:"(?:/bin/)?(?:ba|da|z)?sh"|NULL|0)\s*,\s*(?:"-i"\s*,\s*)?(?:\(\s*char\s*\*\s*\)\s*)?(?:NULL|0)\s*\)|(?-u:\b)dup2\s*\(\s*\w+\s*,\s*[012]\s*\)[\s\S]{0,240}?(?-u:\b)execve?\s*\(\s*"/bin/(?:ba|da|z)?sh"\s*,\s*(?:NULL|0)\s*,\s*(?:NULL|0)\s*\)"#,
        file_has: Some(r"(?-u:\b)(?:socket|connect|accept)\s*\("),
        multi: true,
        ..VAR
    },
    // ----- S050: reads every environment variable at once -----
    Variant { rule: "S050", langs: JVM, re: r"(?-u:\b)System\.getenv\s*\(\s*\)", not: Some(r"System\.getenv\s*\(\s*\)\s*\.(?:get|getOrDefault|containsKey)\s*\(|System\.getenv\s*\(\s*\)\s*\["), view: View::Code, ..VAR },
    // passing the environment on to a child process is the usual idiom in Go
    Variant { rule: "S050", langs: &["go"], re: r"(?-u:\b)os\.Environ\s*\(\s*\)", not: Some(r"append\s*\(\s*os\.Environ|\.Env\s*=\s*os\.Environ|(?-u:\b)Env:\s*os\.Environ"), view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["php"], re: r"(?i)(?:^|[^\w>:$])getenv\s*\(\s*\)|(?-u:\b)(?:json_encode|serialize|print_r|var_export|http_build_query)\s*\(\s*\$_(?:ENV|SERVER)\s*[,)]", view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["rb"], re: r"(?-u:\b)ENV\.(?:to_h|to_hash|to_a|inspect|to_json|each_pair|each)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["dart"], re: r"(?-u:\b)Platform\.environment\s*(?:$|[);,]|\.(?:entries|keys|values|forEach|toString|map)(?-u:\b))", view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["swift"], re: r"(?-u:\b)ProcessInfo\.processInfo\.environment\s*(?:$|[);,]|\.(?:keys|values|map|forEach|description)(?-u:\b))", view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["pl"], re: r"(?-u:\b)(?:keys|values|each)\s*\(?\s*%ENV(?-u:\b)|\\%ENV(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["r"], re: r"(?-u:\b)Sys\.getenv\s*\(\s*\)", view: View::Code, ..VAR },
    Variant { rule: "S050", langs: &["ex"], re: r"(?-u:\b)System\.get_env\s*\(\s*\)", view: View::Code, ..VAR },
    // ----- S054: captures the keyboard -----
    Variant { rule: "S054", langs: C_CPP, re: r"(?-u:\b)SetWindowsHookEx[AW]?\s*\(\s*WH_KEYBOARD(?:_LL)?(?-u:\b)", ..VAR },
    // ----- S062: sets up automatic startup (the platform expression, with the shell
    //       profile files only when they are written as a path) -----
    Variant {
        rule: "S062",
        langs: LATER,
        re: r#"(?i)(?-u:\b)crontab\s+-|/etc/cron\.|/etc/systemd/system/|systemctl\s+(?:enable|daemon-reload)|LaunchAgents/|LaunchDaemons/|CurrentVersion\\{1,2}Run(?-u:\b)|schtasks(?:\.exe)?\s+/create|(?:>>|appendFile\w*\s*\(|open\w*\s*\(|file_put_contents\s*\()[^\n]*[/~'"\\]\.(?:bashrc|zshrc|bash_profile|profile)(?-u:\b)|Startup\\{1,2}[0-9A-Za-z_ -]+\.(?:lnk|bat|vbs|exe)|(?-u:\b)authorized_keys['"]?\s*,\s*['"]a"#,
        ..VAR
    },
    // ----- S065: deletes itself -----
    Variant { rule: "S065", langs: &["php"], re: r#"(?i)(?:^|[^\w>:$])unlink\s*\(\s*(?:__FILE__|\$_SERVER\s*\[\s*['"]SCRIPT_FILENAME['"]\s*\])\s*\)"#, ..VAR },
    Variant { rule: "S065", langs: &["rb"], re: r"(?-u:\b)(?:File\.(?:delete|unlink)|FileUtils\.(?:rm|rm_f|remove))\s*\(?\s*(?:__FILE__|\$0|\$PROGRAM_NAME)", ..VAR },
    Variant { rule: "S065", langs: &["pl"], re: r"(?-u:\b)unlink\s*\(?\s*(?:\$0|__FILE__)", ..VAR },
    Variant { rule: "S065", langs: &["lua"], re: r"(?-u:\b)os\.remove\s*\(\s*arg\s*\[\s*0\s*\]\s*\)", ..VAR },
    Variant { rule: "S065", langs: &["go"], re: r"(?-u:\b)os\.Remove(?:All)?\s*\(\s*os\.Args\s*\[\s*0\s*\]\s*\)", ..VAR },
    Variant { rule: "S065", langs: C_CPP, re: r"(?-u:\b)(?:unlink|remove|DeleteFile[AW]?)\s*\(\s*argv\s*\[\s*0\s*\]\s*\)", ..VAR },
    // ----- S066: deletes the root or the home folder -----
    Variant { rule: "S066", langs: &["go"], re: r#"(?-u:\b)os\.RemoveAll\s*\(\s*(?:"(?:/|~|[A-Za-z]:\\\\?)"|os\.Getenv\s*\(\s*"(?:HOME|USERPROFILE)"\s*\))\s*\)"#, ..VAR },
    Variant {
        rule: "S066",
        langs: &["rb"],
        re: r#"(?-u:\b)FileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry(?:_secure)?)\s*\(?\s*(?:['"](?:/|~|[A-Za-z]:\\\\?)['"]|Dir\.home|ENV\s*\[\s*['"]HOME['"]\s*\])\s*\)?\s*(?:$|#|;)"#,
        ..VAR
    },
    Variant {
        rule: "S066",
        langs: JVM,
        re: r#"(?-u:\b)(?:FileUtils\.(?:deleteDirectory|forceDelete|cleanDirectory|deleteQuietly)|MoreFiles\.deleteRecursively)\s*\(\s*(?:new\s+)?File\s*\(\s*(?:"(?:/|[A-Za-z]:\\\\?)"|System\.getProperty\s*\(\s*"user\.home"\s*\))\s*\)|(?-u:\b)File\s*\(\s*(?:"/"|System\.getProperty\s*\(\s*"user\.home"\s*\))\s*\)\s*\.deleteRecursively\s*\("#,
        ..VAR
    },
    Variant { rule: "S066", langs: &["swift"], re: r#"(?-u:\b)removeItem\s*\(\s*atPath:\s*(?:"/"|NSHomeDirectory\s*\(\s*\))\s*\)"#, ..VAR },
    Variant { rule: "S066", langs: &["dart"], re: r#"(?-u:\b)Directory\s*\(\s*['"](?:/|~)['"]\s*\)\s*\.delete(?:Sync)?\s*\(\s*recursive:\s*true"#, ..VAR },
    Variant { rule: "S066", langs: &["pl"], re: r#"(?-u:\b)(?:rmtree|remove_tree)\s*\(\s*(?:['"]/['"]|\$ENV\s*\{\s*['"]?HOME['"]?\s*\})\s*[,)]"#, ..VAR },
    // ===================================================================
    // Vulnerabilities. Each one lowers the Security rating: the expression
    // asks for the dangerous form itself, not for the name of the function.
    // ===================================================================

    // ----- V002: fixed password or key -----
    Variant { rule: "V002", langs: &["kt", "swift", "scala", "js", "rs", "dart"], re: r#"(?i)(?-u:\b)(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key)\s*:\s*(?:String|&(?:'static\s+)?str)\??\s*=\s*['"][^'"\s${}<>]{8,}['"]"#, not: Some(V002_NOT), ..VAR },
    Variant { rule: "V002", langs: &["go"], re: r#"(?i)(?-u:\b)(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key)\s+string\s*=\s*"[^"\s${}<>]{8,}""#, not: Some(V002_NOT), ..VAR },
    Variant { rule: "V002", langs: &["objc"], re: r#"(?i)(?-u:\b)(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key)\s*=\s*@"[^"\s${}<>]{8,}""#, not: Some(V002_NOT), ..VAR },
    Variant { rule: "V002", langs: &["vb"], re: r#"(?i)(?-u:\b)(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key)\s+As\s+String\s*=\s*"[^"\s${}<>]{8,}""#, not: Some(V002_NOT), ..VAR },
    Variant {
        rule: "V002",
        langs: &["php"],
        re: r#"(?i)(?-u:\b)define\s*\(\s*['"]\w*(?:PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY)['"]\s*,\s*['"][^'"\s${}<>]{8,}['"]"#,
        not: Some(r"(?i)example|sample|dummy|placeholder|changeme|your[_-]|xxx|\*\*\*|test|fake|getenv|_here(?-u:\b)"),
        ..VAR
    },
    // ----- V003: SQL built with values put into the text -----
    // in the place of a value: after =, <, >, LIKE, IN or VALUES
    Variant { rule: "V003", langs: JVM, re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r#""\s*\+\s*[a-z_]"#), not: Some(SQL_SAFE), ..VAR },
    Variant { rule: "V003", langs: JVM, re: concat!(r#"(?-u:\b)(?:String\.format|format|formatted)\s*\(\s*"[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), "%s"), not: Some(SQL_SAFE), ..VAR },
    Variant { rule: "V003", langs: &["kt", "dart"], re: concat!(r#"['"][^'"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r"\$\{?[a-z_]"), not: Some(SQL_SAFE), ..VAR },
    Variant { rule: "V003", langs: &["scala"], re: concat!(r#"(?:^|[^\w"])[sf]"[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r"\$\{?[a-z_]"), not: Some(SQL_SAFE), ..VAR },
    Variant {
        rule: "V003",
        langs: &["php", "pl"],
        re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r#"(?:\{?\$[A-Za-z_]|"\s*\.\s*\$[A-Za-z_])|'[^'\n]*"#, kw!(), r#"[^'\n]*"#, r"(?i:[=<>]|(?-u:\b)LIKE(?-u:\b)|(?-u:\b)IN(?-u:\b)|(?-u:\b)VALUES(?-u:\b))\s*\(?\s*", r#"'\s*\.\s*\$[A-Za-z_]"#),
        not: Some(SQL_SAFE),
        ..VAR
    },
    Variant {
        rule: "V003",
        langs: &["rb", "ex"],
        re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r"#\{"),
        not: Some(r"(?i)sanitiz|quote|escape|to_i(?-u:\b)|to_f(?-u:\b)|Integer\(|\.id(?-u:\b)"),
        ..VAR
    },
    // ActiveRecord: a condition written as text with a value inside
    Variant {
        rule: "V003",
        langs: &["rb"],
        re: concat!(r#"\.(?:where|having|find_by_sql|delete_all|update_all|exec_query|select_all|execute)\s*\(?\s*"[^"\n]*"#, val!(), r"#\{"),
        not: Some(r"(?i)sanitiz|quote|escape|to_i(?-u:\b)|to_f(?-u:\b)|Integer\(|\.id(?-u:\b)|table_name|\.class(?-u:\b)"),
        ..VAR
    },
    Variant { rule: "V003", langs: &["go"], re: concat!(r#"(?-u:\b)Sprintf\s*\(\s*["`][^"`\n]*"#, kw!(), r#"[^"`\n]*"#, val!(), "%[svq]"), ..VAR },
    Variant {
        rule: "V003",
        langs: DOTNET,
        re: concat!(r#"(?:\$@?|@\$)"[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r"\{[A-Za-z_]"),
        not: Some(r"(?-u:\b)FromSqlInterpolated|(?-u:\b)ExecuteSqlInterpolated|(?-u:\b)FromSql\s*\(|(?-u:\b)ExecuteSql(?:Async)?\s*\(|(?-u:\b)SqlQuery\s*<|FormattableString|\{nameof\("),
        ..VAR
    },
    Variant { rule: "V003", langs: &["vb"], re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r#""\s*&\s*[A-Za-z_]"#), ..VAR },
    Variant { rule: "V003", langs: &["swift"], re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r"\\\("), not: Some(r"(?-u:\b)literal:|(?-u:\b)SQLRequest(?-u:\b)"), ..VAR },
    Variant { rule: "V003", langs: C_FAMILY, re: concat!(r#"(?:(?-u:\b)(?:sn?printf|asprintf|g_strdup_printf)\s*\(|(?-u:\b)stringWithFormat\s*:)[^"\n]*"[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), "%[s@]"), ..VAR },
    Variant { rule: "V003", langs: &["cpp"], re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r#"%1[^"\n]*"\s*\)?\s*\.arg\s*\("#), ..VAR },
    Variant {
        rule: "V003",
        langs: &["lua"],
        re: concat!(r#""[^"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r#"(?:"\s*\.\.\s*[A-Za-z_]|%s)"#),
        not: Some(r"(?i)escape|quote|tonumber"),
        ..VAR
    },
    Variant {
        rule: "V003",
        langs: &["r"],
        re: concat!(r#"(?-u:\b)(?:paste0?|sprintf|glue|str_c)\s*\(\s*['"][^'"\n]*"#, kw!(), r#"[^"\n]*"#, val!(), r#"(?:['"]\s*,\s*[A-Za-z_.]|%s|\{[A-Za-z_.])"#),
        not: Some(r"(?i)dbQuote|sqlInterpolate|as\.integer|as\.numeric"),
        ..VAR
    },
    // ----- V004: system command put together with values -----
    // a shell told to run a text built on the spot
    Variant {
        rule: "V004",
        langs: CODE,
        re: r#"['"](?:/bin/)?(?:ba|z|da|k)?sh['"]\s*,\s*\[?\s*['"]-c['"]\s*,\s*\[?\s*(?:['"][^'"\n]*['"]\s*\+\s*[A-Za-z_]|[A-Za-z_]\w*\s*\+\s*['"]|fmt\.Sprintf\s*\(|String\.format\s*\(|f['"][^'"\n]*\{[A-Za-z_]|`[^`\n]*\$\{)|['"]cmd(?:\.exe)?['"]\s*,\s*\[?\s*['"]/[cC]['"]\s*,\s*\[?\s*(?:['"][^'"\n]*['"]\s*\+\s*[A-Za-z_]|fmt\.Sprintf\s*\(|String\.format\s*\(|f['"][^'"\n]*\{[A-Za-z_]|`[^`\n]*\$\{)"#,
        ..VAR
    },
    Variant { rule: "V004", langs: &["kt", "groovy", "dart", "scala"], re: r#"['"]-c['"]\s*,\s*\[?\s*s?"(?:[^"\\\n$]|\\.)*\$\{?[A-Za-z_]"#, ..VAR },
    Variant { rule: "V004", langs: &["rb", "ex"], re: r##"['"]-c['"]\s*,\s*\[?\s*"[^"\n]*#\{"##, ..VAR },
    Variant { rule: "V004", langs: &["swift"], re: r#""-c"\s*,\s*"[^"\n]*\\\("#, ..VAR },
    Variant {
        rule: "V004",
        langs: JVM,
        re: r#"(?-u:\b)Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(\s*(?:"[^"\n]*"\s*\+\s*[A-Za-z_]|[A-Za-z_]\w*\s*\+\s*"|String\.format\s*\()"#,
        ..VAR
    },
    Variant { rule: "V004", langs: &["kt", "groovy", "scala"], re: r#"(?-u:\b)Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(\s*s?"(?:[^"\\\n$]|\\.)*\$\{?[A-Za-z_]"#, ..VAR },
    Variant { rule: "V004", langs: &["groovy"], re: r#""(?:[^"\\\n$]|\\.)*\$\{?[A-Za-z_][^"\n]*"\.execute\s*\(|\(\s*"[^"\n]*"\s*\+\s*[A-Za-z_][^)\n]*\)\.execute\s*\("#, ..VAR },
    Variant {
        rule: "V004",
        langs: &["php"],
        re: r#"(?i)(?:^|[^\w>:$])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(\s*(?:"(?:[^"\\\n$]|\\.)*\{?\$[a-z_]|['"][^'"\n]*['"]\s*\.\s*\$[a-z_]|\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b))|(?:=|(?-u:\b)return|(?-u:\b)echo)\s*`[^`\n]*\$[a-z_][^`\n]*`"#,
        not: Some(r"(?i)escapeshellarg|escapeshellcmd"),
        ..VAR
    },
    Variant {
        rule: "V004",
        langs: &["rb"],
        re: r##"(?:^|[^\w.:])(?:system|exec|spawn)\s*\(?\s*"[\w/.~-][^"#\n]*\s[^"\n]*#\{|(?:=|(?-u:\b)return\s|(?-u:\b)puts\s)\s*`[^`\n]*#\{|%x[\[({!|/][^\n]*#\{|(?-u:\b)(?:IO\.popen|Open3\.(?:capture2e?|capture3|popen2e?|popen3))\s*\(\s*"[^"#\n]*\s[^"\n]*#\{"##,
        not: Some(r"(?i)shellwords|shellescape|shell_escape"),
        ..VAR
    },
    Variant {
        rule: "V004",
        langs: &["pl"],
        re: r#"(?i)(?:^|[^\w$@%>:.-])(?:system|exec)\s*\(?\s*"[\w/.~-][^"$\n]*\s[^"\n]*\$[a-z_]|(?-u:\b)qx\s*[\[({/!|]\s*[\w/.~-]+\s[^\n\])}]*\$[a-z_]|=\s*`\s*[\w/.~-]+\s[^`\n]*\$[a-z_][^`\n]*`|(?-u:\b)open\s*\([^,\n]+,\s*"[^"\n]*\$[a-z_][^"\n]*\|\s*""#,
        not: Some(r"(?i)quotemeta|shell_quote"),
        ..VAR
    },
    Variant { rule: "V004", langs: C_CPP, re: r#"(?:^|[^\w.>:])(?:system|_?popen)\s*\(\s*\(?\s*(?:std::string\s*\(\s*)?"[^"\n]*"\s*\)?\s*\+\s*[A-Za-z_]"#, ..VAR },
    // the command is written into a buffer with %s and the buffer goes to the shell
    Variant {
        rule: "V004",
        langs: C_FAMILY,
        re: r#"(?-u:\b)sn?printf\s*\(\s*(\w+)\s*,[^;]*?"[^"\n]*%s[^;]*;[\s\S]{0,300}?(?-u:\b)(?:system|popen)\s*\(\s*\1\s*[,)]"#,
        file_has: Some(r"(?-u:\b)(?:system|popen)\s*\("),
        multi: true,
        ..VAR
    },
    Variant {
        rule: "V004",
        langs: &["lua"],
        re: r#"(?-u:\b)(?:os\.execute|io\.popen)\s*\(\s*(?:['"][^'"\n]*['"]\s*\.\.\s*[A-Za-z_]|[A-Za-z_][\w.]*\s*\.\.\s*['"]|string\.format\s*\(|\(\s*['"][^'"\n]*['"]\s*\)\s*:format\s*\()"#,
        ..VAR
    },
    Variant { rule: "V004", langs: &["r"], re: r"(?:^|[^\w.])(?:system|shell)\s*\(\s*(?:paste0?|sprintf|glue|str_c)\s*\(", not: Some(r"(?-u:\b)shQuote\s*\("), ..VAR },
    Variant { rule: "V004", langs: &["ex"], re: r##"(?-u:\b)System\.shell\s*\(\s*"[^"\n]*#\{|:os\.cmd\s*\([^)\n]*#\{"##, ..VAR },
    Variant {
        rule: "V004",
        langs: DOTNET,
        re: r#"(?-u:\b)Process\.Start\s*\(\s*"(?:cmd(?:\.exe)?|(?:/bin/)?(?:ba)?sh|powershell(?:\.exe)?|pwsh)"\s*,\s*(?:\$"[^"\n]*\{|"[^"\n]*"\s*[+&]\s*[A-Za-z_])"#,
        ..VAR
    },
    Variant { rule: "V004", langs: &["vb"], re: r#"(?i)(?:^|[^\w.])Shell\s*\(\s*"[^"\n]*"\s*&\s*[a-z_]"#, ..VAR },
    Variant { rule: "V004", langs: &["sql"], re: r"(?i)(?-u:\b)xp_cmdshell\s*\(?\s*@[a-z_]", ..VAR },
    // ----- V005: certificate validation turned off -----
    Variant { rule: "V005", langs: &["go"], re: r"(?-u:\b)InsecureSkipVerify\s*[:=]\s*true(?-u:\b)", ..VAR },
    Variant {
        rule: "V005",
        langs: JVM,
        re: r"(?-u:\b)(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy|InsecureTrustManagerFactory)(?-u:\b)|\.(?:setTrustAll|trustAll)\s*\(\s*true\s*\)|(?i:hostnameVerifier)\s*[({=]\s*\{?\s*\(?\s*\w+\s*,\s*\w+\s*\)?\s*(?:->|=>)\s*true(?-u:\b)",
        ..VAR
    },
    // a trust manager that checks nothing, a host name verifier that accepts every name
    Variant {
        rule: "V005",
        langs: JVM,
        re: r"(?-u:\b)checkServerTrusted\s*\([^)]*\)\s*(?::\s*Unit\s*)?(?:throws\s+[\w.,\s]+?)?(?:\{\s*\}|=\s*Unit(?-u:\b))|(?-u:\b)verify\s*\(\s*(?:final\s+)?String\s+\w+\s*,\s*(?:final\s+)?SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;\s*\}|(?-u:\b)fun\s+verify\s*\([^)]*SSLSession[^)]*\)\s*(?::\s*Boolean\s*)?(?:=\s*true(?-u:\b)|\{\s*return\s+true\s*\})",
        view: View::Code,
        multi: true,
        ..VAR
    },
    Variant { rule: "V005", langs: CODE, re: r"(?-u:\b)CURLOPT_SSL_VERIFY(?:PEER|HOST|STATUS)\s*(?:,|=>)\s*(?i:false|0L?)(?-u:\b)", ..VAR },
    Variant { rule: "V005", langs: &["php"], re: r#"(?i)['"](?:verify_peer|verify_peer_name|sslverify|ssl_verify|verify)['"]\s*=>\s*false(?-u:\b)"#, ..VAR },
    Variant {
        rule: "V005",
        langs: &["rb"],
        re: r"(?-u:\b)(?:verify_ssl|ssl_verify|verify_mode|ssl_verify_mode|verify)\s*(?:=>|:|=)\s*(?:OpenSSL::SSL::)?VERIFY_NONE(?-u:\b)|(?-u:\b)verify_ssl\s*(?:=>|:|=)\s*false(?-u:\b)|(?-u:\b)ssl:\s*\{[^}\n]*(?-u:\b)verify:\s*false(?-u:\b)|(?-u:\b)ssl_verifypeer\s*(?:=>|:|=)\s*(?:false|0)(?-u:\b)",
        ..VAR
    },
    Variant {
        rule: "V005",
        langs: APPLE,
        re: r"(?-u:\b)DisabledTrustEvaluator(?-u:\b)|\.disableEvaluation(?-u:\b)|(?-u:\b)allowInvalidCertificates\s*=\s*(?:YES|true)(?-u:\b)|(?-u:\b)validatesDomainName\s*=\s*(?:NO|false)(?-u:\b)|(?-u:\b)setAllowsAnyHTTPSCertificate(?-u:\b)|(?-u:\b)kCFStreamSSLValidatesCertificateChain(?-u:\b)[^\n]*(?:@NO|kCFBooleanFalse|false)(?-u:\b)",
        ..VAR
    },
    Variant {
        rule: "V005",
        langs: C_CPP,
        re: r"(?-u:\b)SSL(?:_CTX)?_set_verify\s*\([^,\n]+,\s*SSL_VERIFY_NONE(?-u:\b)|(?-u:\b)QSslSocket::VerifyNone(?-u:\b)|(?-u:\b)ssl::verify_none(?-u:\b)|(?-u:\b)MBEDTLS_SSL_VERIFY_NONE(?-u:\b)|(?-u:\b)SECURITY_FLAG_IGNORE_UNKNOWN_CA(?-u:\b)",
        ..VAR
    },
    Variant { rule: "V005", langs: &["dart"], re: r"(?-u:\b)badCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true(?-u:\b)|\{\s*return\s+true(?-u:\b))", multi: true, ..VAR },
    Variant { rule: "V005", langs: &["js"], re: r"(?-u:\b)strictSSL\s*:\s*false(?-u:\b)", ..VAR },
    Variant {
        rule: "V005",
        langs: DOTNET,
        re: r"(?-u:\b)DangerousAcceptAnyServerCertificateValidator(?-u:\b)|(?-u:\b)ServerCertificateCustomValidationCallback\s*\+?=\s*(?:\([^)]*\)|delegate(?-u:\b))[^\n;]*(?:=>\s*true(?-u:\b)|return\s+true(?-u:\b))|(?-u:\b)RemoteCertificateValidationCallback\s*\(\s*\([^)]*\)\s*=>\s*true(?-u:\b)|(?i:(?-u:\b)ServerCertificate(?:Custom)?ValidationCallback\s*=\s*Function\s*\([^)]*\)\s*True(?-u:\b))",
        ..VAR
    },
    Variant { rule: "V005", langs: &["pl"], re: r#"(?-u:\b)verify_hostname\s*=>\s*0(?-u:\b)|(?-u:\b)SSL_verify_mode\s*=>\s*(?:0(?-u:\b)|(?:IO::Socket::SSL::)?SSL_VERIFY_NONE(?-u:\b))|PERL_LWP_SSL_VERIFY_HOSTNAME['"]?\s*\}?\s*=\s*['"]?0(?-u:\b)"#, ..VAR },
    Variant { rule: "V005", langs: &["r"], re: r"(?-u:\b)ssl[._]verify(?:peer|host)\s*=\s*(?:0L?|FALSE|F)(?-u:\b)", ..VAR },
    Variant { rule: "V005", langs: &["ex"], re: r"(?-u:\b)verify:\s*:verify_none(?-u:\b)", ..VAR },
    Variant { rule: "V005", langs: &["lua"], re: r#"(?-u:\b)verify\s*=\s*['"]none['"]|(?-u:\b)ssl_verify\s*=\s*false(?-u:\b)"#, ..VAR },
    Variant {
        rule: "V005",
        langs: &["sh", "ps"],
        re: r#"(?-u:\b)wget\s[^\n|;&]*--no-check-certificate(?-u:\b)|(?-u:\b)curl\s[^\n|;&]*\s(?:-k|--insecure)(?:\s|$)|(?-u:\b)GIT_SSL_NO_VERIFY\s*=\s*['"]?(?:1|true)(?-u:\b)|(?-u:\b)http\.sslVerify[=\s]+['"]?false(?-u:\b)|(?-u:\b)strict-ssl[=\s]+false(?-u:\b)|(?-u:\b)PYTHONHTTPSVERIFY\s*=\s*['"]?0(?-u:\b)|\s-SkipCertificateCheck(?-u:\b)"#,
        ..VAR
    },
    // ----- V006: unsafe deserialization -----
    Variant { rule: "V006", langs: &["php"], re: r#"(?i)(?:^|[^\w>:$])unserialize\s*\(\s*(?:(?:base64_decode|urldecode|stripslashes|gzuncompress|gzinflate)\s*\(\s*)*(?:\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)|file_get_contents\s*\(\s*['"]php://input)"#, not: Some(r"allowed_classes"), ..VAR },
    Variant {
        rule: "V006",
        langs: JVM,
        re: r"\.(?:readObject|readUnshared)\s*\(\s*\)",
        file_has: Some(r"(?-u:\b)ObjectInputStream\s*\(\s*[^)\s]"),
        file_not: Some(r"(?-u:\b)ObjectInputFilter(?-u:\b)|(?-u:\b)ValidatingObjectInputStream(?-u:\b)|(?-u:\b)resolveClass(?-u:\b)|(?-u:\b)setObjectInputFilter(?-u:\b)"),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "V006", langs: JVM, re: r"(?-u:\b)XMLDecoder\s*\(\s*[^)\s]|\.enableDefaultTyping\s*\(|(?-u:\b)LaissezFaireSubTypeValidator(?-u:\b)|(?-u:\b)setAutoTypeSupport\s*\(\s*true\s*\)", view: View::Code, ..VAR },
    Variant {
        rule: "V006",
        langs: JVM,
        re: r"\.fromXML\s*\(",
        file_has: Some(r"(?-u:\b)XStream\s*\("),
        file_not: Some(r"(?-u:\b)allowTypes\w*\s*\(|(?-u:\b)setupDefaultSecurity(?-u:\b)|(?-u:\b)addPermission\s*\(|(?-u:\b)NoTypePermission(?-u:\b)"),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "V006", langs: &["rb"], re: r"(?-u:\b)Marshal\.(?:load|restore)\s*\(|(?-u:\b)YAML\.unsafe_load(?:_file)?(?-u:\b)|(?-u:\b)Psych\.unsafe_load(?:_file)?(?-u:\b)", not: Some(r"Marshal\.load\s*\(\s*Marshal\.dump(?-u:\b)"), view: View::Code, ..VAR },
    Variant {
        rule: "V006",
        langs: APPLE,
        re: r"(?-u:\b)NSKeyedUnarchiver\.unarchiveObject\s*\(\s*with(?:Data|File)?:|(?-u:\b)unarchiveTopLevelObjectWithData\s*\(|\[\s*NSKeyedUnarchiver\s+unarchiveObjectWith(?:Data|File)\s*:",
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "V006",
        langs: DOTNET,
        re: r"(?-u:\b)[Nn]ew\s+(?:LosFormatter|ObjectStateFormatter|NetDataContractSerializer|SoapFormatter)(?-u:\b)|(?-u:\b)[Nn]ew\s+JavaScriptSerializer\s*\(\s*[Nn]ew\s+SimpleTypeResolver(?-u:\b)",
        view: View::Code,
        ..VAR
    },
    Variant { rule: "V006", langs: &["vb"], re: r"(?i:(?-u:\b)New\s+BinaryFormatter(?-u:\b))|(?-u:\b)TypeNameHandling\.(?:All|Auto|Objects)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "V006", langs: &["pl"], re: r"(?-u:\b)Storable::(?:thaw|retrieve|fd_retrieve)\s*\(", view: View::Code, ..VAR },
    Variant { rule: "V006", langs: &["ex"], re: r":erlang\.binary_to_term\s*\(\s*[^,()\n]+\)", view: View::Code, ..VAR },
    // ----- V008: file path that comes from the request, archive entry written as is -----
    Variant {
        rule: "V008",
        langs: &["php"],
        re: r#"(?i)(?:^|[^\w>:$])(?:include|require)(?:_once)?\s*\(?\s*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)|(?:^|[^\w>:$])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|fpassthru|show_source|highlight_file)\s*\(\s*(?:[^,)\n]*\.\s*)?\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)|(?-u:\b)move_uploaded_file\s*\([^;\n]*,\s*[^;\n]*\$_FILES\s*\[[^\]\n]+\]\s*\[\s*['"]name['"]\s*\]"#,
        not: Some(r"(?i)(?-u:\b)basename\s*\(|(?-u:\b)realpath\s*\(|(?-u:\b)pathinfo\s*\("),
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: JVM,
        re: r"(?-u:\b)(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\([^;\n]*(?-u:\b)(?:request|req)\.getParameter\s*\(|(?-u:\b)Paths?\.(?:get|of)\s*\([^;\n]*(?-u:\b)(?:request|req)\.getParameter\s*\(",
        not: Some(r"(?-u:\b)getName\s*\(|(?-u:\b)normalize\s*\(|(?-u:\b)FilenameUtils(?-u:\b)"),
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: JVM,
        re: r"(?-u:\b)File\s*\(\s*\w+\s*,\s*\w+\.(?:getName\s*\(\s*\)|name)\s*\)",
        file_has: Some(r"(?-u:\b)(?:ZipEntry|ZipInputStream|ZipFile|JarEntry|TarArchiveEntry|ArchiveEntry)(?-u:\b)"),
        file_not: Some(r"(?-u:\b)getCanonical(?:Path|File)(?-u:\b)|(?-u:\b)canonical(?:Path|File)(?-u:\b)|(?-u:\b)toRealPath(?-u:\b)|(?-u:\b)normalize\s*\(|(?-u:\b)startsWith\s*\("),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: &["go"],
        re: r"(?-u:\b)(?:os\.(?:Open|OpenFile|ReadFile|Create|Remove|WriteFile)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile)\s*\([^\n]*(?:(?-u:\b)r\.(?:URL\.Query\s*\(\s*\)\.Get|FormValue|PostFormValue)\s*\(|(?-u:\b)c\.(?:Query|Param|PostForm|DefaultQuery|FormValue|QueryParam)\s*\()",
        not: Some(r"(?-u:\b)filepath\.(?:Base|Clean)\s*\(|(?-u:\b)path\.(?:Base|Clean)\s*\("),
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: &["go"],
        re: r"(?-u:\b)filepath\.Join\s*\(\s*\w+\s*,\s*\w+\.Name\s*\)",
        file_has: Some(r"(?-u:\b)zip\.(?:OpenReader|NewReader)\s*\(|(?-u:\b)tar\.NewReader\s*\("),
        file_not: Some(r#"(?-u:\b)strings\.HasPrefix\s*\(|(?-u:\b)filepath\.(?:Rel|IsLocal)\s*\(|(?-u:\b)securejoin(?-u:\b)|strings\.Contains\s*\([^)\n]*"\.\.""#),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: &["rb"],
        re: r"(?-u:\b)(?:File\.(?:read|open|new|delete|binread|readlines|write)|IO\.read|send_file)\s*\(?[^\n]*(?-u:\b)params\s*\[",
        not: Some(r"File\.basename|sanitize|\.to_i(?-u:\b)"),
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: DOTNET,
        re: r"(?-u:\b)(?:File\.(?:ReadAll\w+|Open\w*|Delete|WriteAll\w+|Copy|Move)|new\s+FileStream|PhysicalFile|Path\.Combine)\s*\([^;\n]*(?-u:\b)Request\.(?:Query|Form|QueryString|Params)\s*[\[(]",
        not: Some(r"(?-u:\b)Path\.GetFileName\s*\("),
        ..VAR
    },
    Variant {
        rule: "V008",
        langs: &["cs"],
        re: r"(?-u:\b)Path\.Combine\s*\(\s*\w+\s*,\s*\w+\.FullName\s*\)",
        file_has: Some(r"(?-u:\b)ZipArchiveEntry(?-u:\b)|\.Entries(?-u:\b)"),
        file_not: Some(r"(?-u:\b)GetFullPath\s*\(|(?-u:\b)StartsWith\s*\("),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "V008", langs: &["ex"], re: r"(?-u:\b)(?:File\.(?:read|open|rm|write|stream)!?|send_file|send_download)\s*\([^\n]*(?-u:\b)params\s*\[", not: Some(r"Path\.basename"), ..VAR },

    // ===================================================================
    // Security hotspots.
    // ===================================================================

    // ----- H001: HTML written without escaping -----
    Variant {
        rule: "H001",
        langs: &["html"],
        re: r#"\{\{[^}\n]*\|\s*(?:safe|raw)(?-u:\b)[^}\n]*\}\}|\{%-?\s*autoescape\s+(?:off|false)(?-u:\b)|(?-u:\b)th:utext\s*=|@?(?-u:\b)Html\.Raw\s*\(|\(MarkupString\)|(?-u:\b)v-html\s*=|<%==|<%=\s*raw(?-u:\b)|\.html_safe\s*-?%>|<%=\s*request\.getParameter\s*\(|<%=\s*Request\s*(?:\.\s*(?:QueryString|Form|Params))?\s*\[|\.(?:innerHTML|outerHTML)\s*\+?=\s*[A-Za-z_$(\[]"#,
        ..VAR
    },
    Variant { rule: "H001", langs: &["html"], re: r"\{\{\{\s*[^}\n]+\}\}\}", not: Some(r"\{\{\{\s*(?:body|content|yield|_sections\.\w+|block\s)"), ..VAR },
    // EJS writes the value as it is; in ERB the same mark only trims the line
    Variant {
        rule: "H001",
        langs: &["html"],
        re: r"<%-\s*[A-Za-z_$][\w$]*(?:\.[\w$]+|\[[^\]\n]+\])*\s*%>",
        not: Some(r"<%-\s*(?:body|content|yield|end|else|script|style|scripts|styles|title)(?-u:\b)"),
        file_not: Some(r"-%>|<%=?\s*(?:end|else|elsif)(?-u:\b)"),
        ..VAR
    },
    Variant { rule: "H001", langs: &["html"], re: r"\$\{\s*param\.\w+\s*\}", file_has: Some(r"<%@\s*(?:page|taglib)(?-u:\b)|<jsp:|<c:\w+"), not: Some(r"fn:escapeXml|<c:out(?-u:\b)"), ..VAR },
    Variant { rule: "H001", langs: &["js"], re: r"(?-u:\b)bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(|\{@html\s", ..VAR },
    Variant {
        rule: "H001",
        langs: &["php"],
        re: r"(?i)(?-u:\b)(?:echo|print)(?-u:\b)[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)|<\?=\s*\$_(?:GET|POST|REQUEST|COOKIE)(?-u:\b)",
        not: Some(r"(?i)htmlspecialchars|htmlentities|strip_tags|intval|\(int\)|urlencode|json_encode|esc_(?:html|attr|url|js)|filter_(?:input|var)|sanitize_|isset\s*\(|empty\s*\("),
        ..VAR
    },
    Variant { rule: "H001", langs: &["php"], re: r"\{!!\s*[^!\n]+!!\}", not: Some(r"(?i)csrf_field|method_field|->links\s*\(|->render\s*\(|Form::|Html::|json_encode|(?-u:\b)e\s*\(|clean\s*\(|purif|sanitiz"), ..VAR },
    Variant {
        rule: "H001",
        langs: JVM,
        re: r"\.(?:print|println|write|append)\s*\([^;\n]*(?-u:\b)(?:request|req)\.getParameter\s*\(",
        not: Some(r"(?i)escape|encode|sanitiz|Jsoup\.clean|parseInt|parseLong"),
        ..VAR
    },
    Variant { rule: "H001", langs: &["go"], re: r"(?-u:\b)template\.(?:HTML|JS|HTMLAttr|JSStr|CSS)\s*\(\s*[a-z_]", view: View::Code, ..VAR },
    Variant {
        rule: "H001",
        langs: &["go"],
        re: r"(?-u:\b)fmt\.Fp?rint\w*\s*\(\s*w\s*,[^\n]*(?-u:\b)r\.(?:URL\.Query\s*\(\s*\)\.Get|FormValue|PostFormValue)\s*\(",
        not: Some(r"(?-u:\b)html\.EscapeString(?-u:\b)|(?-u:\b)HTMLEscapeString(?-u:\b)|(?-u:\b)strconv\."),
        ..VAR
    },
    Variant {
        rule: "H001",
        langs: &["rb"],
        re: r##""[^"\n]*#\{[^"\n]*"\.html_safe(?-u:\b)|(?-u:\b)params(?-u:\b)[^\n]*\.html_safe(?-u:\b)|(?:^|[^\w.])raw\s*\(?\s*params(?-u:\b)"##,
        not: Some(r"(?-u:\b)sanitize(?-u:\b)|(?-u:\b)h\s*\(|html_escape|escape_html|escapeHTML"),
        ..VAR
    },
    Variant {
        rule: "H001",
        langs: DOTNET,
        re: r"(?-u:\b)Html\.Raw\s*\(|(?-u:\b)Response\.Write\s*\([^;\n]*(?-u:\b)Request(?-u:\b)|(?-u:\b)[Nn]ew\s+(?:HtmlString|MvcHtmlString|MarkupString)\s*\(\s*[A-Za-z_]|\(MarkupString\)\s*[A-Za-z_]",
        not: Some(r"HtmlEncode|(?-u:\b)Encode\s*\(|AntiXss"),
        ..VAR
    },
    Variant { rule: "H001", langs: &["ex"], re: r##"(?-u:\b)Phoenix\.HTML\.raw\s*\(|(?:^|[^\w.])raw\s*\(\s*(?:@\w+|[a-z_]\w*\s*\))|(?-u:\b)html\s*\(\s*conn\s*,\s*"[^"\n]*#\{"##, ..VAR },
    Variant { rule: "H001", langs: &["lua"], re: r"(?-u:\b)ngx\.(?:say|print)\s*\([^\n]*(?-u:\b)ngx\.(?:var\.arg_\w+|req\.get_uri_args|req\.get_post_args)", not: Some(r"(?i)escape"), ..VAR },
    Variant {
        rule: "H001",
        langs: &["py"],
        re: r#"(?-u:\b)mark_safe\s*\(\s*(?:f['"]|[a-z_]|['"][^'"\n]*['"]\s*(?:%|\+|\.format))|(?-u:\b)Markup\s*\(\s*(?:f['"]|['"][^'"\n]*['"]\s*(?:%|\+|\.format))|(?-u:\b)autoescape\s*=\s*False(?-u:\b)"#,
        not: Some(r"(?-u:\b)escape\s*\(|format_html|conditional_escape"),
        ..VAR
    },
    // ----- H002: http:// address (the identifiers of XML features are not addresses) -----
    Variant {
        rule: "H002",
        langs: JVM,
        re: r#"(?i)['"`]http://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|example\.|www\.w3\.org|schemas\.|json-schema\.org|xmlns|purl\.org|[0-9A-Za-z_.-]*apache\.org|opensource\.org|creativecommons\.org|ns\.adobe|xml\.org|xmlpull\.org|java\.sun\.com|javax\.|jakarta\.|xml\.jcp\.org|saxon\.sf\.net|[0-9A-Za-z_.-]*\.(?:test|local|invalid)(?-u:\b))[0-9A-Za-z_.-]+\.[a-z]{2,}"#,
        not: Some(r"(?i)(?-u:\b)setFeature(?-u:\b)|(?-u:\b)setProperty(?-u:\b)|(?-u:\b)setAttribute(?-u:\b)|namespace|xmlns|(?-u:\b)schema(?-u:\b)|\.dtd(?-u:\b)|\.xsd(?-u:\b)"),
        ..VAR
    },
    // ----- H003: predictable random numbers for a secret -----
    Variant {
        rule: "H003",
        langs: JVM,
        re: concat!(
            secret_name!(),
            r"\w*\s*(?::\s*[\w<>?]+\s*)?=[^\n;]*(?:(?-u:\b)new\s+Random\s*\(|(?-u:\b)Random\s*\(\s*\)\s*\.next|(?-u:\b)Math\.random\s*\(|(?-u:\b)ThreadLocalRandom\.current\s*\(|(?-u:\b)RandomStringUtils\.random\w*\s*\(|(?-u:\b)scala\.util\.Random(?-u:\b)|\.next(?:Int|Long|Bytes|Double)\s*\(|\.random\s*\(\s*\)|\.shuffled\s*\(\s*\))"
        ),
        file_not: Some(r"(?-u:\b)SecureRandom(?-u:\b)"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: &["go"],
        re: concat!(secret_name!(), r"\w*\s*:?=[^\n;]*(?-u:\b)rand\.(?:Intn|Int31n?|Int63n?|Float64|Float32|Perm|Uint32|Uint64|IntN|Int64N|Uint64N)\s*\("),
        file_has: Some(r#""math/rand(?:/v2)?""#),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: &["php"],
        re: concat!(r"\$\w*", secret_name!(), r"\w*\s*\.?=[^;\n]*(?:^|[^\w>:$])(?:rand|mt_rand|uniqid|lcg_value|str_shuffle|array_rand)\s*\("),
        not: Some(r"(?-u:\b)random_bytes(?-u:\b)|(?-u:\b)random_int(?-u:\b)|(?-u:\b)openssl_random_pseudo_bytes(?-u:\b)"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: &["rb"],
        re: concat!(secret_name!(), r"\w*\s*=[^\n]*(?:(?:^|[^\w.])rand\s*\(|(?-u:\b)Random\.(?:rand|new|new_seed)(?-u:\b)|(?-u:\b)Kernel\.rand(?-u:\b)|\.sample(?-u:\b)|\.shuffle(?-u:\b))"),
        not: Some(r"(?-u:\b)SecureRandom(?-u:\b)"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: C_FAMILY,
        re: concat!(secret_name!(), r"\w*(?:\s*\[[^\]\n]*\])*\s*=[^;\n]*(?:(?:^|[^\w.>:])(?:rand|random|rand_r|[dlm]rand48)\s*\(|(?-u:\b)std::(?:rand|mt19937(?:_64)?|default_random_engine|minstd_rand0?)(?-u:\b))"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: &["cs"],
        re: concat!(secret_name!(), r"\w*\s*=[^;\n]*(?:(?-u:\b)new\s+Random\s*\(|(?-u:\b)Random\.Shared(?-u:\b)|(?-u:\b)_?(?:random|rnd|rand)\w*\.Next(?:Bytes|Double|Int64|Single)?\s*\()"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: &["vb"],
        re: concat!(secret_name!(), r"\w*(?:\s+As\s+\w+)?\s*=[^\n]*(?:(?i:(?-u:\b)New\s+Random(?-u:\b))|(?-u:\b)Rnd\s*\(|(?-u:\b)\w*(?i:rnd|rand|random)\w*\.Next\s*\()"),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "H003",
        langs: &["dart"],
        re: concat!(secret_name!(), r"\w*\s*=[^;\n]*(?:(?-u:\b)Random\s*\(\s*\d*\s*\)|(?-u:\b)\w*(?:rnd|rand|random|Random)\w*\.next(?:Int|Double|Bool)\s*\()"),
        file_not: Some(r"(?-u:\b)Random\.secure\s*\("),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "H003", langs: &["lua"], re: concat!(secret_name!(), r"\w*\s*=[^\n]*(?-u:\b)math\.random\s*\("), view: View::Code, ..VAR },
    Variant { rule: "H003", langs: &["pl"], re: concat!(r"[$@]\w*", secret_name!(), r"\w*\s*\.?=[^;\n]*[^\w$>:]rand(?-u:\b)"), view: View::Code, ..VAR },
    Variant { rule: "H003", langs: &["r"], re: concat!(secret_name!(), r"\w*\s*(?:<-|=)[^\n]*(?-u:\b)(?:sample|runif|sample\.int)\s*\("), view: View::Code, ..VAR },
    Variant { rule: "H003", langs: &["ex"], re: concat!(secret_name!(), r"\w*\s*=[^\n]*(?::rand\.uniform|:random\.uniform|(?-u:\b)Enum\.random|(?-u:\b)Enum\.shuffle|(?-u:\b)Enum\.take_random)\s*\("), view: View::Code, ..VAR },
    Variant { rule: "H003", langs: &["py"], re: concat!(secret_name!(), r"\w*\s*=[^\n]*(?-u:\b)random\.(?:choices|sample|getrandbits|uniform|shuffle|randbytes)\s*\("), view: View::Code, ..VAR },
    // ----- H004: file open to every user -----
    Variant { rule: "H004", langs: &["go"], re: r"(?-u:\b)Chmod\s*\([^)\n]*(?-u:\b)0o?(?:777|666)(?-u:\b)|(?-u:\b)os\.(?:Mkdir|MkdirAll|WriteFile|OpenFile)\s*\([^)\n]*(?-u:\b)0o?777(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H004", langs: &["rb", "pl"], re: r#"(?-u:\b)chmod(?:_R)?\s+0o?(?:777|666)(?-u:\b)|(?-u:\b)chmod(?:_R)?\s*\(?\s*['"](?:a\+rwx|ugo\+rwx|0?777|0?666)['"]"#, ..VAR },
    Variant {
        rule: "H004",
        langs: JVM,
        re: r#"(?-u:\b)PosixFilePermissions\.fromString\s*\(\s*"rw[x-]rw[x-]rw[x-]"\s*\)|\.setWritable\s*\(\s*true\s*,\s*false\s*\)|(?-u:\b)MODE_WORLD_(?:READABLE|WRITEABLE)(?-u:\b)"#,
        ..VAR
    },
    Variant { rule: "H004", langs: &["py", "c", "cpp", "objc"], re: r"(?-u:\b)(?:chmod|fchmod|fchmodat|mkdir|open|creat|os\.chmod|os\.mkdir|os\.makedirs|os\.open)\s*\([^)\n]*(?-u:\b)S_I(?:RWXO|WOTH)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H004", langs: CODE, re: r"(?-u:\b)umask\s*\(\s*0+\s*\)|^\s*umask\s+0{1,4}\s*(?:$|[;#&])", view: View::Code, ..VAR },
    Variant { rule: "H004", langs: CODE, re: r#"['"]chmod['"]\s*,\s*\[?\s*(?:['"]-R['"]\s*,\s*)?['"](?:0?777|0?666|a\+rwx)['"]"#, ..VAR },
    Variant { rule: "H004", langs: &["cs"], re: r#"(?-u:\b)UnixFileMode\.OtherWrite(?-u:\b)|(?-u:\b)FileSystemAccessRule\s*\([^;\n]*(?:"Everyone"|WorldSid)[^;\n]*(?-u:\b)(?:FullControl|Modify|Write)(?-u:\b)"#, ..VAR },
    Variant { rule: "H004", langs: APPLE, re: r"(?-u:\b)posixPermissions\s*:\s*0o(?:777|666)(?-u:\b)|(?-u:\b)NSFilePosixPermissions\s*:\s*@?\(?\s*0(?:777|666)(?-u:\b)", ..VAR },
    // ----- H006: XML parser that follows external entities -----
    Variant {
        rule: "H006",
        langs: JVM,
        re: r"(?-u:\b)(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*new(?:Instance|Factory|DefaultInstance)\s*\(|(?-u:\b)(?:SAXBuilder|SAXReader)\s*\(\s*\)",
        file_not: Some(r"disallow-doctype-decl|external-general-entities|FEATURE_SECURE_PROCESSING|setExpandEntityReferences\s*\(\s*false|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL_(?:DTD|SCHEMA|STYLESHEET)|load-external-dtd"),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "H006", langs: &["php"], re: r"(?i:(?-u:\b)libxml_disable_entity_loader\s*\(\s*false\s*\))|(?-u:\b)LIBXML_(?:NOENT|DTDLOAD)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: &["cs"], re: r"(?-u:\b)ProhibitDtd\s*=\s*false(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: &["vb"], re: r"(?i)(?-u:\b)DtdProcessing\.Parse(?-u:\b)|(?-u:\b)XmlResolver\s*=\s*New\s+XmlUrlResolver(?-u:\b)|(?-u:\b)ProhibitDtd\s*=\s*False(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: &["rb"], re: r"(?-u:\b)ParseOptions::(?:NOENT|DTDLOAD)(?-u:\b)|\|\s*\w+\s*\|\s*\w+\.(?:noent|dtdload)(?-u:\b)|(?-u:\b)default_substitute_entities\s*=\s*true(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: C_FAMILY, re: r"(?-u:\b)XML_PARSE_(?:NOENT|DTDLOAD)(?-u:\b)|(?-u:\b)xmlSubstituteEntitiesDefault\s*\(\s*1\s*\)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: APPLE, re: r"(?-u:\b)shouldResolveExternalEntities\s*=\s*(?:YES|true)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: &["py"], re: r"(?-u:\b)feature_external_[gp]es\s*,\s*True(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H006", langs: &["pl"], re: r"(?-u:\b)(?:expand_entities|load_ext_dtd)\s*=>\s*1(?-u:\b)", view: View::Code, ..VAR },
    // ----- H007: server that listens on every interface -----
    Variant {
        rule: "H007",
        langs: CODE,
        re: r#"(?-u:\b)(?:[Ll]isten\w*|[Bb]ind\w*|UseUrls|[Rr]un|[Ss]erve\w*)\s*\(\s*[^)\n]{0,40}['"](?:https?://|tcp://)?0\.0\.0\.0:[0-9]+['"]"#,
        ..VAR
    },
    Variant { rule: "H007", langs: &["go"], re: r#"(?-u:\b)Addr:\s*"0\.0\.0\.0:[0-9]+""#, ..VAR },
    Variant { rule: "H007", langs: JVM, re: r#"(?-u:\b)InetSocketAddress\s*\(\s*"0\.0\.0\.0"|(?-u:\b)InetAddress\.getByName\s*\(\s*"0\.0\.0\.0"\s*\)"#, ..VAR },
    Variant { rule: "H007", langs: &["rb"], re: r#"(?:(?-u:\b)|:)(?:Host|BindAddress)\s*(?:=>|:)\s*['"]0\.0\.0\.0['"]"#, ..VAR },
    Variant { rule: "H007", langs: C_CPP, re: r#"(?-u:\b)inet_addr\s*\(\s*"0\.0\.0\.0"\s*\)|(?-u:\b)address::from_string\s*\(\s*"0\.0\.0\.0"\s*\)|(?-u:\b)make_address\s*\(\s*"0\.0\.0\.0"\s*\)"#, ..VAR },
    Variant { rule: "H007", langs: &["ex"], re: r"(?-u:\b)ip:\s*\{\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\}", ..VAR },
    Variant { rule: "H007", langs: &["pl"], re: r#"(?-u:\b)(?:LocalAddr|LocalHost)\s*=>\s*['"]0\.0\.0\.0['"]"#, ..VAR },
    // ----- H009: debug mode left on -----
    Variant {
        rule: "H009",
        langs: &["php"],
        re: r#"(?i)(?-u:\b)ini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|on|true|stdout)['"]?\s*\)|['"]debug['"]\s*=>\s*true(?-u:\b)|(?-u:\b)define\s*\(\s*['"]WP_DEBUG(?:_DISPLAY)?['"]\s*,\s*true\s*\)|(?-u:\b)Debug::enable\s*\("#,
        ..VAR
    },
    Variant { rule: "H009", langs: JVM, re: r"@EnableWebSecurity\s*\(\s*debug\s*=\s*true(?-u:\b)|(?-u:\b)setWebContentsDebuggingEnabled\s*\(\s*true\s*\)", view: View::Code, ..VAR },
    Variant { rule: "H009", langs: &["go"], re: r#"(?-u:\b)gin\.SetMode\s*\(\s*gin\.DebugMode\s*\)|^\s*_\s+"net/http/pprof""#, ..VAR },
    Variant {
        rule: "H009",
        langs: &["py"],
        re: r#"^\s*app\.debug\s*=\s*True(?-u:\b)|(?-u:\b)app\.config\s*\[\s*['"]DEBUG['"]\s*\]\s*=\s*True(?-u:\b)|(?-u:\b)(?:FastAPI|Starlette|Sanic|Bottle)\s*\([^)\n]*(?-u:\b)debug\s*=\s*True(?-u:\b)"#,
        ..VAR
    },
    Variant { rule: "H009", langs: &["pl"], re: r"(?-u:\b)use\s+CGI::Carp\s+[^;\n]*(?-u:\b)fatalsToBrowser(?-u:\b)", ..VAR },
    // ----- H010: weak hash or cipher -----
    Variant {
        rule: "H010",
        langs: JVM,
        re: r#"(?-u:\b)MessageDigest\.getInstance\s*\(\s*"(?i:MD2|MD4|MD5|SHA-?1)"|(?-u:\b)Cipher\.getInstance\s*\(\s*"(?i:DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish)(?:/[^"\n]*)?"|(?-u:\b)Cipher\.getInstance\s*\(\s*"[A-Za-z0-9]+/ECB/[^"\n]*"|(?-u:\b)Cipher\.getInstance\s*\(\s*"AES"\s*[,)]|(?-u:\b)(?:KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*"(?i:DES|DESede|RC2|RC4|ARCFOUR)"|(?-u:\b)Hashing\.(?:md5|sha1)\s*\(\s*\)|(?-u:\b)DigestUtils\.(?:md5|md5Hex|sha1|sha1Hex|sha)\s*\("#,
        ..VAR
    },
    Variant { rule: "H010", langs: &["go"], re: r"(?-u:\b)(?:md5|sha1)\.(?:New|Sum)\s*\(|(?-u:\b)des\.New(?:TripleDES)?Cipher\s*\(|(?-u:\b)rc4\.NewCipher\s*\(", view: View::Code, ..VAR },
    Variant {
        rule: "H010",
        langs: &["php"],
        re: r#"(?i)(?:^|[^\w>:$])(?:md5|sha1)\s*\(|(?-u:\b)hash\s*\(\s*['"](?:md2|md4|md5|sha1)['"]|(?-u:\b)MCRYPT_(?:DES|3DES|RC2|ARCFOUR|BLOWFISH)(?-u:\b)|(?-u:\b)MCRYPT_MODE_ECB(?-u:\b)|(?-u:\b)openssl_(?:en|de)crypt\s*\([^;\n]*['"](?:des|rc4|rc2|bf)[\w-]*['"]|['"]aes-(?:128|192|256)-ecb['"]"#,
        ..VAR
    },
    Variant {
        rule: "H010",
        langs: &["rb"],
        re: r#"(?-u:\b)(?:OpenSSL::)?Digest::(?:MD5|SHA1|MD4)(?-u:\b)|(?-u:\b)OpenSSL::Digest\.new\s*\(\s*['"](?i:md5|sha1|md4)['"]|(?-u:\b)OpenSSL::Cipher(?:::Cipher)?\.new\s*\(\s*['"](?i:des|rc4|rc2|bf|[\w-]*-ecb)[^'"\n]*['"]|(?-u:\b)OpenSSL::Cipher::(?:DES|RC4|RC2|BF)(?-u:\b)"#,
        ..VAR
    },
    Variant { rule: "H010", langs: APPLE, re: r"(?-u:\b)CC_(?:MD2|MD4|MD5|SHA1)\s*\(|(?-u:\b)kCCAlgorithm(?:DES|3DES|RC4|RC2)(?-u:\b)|(?-u:\b)kCCOptionECBMode(?-u:\b)|(?-u:\b)Insecure\.(?:MD5|SHA1)(?-u:\b)", view: View::Code, ..VAR },
    Variant {
        rule: "H010",
        langs: C_CPP,
        re: r"(?-u:\b)(?:MD2|MD4|MD5|SHA1)_Init\s*\(|(?-u:\b)(?:MD5|SHA1)\s*\(\s*[A-Za-z_(&]|(?-u:\b)EVP_(?:md2|md4|md5|sha1|des_\w+|rc4(?:_\w+)?|rc2_\w+|bf_\w+|aes_(?:128|192|256)_ecb)\s*\(\s*\)|(?-u:\b)DES_(?:ecb_encrypt|ncbc_encrypt|set_key\w*)\s*\(|(?-u:\b)RC4_set_key\s*\(|(?-u:\b)CALG_(?:MD2|MD4|MD5|SHA1?|DES|3DES|RC2|RC4)(?-u:\b)|(?-u:\b)BCRYPT_(?:MD2|MD4|MD5|SHA1|DES|3DES|RC2|RC4)_ALGORITHM(?-u:\b)|(?-u:\b)GCRY_(?:MD_MD5|MD_SHA1|CIPHER_DES|CIPHER_ARCFOUR)(?-u:\b)|(?-u:\b)mbedtls_(?:md5|sha1|des|arc4)_(?:init|starts\w*)\s*\(",
        view: View::Code,
        ..VAR
    },
    Variant { rule: "H010", langs: &["dart"], re: r"(?-u:\b)(?:md5|sha1)\.convert\s*\(|(?-u:\b)AESMode\.ecb(?-u:\b)", view: View::Code, ..VAR },
    Variant {
        rule: "H010",
        langs: DOTNET,
        re: r"(?-u:\b)(?:MD5|SHA1)\.(?:HashData|HashDataAsync|TryHashData)\s*\(|(?-u:\b)HashAlgorithmName\.(?:MD5|SHA1)(?-u:\b)|(?-u:\b)(?:DES|RC2|TripleDES)\.Create\s*\(|(?-u:\b)[Nn]ew\s+(?:HMACMD5|MD5Cng|SHA1Cng|SHA1Managed)(?-u:\b)",
        view: View::Code,
        ..VAR
    },
    Variant { rule: "H010", langs: &["vb"], re: r"(?i)(?-u:\b)(?:MD5|SHA1)(?:CryptoServiceProvider)?\.Create\s*\(|(?-u:\b)New\s+(?:MD5|SHA1|DES|RC2|TripleDES)CryptoServiceProvider(?-u:\b)|(?-u:\b)CipherMode\.ECB(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H010", langs: &["js"], re: r#"(?-u:\b)CryptoJS\.(?:MD5|SHA1|DES|TripleDES|RC4|RC4Drop)(?-u:\b)|(?-u:\b)CryptoJS\.mode\.ECB(?-u:\b)|(?-u:\b)subtle\.digest\s*\(\s*['"]SHA-1['"]"#, ..VAR },
    Variant {
        rule: "H010",
        langs: &["py"],
        re: r#"(?-u:\b)hashlib\.new\s*\(\s*['"](?:md4|md5|sha1)['"]|(?-u:\b)(?:MD4|MD5|SHA1?)\.new\s*\(|(?-u:\b)algorithms\.(?:TripleDES|ARC4|Blowfish|IDEA|CAST5)\s*\(|(?-u:\b)modes\.ECB\s*\("#,
        ..VAR
    },
    Variant { rule: "H010", langs: &["rs"], re: r"(?-u:\b)md5::compute\s*\(|(?-u:\b)(?:Md4|Md5|Sha1)::(?:new|digest)\s*\(", view: View::Code, ..VAR },
    Variant { rule: "H010", langs: &["pl"], re: r"(?-u:\b)Digest::(?:MD5|SHA1|MD4)\s*(?:->\s*new(?-u:\b)|::(?:md[45]|sha1)\w*\s*\()|(?:^|[^\w:>$@%&])(?:md5|sha1)(?:_hex|_base64)?\s*\(|(?-u:\b)Crypt::(?:DES|RC4|Blowfish)\s*->\s*new(?-u:\b)|(?-u:\b)new\s+Crypt::(?:DES|RC4|Blowfish)(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "H010", langs: &["ex"], re: r":crypto\.hash\s*\(\s*:(?:md4|md5|sha)\s*,|:crypto\.(?:crypto_one_time|block_encrypt)\s*\(\s*:(?:des_\w+|rc4|blowfish_\w+|aes_(?:128|192|256)_ecb)(?-u:\b)", ..VAR },
    Variant { rule: "H010", langs: &["r"], re: r#"(?-u:\b)digest\s*\([^)\n]*(?-u:\b)algo\s*=\s*['"](?:md5|sha1)['"]|(?-u:\b)openssl::(?:md5|sha1|md4)\s*\(|(?-u:\b)tools::md5sum\s*\("#, ..VAR },
    Variant { rule: "H010", langs: &["lua"], re: r"(?-u:\b)ngx\.(?:md5|md5_bin|sha1_bin)\s*\(|(?-u:\b)resty\.(?:md5|sha1)(?-u:\b)|(?-u:\b)md5\.sum(?:hexa)?\s*\(", ..VAR },
    Variant { rule: "H010", langs: &["sql"], re: r"(?i)(?-u:\b)HASHBYTES\s*\(\s*'(?:MD2|MD4|MD5|SHA1?)'|(?-u:\b)(?:MD5|SHA1)\s*\(", ..VAR },
    // ----- H011: expression with a repetition inside a repetition, in engines that backtrack -----
    Variant {
        rule: "H011",
        langs: JVM,
        re: concat!(r#"(?:(?-u:\b)Pattern\.compile|\.matches|\.replaceAll|\.replaceFirst|(?-u:\b)Regex)\s*\(\s*"[^"\n]*"#, nested!(), r#"|"[^"\n]*"#, nested!(), r#"[^"\n]*"\.(?:toRegex\s*\(|r(?-u:\b))"#),
        not: Some(H011_NOT),
        ..VAR
    },
    Variant { rule: "H011", langs: DOTNET, re: concat!(r#"(?:(?-u:\b)[Nn]ew\s+Regex|(?-u:\b)Regex\.(?:IsMatch|Match|Matches|Replace|Split))\s*\([^"\n]*@?"[^"\n]*"#, nested!()), not: Some(H011_NOT), ..VAR },
    Variant { rule: "H011", langs: &["php"], re: concat!(r#"(?-u:\b)preg_(?:match|match_all|replace|replace_callback|split|grep)\s*\(\s*['"][^'"\n]*"#, nested!()), not: Some(H011_NOT), ..VAR },
    Variant {
        rule: "H011",
        langs: &["rb"],
        re: concat!(r"(?:=~\s*|(?-u:\b)(?:match\??|scan|gsub!?|sub!?|split)\s*\(?\s*)/[^/\n]*", nested!(), r#"[^/\n]*/|(?-u:\b)Regexp\.new\s*\(\s*['"][^'"\n]*"#, nested!()),
        not: Some(H011_NOT),
        ..VAR
    },
    Variant { rule: "H011", langs: &["pl"], re: concat!(r"(?:=~\s*(?:m|s|qr)?|(?-u:\b)qr)\s*[/{|!][^/\n]*", nested!()), not: Some(H011_NOT), ..VAR },
    Variant { rule: "H011", langs: &["ex"], re: concat!(r#"~r[/{|"(\[][^\n]*"#, nested!()), not: Some(H011_NOT), ..VAR },
    Variant { rule: "H011", langs: &["groovy"], re: concat!(r"(?:=~|==~|~)\s*/[^/\n]*", nested!()), not: Some(H011_NOT), ..VAR },
    Variant {
        rule: "H011",
        langs: APPLE,
        re: concat!(r#"(?:(?-u:\b)NSRegularExpression\s*\(\s*pattern:\s*|(?-u:\b)regularExpressionWithPattern:\s*|(?-u:\b)Regex\s*\(\s*)#?@?"[^"\n]*"#, nested!()),
        not: Some(H011_NOT),
        ..VAR
    },
    Variant { rule: "H011", langs: &["dart"], re: concat!(r#"(?-u:\b)RegExp\s*\(\s*r?['"][^'"\n]*"#, nested!()), not: Some(H011_NOT), ..VAR },
    Variant { rule: "H011", langs: &["cpp"], re: concat!(r#"(?-u:\b)(?:(?:std::|boost::)?w?regex|QRegularExpression|QRegExp)(?-u:\b)[^"\n;]*"[^"\n]*"#, nested!()), not: Some(H011_NOT), ..VAR },

    // ===================================================================
    // Bugs.
    // ===================================================================

    // ----- B001: comparison with NaN, which is equal to nothing -----
    Variant { rule: "B001", langs: JVM, re: r"[!=]=\s*(?:java\.lang\.)?(?:Double|Float)\.NaN(?-u:\b)|(?-u:\b)(?:Double|Float)\.NaN\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: DOTNET, re: r"[!=]=\s*(?:double|float|Double|Single)\.NaN(?-u:\b)|(?-u:\b)(?:double|float|Double|Single)\.NaN\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["go"], re: r"[!=]=\s*math\.NaN\s*\(\s*\)|(?-u:\b)math\.NaN\s*\(\s*\)\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["swift"], re: r"[!=]=\s*(?:(?:Double|Float|CGFloat|Float80)\s*)?\.nan(?-u:\b)|(?-u:\b)(?:Double|Float|CGFloat|Float80)\.nan\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["dart"], re: r"[!=]=\s*double\.nan(?-u:\b)|(?-u:\b)double\.nan\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: C_FAMILY, re: r"[!=]=\s*NAN(?-u:\b)|(?-u:\b)NAN\s*[!=]=|[!=]=\s*(?:std::)?numeric_limits\s*<[^>\n]+>\s*::\s*(?:quiet|signaling)_NaN\s*\(", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["rs"], re: r"[!=]=\s*(?:std::)?f(?:32|64)::NAN(?-u:\b)|(?-u:\b)f(?:32|64)::NAN\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["php"], re: r"[!=]==?\s*NAN(?-u:\b)|(?-u:\b)NAN\s*[!=]==?", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["rb"], re: r"[!=]=\s*Float::NAN(?-u:\b)|(?-u:\b)Float::NAN\s*[!=]=", view: View::Code, ..VAR },
    Variant { rule: "B001", langs: &["r"], re: r"[!=]=\s*NaN(?-u:\b)|(?-u:\b)NaN\s*[!=]=", view: View::Code, ..VAR },
    // ----- B003: assignment where a comparison was meant -----
    Variant {
        rule: "B003",
        langs: &["java", "groovy", "dart", "c", "cpp", "objc"],
        re: r#"(?-u:\b)(?:if|while)\s*\(\s*[A-Za-z_][\w.]*(?:->\w+)*\s*=\s*(?:'[^']*'|@?"[^"]*"|[0-9]+|true|false|null|NULL|nullptr|YES|NO|nil)\s*\)"#,
        view: View::Code,
        ..VAR
    },
    Variant { rule: "B003", langs: &["php", "pl"], re: r#"(?i)(?-u:\b)(?:if|while)\s*\(\s*\$[a-z_]\w*(?:->\w+)*\s*=\s*(?:'[^']*'|"[^"]*"|[0-9]+|true|false|null)\s*\)"#, view: View::Code, ..VAR },
    Variant { rule: "B003", langs: &["rb"], re: r#"^\s*(?:if|unless|while|until|elsif)\s+\(?\s*[a-z_@]\w*\s*=\s*(?:'[^']*'|"[^"]*"|[0-9]+|true|false|nil)\s*\)?\s*(?:then(?-u:\b))?\s*$"#, view: View::Code, ..VAR },
    // ----- B007: a loop that starts asynchronous work and does not wait for it -----
    Variant { rule: "B007", langs: &["dart"], re: r"\.forEach\s*\(\s*\([^)\n]*\)\s*async(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "B007", langs: &["cs"], re: r"\.ForEach\s*\(\s*async(?-u:\b)", view: View::Code, ..VAR },
    // ----- B008: error caught and thrown away -----
    Variant {
        rule: "B008",
        langs: &["java", "kt", "groovy", "scala", "php", "dart", "swift", "cpp", "objc"],
        re: r"(?-u:\b)catch\s*(?:\([^)]*\))?\s*\{\s*\}|(?-u:\b)catch\s*\{\s*case\s+\w+\s*(?::\s*[\w.]+)?\s*=>\s*(?:\(\s*\))?\s*\}",
        multi: true,
        ..VAR
    },
    // JavaScript and C#: the platform expression sees the block written on one line; this one
    // sees only the block that spans lines, so that a line is not counted twice
    Variant {
        rule: "B008",
        langs: &["js", "cs"],
        re: r"(?-u:\b)catch[ \t]*(?:\([^)]*\))?[ \t]*\{[ \t]*\r?\n\s*\}|(?-u:\b)catch[ \t]*(?:\([^)]*\))?[ \t]*\r?\n\s*\{\s*\}",
        multi: true,
        ..VAR
    },
    Variant { rule: "B008", langs: &["rb"], re: r"(?-u:\b)rescue(?-u:\b)[^\n]*\n\s*end(?-u:\b)|(?-u:\b)rescue\s+nil\s*$|(?-u:\b)rescue(?-u:\b)[^\n;]*;\s*end(?-u:\b)", view: View::Code, multi: true, ..VAR },
    Variant { rule: "B008", langs: &["r"], re: r"(?-u:\b)error\s*=\s*function\s*\(\s*\w*\s*\)\s*(?:\{\s*\}|NULL(?-u:\b))", view: View::Code, ..VAR },
    Variant { rule: "B008", langs: &["ex"], re: r"(?-u:\b)rescue\s+_\w*\s*->\s*(?:nil|:ok)\s*(?:\n|$)|(?-u:\b)rescue\s*\n\s*_\w*\s*->\s*(?:nil|:ok)\s*\n\s*end(?-u:\b)", view: View::Code, multi: true, ..VAR },
    Variant { rule: "B008", langs: &["vb"], re: r"(?i)(?-u:\b)Catch(?-u:\b)[^\n]*\n\s*End\s+Try(?-u:\b)", view: View::Code, multi: true, ..VAR },
    Variant { rule: "B008", langs: &["sql"], re: r"(?i)(?-u:\b)WHEN\s+OTHERS\s+THEN\s+NULL\s*;|(?-u:\b)BEGIN\s+CATCH\s+END\s+CATCH(?-u:\b)", view: View::Code, multi: true, ..VAR },
    // ----- B009: throws a text or a number -----
    Variant { rule: "B009", langs: &["dart", "cpp"], re: r#"(?-u:\b)throw\s+(?:['"]|[0-9])"#, view: View::Code, ..VAR },

    // ===================================================================
    // Code smells.
    // ===================================================================

    // ----- C001: task marker, in the comment styles the platform expression does not know -----
    Variant { rule: "C001", langs: &["lua", "sql"], re: r"--+\s*\[*\s*(?:TODO|FIXME|HACK|XXX)(?-u:\b)", ..VAR },
    Variant { rule: "C001", langs: &["vb"], re: r"(?:^|\s)(?:'|(?i:REM)\s)\s*(?:TODO|FIXME|HACK|XXX)(?-u:\b)", ..VAR },
    Variant { rule: "C001", langs: &["html"], re: r"(?:<!--|\{#|<%#|\{\{!(?:--)?|@\*)\s*(?:TODO|FIXME|HACK|XXX)(?-u:\b)", ..VAR },
    Variant { rule: "C001", langs: &["sh"], re: r"^\s*(?:(?i:REM)\s|::)\s*(?:TODO|FIXME|HACK|XXX)(?-u:\b)", ..VAR },
    // ----- C002: debug output and debugger calls left behind -----
    Variant { rule: "C002", langs: JVM, re: r#"^\s*System\.(?:out|err)\.print(?:ln|f)?\s*\(\s*"(?i:debug|here|test|xxx)(?-u:\b)|^\s*\w+\.printStackTrace\s*\(\s*\)\s*;?\s*$"#, ..VAR },
    Variant { rule: "C002", langs: &["kt", "scala", "groovy"], re: r#"^\s*println\s*\(?\s*['"](?i:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: &["go"], re: r#"^\s*(?:fmt\.Print(?:ln|f)?|log\.Print(?:ln|f)?)\s*\(\s*"(?i:debug|here|test|xxx)(?-u:\b)|^\s*(?:println|print)\s*\(|^\s*spew\.(?:Dump|Printf)\s*\("#, ..VAR },
    Variant { rule: "C002", langs: &["php"], re: r#"(?i)^\s*(?:var_dump|print_r|debug_print_backtrace|debug_zval_dump|dd|dump)\s*\(|^\s*(?:echo|print)\s*\(?\s*['"](?:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: &["rb"], re: r#"^\s*(?:binding\.(?:pry|irb|break|b)|byebug|debugger)(?-u:\b)|^\s*(?:puts|p|pp|print)\s*\(?\s*['"](?i:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: &["swift"], re: r#"^\s*debugPrint\s*\(|^\s*(?:print|NSLog)\s*\(\s*"(?i:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: &["objc"], re: r#"^\s*NSLog\s*\(\s*@"(?i:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: C_FAMILY, re: r#"^\s*(?:printf\s*\(|puts\s*\(|fprintf\s*\(\s*stderr\s*,|(?:std::)?c(?:out|err)\s*<<)\s*"(?i:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: DOTNET, re: r#"^\s*(?:Console|Debug|Trace)\.Write(?:Line)?\s*\(\s*\$?@?"(?i:debug|here|test|xxx)(?-u:\b)|^\s*Debugger\.(?:Break|Launch)\s*\("#, ..VAR },
    Variant { rule: "C002", langs: &["dart"], re: r#"^\s*(?:print|debugPrint)\s*\(\s*['"](?i:debug|here|test|xxx)(?-u:\b)|^\s*debugger\s*\("#, ..VAR },
    Variant { rule: "C002", langs: &["lua"], re: r#"^\s*print\s*\(\s*['"](?i:debug|here|test|xxx)(?-u:\b)"#, ..VAR },
    Variant { rule: "C002", langs: &["pl"], re: r#"^\s*(?:print|warn)\s+(?:STDERR\s+)?['"](?i:debug|here|test|xxx)(?-u:\b)|^\s*(?:print|warn)\s+(?:STDERR\s+)?Dumper\s*\("#, ..VAR },
    Variant { rule: "C002", langs: &["r"], re: r#"^\s*(?:print|cat|message)\s*\(\s*['"](?i:debug|here|test|xxx)(?-u:\b)|^\s*browser\s*\(\s*\)"#, ..VAR },
    Variant { rule: "C002", langs: &["ex"], re: r"^\s*(?:\|>\s*)?IO\.inspect(?-u:\b)|^\s*(?:require\s+IEx\s*;\s*)?IEx\.pry(?-u:\b)|^\s*(?:\|>\s*)?dbg\s*\(", ..VAR },
    Variant { rule: "C002", langs: &["html"], re: r"^\s*console\.(?:log|debug|trace)\s*\(|^\s*debugger\s*;?\s*$", ..VAR },
    Variant { rule: "C002", langs: &["py"], re: r"^\s*(?:breakpoint\s*\(\s*\)|(?:i?pdb|pudb)\.set_trace\s*\(\s*\)|import\s+i?pdb(?-u:\b))", ..VAR },
    Variant { rule: "C002", langs: &["sql"], re: r"(?i)^\s*(?:PRINT|RAISE\s+NOTICE)\s+N?'(?:debug|here|test|xxx)(?-u:\b)", ..VAR },
    // ----- C005: handler that catches everything -----
    Variant {
        rule: "C005",
        langs: JVM,
        re: r"(?-u:\b)catch\s*\(\s*(?:final\s+)?(?:java\.lang\.)?Throwable\s+\w+\s*\)|(?-u:\b)catch\s*\(\s*\w+\s*:\s*(?:kotlin\.)?Throwable\s*\)|(?-u:\b)catch\s*\(\s*(?:final\s+)?(?:Exception|Throwable)\s+(?:_|ignored?|unused)\s*\)|(?-u:\b)catch\s*\(\s*(?:_|ignored?|unused)\s*:\s*(?:Exception|Throwable)\s*\)|(?-u:\b)case\s+_\s*:\s*Throwable\s*=>|(?-u:\b)catch\s*\{\s*case\s+_\s*=>",
        view: View::Code,
        ..VAR
    },
    Variant { rule: "C005", langs: &["php"], re: r"(?-u:\b)catch\s*\(\s*\\?Throwable\s+\$\w+\s*\)|(?-u:\b)catch\s*\(\s*\\?(?:Exception|Throwable)\s*\)", view: View::Code, ..VAR },
    Variant { rule: "C005", langs: &["rb"], re: r"(?-u:\b)rescue\s+(?:::)?Exception(?-u:\b)", view: View::Code, ..VAR },
    Variant { rule: "C005", langs: &["cpp", "objc"], re: r"(?-u:\b)catch\s*\(\s*\.\.\.\s*\)|@catch\s*\(\s*id\s+\w+\s*\)", view: View::Code, ..VAR },
    Variant { rule: "C005", langs: &["dart"], re: r"(?-u:\b)catch\s*\(\s*_\s*\)", view: View::Code, ..VAR },
    Variant { rule: "C005", langs: &["ex"], re: r"(?-u:\b)rescue\s*\n\s*_\w*\s*->|(?-u:\b)rescue\s+_\w*\s*->", view: View::Code, multi: true, ..VAR },
    Variant { rule: "C005", langs: &["vb"], re: r"(?i)^\s*Catch\s*$", view: View::Code, ..VAR },
    // ----- C006: function with too many parameters (nine or more on the line, as in the platform) -----
    Variant { rule: "C006", langs: &["kt"], re: r"(?-u:\b)fun\s+(?:<[^>\n]*>\s*)?(?:\w+\.)?\w+\s*\((?:[^(),<]*,){8,}[^()<]*\)", view: View::Code, ..VAR },
    Variant { rule: "C006", langs: &["swift"], re: r"(?-u:\b)func\s+\w+\s*(?:<[^>\n]*>)?\s*\((?:[^(),<]*,){8,}[^()<]*\)", view: View::Code, ..VAR },
    Variant { rule: "C006", langs: &["go"], re: r"(?-u:\b)func\s+(?:\([^)\n]*\)\s*)?\w+\s*\((?:[^(),]*,){8,}[^()]*\)", view: View::Code, ..VAR },
    Variant {
        rule: "C006",
        langs: &["java", "cs"],
        re: r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|virtual|override|async|synchronized|sealed|extern|unsafe|native|default|partial)\s+)+[\w<>\[\],.?]+\s+\w+\s*(?:<[^>\n]*>)?\s*\((?:[^(),<]*,){8,}[^()<]*\)",
        not: Some(r"(?-u:\b)(?:record|class|struct|interface|new|return|throw|await|delegate)(?-u:\b)|="),
        view: View::Code,
        ..VAR
    },
    Variant {
        rule: "C006",
        langs: C_FAMILY,
        re: r"^[A-Za-z_][\w \t*&:<>]*?[ \t*&]\w+\s*\((?:[^(),]*,){8,}[^()]*\)\s*(?:const\s*)?(?:\{|$)",
        not: Some(r"=|^\s*(?:return|else|typedef|case|goto|new|delete|throw)(?-u:\b)"),
        view: View::Code,
        ..VAR
    },
    Variant { rule: "C006", langs: &["lua", "r"], re: r"(?-u:\b)function\s*(?:[\w.:]+)?\s*\((?:[^(),]*,){8,}[^()]*\)", view: View::Code, ..VAR },
    Variant { rule: "C006", langs: &["pl"], re: r"(?-u:\b)my\s*\((?:\s*[$@%]\w+\s*,){8,}\s*[$@%]\w+\s*\)\s*=\s*@_", view: View::Code, ..VAR },
    Variant { rule: "C006", langs: &["ex"], re: r"(?-u:\b)defp\s+\w+[?!]?\s*\((?:[^(),]*,){8,}[^()]*\)", view: View::Code, ..VAR },
    Variant { rule: "C006", langs: &["vb"], re: r"(?i)(?-u:\b)(?:Sub|Function)\s+\w+\s*\((?:[^(),]*,){8,}[^()]*\)", view: View::Code, ..VAR },
    // ----- C007: the analyzer silenced for a whole file or block -----
    Variant {
        rule: "C007",
        langs: JVM,
        re: r#"@SuppressWarnings\s*\(\s*(?:value\s*=\s*)?"all"\s*\)|@file:Suppress\s*\(|//\s*CHECKSTYLE[:.]\s*OFF(?-u:\b)|//\s*noinspection\s+ALL(?-u:\b)|(?://|/\*)\s*ktlint-disable\s*(?:\*/)?\s*$|//\s*detekt:disable(?-u:\b)|//\s*scalastyle:off\s*$|//\s*scalafix:off\s*$|//\s*codenarc-disable\s*$"#,
        ..VAR
    },
    // in the first languages this marker can be one of the project's own (`[suppress] markers`)
    Variant { rule: "C007", langs: LATER, re: r"(?://|#|--)\s*NOSONAR(?-u:\b)", ..VAR },
    Variant { rule: "C007", langs: &["go"], re: r"//\s*nolint\s*(?:$|//)|//\s*nolint:all(?-u:\b)|//\s*#nosec\s*(?:$|--|//)|//\s*lint:file-ignore(?-u:\b)|//\s*revive:disable\s*$", ..VAR },
    Variant { rule: "C007", langs: &["php"], re: r"@?phpcs:disable\s*(?:\*/|$)|(?-u:\b)phpcs:ignoreFile(?-u:\b)|@codingStandardsIgnore(?:File|Start)(?-u:\b)|@phpstan-ignore-file(?-u:\b)|(?-u:\b)phpmd:ignoreFile(?-u:\b)", ..VAR },
    Variant { rule: "C007", langs: &["rb"], re: r"^\s*#\s*rubocop:disable(?-u:\b)|#\s*rubocop:disable\s+all(?-u:\b)|^#\s*typed:\s*ignore(?-u:\b)", ..VAR },
    Variant { rule: "C007", langs: &["swift"], re: r"//\s*swiftlint:disable\s+\w", ..VAR },
    Variant {
        rule: "C007",
        langs: C_FAMILY,
        // a pragma for one named warning is the usual way to build with several compilers: only the blanket forms count
        re: r#"//\s*NOLINT(?:BEGIN)?\s*(?:$|\(\s*\*\s*\))|#\s*pragma\s+(?:clang|GCC)\s+diagnostic\s+ignored\s+"-W(?:all|extra|everything)"|#\s*pragma\s+GCC\s+system_header(?-u:\b)|#\s*pragma\s+warning\s*\(\s*push\s*,\s*0\s*\)|//\s*cppcheck-suppress\s+\*"#,
        ..VAR
    },
    Variant { rule: "C007", langs: &["dart"], re: r"//\s*ignore_for_file\s*:", ..VAR },
    Variant { rule: "C007", langs: DOTNET, re: r"(?://|')\s*ReSharper\s+disable\s+(?:All(?-u:\b)|[A-Z]\w+\s*$)|(?i:^\s*#Disable\s+Warning(?-u:\b))", not: Some(r"disable\s+once(?-u:\b)"), ..VAR },
    Variant { rule: "C007", langs: &["js"], re: r"(?-u:\b)tslint:disable\s*(?:\*/|$)|(?-u:\b)deno-lint-ignore-file(?-u:\b)|(?-u:\b)biome-ignore-all(?-u:\b)|(?-u:\b)jshint\s+ignore:start(?-u:\b)|(?-u:\b)oxlint-disable\s*(?:\*/|$)", ..VAR },
    Variant { rule: "C007", langs: &["py"], re: r"#\s*pylint:\s*(?:disable=all(?-u:\b)|skip-file(?-u:\b)|disable-all(?-u:\b))|#\s*(?:flake8|ruff):\s*noqa(?-u:\b)|#\s*mypy:\s*ignore-errors(?-u:\b)|#\s*nosec\s*$", ..VAR },
    Variant { rule: "C007", langs: &["rs"], re: r"#!\[allow\(\s*clippy::(?:all|pedantic|correctness|suspicious|complexity|perf|style)(?-u:\b)", ..VAR },
    Variant { rule: "C007", langs: &["lua"], re: r"--\s*luacheck:\s*(?:push\s+)?ignore\s*$", ..VAR },
    Variant { rule: "C007", langs: &["pl"], re: r"##\s*no\s+critic\s*(?:$|;)|^\s*no\s+(?:strict|warnings)\s*;", ..VAR },
    Variant { rule: "C007", langs: &["r"], re: r"#\s*nolint(?:\s+start)?\s*$", ..VAR },
    Variant { rule: "C007", langs: &["ex"], re: r"#\s*credo:disable-for-this-file(?-u:\b)", ..VAR },
    Variant { rule: "C007", langs: &["sql"], re: r"--\s*noqa\s*$|--\s*noqa:\s*disable=all(?-u:\b)", ..VAR },
];
