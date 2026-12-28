//! End-to-end tests of the lock files: the `molosk` binary scans a project
//! written on the spot, with one folder per stack, and must find the lock file
//! next to each manifest, pin the direct dependencies and list the transitive ones.
//! The formats themselves are covered by the unit tests in `src/manifest.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// Scans `root` offline (nothing leaves the machine) and returns the JSON report.
fn scan(root: &Path) -> Value {
    // one configuration folder per project: the tests run side by side
    let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let cfg = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-config"));
    std::fs::create_dir_all(&cfg).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_molosk"));
    for k in ["MOLOSK_SERVER", "MOLOSK_TOKEN", "MOLOSK_OSV_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "LC_ALL", "LC_MESSAGES", "LANG"] {
        c.env_remove(k);
    }
    c.env("MOLOSK_CONFIG_DIR", &cfg).env("NO_COLOR", "1").env("MOLOSK_LANG", "en");
    let out = c.args(["scan", "--offline", "--no-code", "--format", "json"]).arg(root).output().expect("could not run the binary");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("the report is JSON")
}

/// The lock file reported for a manifest (`null` when there is none).
fn lock_of<'a>(report: &'a Value, manifest: &str) -> &'a Value {
    let m = report["manifests"].as_array().unwrap().iter().find(|m| m["path"] == manifest).unwrap_or_else(|| panic!("{manifest} was not read"));
    assert!(m["error"].is_null(), "{manifest}: {}", m["error"]);
    &m["lock"]
}

/// The dependency a manifest declares or brings in through its lock file.
fn dep<'a>(report: &'a Value, manifest: &str, name: &str) -> &'a Value {
    report["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["manifest"] == manifest && d["name"] == name)
        .unwrap_or_else(|| panic!("{name} of {manifest} is missing"))
}

const YARN_LOCK: &str = "# yarn lockfile v1\n\n\naccepts@~1.3.8:\n  version \"1.3.8\"\n\nexpress@^4.18.0:\n  version \"4.18.2\"\n  dependencies:\n    accepts \"~1.3.8\"\n";

#[test]
fn every_stack_finds_its_lock_file() {
    let root = tmp("lock-files");
    let w = |rel: &str, text: &str| write(&root, rel, text);

    // npm: yarn.lock, pnpm-lock.yaml, and package-lock.json ahead of both
    let package_json = r#"{ "dependencies": { "express": "^4.18.0" } }"#;
    w("yarn/package.json", package_json);
    w("yarn/yarn.lock", YARN_LOCK);
    w("pnpm/package.json", package_json);
    w(
        "pnpm/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      express:\n        specifier: ^4.18.0\n        version: 4.18.3\n\npackages:\n\n  express@4.18.3:\n    resolution: {integrity: sha512-x}\n\n  negotiator@0.6.3:\n    resolution: {integrity: sha512-y}\n",
    );
    w("both/package.json", package_json);
    w("both/package-lock.json", r#"{ "lockfileVersion": 3, "packages": { "": {}, "node_modules/express": { "version": "4.19.2" } } }"#);
    w("both/yarn.lock", YARN_LOCK);

    // PyPI: poetry.lock, uv.lock and pdm.lock for pyproject.toml; Pipfile.lock for Pipfile
    let pyproject = "[project]\nname = \"demo\"\ndependencies = [\"httpx>=0.27\"]\n";
    w("poetry/pyproject.toml", pyproject);
    w("poetry/poetry.lock", "[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\n\n[[package]]\nname = \"anyio\"\nversion = \"4.3.0\"\n");
    w("uv/pyproject.toml", pyproject);
    w("uv/uv.lock", "version = 1\n\n[[package]]\nname = \"httpx\"\nversion = \"0.27.1\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n");
    w("pdm/pyproject.toml", pyproject);
    w("pdm/pdm.lock", "[[package]]\nname = \"httpx\"\nversion = \"0.27.2\"\ngroups = [\"default\"]\n");
    w("pipenv/Pipfile", "[packages]\nflask = \"*\"\n\n[dev-packages]\npytest = \"*\"\n");
    w("pipenv/Pipfile.lock", r#"{ "default": { "flask": { "version": "==3.0.2" }, "werkzeug": { "version": "==3.0.1" } }, "develop": { "pytest": { "version": "==8.0.0" } } }"#);

    // Packagist, RubyGems, NuGet
    w("php/composer.json", r#"{ "require": { "monolog/monolog": "^3.5" } }"#);
    w("php/composer.lock", r#"{ "packages": [ { "name": "monolog/monolog", "version": "3.5.0" }, { "name": "psr/log", "version": "3.0.0" } ], "packages-dev": [ { "name": "phpunit/phpunit", "version": "10.5.10" } ] }"#);
    w("ruby/Gemfile", "source 'https://rubygems.org'\ngem 'puma', '~> 6.4'\n");
    w("ruby/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    nio4r (2.7.0)\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nDEPENDENCIES\n  puma (~> 6.4)\n");
    w("dotnet/App.csproj", r#"<Project><ItemGroup><PackageReference Include="Serilog" Version="[3.0,4.0)" /></ItemGroup></Project>"#);
    w(
        "dotnet/packages.lock.json",
        r#"{ "version": 1, "dependencies": { "net8.0": { "Serilog": { "type": "Direct", "requested": "[3.0.0, 4.0.0)", "resolved": "3.1.1" }, "System.Text.Json": { "type": "Transitive", "resolved": "8.0.0" } } } }"#,
    );

    // Gradle: gradle.lockfile next to the build file, version catalog at the root of the build
    w("gradle/libs.versions.toml", "[versions]\nokhttp = \"4.12.0\"\n\n[libraries]\nokhttp = { module = \"com.squareup.okhttp3:okhttp\", version.ref = \"okhttp\" }\n");
    w("app/build.gradle.kts", "dependencies {\n    implementation(libs.okhttp)\n    runtimeOnly(\"org.postgresql:postgresql\")\n    testImplementation(\"junit:junit:4.13.2\")\n}\n");
    w("app/gradle.lockfile", "# This is a Gradle generated file for dependency locking.\norg.postgresql:postgresql:42.7.1=runtimeClasspath\ncom.squareup.okio:okio:3.6.0=runtimeClasspath\nempty=\n");
    w("lib/build.gradle", "dependencies {\n    api libs.okhttp\n    implementation 'org.apache.commons:commons-lang3:3.14.0'\n}\n");

    // Dart, Swift, Elixir
    w("dart/pubspec.yaml", "name: demo\ndependencies:\n  http: ^1.2.0\ndev_dependencies:\n  lints: ^3.0.0\n");
    w("dart/pubspec.lock", "packages:\n  async:\n    dependency: transitive\n    source: hosted\n    version: \"2.11.0\"\n  http:\n    dependency: \"direct main\"\n    source: hosted\n    version: \"1.2.1\"\n");
    w("swift/Package.swift", "let package = Package(\n    name: \"Demo\",\n    dependencies: [\n        .package(url: \"https://github.com/apple/swift-nio.git\", from: \"2.62.0\"),\n    ]\n)\n");
    w(
        "swift/Package.resolved",
        r#"{ "pins": [ { "identity": "swift-atomics", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-atomics.git", "state": { "version": "1.2.0" } },
            { "identity": "swift-nio", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-nio.git", "state": { "version": "2.65.0" } } ], "version": 2 }"#,
    );
    w("elixir/mix.exs", "defmodule Demo.MixProject do\n  defp deps do\n    [\n      {:phoenix, \"~> 1.7.10\"},\n      {:credo, \"~> 1.7\", only: :dev}\n    ]\n  end\nend\n");
    w("elixir/mix.lock", "%{\n  \"phoenix\": {:hex, :phoenix, \"1.7.11\", \"aa\", [:mix], [], \"hexpm\", \"bb\"},\n  \"plug\": {:hex, :plug, \"1.15.3\", \"cc\", [:mix], [], \"hexpm\", \"dd\"},\n}\n");

    let r = scan(&root);
    let check = |manifest: &str, lock: &str, name: &str, version: &str| {
        assert_eq!(lock_of(&r, manifest), lock, "{manifest}");
        let d = dep(&r, manifest, name);
        assert_eq!(d["version"], version, "{manifest}: {name}");
        assert_eq!(d["locked"], true, "{manifest}: {name}");
    };
    check("yarn/package.json", "yarn/yarn.lock", "express", "4.18.2");
    check("pnpm/package.json", "pnpm/pnpm-lock.yaml", "express", "4.18.3");
    check("both/package.json", "both/package-lock.json", "express", "4.19.2");
    check("poetry/pyproject.toml", "poetry/poetry.lock", "httpx", "0.27.0");
    check("uv/pyproject.toml", "uv/uv.lock", "httpx", "0.27.1");
    check("pdm/pyproject.toml", "pdm/pdm.lock", "httpx", "0.27.2");
    check("pipenv/Pipfile", "pipenv/Pipfile.lock", "flask", "3.0.2");
    check("php/composer.json", "php/composer.lock", "monolog/monolog", "3.5.0");
    check("ruby/Gemfile", "ruby/Gemfile.lock", "puma", "6.4.2");
    check("dotnet/App.csproj", "dotnet/packages.lock.json", "Serilog", "3.1.1");
    check("app/build.gradle.kts", "app/gradle.lockfile", "org.postgresql:postgresql", "42.7.1");
    check("dart/pubspec.yaml", "dart/pubspec.lock", "http", "1.2.1");
    check("swift/Package.swift", "swift/Package.resolved", "github.com/apple/swift-nio", "2.65.0");
    check("elixir/mix.exs", "elixir/mix.lock", "phoenix", "1.7.11");

    // transitive dependencies come from the lock file, under the manifest it belongs to
    for (manifest, name, eco) in [
        ("yarn/package.json", "accepts", "npm"),
        ("pnpm/package.json", "negotiator", "npm"),
        ("poetry/pyproject.toml", "anyio", "pypi"),
        ("pipenv/Pipfile", "werkzeug", "pypi"),
        ("php/composer.json", "psr/log", "php"),
        ("ruby/Gemfile", "nio4r", "gem"),
        ("dotnet/App.csproj", "System.Text.Json", "nuget"),
        ("app/build.gradle.kts", "com.squareup.okio:okio", "maven"),
        ("dart/pubspec.yaml", "async", "pub"),
        ("swift/Package.swift", "github.com/apple/swift-atomics", "swift"),
        ("elixir/mix.exs", "plug", "hex"),
    ] {
        let d = dep(&r, manifest, name);
        assert_eq!(d["direct"], false, "{manifest}: {name}");
        assert_eq!(d["locked"], true, "{manifest}: {name}");
        assert_eq!(d["eco"], eco, "{manifest}: {name}");
    }
    // development only, by what the lock file or the manifest says
    assert_eq!(dep(&r, "pipenv/Pipfile", "pytest")["scope"], "dev");
    assert_eq!(dep(&r, "php/composer.json", "phpunit/phpunit")["scope"], "dev");
    assert_eq!(dep(&r, "elixir/mix.exs", "credo")["scope"], "dev");
    assert_eq!(dep(&r, "app/build.gradle.kts", "junit:junit")["scope"], "dev");
    // not in the lock file: not pinned
    assert!(dep(&r, "elixir/mix.exs", "credo")["version"].is_null());
    assert_eq!(dep(&r, "dart/pubspec.yaml", "lints")["locked"], false);

    // the version catalog is found from the folder of the build file upwards; it declares
    // the version (not locked), and is the file shown when there is no gradle.lockfile
    let okhttp = dep(&r, "app/build.gradle.kts", "com.squareup.okhttp3:okhttp");
    assert_eq!(okhttp["version"], "4.12.0");
    assert_eq!(okhttp["locked"], false);
    assert_eq!(lock_of(&r, "lib/build.gradle"), "gradle/libs.versions.toml");
    assert_eq!(dep(&r, "lib/build.gradle", "org.apache.commons:commons-lang3")["version"], "3.14.0");

    // lock files and the catalog are not manifests of their own
    let manifests: Vec<&str> = r["manifests"].as_array().unwrap().iter().map(|m| m["path"].as_str().unwrap()).collect();
    assert_eq!(manifests.len(), 15, "{manifests:?}");
    // the uv project itself is not one of its dependencies
    assert!(!r["dependencies"].as_array().unwrap().iter().any(|d| d["name"] == "demo"));
}

#[test]
fn manifests_without_a_lock_file_keep_what_they_declare() {
    let root = tmp("lock-files-none");
    write(&root, "package.json", r#"{ "dependencies": { "express": "^4.18.0", "anything": "*" } }"#);
    write(&root, "pubspec.yaml", "name: demo\ndependencies:\n  http: ^1.2.0\n  intl: any\n");
    write(&root, "mix.exs", "defp deps do\n  [{:phoenix, \"~> 1.7.10\"}, {:jason, \"1.4.1\"}]\nend\n");
    write(&root, "Package.swift", ".package(url: \"https://github.com/vapor/vapor.git\", exact: \"4.89.0\"),\n.package(url: \"https://github.com/apple/swift-log.git\", branch: \"main\")\n");
    write(&root, "build.gradle", "dependencies {\n    implementation 'com.google.guava:guava:32.1.3-jre'\n    implementation libs.okhttp\n}\n");
    // a broken lock file is the same as none, and never an error
    write(&root, "yarn.lock", "\u{0}{{{ not a lock file\n  version\n");
    let r = scan(&root);
    assert_eq!(lock_of(&r, "package.json"), "yarn.lock");
    for manifest in ["pubspec.yaml", "mix.exs", "Package.swift", "build.gradle"] {
        assert!(lock_of(&r, manifest).is_null(), "{manifest}");
    }
    let deps = r["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 10);
    assert!(deps.iter().all(|d| d["direct"] == true && d["locked"] == false));
    assert_eq!(dep(&r, "package.json", "express")["version"], "4.18.0");
    assert!(dep(&r, "package.json", "anything")["version"].is_null());
    assert!(dep(&r, "pubspec.yaml", "intl")["version"].is_null());
    assert!(dep(&r, "mix.exs", "phoenix")["version"].is_null());
    assert_eq!(dep(&r, "mix.exs", "jason")["version"], "1.4.1");
    assert_eq!(dep(&r, "Package.swift", "github.com/vapor/vapor")["version"], "4.89.0");
    assert!(dep(&r, "Package.swift", "github.com/apple/swift-log")["version"].is_null());
    assert_eq!(dep(&r, "build.gradle", "com.google.guava:guava")["version"], "32.1.3-jre");
    // a catalog reference with no catalog to read: listed as written, not pinned
    assert!(dep(&r, "build.gradle", "libs.okhttp")["version"].is_null());
    let ecos: std::collections::BTreeSet<&str> = deps.iter().map(|d| d["eco"].as_str().unwrap()).collect();
    assert_eq!(ecos.into_iter().collect::<Vec<_>>(), ["hex", "maven", "npm", "pub", "swift"]);
}

/// Symbolic links need a privilege on Windows, so this runs on Linux and macOS
/// (`make test-linux` runs the whole suite in a container).
#[cfg(not(unix))]
#[test]
#[ignore = "symbolic links need a privilege on Windows: this test runs on Linux and macOS (make test-linux)"]
fn a_lock_file_that_is_a_link_is_not_read() {}

/// Like the walk, the lock file lookup follows no links: a link could point
/// outside the project, and what it holds would end up in the report.
#[cfg(unix)]
#[test]
fn a_lock_file_that_is_a_link_is_not_read() {
    use std::os::unix::fs::symlink;
    let outside = tmp("lock-files-outside");
    write(&outside, "yarn.lock", YARN_LOCK);
    write(&outside, "gradle/libs.versions.toml", "[libraries]\nokhttp = \"com.squareup.okhttp3:okhttp:4.12.0\"\n");
    let root = tmp("lock-files-link");
    write(&root, "package.json", r#"{ "dependencies": { "express": "^4.18.0" } }"#);
    write(&root, "app/build.gradle", "dependencies {\n    implementation libs.okhttp\n}\n");
    symlink(outside.join("yarn.lock"), root.join("yarn.lock")).unwrap();
    symlink(outside.join("gradle"), root.join("gradle")).unwrap();
    let r = scan(&root);
    assert!(lock_of(&r, "package.json").is_null());
    assert!(lock_of(&r, "app/build.gradle").is_null());
    let deps = r["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 2, "{deps:?}");
    assert_eq!(dep(&r, "package.json", "express")["version"], "4.18.0");
    assert_eq!(dep(&r, "package.json", "express")["locked"], false);
    assert!(dep(&r, "app/build.gradle", "libs.okhttp")["version"].is_null());
}
