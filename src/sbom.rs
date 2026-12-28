//! Software bill of materials (SBOM) of a scan report: CycloneDX 1.5 and SPDX 2.3, as JSON.
//!
//! Both documents come only from the report that is already in memory: nothing is looked up and
//! nothing leaves the machine. The same report always gives the same document: the dependencies
//! are sorted and the identifiers (serial number, document namespace) are derived from the
//! content instead of drawn at random.
//!
//! Private and local dependencies are listed as well, since the document is a local file. A
//! local one (path, git, workspace) has no package URL: it is not in any registry.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};

use crate::osv::Vuln;
use crate::report::{DepEntry, Report};

const TOOL: &str = "molosk-scanner";

/// `bom-ref` of the scanned project in the CycloneDX document.
const PROJECT_REF: &str = "molosk:project";

/// Identifier of the scanned project in the SPDX document.
const SPDX_PROJECT: &str = "SPDXRef-RootPackage";

// ---------- package URL ----------

/// Percent-encodes one segment of a package URL: everything except letters, digits and `.-_~:`.
fn encode(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b':') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// An exact version: not empty, and with no range operator or space in it.
fn is_exact(version: &str) -> bool {
    !version.is_empty() && !version.chars().any(|c| c.is_whitespace() || matches!(c, '^' | '~' | '<' | '>' | '=' | '*' | '|' | ','))
}

fn segments(path: &str) -> Vec<String> {
    path.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// `host/owner/repo` out of the location of a Swift package: `https://github.com/apple/swift-nio.git`,
/// `git@github.com:apple/swift-nio.git` or `github.com/apple/swift-nio`. None when there is no
/// host in it (the bare identity of a package does not say where it comes from).
fn swift_path(location: &str) -> Option<Vec<String>> {
    let rest = location.split_once("://").map(|(_, rest)| rest).unwrap_or(location);
    // user@host
    let rest = match rest.split_once('@') {
        Some((user, host)) if !user.contains('/') => host,
        _ => rest,
    };
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let mut parts: Vec<&str> = rest.split(['/', ':']).filter(|s| !s.is_empty()).collect();
    // host:port/owner/repo
    if parts.len() > 3 && parts.get(1).is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())) {
        parts.remove(1);
    }
    let host = parts.first().filter(|h| h.contains('.'))?.to_lowercase();
    if parts.len() < 3 {
        return None;
    }
    Some(std::iter::once(host).chain(parts.iter().skip(1).map(|s| s.to_string())).collect())
}

/// Package URL of a dependency (https://github.com/package-url/purl-spec), None when there is
/// no exact version or the ecosystem has no package URL type. A local dependency has none
/// either: the caller knows which ones are local (`DepEntry.local`) and does not ask.
///
/// The names follow the rules of each type: lowercase for npm, PyPI (with `_` as `-`),
/// Composer, pub and Hex. Go module paths keep their case: they are case sensitive, and the
/// lowercase form the specification asks for names a different module.
pub fn purl(eco: &str, name: &str, version: &str) -> Option<String> {
    let (name, version) = (name.trim(), version.trim());
    if name.is_empty() || !is_exact(version) {
        return None;
    }
    let lower = name.to_lowercase();
    let mut version = version.to_string();
    let (kind, path) = match eco {
        // the scope of `@scope/name` is the namespace
        "npm" => ("npm", segments(&lower)),
        "pypi" => ("pypi", vec![lower.replace('_', "-")]),
        "cargo" => ("cargo", vec![name.to_string()]),
        "nuget" => ("nuget", vec![name.to_string()]),
        // vendor/name
        "php" => ("composer", segments(&lower)),
        "go" => {
            // the report keeps the version without the "v" that go.mod and the module proxy use
            if version.starts_with(|c: char| c.is_ascii_digit()) {
                version.insert(0, 'v');
            }
            ("golang", segments(name))
        }
        // group:artifact
        "maven" => {
            let (group, artifact) = name.split_once(':')?;
            let artifact = artifact.split(':').next().unwrap_or(artifact);
            if group.is_empty() || artifact.is_empty() {
                return None;
            }
            ("maven", vec![group.to_string(), artifact.to_string()])
        }
        "gem" => ("gem", vec![name.to_string()]),
        "pub" => ("pub", vec![lower]),
        "swift" => ("swift", swift_path(name)?),
        // an organization of hex.pm comes as org/name
        "hex" => ("hex", segments(&lower)),
        _ => return None,
    };
    if path.is_empty() {
        return None;
    }
    let path: Vec<String> = path.iter().map(|s| encode(s)).collect();
    Some(format!("pkg:{kind}/{}@{}", path.join("/"), encode(&version)))
}

fn dep_purl(d: &DepEntry) -> Option<String> {
    if d.local {
        return None;
    }
    purl(d.eco, &d.name, d.version.as_deref()?)
}

// ---------- identifiers ----------

/// 128 bits out of the content, for the identifiers of the documents: two FNV-1a style streams
/// over the same bytes (different start, multiplier and rotation), each one finished with an
/// xorshift-multiply mix. Not cryptographic: it only has to tell one report from another.
struct Digest {
    a: u64,
    b: u64,
}

impl Digest {
    fn new() -> Digest {
        Digest { a: 0xcbf2_9ce4_8422_2325, b: 0x9e37_79b9_7f4a_7c15 }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.a = (self.a ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            self.b = (self.b.rotate_left(5) ^ u64::from(byte)).wrapping_mul(0xff51_afd7_ed55_8ccd);
        }
    }

    /// A field goes in with its length in front: ("ab", "c") and ("a", "bc") must differ.
    fn field(&mut self, text: &str) {
        self.bytes(&(text.len() as u64).to_le_bytes());
        self.bytes(text.as_bytes());
    }

    fn flags(&mut self, flags: &[bool]) {
        for flag in flags {
            self.bytes(&[u8::from(*flag)]);
        }
    }

    fn finish(&self) -> (u64, u64) {
        (mix(self.a), mix(self.b ^ self.a.rotate_left(32)))
    }
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

/// UUID of the document, derived from what goes into it: the project, the moment of the scan
/// and the dependencies with their vulnerabilities. Version 8 of RFC 9562 (a UUID whose bits
/// are the producer's own), since it is neither random nor one of the standard name hashes.
fn uuid(report: &Report, deps: &[&DepEntry]) -> String {
    let mut d = Digest::new();
    d.field(&report.project.name);
    d.field(report.project.commit.as_deref().unwrap_or(""));
    d.field(&report.scanned_at);
    d.field(report.scanner.version);
    d.field(&deps.len().to_string());
    for dep in deps {
        d.field(dep.eco);
        d.field(&dep.name);
        d.flags(&[dep.version.is_some(), dep.direct, dep.local, dep.private]);
        d.field(dep.version.as_deref().unwrap_or(""));
        d.field(dep.scope);
        d.field(&dep.manifest);
        d.field(&dep.vulns.len().to_string());
        for v in &dep.vulns {
            d.field(&v.id);
            d.field(&v.severity);
            d.field(v.fixed.as_deref().unwrap_or(""));
        }
    }
    let (high, low) = d.finish();
    let high = (high & 0xffff_ffff_ffff_0fff) | 0x8000;
    let low = (low & 0x3fff_ffff_ffff_ffff) | 0x8000_0000_0000_0000;
    format!("{:08x}-{:04x}-{:04x}-{:04x}-{:012x}", high >> 32, (high >> 16) & 0xffff, high & 0xffff, low >> 48, low & 0xffff_ffff_ffff)
}

/// The dependencies in the order of the documents: ecosystem, name, version, manifest. It does
/// not depend on the order the scan found them in.
fn sorted<'a>(report: &'a Report) -> Vec<&'a DepEntry> {
    let mut deps: Vec<&'a DepEntry> = report.dependencies.iter().collect();
    deps.sort_by_cached_key(|d| {
        let d: &'a DepEntry = d;
        (d.eco, d.name.to_lowercase(), d.name.as_str(), d.version.as_deref().unwrap_or(""), d.manifest.as_str(), d.scope, d.declared.as_str(), !d.direct, d.local, d.private)
    });
    deps
}

/// A commit, a version...: only when there is something in it.
fn known(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

fn project_name(report: &Report) -> &str {
    let name = report.project.name.trim();
    if name.is_empty() {
        "project"
    } else {
        name
    }
}

// ---------- CycloneDX ----------

/// One `bom-ref` per dependency, in the same order: its package URL or, when it has none, a
/// name of our own. A package that shows up again (declared in another manifest) gets `#2`, `#3`...
fn bom_refs(deps: &[&DepEntry]) -> Vec<String> {
    let mut used: HashSet<String> = HashSet::from([PROJECT_REF.to_string()]);
    let mut repeats: HashMap<String, usize> = HashMap::new();
    deps.iter()
        .map(|d| {
            let base = dep_purl(d).unwrap_or_else(|| match known(&d.version) {
                Some(version) => format!("molosk:{}/{}@{version}", d.eco, d.name),
                None => format!("molosk:{}/{}", d.eco, d.name),
            });
            let mut candidate = base.clone();
            while !used.insert(candidate.clone()) {
                let n = repeats.entry(base.clone()).or_insert(1);
                *n += 1;
                candidate = format!("{base}#{n}");
            }
            candidate
        })
        .collect()
}

fn property(name: &str, value: &str) -> Value {
    json!({ "name": name, "value": value })
}

/// Does the text read as a SPDX license expression (`MIT`, `(MIT OR Apache-2.0)`)? What the lock
/// file states is not checked against the list of SPDX ids: only its shape is.
fn spdx_expression(license: &str) -> bool {
    let mut words = 0;
    let mut operator_expected = false;
    for token in license.replace(['(', ')'], " ").split_whitespace() {
        let operator = ["AND", "OR", "WITH"].contains(&token);
        if operator != operator_expected || (!operator && !token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))) {
            return false;
        }
        operator_expected = !operator;
        words += 1;
    }
    words > 0 && operator_expected && license.matches('(').count() == license.matches(')').count()
}

fn component(d: &DepEntry, bom_ref: &str) -> Value {
    let mut c = Map::new();
    c.insert("type".into(), "library".into());
    c.insert("bom-ref".into(), bom_ref.into());
    c.insert("name".into(), d.name.as_str().into());
    if let Some(version) = known(&d.version) {
        c.insert("version".into(), version.into());
    }
    if let Some(purl) = dep_purl(d) {
        c.insert("purl".into(), purl.into());
    }
    c.insert("scope".into(), if d.scope == "dev" { "optional" } else { "required" }.into());
    if let Some(license) = d.license.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        // an expression when it reads as one; otherwise the words of the lock file, as a name
        let entry = if spdx_expression(license) { json!({ "expression": license }) } else { json!({ "license": { "name": license } }) };
        c.insert("licenses".into(), json!([entry]));
    }
    let mut properties = vec![
        property("molosk:direct", if d.direct { "true" } else { "false" }),
        property("molosk:manifest", &d.manifest),
        property("molosk:ecosystem", d.eco),
    ];
    if d.private {
        properties.push(property("molosk:private", "true"));
    }
    if d.local {
        properties.push(property("molosk:local", "true"));
    }
    c.insert("properties".into(), properties.into());
    Value::Object(c)
}

/// Severity of OSV in the words of CycloneDX.
fn severity(osv: &str) -> &'static str {
    match osv.to_ascii_uppercase().as_str() {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "MODERATE" | "MEDIUM" => "medium",
        "LOW" => "low",
        _ => "unknown",
    }
}

fn vulnerability(d: &DepEntry, bom_ref: &str, v: &Vuln) -> Value {
    let source = json!({ "name": "OSV", "url": format!("https://osv.dev/vulnerability/{}", encode(&v.id)) });
    let mut rating = Map::new();
    rating.insert("source".into(), source.clone());
    rating.insert("severity".into(), severity(&v.severity).into());
    // the score is the CVSS 3.x base score that osv.rs computes from the vector
    if let Some(score) = v.cvss.filter(|s| s.is_finite()) {
        rating.insert("score".into(), json!(score));
        rating.insert("method".into(), "CVSSv31".into());
    }
    let mut out = Map::new();
    out.insert("id".into(), v.id.as_str().into());
    out.insert("source".into(), source);
    out.insert("ratings".into(), json!([rating]));
    if let Some(cve) = known(&v.cve).filter(|cve| *cve != v.id) {
        out.insert("references".into(), json!([{ "id": cve, "source": { "name": "NVD", "url": format!("https://nvd.nist.gov/vuln/detail/{}", encode(cve)) } }]));
    }
    if !v.summary.trim().is_empty() {
        out.insert("description".into(), v.summary.trim().into());
    }
    if let Some(fixed) = known(&v.fixed) {
        out.insert("recommendation".into(), format!("Upgrade {} to version {fixed} or later.", d.name).into());
    }
    out.insert("affects".into(), json!([{ "ref": bom_ref }]));
    Value::Object(out)
}

/// CycloneDX 1.5 JSON.
///
/// One component per dependency of the report. The dependency graph only says what the report
/// knows: the project depends on the direct ones (who brings each transitive one is not known).
/// `vulnerabilities` is present when OSV was looked up, even if empty; without the lookup the
/// field is left out, since "none found" would not be true.
pub fn cyclonedx(report: &Report) -> Value {
    let deps = sorted(report);
    let refs = bom_refs(&deps);

    let mut project = Map::new();
    project.insert("type".into(), "application".into());
    project.insert("bom-ref".into(), PROJECT_REF.into());
    project.insert("name".into(), project_name(report).into());
    if let Some(commit) = known(&report.project.commit) {
        project.insert("version".into(), commit.into());
    }

    let components: Vec<Value> = deps.iter().zip(&refs).map(|(d, r)| component(d, r)).collect();
    let direct: Vec<&str> = deps.iter().zip(&refs).filter(|(d, _)| d.direct).map(|(_, r)| r.as_str()).collect();
    let mut vulnerabilities = Vec::new();
    for (d, r) in deps.iter().zip(&refs) {
        let mut vulns: Vec<&Vuln> = d.vulns.iter().collect();
        vulns.sort_by(|a, b| a.id.cmp(&b.id));
        vulnerabilities.extend(vulns.into_iter().map(|v| vulnerability(d, r, v)));
    }

    let mut bom = Map::new();
    bom.insert("$schema".into(), "http://cyclonedx.org/schema/bom-1.5.schema.json".into());
    bom.insert("bomFormat".into(), "CycloneDX".into());
    bom.insert("specVersion".into(), "1.5".into());
    bom.insert("serialNumber".into(), format!("urn:uuid:{}", uuid(report, &deps)).into());
    bom.insert("version".into(), 1.into());
    bom.insert(
        "metadata".into(),
        json!({
            "timestamp": report.scanned_at,
            "tools": { "components": [{ "type": "application", "name": TOOL, "version": report.scanner.version }] },
            "component": project,
        }),
    );
    bom.insert("components".into(), components.into());
    bom.insert("dependencies".into(), json!([{ "ref": PROJECT_REF, "dependsOn": direct }]));
    if report.vulnerabilities.checked || !vulnerabilities.is_empty() {
        bom.insert("vulnerabilities".into(), vulnerabilities.into());
    }
    Value::Object(bom)
}

// ---------- SPDX ----------

/// The project name as a piece of the document namespace: letters, digits, `.`, `_` and `-`.
fn slug(name: &str) -> String {
    let mapped: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' }).collect();
    let parts: Vec<&str> = mapped.split('-').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        "project".into()
    } else {
        parts.join("-")
    }
}

fn spdx_package(id: &str, name: &str, version: Option<&str>, purpose: &str) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("SPDXID".into(), id.into());
    p.insert("name".into(), name.into());
    if let Some(version) = version {
        p.insert("versionInfo".into(), version.into());
    }
    p.insert("downloadLocation".into(), "NOASSERTION".into());
    p.insert("filesAnalyzed".into(), false.into());
    p.insert("licenseConcluded".into(), "NOASSERTION".into());
    p.insert("licenseDeclared".into(), "NOASSERTION".into());
    p.insert("copyrightText".into(), "NOASSERTION".into());
    p.insert("primaryPackagePurpose".into(), purpose.into());
    p
}

/// Where the package was read from and how the project uses it, in one line.
fn source_info(d: &DepEntry) -> String {
    let mut info = format!(
        "{} {} dependency ({}) declared in {}",
        if d.direct { "direct" } else { "transitive" },
        if d.scope == "dev" { "development" } else { "production" },
        d.eco,
        d.manifest
    );
    if d.private {
        info.push_str("; private");
    }
    if d.local {
        info.push_str("; local");
    }
    info
}

/// SPDX 2.3 JSON.
///
/// The document describes one root package, the scanned project, which depends on the direct
/// dependencies. The transitive ones are listed as packages with no relationship: the report
/// does not know who brings them.
pub fn spdx(report: &Report) -> Value {
    let deps = sorted(report);
    let name = project_name(report);

    let mut packages = vec![Value::Object(spdx_package(SPDX_PROJECT, name, known(&report.project.commit), "APPLICATION"))];
    let mut relationships = vec![json!({ "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": SPDX_PROJECT })];
    for (i, d) in deps.iter().enumerate() {
        let id = format!("SPDXRef-Package-{}", i + 1);
        let mut package = spdx_package(&id, &d.name, known(&d.version), "LIBRARY");
        package.insert("sourceInfo".into(), source_info(d).into());
        if let Some(license) = d.license.as_deref().map(str::trim).filter(|l| spdx_expression(l)) {
            package.insert("licenseDeclared".into(), license.into());
        }
        if let Some(purl) = dep_purl(d) {
            package.insert("externalRefs".into(), json!([{ "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl }]));
        }
        packages.push(Value::Object(package));
        if d.direct {
            relationships.push(json!({ "spdxElementId": SPDX_PROJECT, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": id }));
        }
    }

    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": format!("https://molosk.com/spdx/{}-{}", slug(name), uuid(report, &deps)),
        "creationInfo": {
            "created": report.scanned_at,
            "creators": [format!("Tool: {TOOL}-{}", report.scanner.version)],
        },
        "packages": packages,
        "relationships": relationships,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Counts, Metrics, Ratings};
    use crate::report::{GateResult, Project, ScannerInfo, VulnSummary, REPORT_SCHEMA};

    fn dep(eco: &'static str, name: &str, version: Option<&str>, scope: &'static str, direct: bool) -> DepEntry {
        DepEntry {
            eco,
            name: name.into(),
            version: version.map(str::to_string),
            declared: version.unwrap_or("*").into(),
            scope,
            direct,
            manifest: "package.json".into(),
            locked: true,
            local: false,
            private: false,
            checked: true,
            license: None,
            malicious: false,
            vulns: vec![],
        }
    }

    fn vuln(id: &str, severity: &str, fixed: Option<&str>) -> Vuln {
        Vuln {
            id: id.into(),
            cve: Some("CVE-2021-23337".into()),
            summary: "Command Injection in lodash".into(),
            severity: severity.into(),
            cvss: Some(7.2),
            fixed: fixed.map(str::to_string),
            url: format!("https://osv.dev/vulnerability/{id}"),
        }
    }

    /// The same shape as `sample_report()` of the main tests: one vulnerable dependency, one
    /// private, one local, plus a transitive one.
    fn sample() -> Report {
        let lodash = DepEntry { vulns: vec![vuln("GHSA-35jh-r3h4-6jhm", "HIGH", Some("4.17.21"))], ..dep("npm", "lodash", Some("4.17.20"), "prod", true) };
        let private = DepEntry { private: true, checked: false, ..dep("npm", "@acme/interno", Some("1.0.0"), "dev", true) };
        let local = DepEntry { local: true, checked: false, declared: "file:../vizinho".into(), ..dep("npm", "vizinho", None, "prod", true) };
        let transitive = DepEntry { manifest: "Cargo.toml".into(), ..dep("cargo", "serde", Some("1.0.200"), "prod", false) };
        Report {
            code_shared: false,
            schema: REPORT_SCHEMA,
            project: Project { name: "demo".into(), repo_url: Some("https://example.com/a/b.git".into()), branch: Some("main".into()), commit: Some("0123abc".into()) },
            root: "/tmp/demo".into(),
            scanner: ScannerInfo::current(),
            scanned_at: "2026-01-01T00:00:00Z".into(),
            duration_ms: 12,
            code_analyzed: false,
            deps_analyzed: true,
            ratings: Ratings { suspicion: 'A', security: 'A', reliability: 'A', maintainability: 'A' },
            metrics: Metrics::default(),
            counts: Counts::default(),
            rules: vec![],
            findings: vec![],
            capabilities: vec![],
            install_files: vec![],
            verdict: String::new(),
            note: None,
            manifests: vec![],
            dependencies: vec![lodash, private, local, transitive],
            vulnerabilities: VulnSummary { checked: true, total: 1, deps_affected: 1, queried: 2, ..Default::default() },
            gate: GateResult::default(),
            suppressed: Vec::new(),
            customization: None,
            coverage: None,
            licenses: None,
            baseline: None,
            rule_info: Vec::new(),
        }
    }

    fn by_name<'a>(list: &'a Value, name: &str) -> &'a Value {
        list.as_array().unwrap().iter().find(|c| c["name"] == name).unwrap_or_else(|| panic!("{name} is not in {list}"))
    }

    fn properties(component: &Value) -> Vec<(String, String)> {
        component["properties"].as_array().unwrap().iter().map(|p| (p["name"].as_str().unwrap().to_string(), p["value"].as_str().unwrap().to_string())).collect()
    }

    #[test]
    fn purl_of_each_ecosystem() {
        let p = |eco: &str, name: &str, version: &str| purl(eco, name, version);
        assert_eq!(p("npm", "lodash", "4.17.20").as_deref(), Some("pkg:npm/lodash@4.17.20"));
        assert_eq!(p("npm", "@Acme/Interno", "1.0.0").as_deref(), Some("pkg:npm/%40acme/interno@1.0.0"));
        assert_eq!(p("pypi", "My_Pkg", "2.0").as_deref(), Some("pkg:pypi/my-pkg@2.0"));
        assert_eq!(p("cargo", "serde_json", "1.0.200").as_deref(), Some("pkg:cargo/serde_json@1.0.200"));
        assert_eq!(p("nuget", "Newtonsoft.Json", "13.0.3").as_deref(), Some("pkg:nuget/Newtonsoft.Json@13.0.3"));
        assert_eq!(p("php", "Monolog/Monolog", "3.5.0").as_deref(), Some("pkg:composer/monolog/monolog@3.5.0"));
        assert_eq!(p("go", "github.com/gorilla/mux", "1.8.1").as_deref(), Some("pkg:golang/github.com/gorilla/mux@v1.8.1"));
        assert_eq!(p("go", "github.com/BurntSushi/toml", "v1.3.2").as_deref(), Some("pkg:golang/github.com/BurntSushi/toml@v1.3.2"));
        assert_eq!(p("maven", "org.apache.commons:commons-lang3", "3.14.0").as_deref(), Some("pkg:maven/org.apache.commons/commons-lang3@3.14.0"));
        assert_eq!(p("gem", "rails", "7.1.3").as_deref(), Some("pkg:gem/rails@7.1.3"));
        assert_eq!(p("pub", "Http_Parser", "4.0.2").as_deref(), Some("pkg:pub/http_parser@4.0.2"));
        assert_eq!(p("swift", "https://github.com/Alamofire/Alamofire.git", "5.9.1").as_deref(), Some("pkg:swift/github.com/Alamofire/Alamofire@5.9.1"));
        assert_eq!(p("swift", "GitHub.com/apple/swift-nio", "2.60.0").as_deref(), Some("pkg:swift/github.com/apple/swift-nio@2.60.0"));
        assert_eq!(p("swift", "git@github.com:apple/swift-log.git", "1.5.4").as_deref(), Some("pkg:swift/github.com/apple/swift-log@1.5.4"));
        assert_eq!(p("swift", "https://user@git.example.com:8443/team/sub/lib/", "1.0.0").as_deref(), Some("pkg:swift/git.example.com/team/sub/lib@1.0.0"));
        assert_eq!(p("hex", "Phoenix", "1.7.10").as_deref(), Some("pkg:hex/phoenix@1.7.10"));
    }

    #[test]
    fn purl_encodes_what_the_spec_requires_and_refuses_what_is_not_exact() {
        // '+' of a build or of "+incompatible", a space, '@' and non-ASCII letters are encoded; ':' and '~' are not
        assert_eq!(purl("go", "example.com/x/y", "2.0.0+incompatible").as_deref(), Some("pkg:golang/example.com/x/y@v2.0.0%2Bincompatible"));
        assert_eq!(purl("cargo", "a b", "1.0.0-rc.1+build:7").as_deref(), Some("pkg:cargo/a%20b@1.0.0-rc.1%2Bbuild:7"));
        assert_eq!(purl("nuget", "Größe?#", "1.0.0").as_deref(), Some("pkg:nuget/Gr%C3%B6%C3%9Fe%3F%23@1.0.0"));
        assert_eq!(purl("maven", "com.acme:lib:jar", "1.0").as_deref(), Some("pkg:maven/com.acme/lib@1.0"));
        // no exact version
        for version in ["", "  ", "^1.2.3", "~1.2", ">=1.0 <2.0", "1.x || 2.x", "*", "1.0, 2.0"] {
            assert_eq!(purl("npm", "lodash", version), None, "{version:?}");
        }
        // no name, no group, no host, or an ecosystem with no package URL type
        assert_eq!(purl("npm", " ", "1.0.0"), None);
        assert_eq!(purl("npm", "/", "1.0.0"), None);
        assert_eq!(purl("maven", "commons-lang3", "3.14.0"), None);
        assert_eq!(purl("maven", ":lib", "1.0"), None);
        assert_eq!(purl("swift", "alamofire", "5.9.1"), None);
        assert_eq!(purl("swift", "Alamofire/Alamofire", "5.9.1"), None);
        assert_eq!(purl("conan", "zlib", "1.3"), None);
    }

    #[test]
    fn cyclonedx_has_the_project_the_components_and_the_vulnerabilities() {
        let report = sample();
        let bom = cyclonedx(&report);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.5");
        assert_eq!(bom["version"], 1);
        let serial = bom["serialNumber"].as_str().unwrap();
        let uuid = regex::Regex::new("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").unwrap();
        assert!(uuid.is_match(serial), "{serial}");

        let meta = &bom["metadata"];
        assert_eq!(meta["timestamp"], "2026-01-01T00:00:00Z");
        assert_eq!(meta["tools"]["components"], json!([{ "type": "application", "name": "molosk-scanner", "version": env!("CARGO_PKG_VERSION") }]));
        assert_eq!(meta["component"], json!({ "type": "application", "bom-ref": "molosk:project", "name": "demo", "version": "0123abc" }));

        // sorted by ecosystem and name, whatever the order in the report
        let components = &bom["components"];
        let names: Vec<&str> = components.as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["serde", "@acme/interno", "lodash", "vizinho"]);
        let lodash = by_name(components, "lodash");
        assert_eq!(
            lodash,
            &json!({
                "type": "library", "bom-ref": "pkg:npm/lodash@4.17.20", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "scope": "required",
                "properties": [
                    { "name": "molosk:direct", "value": "true" },
                    { "name": "molosk:manifest", "value": "package.json" },
                    { "name": "molosk:ecosystem", "value": "npm" },
                ],
            })
        );
        // private: stays, with its package URL and the mark; a development one is "optional"
        let private = by_name(components, "@acme/interno");
        assert_eq!((&private["purl"], &private["scope"]), (&json!("pkg:npm/%40acme/interno@1.0.0"), &json!("optional")));
        assert!(properties(private).contains(&("molosk:private".into(), "true".into())));
        // local: stays, with no package URL and no version
        let local = by_name(components, "vizinho");
        assert!(local.get("purl").is_none() && local.get("version").is_none());
        assert_eq!(local["bom-ref"], "molosk:npm/vizinho");
        assert!(properties(local).contains(&("molosk:local".into(), "true".into())));
        assert!(!properties(local).iter().any(|(name, _)| name == "molosk:private"));
        // transitive
        let serde = by_name(components, "serde");
        assert!(properties(serde).contains(&("molosk:direct".into(), "false".into())) && properties(serde).contains(&("molosk:manifest".into(), "Cargo.toml".into())));

        // the project depends on the direct ones only
        assert_eq!(bom["dependencies"], json!([{ "ref": "molosk:project", "dependsOn": ["pkg:npm/%40acme/interno@1.0.0", "pkg:npm/lodash@4.17.20", "molosk:npm/vizinho"] }]));

        let osv = json!({ "name": "OSV", "url": "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm" });
        assert_eq!(
            bom["vulnerabilities"],
            json!([{
                "id": "GHSA-35jh-r3h4-6jhm",
                "source": osv,
                "ratings": [{ "source": osv, "severity": "high", "score": 7.2, "method": "CVSSv31" }],
                "references": [{ "id": "CVE-2021-23337", "source": { "name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" } }],
                "description": "Command Injection in lodash",
                "recommendation": "Upgrade lodash to version 4.17.21 or later.",
                "affects": [{ "ref": "pkg:npm/lodash@4.17.20" }],
            }])
        );
    }

    #[test]
    fn cyclonedx_severities_and_missing_data() {
        let mut report = sample();
        report.project.commit = None;
        report.dependencies[0].vulns = vec![
            Vuln { cve: None, cvss: None, summary: " ".into(), ..vuln("PYSEC-2", "MODERATE", None) },
            vuln("GHSA-1", "CRITICAL", None),
            vuln("GHSA-3", "LOW", None),
            vuln("GHSA-4", "UNKNOWN", None),
            vuln("GHSA-5", "whatever", None),
        ];
        let bom = cyclonedx(&report);
        assert!(bom["metadata"]["component"].get("version").is_none(), "no commit, no version");
        let vulns = bom["vulnerabilities"].as_array().unwrap();
        let seen: Vec<(&str, &str)> = vulns.iter().map(|v| (v["id"].as_str().unwrap(), v["ratings"][0]["severity"].as_str().unwrap())).collect();
        assert_eq!(seen, [("GHSA-1", "critical"), ("GHSA-3", "low"), ("GHSA-4", "unknown"), ("GHSA-5", "unknown"), ("PYSEC-2", "medium")]);
        let bare = vulns.iter().find(|v| v["id"] == "PYSEC-2").unwrap();
        for absent in ["references", "description", "recommendation"] {
            assert!(bare.get(absent).is_none(), "{absent}");
        }
        assert!(bare["ratings"][0].get("score").is_none() && bare["ratings"][0].get("method").is_none());
        assert_eq!(bare["affects"], json!([{ "ref": "pkg:npm/lodash@4.17.20" }]));

        // OSV looked up and nothing found: an empty list; not looked up: no field at all
        report.dependencies[0].vulns.clear();
        assert_eq!(cyclonedx(&report)["vulnerabilities"], json!([]));
        report.vulnerabilities.checked = false;
        assert!(cyclonedx(&report).get("vulnerabilities").is_none());
    }

    #[test]
    fn bom_refs_are_unique_even_for_the_same_package_twice() {
        let mut report = sample();
        // the same package in another manifest, a PyPI name written in two ways, a name with no version twice
        report.dependencies.push(DepEntry { manifest: "web/package.json".into(), ..dep("npm", "lodash", Some("4.17.20"), "dev", true) });
        report.dependencies.push(dep("pypi", "My_Pkg", Some("1.0"), "prod", true));
        report.dependencies.push(dep("pypi", "my-pkg", Some("1.0"), "prod", true));
        report.dependencies.push(DepEntry { local: true, manifest: "web/package.json".into(), ..dep("npm", "vizinho", None, "prod", true) });
        let bom = cyclonedx(&report);
        let refs: Vec<&str> = bom["components"].as_array().unwrap().iter().map(|c| c["bom-ref"].as_str().unwrap()).collect();
        assert_eq!(refs.len(), 8);
        assert_eq!(refs.iter().collect::<HashSet<_>>().len(), 8, "{refs:?}");
        for expected in ["pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20#2", "pkg:pypi/my-pkg@1.0", "pkg:pypi/my-pkg@1.0#2", "molosk:npm/vizinho", "molosk:npm/vizinho#2"] {
            assert!(refs.contains(&expected), "{expected} is not in {refs:?}");
        }
        // every reference of the graph and of the vulnerabilities is a component (or the project)
        let depends: Vec<&str> = bom["dependencies"][0]["dependsOn"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        assert_eq!(depends.len(), 7);
        assert!(depends.iter().all(|r| refs.contains(r)));
        // the vulnerability stays with the entry that has it (package.json), which sorts first
        assert_eq!(bom["vulnerabilities"][0]["affects"][0]["ref"], "pkg:npm/lodash@4.17.20");
        assert_eq!(by_name(&bom["components"], "lodash")["properties"][1]["value"], "package.json");
    }

    #[test]
    fn serial_number_is_the_same_for_the_same_report_and_differs_otherwise() {
        let report = sample();
        let serial = |r: &Report| cyclonedx(r)["serialNumber"].as_str().unwrap().to_string();
        let base = serial(&report);
        assert_eq!(base, serial(&report.clone()));
        // the whole document, byte for byte
        assert_eq!(serde_json::to_string(&cyclonedx(&report)).unwrap(), serde_json::to_string(&cyclonedx(&sample())).unwrap());
        assert_eq!(serde_json::to_string(&spdx(&report)).unwrap(), serde_json::to_string(&spdx(&sample())).unwrap());

        // the order the scan found the dependencies in does not matter
        let mut shuffled = report.clone();
        shuffled.dependencies.reverse();
        assert_eq!(serde_json::to_string(&cyclonedx(&shuffled)).unwrap(), serde_json::to_string(&cyclonedx(&report)).unwrap());
        assert_eq!(serde_json::to_string(&spdx(&shuffled)).unwrap(), serde_json::to_string(&spdx(&report)).unwrap());

        // any change of the content gives another serial number
        let mut seen = HashSet::from([base]);
        let mut differs = |change: &dyn Fn(&mut Report)| {
            let mut other = report.clone();
            change(&mut other);
            let s = serial(&other);
            assert!(seen.insert(s.clone()), "repeated serial number {s}");
        };
        differs(&|r| r.project.name = "demo2".into());
        differs(&|r| r.scanned_at = "2026-01-01T00:00:01Z".into());
        differs(&|r| r.project.commit = None);
        differs(&|r| r.dependencies[0].version = Some("4.17.21".into()));
        differs(&|r| r.dependencies[0].vulns.clear());
        differs(&|r| r.dependencies[1].private = false);
        differs(&|r| r.dependencies[3].direct = true);
        differs(&|r| {
            r.dependencies.pop();
        });
        differs(&|r| r.dependencies.clear());
    }

    #[test]
    fn digest_keeps_the_fields_apart() {
        let of = |fields: &[&str]| {
            let mut d = Digest::new();
            fields.iter().for_each(|f| d.field(f));
            d.finish()
        };
        assert_eq!(of(&["ab", "c"]), of(&["ab", "c"]));
        assert_ne!(of(&["ab", "c"]), of(&["a", "bc"]));
        assert_ne!(of(&["abc", ""]), of(&["", "abc"]));
        assert_ne!(of(&["a"]), of(&["b"]));
        // the two halves are not copies of each other
        let (high, low) = of(&["demo"]);
        assert_ne!(high, low);
    }

    #[test]
    fn spdx_has_the_document_the_packages_and_the_relationships() {
        let report = sample();
        let doc = spdx(&report);
        assert_eq!(doc["spdxVersion"], "SPDX-2.3");
        assert_eq!(doc["dataLicense"], "CC0-1.0");
        assert_eq!(doc["SPDXID"], "SPDXRef-DOCUMENT");
        assert_eq!(doc["name"], "demo");
        assert_eq!(doc["creationInfo"], json!({ "created": "2026-01-01T00:00:00Z", "creators": [format!("Tool: molosk-scanner-{}", env!("CARGO_PKG_VERSION"))] }));
        // the same identifier as the CycloneDX serial number
        let serial = cyclonedx(&report)["serialNumber"].as_str().unwrap().replace("urn:uuid:", "");
        assert_eq!(doc["documentNamespace"], format!("https://molosk.com/spdx/demo-{serial}"));

        let packages = doc["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 5);
        assert_eq!(
            packages[0],
            json!({
                "SPDXID": "SPDXRef-RootPackage", "name": "demo", "versionInfo": "0123abc", "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION", "primaryPackagePurpose": "APPLICATION",
            })
        );
        let ids: Vec<(&str, &str)> = packages.iter().skip(1).map(|p| (p["SPDXID"].as_str().unwrap(), p["name"].as_str().unwrap())).collect();
        assert_eq!(ids, [("SPDXRef-Package-1", "serde"), ("SPDXRef-Package-2", "@acme/interno"), ("SPDXRef-Package-3", "lodash"), ("SPDXRef-Package-4", "vizinho")]);
        let lodash = by_name(&doc["packages"], "lodash");
        assert_eq!(
            lodash,
            &json!({
                "SPDXID": "SPDXRef-Package-3", "name": "lodash", "versionInfo": "4.17.20", "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION", "primaryPackagePurpose": "LIBRARY",
                "sourceInfo": "direct production dependency (npm) declared in package.json",
                "externalRefs": [{ "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.20" }],
            })
        );
        let private = by_name(&doc["packages"], "@acme/interno");
        assert_eq!(private["externalRefs"][0]["referenceLocator"], "pkg:npm/%40acme/interno@1.0.0");
        assert_eq!(private["sourceInfo"], "direct development dependency (npm) declared in package.json; private");
        let local = by_name(&doc["packages"], "vizinho");
        assert!(local.get("externalRefs").is_none() && local.get("versionInfo").is_none());
        assert_eq!(local["sourceInfo"], "direct production dependency (npm) declared in package.json; local");
        assert_eq!(by_name(&doc["packages"], "serde")["sourceInfo"], "transitive production dependency (cargo) declared in Cargo.toml");

        // the document describes the project; the project depends on the direct ones
        let rel = |from: &str, kind: &str, to: &str| json!({ "spdxElementId": from, "relationshipType": kind, "relatedSpdxElement": to });
        assert_eq!(
            doc["relationships"],
            json!([
                rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-RootPackage"),
                rel("SPDXRef-RootPackage", "DEPENDS_ON", "SPDXRef-Package-2"),
                rel("SPDXRef-RootPackage", "DEPENDS_ON", "SPDXRef-Package-3"),
                rel("SPDXRef-RootPackage", "DEPENDS_ON", "SPDXRef-Package-4"),
            ])
        );
    }

    #[test]
    fn names_that_do_not_fit_an_identifier_are_made_to_fit() {
        let mut report = sample();
        report.project.name = "@acme/Loja Online (é)".into();
        let doc = spdx(&report);
        assert_eq!(doc["name"], "@acme/Loja Online (é)");
        let namespace = doc["documentNamespace"].as_str().unwrap();
        assert!(namespace.starts_with("https://molosk.com/spdx/acme-Loja-Online-"), "{namespace}");
        assert!(namespace.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:/".contains(&b)), "{namespace}");

        report.project.name = "  ".into();
        report.dependencies.clear();
        let doc = spdx(&report);
        assert_eq!(doc["name"], "project");
        assert!(doc["documentNamespace"].as_str().unwrap().starts_with("https://molosk.com/spdx/project-"));
        assert_eq!((doc["packages"].as_array().unwrap().len(), doc["relationships"].as_array().unwrap().len()), (1, 1));
        let bom = cyclonedx(&report);
        assert_eq!(bom["metadata"]["component"]["name"], "project");
        assert_eq!((&bom["components"], &bom["dependencies"]), (&json!([]), &json!([{ "ref": "molosk:project", "dependsOn": [] }])));
    }

    #[test]
    fn the_license_of_the_lock_file_goes_into_both_documents() {
        for (text, expression) in [("MIT", true), ("(MIT OR Apache-2.0)", true), ("GPL-2.0-only WITH Classpath-exception-2.0", true), ("SEE LICENSE IN LICENSE.txt", false), ("MIT OR", false), ("Apache 2.0", false), ("(MIT", false), ("", false)] {
            assert_eq!(spdx_expression(text), expression, "{text}");
        }
        let mut report = sample();
        report.dependencies[0].license = Some("MIT".into());
        report.dependencies[1].license = Some("Custom license, see LICENSE".into());
        let cdx = cyclonedx(&report);
        let licenses: Vec<&Value> = cdx["components"].as_array().unwrap().iter().filter_map(|c| c.get("licenses")).collect();
        assert_eq!(licenses.len(), 2);
        assert!(licenses.contains(&&json!([{ "expression": "MIT" }])));
        assert!(licenses.contains(&&json!([{ "license": { "name": "Custom license, see LICENSE" } }])));
        let doc = spdx(&report);
        let declared: Vec<&str> = doc["packages"].as_array().unwrap().iter().filter_map(|p| p["licenseDeclared"].as_str()).collect();
        assert_eq!(declared.iter().filter(|l| **l == "MIT").count(), 1);
        assert_eq!(declared.iter().filter(|l| **l == "NOASSERTION").count(), declared.len() - 1);
    }
}
