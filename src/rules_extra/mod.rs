//! The rules that only the scanner has, and the extra expressions that take the
//! platform's rules to more languages.
//!
//! The platform catalog (`rules_data.rs`) is generated and is not edited by hand. What
//! the scanner adds on top of it is written here, by area:
//!
//! - `security`: injection, cryptography, configuration and other security checks;
//! - `quality`: bugs, code smells, performance and tests found by an expression;
//! - `structure`, `control`, `data`, `resources`: checks that need the shape of the code
//!   (functions, blocks, loops), implemented in `structure/` and `flow.rs`;
//! - `variants`: more expressions for the rules of the platform catalog, which take
//!   them to the languages added later;
//! - `iac`: Dockerfile, Compose, Kubernetes, Terraform, CloudFormation and CI files,
//!   implemented in `iac.rs`.
//!
//! The texts (title, description, how to fix) are in `src/i18n/extra/`, one file per
//! area and language. English is the source.

use std::sync::OnceLock;

use crate::rules::{Scope, View};

mod control;
mod data;
mod iac;
mod quality;
mod resources;
mod security;
mod structure;
pub(crate) mod variants;

/// A rule of the scanner. Create with `ExtraDef { id: "...", ..DEF }`.
#[derive(Debug, Clone, Copy)]
pub struct ExtraDef {
    pub id: &'static str,
    /// bug | vuln | hotspot | smell | suspeita
    pub kind: &'static str,
    /// blocker | critical | major | minor | info
    pub sev: &'static str,
    /// Group key: a pt-BR name of the platform catalog, or a key of the `groups` of `extra/*.json`.
    pub group: &'static str,
    pub langs: &'static [&'static str],
    /// Expression tested line by line (or over the whole file, with `multi`).
    pub re: Option<&'static str>,
    /// If it matches on the same line, the finding is discarded.
    pub not: Option<&'static str>,
    /// The file must contain this somewhere.
    pub file_has: Option<&'static str>,
    /// The file must not contain this anywhere.
    pub file_not: Option<&'static str>,
    pub view: View,
    pub multi: bool,
    pub scope: Scope,
    /// Off unless the project turns it on.
    pub opt_in: bool,
    /// Maximum number of findings kept per file.
    pub max: u32,
    /// Remediation cost in minutes (maintainability rating; only counts for smells).
    pub min: u32,
    pub cap: Option<&'static str>,
    /// Check implemented in code (`structure.rs`, `flow.rs`, `iac.rs`).
    pub func: Option<&'static str>,
    pub keep_comments: bool,
    /// Whole-file rule: the finding has no line of its own.
    pub file: bool,
    /// The match is a secret: it is hidden in every report.
    pub secret: bool,
    /// Standards the rule maps to.
    pub tags: &'static [&'static str],
}

pub const DEF: ExtraDef = ExtraDef {
    id: "",
    kind: "smell",
    sev: "minor",
    group: "",
    langs: &[],
    re: None,
    not: None,
    file_has: None,
    file_not: None,
    view: View::Raw,
    multi: false,
    scope: Scope::Prod,
    opt_in: false,
    max: 3,
    min: 10,
    cap: None,
    func: None,
    keep_comments: false,
    file: false,
    secret: false,
    tags: &[],
};

/// One more expression for a rule, for other languages. Create with `Variant { rule: "...", ..VAR }`.
#[derive(Debug, Clone, Copy)]
pub struct Variant {
    pub rule: &'static str,
    pub langs: &'static [&'static str],
    pub re: &'static str,
    pub not: Option<&'static str>,
    pub file_has: Option<&'static str>,
    pub file_not: Option<&'static str>,
    pub view: View,
    pub multi: bool,
}

pub const VAR: Variant = Variant { rule: "", langs: &[], re: "", not: None, file_has: None, file_not: None, view: View::Raw, multi: false };

// ----- language sets used by the rules -----

/// Languages with C-like syntax: braces, `;`, `if (...)`.
pub const C_LIKE: &[&str] = &["js", "cs", "java", "kt", "scala", "groovy", "go", "php", "swift", "objc", "c", "cpp", "dart", "rs"];
pub const C_FAMILY: &[&str] = &["c", "cpp", "objc"];
pub const JVM: &[&str] = &["java", "kt", "scala", "groovy"];
/// Configuration and infrastructure files.
pub const CONFIG: &[&str] = &["conf", "yaml", "k8s", "compose", "cfn", "gha", "ci", "tf", "docker"];
pub const YAML: &[&str] = &["yaml", "k8s", "compose", "cfn", "gha", "ci"];
/// Every general-purpose language (the six first ones stand for all of them).
pub const CODE: &[&str] = &["js", "py", "rs", "cs", "sh", "ps"];
pub const ALL: &[&str] = &["*"];

/// Rules of the platform catalog that also look at configuration and infrastructure files.
pub const WIDEN: &[(&str, &[&str])] = &[("V001", ALL), ("V002", CONFIG), ("H002", CONFIG), ("C001", &["java", "html", "docker", "tf", "yaml", "k8s", "compose", "cfn", "gha", "ci"])];

/// Standards for the rules of the platform catalog. The scanner's own rules carry theirs.
pub const TAGS: &[(&str, &[&str])] = &[
    ("S001", &["cwe-506"]),
    ("S002", &["cwe-95", "owasp-a03"]),
    ("S003", &["cwe-95", "owasp-a03"]),
    ("S010", &["cwe-506"]),
    ("S011", &["cwe-506"]),
    ("S012", &["cwe-506"]),
    ("S020", &["cwe-494", "owasp-a08"]),
    ("S022", &["cwe-732"]),
    ("S040", &["cwe-78"]),
    ("S042", &["cwe-506"]),
    ("S050", &["cwe-526"]),
    ("S051", &["cwe-522"]),
    ("S054", &["cwe-506"]),
    ("S062", &["cwe-506"]),
    ("S065", &["cwe-511"]),
    ("S066", &["cwe-511"]),
    ("S080", &["cwe-506"]),
    ("S081", &["cwe-506"]),
    ("V001", &["cwe-798", "owasp-a07", "owasp-m1", "pci-8.6.2", "stig-apsc-dv-003110", "cert-msc03-j", "sonar-s6418", "coverity-hardcoded_credentials"]),
    ("V002", &["cwe-798", "cwe-259", "owasp-a07", "owasp-m1", "pci-8.6.2", "stig-apsc-dv-003110", "cert-msc03-j", "sonar-s2068", "coverity-hardcoded_credentials"]),
    ("V003", &["cwe-89", "owasp-a03", "pci-6.2.4", "stig-apsc-dv-002540", "cert-ids00-j", "sonar-s3649", "sonar-s2077", "coverity-sqli"]),
    ("V004", &["cwe-78", "cwe-77", "owasp-a03", "pci-6.2.4", "stig-apsc-dv-002510", "cert-ids07-j", "cert-env33-c", "iso17961-syscall", "sonar-s2076", "coverity-os_cmd_injection"]),
    ("V005", &["cwe-295", "owasp-a07", "owasp-m5", "pci-4.2.1", "sonar-s4830"]),
    ("V006", &["cwe-502", "owasp-a08", "sonar-s5135"]),
    ("V008", &["cwe-22", "owasp-a01", "pci-6.2.4", "stig-apsc-dv-002520", "sonar-s2083", "sonar-s5042"]),
    ("H001", &["cwe-79", "owasp-a03", "pci-6.2.4", "stig-apsc-dv-002490", "sonar-s5131", "coverity-xss"]),
    ("H002", &["cwe-319", "owasp-a02", "owasp-m5", "pci-4.2.1", "sonar-s5332"]),
    ("H003", &["cwe-338", "cwe-330", "owasp-a02", "owasp-m10", "cert-msc02-j", "cert-msc30-c", "sonar-s2245"]),
    ("H004", &["cwe-732", "cwe-276", "owasp-a01", "sonar-s2612"]),
    ("H005", &["cwe-242"]),
    ("H006", &["cwe-611", "owasp-a05", "stig-apsc-dv-002550", "sonar-s2755"]),
    ("H007", &["cwe-605", "owasp-a05"]),
    ("H008", &["cwe-1321", "owasp-a08", "sonar-s6105"]),
    ("H009", &["cwe-489", "owasp-a05", "sonar-s4507"]),
    ("H010", &["cwe-327", "cwe-328", "owasp-a02", "owasp-m10", "pci-3.5.1", "sonar-s4790", "sonar-s5547"]),
    ("H011", &["cwe-1333", "cwe-400", "owasp-a03", "sonar-s5852"]),
    ("B001", &["cwe-682"]),
    ("B003", &["cwe-481", "misra-c2012-13.4", "iso17961-boolasgn", "cert-exp45-c"]),
    ("B004", &["sonar-s1656"]),
    ("B008", &["cwe-390", "cwe-391", "cert-err00-j", "sonar-s108", "sonar-s2486"]),
    ("B010", &["cwe-252"]),
    ("C001", &["sonar-s1135", "sonar-s1134"]),
    ("C002", &["cwe-489", "sonar-s106", "sonar-s1148"]),
    ("C005", &["cwe-396", "cert-err08-j", "autosar-a15-3-4", "sonar-s2221"]),
    ("C006", &["sonar-s107"]),
    ("C007", &["sonar-s1309", "sonar-s1291"]),
    ("C010", &["sonar-s1541"]),
    ("C011", &["sonar-s134"]),
    ("C012", &["sonar-s104"]),
    ("C013", &["sonar-s103"]),
    ("C014", &["sonar-s1192", "cwe-1041"]),
];

pub fn rules() -> &'static [ExtraDef] {
    static CELL: OnceLock<Vec<ExtraDef>> = OnceLock::new();
    CELL.get_or_init(|| [security::RULES, quality::RULES, structure::RULES, control::RULES, data::RULES, resources::RULES, iac::RULES].concat())
}

pub fn variants() -> &'static [Variant] {
    static CELL: OnceLock<Vec<Variant>> = OnceLock::new();
    CELL.get_or_init(|| [variants::VARIANTS, security::VARIANTS, quality::VARIANTS, structure::VARIANTS, control::VARIANTS, data::VARIANTS, resources::VARIANTS, iac::VARIANTS].concat())
}

/// Languages where the expression of a platform rule is not tried: the rule lists every
/// first language, so it reaches the ones added later, and there it would be wrong.
pub fn not_in(id: &str) -> &'static [&'static str] {
    variants::NOT_IN.iter().find(|(rule, _)| *rule == id).map_or(&[], |(_, langs)| *langs)
}

/// Area of a rule, which is also the name of the file with its texts.
pub fn area_of(id: &str) -> Option<&'static str> {
    [("security", security::RULES), ("quality", quality::RULES), ("structure", structure::RULES), ("control", control::RULES), ("data", data::RULES), ("resources", resources::RULES), ("iac", iac::RULES)].iter().find(|(_, list)| list.iter().any(|r| r.id == id)).map(|(name, _)| *name)
}
