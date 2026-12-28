//! Rules for infrastructure files. The checks written in code are in `iac.rs`.
//!
//! Almost all of them are hotspots: a setting to look at, which does not move the
//! ratings. The three vulnerabilities are the ones where the file itself shows the
//! problem: a secret committed in a manifest, and two ways for someone outside the
//! repository to run code in its pipeline.
//!
//! Workflows and pipelines live in `.github/` and `ci/`, which the scanner treats as
//! not being production code: these rules look everywhere, and `iac.rs` leaves out
//! the samples (`tests/`, `examples/`, `docs/`...) by itself.

use super::{ExtraDef, Variant, DEF, VAR};
use crate::rules::Scope;

const DOCKER: &[&str] = &["docker"];
const KUBERNETES: &[&str] = &["k8s"];
const WORKFLOW: &[&str] = &["gha"];
/// Where a container is described.
const RUNTIME: &[&str] = &["compose", "k8s"];
const CONTAINER: &[&str] = &["docker", "compose", "k8s"];
const CLOUD: &[&str] = &["tf", "cfn"];
/// Where a command of a build or of a job is written.
const STEPS: &[&str] = &["docker", "gha", "ci", "compose", "k8s", "yaml"];

/// A setting to review, found by `iac.rs`.
const HOT: ExtraDef = ExtraDef { kind: "hotspot", sev: "minor", scope: Scope::Any, func: Some("iac"), ..DEF };
/// A practice that only costs maintenance.
const SMELL: ExtraDef = ExtraDef { kind: "smell", sev: "minor", scope: Scope::Any, func: Some("iac"), min: 5, ..DEF };

pub const RULES: &[ExtraDef] = &[
    // ----- images and containers
    ExtraDef { id: "H100", group: "Containers", langs: CONTAINER, tags: &["cwe-250"], ..HOT },
    ExtraDef { id: "H101", group: "Containers", langs: &["docker", "compose", "k8s", "ci"], ..HOT },
    ExtraDef { id: "H102", group: "Containers", langs: DOCKER, tags: &["cwe-494", "owasp-a08"], ..HOT },
    ExtraDef { id: "H103", group: "Pipelines", langs: STEPS, tags: &["cwe-494", "owasp-a08"], ..HOT },
    ExtraDef {
        id: "H104",
        sev: "major",
        group: "Containers",
        langs: DOCKER,
        // a value written in the file; an ARG without one is found in `iac.rs`
        re: Some(r#"(?i)(?-u:\b)[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|APIKEY|PRIVATE_?KEY|ACCESS_?KEY|SECRET_?KEY)(?:=|[ \t]+)(?:"[^"$]{3,}"|'[^'$]{3,}'|[^\s"'$][^\s"']{2,})"#),
        not: Some(r"(?i)^\s*(?!(?:ARG|ENV)\s)|change[_-]?me|example|placeholder|dummy|xxxx|<[^>]+>|your[_-]"),
        scope: Scope::Prod,
        secret: true,
        tags: &["cwe-522"],
        ..HOT
    },
    ExtraDef {
        id: "H105",
        sev: "major",
        group: "Segredos no código",
        langs: &["compose", "k8s", "yaml", "ci", "cfn"],
        // `password: value` without quotes (with quotes it is V002); the pair `name:` / `value:` of Kubernetes is found in `iac.rs`
        re: Some(
            r#"(?:(?i:(?:^|[\s"'_.-])(?:password|passwd|api_?key|apikey|access_?token|auth_?token|private_?key|client_?secret|secret_access_key))|[a-z0-9](?:Password|Passwd|ApiKey|AccessToken|AuthToken|PrivateKey|ClientSecret))["']?\s*[:=]\s*(?=[^\s#]*[0-9])(?=[^\s#]*[A-Za-z])[^\s"'$<{\[|>&*!#%@`/][^\s#"']{5,}(?=["']?\s*(?:#.*)?$)"#,
        ),
        not: Some(r"(?i)example|sample|dummy|placeholder|change[_-]?me|your[_-]|xxx|\*\*\*|fake|existing|vault:|arn:aws|op://|ref\+"),
        // the values of a Kubernetes Secret are V110
        file_not: Some(r"(?m)^kind:\s*Secret\s*$"),
        scope: Scope::Prod,
        secret: true,
        tags: &["cwe-798", "owasp-a07"],
        ..HOT
    },
    ExtraDef { id: "H106", group: "Containers", langs: DOCKER, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H107", group: "Containers", langs: DOCKER, max: 1, ..HOT },
    ExtraDef { id: "H110", sev: "major", group: "Containers", langs: RUNTIME, tags: &["cwe-250"], ..HOT },
    ExtraDef { id: "H111", sev: "major", group: "Containers", langs: RUNTIME, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H112", sev: "major", group: "Containers", langs: RUNTIME, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H113", group: "Containers", langs: RUNTIME, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H114", sev: "major", group: "Containers", langs: RUNTIME, tags: &["cwe-250"], ..HOT },
    ExtraDef { id: "H130", sev: "major", group: "Containers", langs: RUNTIME, tags: &["owasp-a05"], ..HOT },
    // ----- Kubernetes
    ExtraDef { id: "H115", group: "Kubernetes", langs: KUBERNETES, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H116", group: "Kubernetes", langs: KUBERNETES, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H117", sev: "major", group: "Kubernetes", langs: KUBERNETES, tags: &["owasp-a01"], ..HOT },
    ExtraDef { id: "H118", group: "Kubernetes", langs: KUBERNETES, max: 2, ..HOT },
    ExtraDef { id: "H119", group: "Kubernetes", langs: KUBERNETES, tags: &["cwe-319", "owasp-a02"], ..HOT },
    ExtraDef { id: "H129", group: "Kubernetes", langs: KUBERNETES, opt_in: true, tags: &["cwe-250"], ..HOT },
    ExtraDef { id: "V110", kind: "vuln", sev: "critical", group: "Segredos no código", langs: KUBERNETES, tags: &["cwe-798", "owasp-a07", "pci-8.6.2"], ..HOT },
    // ----- cloud resources
    ExtraDef { id: "H120", sev: "major", group: "Cloud", langs: CLOUD, tags: &["cwe-284", "owasp-a01"], ..HOT },
    ExtraDef { id: "H121", sev: "major", group: "Cloud", langs: CLOUD, tags: &["cwe-284", "owasp-a01"], ..HOT },
    ExtraDef { id: "H122", group: "Cloud", langs: CLOUD, tags: &["cwe-311", "owasp-a02"], ..HOT },
    ExtraDef { id: "H123", sev: "major", group: "Cloud", langs: &["tf", "cfn", "yaml"], tags: &["owasp-a01"], ..HOT },
    ExtraDef { id: "H124", sev: "major", group: "Cloud", langs: CLOUD, tags: &["owasp-a05"], ..HOT },
    ExtraDef { id: "H133", group: "Cloud", langs: CLOUD, tags: &["cwe-319", "owasp-a02"], ..HOT },
    // ----- pipelines
    ExtraDef { id: "H125", group: "Pipelines", langs: WORKFLOW, tags: &["cwe-829", "owasp-a08"], ..HOT },
    ExtraDef { id: "H126", group: "Pipelines", langs: WORKFLOW, max: 1, tags: &["owasp-a01"], ..HOT },
    ExtraDef { id: "H127", sev: "major", group: "Pipelines", langs: WORKFLOW, ..HOT },
    ExtraDef { id: "H128", sev: "major", group: "Pipelines", langs: STEPS, tags: &["cwe-295", "owasp-a07"], ..HOT },
    ExtraDef { id: "H131", group: "Pipelines", langs: WORKFLOW, tags: &["cwe-94", "owasp-a03"], ..HOT },
    ExtraDef { id: "H132", group: "Pipelines", langs: WORKFLOW, ..HOT },
    ExtraDef { id: "V111", kind: "vuln", sev: "major", group: "Pipelines", langs: WORKFLOW, tags: &["cwe-829", "owasp-a08"], ..HOT },
    ExtraDef { id: "V112", kind: "vuln", sev: "critical", group: "Pipelines", langs: WORKFLOW, tags: &["cwe-94", "owasp-a03"], ..HOT },
    // ----- practices
    ExtraDef { id: "C120", group: "Containers", langs: DOCKER, ..SMELL },
    ExtraDef { id: "C121", group: "Containers", langs: DOCKER, opt_in: true, max: 1, ..SMELL },
    ExtraDef { id: "C122", group: "Kubernetes", langs: KUBERNETES, min: 10, ..SMELL },
    ExtraDef { id: "C123", group: "Containers", langs: DOCKER, opt_in: true, ..SMELL },
    ExtraDef { id: "C124", group: "Containers", langs: DOCKER, opt_in: true, ..SMELL },
    ExtraDef { id: "C125", group: "Containers", langs: DOCKER, opt_in: true, ..SMELL },
];

pub const VARIANTS: &[Variant] = &[
    // files open to every user, set while the image is built
    Variant { rule: "H004", langs: DOCKER, re: r"(?-u:\b)chmod\s+(?:-R\s+)?(?:0?777|0?666|a\+rwx)(?-u:\b)", ..VAR },
];
