//! Rules about the size and the shape of functions and classes. The checks are in
//! `structure/size.rs`.

use super::{ExtraDef, Variant, CODE, DEF};
use crate::rules::Scope;

const SHAPE: Option<&str> = Some("structure");

// `min` is what a rule adds to the technical debt of a file it is found in (once per
// file). The scale is the one of the platform catalog, where a line of code is worth 30
// seconds: these values are small on purpose, so that the rating keeps telling a tidy
// project from a neglected one now that there are many more rules.

pub const RULES: &[ExtraDef] = &[
    ExtraDef { id: "C020", sev: "major", group: "Tamanho", langs: CODE, func: SHAPE, min: 5, tags: &["sonar-s138"], ..DEF },
    ExtraDef { id: "C021", sev: "major", group: "Complexidade", langs: CODE, func: SHAPE, min: 5, tags: &["sonar-s1541"], ..DEF },
    ExtraDef { id: "C022", sev: "major", group: "Complexidade", langs: CODE, func: SHAPE, min: 5, tags: &["sonar-s3776"], ..DEF },
    ExtraDef { id: "C023", sev: "major", group: "Complexidade", langs: CODE, func: SHAPE, min: 5, tags: &["sonar-s134"], ..DEF },
    ExtraDef { id: "C024", sev: "major", group: "Tamanho", langs: CODE, func: SHAPE, min: 15, max: 2, tags: &["sonar-s1200", "sonar-s1448", "cwe-1120"], ..DEF },
    ExtraDef { id: "C025", sev: "minor", group: "Design", langs: CODE, func: SHAPE, file: true, min: 5, max: 1, tags: &["sonar-s1200"], ..DEF },
    // found by the engine, across the files of the project (`architecture.rs`)
    ExtraDef { id: "C100", sev: "minor", group: "Design", langs: &["js", "py", "java", "kt", "scala", "groovy", "c", "cpp", "objc", "dart", "php", "rb"], func: Some("project"), min: 10, max: 25, tags: &["cwe-1047"], ..DEF },
    ExtraDef { id: "B029", kind: "bug", sev: "minor", group: "Erros", langs: &["c", "cpp", "objc", "java", "groovy", "cs", "js", "py", "go", "php"], func: SHAPE, max: 3, tags: &["cwe-252", "cert-err33-c", "cert-exp00-j", "sonar-s2201", "sonar-s899", "sonar-s2674", "coverity-checked_return"], ..DEF },
    ExtraDef { id: "C106", sev: "minor", group: "Design", langs: &["cs", "java", "kt", "js", "py", "php", "rb", "swift", "dart", "scala", "cpp", "rs", "groovy"], func: SHAPE, opt_in: true, min: 15, max: 3, tags: &["cwe-1054"], ..DEF },
    ExtraDef { id: "C107", sev: "major", group: "Design", langs: CODE, func: Some("project"), min: 15, max: 50, ..DEF },
    ExtraDef { id: "C026", sev: "minor", group: "Dead code", langs: CODE, func: SHAPE, min: 2, tags: &["sonar-s1186"], ..DEF },
    ExtraDef { id: "C047", sev: "minor", group: "Duplicação", langs: CODE, func: SHAPE, min: 5, tags: &["sonar-s4144"], ..DEF },
    ExtraDef { id: "C050", sev: "minor", group: "Estilo", langs: &["cs", "java", "py", "rb"], func: SHAPE, min: 2, tags: &["sonar-s100"], ..DEF },
    ExtraDef { id: "C051", sev: "minor", group: "Estilo", langs: &["cs", "java", "kt", "js", "py", "swift", "dart", "php", "scala", "rb"], func: SHAPE, min: 2, tags: &["sonar-s101"], ..DEF },
    ExtraDef { id: "C110", sev: "major", group: "Tests", langs: CODE, func: SHAPE, scope: Scope::Tests, min: 5, tags: &["sonar-s2699"], ..DEF },
    ExtraDef { id: "C115", sev: "minor", group: "Tests", langs: CODE, func: SHAPE, scope: Scope::Tests, min: 5, tags: &["sonar-s4144"], ..DEF },
    ExtraDef { id: "C117", sev: "minor", group: "Performance", langs: &["cs"], func: SHAPE, min: 5, max: 3, tags: &["sonar-s6602"], ..DEF },
];

pub const VARIANTS: &[Variant] = &[];
