//! Rules about the flow of a function: branches, loops, dead and unreachable code.
//! The checks are in `structure/control.rs`.

use super::{ExtraDef, Variant, DEF};

const FLOW: Option<&str> = Some("structure");

/// The languages these checks read: the ones with braces whose statements do not end
/// with a condition, and Python.
const ALL: &[&str] = &["js", "py", "rs", "cs", "ps", "java", "kt", "scala", "groovy", "go", "php", "swift", "objc", "c", "cpp", "dart"];
/// Where a loop that cannot end is looked for: in PowerShell a variable may be changed from anywhere.
const LOOPS: &[&str] = &["js", "py", "rs", "cs", "java", "kt", "scala", "groovy", "go", "php", "swift", "objc", "c", "cpp", "dart"];
/// Where a function that only calls itself is looked for: the languages where the name of
/// a function, written in its own body, can only be that function.
const CALLS: &[&str] = &["js", "py", "rs", "cs", "java", "kt", "groovy", "go", "php", "swift", "c", "cpp", "dart"];
/// Languages where a branch or a loop may come without braces.
const BRACELESS: &[&str] = &["c", "cpp", "objc", "cs", "java", "js", "php", "dart"];
/// Languages whose `switch` is written with `case x:` labels.
const LABELS: &[&str] = &["js", "java", "cs", "c", "cpp", "objc", "php", "dart", "groovy", "go", "swift"];

// A bug is `major` only when the code says so by itself, whatever the values: the same
// condition twice, a statement after a `return`. What is only very likely is `minor`.
// `min` is what a smell adds to the technical debt of a file, once per file (see `structure.rs`).

pub const RULES: &[ExtraDef] = &[
    ExtraDef { id: "B025", kind: "bug", sev: "major", group: "Control flow", langs: LOOPS, func: FLOW, tags: &["cwe-835", "sonar-s2189", "sonar-s2251", "coverity-infinite_loop"], ..DEF },
    ExtraDef { id: "B026", kind: "bug", sev: "major", group: "Control flow", langs: CALLS, func: FLOW, tags: &["cwe-674", "sonar-s2190"], ..DEF },
    ExtraDef { id: "B027", kind: "bug", sev: "major", group: "Dead code", langs: ALL, func: FLOW, tags: &["cwe-561", "sonar-s1763", "coverity-unreachable", "misra-c2012-2.1", "cert-msc12-c"], ..DEF },
    ExtraDef {
        id: "B028",
        kind: "bug",
        sev: "major",
        group: "Comparações",
        langs: ALL,
        func: FLOW,
        tags: &["cwe-570", "cwe-571", "sonar-s2583", "sonar-s2589", "coverity-constant_expression_result", "coverity-deadcode", "misra-c2012-14.3"],
        ..DEF
    },
    ExtraDef { id: "B031", kind: "bug", sev: "major", group: "Comparações", langs: ALL, func: FLOW, tags: &["cwe-561", "sonar-s1862", "coverity-deadcode", "cert-msc12-c"], ..DEF },
    ExtraDef { id: "B032", kind: "bug", sev: "major", group: "Comparações", langs: &["js", "php", "groovy", "py"], func: FLOW, tags: &["cwe-561", "sonar-s1862", "coverity-deadcode"], ..DEF },
    ExtraDef {
        id: "B033",
        kind: "bug",
        sev: "minor",
        group: "Control flow",
        langs: &["js", "java", "c", "cpp", "objc", "php", "groovy"],
        func: FLOW,
        tags: &["cwe-484", "sonar-s128", "coverity-missing_break", "misra-c2012-16.3", "cert-msc17-c"],
        ..DEF
    },
    ExtraDef { id: "B042", kind: "bug", sev: "minor", group: "Control flow", langs: BRACELESS, func: FLOW, tags: &["cwe-483", "sonar-s2681", "coverity-nesting_indent_mismatch"], ..DEF },
    ExtraDef { id: "B043", kind: "bug", sev: "major", group: "Control flow", langs: BRACELESS, func: FLOW, tags: &["cwe-483", "cert-exp19-c", "coverity-nesting_indent_mismatch"], ..DEF },
    ExtraDef { id: "C027", group: "Dead code", langs: ALL, func: FLOW, min: 2, tags: &["cwe-1071", "sonar-s108"], ..DEF },
    ExtraDef { id: "C028", sev: "major", group: "Duplicação", langs: ALL, func: FLOW, min: 5, tags: &["sonar-s3923", "sonar-s1871", "coverity-identical_branches"], ..DEF },
    ExtraDef { id: "C040", group: "Control flow", langs: &["js", "java", "cs", "c", "cpp", "objc", "php", "dart", "groovy", "go", "py"], func: FLOW, opt_in: true, min: 2, tags: &["cwe-478", "sonar-s131", "misra-c2012-16.4", "cert-msc01-c"], ..DEF },
    ExtraDef { id: "C066", group: "Complexidade", langs: ALL, func: FLOW, min: 2, tags: &["sonar-s1066"], ..DEF },
    ExtraDef { id: "C068", group: "Estilo", langs: BRACELESS, func: FLOW, opt_in: true, min: 2, tags: &["cwe-483", "sonar-s121", "misra-c2012-15.6", "cert-exp19-c"], ..DEF },
    ExtraDef { id: "C084", group: "Dead code", langs: ALL, func: FLOW, min: 2, tags: &["cwe-570", "cwe-571", "sonar-s1145", "misra-c2012-14.3"], ..DEF },
    ExtraDef { id: "C085", group: "Control flow", langs: LABELS, func: FLOW, min: 2, tags: &["sonar-s1301"], ..DEF },
    ExtraDef { id: "C086", group: "Control flow", langs: ALL, func: FLOW, min: 2, tags: &["sonar-s3626"], ..DEF },
    ExtraDef { id: "C087", group: "Control flow", langs: ALL, func: FLOW, min: 3, tags: &["sonar-s1751"], ..DEF },
];

pub const VARIANTS: &[Variant] = &[];
