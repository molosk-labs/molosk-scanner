//! Rules about values: null, unused and overwritten variables, numbers and arguments.
//! The checks are in `structure/data.rs`.

use super::{ExtraDef, Variant, DEF};

const VALUES: Option<&str> = Some("structure");

/// Languages where a value can be null and the compiler does not stop its use.
const NULLABLE: &[&str] = &["js", "py", "cs", "java", "go", "php", "c", "cpp", "groovy", "scala"];
const C_ONLY: &[&str] = &["c", "cpp", "objc"];
/// Languages where the scanner reads functions and their variables.
const FUNCTIONS: &[&str] = &["js", "py", "cs", "java", "kt", "scala", "groovy", "go", "php", "swift", "objc", "c", "cpp", "dart", "rs"];

pub const RULES: &[ExtraDef] = &[
    // ----- null -----
    ExtraDef { id: "B020", kind: "bug", sev: "major", group: "Null values", langs: NULLABLE, func: VALUES, tags: &["cwe-476", "cert-exp34-c", "cert-exp01-j", "iso17961-nullref", "sonar-s2259", "coverity-forward_null"], ..DEF },
    ExtraDef { id: "B021", kind: "bug", sev: "minor", group: "Null values", langs: NULLABLE, func: VALUES, tags: &["cwe-476", "coverity-reverse_inull"], ..DEF },
    ExtraDef { id: "B022", kind: "bug", sev: "minor", group: "Null values", langs: C_ONLY, func: VALUES, tags: &["cwe-690", "cwe-252", "cert-err33-c", "iso17961-nullref", "coverity-null_returns"], ..DEF },
    ExtraDef { id: "B023", kind: "bug", sev: "minor", group: "Null values", langs: &["js", "py", "cs", "java", "groovy", "scala"], func: VALUES, tags: &["cwe-476", "cwe-690", "sonar-s2259", "coverity-null_returns"], ..DEF },
    ExtraDef { id: "B083", kind: "bug", sev: "major", group: "Null values", langs: &["js", "py"], func: VALUES, ..DEF },
    // ----- memory -----
    ExtraDef { id: "B034", kind: "bug", sev: "major", group: "Memória", langs: C_ONLY, func: VALUES, tags: &["cwe-457", "cert-exp33-c", "misra-c2012-9.1", "iso17961-uninitref", "sonar-s836", "coverity-uninit"], ..DEF },
    ExtraDef {
        id: "B035",
        kind: "bug",
        sev: "major",
        group: "Memória",
        langs: &["js", "py", "cs", "java", "kt", "go", "php", "swift", "c", "cpp", "objc", "dart", "rs"],
        func: VALUES,
        tags: &["cwe-125", "cwe-787", "cert-arr30-c", "iso17961-invptr", "sonar-s3519", "coverity-overrun"],
        ..DEF
    },
    // ----- numbers -----
    ExtraDef { id: "B036", kind: "bug", sev: "major", group: "Arithmetic", langs: &["java", "c", "cpp", "objc", "scala", "groovy"], func: VALUES, tags: &["cwe-190", "cert-int32-c", "cert-num00-j", "sonar-s2184", "coverity-overflow_before_widen", "coverity-integer_overflow"], ..DEF },
    ExtraDef { id: "B080", kind: "bug", sev: "minor", group: "Arithmetic", langs: FUNCTIONS, func: VALUES, tags: &["cwe-570", "cwe-571", "sonar-s3981", "coverity-no_effect"], ..DEF },
    ExtraDef { id: "B081", kind: "bug", sev: "minor", group: "Arithmetic", langs: FUNCTIONS, func: VALUES, tags: &["cwe-1077", "sonar-s1244"], ..DEF },
    ExtraDef { id: "B082", kind: "bug", sev: "major", group: "Comparações", langs: &["java"], func: VALUES, tags: &["cwe-595", "cert-exp03-j", "sonar-s4973"], ..DEF },
    ExtraDef { id: "C048", group: "Arithmetic", langs: &["java", "cs", "c", "cpp", "objc", "dart", "groovy", "kt", "swift", "rs", "scala", "py", "go"], func: VALUES, opt_in: true, min: 5, tags: &["cert-num04-j", "cert-flp02-c"], ..DEF },
    ExtraDef { id: "C053", group: "Arithmetic", langs: FUNCTIONS, func: VALUES, opt_in: true, min: 2, tags: &["sonar-s109"], ..DEF },
    // ----- arguments -----
    ExtraDef { id: "B038", kind: "bug", sev: "minor", group: "Arguments", langs: &["js", "py", "cs", "java", "kt", "scala", "groovy", "go", "php", "c", "cpp", "dart", "rs"], func: VALUES, tags: &["cwe-683", "sonar-s2234", "coverity-swapped_arguments"], ..DEF },
    // ----- values that are not used -----
    ExtraDef { id: "B039", kind: "bug", sev: "minor", group: "Dead code", langs: &["js", "py", "cs", "java", "go", "php", "c", "cpp", "objc", "dart", "groovy", "scala"], func: VALUES, tags: &["cwe-563", "sonar-s4143", "sonar-s1226", "coverity-unused_value"], ..DEF },
    ExtraDef { id: "C041", group: "Dead code", langs: &["js", "py", "cs", "java", "go", "php", "c"], func: VALUES, min: 2, tags: &["cwe-563", "cert-msc13-c", "sonar-s1854", "coverity-unused_value"], ..DEF },
    ExtraDef { id: "C042", group: "Dead code", langs: &["js", "py", "cs", "java", "kt", "scala", "groovy", "php", "swift", "c", "cpp", "objc", "dart"], func: VALUES, min: 2, tags: &["cwe-563", "sonar-s1481"], ..DEF },
    ExtraDef { id: "C043", group: "Dead code", langs: &["js", "py", "cs", "java", "kt", "scala", "groovy", "php", "swift", "c", "cpp", "objc", "dart"], func: VALUES, min: 5, tags: &["cwe-561", "cert-msc12-c", "sonar-s1144"], ..DEF },
    ExtraDef { id: "C044", group: "Dead code", langs: &["js", "py", "cs", "java", "kt", "scala", "groovy", "php", "swift", "c", "cpp", "objc", "dart"], func: VALUES, min: 2, tags: &["misra-c2012-2.7", "sonar-s1172"], ..DEF },
    ExtraDef { id: "C045", group: "Dead code", langs: &["js", "py", "java", "php"], func: VALUES, min: 2, tags: &["sonar-s1128"], ..DEF },
    ExtraDef { id: "C046", group: "Dead code", langs: &["js", "cs", "java", "kt", "php"], func: VALUES, min: 2, tags: &["sonar-s1068"], ..DEF },
];

pub const VARIANTS: &[Variant] = &[];
