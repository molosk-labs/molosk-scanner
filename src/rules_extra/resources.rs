//! Rules about resources, memory, locks, async code and work done inside loops.
//! The checks are in `structure/resources.rs`.

use super::{ExtraDef, Variant, C_FAMILY, DEF};

const SHAPE: Option<&str> = Some("structure");

// A bug changes the reliability rating, so only what the text shows for certain is
// `major` (a pointer used on the statements that follow its `free`, the address of a
// local returned). Everything else is `minor`: the check reads one function at a time
// and cannot see what the rest of the program does with the same resource or lock.

pub const RULES: &[ExtraDef] = &[
    // ----- resources -----
    ExtraDef {
        id: "B050",
        kind: "bug",
        group: "Resources",
        langs: &["cs", "java", "kt", "py", "go", "c", "cpp", "objc", "php", "js", "rb"],
        func: SHAPE,
        tags: &["cwe-772", "cwe-775", "cwe-404", "cwe-401", "cert-fio42-c", "cert-mem31-c", "cert-fio04-j", "misra-c2012-22.1", "sonar-s2095", "coverity-resource_leak"],
        ..DEF
    },
    ExtraDef { id: "B051", kind: "bug", group: "Resources", langs: &["cs", "java", "kt", "py", "go"], func: SHAPE, tags: &["cwe-772", "cwe-404", "cwe-459", "cert-fio04-j", "sonar-s2095", "coverity-resource_leak"], ..DEF },
    ExtraDef {
        id: "B054",
        kind: "bug",
        group: "Resources",
        langs: &["cs", "java", "kt", "py", "js", "go", "php", "c", "cpp"],
        func: SHAPE,
        tags: &["cwe-672", "cwe-910", "cert-fio46-c", "misra-c2012-22.6"],
        ..DEF
    },
    // ----- memory -----
    ExtraDef { id: "B052", kind: "bug", sev: "major", group: "Memória", langs: C_FAMILY, func: SHAPE, tags: &["cwe-416", "cert-mem30-c", "cert-mem50-cpp", "iso17961-accfree", "coverity-use_after_free"], ..DEF },
    ExtraDef {
        id: "B053",
        kind: "bug",
        sev: "major",
        group: "Memória",
        langs: C_FAMILY,
        func: SHAPE,
        tags: &["cwe-415", "cwe-590", "cert-mem30-c", "cert-mem34-c", "cert-mem51-cpp", "iso17961-dblfree", "iso17961-xfree", "misra-c2012-22.2", "coverity-double_free", "coverity-bad_free"],
        ..DEF
    },
    ExtraDef { id: "B055", kind: "bug", sev: "major", group: "Memória", langs: C_FAMILY, func: SHAPE, tags: &["cwe-562", "cert-dcl30-c", "iso17961-addrescape", "misra-c2012-18.6", "coverity-return_local"], ..DEF },
    ExtraDef { id: "B056", kind: "bug", group: "Memória", langs: &["c", "cpp", "objc", "cs"], func: SHAPE, tags: &["cwe-770", "cwe-789", "cert-arr32-c", "cert-mem05-c", "misra-c2012-18.8", "coverity-stack_use"], ..DEF },
    ExtraDef { id: "B094", kind: "bug", group: "Memória", langs: C_FAMILY, func: SHAPE, tags: &["cwe-401", "coverity-resource_leak"], ..DEF },
    ExtraDef { id: "B095", kind: "bug", group: "Memória", langs: &["cpp"], func: SHAPE, tags: &["cwe-762", "cert-mem51-cpp"], ..DEF },
    // ----- locks -----
    ExtraDef {
        id: "B060",
        kind: "bug",
        group: "Concurrency",
        langs: &["cs", "java", "kt", "go", "c", "cpp", "py"],
        func: SHAPE,
        tags: &["cwe-667", "cwe-833", "cert-lck08-j", "cert-con51-cpp", "sonar-s2222", "coverity-lock"],
        ..DEF
    },
    ExtraDef {
        id: "B061",
        kind: "bug",
        group: "Concurrency",
        langs: &["cs", "java", "kt", "go", "c", "cpp", "py", "rs"],
        func: SHAPE,
        tags: &["cwe-833", "cert-lck07-j", "cert-con35-c", "cert-con53-cpp", "coverity-lock_inversion"],
        ..DEF
    },
    ExtraDef { id: "B063", kind: "bug", group: "Concurrency", langs: &["cs", "java", "kt", "go", "py"], func: SHAPE, tags: &["cwe-362", "cwe-567", "cwe-820", "coverity-missing_lock"], ..DEF },
    ExtraDef { id: "B064", kind: "bug", group: "Concurrency", langs: &["cs", "java", "kt", "go", "cpp", "py"], func: SHAPE, tags: &["cwe-820", "coverity-guarded_by_violation"], ..DEF },
    ExtraDef { id: "B069", kind: "bug", group: "Concurrency", langs: &["cs", "java", "go", "py"], func: SHAPE, tags: &["cwe-362", "cwe-567", "coverity-orm_lost_update"], ..DEF },
    ExtraDef { id: "B090", kind: "bug", group: "Concurrency", langs: &["go", "c", "cpp", "rs", "py"], func: SHAPE, tags: &["cwe-764", "cwe-833", "coverity-lock"], ..DEF },
    ExtraDef { id: "B091", kind: "bug", group: "Concurrency", langs: &["cs", "java", "kt", "py"], func: SHAPE, tags: &["cwe-667", "cwe-820"], ..DEF },
    ExtraDef {
        id: "B092",
        kind: "bug",
        group: "Concurrency",
        langs: &["java", "cs", "py", "go", "c", "cpp"],
        func: SHAPE,
        tags: &["cert-thi03-j", "cert-con36-c", "cert-con54-cpp", "sonar-s2274"],
        ..DEF
    },
    ExtraDef {
        id: "B093",
        kind: "bug",
        group: "Concurrency",
        langs: &["cs", "java", "kt", "go", "py", "rs", "c", "cpp"],
        func: SHAPE,
        tags: &["cwe-667", "cert-lck09-j", "sonar-s2276", "coverity-sleep"],
        ..DEF
    },
    ExtraDef { id: "C097", group: "Concurrency", langs: &["cs", "java", "kt"], func: SHAPE, min: 2, ..DEF },
    // ----- async code -----
    ExtraDef { id: "B067", kind: "bug", group: "Assíncrono", langs: &["cs", "py", "js", "rs", "kt"], func: SHAPE, tags: &["sonar-s4462"], ..DEF },
    ExtraDef { id: "B068", kind: "bug", group: "Assíncrono", langs: &["cs", "js", "py"], func: SHAPE, tags: &["sonar-s3168"], ..DEF },
    ExtraDef { id: "C083", group: "Assíncrono", langs: &["cs", "py"], func: SHAPE, min: 2, ..DEF },
    ExtraDef { id: "C099", group: "Assíncrono", langs: &["cs", "js", "py", "rs"], func: SHAPE, opt_in: true, min: 2, ..DEF },
    // ----- work done inside loops -----
    ExtraDef { id: "C090", group: "Performance", langs: &["cs", "java", "kt", "go"], func: SHAPE, min: 5, tags: &["cwe-1046", "sonar-s1643"], ..DEF },
    ExtraDef { id: "C091", group: "Performance", langs: &["cs", "py", "java", "kt", "js", "go", "php", "rs"], func: SHAPE, min: 5, tags: &["cwe-1050"], ..DEF },
    ExtraDef { id: "C092", group: "Performance", langs: &["cs", "java", "kt", "py", "go", "js", "rs"], func: SHAPE, min: 5, tags: &["cwe-1050"], ..DEF },
    ExtraDef { id: "C093", group: "Performance", langs: &["cs", "java", "kt", "js", "py"], func: SHAPE, min: 5, ..DEF },
    ExtraDef { id: "C098", group: "Performance", langs: &["cs", "java", "kt", "py", "go", "js", "rs", "php", "c", "cpp"], func: SHAPE, min: 5, ..DEF },
];

pub const VARIANTS: &[Variant] = &[];
