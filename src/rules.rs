//! Catálogo de regras do Molosk e a versão compilada usada pelo analisador.
//!
//! As definições (ids, títulos, descrições, tipos e gravidades) ficam em
//! `rules_data.rs`, gerado a partir do catálogo oficial do Molosk.

use std::sync::OnceLock;

use serde::Serialize;

pub use crate::rules_data::{RATINGS, RULES, SEVERITIES, TYPES};

#[derive(Debug, Serialize)]
pub struct TypeDef {
    pub id: &'static str,
    pub label: &'static str,
    pub plural: &'static str,
    pub about: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SeverityDef {
    pub id: &'static str,
    pub label: &'static str,
    pub qodana: &'static str,
    pub rank: u8,
}

#[derive(Debug, Serialize)]
pub struct RatingDef {
    pub id: &'static str,
    pub label: &'static str,
    pub about: &'static str,
}

#[derive(Debug)]
pub struct RuleDef {
    pub id: &'static str,
    /// bug | vuln | hotspot | smell | suspeita
    pub kind: &'static str,
    /// blocker | critical | major | minor | info
    pub sev: &'static str,
    pub group: &'static str,
    pub title: &'static str,
    pub why: &'static str,
    pub langs: &'static [&'static str],
    /// Restrição opcional por extensão de arquivo.
    pub ext: &'static [&'static str],
    /// Expressão testada linha a linha.
    pub re: Option<&'static str>,
    /// Se casar na mesma linha, o achado é descartado.
    pub not: Option<&'static str>,
    /// Capacidade do arquivo marcada pela regra (usada nas regras combinadas).
    pub cap: Option<&'static str>,
    /// Verificação especial implementada em código.
    pub func: Option<&'static str>,
    /// Máximo de achados guardados por arquivo.
    pub max: u32,
    /// Custo de correção em minutos (nota de manutenibilidade).
    pub min: u32,
    pub keep_comments: bool,
    /// Regra de arquivo inteiro.
    pub file: bool,
    /// Regra combinada (depende de outras).
    pub combo: bool,
}

pub const SEV_ORDER: [&str; 5] = ["blocker", "critical", "major", "minor", "info"];
pub const TYPE_ORDER: [&str; 5] = ["suspeita", "vuln", "hotspot", "bug", "smell"];

pub fn sev_rank(sev: &str) -> u8 {
    match sev {
        "blocker" => 5,
        "critical" => 4,
        "major" => 3,
        "minor" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// Rótulos e textos do catálogo no idioma da saída (os de `RULES`, `TYPES`,
/// `SEVERITIES` e `RATINGS` são sempre os de origem, em pt-BR).
pub use crate::i18n::rules::{group as group_label, rating_about, rating_label, sev_label, title, type_about, type_label, type_plural, why};

pub fn type_rank(kind: &str) -> u8 {
    match kind {
        "suspeita" => 5,
        "vuln" => 4,
        "hotspot" => 3,
        "bug" => 2,
        "smell" => 1,
        _ => 0,
    }
}

/// Nota de A a E a partir da pior gravidade encontrada.
pub fn grade(worst: Option<&str>) -> char {
    match worst {
        Some("blocker") => 'E',
        Some("critical") => 'D',
        Some("major") => 'C',
        Some("minor") => 'B',
        _ => 'A',
    }
}

/// Nota de manutenibilidade a partir da razão dívida / custo de escrever o código.
pub fn maintainability_grade(ratio: f64) -> char {
    if ratio <= 0.05 {
        'A'
    } else if ratio <= 0.1 {
        'B'
    } else if ratio <= 0.2 {
        'C'
    } else if ratio <= 0.5 {
        'D'
    } else {
        'E'
    }
}

/// Expressão compilada. As que não usam lookaround nem referência a grupo vão
/// para o crate `regex` (tempo linear); as demais, para o `fancy-regex`.
pub enum Matcher {
    Plain(regex::Regex),
    /// `pre` é a mesma expressão sem os lookarounds: casa com tudo o que a
    /// expressão completa casa (e mais), em tempo linear. Serve de filtro rápido.
    Fancy { pre: Option<regex::Regex>, re: fancy_regex::Regex },
}

/// Limite de palavra ASCII, na forma aceita por cada motor.
const PLAIN_WB: &str = r"(?-u:\b)";
const FANCY_WB: &str = r"(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))";

impl Matcher {
    pub fn new(pattern: &str) -> Matcher {
        let fancy = ["(?=", "(?!", "(?<=", "(?<!", r"\1"].iter().any(|m| pattern.contains(m));
        if fancy {
            let plain = pattern;
            let pattern = pattern.replace(PLAIN_WB, FANCY_WB);
            let re = fancy_regex::RegexBuilder::new(&pattern)
                .backtrack_limit(200_000)
                .delegate_size_limit(64 * 1024 * 1024)
                .delegate_dfa_size_limit(16 * 1024 * 1024)
                .build()
                .unwrap_or_else(|e| panic!("expressão inválida no catálogo de regras: {e}\n{pattern}"));
            let pre = regex::RegexBuilder::new(&strip_lookarounds(plain)).size_limit(64 * 1024 * 1024).dfa_size_limit(16 * 1024 * 1024).build().ok();
            Matcher::Fancy { pre, re }
        } else {
            let re = regex::RegexBuilder::new(pattern)
                .size_limit(64 * 1024 * 1024)
                .dfa_size_limit(16 * 1024 * 1024)
                .build()
                .unwrap_or_else(|e| panic!("expressão inválida no catálogo de regras: {e}\n{pattern}"));
            Matcher::Plain(re)
        }
    }

    /// Primeira ocorrência: (início, fim) em bytes.
    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        match self {
            Matcher::Plain(re) => re.find(text).map(|m| (m.start(), m.end())),
            Matcher::Fancy { pre, re } => {
                if pre.as_ref().is_some_and(|p| !p.is_match(text)) {
                    return None;
                }
                re.find(text).ok().flatten().map(|m| (m.start(), m.end()))
            }
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Matcher::Plain(re) => re.is_match(text),
            Matcher::Fancy { pre, re } => !pre.as_ref().is_some_and(|p| !p.is_match(text)) && re.is_match(text).unwrap_or(false),
        }
    }
}

/// Tira os lookarounds (e troca referências a grupo por `.*`) de uma expressão.
/// O resultado aceita um superconjunto do que a expressão original aceita.
pub fn strip_lookarounds(pattern: &str) -> String {
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && i + 1 < b.len() {
            if !in_class && b[i + 1].is_ascii_digit() && b[i + 1] != b'0' {
                out.push_str("(?:.*)");
            } else {
                out.push_str(&pattern[i..i + 2]);
            }
            i += 2;
            continue;
        }
        if in_class {
            in_class = c != b']';
        } else if c == b'[' {
            in_class = true;
        } else if ["(?=", "(?!", "(?<=", "(?<!"].iter().any(|m| pattern[i..].starts_with(m)) {
            // pula até o parêntese que fecha o grupo
            let (mut depth, mut cls, mut j) = (0usize, false, i);
            while j < b.len() {
                match b[j] {
                    b'\\' => j += 1,
                    b']' if cls => cls = false,
                    b'[' if !cls => cls = true,
                    b'(' if !cls => depth += 1,
                    b')' if !cls => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        // copia o caractere inteiro (pode ter mais de um byte)
        let len = pattern[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&pattern[i..i + len]);
        i += len;
    }
    out
}

/// Regra com as expressões já compiladas.
pub struct Rule {
    pub def: &'static RuleDef,
    pub index: usize,
    pub re: Option<Matcher>,
    pub not: Option<Matcher>,
}

impl Rule {
    /// Primeira ocorrência na linha, já descontando a exceção `not`.
    /// Devolve (início, fim) em bytes.
    pub fn find(&self, line: &str) -> Option<(usize, usize)> {
        let hit = self.re.as_ref()?.find(line)?;
        if self.not.as_ref().is_some_and(|not| not.is_match(line)) {
            return None;
        }
        Some(hit)
    }
}

pub fn compiled() -> &'static [Rule] {
    static CELL: OnceLock<Vec<Rule>> = OnceLock::new();
    CELL.get_or_init(|| {
        RULES
            .iter()
            .enumerate()
            .map(|(index, def)| Rule { def, index, re: def.re.map(Matcher::new), not: def.not.map(Matcher::new) })
            .collect()
    })
}

pub fn by_id(id: &str) -> &'static Rule {
    compiled().iter().find(|r| r.def.id == id).unwrap_or_else(|| panic!("regra desconhecida: {id}"))
}

/// Catálogo público, igual ao devolvido por `GET /api/code/rules` na plataforma.
pub fn catalog_json() -> serde_json::Value {
    use serde_json::{json, Map, Value};
    // ids, tipos, gravidades e escopos são fixos; rótulos, títulos e descrições seguem o idioma
    let mut types = Map::new();
    for t in TYPES {
        types.insert(t.id.into(), json!({ "label": type_label(t.id), "plural": type_plural(t.id), "about": type_about(t.id) }));
    }
    let mut sevs = Map::new();
    for s in SEVERITIES {
        sevs.insert(s.id.into(), json!({ "label": sev_label(s.id), "qodana": s.qodana, "rank": s.rank }));
    }
    let mut ratings = Map::new();
    for r in RATINGS {
        ratings.insert(r.id.into(), json!({ "label": rating_label(r.id), "about": rating_about(r.id) }));
    }
    let rules: Vec<Value> = RULES
        .iter()
        .map(|r| json!({ "id": r.id, "type": r.kind, "sev": r.sev, "group": group_label(r.group), "title": title(r), "why": why(r), "langs": r.langs, "scope": if r.combo { "combo" } else if r.file { "file" } else { "line" } }))
        .collect();
    json!({ "types": types, "severities": sevs, "ratings": ratings, "rules": rules })
}
