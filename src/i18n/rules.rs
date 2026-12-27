//! Textos do catálogo de regras em cada idioma.
//!
//! O pt-BR vem de `rules_data.rs` (gerado por `tools/gen-rules.mjs` a partir do
//! catálogo oficial). As traduções ficam em `rules.en.json` e `rules.es.json`,
//! embutidos no binário e indexados pelos ids, que não mudam com o idioma.
//! O nome do grupo é indexado pelo nome em pt-BR. Texto sem tradução cai para
//! o pt-BR.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

use super::{current, Lang};
use crate::rules::RuleDef;
use crate::rules_data::{RATINGS, SEVERITIES, TYPES};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeText {
    pub label: String,
    pub plural: String,
    pub about: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatingText {
    pub label: String,
    pub about: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleText {
    pub title: String,
    pub why: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Translation {
    pub types: HashMap<String, TypeText>,
    pub severities: HashMap<String, String>,
    pub ratings: HashMap<String, RatingText>,
    pub groups: HashMap<String, String>,
    pub rules: HashMap<String, RuleText>,
}

/// Traduções do catálogo para o idioma; `None` para o pt-BR, que é a origem.
pub fn translation(lang: Lang) -> Option<&'static Translation> {
    static EN: OnceLock<Translation> = OnceLock::new();
    static ES: OnceLock<Translation> = OnceLock::new();
    let load = |text: &str| serde_json::from_str(text).expect("tradução do catálogo de regras inválida");
    match lang {
        Lang::PtBr => None,
        Lang::En => Some(EN.get_or_init(|| load(include_str!("rules.en.json")))),
        Lang::Es => Some(ES.get_or_init(|| load(include_str!("rules.es.json")))),
    }
}

pub fn title_in(lang: Lang, d: &RuleDef) -> &'static str {
    translation(lang).and_then(|t| t.rules.get(d.id)).map_or(d.title, |r| r.title.as_str())
}

pub fn why_in(lang: Lang, d: &RuleDef) -> &'static str {
    translation(lang).and_then(|t| t.rules.get(d.id)).map_or(d.why, |r| r.why.as_str())
}

pub fn group_in(lang: Lang, group: &'static str) -> &'static str {
    translation(lang).and_then(|t| t.groups.get(group)).map_or(group, String::as_str)
}

pub fn sev_label_in(lang: Lang, sev: &str) -> &'static str {
    let base = SEVERITIES.iter().find(|s| s.id == sev).map_or("?", |s| s.label);
    translation(lang).and_then(|t| t.severities.get(sev)).map_or(base, String::as_str)
}

/// (rótulo, plural, descrição) do tipo de regra.
pub fn type_text_in(lang: Lang, kind: &str) -> (&'static str, &'static str, &'static str) {
    let base = TYPES.iter().find(|t| t.id == kind).unwrap_or(&TYPES[0]);
    match translation(lang).and_then(|t| t.types.get(base.id)) {
        Some(t) => (t.label.as_str(), t.plural.as_str(), t.about.as_str()),
        None => (base.label, base.plural, base.about),
    }
}

/// (rótulo, descrição) da nota; para um id desconhecido, o próprio id.
pub fn rating_text_in(lang: Lang, id: &'static str) -> (&'static str, &'static str) {
    let base = RATINGS.iter().find(|r| r.id == id).map_or((id, ""), |r| (r.label, r.about));
    translation(lang).and_then(|t| t.ratings.get(id)).map_or(base, |r| (r.label.as_str(), r.about.as_str()))
}

// ----- no idioma atual -----

pub fn title(d: &RuleDef) -> &'static str {
    title_in(current(), d)
}

pub fn why(d: &RuleDef) -> &'static str {
    why_in(current(), d)
}

pub fn group(group: &'static str) -> &'static str {
    group_in(current(), group)
}

pub fn sev_label(sev: &str) -> &'static str {
    sev_label_in(current(), sev)
}

pub fn type_label(kind: &str) -> &'static str {
    type_text_in(current(), kind).0
}

pub fn type_plural(kind: &str) -> &'static str {
    type_text_in(current(), kind).1
}

pub fn type_about(kind: &str) -> &'static str {
    type_text_in(current(), kind).2
}

pub fn rating_label(id: &'static str) -> &'static str {
    rating_text_in(current(), id).0
}

pub fn rating_about(id: &'static str) -> &'static str {
    rating_text_in(current(), id).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RULES;
    use std::collections::BTreeSet;

    #[test]
    fn all_rules_are_translated() {
        assert_eq!(RULES.len(), 84);
        for lang in [Lang::En, Lang::Es] {
            let code = lang.code();
            let t = translation(lang).expect("tradução embutida");
            // nem a mais, nem a menos: os ids são os do catálogo
            let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
            let got: BTreeSet<&str> = t.rules.keys().map(String::as_str).collect();
            assert_eq!(got, ids, "{code}: regras traduzidas diferentes do catálogo");
            assert_eq!(t.rules.len(), 84);
            for r in RULES {
                let (title, why) = (title_in(lang, r), why_in(lang, r));
                assert!(!title.trim().is_empty() && !why.trim().is_empty(), "{code}: {} sem texto", r.id);
                assert_ne!(why, r.why, "{code}: descrição de {} ficou em pt-BR", r.id);
                assert!(why.ends_with('.'), "{code}: descrição de {} sem ponto final", r.id);
                assert!(!title.ends_with('.'), "{code}: título de {} com ponto final", r.id);
            }
            let groups: BTreeSet<&str> = RULES.iter().map(|r| r.group).collect();
            let got: BTreeSet<&str> = t.groups.keys().map(String::as_str).collect();
            assert_eq!(got, groups, "{code}: grupos");
            let got: BTreeSet<&str> = t.types.keys().map(String::as_str).collect();
            assert_eq!(got, TYPES.iter().map(|x| x.id).collect::<BTreeSet<_>>(), "{code}: tipos");
            let got: BTreeSet<&str> = t.severities.keys().map(String::as_str).collect();
            assert_eq!(got, SEVERITIES.iter().map(|x| x.id).collect::<BTreeSet<_>>(), "{code}: gravidades");
            let got: BTreeSet<&str> = t.ratings.keys().map(String::as_str).collect();
            assert_eq!(got, RATINGS.iter().map(|x| x.id).collect::<BTreeSet<_>>(), "{code}: notas");
            let empty = t.types.values().any(|x| x.label.is_empty() || x.plural.is_empty() || x.about.is_empty())
                || t.ratings.values().any(|x| x.label.is_empty() || x.about.is_empty())
                || t.severities.values().chain(t.groups.values()).any(String::is_empty);
            assert!(!empty, "{code}: texto vazio");
        }
    }

    #[test]
    fn portuguese_is_the_catalog_itself() {
        for r in RULES {
            assert_eq!(title_in(Lang::PtBr, r), r.title);
            assert_eq!(why_in(Lang::PtBr, r), r.why);
            assert_eq!(group_in(Lang::PtBr, r.group), r.group);
        }
        assert_eq!(sev_label_in(Lang::PtBr, "blocker"), "Bloqueante");
        assert_eq!(sev_label_in(Lang::En, "blocker"), "Blocker");
        assert_eq!(sev_label_in(Lang::Es, "minor"), "Baja");
        assert_eq!(sev_label_in(Lang::En, "nope"), "?");
        assert_eq!(type_text_in(Lang::En, "suspeita").0, "Suspicious behavior");
        assert_eq!(type_text_in(Lang::Es, "vuln").1, "Vulnerabilidades");
        assert_eq!(rating_text_in(Lang::PtBr, "security").0, "Segurança");
        assert_eq!(rating_text_in(Lang::Es, "reliability").0, "Fiabilidad");
        assert_eq!(group_in(Lang::En, "Ofuscação"), "Obfuscation");
    }
}
