//! Idiomas da saída: pt-BR (padrão), en e es.
//!
//! O catálogo de mensagens fica embutido no binário: uma tabela por idioma
//! (`pt_br.rs`, `en.rs`, `es.rs`), com parâmetros no formato `{nome}`. Quando
//! uma chave falta num idioma, vale o texto em pt-BR.
//!
//! Só o texto para pessoas muda com o idioma. Chaves, ids de regra, valores
//! enumerados e códigos de saída são os mesmos em qualquer idioma.

mod en;
mod es;
mod pt_br;
pub mod rules;

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    PtBr,
    En,
    Es,
}

#[cfg(test)]
pub const ALL: [Lang; 3] = [Lang::PtBr, Lang::En, Lang::Es];

impl Lang {
    /// Código BCP 47, usado também no atributo `lang` do relatório HTML.
    pub fn code(self) -> &'static str {
        match self {
            Lang::PtBr => "pt-BR",
            Lang::En => "en",
            Lang::Es => "es",
        }
    }

    /// Aceita `pt-BR`, `pt_BR`, `pt`, `en-US`, `es_ES.UTF-8` etc.
    pub fn parse(value: &str) -> Option<Lang> {
        let v = value.trim().to_ascii_lowercase();
        let v = v.split(['.', '@']).next().unwrap_or("");
        let mut parts = v.split(['-', '_']);
        let primary = parts.next().unwrap_or("");
        // o resto precisa ter cara de região ou escrita ("br", "419", "latn")
        if !parts.all(|p| !p.is_empty() && p.len() <= 8 && p.chars().all(|c| c.is_ascii_alphanumeric())) {
            return None;
        }
        match primary {
            "pt" | "por" => Some(Lang::PtBr),
            "en" | "eng" => Some(Lang::En),
            "es" | "spa" => Some(Lang::Es),
            _ => None,
        }
    }

    fn table(self) -> &'static HashMap<&'static str, &'static str> {
        static CELLS: [OnceLock<HashMap<&'static str, &'static str>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
        CELLS[self as usize].get_or_init(|| self.messages().iter().copied().collect())
    }

    /// Tabela de mensagens do idioma, como está no código.
    pub fn messages(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Lang::PtBr => pt_br::MESSAGES,
            Lang::En => en::MESSAGES,
            Lang::Es => es::MESSAGES,
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Define o idioma do processo. Chamado uma vez, no início.
pub fn set(lang: Lang) {
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

pub fn current() -> Lang {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::En,
        2 => Lang::Es,
        _ => Lang::PtBr,
    }
}

/// Texto da chave no idioma pedido, sem cair para o pt-BR.
pub fn lookup(lang: Lang, key: &str) -> Option<&'static str> {
    lang.table().get(key).copied()
}

/// Texto da chave no idioma pedido; se faltar, o texto em pt-BR.
pub fn tr_in(lang: Lang, key: &str) -> &'static str {
    lookup(lang, key).or_else(|| lookup(Lang::PtBr, key)).unwrap_or("")
}

/// Texto da chave no idioma atual.
pub fn tr(key: &str) -> &'static str {
    tr_in(current(), key)
}

/// Troca cada `{nome}` do modelo pelo valor do parâmetro de mesmo nome.
/// O que não for parâmetro conhecido fica como está.
pub fn interpolate(template: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(template.len() + 16 * args.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let found = after.find('}').and_then(|end| args.iter().find(|(name, _)| *name == &after[..end]).map(|(_, value)| (end, value)));
        match found {
            Some((end, value)) => {
                out.push_str(&value.to_string());
                rest = &after[end + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn fmt_in(lang: Lang, key: &str, args: &[(&str, &dyn Display)]) -> String {
    interpolate(tr_in(lang, key), args)
}

pub fn fmt(key: &str, args: &[(&str, &dyn Display)]) -> String {
    fmt_in(current(), key, args)
}

/// `t!("chave")` devolve o texto no idioma atual (`&'static str`);
/// `t!("chave", nome = valor, ...)` devolve o texto com os parâmetros (`String`).
macro_rules! t {
    ($key:expr) => {
        $crate::i18n::tr($key)
    };
    ($key:expr, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::i18n::fmt($key, &[$((stringify!($name), &$value as &dyn ::std::fmt::Display)),+])
    };
}
pub(crate) use t;

// ---------- números ----------

/// Inteiro com separador de milhar do idioma.
pub fn thousands(n: u64) -> String {
    let sep = if current() == Lang::En { ',' } else { '.' };
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// Número com uma casa decimal, com o separador do idioma.
pub fn decimal(v: f64) -> String {
    let s = format!("{v:.1}");
    if current() == Lang::En {
        s
    } else {
        s.replace('.', ",")
    }
}

// ---------- escolha do idioma ----------

/// De onde pode vir o idioma, na ordem de prioridade.
#[derive(Debug, Default, Clone)]
pub struct Sources {
    /// Opção `--lang`.
    pub flag: Option<String>,
    /// Variável `MOLOSK_LANG`.
    pub env: Option<String>,
    /// Chave `lang` do molosk.toml.
    pub toml: Option<String>,
    /// Idioma do sistema (`LC_ALL`, `LC_MESSAGES`, `LANG`; no Windows, a língua do usuário).
    pub system: Option<String>,
}

/// Idioma pedido que o Molosk não conhece.
#[derive(Debug, PartialEq, Eq)]
pub struct Unknown {
    pub value: String,
    /// "--lang", "MOLOSK_LANG" ou "molosk.toml".
    pub source: &'static str,
}

impl Unknown {
    pub fn message(&self) -> String {
        t!("lang.invalid", value = self.value, source = self.source)
    }
}

/// `--lang`, depois `MOLOSK_LANG`, depois `lang` do molosk.toml, depois o
/// idioma do sistema e, por fim, pt-BR. Um idioma desconhecido pedido de forma
/// explícita é erro; um idioma de sistema sem tradução cai para pt-BR.
pub fn resolve(s: &Sources) -> Result<Lang, Unknown> {
    let explicit = [("--lang", &s.flag), ("MOLOSK_LANG", &s.env), ("molosk.toml", &s.toml)];
    for (source, value) in explicit {
        if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
            return Lang::parse(v).ok_or_else(|| Unknown { value: v.trim().to_string(), source });
        }
    }
    Ok(s.system.as_deref().and_then(Lang::parse).unwrap_or(Lang::PtBr))
}

/// Como `resolve`, mas ignora pedidos inválidos (usado para escolher em que
/// idioma mostrar o próprio erro de idioma inválido).
pub fn resolve_lenient(s: &Sources) -> Lang {
    [&s.flag, &s.env, &s.toml, &s.system].into_iter().flatten().find_map(|v| Lang::parse(v)).unwrap_or(Lang::PtBr)
}

/// Idioma do sistema: a primeira de `LC_ALL`, `LC_MESSAGES` e `LANG` com um
/// idioma conhecido; no Windows, sem elas, a língua de exibição do usuário.
pub fn system_locale() -> Option<String> {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(key) {
            if Lang::parse(&v).is_some() {
                return Some(v);
            }
        }
    }
    windows_user_language().map(|l| l.code().to_string())
}

#[cfg(windows)]
fn windows_user_language() -> Option<Lang> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    // SAFETY: função da API do Windows sem parâmetros nem efeitos; só devolve o LANGID do usuário.
    let langid = unsafe { GetUserDefaultUILanguage() };
    // os 10 bits baixos são o idioma principal (LANG_PORTUGUESE, LANG_ENGLISH, LANG_SPANISH)
    match langid & 0x3ff {
        0x16 => Some(Lang::PtBr),
        0x09 => Some(Lang::En),
        0x0a => Some(Lang::Es),
        _ => None,
    }
}

#[cfg(not(windows))]
fn windows_user_language() -> Option<Lang> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn src(flag: Option<&str>, env: Option<&str>, toml: Option<&str>, system: Option<&str>) -> Sources {
        let s = |v: Option<&str>| v.map(str::to_string);
        Sources { flag: s(flag), env: s(env), toml: s(toml), system: s(system) }
    }

    #[test]
    fn parses_language_tags() {
        for v in ["pt-BR", "pt_BR", "pt", "PT-br", "pt_BR.UTF-8", "pt-PT", " pt "] {
            assert_eq!(Lang::parse(v), Some(Lang::PtBr), "{v}");
        }
        for v in ["en", "en-US", "en_GB.utf8", "EN", "en_US.UTF-8@euro"] {
            assert_eq!(Lang::parse(v), Some(Lang::En), "{v}");
        }
        for v in ["es", "es-ES", "es_MX", "es-419", "es_ES.UTF-8"] {
            assert_eq!(Lang::parse(v), Some(Lang::Es), "{v}");
        }
        for v in ["", "C", "POSIX", "C.UTF-8", "fr", "fr-FR", "english", "pt-", "e s", "xx"] {
            assert_eq!(Lang::parse(v), None, "{v}");
        }
    }

    #[test]
    fn selection_order() {
        assert_eq!(resolve(&src(Some("en"), Some("es"), Some("pt"), Some("es_ES"))), Ok(Lang::En));
        assert_eq!(resolve(&src(None, Some("es"), Some("en"), Some("pt_BR"))), Ok(Lang::Es));
        assert_eq!(resolve(&src(None, None, Some("en"), Some("es_ES"))), Ok(Lang::En));
        assert_eq!(resolve(&src(None, None, None, Some("es_ES.UTF-8"))), Ok(Lang::Es));
        assert_eq!(resolve(&src(None, None, None, None)), Ok(Lang::PtBr));
        // variável vazia é como variável ausente
        assert_eq!(resolve(&src(None, Some(""), Some("en"), None)), Ok(Lang::En));
        // idioma de sistema sem tradução cai para pt-BR, sem erro
        assert_eq!(resolve(&src(None, None, None, Some("fr_FR.UTF-8"))), Ok(Lang::PtBr));
        assert_eq!(resolve(&src(None, None, None, Some("C"))), Ok(Lang::PtBr));
    }

    #[test]
    fn unknown_explicit_language_is_an_error() {
        assert_eq!(resolve(&src(Some("fr"), Some("en"), None, None)), Err(Unknown { value: "fr".into(), source: "--lang" }));
        assert_eq!(resolve(&src(None, Some("klingon"), Some("en"), None)), Err(Unknown { value: "klingon".into(), source: "MOLOSK_LANG" }));
        assert_eq!(resolve(&src(None, None, Some("de"), Some("en"))), Err(Unknown { value: "de".into(), source: "molosk.toml" }));
        // o erro sai no melhor idioma válido que restar
        assert_eq!(resolve_lenient(&src(Some("fr"), Some("es"), None, None)), Lang::Es);
        assert_eq!(resolve_lenient(&src(Some("fr"), None, None, None)), Lang::PtBr);
    }

    #[test]
    fn interpolation() {
        assert_eq!(interpolate("{a} e {b}; {a}", &[("a", &1), ("b", &"x")]), "1 e x; 1");
        assert_eq!(interpolate("sem parâmetros {x} { y", &[("a", &1)]), "sem parâmetros {x} { y");
        assert_eq!(interpolate("{a}", &[("a", &"{a}")]), "{a}");
        assert_eq!(fmt_in(Lang::En, "lang.invalid", &[("value", &"fr"), ("source", &"--lang")]), "unknown language: \"fr\" in --lang (use pt-BR, en or es)");
    }

    /// Parâmetros `{nome}` de um modelo.
    fn params(template: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = template;
        while let Some(i) = rest.find('{') {
            rest = &rest[i + 1..];
            if let Some(end) = rest.find('}') {
                let name = &rest[..end];
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                    out.insert(name.to_string());
                }
            }
        }
        out
    }

    #[test]
    fn every_language_has_every_key() {
        let base: BTreeSet<&str> = Lang::PtBr.messages().iter().map(|(k, _)| *k).collect();
        assert!(base.len() > 150, "catálogo pt-BR pequeno demais: {}", base.len());
        for lang in ALL {
            let keys: Vec<&str> = lang.messages().iter().map(|(k, _)| *k).collect();
            let unique: BTreeSet<&str> = keys.iter().copied().collect();
            assert_eq!(unique.len(), keys.len(), "{}: chave repetida", lang.code());
            let missing: Vec<&&str> = base.difference(&unique).collect();
            assert!(missing.is_empty(), "{}: faltam as chaves {missing:?}", lang.code());
            let extra: Vec<&&str> = unique.difference(&base).collect();
            assert!(extra.is_empty(), "{}: chaves que não existem em pt-BR: {extra:?}", lang.code());
            for (key, text) in lang.messages() {
                assert!(!text.trim().is_empty(), "{}: {key} está vazia", lang.code());
                assert_eq!(params(text), params(tr_in(Lang::PtBr, key)), "{}: parâmetros diferentes em {key}", lang.code());
            }
        }
    }

    #[test]
    fn translations_differ_from_portuguese() {
        // amostra de chaves cujo texto não pode ter ficado em português
        for key in ["cli.molosk.about", "text.verdict_title", "verdict.none", "html.footer", "sarif.dep.short", "label.error"] {
            let pt = tr_in(Lang::PtBr, key);
            assert_ne!(tr_in(Lang::En, key), pt, "en: {key}");
            assert_ne!(tr_in(Lang::Es, key), pt, "es: {key}");
        }
        assert_eq!(tr_in(Lang::En, "chave.que.nao.existe"), "");
    }

    #[test]
    fn init_templates_are_valid_toml() {
        for lang in ALL {
            let cfg: crate::config::ProjectConfig = toml::from_str(tr_in(lang, "init.template")).unwrap_or_else(|e| panic!("{}: {e}", lang.code()));
            assert!(cfg.exclude.is_empty() && cfg.private.is_empty() && cfg.lang.is_none() && cfg.gate.fail_on.is_none());
            assert!(tr_in(lang, "init.template").contains(&format!("# lang = \"{}\"", lang.code())));
        }
    }
}
