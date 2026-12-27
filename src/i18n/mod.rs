//! Output languages: en (default), pt-BR and es.
//!
//! The message catalog is embedded in the binary: one table per language
//! (`pt_br.rs`, `en.rs`, `es.rs`), with parameters in the `{name}` form. When
//! a key is missing in a language, the English text is used.
//!
//! Only the text meant for people changes with the language. Keys, rule ids,
//! enumerated values and exit codes are the same in every language.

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
    /// BCP 47 code, also used in the `lang` attribute of the HTML report.
    pub fn code(self) -> &'static str {
        match self {
            Lang::PtBr => "pt-BR",
            Lang::En => "en",
            Lang::Es => "es",
        }
    }

    /// Accepts `pt-BR`, `pt_BR`, `pt`, `en-US`, `es_ES.UTF-8` etc.
    pub fn parse(value: &str) -> Option<Lang> {
        let v = value.trim().to_ascii_lowercase();
        let v = v.split(['.', '@']).next().unwrap_or("");
        let mut parts = v.split(['-', '_']);
        let primary = parts.next().unwrap_or("");
        // the rest must look like a region or script ("br", "419", "latn")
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

    /// Message table of the language, as written in the code.
    pub fn messages(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Lang::PtBr => pt_br::MESSAGES,
            Lang::En => en::MESSAGES,
            Lang::Es => es::MESSAGES,
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(Lang::En as u8);

/// Sets the process language. Called once, at startup.
pub fn set(lang: Lang) {
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

#[cfg(test)]
thread_local! {
    static TEST_LANG: std::cell::Cell<Option<Lang>> = const { std::cell::Cell::new(None) };
}

/// Sets the language for the current test thread only, so tests that assert
/// localized text do not race on the process-wide language.
#[cfg(test)]
pub fn set_for_test(lang: Lang) {
    TEST_LANG.with(|l| l.set(Some(lang)));
}

pub fn current() -> Lang {
    #[cfg(test)]
    if let Some(lang) = TEST_LANG.with(|l| l.get()) {
        return lang;
    }
    match CURRENT.load(Ordering::Relaxed) {
        0 => Lang::PtBr,
        2 => Lang::Es,
        _ => Lang::En,
    }
}

/// Text of the key in the requested language, with no fallback to English.
pub fn lookup(lang: Lang, key: &str) -> Option<&'static str> {
    lang.table().get(key).copied()
}

/// Text of the key in the requested language; if missing, the English text.
pub fn tr_in(lang: Lang, key: &str) -> &'static str {
    lookup(lang, key).or_else(|| lookup(Lang::En, key)).unwrap_or("")
}

/// Text of the key in the current language.
pub fn tr(key: &str) -> &'static str {
    tr_in(current(), key)
}

/// Replaces each `{name}` in the template with the value of the parameter of the same name.
/// Anything that is not a known parameter is left as is.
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

/// `t!("key")` returns the text in the current language (`&'static str`);
/// `t!("key", name = value, ...)` returns the text with the parameters filled in (`String`).
macro_rules! t {
    ($key:expr) => {
        $crate::i18n::tr($key)
    };
    ($key:expr, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::i18n::fmt($key, &[$((stringify!($name), &$value as &dyn ::std::fmt::Display)),+])
    };
}
pub(crate) use t;

// ---------- numbers ----------

/// Integer with the language's thousands separator.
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

/// Number with one decimal place, with the language's separator.
pub fn decimal(v: f64) -> String {
    let s = format!("{v:.1}");
    if current() == Lang::En {
        s
    } else {
        s.replace('.', ",")
    }
}

// ---------- language selection ----------

/// Where the language can come from, in priority order.
#[derive(Debug, Default, Clone)]
pub struct Sources {
    /// `--lang` option.
    pub flag: Option<String>,
    /// `MOLOSK_LANG` variable.
    pub env: Option<String>,
    /// `lang` key of molosk.toml.
    pub toml: Option<String>,
    /// System language (`LC_ALL`, `LC_MESSAGES`, `LANG`; on Windows, the user's language).
    pub system: Option<String>,
}

/// Requested language that Molosk does not know.
#[derive(Debug, PartialEq, Eq)]
pub struct Unknown {
    pub value: String,
    /// "--lang", "MOLOSK_LANG" or "molosk.toml".
    pub source: &'static str,
}

impl Unknown {
    pub fn message(&self) -> String {
        t!("lang.invalid", value = self.value, source = self.source)
    }
}

/// `--lang`, then `MOLOSK_LANG`, then `lang` in molosk.toml, then the
/// system language and, last, English. An unknown language requested
/// explicitly is an error; an untranslated system language falls back to English.
pub fn resolve(s: &Sources) -> Result<Lang, Unknown> {
    let explicit = [("--lang", &s.flag), ("MOLOSK_LANG", &s.env), ("molosk.toml", &s.toml)];
    for (source, value) in explicit {
        if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
            return Lang::parse(v).ok_or_else(|| Unknown { value: v.trim().to_string(), source });
        }
    }
    Ok(s.system.as_deref().and_then(Lang::parse).unwrap_or(Lang::En))
}

/// Like `resolve`, but ignores invalid requests (used to pick the language
/// in which to show the invalid-language error itself).
pub fn resolve_lenient(s: &Sources) -> Lang {
    [&s.flag, &s.env, &s.toml, &s.system].into_iter().flatten().find_map(|v| Lang::parse(v)).unwrap_or(Lang::En)
}

/// System language: the first of `LC_ALL`, `LC_MESSAGES` and `LANG` with a
/// known language; on Windows, without them, the user's display language.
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
    // SAFETY: Windows API function with no parameters or side effects; it only returns the user's LANGID.
    let langid = unsafe { GetUserDefaultUILanguage() };
    // the low 10 bits are the primary language (LANG_PORTUGUESE, LANG_ENGLISH, LANG_SPANISH)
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
        assert_eq!(resolve(&src(None, None, None, None)), Ok(Lang::En));
        // an empty variable is the same as a missing one
        assert_eq!(resolve(&src(None, Some(""), Some("en"), None)), Ok(Lang::En));
        // an untranslated system language falls back to English, with no error
        assert_eq!(resolve(&src(None, None, None, Some("fr_FR.UTF-8"))), Ok(Lang::En));
        assert_eq!(resolve(&src(None, None, None, Some("C"))), Ok(Lang::En));
        assert_eq!(resolve(&src(None, None, None, Some("pt_BR.UTF-8"))), Ok(Lang::PtBr));
    }

    #[test]
    fn unknown_explicit_language_is_an_error() {
        assert_eq!(resolve(&src(Some("fr"), Some("en"), None, None)), Err(Unknown { value: "fr".into(), source: "--lang" }));
        assert_eq!(resolve(&src(None, Some("klingon"), Some("en"), None)), Err(Unknown { value: "klingon".into(), source: "MOLOSK_LANG" }));
        assert_eq!(resolve(&src(None, None, Some("de"), Some("en"))), Err(Unknown { value: "de".into(), source: "molosk.toml" }));
        // the error is shown in the best valid language left
        assert_eq!(resolve_lenient(&src(Some("fr"), Some("es"), None, None)), Lang::Es);
        assert_eq!(resolve_lenient(&src(Some("fr"), None, None, None)), Lang::En);
        assert_eq!(resolve_lenient(&src(Some("fr"), None, Some("pt-BR"), None)), Lang::PtBr);
    }

    #[test]
    fn interpolation() {
        assert_eq!(interpolate("{a} e {b}; {a}", &[("a", &1), ("b", &"x")]), "1 e x; 1");
        assert_eq!(interpolate("sem parâmetros {x} { y", &[("a", &1)]), "sem parâmetros {x} { y");
        assert_eq!(interpolate("{a}", &[("a", &"{a}")]), "{a}");
        assert_eq!(fmt_in(Lang::En, "lang.invalid", &[("value", &"fr"), ("source", &"--lang")]), "unknown language: \"fr\" in --lang (use pt-BR, en or es)");
    }

    /// `{name}` parameters of a template.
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
        assert!(base.len() > 150, "pt-BR catalog too small: {}", base.len());
        for lang in ALL {
            let keys: Vec<&str> = lang.messages().iter().map(|(k, _)| *k).collect();
            let unique: BTreeSet<&str> = keys.iter().copied().collect();
            assert_eq!(unique.len(), keys.len(), "{}: duplicate key", lang.code());
            let missing: Vec<&&str> = base.difference(&unique).collect();
            assert!(missing.is_empty(), "{}: missing keys {missing:?}", lang.code());
            let extra: Vec<&&str> = unique.difference(&base).collect();
            assert!(extra.is_empty(), "{}: keys that do not exist in pt-BR: {extra:?}", lang.code());
            for (key, text) in lang.messages() {
                assert!(!text.trim().is_empty(), "{}: {key} is empty", lang.code());
                assert_eq!(params(text), params(tr_in(Lang::PtBr, key)), "{}: different parameters in {key}", lang.code());
            }
        }
    }

    #[test]
    fn translations_differ_from_portuguese() {
        // sample of keys whose text must not have been left in Portuguese
        for key in ["cli.molosk.about", "text.verdict_title", "verdict.none", "html.footer", "sarif.dep.short", "label.error"] {
            let pt = tr_in(Lang::PtBr, key);
            assert_ne!(tr_in(Lang::En, key), pt, "en: {key}");
            assert_ne!(tr_in(Lang::Es, key), pt, "es: {key}");
        }
        assert_eq!(tr_in(Lang::En, "key.that.does.not.exist"), "");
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
