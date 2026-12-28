//! Output languages: en (default), pt-BR, es, de, fr and zh-CN.
//!
//! The message catalog is embedded in the binary: one table per language
//! (`en.rs`, `pt_br.rs` and so on), with parameters in the `{name}` form. When
//! a key is missing in a language, the English text is used.
//!
//! Only the text meant for people changes with the language. Keys, rule ids,
//! enumerated values and exit codes are the same in every language.

mod de;
mod en;
mod es;
mod fr;
mod pt_br;
pub mod rules;
mod zh_cn;

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    PtBr,
    Es,
    De,
    Fr,
    ZhCn,
}

/// In the order of the enum: `current` relies on it.
pub const ALL: [Lang; 6] = [Lang::En, Lang::PtBr, Lang::Es, Lang::De, Lang::Fr, Lang::ZhCn];

impl Lang {
    /// BCP 47 code, also used in the `lang` attribute of the HTML report.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::PtBr => "pt-BR",
            Lang::Es => "es",
            Lang::De => "de",
            Lang::Fr => "fr",
            Lang::ZhCn => "zh-CN",
        }
    }

    /// Accepts `pt-BR`, `pt_BR`, `pt`, `en-US`, `de_DE.UTF-8`, `zh-Hans` etc. Chinese is always the
    /// simplified one.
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
            "de" | "deu" | "ger" => Some(Lang::De),
            "fr" | "fra" | "fre" => Some(Lang::Fr),
            "zh" | "zho" | "chi" => Some(Lang::ZhCn),
            _ => None,
        }
    }

    fn table(self) -> &'static HashMap<&'static str, &'static str> {
        static CELLS: [OnceLock<HashMap<&'static str, &'static str>>; ALL.len()] = [const { OnceLock::new() }; ALL.len()];
        CELLS[self as usize].get_or_init(|| self.messages().iter().copied().collect())
    }

    /// Message table of the language, as written in the code.
    pub fn messages(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Lang::En => en::MESSAGES,
            Lang::PtBr => pt_br::MESSAGES,
            Lang::Es => es::MESSAGES,
            Lang::De => de::MESSAGES,
            Lang::Fr => fr::MESSAGES,
            Lang::ZhCn => zh_cn::MESSAGES,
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
    ALL.get(CURRENT.load(Ordering::Relaxed) as usize).copied().unwrap_or(Lang::En)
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
    let sep = match current() {
        Lang::En | Lang::ZhCn => ',',
        Lang::PtBr | Lang::Es | Lang::De => '.',
        // no-break space: the number never splits between two lines
        Lang::Fr => '\u{a0}',
    };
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
    match current() {
        Lang::En | Lang::ZhCn => s,
        Lang::PtBr | Lang::Es | Lang::De | Lang::Fr => s.replace('.', ","),
    }
}

/// `YYYY-MM-DD` in the language's format. English and Chinese keep the ISO date.
pub fn date(iso: &str) -> String {
    let parts: Vec<&str> = iso.split('-').collect();
    let &[year, month, day] = parts.as_slice() else { return iso.to_string() };
    match current() {
        Lang::En | Lang::ZhCn => iso.to_string(),
        Lang::PtBr | Lang::Es | Lang::Fr => format!("{day}/{month}/{year}"),
        Lang::De => format!("{day}.{month}.{year}"),
    }
}

/// Label in the middle of a sentence: lowercase, except in German, where nouns keep the capital.
pub fn inline(label: &str) -> String {
    if current() == Lang::De {
        label.to_string()
    } else {
        label.to_lowercase()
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

/// `--lang`, then `MOLOSK_LANG`, then `lang` in molosk.toml and, without any of them, English.
/// The system language is not looked at: the report and the banners of a project come out the
/// same on every machine. A requested language that Molosk does not know is an error.
pub fn resolve(s: &Sources) -> Result<Lang, Unknown> {
    let explicit = [("--lang", &s.flag), ("MOLOSK_LANG", &s.env), ("molosk.toml", &s.toml)];
    for (source, value) in explicit {
        if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
            return Lang::parse(v).ok_or_else(|| Unknown { value: v.trim().to_string(), source });
        }
    }
    Ok(Lang::En)
}

/// Like `resolve`, but ignores invalid requests (used to pick the language
/// in which to show the invalid-language error itself).
pub fn resolve_lenient(s: &Sources) -> Lang {
    [&s.flag, &s.env, &s.toml].into_iter().flatten().find_map(|v| Lang::parse(v)).unwrap_or(Lang::En)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn src(flag: Option<&str>, env: Option<&str>, toml: Option<&str>) -> Sources {
        let s = |v: Option<&str>| v.map(str::to_string);
        Sources { flag: s(flag), env: s(env), toml: s(toml) }
    }

    #[test]
    fn parses_language_tags() {
        let cases: [(Lang, &[&str]); 6] = [
            (Lang::PtBr, &["pt-BR", "pt_BR", "pt", "PT-br", "pt_BR.UTF-8", "pt-PT", " pt "]),
            (Lang::En, &["en", "en-US", "en_GB.utf8", "EN", "en_US.UTF-8@euro"]),
            (Lang::Es, &["es", "es-ES", "es_MX", "es-419", "es_ES.UTF-8"]),
            (Lang::De, &["de", "de-DE", "de_AT.UTF-8", "DE", "deu"]),
            (Lang::Fr, &["fr", "fr-FR", "fr_CA.UTF-8", "fra"]),
            (Lang::ZhCn, &["zh", "zh-CN", "zh_CN.UTF-8", "zh-Hans", "zh-Hans-CN", "zh-TW", "zho"]),
        ];
        for (lang, tags) in cases {
            for v in tags {
                assert_eq!(Lang::parse(v), Some(lang), "{v}");
            }
        }
        for v in ["", "C", "POSIX", "C.UTF-8", "it", "ja-JP", "english", "deutsch", "pt-", "e s", "xx"] {
            assert_eq!(Lang::parse(v), None, "{v}");
        }
        for lang in ALL {
            assert_eq!(Lang::parse(lang.code()), Some(lang));
        }
    }

    #[test]
    fn enum_order_matches_the_list() {
        for (i, lang) in ALL.iter().enumerate() {
            assert_eq!(*lang as usize, i);
        }
    }

    #[test]
    fn selection_order() {
        assert_eq!(resolve(&src(Some("en"), Some("es"), Some("pt"))), Ok(Lang::En));
        assert_eq!(resolve(&src(None, Some("es"), Some("en"))), Ok(Lang::Es));
        assert_eq!(resolve(&src(None, None, Some("de"))), Ok(Lang::De));
        assert_eq!(resolve(&src(None, None, None)), Ok(Lang::En));
        // an empty variable is the same as a missing one
        assert_eq!(resolve(&src(None, Some(""), Some("fr"))), Ok(Lang::Fr));
    }

    #[test]
    fn unknown_language_is_an_error() {
        assert_eq!(resolve(&src(Some("it"), Some("en"), None)), Err(Unknown { value: "it".into(), source: "--lang" }));
        assert_eq!(resolve(&src(None, Some("klingon"), Some("en"))), Err(Unknown { value: "klingon".into(), source: "MOLOSK_LANG" }));
        assert_eq!(resolve(&src(None, None, Some("ja"))), Err(Unknown { value: "ja".into(), source: "molosk.toml" }));
        // the error is shown in the best valid language left
        assert_eq!(resolve_lenient(&src(Some("it"), Some("es"), None)), Lang::Es);
        assert_eq!(resolve_lenient(&src(Some("it"), None, None)), Lang::En);
        assert_eq!(resolve_lenient(&src(Some("it"), None, Some("pt-BR"))), Lang::PtBr);
    }

    #[test]
    fn numbers_and_dates_in_each_language() {
        let shown = ALL.map(|lang| {
            set_for_test(lang);
            format!("{} {} {}", thousands(1_234_567), decimal(12.34), date("2026-12-27"))
        });
        assert_eq!(
            shown,
            [
                "1,234,567 12.3 2026-12-27",
                "1.234.567 12,3 27/12/2026",
                "1.234.567 12,3 27/12/2026",
                "1.234.567 12,3 27.12.2026",
                "1\u{a0}234\u{a0}567 12,3 27/12/2026",
                "1,234,567 12.3 2026-12-27",
            ]
        );
        assert_eq!(date("soon"), "soon");
        set_for_test(Lang::De);
        assert_eq!(inline("Sicherheit"), "Sicherheit");
        set_for_test(Lang::Fr);
        assert_eq!(inline("Sécurité"), "sécurité");
    }

    #[test]
    fn interpolation() {
        assert_eq!(interpolate("{a} e {b}; {a}", &[("a", &1), ("b", &"x")]), "1 e x; 1");
        assert_eq!(interpolate("sem parâmetros {x} { y", &[("a", &1)]), "sem parâmetros {x} { y");
        assert_eq!(interpolate("{a}", &[("a", &"{a}")]), "{a}");
        assert_eq!(fmt_in(Lang::En, "lang.invalid", &[("value", &"it"), ("source", &"--lang")]), "unknown language: \"it\" in --lang (use en, pt-BR, es, de, fr or zh-CN)");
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
        let base: BTreeSet<&str> = Lang::En.messages().iter().map(|(k, _)| *k).collect();
        assert!(base.len() > 150, "en catalog too small: {}", base.len());
        for lang in ALL {
            let keys: Vec<&str> = lang.messages().iter().map(|(k, _)| *k).collect();
            let unique: BTreeSet<&str> = keys.iter().copied().collect();
            assert_eq!(unique.len(), keys.len(), "{}: duplicate key", lang.code());
            let missing: Vec<&&str> = base.difference(&unique).collect();
            assert!(missing.is_empty(), "{}: missing keys {missing:?}", lang.code());
            let extra: Vec<&&str> = unique.difference(&base).collect();
            assert!(extra.is_empty(), "{}: keys that do not exist in en: {extra:?}", lang.code());
            for (key, text) in lang.messages() {
                assert!(!text.trim().is_empty(), "{}: {key} is empty", lang.code());
                assert_eq!(params(text), params(tr_in(Lang::En, key)), "{}: different parameters in {key}", lang.code());
            }
        }
    }

    /// Sentences left in English: a translation may share a word with it ("Total", "info"), but
    /// not a whole sentence.
    #[test]
    fn sentences_are_translated() {
        for lang in ALL.into_iter().filter(|l| *l != Lang::En) {
            for (key, text) in lang.messages() {
                let words = text.split_whitespace().filter(|w| w.chars().filter(|c| c.is_alphabetic()).count() > 2).count();
                assert!(words < 4 || tr_in(Lang::En, key) != *text, "{key} was left in English in {}", lang.code());
            }
        }
        assert_eq!(tr_in(Lang::En, "key.that.does.not.exist"), "");
    }

    /// A commented line of the template that is an example of a key: `# key = value`.
    fn rx_key(rest: &str) -> bool {
        let name = rest.split(' ').next().unwrap_or("");
        !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_') && rest[name.len()..].starts_with(" = ")
    }

    #[test]
    fn init_templates_are_valid_toml() {
        for lang in ALL {
            let cfg: crate::config::ProjectConfig = toml::from_str(tr_in(lang, "init.template")).unwrap_or_else(|e| panic!("{}: {e}", lang.code()));
            assert!(cfg.exclude.is_empty() && cfg.private.is_empty() && cfg.lang.is_none() && cfg.gate.fail_on.is_none());
            // nothing is set by the template: a project that runs `molosk init` is analyzed as one without the file
            assert!(cfg.ignore.is_empty() && cfg.rule.is_empty() && cfg.architecture.forbid.is_empty() && cfg.rules.disable.is_empty() && cfg.gate.max_findings.is_empty());
            let profile = crate::profile::Profile::build(&cfg, &crate::profile::Overrides::default()).unwrap_or_else(|e| panic!("{}: {e}", lang.code()));
            assert!(!profile.customized, "{}", lang.code());
            // and every section it shows is one the scanner reads, with the examples as they are written
            let live: String = tr_in(lang, "init.template").lines().map(|l| l.strip_prefix("# ").filter(|r| r.starts_with('[') || rx_key(r)).unwrap_or(l)).collect::<Vec<_>>().join("\n");
            let cfg: crate::config::ProjectConfig = toml::from_str(&live).unwrap_or_else(|e| panic!("{}, with the examples: {e}", lang.code()));
            assert_eq!((cfg.ignore.len(), cfg.rule.len(), cfg.architecture.forbid.len()), (1, 1, 1), "{}", lang.code());
            assert_eq!((cfg.flow.sources.len(), cfg.flow.sanitizers.len()), (2, 2), "{}", lang.code());
            crate::profile::Profile::build(&cfg, &crate::profile::Overrides::default()).unwrap_or_else(|e| panic!("{}, with the examples: {e}", lang.code()));
            assert!(tr_in(lang, "init.template").contains(&format!("# lang = \"{}\"", lang.code())));
        }
    }
}
