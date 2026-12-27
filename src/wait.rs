//! Waits for the platform to finish the analysis of an upload.
//!
//! The local scan ends on this machine, but the reputation of the libraries is worked out by the
//! Molosk platform after the upload. By default `molosk scan --upload` only ends when that is done;
//! `--no-wait` leaves right after the delivery. The scanner asks `GET /api/v1/scans/{id}`, which
//! answers with the situation and totals only: no library name comes back.

use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::http;
use crate::i18n::t;
use crate::util::display_width;

/// How long to wait when `--wait-timeout` is not given.
pub const DEFAULT_LIMIT: Duration = Duration::from_secs(30 * 60);
/// How long the dashboard may stay unreachable before the scanner gives up.
const MAX_SILENCE: Duration = Duration::from_secs(120);
/// Outside a terminal (CI logs), at most one progress line per interval.
const LOG_EVERY: Duration = Duration::from_secs(20);

pub enum Outcome {
    /// The analysis ended: the summary line, ready to print.
    Done(String),
    /// The dashboard is older than this feature and does not report the progress.
    Unsupported,
}

/// `90s`, `45m`, `2h`; a plain number is minutes. From 1 second to 24 hours.
pub fn parse_duration(value: &str) -> Result<Duration, String> {
    let bad = || t!("wait.err.duration", value = value);
    let v = value.trim().to_ascii_lowercase();
    let (number, unit) = match v.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((at, _)) => v.split_at(at),
        None => (v.as_str(), "m"),
    };
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(bad()),
    };
    let secs = number.parse::<u64>().ok().and_then(|n| n.checked_mul(factor)).ok_or_else(bad)?;
    if !(1..=24 * 3600).contains(&secs) {
        return Err(bad());
    }
    Ok(Duration::from_secs(secs))
}

/// `42 s`, `3 min 05 s`, `1 h 20 min`: the same symbols in every language.
pub fn show_duration(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s / 60 % 60, s % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, 0) => format!("{m} min"),
        (0, m, s) => format!("{m} min {s:02} s"),
        (h, 0, _) => format!("{h} h"),
        (h, m, _) => format!("{h} h {m:02} min"),
    }
}

/// Time between two questions: quick at first, for small projects, then every 5 seconds.
fn pause(asked: u32) -> Duration {
    Duration::from_millis(match asked {
        0..=2 => 1000,
        3..=6 => 2000,
        7..=12 => 3000,
        _ => 5000,
    })
}

/// The identifier goes into the address of the request: only what the dashboard really uses.
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn number(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().filter(|n| n.is_finite() && *n >= 0.0).map(|n| n.round() as u64))
}

/// The progress line for a `queued` or `running` answer.
fn progress_text(answer: &Value) -> String {
    let mut text = if answer["status"].as_str() == Some("queued") {
        match number(&answer["position"]) {
            Some(n) => t!("wait.queued", position = n),
            None => t!("wait.queued_plain").to_string(),
        }
    } else {
        let p = &answer["progress"];
        let pct = number(&p["pct"]).unwrap_or(0).min(100);
        match (number(&p["current"]), number(&p["total"])) {
            (Some(current), Some(total)) if total > 0 => t!("wait.running_count", pct = pct, current = current.min(total), total = total),
            _ => t!("wait.running", pct = pct),
        }
    };
    if answer["stalled"].as_bool() == Some(true) {
        text = format!("{text} · {}", t!("wait.stalled"));
    }
    text
}

/// The line shown when the analysis ends.
fn summary(answer: &Value, took: Duration) -> String {
    let mut parts = vec![t!("wait.done", time = show_duration(took))];
    let r = &answer["result"];
    if let Some(reputation) = number(&r["reputation"]) {
        // the risk levels are fixed values of the platform contract
        let risk = match r["risk"].as_str() {
            Some("confiavel") => t!("wait.risk.trusted"),
            Some("atencao") => t!("wait.risk.attention"),
            Some("risco") => t!("wait.risk.risk"),
            _ => "",
        };
        let reputation = t!("wait.reputation", value = reputation.min(100));
        parts.push(if risk.is_empty() { reputation } else { format!("{reputation} ({risk})") });
    }
    if let (Some(public), Some(private)) = (number(&r["publicCount"]), number(&r["privateCount"])) {
        parts.push(t!("wait.libraries", public = public, private = private));
    }
    if let Some(n) = number(&r["withOpenVulns"]) {
        parts.push(t!("wait.vulnerable", n = n));
    }
    parts.join(" · ")
}

/// Progress on stderr: one line rewritten in place on a terminal, spaced lines in a log.
struct Reporter {
    terminal: bool,
    shown: String,
    at: Option<Instant>,
}

impl Reporter {
    fn new() -> Reporter {
        Reporter { terminal: std::io::stderr().is_terminal(), shown: String::new(), at: None }
    }

    fn show(&mut self, text: &str) {
        if text == self.shown {
            return;
        }
        if self.terminal {
            // spaces erase what is left of a longer line: older Windows consoles do not know the ANSI codes
            let pad = display_width(&self.shown).saturating_sub(display_width(text));
            eprint!("\rmolosk: {text}{}", " ".repeat(pad));
            let _ = std::io::stderr().flush();
        } else {
            if self.at.is_some_and(|t| t.elapsed() < LOG_EVERY) {
                return;
            }
            eprintln!("molosk: {text}");
        }
        self.shown = text.to_string();
        self.at = Some(Instant::now());
    }

    /// Clears the line rewritten in place, so the next message starts on a clean one.
    fn finish(&mut self) {
        if self.terminal && !self.shown.is_empty() {
            eprint!("\r{}\r", " ".repeat("molosk: ".len() + display_width(&self.shown)));
            let _ = std::io::stderr().flush();
            self.shown.clear();
        }
    }
}

/// Waits until the platform finishes the analysis of the upload `id`, for at most `limit`.
pub fn for_analysis(server: &str, token: &str, id: &str, limit: Duration) -> Result<Outcome, String> {
    if !valid_id(id) {
        return Ok(Outcome::Unsupported);
    }
    eprintln!("molosk: {}", t!("wait.start", limit = show_duration(limit)));
    let mut reporter = Reporter::new();
    let result = poll(server, token, id, limit, &mut reporter);
    reporter.finish();
    result
}

fn poll(server: &str, token: &str, id: &str, limit: Duration, reporter: &mut Reporter) -> Result<Outcome, String> {
    let (agent, url) = (http::agent(), format!("{server}/api/v1/scans/{id}"));
    let started = Instant::now();
    let (mut asked, mut answered) = (0u32, false);
    let mut silent_since: Option<Instant> = None;
    loop {
        match http::try_get_json(&agent, &url, Some(token)) {
            Ok(answer) => {
                (answered, silent_since) = (true, None);
                match answer["status"].as_str() {
                    Some("done") => return Ok(Outcome::Done(summary(&answer, started.elapsed()))),
                    Some("failed") => return Err(t!("wait.failed").into()),
                    Some("canceled") => return Err(t!("wait.canceled").into()),
                    Some("queued" | "running") => reporter.show(&progress_text(&answer)),
                    // an answer this version does not understand: nothing to wait for
                    _ => return Ok(Outcome::Unsupported),
                }
            }
            // a dashboard without this address answers 404 from the first question on
            Err(f) if f.status == Some(404) && !answered => return Ok(Outcome::Unsupported),
            Err(f) if f.status == Some(404) => return Err(t!("wait.gone").into()),
            Err(f) if f.is_temporary() => {
                let since = *silent_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= MAX_SILENCE || started.elapsed() >= limit {
                    return Err(t!("wait.lost", err = f.message));
                }
            }
            Err(f) => return Err(t!("wait.lost", err = f.message)),
        }
        let left = limit.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(t!("wait.timeout", limit = show_duration(limit)));
        }
        std::thread::sleep(pause(asked).min(left));
        asked += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{set_for_test, Lang};
    use serde_json::json;

    #[test]
    fn durations() {
        for (text, secs) in [("90s", 90), ("45m", 2700), ("2h", 7200), ("5", 300), (" 10M ", 600), ("24h", 86400), ("1s", 1)] {
            assert_eq!(parse_duration(text), Ok(Duration::from_secs(secs)), "{text}");
        }
        for text in ["", "0", "0s", "-5", "1.5h", "m", "10 m", "25h", "1d", "99999999999999999999h", "18446744073709551615h", "5mm"] {
            assert!(parse_duration(text).is_err(), "{text}");
        }
        for (secs, text) in [(0, "0 s"), (42, "42 s"), (60, "1 min"), (185, "3 min 05 s"), (3600, "1 h"), (4800, "1 h 20 min")] {
            assert_eq!(show_duration(Duration::from_secs(secs)), text);
        }
        assert_eq!(show_duration(DEFAULT_LIMIT), "30 min");
    }

    #[test]
    fn only_plain_identifiers_go_into_the_address() {
        assert!(valid_id("66f0c0ffee0000000000abcd"));
        for id in ["", "a/b", "../whoami", "a?b", "a b", "a%2f", &"a".repeat(65)] {
            assert!(!valid_id(id), "{id}");
        }
    }

    #[test]
    fn progress_and_summary_lines() {
        set_for_test(Lang::En);
        assert_eq!(progress_text(&json!({ "status": "queued", "position": 3 })), "in the queue, position 3");
        assert_eq!(progress_text(&json!({ "status": "queued", "position": null })), "in the queue");
        assert_eq!(progress_text(&json!({ "status": "running", "progress": { "pct": 42.4, "current": 7, "total": 20 } })), "analyzing the libraries: 42% (7 of 20)");
        assert_eq!(progress_text(&json!({ "status": "running", "progress": null })), "analyzing the libraries: 0%");
        assert!(progress_text(&json!({ "status": "queued", "position": 1, "stalled": true })).ends_with("the analysis engine is not answering"));

        let done = json!({ "result": { "reputation": 87, "risk": "atencao", "publicCount": 12, "privateCount": 3, "withOpenVulns": 2 } });
        assert_eq!(summary(&done, Duration::from_secs(42)), "platform analysis finished in 42 s · reputation 87/100 (needs attention) · libraries: 12 public, 3 private · 2 with open vulnerabilities");
        assert_eq!(summary(&json!({ "result": null }), Duration::from_secs(1)), "platform analysis finished in 1 s");
        assert!(summary(&json!({ "result": { "reputation": 5, "risk": "<x>" } }), Duration::from_secs(1)).ends_with("reputation 5/100"));
    }

    #[test]
    fn questions_get_further_apart() {
        assert_eq!(pause(0), Duration::from_secs(1));
        assert_eq!(pause(500), Duration::from_secs(5));
        assert!((0..60).all(|n| pause(n) <= pause(n + 1)));
    }
}
