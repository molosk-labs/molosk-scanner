//! Shared HTTP client (OSV and the Molosk dashboard), with TLS via rustls.

use std::sync::Once;
use std::time::Duration;

use serde_json::Value;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::Agent;

use crate::i18n::t;

#[cfg(not(any(feature = "tls-rustcrypto", feature = "tls-ring")))]
compile_error!("enable a TLS provider: the `tls-rustcrypto` (default) or `tls-ring` feature");

fn ensure_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        #[cfg(feature = "tls-ring")]
        let provider = rustls::crypto::ring::default_provider();
        #[cfg(all(feature = "tls-rustcrypto", not(feature = "tls-ring")))]
        let provider = rustls_rustcrypto::provider();
        // if another provider is already installed in the process, it stays in effect
        let _ = provider.install_default();
    });
}

pub fn agent() -> Agent {
    ensure_provider();
    Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .user_agent(concat!("molosk-scanner/", env!("CARGO_PKG_VERSION")))
        // the status is handled here, so the error message can be read from the body
        .http_status_as_error(false)
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        .tls_config(TlsConfig::builder().provider(TlsProvider::Rustls).root_certs(RootCerts::WebPki).build())
        .build()
        .into()
}

fn finish(result: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value, String> {
    let mut resp = result.map_err(|e| t!("http.network", err = e))?;
    let status = resp.status().as_u16();
    if (300..400).contains(&status) {
        // only reached by the requests that carry a token, which never follow a redirect
        let to = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("?");
        let to: String = to.chars().filter(|c| !c.is_control()).take(200).collect();
        return Err(t!("http.redirect", status = status, to = to));
    }
    let body: Option<Value> = resp.body_mut().with_config().limit(64 * 1024 * 1024).read_json().ok();
    if (200..300).contains(&status) {
        return body.ok_or_else(|| t!("http.not_json").to_string());
    }
    let msg = body.as_ref().and_then(|v| v.get("error")).and_then(Value::as_str).unwrap_or("");
    Err(if msg.is_empty() { t!("http.status", status = status) } else { t!("http.status_msg", status = status, msg = msg) })
}

// A request that carries the token goes to the address it was meant for and nowhere
// else: a redirect is not followed (it comes back as an error naming the new address),
// so neither the token nor the body can be led to another host or down to http://.
// Requests without a token (OSV) follow redirects as usual; ureq never forwards an
// Authorization header across a redirect, which `redirect_auth_headers` makes explicit.

pub fn post_json(agent: &Agent, url: &str, token: Option<&str>, body: &Value) -> Result<Value, String> {
    let req = agent.post(url);
    finish(match token {
        Some(t) => req.header("Authorization", format!("Bearer {t}")).config().max_redirects(0).build().send_json(body),
        None => req.send_json(body),
    })
}

pub fn get_json(agent: &Agent, url: &str, token: Option<&str>) -> Result<Value, String> {
    let req = agent.get(url);
    finish(match token {
        Some(t) => req.header("Authorization", format!("Bearer {t}")).config().max_redirects(0).build().call(),
        None => req.call(),
    })
}
