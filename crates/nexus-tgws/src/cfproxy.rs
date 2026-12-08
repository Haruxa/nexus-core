//! Cloudflare WebSocket Proxy (`CF-прокси`) fallback for `nexus-tgws`.
//!
//! Protocol design references pinned `Flowseal/tg-ws-proxy` (`v1.12.0`, commit `3fc8b9ee`, MIT),
//! implemented in pure safe Rust (`unsafe_code = "forbid"`, `GPL-3.0-only`).
//!
//! Routes Telegram MTProto-over-WebSocket connections through `kws{dc}.{cf_domain}/apiws` over
//! TLS (443) with automatic plain HTTP WebSocket (80) fallback on TLS timeout (MTProto payload
//! remains encrypted end-to-end and inside AES-256-CTR obfuscated2).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::sync::RwLock;

use crate::service::TgWsLogSink;
use crate::ws::{RawWsClient, WsStream};

/// Pinned encoded default CF-proxy pool from `Flowseal/tg-ws-proxy v1.12.0` (`3fc8b9ee`).
const DEFAULT_CFPROXY_ENCODED: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

const DIRECT_DC_COOLDOWN: Duration = Duration::from_secs(60);
const CF_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(30);
const CF_CONNECT_TIMEOUTS: &[Duration] = &[
    Duration::from_secs(3),
    Duration::from_secs(3),
    Duration::from_secs(4),
    Duration::from_secs(5),
    Duration::from_secs(6),
];
const MAX_COOLDOWN_ENTRIES: usize = 256;

/// Decodes one pinned `.github/cfproxy-domains.txt` entry (Caesar `-alpha_count`, `.com` -> `.co.uk`).
#[must_use]
pub fn decode_cf_domain(encoded: &str) -> String {
    let trimmed = encoded.trim();
    let Some(stem) = trimmed.strip_suffix(".com") else {
        return trimmed.to_owned();
    };
    let shift = stem.bytes().filter(u8::is_ascii_alphabetic).count();
    let mut decoded = String::with_capacity(stem.len() + 6);
    for ch in stem.chars() {
        if ch.is_ascii_lowercase() {
            let offset = usize::from(ch as u8 - b'a');
            let rotated = (offset + 26 - (shift % 26)) % 26;
            decoded.push((b'a' + u8::try_from(rotated).unwrap_or(0)) as char);
        } else if ch.is_ascii_uppercase() {
            let offset = usize::from(ch as u8 - b'A');
            let rotated = (offset + 26 - (shift % 26)) % 26;
            decoded.push((b'A' + u8::try_from(rotated).unwrap_or(0)) as char);
        } else {
            decoded.push(ch);
        }
    }
    decoded.push_str(".co.uk");
    decoded
}

/// Returns the built-in validated default CF-proxy domain pool.
#[must_use]
pub fn default_cf_domains() -> Vec<String> {
    let raw: Vec<String> = DEFAULT_CFPROXY_ENCODED
        .iter()
        .map(|entry| decode_cf_domain(entry))
        .collect();
    normalize_domain_pool(&raw)
}

/// Validates a DNS hostname according to RFC 1035/1123 subset used for CF-proxy base domains.
#[must_use]
pub fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Cleans, lowercases, validates, and deduplicates a list of custom CF-proxy domains.
/// Splits entries on commas/semicolons/whitespace and strips optional `https://` or `http://` prefixes.
#[must_use]
pub fn normalize_domain_pool(inputs: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in inputs {
        for token in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let cleaned = strip_url_wrappers(token).to_ascii_lowercase();
            if cleaned.is_empty() || !is_valid_domain(&cleaned) {
                continue;
            }
            if seen.insert(cleaned.clone()) {
                out.push(cleaned);
            }
        }
    }
    out
}

/// Validates custom user-provided CF domains, returning the normalized list or the first invalid token.
pub fn validate_custom_domains(inputs: &[String]) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in inputs {
        for token in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cleaned = strip_url_wrappers(trimmed).to_ascii_lowercase();
            if !is_valid_domain(&cleaned) {
                return Err(format!("некорректный домен CF-прокси: '{trimmed}'"));
            }
            if seen.insert(cleaned.clone()) {
                out.push(cleaned);
            }
        }
    }
    Ok(out)
}

fn strip_url_wrappers(raw: &str) -> &str {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("wss://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .unwrap_or(trimmed);
    let host_only = no_scheme.split('/').next().unwrap_or(no_scheme);
    host_only.trim_end_matches('.')
}

/// Shared runtime state tracking direct-IP cooldowns, CF-proxy domain health, and TLS/HTTP preference.
#[derive(Debug)]
pub struct CfProxyState {
    default_pool: Vec<String>,
    direct_dc_cooldown: RwLock<HashMap<u16, Instant>>,
    cf_timeout_until: RwLock<HashMap<(String, bool), Instant>>,
    dc_preferred_domain: RwLock<HashMap<u16, String>>,
    tls_success: AtomicU64,
    plain_success: AtomicU64,
}

impl Default for CfProxyState {
    fn default() -> Self {
        Self {
            default_pool: default_cf_domains(),
            direct_dc_cooldown: RwLock::new(HashMap::new()),
            cf_timeout_until: RwLock::new(HashMap::new()),
            dc_preferred_domain: RwLock::new(HashMap::new()),
            tls_success: AtomicU64::new(0),
            plain_success: AtomicU64::new(0),
        }
    }
}

impl CfProxyState {
    /// Clears cooldowns and transport preference (called on proxy restart).
    pub async fn reset(&self) {
        self.direct_dc_cooldown.write().await.clear();
        self.cf_timeout_until.write().await.clear();
        self.dc_preferred_domain.write().await.clear();
        self.tls_success.store(0, Ordering::Relaxed);
        self.plain_success.store(0, Ordering::Relaxed);
    }

    /// Returns `true` if direct Telegram IP connections for `dc_id` recently timed out.
    pub async fn is_direct_in_cooldown(&self, dc_id: u16) -> bool {
        let now = Instant::now();
        let map = self.direct_dc_cooldown.read().await;
        map.get(&dc_id).is_some_and(|until| now < *until)
    }

    /// Marks `dc_id` direct Telegram IP as recently blackholed so subsequent sockets go straight to CF-proxy.
    pub async fn mark_direct_cooldown(&self, dc_id: u16) {
        let mut map = self.direct_dc_cooldown.write().await;
        map.insert(dc_id, Instant::now() + DIRECT_DC_COOLDOWN);
    }

    /// Returns `true` when TLS (443) has at least as many successes as plain HTTP (80).
    #[must_use]
    pub fn prefers_tls(&self) -> bool {
        self.tls_success.load(Ordering::Relaxed) >= self.plain_success.load(Ordering::Relaxed)
    }

    /// Connects to Telegram DC `dc_id` via Cloudflare Proxy (`kws{dc}.{domain}/apiws`),
    /// automatically alternating between WSS (443) and WS (80) on timeouts.
    pub async fn connect_cf(
        &self,
        dc_id: u16,
        user_domains: &[String],
        log_sink: Option<&TgWsLogSink>,
    ) -> Result<(WsStream, String, bool), String> {
        let eff_dc = if dc_id == 203 { 2 } else { dc_id };
        if !matches!(eff_dc, 1..=5) {
            return Err(format!("CF-прокси не поддерживает Telegram DC{dc_id}"));
        }

        let pool = if user_domains.is_empty() {
            self.default_pool.clone()
        } else {
            let norm = normalize_domain_pool(user_domains);
            if norm.is_empty() {
                self.default_pool.clone()
            } else {
                norm
            }
        };

        if pool.is_empty() {
            return Err("пул доменов CF-прокси пуст".to_owned());
        }

        let mut candidates = self.order_candidates(eff_dc, &pool).await;
        let retry_single = candidates.len() == 1;
        if retry_single {
            candidates.push(candidates[0].clone());
        }

        let tls_first = self.prefers_tls();
        let mut timeouts: usize = 0;
        let mut last_err = String::from("все узлы CF-прокси недоступны");

        for (index, base_domain) in candidates.iter().enumerate() {
            let mut use_tls = tls_first != (timeouts % 2 == 1);
            if retry_single && index == 1 && timeouts == 0 {
                use_tls = !tls_first;
            }

            if self.is_cf_in_cooldown(base_domain, use_tls).await {
                continue;
            }

            let host = format!("kws{eff_dc}.{base_domain}");
            let attempt_timeout = CF_CONNECT_TIMEOUTS
                .get(timeouts)
                .copied()
                .unwrap_or(Duration::from_secs(6));

            let res = if use_tls {
                RawWsClient::connect_tls_timeout(&host, &host, "/apiws", attempt_timeout)
                    .await
                    .map(|ws| WsStream::Tls(Box::new(ws)))
            } else {
                RawWsClient::connect_plain_timeout(&host, 80, &host, "/apiws", attempt_timeout)
                    .await
                    .map(WsStream::Plain)
            };

            match res {
                Ok(ws) => {
                    self.clear_cf_cooldown(base_domain, use_tls).await;
                    if use_tls {
                        self.tls_success.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.plain_success.fetch_add(1, Ordering::Relaxed);
                    }
                    self.set_preferred_domain(eff_dc, base_domain).await;
                    return Ok((ws, host, use_tls));
                }
                Err(err) if err.is_timeout => {
                    self.mark_cf_cooldown(base_domain, use_tls).await;
                    last_err = format!("{host} (tls={use_tls}): {err}");
                    if let Some(sink) = log_sink {
                        sink(
                            "WARN",
                            &format!(
                                "CF-прокси таймаут ({host}, tls={use_tls}); пауза {}с",
                                CF_TIMEOUT_COOLDOWN.as_secs()
                            ),
                        );
                    }
                    timeouts += 1;
                    if timeouts >= CF_CONNECT_TIMEOUTS.len() {
                        break;
                    }
                }
                Err(err) => {
                    last_err = format!("{host} (tls={use_tls}): {err}");
                    if retry_single {
                        break;
                    }
                }
            }
        }

        Err(last_err)
    }

    async fn order_candidates(&self, eff_dc: u16, pool: &[String]) -> Vec<String> {
        let preferred = self.dc_preferred_domain.read().await.get(&eff_dc).cloned();
        let mut rest: Vec<String> = pool
            .iter()
            .filter(|d| preferred.as_deref() != Some(d.as_str()))
            .cloned()
            .collect();
        shuffle_in_place(&mut rest);

        let mut ordered = Vec::with_capacity(pool.len());
        if let Some(pref) = preferred
            && pool.iter().any(|d| d == &pref)
        {
            ordered.push(pref);
        }
        ordered.extend(rest);
        ordered
    }

    async fn is_cf_in_cooldown(&self, base_domain: &str, use_tls: bool) -> bool {
        let now = Instant::now();
        let map = self.cf_timeout_until.read().await;
        map.get(&(base_domain.to_owned(), use_tls))
            .is_some_and(|until| now < *until)
    }

    async fn mark_cf_cooldown(&self, base_domain: &str, use_tls: bool) {
        let now = Instant::now();
        let mut map = self.cf_timeout_until.write().await;
        if map.len() >= MAX_COOLDOWN_ENTRIES {
            map.retain(|_, until| *until > now);
        }
        map.insert((base_domain.to_owned(), use_tls), now + CF_TIMEOUT_COOLDOWN);
    }

    async fn clear_cf_cooldown(&self, base_domain: &str, use_tls: bool) {
        self.cf_timeout_until
            .write()
            .await
            .remove(&(base_domain.to_owned(), use_tls));
    }

    async fn set_preferred_domain(&self, eff_dc: u16, base_domain: &str) {
        let mut map = self.dc_preferred_domain.write().await;
        if map.get(&eff_dc).map(String::as_str) != Some(base_domain) {
            map.insert(eff_dc, base_domain.to_owned());
        }
    }
}

/// Deterministic-free Fisher-Yates shuffle using `rand::RngCore` (avoids rand minor version drift).
fn shuffle_in_place<T>(slice: &mut [T]) {
    let len = slice.len();
    if len <= 1 {
        return;
    }
    let mut rng = rand::rng();
    for i in (1..len).rev() {
        let j = usize::try_from(rng.next_u64() % ((i as u64) + 1)).unwrap_or(0);
        slice.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_cf_domain_matches_flowseal_v1_12_0() {
        assert_eq!(decode_cf_domain("virkgj.com"), "pclead.co.uk");
        assert_eq!(decode_cf_domain("vmmzovy.com"), "offshor.co.uk");
        assert_eq!(decode_cf_domain("example.org"), "example.org");
    }

    #[test]
    fn default_cf_domains_pool_has_20_valid_unique_domains() {
        let pool = default_cf_domains();
        assert_eq!(pool.len(), 20);
        assert!(pool.iter().all(|d| is_valid_domain(d)));
        assert!(pool.iter().all(|d| d.ends_with(".co.uk")));
    }

    #[test]
    fn custom_domain_validation_strips_schemes_and_rejects_bad_input() {
        let good = validate_custom_domains(&[
            "https://My-CF.Example.COM/apiws, second.co.uk".to_owned(),
            "my-cf.example.com".to_owned(),
        ]);
        assert_eq!(
            good,
            Ok(vec![
                "my-cf.example.com".to_owned(),
                "second.co.uk".to_owned()
            ])
        );

        assert!(validate_custom_domains(&["localhost".to_owned()]).is_err());
        assert!(validate_custom_domains(&["-bad.example.com".to_owned()]).is_err());
        assert!(validate_custom_domains(&["bad host!name.com".to_owned()]).is_err());
    }

    #[tokio::test]
    async fn direct_and_cf_cooldowns_and_sticky_preference_work() {
        let state = CfProxyState::default();
        assert!(!state.is_direct_in_cooldown(2).await);
        state.mark_direct_cooldown(2).await;
        assert!(state.is_direct_in_cooldown(2).await);

        assert!(state.prefers_tls());
        state.plain_success.fetch_add(1, Ordering::Relaxed);
        assert!(!state.prefers_tls());
        state.tls_success.fetch_add(1, Ordering::Relaxed);
        assert!(state.prefers_tls());

        state.set_preferred_domain(2, "offshor.co.uk").await;
        let ordered = state
            .order_candidates(2, &["pclead.co.uk".to_owned(), "offshor.co.uk".to_owned()])
            .await;
        assert_eq!(ordered.first().map(String::as_str), Some("offshor.co.uk"));

        state.reset().await;
        assert!(!state.is_direct_in_cooldown(2).await);
        assert!(state.prefers_tls());
    }
}
