//! Unified DNS abstraction with bounded TTL/negative cache, IPv4/IPv6 policy,
//! bounded timeouts, and privacy invariants (`F07-01`).
//!
//! Privacy & safety invariants:
//! - Never modifies OS DNS settings unless explicitly authorized (`modify_os_settings`).
//! - Bounded cache size (LRU-style eviction) and zero persistent DNS query history.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nexus_types::NexusError;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

/// IP family preference when returning resolved addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpPreference {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

/// Configuration for `CachedDnsResolver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolverConfig {
    pub max_cache_entries: usize,
    pub negative_cache_ttl: Duration,
    pub query_timeout: Duration,
    pub ip_preference: IpPreference,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self {
            max_cache_entries: 1024,
            negative_cache_ttl: Duration::from_secs(30),
            query_timeout: Duration::from_secs(3),
            ip_preference: IpPreference::PreferIpv4,
        }
    }
}

/// Upstream DNS lookup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamLookup {
    Records { ips: Vec<IpAddr>, ttl: Duration },
    NxDomain,
}

/// Transport-agnostic upstream resolver trait (System, Plain UDP/TCP, DoH, DoT).
#[async_trait]
pub trait DnsUpstream: Send + Sync {
    async fn resolve(&self, domain: &str) -> Result<UpstreamLookup, NexusError>;
}

#[derive(Debug, Clone)]
enum CachedEntry {
    Positive {
        ips: Vec<IpAddr>,
        expires_at: Instant,
    },
    Negative {
        expires_at: Instant,
    },
}

impl CachedEntry {
    fn is_expired(&self, now: Instant) -> bool {
        match self {
            Self::Positive { expires_at, .. } | Self::Negative { expires_at } => now >= *expires_at,
        }
    }
}

/// Bounded, timeout-enforced caching DNS resolver.
pub struct CachedDnsResolver {
    cfg: DnsResolverConfig,
    upstream: Arc<dyn DnsUpstream>,
    cache: Mutex<HashMap<String, CachedEntry>>,
}

impl std::fmt::Debug for CachedDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedDnsResolver")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl CachedDnsResolver {
    #[must_use]
    pub fn new(cfg: DnsResolverConfig, upstream: Arc<dyn DnsUpstream>) -> Self {
        Self {
            cfg,
            upstream,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves `domain` respecting cache TTL, negative cache, IPv4/IPv6 policy, and timeout.
    pub async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>, NexusError> {
        let key = normalize_domain(domain)?;
        let now = Instant::now();

        {
            let mut guard = self.cache.lock().await;
            if let Some(entry) = guard.get(&key) {
                if !entry.is_expired(now) {
                    return match entry {
                        CachedEntry::Positive { ips, .. } => {
                            Ok(apply_ip_preference(ips, self.cfg.ip_preference))
                        }
                        CachedEntry::Negative { .. } => Err(NexusError::BackendUnavailable(
                            "DNS NXDOMAIN (cached)".to_string(),
                        )),
                    };
                }
                guard.remove(&key);
            }
        }

        let upstream_res =
            tokio::time::timeout(self.cfg.query_timeout, self.upstream.resolve(&key))
                .await
                .map_err(|_| {
                    NexusError::Timeout(format!(
                        "DNS lookup timed out after {:?}",
                        self.cfg.query_timeout
                    ))
                })??;

        let now_after = Instant::now();
        let mut guard = self.cache.lock().await;
        if guard.len() >= self.cfg.max_cache_entries.max(1) {
            guard.retain(|_, v| !v.is_expired(now_after));
            if guard.len() >= self.cfg.max_cache_entries.max(1)
                && let Some(evict_key) = guard.keys().next().cloned()
            {
                guard.remove(&evict_key);
            }
        }

        match upstream_res {
            UpstreamLookup::Records { ips, ttl } => {
                if !ttl.is_zero() {
                    guard.insert(
                        key,
                        CachedEntry::Positive {
                            ips: ips.clone(),
                            expires_at: now_after + ttl,
                        },
                    );
                }
                Ok(apply_ip_preference(&ips, self.cfg.ip_preference))
            }
            UpstreamLookup::NxDomain => {
                if !self.cfg.negative_cache_ttl.is_zero() {
                    guard.insert(
                        key,
                        CachedEntry::Negative {
                            expires_at: now_after + self.cfg.negative_cache_ttl,
                        },
                    );
                }
                Err(NexusError::BackendUnavailable("DNS NXDOMAIN".to_string()))
            }
        }
    }

    /// Clears all in-memory cached entries (privacy reset / network change).
    pub async fn clear_cache(&self) {
        self.cache.lock().await.clear();
    }

    pub async fn cache_len(&self) -> usize {
        self.cache.lock().await.len()
    }
}

fn normalize_domain(raw: &str) -> Result<String, NexusError> {
    let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 253 || norm.contains(char::is_whitespace) {
        return Err(NexusError::validation("invalid DNS query domain"));
    }
    Ok(norm)
}

fn apply_ip_preference(ips: &[IpAddr], pref: IpPreference) -> Vec<IpAddr> {
    let mut v4: Vec<IpAddr> = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
    let mut v6: Vec<IpAddr> = ips.iter().copied().filter(IpAddr::is_ipv6).collect();
    match pref {
        IpPreference::Ipv4Only => v4,
        IpPreference::Ipv6Only => v6,
        IpPreference::PreferIpv4 => {
            v4.extend(v6);
            v4
        }
        IpPreference::PreferIpv6 => {
            v6.extend(v4);
            v6
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nexus_types::ErrorCode;

    use super::*;

    struct MockUpstream {
        calls: AtomicUsize,
        delay: Duration,
        mode: MockMode,
    }

    enum MockMode {
        DualStack { ttl: Duration },
        NxDomain,
    }

    #[async_trait]
    impl DnsUpstream for MockUpstream {
        async fn resolve(&self, _domain: &str) -> Result<UpstreamLookup, NexusError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            match self.mode {
                MockMode::DualStack { ttl } => Ok(UpstreamLookup::Records {
                    ips: vec![
                        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                        IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ],
                    ttl,
                }),
                MockMode::NxDomain => Ok(UpstreamLookup::NxDomain),
            }
        }
    }

    #[tokio::test]
    async fn caches_with_ttl_filters_ipv6_and_supports_negative_cache() {
        let up = Arc::new(MockUpstream {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            mode: MockMode::DualStack {
                ttl: Duration::from_millis(60),
            },
        });
        let resolver = CachedDnsResolver::new(
            DnsResolverConfig {
                ip_preference: IpPreference::Ipv6Only,
                ..DnsResolverConfig::default()
            },
            Arc::clone(&up) as Arc<dyn DnsUpstream>,
        );

        let r1 = match resolver.resolve("Example.COM.").await {
            Ok(v) => v,
            Err(e) => panic!("resolve 1 failed: {e}"),
        };
        assert_eq!(r1, vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        let _ = resolver.resolve("example.com").await;
        assert_eq!(up.calls.load(Ordering::SeqCst), 1);

        // Wait past TTL -> must re-query upstream.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(resolver.resolve("example.com").await.is_ok());
        assert_eq!(up.calls.load(Ordering::SeqCst), 2);

        // Negative cache avoids repeated upstream hits for NXDOMAIN.
        let nx_up = Arc::new(MockUpstream {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            mode: MockMode::NxDomain,
        });
        let nx_res = CachedDnsResolver::new(
            DnsResolverConfig::default(),
            Arc::clone(&nx_up) as Arc<dyn DnsUpstream>,
        );
        assert!(nx_res.resolve("missing.invalid").await.is_err());
        assert!(nx_res.resolve("missing.invalid").await.is_err());
        assert_eq!(nx_up.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn enforces_bounded_timeout_and_cache_limit() {
        let slow_up = Arc::new(MockUpstream {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(150),
            mode: MockMode::DualStack {
                ttl: Duration::from_secs(60),
            },
        });
        let resolver = CachedDnsResolver::new(
            DnsResolverConfig {
                query_timeout: Duration::from_millis(25),
                ..DnsResolverConfig::default()
            },
            slow_up,
        );
        let err = resolver.resolve("slow.example").await;
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), ErrorCode::Timeout);
        }

        // Bounded cache eviction check.
        let fast_up = Arc::new(MockUpstream {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
            mode: MockMode::DualStack {
                ttl: Duration::from_secs(60),
            },
        });
        let bounded = CachedDnsResolver::new(
            DnsResolverConfig {
                max_cache_entries: 2,
                ..DnsResolverConfig::default()
            },
            fast_up,
        );
        assert!(bounded.resolve("a.example").await.is_ok());
        assert!(bounded.resolve("b.example").await.is_ok());
        assert!(bounded.resolve("c.example").await.is_ok());
        assert!(bounded.cache_len().await <= 2);
    }
}
