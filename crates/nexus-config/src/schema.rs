use nexus_types::{CURRENT_SCHEMA_VERSION, CoreMode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NexusConfig {
    pub schema_version: u32,
    #[serde(default = "default_mode")]
    pub mode: CoreMode,
    #[serde(default)]
    pub startup: StartupConfig,
    #[serde(default)]
    pub backends: BackendsConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub adaptive: AdaptiveConfig,
    #[serde(default)]
    pub memory: MemoryConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub radar: RadarConfig,
    #[serde(default)]
    pub plugins: PluginsConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
}

impl Default for NexusConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            mode: default_mode(),
            startup: StartupConfig::default(),
            backends: BackendsConfig::default(),
            rules: RulesConfig::default(),
            adaptive: AdaptiveConfig::default(),
            memory: MemoryConfig::default(),
            dns: DnsConfig::default(),
            radar: RadarConfig::default(),
            plugins: PluginsConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

const fn default_mode() -> CoreMode {
    CoreMode::Classic
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupConfig {
    #[serde(default)]
    pub auto_start: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendsConfig {
    #[serde(default)]
    pub nexus_engine: BackendEntryConfig,
    #[serde(default)]
    pub zapret2: BackendEntryConfig,
    #[serde(default)]
    pub mihomo: BackendEntryConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEntryConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Required 64-char lowercase hex SHA256 manifest digest when `enabled` is `true`.
    #[serde(default)]
    pub verified_manifest: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Direct,
    Zapret2,
    Mihomo,
    Block,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    #[serde(default)]
    pub default: RuleAction,
    #[serde(default)]
    pub entries: Vec<RuleEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEntry {
    pub id: String,
    pub action: RuleAction,
    /// `DOMAIN-SUFFIX`: matches domain and all subdomains (e.g. `youtube.com`).
    #[serde(default)]
    pub domain: Option<String>,
    /// `DOMAIN`: exact hostname match only (e.g. `discord.com`).
    #[serde(default)]
    pub domain_exact: Option<String>,
    /// `DOMAIN-KEYWORD`: case-insensitive substring match on SNI / HTTP Host.
    #[serde(default)]
    pub domain_keyword: Option<String>,
    /// `IP-CIDR`: IPv4/IPv6 CIDR subnet match.
    #[serde(default)]
    pub ip_cidr: Option<String>,
    /// `DST-PORT`: destination TCP/UDP port.
    #[serde(default)]
    pub port: Option<u16>,
    /// `NETWORK`: transport protocol (`tcp` or `udp`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// `PROCESS-NAME`: Windows executable basename (e.g. `RobloxPlayerBeta.exe`).
    #[serde(default)]
    pub app: Option<String>,
    /// `GEOSITE`: built-in offline curated domain group (`youtube`, `discord`, `roblox`, ...).
    #[serde(default)]
    pub geosite: Option<String>,
    /// `GEOIP`: built-in offline curated CIDR group (`lan`, `telegram`, `discord`, `cloudflare`).
    #[serde(default)]
    pub geoip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub manual_override: bool,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            manual_override: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    #[serde(default = "default_true")]
    pub local_only: bool,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self { local_only: true }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    #[default]
    System,
    Plain,
    Doh,
    Dot,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default)]
    pub mode: DnsMode,
    #[serde(default)]
    pub modify_os_settings: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadarConfig {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    #[serde(default)]
    pub allow_untrusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default)]
    pub payloads: bool,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            payloads: false,
            redact_secrets: true,
        }
    }
}
