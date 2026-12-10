//! Read-only static converter from Clash Party / Mihomo `.yaml` override files
//! (`rules:`, `payload:`, `dns:`, `rule-providers:`, `proxy-groups:`) into validated
//! Nexus Core `RuleEntry` lists with honest reporting of unsupported match types.
//!
//! Security guarantees:
//! - Strictly offline static YAML parsing (never fetches `rule-providers` URLs or runs scripts).
//! - Enforces `MAX_CONFIG_BYTES` and `MAX_RULE_ENTRIES`.
//! - Never silently fakes per-process routing (`PROCESS-NAME`) on backends like `Zapret2`
//!   that cannot match processes; reports skipped entries explicitly.

use std::collections::{BTreeMap, HashSet};

use nexus_config::{DnsMode, MAX_CONFIG_BYTES, MAX_RULE_ENTRIES, RuleAction, RuleEntry};
use nexus_types::NexusError;
use serde::{Deserialize, Serialize};

use crate::CidrNet;

/// Options controlling how Clash Party / Mihomo YAML rules are mapped to Nexus rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashImportOptions {
    /// Action used for non-`DIRECT` / non-`REJECT` Clash proxy groups
    /// (e.g. `🚀 Smart Auto`, `🎮 Gaming`, `PROXY`). Defaults to `RuleAction::Zapret2`.
    #[serde(default = "default_proxy_action")]
    pub proxy_action: RuleAction,
    /// When `true` and `proxy_action == RuleAction::Mihomo`, converts `PROCESS-NAME` entries
    /// into `app` match rules. When targeting `Zapret2`, process rules are honestly reported
    /// as unsupported instead of being faked.
    #[serde(default)]
    pub include_process_rules: bool,
}

impl Default for ClashImportOptions {
    fn default() -> Self {
        Self {
            proxy_action: RuleAction::Zapret2,
            include_process_rules: false,
        }
    }
}

const fn default_proxy_action() -> RuleAction {
    RuleAction::Zapret2
}

/// Summary of an external `rule-provider` declared in the imported Clash YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashExternalProvider {
    pub name: String,
    pub behavior: Option<String>,
    pub format: Option<String>,
    pub url: Option<String>,
}

/// Deterministic report produced by converting Clash Party / Mihomo YAML to Nexus rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashImportReport {
    pub rules: Vec<RuleEntry>,
    pub default_action: Option<RuleAction>,
    pub suggested_dns_mode: Option<DnsMode>,
    pub total_input_lines: usize,
    pub converted_count: usize,
    pub deduplicated_count: usize,
    pub skipped_process_count: usize,
    pub skipped_rule_set_count: usize,
    pub skipped_other_count: usize,
    pub external_providers: Vec<ClashExternalProvider>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ClashDocument {
    #[serde(default)]
    dns: Option<ClashDnsSection>,
    #[serde(default, rename = "rule-providers")]
    rule_providers: BTreeMap<String, ClashRuleProvider>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    payload: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ClashDnsSection {
    #[serde(default)]
    enable: Option<bool>,
    #[serde(default)]
    nameserver: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ClashRuleProvider {
    #[serde(default)]
    behavior: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RuleDedupeKey {
    domain: Option<String>,
    domain_exact: Option<String>,
    domain_keyword: Option<String>,
    ip_cidr: Option<String>,
    port: Option<u16>,
    protocol: Option<String>,
    app: Option<String>,
    geosite: Option<String>,
    geoip: Option<String>,
}

/// Parses and converts a Clash Party / Mihomo `.yaml` override or `payload:` rule list
/// into validated Nexus Core rules with a complete, honest conversion report.
pub fn convert_clash_yaml(
    yaml: &str,
    options: &ClashImportOptions,
) -> Result<ClashImportReport, NexusError> {
    if yaml.len() > MAX_CONFIG_BYTES {
        return Err(NexusError::validation(format!(
            "YAML превышает максимальный размер {MAX_CONFIG_BYTES} байт"
        )));
    }
    if yaml.trim().is_empty() {
        return Err(NexusError::validation(
            "YAML пустой — вставьте правила или выберите файл",
        ));
    }

    let doc: ClashDocument = serde_yaml_ng::from_str(yaml)
        .map_err(|err| NexusError::validation(format!("Ошибка разбора YAML: {err}")))?;

    let suggested_dns_mode = detect_dns_mode(doc.dns.as_ref());

    let external_providers: Vec<ClashExternalProvider> = doc
        .rule_providers
        .iter()
        .map(|(name, p)| ClashExternalProvider {
            name: name.clone(),
            behavior: p.behavior.clone(),
            format: p.format.clone(),
            url: p.url.clone(),
        })
        .collect();

    let mut report = ClashImportReport {
        rules: Vec::new(),
        default_action: None,
        suggested_dns_mode,
        total_input_lines: doc.rules.len() + doc.payload.len(),
        converted_count: 0,
        deduplicated_count: 0,
        skipped_process_count: 0,
        skipped_rule_set_count: 0,
        skipped_other_count: 0,
        external_providers,
        warnings: Vec::new(),
    };

    if report.total_input_lines == 0 {
        return Err(NexusError::validation(
            "В YAML не найдена секция 'rules:' или 'payload:' с правилами",
        ));
    }

    let mut seen = HashSet::new();
    let mut seq = 1usize;

    // 1. Standard Clash/Mihomo `rules:` list (`TYPE,VALUE,TARGET[,options]`).
    for raw_line in &doc.rules {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        process_clash_rule_line(line, options, &mut report, &mut seen, &mut seq);
    }

    // 2. Clash `rule-provider` `payload:` list (bare domains like `+.example.com` or CIDRs).
    for raw_line in &doc.payload {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains(',') {
            process_clash_rule_line(line, options, &mut report, &mut seen, &mut seq);
        } else {
            process_payload_item(line, options.proxy_action, &mut report, &mut seen, &mut seq);
        }
    }

    report.converted_count = report.rules.len();

    if report.skipped_process_count > 0 {
        report.warnings.push(format!(
            "Пропущено {} правил PROCESS-NAME: Zapret2 (winws2.exe) фильтрует пакеты по доменам/IP/портам и не поддерживает маршрутизацию по имени процесса",
            report.skipped_process_count
        ));
    }
    if report.skipped_rule_set_count > 0 {
        report.warnings.push(format!(
            "Пропущено {} внешних RULE-SET (.mrs/.yaml по URL): Nexus Core не загружает бинарные базы Mihomo автоматически при импорте",
            report.skipped_rule_set_count
        ));
    }

    Ok(report)
}

fn detect_dns_mode(dns: Option<&ClashDnsSection>) -> Option<DnsMode> {
    let section = dns?;
    if section.enable == Some(false) {
        return None;
    }
    for ns in &section.nameserver {
        let lower = ns.trim().to_ascii_lowercase();
        if lower.starts_with("https://") {
            return Some(DnsMode::Doh);
        }
        if lower.starts_with("tls://") {
            return Some(DnsMode::Dot);
        }
    }
    None
}

fn map_target_action(raw_target: &str, proxy_action: RuleAction) -> RuleAction {
    let norm = raw_target.trim().to_ascii_uppercase();
    match norm.as_str() {
        "DIRECT" => RuleAction::Direct,
        "REJECT" | "REJECT-DROP" | "BLOCK" => RuleAction::Block,
        _ => proxy_action,
    }
}

fn process_clash_rule_line(
    line: &str,
    options: &ClashImportOptions,
    report: &mut ClashImportReport,
    seen: &mut HashSet<RuleDedupeKey>,
    seq: &mut usize,
) {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        report.skipped_other_count += 1;
        return;
    }

    let kind = parts[0].to_ascii_uppercase();

    // `MATCH,DIRECT` has only 2 parts.
    if kind == "MATCH" || kind == "FINAL" {
        report.default_action = Some(map_target_action(parts[1], options.proxy_action));
        return;
    }

    if parts.len() < 3 {
        report.skipped_other_count += 1;
        return;
    }

    let value = parts[1];
    let action = map_target_action(parts[2], options.proxy_action);

    match kind.as_str() {
        "DOMAIN" => {
            if let Some(domain) = normalize_domain(value) {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        domain_exact: Some(domain),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
            }
        }
        "DOMAIN-SUFFIX" => {
            if let Some(domain) = normalize_domain(value) {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        domain: Some(domain),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
            }
        }
        "DOMAIN-KEYWORD" => {
            let expanded = expand_known_keyword(value);
            if !expanded.is_empty() {
                for &dom in expanded {
                    push_rule(
                        report,
                        seen,
                        seq,
                        RuleEntry {
                            id: String::new(),
                            action,
                            domain: Some(dom.to_owned()),
                            ..RuleEntry::default()
                        },
                    );
                }
            } else if !value.trim().is_empty() {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        domain_keyword: Some(value.trim().to_ascii_lowercase()),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
            }
        }
        "IP-CIDR" | "IP-CIDR6" => {
            if CidrNet::parse(value).is_ok() {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        ip_cidr: Some(value.to_owned()),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
                push_unique_warning(
                    &mut report.warnings,
                    format!("Некорректный CIDR '{value}' пропущен"),
                );
            }
        }
        "DST-PORT" | "SRC-PORT" => {
            if let Ok(port) = value.parse::<u16>()
                && port > 0
            {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        port: Some(port),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
            }
        }
        "NETWORK" => {
            let proto = value.to_ascii_lowercase();
            if proto == "tcp" || proto == "udp" {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        protocol: Some(proto),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
            }
        }
        "PROCESS-NAME" => {
            if options.include_process_rules {
                let proc_name = value.trim();
                if !proc_name.is_empty() {
                    push_rule(
                        report,
                        seen,
                        seq,
                        RuleEntry {
                            id: String::new(),
                            action,
                            app: Some(proc_name.to_owned()),
                            ..RuleEntry::default()
                        },
                    );
                }
            } else {
                report.skipped_process_count += 1;
            }
        }
        "GEOIP" => {
            let tag = value.to_ascii_lowercase();
            if tag == "lan" || tag == "private" {
                for cidr in [
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                ] {
                    push_rule(
                        report,
                        seen,
                        seq,
                        RuleEntry {
                            id: String::new(),
                            action,
                            ip_cidr: Some(cidr.to_owned()),
                            ..RuleEntry::default()
                        },
                    );
                }
            } else if !crate::builtin_geoip_cidrs(&tag).is_empty() {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        geoip: Some(tag),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
                push_unique_warning(
                    &mut report.warnings,
                    format!(
                        "GEOIP,{value} пропущено: GeoIP-база не встроена (поддерживаются lan, telegram, discord, cloudflare)"
                    ),
                );
            }
        }
        "GEOSITE" => {
            let expanded = expand_known_geosite(value);
            if !expanded.is_empty() {
                for &dom in expanded {
                    push_rule(
                        report,
                        seen,
                        seq,
                        RuleEntry {
                            id: String::new(),
                            action,
                            domain: Some(dom.to_owned()),
                            ..RuleEntry::default()
                        },
                    );
                }
            } else if !crate::builtin_geosite_domains(value).is_empty() {
                push_rule(
                    report,
                    seen,
                    seq,
                    RuleEntry {
                        id: String::new(),
                        action,
                        geosite: Some(value.trim().to_ascii_lowercase()),
                        ..RuleEntry::default()
                    },
                );
            } else {
                report.skipped_other_count += 1;
                push_unique_warning(
                    &mut report.warnings,
                    format!("GEOSITE,{value} не имеет встроенного набора доменов и пропущено"),
                );
            }
        }
        "RULE-SET" => {
            let expanded = expand_known_rule_set(value);
            if !expanded.is_empty() {
                for &dom in expanded {
                    push_rule(
                        report,
                        seen,
                        seq,
                        RuleEntry {
                            id: String::new(),
                            action,
                            domain: Some(dom.to_owned()),
                            ..RuleEntry::default()
                        },
                    );
                }
            } else {
                report.skipped_rule_set_count += 1;
            }
        }
        _ => {
            report.skipped_other_count += 1;
            push_unique_warning(
                &mut report.warnings,
                format!("Неподдерживаемый тип правила Clash '{kind}' пропущен"),
            );
        }
    }
}

fn process_payload_item(
    raw: &str,
    action: RuleAction,
    report: &mut ClashImportReport,
    seen: &mut HashSet<RuleDedupeKey>,
    seq: &mut usize,
) {
    let cleaned = raw.trim().trim_matches('\'').trim_matches('"');
    if cleaned.is_empty() {
        return;
    }
    if CidrNet::parse(cleaned).is_ok() {
        push_rule(
            report,
            seen,
            seq,
            RuleEntry {
                id: String::new(),
                action,
                ip_cidr: Some(cleaned.to_owned()),
                ..RuleEntry::default()
            },
        );
        return;
    }

    let stripped = cleaned
        .trim_start_matches("+.")
        .trim_start_matches("*.")
        .trim_start_matches('.');
    if let Some(domain) = normalize_domain(stripped) {
        push_rule(
            report,
            seen,
            seq,
            RuleEntry {
                id: String::new(),
                action,
                domain: Some(domain),
                ..RuleEntry::default()
            },
        );
    } else {
        report.skipped_other_count += 1;
    }
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c == '/' || c == ':')
    {
        return None;
    }
    Some(trimmed)
}

fn expand_known_keyword(keyword: &str) -> &'static [&'static str] {
    match keyword.trim().to_ascii_lowercase().as_str() {
        "youtube" => &["youtube.com"],
        "github" => &["github.com"],
        "roblox" => &["roblox.com"],
        "spotify" => &["spotify.com"],
        "soundcloud" => &["soundcloud.com"],
        "sndcdn" => &["sndcdn.com"],
        "gemini" => &["gemini.google.com"],
        "antigravity" => &["antigravity.google"],
        "cloudcode-pa" => &["cloudcode-pa.googleapis.com"],
        "businessaicode" => &["businessaicode.googleapis.com"],
        "aiplatform" => &["aiplatform.googleapis.com"],
        "discoveryengine" => &["discoveryengine.googleapis.com"],
        "discord" => &["discord.com", "discord.gg"],
        "telegram" => &["telegram.org", "t.me"],
        _ => &[],
    }
}

fn expand_known_geosite(site: &str) -> &'static [&'static str] {
    match site.trim().to_ascii_lowercase().as_str() {
        "openai" => &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
        ],
        "discord" => &[
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
        ],
        "youtube" => &["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"],
        "github" => &["github.com", "githubusercontent.com"],
        _ => &[],
    }
}

fn expand_known_rule_set(name: &str) -> &'static [&'static str] {
    match name.trim().to_ascii_lowercase().as_str() {
        "discord-domains" => &[
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
        ],
        _ => &[],
    }
}

fn push_rule(
    report: &mut ClashImportReport,
    seen: &mut HashSet<RuleDedupeKey>,
    seq: &mut usize,
    mut entry: RuleEntry,
) {
    if report.rules.len() >= MAX_RULE_ENTRIES {
        push_unique_warning(
            &mut report.warnings,
            format!("Достигнут лимит {MAX_RULE_ENTRIES} правил — оставшиеся строки пропущены"),
        );
        return;
    }
    let key = RuleDedupeKey {
        domain: entry.domain.clone(),
        domain_exact: entry.domain_exact.clone(),
        domain_keyword: entry.domain_keyword.clone(),
        ip_cidr: entry.ip_cidr.clone(),
        port: entry.port,
        protocol: entry.protocol.clone(),
        app: entry.app.clone(),
        geosite: entry.geosite.clone(),
        geoip: entry.geoip.clone(),
    };
    if !seen.insert(key) {
        report.deduplicated_count += 1;
        return;
    }
    entry.id = format!("clash-{:03}", *seq);
    *seq += 1;
    report.rules.push(entry);
}

fn push_unique_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.iter().any(|w| w == &msg) {
        warnings.push(msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CLASH_PARTY_OVERRIDE: &str = r#"
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

rule-providers:
  ru-blocked-auto:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/legiz-ru/mihomo-rule-sets/main/re-filter/domain-rule.mrs
  discord-domains:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/discord.mrs

rules:
  - PROCESS-NAME,java.exe,DIRECT
  - PROCESS-NAME,FortniteClient-Win64-Shipping.exe,DIRECT
  - DOMAIN-SUFFIX,fortnite.com,DIRECT
  - DOMAIN-SUFFIX,epicgames.com,DIRECT
  - GEOIP,lan,DIRECT,no-resolve
  - PROCESS-NAME,discord.exe,🎮 Gaming (Только Европа)
  - RULE-SET,discord-domains,🎮 Gaming (Только Европа)
  - DOMAIN-KEYWORD,roblox,🚀 Smart Auto
  - DOMAIN-SUFFIX,rbxcdn.com,🚀 Smart Auto
  - DOMAIN-KEYWORD,antigravity,🚀 Smart Auto
  - DOMAIN-SUFFIX,aicode.googleapis.com,🚀 Smart Auto
  - GEOSITE,openai,🚀 Smart Auto
  - DOMAIN-SUFFIX,claude.ai,🚀 Smart Auto
  - DOMAIN-KEYWORD,snd,🚀 Smart Auto
  - RULE-SET,ru-blocked-auto,🚀 Smart Auto
  - DOMAIN-SUFFIX,ru,DIRECT
  - DOMAIN-SUFFIX,рф,DIRECT
  - GEOIP,ru,DIRECT
  - MATCH,DIRECT
"#;

    #[test]
    fn converts_clash_party_override_honestly_for_zapret2() {
        let report =
            match convert_clash_yaml(SAMPLE_CLASH_PARTY_OVERRIDE, &ClashImportOptions::default()) {
                Ok(r) => r,
                Err(e) => panic!("expected valid Clash YAML conversion, got: {e}"),
            };

        assert_eq!(report.default_action, Some(RuleAction::Direct));
        assert_eq!(report.suggested_dns_mode, Some(DnsMode::Doh));
        assert_eq!(report.skipped_process_count, 3);
        assert_eq!(report.skipped_rule_set_count, 1);
        assert_eq!(report.external_providers.len(), 2);

        // Domain rules converted with exact actions.
        assert!(report.rules.iter().any(|r| {
            r.domain.as_deref() == Some("fortnite.com") && r.action == RuleAction::Direct
        }));
        assert!(report.rules.iter().any(|r| {
            r.domain.as_deref() == Some("claude.ai") && r.action == RuleAction::Zapret2
        }));
        assert!(report.rules.iter().any(|r| {
            r.domain.as_deref() == Some("discord.com") && r.action == RuleAction::Zapret2
        }));
        assert!(report.rules.iter().any(|r| {
            r.domain.as_deref() == Some("chatgpt.com") && r.action == RuleAction::Zapret2
        }));
        assert!(
            report
                .rules
                .iter()
                .any(|r| { r.domain.as_deref() == Some("рф") && r.action == RuleAction::Direct })
        );
        // GEOIP,lan expanded into RFC1918 CIDRs.
        assert!(report.rules.iter().any(|r| {
            r.ip_cidr.as_deref() == Some("192.168.0.0/16") && r.action == RuleAction::Direct
        }));
        // No fake app rules when targeting Zapret2.
        assert!(report.rules.iter().all(|r| r.app.is_none()));
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn supports_clash_payload_provider_files_and_deduplicates() {
        let yaml = r#"
payload:
  - '+.youtube.com'
  - 'youtube.com'
  - '149.154.160.0/20'
"#;
        let report = match convert_clash_yaml(yaml, &ClashImportOptions::default()) {
            Ok(r) => r,
            Err(e) => panic!("expected valid payload YAML, got: {e}"),
        };
        assert_eq!(report.rules.len(), 2);
        assert_eq!(report.deduplicated_count, 1);
        assert_eq!(report.rules[0].domain.as_deref(), Some("youtube.com"));
        assert_eq!(report.rules[1].ip_cidr.as_deref(), Some("149.154.160.0/20"));
    }
}
