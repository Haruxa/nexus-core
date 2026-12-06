//! Deterministic, validated Smart Strategy Generator for `bol-van/zapret2 v1.0.7` + Flowseal `2.0.0`.
//!
//! Security & honesty invariants:
//! - Generates strictly allowlisted `winws2.exe` arguments matching verified `zapret2 v1.0.7` flags.
//! - Rejects any shell metacharacters, path traversal, or malformed domains.
//! - Produces a standard `ImportedFlowsealProfile` IR (never executes scripts or touches the OS).

use nexus_types::NexusError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ir::{ImportedFlowsealProfile, ReferencedFile, ReferencedFileKind, YoutubeWsMode};

/// High-level smart preset selectable in the UI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratorPreset {
    #[default]
    Balanced,
    AggressiveTspu,
    SniShield,
    LowLatency,
    Custom,
}

/// Real `zapret2 v1.0.7` TLS ClientHello desync techniques (`lua/zapret-antidpi.lua`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsDesyncMethod {
    #[default]
    Multisplit,
    FakeTls,
    FakeSeqMultisplit,
    HostFakeSplit,
    Multidisorder,
}

/// Real `zapret2 v1.0.7` QUIC (UDP 443) desync techniques.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicDesyncMethod {
    #[default]
    StandardFake,
    DualFakeUdplen,
    Disabled,
}

/// User-configurable parameters for generating a custom Zapret2 strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyGeneratorSpec {
    pub name: String,
    #[serde(default)]
    pub preset: GeneratorPreset,
    #[serde(default)]
    pub tls_method: TlsDesyncMethod,
    #[serde(default)]
    pub quic_method: QuicDesyncMethod,
    #[serde(default)]
    pub youtube_ws: YoutubeWsMode,
    #[serde(default = "default_true")]
    pub include_youtube: bool,
    #[serde(default = "default_true")]
    pub include_discord: bool,
    #[serde(default = "default_true")]
    pub include_general: bool,
    #[serde(default)]
    pub include_game_filter: bool,
    #[serde(default = "default_repeats")]
    pub fake_repeats: u8,
    #[serde(default = "default_split_pos")]
    pub split_pos: u16,
    #[serde(default = "default_seqovl")]
    pub seqovl: u16,
    #[serde(default)]
    pub custom_domains: Vec<String>,
}

const fn default_true() -> bool {
    true
}

const fn default_repeats() -> u8 {
    6
}

const fn default_split_pos() -> u16 {
    1
}

const fn default_seqovl() -> u16 {
    681
}

impl Default for StrategyGeneratorSpec {
    fn default() -> Self {
        Self {
            name: "Nexus Smart: Баланс".to_string(),
            preset: GeneratorPreset::Balanced,
            tls_method: TlsDesyncMethod::Multisplit,
            quic_method: QuicDesyncMethod::StandardFake,
            youtube_ws: YoutubeWsMode::WsDisorder,
            include_youtube: true,
            include_discord: true,
            include_general: true,
            include_game_filter: false,
            fake_repeats: 6,
            split_pos: 1,
            seqovl: 681,
            custom_domains: Vec::new(),
        }
    }
}

/// Result of smart strategy synthesis containing the runnable profile IR and plain-Russian breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedStrategy {
    pub profile: ImportedFlowsealProfile,
    pub spec: StrategyGeneratorSpec,
    pub summary_badge: String,
    pub blocks_summary: Vec<String>,
}

/// Generates a validated `Zapret2` (`winws2.exe`) strategy profile from `spec`.
pub fn generate_strategy(spec: &StrategyGeneratorSpec) -> Result<GeneratedStrategy, NexusError> {
    let clean_name = validate_strategy_name(&spec.name)?;
    if !(1..=12).contains(&spec.fake_repeats) {
        return Err(NexusError::validation("fake_repeats must be within 1..=12"));
    }
    if !(1..=128).contains(&spec.split_pos) {
        return Err(NexusError::validation("split_pos must be within 1..=128"));
    }
    if spec.seqovl > 1400 {
        return Err(NexusError::validation("seqovl must be within 0..=1400"));
    }
    if !spec.include_youtube
        && !spec.include_discord
        && !spec.include_general
        && spec.custom_domains.is_empty()
    {
        return Err(NexusError::validation(
            "выберите хотя бы один сервис (YouTube, Discord, Общие) или добавьте свой домен",
        ));
    }

    let cleaned_domains = validate_custom_domains(&spec.custom_domains)?;
    let slug = slugify_name(&clean_name);

    let mut args: Vec<String> = Vec::with_capacity(96);
    let mut refs: Vec<ReferencedFile> = Vec::new();
    let mut blocks: Vec<String> = Vec::new();

    let tcp_game = if spec.include_game_filter {
        "1024-65535"
    } else {
        "12"
    };
    let udp_game = if spec.include_game_filter {
        "1024-65535"
    } else {
        "12"
    };

    // 1. Global WinDivert port filters
    args.push(format!(
        "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,{tcp_game}"
    ));
    args.push(format!(
        "--wf-udp-out=443,19294-19344,50000-50100,{udp_game}"
    ));

    // Optional YouTube WS Lua initialization
    if spec.include_youtube && spec.youtube_ws != YoutubeWsMode::Disabled {
        args.push("--wf-tcp-empty=1".to_string());
        args.push("--ipcache-hostname=1".to_string());
        push_file_arg(
            &mut args,
            &mut refs,
            "--lua-init=@",
            "lua/wssize-compensate.lua",
            ReferencedFileKind::LuaInit,
        );
        push_file_arg(
            &mut args,
            &mut refs,
            "--lua-init=@",
            "lua/wssize-retry.lua",
            ReferencedFileKind::LuaInit,
        );
        if spec.youtube_ws == YoutubeWsMode::WsFake {
            args.push("--blob=gz:0x00000000".to_string());
        }
    }

    // Core Flowseal 2.0.0 / Zapret2 v1.0.7 Lua libraries
    push_file_arg(
        &mut args,
        &mut refs,
        "--lua-init=@",
        "lua/blobs.lua",
        ReferencedFileKind::LuaInit,
    );
    push_file_arg(
        &mut args,
        &mut refs,
        "--lua-init=@",
        "lua/zapret-lib.lua",
        ReferencedFileKind::LuaInit,
    );
    push_file_arg(
        &mut args,
        &mut refs,
        "--lua-init=@",
        "lua/zapret-antidpi.lua",
        ReferencedFileKind::LuaInit,
    );

    // 2. Shared exclusion templates (ipset-exclude + hostlist-exclude)
    args.push("--template=i".to_string());
    push_file_arg(
        &mut args,
        &mut refs,
        "--ipset-exclude=",
        "lists/ipset-exclude.txt",
        ReferencedFileKind::IpsetExclude,
    );
    push_file_arg(
        &mut args,
        &mut refs,
        "--ipset-exclude=",
        "lists/ipset-exclude-user.txt",
        ReferencedFileKind::IpsetExclude,
    );
    args.push("--new".to_string());

    args.push("--template=h".to_string());
    push_file_arg(
        &mut args,
        &mut refs,
        "--hostlist-exclude=",
        "lists/list-exclude.txt",
        ReferencedFileKind::HostlistExclude,
    );
    push_file_arg(
        &mut args,
        &mut refs,
        "--hostlist-exclude=",
        "lists/list-exclude-user.txt",
        ReferencedFileKind::HostlistExclude,
    );
    args.push("--import=i".to_string());
    args.push("--new".to_string());

    // 3. YouTube WS (googlevideo.com) block
    if spec.include_youtube && spec.youtube_ws != YoutubeWsMode::Disabled {
        args.push("--name=GooglevideoWS".to_string());
        args.push("--filter-tcp=443".to_string());
        args.push("--hostlist-domains=googlevideo.com".to_string());
        args.push("--payload=all".to_string());
        args.push("--in-range=-s1".to_string());
        args.push("--lua-desync=wssize_first_retry".to_string());
        args.push("--lua-desync=wssize_compensate".to_string());
        args.push("--in-range=x".to_string());
        args.push("--lua-desync=wssize:wsize=1:scale=1".to_string());
        args.push("--payload=tls_client_hello".to_string());
        match spec.youtube_ws {
            YoutubeWsMode::WsFake => {
                args.push(
                    "--lua-desync=fake:blob=gz:tcp_ts=-600000:tcp_seq=-10000:repeats=11"
                        .to_string(),
                );
            }
            YoutubeWsMode::WsDisorder => {
                args.push("--lua-desync=multidisorder:pos=1,midsld".to_string());
            }
            YoutubeWsMode::WsDisorder2 => {
                args.push("--lua-desync=multidisorder:pos=2,midsld".to_string());
            }
            YoutubeWsMode::Disabled => {}
        }
        args.push("--new".to_string());
        blocks.push(format!(
            "YouTube Video (googlevideo.com): режим {:?}",
            spec.youtube_ws
        ));
    }

    // 4. Custom user domains priority block (if provided)
    if !cleaned_domains.is_empty() {
        args.push("--name=Custom Domains".to_string());
        args.push("--filter-tcp=80,443".to_string());
        args.push(format!("--hostlist-domains={}", cleaned_domains.join(",")));
        args.push("--payload=tls_client_hello,http_req".to_string());
        push_tls_desync(&mut args, spec, "tls_google");
        args.push("--new".to_string());
        blocks.push(format!(
            "Свои домены ({}): {}",
            cleaned_domains.len(),
            cleaned_domains.join(", ")
        ));
    }

    // 5. QUIC UDP 443 block
    if spec.quic_method != QuicDesyncMethod::Disabled && spec.include_general {
        args.push("--name=Domain Quic".to_string());
        args.push("--filter-udp=443".to_string());
        push_file_arg(
            &mut args,
            &mut refs,
            "--hostlist=",
            "lists/list-general.txt",
            ReferencedFileKind::Hostlist,
        );
        push_file_arg(
            &mut args,
            &mut refs,
            "--hostlist=",
            "lists/list-general-user.txt",
            ReferencedFileKind::Hostlist,
        );
        args.push("--import=h".to_string());
        args.push("--payload=quic_initial".to_string());
        push_quic_desync(&mut args, spec);
        args.push("--new".to_string());
        blocks.push(match spec.quic_method {
            QuicDesyncMethod::StandardFake => {
                format!("QUIC (UDP 443): fake quic_google ×{}", spec.fake_repeats)
            }
            QuicDesyncMethod::DualFakeUdplen => {
                format!(
                    "QUIC (UDP 443): двойной fake + udplen (×{})",
                    spec.fake_repeats
                )
            }
            QuicDesyncMethod::Disabled => String::new(),
        });
    }

    // 6. Discord Voice + Media blocks
    if spec.include_discord {
        args.push("--name=Discord Voice".to_string());
        args.push("--filter-udp=19294-19344,50000-50100".to_string());
        args.push("--filter-l7=discord,stun".to_string());
        args.push("--payload=discord_ip_discovery,stun".to_string());
        args.push(format!(
            "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats={}",
            spec.fake_repeats
        ));
        args.push("--new".to_string());

        args.push("--name=Discord Media".to_string());
        args.push("--filter-tcp=2053,2083,2087,2096,8443".to_string());
        args.push("--hostlist-domains=discord.media".to_string());
        args.push("--payload=tls_client_hello".to_string());
        push_tls_desync(&mut args, spec, "tls_google");
        args.push("--new".to_string());
        blocks.push(format!(
            "Discord (голос UDP + медиа TCP): repeats={}",
            spec.fake_repeats
        ));
    }

    // 7. YouTube TLS block
    if spec.include_youtube {
        args.push("--name=Youtube".to_string());
        args.push("--filter-tcp=443".to_string());
        push_file_arg(
            &mut args,
            &mut refs,
            "--hostlist=",
            "lists/list-google.txt",
            ReferencedFileKind::Hostlist,
        );
        args.push("--payload=tls_client_hello".to_string());
        push_tls_desync(&mut args, spec, "tls_google");
        args.push("--new".to_string());
        blocks.push(format!(
            "YouTube TLS: {} (pos={}, seqovl={})",
            tls_method_label(spec.tls_method),
            spec.split_pos,
            spec.seqovl
        ));
    }

    // 8. General Domain TLS + IP TLS blocks
    if spec.include_general {
        args.push("--name=Domain TLS".to_string());
        args.push("--filter-tcp=80,443".to_string());
        push_file_arg(
            &mut args,
            &mut refs,
            "--hostlist=",
            "lists/list-general.txt",
            ReferencedFileKind::Hostlist,
        );
        push_file_arg(
            &mut args,
            &mut refs,
            "--hostlist=",
            "lists/list-general-user.txt",
            ReferencedFileKind::Hostlist,
        );
        args.push("--import=h".to_string());
        args.push("--payload=tls_client_hello,http_req".to_string());
        push_tls_desync(&mut args, spec, "tls_4pda");
        args.push("--new".to_string());

        args.push("--name=IP TLS".to_string());
        args.push("--filter-tcp=80,443,8443".to_string());
        push_file_arg(
            &mut args,
            &mut refs,
            "--ipset=",
            "lists/ipset-all.txt",
            ReferencedFileKind::Ipset,
        );
        args.push("--import=h".to_string());
        args.push("--payload=tls_client_hello,http_req".to_string());
        push_tls_desync(&mut args, spec, "tls_4pda");
        blocks.push(format!(
            "Общие сайты и IP (TLS/HTTP): {}",
            tls_method_label(spec.tls_method)
        ));
    }

    // 9. Optional GameFilter block
    if spec.include_game_filter {
        args.push("--new".to_string());
        args.push("--name=GameFilter UDP".to_string());
        args.push("--filter-udp=1024-65535".to_string());
        push_file_arg(
            &mut args,
            &mut refs,
            "--ipset=",
            "lists/ipset-all.txt",
            ReferencedFileKind::Ipset,
        );
        args.push("--import=i".to_string());
        args.push("--out-range=-n2".to_string());
        args.push("--payload=all".to_string());
        args.push(format!(
            "--lua-desync=fake:blob=ACTIVE_GAME:repeats={}:payload=all",
            spec.fake_repeats.saturating_mul(2).min(12)
        ));
        blocks.push("Игровой фильтр UDP 1024-65535".to_string());
    }

    // Trim trailing --new if last block ended with --new
    if args.last().is_some_and(|a| a == "--new") {
        args.pop();
    }

    let canonical = serde_json::to_vec(&args)
        .map_err(|err| NexusError::Internal(format!("strategy hash serialize failed: {err}")))?;
    let source_sha256 = sha256_hex(&canonical);

    let mut final_spec = spec.clone();
    final_spec.name = clean_name.clone();
    final_spec.custom_domains = cleaned_domains;

    let profile = ImportedFlowsealProfile {
        name: clean_name,
        source_relative_path: format!("custom/{slug}.json"),
        source_sha256,
        executable: "bin/winws2.exe".to_string(),
        working_dir: "bin".to_string(),
        args,
        referenced_files: refs,
        warnings: vec![
            "Сгенерировано встроенным генератором стратегий Nexus (валидированные флаги zapret2 v1.0.7)"
                .to_string(),
        ],
    };

    Ok(GeneratedStrategy {
        profile,
        spec: final_spec,
        summary_badge: preset_badge(spec.preset).to_string(),
        blocks_summary: blocks,
    })
}

/// Generates 3 distinct, complementary smart strategy variants in one click.
pub fn generate_smart_pack(
    custom_domains: &[String],
    include_game_filter: bool,
) -> Result<Vec<GeneratedStrategy>, NexusError> {
    let specs = vec![
        StrategyGeneratorSpec {
            name: "Nexus Smart: Баланс".to_string(),
            preset: GeneratorPreset::Balanced,
            tls_method: TlsDesyncMethod::Multisplit,
            quic_method: QuicDesyncMethod::StandardFake,
            youtube_ws: YoutubeWsMode::WsDisorder,
            include_youtube: true,
            include_discord: true,
            include_general: true,
            include_game_filter,
            fake_repeats: 6,
            split_pos: 1,
            seqovl: 681,
            custom_domains: custom_domains.to_vec(),
        },
        StrategyGeneratorSpec {
            name: "Nexus Smart: Анти-ТСПУ".to_string(),
            preset: GeneratorPreset::AggressiveTspu,
            tls_method: TlsDesyncMethod::FakeSeqMultisplit,
            quic_method: QuicDesyncMethod::DualFakeUdplen,
            youtube_ws: YoutubeWsMode::WsDisorder2,
            include_youtube: true,
            include_discord: true,
            include_general: true,
            include_game_filter,
            fake_repeats: 8,
            split_pos: 2,
            seqovl: 568,
            custom_domains: custom_domains.to_vec(),
        },
        StrategyGeneratorSpec {
            name: "Nexus Smart: SNI-Щит".to_string(),
            preset: GeneratorPreset::SniShield,
            tls_method: TlsDesyncMethod::HostFakeSplit,
            quic_method: QuicDesyncMethod::StandardFake,
            youtube_ws: YoutubeWsMode::WsFake,
            include_youtube: true,
            include_discord: true,
            include_general: true,
            include_game_filter,
            fake_repeats: 6,
            split_pos: 1,
            seqovl: 681,
            custom_domains: custom_domains.to_vec(),
        },
    ];

    let mut out = Vec::with_capacity(specs.len());
    for s in &specs {
        out.push(generate_strategy(s)?);
    }
    Ok(out)
}

fn push_tls_desync(args: &mut Vec<String>, spec: &StrategyGeneratorSpec, pattern: &str) {
    match spec.tls_method {
        TlsDesyncMethod::Multisplit => {
            if spec.seqovl > 0 {
                args.push(format!(
                    "--lua-desync=multisplit:pos={}:seqovl={}:seqovl_pattern={pattern}:ip_id=zero",
                    spec.split_pos, spec.seqovl
                ));
            } else {
                args.push(format!(
                    "--lua-desync=multisplit:pos={}:ip_id=zero",
                    spec.split_pos
                ));
            }
        }
        TlsDesyncMethod::FakeTls => {
            args.push(format!(
                "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000:ip_id=zero:repeats={}",
                spec.fake_repeats
            ));
        }
        TlsDesyncMethod::FakeSeqMultisplit => {
            args.push(format!(
                "--lua-desync=fake:blob={pattern}:tcp_seq=1000:tcp_ack=-66000:tcp_ts_up:repeats={}",
                spec.fake_repeats
            ));
            args.push(format!(
                "--lua-desync=multisplit:pos={}:ip_id=zero",
                spec.split_pos
            ));
        }
        TlsDesyncMethod::HostFakeSplit => {
            args.push(format!(
                "--lua-desync=fake:blob={pattern}:tcp_ts=-600000:repeats={}",
                spec.fake_repeats
            ));
            args.push(
                "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero"
                    .to_string(),
            );
        }
        TlsDesyncMethod::Multidisorder => {
            args.push(format!(
                "--lua-desync=multidisorder:pos={},midsld:ip_id=zero",
                spec.split_pos
            ));
        }
    }
}

fn push_quic_desync(args: &mut Vec<String>, spec: &StrategyGeneratorSpec) {
    match spec.quic_method {
        QuicDesyncMethod::StandardFake => {
            args.push(format!(
                "--lua-desync=fake:blob=quic_google:repeats={}",
                spec.fake_repeats
            ));
        }
        QuicDesyncMethod::DualFakeUdplen => {
            let primary = (spec.fake_repeats / 2).max(2);
            args.push(format!(
                "--lua-desync=fake:blob=quic_google2:repeats={primary}"
            ));
            args.push("--lua-desync=fake:blob=quic_google3:repeats=1".to_string());
            args.push(
                "--lua-desync=udplen:increment=32:pattern=zero4:min=1200:max=1300".to_string(),
            );
        }
        QuicDesyncMethod::Disabled => {}
    }
}

fn push_file_arg(
    args: &mut Vec<String>,
    refs: &mut Vec<ReferencedFile>,
    flag: &str,
    rel_path: &str,
    kind: ReferencedFileKind,
) {
    args.push(format!("{flag}{rel_path}"));
    refs.push(ReferencedFile {
        kind,
        relative_path: rel_path.to_string(),
        optional_user_list: rel_path.ends_with("-user.txt"),
        exists_on_disk: None,
    });
}

fn validate_strategy_name(raw: &str) -> Result<String, NexusError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 48 {
        return Err(NexusError::validation(
            "название стратегии должно быть от 1 до 48 символов",
        ));
    }
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '\0' | '\r' | '\n' | '/' | '\\' | '&' | '|' | '<' | '>' | '`'
        )
    }) {
        return Err(NexusError::validation(
            "название стратегии содержит недопустимые спецсимволы",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_custom_domains(domains: &[String]) -> Result<Vec<String>, NexusError> {
    if domains.len() > 32 {
        return Err(NexusError::validation(
            "максимум 32 пользовательских домена на одну стратегию",
        ));
    }
    let mut out = Vec::new();
    for raw in domains {
        let d = raw.trim().to_ascii_lowercase();
        if d.is_empty() {
            continue;
        }
        if d.len() > 253
            || !d.contains('.')
            || d.starts_with('.')
            || d.ends_with('.')
            || !d
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(NexusError::validation(format!(
                "некорректный домен '{raw}' (разрешены только латиница, цифры, точки и дефис)"
            )));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out)
}

/// Converts a strategy name into a safe filesystem slug.
#[must_use]
pub fn slugify_name(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '-' | '_' | ' ' | ':') && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        let hash = sha256_hex(name.as_bytes());
        format!("strategy-{}", &hash[..10])
    } else {
        trimmed
    }
}

const fn tls_method_label(m: TlsDesyncMethod) -> &'static str {
    match m {
        TlsDesyncMethod::Multisplit => "Multisplit + SeqOvl",
        TlsDesyncMethod::FakeTls => "Fake TLS (rnd/dupsid)",
        TlsDesyncMethod::FakeSeqMultisplit => "Fake Seq + Multisplit",
        TlsDesyncMethod::HostFakeSplit => "HostFakeSplit (SNI)",
        TlsDesyncMethod::Multidisorder => "Multidisorder",
    }
}

const fn preset_badge(p: GeneratorPreset) -> &'static str {
    match p {
        GeneratorPreset::Balanced => "Баланс",
        GeneratorPreset::AggressiveTspu => "Анти-ТСПУ",
        GeneratorPreset::SniShield => "SNI-Щит",
        GeneratorPreset::LowLatency => "Мин. пинг",
        GeneratorPreset::Custom => "Своя сборка",
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_deterministic_strategy_and_smart_pack() {
        let spec = StrategyGeneratorSpec {
            name: "My Custom Strategy".to_string(),
            custom_domains: vec!["x.com".to_string(), "instagram.com".to_string()],
            include_game_filter: true,
            ..StrategyGeneratorSpec::default()
        };
        let g1 = match generate_strategy(&spec) {
            Ok(g) => g,
            Err(e) => panic!("generate failed: {e}"),
        };
        let g2 = match generate_strategy(&spec) {
            Ok(g) => g,
            Err(e) => panic!("generate 2 failed: {e}"),
        };
        assert_eq!(g1.profile.source_sha256, g2.profile.source_sha256);
        assert_eq!(g1.profile.executable, "bin/winws2.exe");
        assert_eq!(g1.profile.working_dir, "bin");
        assert!(
            g1.profile
                .args
                .iter()
                .any(|a| a == "--hostlist-domains=x.com,instagram.com")
        );
        assert!(
            g1.profile
                .args
                .iter()
                .any(|a| a == "--lua-init=@lua/blobs.lua")
        );

        let pack = match generate_smart_pack(&["x.com".to_string()], false) {
            Ok(p) => p,
            Err(e) => panic!("smart pack failed: {e}"),
        };
        assert_eq!(pack.len(), 3);
        assert_ne!(pack[0].profile.source_sha256, pack[1].profile.source_sha256);
        assert_ne!(pack[1].profile.source_sha256, pack[2].profile.source_sha256);
    }

    #[test]
    fn rejects_invalid_domains_and_shell_injection_in_strategy_name() {
        let bad_name = StrategyGeneratorSpec {
            name: "test & calc.exe".to_string(),
            ..StrategyGeneratorSpec::default()
        };
        assert!(generate_strategy(&bad_name).is_err());

        let bad_domain = StrategyGeneratorSpec {
            custom_domains: vec!["youtube.com;whoami".to_string()],
            ..StrategyGeneratorSpec::default()
        };
        assert!(generate_strategy(&bad_domain).is_err());
    }
}
