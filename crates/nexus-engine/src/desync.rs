//! Pure-Rust DPI desync transforms: Multisplit, Multidisorder, FakeTls, FakeSeqMultisplit,
//! HostFakeSplit, and FakeQuic/DualFakeQuic — with exact TCP seq & checksum preservation.

use serde::{Deserialize, Serialize};

use crate::inspect::{
    L7Inspect, build_padded_tls_client_hello, inspect_tcp_payload, inspect_udp_payload,
};
use crate::packet::{
    ParsedPacket, TransportProto, rebuild_tcp_segment, rebuild_udp_datagram, tcp_flags,
};
use crate::quic::{
    cached_quic_4pda_1250, cached_quic_5ka_1250, cached_quic_for_sni, cached_quic_grease_1200,
    cached_quic_rutube_1357, cached_quic_steam_1200,
};

/// Fooling mechanism applied to decoy (fake) packets so middleboxes inspect them while
/// the remote server drops them cleanly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FoolingMode {
    /// Deliberately corrupted L4 checksum (safest across varying hop counts).
    #[default]
    BadChecksum,
    /// Low IP TTL / Hop Limit so the decoy expires after passing the ISP DPI box.
    LowTtl(u8),
    /// Automatically derives safe decoy TTL from inbound TCP SYN-ACK hop count (`zapret2 autottl`).
    AutoTtl,
    /// Shifted TCP sequence number (`seq - 10000`) outside the server's receive window.
    BadSeq,
}

/// Primary TLS / HTTP TCP desync technique.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeTlsMethod {
    #[default]
    Multisplit,
    Multidisorder,
    FakeTls,
    FakeTlsDisorder,
    FakeSeqMultisplit,
    HostFakeSplit,
}

/// Primary QUIC (UDP 443) desync technique.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeQuicMethod {
    /// Drops QUIC Initial so browsers fall back to fast desynced TCP 443 in <10 ms (no 4s QUIC stall).
    #[default]
    DropFallbackTcp,
    StandardFake,
    DualFakeUdplen,
    Disabled,
}

/// Discord Voice / WebRTC UDP desync technique (`discord_ip_discovery`, `stun`, `dtls_client_hello`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeVoiceMethod {
    /// Pure Flowseal 2.0.0 `general.bat` `ACTIVE_DISCORD` style: N× 1200B `steamcommunity.com` QUIC Initials.
    #[default]
    QuicDecoy1200,
    /// TSPU-whitelisted Russian QUIC decoys (`4pda.to` 1250B + `rutube.ru` 1357B + GREASE 1200B).
    RuWhitelist1250,
    /// Flowseal `ALT5` / `EXP` hybrid: N× `steamcommunity.com` 1200B + 2× `4pda.to` 1250B + GREASE 1200B.
    DualBurst1200,
    /// Pure Low-TTL (`ttl=5..6`) whitelisted decoys (expire past ISP TSPU before reaching Cloudflare/Discord).
    LowTtlMixed,
    /// Auto-calibrated staggered TTL (`auto_ttl-1..auto_ttl+1`) + `BadSum` fallback decoys so
    /// voice bypass survives ISP hop changes without ever hitting Discord's voice DDoS filter.
    AutoTtlSweep,
    /// Pure corrupted UDP checksum (`badsum`) whitelisted decoys (TSPU inspects, remote NIC drops cleanly).
    BadSum1200,
    Disabled,
}

/// Declarative, hot-reloadable configuration for the native Rust DPI desync engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesyncStrategy {
    #[serde(default = "default_preset_id")]
    pub preset_id: String,
    pub name: String,
    #[serde(default)]
    pub tls_method: NativeTlsMethod,
    #[serde(default)]
    pub quic_method: NativeQuicMethod,
    #[serde(default)]
    pub voice_method: NativeVoiceMethod,
    #[serde(default)]
    pub fooling: FoolingMode,
    /// Number of decoy packets sent before the real handshake (`1..=12`).
    #[serde(default = "default_repeats")]
    pub fake_repeats: u8,
    /// Primary split byte offset inside TCP payload (`1..=128`).
    #[serde(default = "default_split_pos")]
    pub split_pos: u16,
    /// Sequence overlap bytes for `FakeSeqMultisplit` (`0..=1400`).
    #[serde(default = "default_seqovl")]
    pub seqovl: u16,
    /// Decoy SNI hostname used inside synthetic Fake TLS ClientHello packets.
    #[serde(default = "default_fake_sni")]
    pub fake_sni: String,
    /// Enable Discord Voice / WebRTC UDP desync (`discord_ip_discovery`, `stun`, `dtls`).
    #[serde(default = "default_voice_desync")]
    pub discord_voice_desync: bool,
}

fn default_preset_id() -> String {
    "balanced".to_string()
}

const fn default_repeats() -> u8 {
    6
}

const fn default_voice_desync() -> bool {
    true
}

const fn default_split_pos() -> u16 {
    2
}

const fn default_seqovl() -> u16 {
    32
}

fn default_fake_sni() -> String {
    "vkplay.ru".to_string()
}

impl Default for DesyncStrategy {
    fn default() -> Self {
        Self {
            preset_id: "balanced".to_string(),
            name: "Universal · AutoTTL".to_string(),
            tls_method: NativeTlsMethod::FakeTlsDisorder,
            quic_method: NativeQuicMethod::DropFallbackTcp,
            voice_method: NativeVoiceMethod::AutoTtlSweep,
            fooling: FoolingMode::AutoTtl,
            fake_repeats: default_repeats(),
            split_pos: 2,
            seqovl: 0,
            fake_sni: default_fake_sni(),
            discord_voice_desync: true,
        }
    }
}

impl DesyncStrategy {
    /// Four genuinely orthogonal DPI-bypass presets covering all major ISP/TSPU behaviors:
    /// - `balanced`: `FakeTlsDisorder` + `AutoTtl` (no `seqovl`) + `AutoTtlSweep` UDP Voice
    /// - `vkplay_mask`: `FakeTlsDisorder` + `BadChecksum` (100% hop-independent) + `BadSum1200` UDP Voice
    /// - `ttl_bypass`: `FakeSeqMultisplit` + `AutoTtl` + padded 517B TLS 1.3 `seqovl=256` + `AutoTtlSweep`
    /// - `aggressive_tspu`: `FakeTlsDisorder` + `BadSeq(-10000)` + `DualBurst1200` (for ISPs filtering both LowTTL & BadSum)
    #[must_use]
    pub fn preset(preset_id: &str) -> Self {
        match preset_id {
            "vkplay_mask" | "voice_turbo" | "sni_shield" => Self {
                preset_id: "vkplay_mask".to_string(),
                name: "BadSum Shield".to_string(),
                tls_method: NativeTlsMethod::FakeTlsDisorder,
                quic_method: NativeQuicMethod::DropFallbackTcp,
                voice_method: NativeVoiceMethod::BadSum1200,
                fooling: FoolingMode::BadChecksum,
                fake_repeats: 6,
                split_pos: 1,
                seqovl: 0,
                fake_sni: "vkplay.ru".to_string(),
                discord_voice_desync: true,
            },
            "ttl_bypass" => Self {
                preset_id: "ttl_bypass".to_string(),
                name: "SeqOvl · AutoTTL".to_string(),
                tls_method: NativeTlsMethod::FakeSeqMultisplit,
                quic_method: NativeQuicMethod::DropFallbackTcp,
                voice_method: NativeVoiceMethod::AutoTtlSweep,
                fooling: FoolingMode::AutoTtl,
                fake_repeats: 6,
                split_pos: 1,
                seqovl: 256,
                fake_sni: "vkplay.ru".to_string(),
                discord_voice_desync: true,
            },
            "aggressive_tspu" | "fake_tls_auto" | "badseq_alt" => Self {
                preset_id: "aggressive_tspu".to_string(),
                name: "Heavy TSPU · BadSeq".to_string(),
                tls_method: NativeTlsMethod::FakeTlsDisorder,
                quic_method: NativeQuicMethod::DropFallbackTcp,
                voice_method: NativeVoiceMethod::DualBurst1200,
                fooling: FoolingMode::BadSeq,
                fake_repeats: 8,
                split_pos: 2,
                seqovl: 0,
                fake_sni: "vkplay.ru".to_string(),
                discord_voice_desync: true,
            },
            _ => Self::default(),
        }
    }
}

/// Output of applying a DPI desync strategy to a single outbound packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesyncOutput {
    /// Packet did not require desync (e.g. non-handshake or too short); forward unchanged.
    PassThrough,
    /// Suppress packet (e.g. drop QUIC Initial for instant TCP fallback).
    Drop,
    /// Emit these freshly constructed packets in order instead of the original packet.
    Emit(Vec<Vec<u8>>),
}

/// Applies `strategy` to a parsed outbound packet. Returns `DesyncOutput::PassThrough`
/// whenever the packet is not a targetable L7 handshake.
#[must_use]
pub fn apply_desync(raw: &[u8], parsed: &ParsedPacket, strategy: &DesyncStrategy) -> DesyncOutput {
    apply_desync_with_ttl(raw, parsed, strategy, None)
}

/// Applies `strategy` using an optional `auto_ttl` calibrated from inbound TCP SYN-ACK hops.
#[must_use]
pub fn apply_desync_with_ttl(
    raw: &[u8],
    parsed: &ParsedPacket,
    strategy: &DesyncStrategy,
    auto_ttl: Option<u8>,
) -> DesyncOutput {
    let payload = parsed.payload(raw);
    if payload.is_empty() {
        return DesyncOutput::PassThrough;
    }

    match parsed.proto {
        TransportProto::Tcp => {
            let l7 = inspect_tcp_payload(payload);
            match l7 {
                L7Inspect::TlsClientHello(tls) => apply_tcp_desync(
                    raw,
                    parsed,
                    payload,
                    tls.sni_offset,
                    tls.sni_len,
                    tls.midsld_offset,
                    strategy,
                    auto_ttl,
                ),
                L7Inspect::HttpRequest(http) => apply_tcp_desync(
                    raw,
                    parsed,
                    payload,
                    Some(http.host_offset),
                    Some(http.host_len),
                    Some(http.midsld_offset),
                    strategy,
                    auto_ttl,
                ),
                L7Inspect::QuicInitial(_)
                | L7Inspect::DiscordIpDiscovery
                | L7Inspect::StunBinding
                | L7Inspect::DtlsClientHello
                | L7Inspect::Unknown => DesyncOutput::PassThrough,
            }
        }
        TransportProto::Udp => match inspect_udp_payload(payload) {
            L7Inspect::QuicInitial(_) => match strategy.quic_method {
                NativeQuicMethod::Disabled => DesyncOutput::PassThrough,
                NativeQuicMethod::DropFallbackTcp => DesyncOutput::Drop,
                NativeQuicMethod::StandardFake | NativeQuicMethod::DualFakeUdplen => {
                    apply_quic_desync(raw, parsed, payload, strategy, auto_ttl)
                }
            },
            L7Inspect::DiscordIpDiscovery | L7Inspect::StunBinding | L7Inspect::DtlsClientHello => {
                if strategy.discord_voice_desync
                    && strategy.voice_method != NativeVoiceMethod::Disabled
                {
                    apply_voice_udp_desync(raw, parsed, payload, strategy, auto_ttl)
                } else {
                    DesyncOutput::PassThrough
                }
            }
            L7Inspect::TlsClientHello(_) | L7Inspect::HttpRequest(_) | L7Inspect::Unknown => {
                DesyncOutput::PassThrough
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_tcp_desync(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    host_offset: Option<usize>,
    host_len: Option<usize>,
    midsld_offset: Option<usize>,
    strategy: &DesyncStrategy,
    auto_ttl: Option<u8>,
) -> DesyncOutput {
    if payload.len() < 4 {
        return DesyncOutput::PassThrough;
    }

    let mut out: Vec<Vec<u8>> = Vec::with_capacity(8);
    let mut ip_id_delta = 1u16;
    let repeats = usize::from(strategy.fake_repeats.clamp(1, 12));

    let split_points = compute_split_points(payload.len(), strategy.split_pos, midsld_offset);

    match strategy.tls_method {
        NativeTlsMethod::Multisplit => {
            if !push_split_segments(
                &mut out,
                raw,
                parsed,
                payload,
                &split_points,
                false,
                &mut ip_id_delta,
            ) {
                return DesyncOutput::PassThrough;
            }
        }
        NativeTlsMethod::Multidisorder => {
            // Fast 2-segment split right at `midsld` (or `split_pos` if no SNI) minimizes DUP ACKs.
            let fast_points: Vec<usize> = match midsld_offset {
                Some(mid) if mid > 0 && mid < payload.len() => vec![mid],
                _ => split_points.iter().copied().take(1).collect(),
            };
            if !push_split_segments(
                &mut out,
                raw,
                parsed,
                payload,
                &fast_points,
                true,
                &mut ip_id_delta,
            ) {
                return DesyncOutput::PassThrough;
            }
        }
        NativeTlsMethod::FakeTls => {
            push_fake_tcp_decoys(
                &mut out,
                raw,
                parsed,
                strategy,
                repeats,
                auto_ttl,
                &mut ip_id_delta,
            );
            // Emit original real packet untouched (recomputed cleanly).
            let Some(real) = rebuild_tcp_segment(
                raw,
                parsed,
                parsed.tcp_seq,
                parsed.tcp_flags,
                None,
                ip_id_delta,
                payload,
                false,
            ) else {
                return DesyncOutput::PassThrough;
            };
            out.push(real);
        }
        NativeTlsMethod::FakeTlsDisorder => {
            // Flowseal FAKE TLS AUTO style: realistic 517B decoy TLS 1.3 ClientHellos + reverse 2-segment disorder at midsld
            push_fake_tcp_decoys(
                &mut out,
                raw,
                parsed,
                strategy,
                repeats,
                auto_ttl,
                &mut ip_id_delta,
            );
            let fast_points: Vec<usize> = match midsld_offset {
                Some(mid) if mid > 0 && mid < payload.len() => vec![mid],
                _ => split_points.iter().copied().take(1).collect(),
            };
            if !push_split_segments(
                &mut out,
                raw,
                parsed,
                payload,
                &fast_points,
                true,
                &mut ip_id_delta,
            ) {
                return DesyncOutput::PassThrough;
            }
        }
        NativeTlsMethod::FakeSeqMultisplit => {
            push_fake_tcp_decoys(
                &mut out,
                raw,
                parsed,
                strategy,
                repeats,
                auto_ttl,
                &mut ip_id_delta,
            );

            // Optional SeqOvl: emit overlapping whitelisted TLS 1.3 ClientHello pattern bytes starting
            // at `seq - ovl` before first split (Flowseal `seqovl_pattern=tls_4pda` equivalent).
            let ovl = usize::from(strategy.seqovl).min(payload.len().saturating_sub(1));
            if ovl > 0 {
                let first_end = split_points
                    .first()
                    .copied()
                    .unwrap_or(1)
                    .min(payload.len());
                let pattern = build_padded_tls_client_hello(&strategy.fake_sni, ovl.max(517));
                let mut ovl_payload = Vec::with_capacity(ovl + first_end);
                for idx in 0..ovl {
                    ovl_payload.push(
                        pattern
                            .get(idx % pattern.len().max(1))
                            .copied()
                            .unwrap_or(0),
                    );
                }
                ovl_payload.extend_from_slice(&payload[..first_end]);
                let ovl_seq = parsed.tcp_seq.wrapping_sub(u32::try_from(ovl).unwrap_or(0));
                if let Some(seg) = rebuild_tcp_segment(
                    raw,
                    parsed,
                    ovl_seq,
                    parsed.tcp_flags & !tcp_flags::PSH,
                    None,
                    ip_id_delta,
                    &ovl_payload,
                    false,
                ) {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(seg);
                    // Remaining tail after `first_end`
                    if first_end < payload.len() {
                        let rest_points: Vec<usize> = split_points
                            .iter()
                            .copied()
                            .filter(|&p| p > first_end)
                            .map(|p| p - first_end)
                            .collect();
                        let mut tail_parsed = parsed.clone();
                        tail_parsed.tcp_seq = parsed
                            .tcp_seq
                            .wrapping_add(u32::try_from(first_end).unwrap_or(0));
                        if !push_split_segments(
                            &mut out,
                            raw,
                            &tail_parsed,
                            &payload[first_end..],
                            &rest_points,
                            false,
                            &mut ip_id_delta,
                        ) {
                            return DesyncOutput::PassThrough;
                        }
                        return DesyncOutput::Emit(out);
                    }
                }
            }

            if !push_split_segments(
                &mut out,
                raw,
                parsed,
                payload,
                &split_points,
                false,
                &mut ip_id_delta,
            ) {
                return DesyncOutput::PassThrough;
            }
        }
        NativeTlsMethod::HostFakeSplit => {
            let (Some(h_off), Some(h_len)) = (host_offset, host_len) else {
                // Fallback to Multisplit if packet has no SNI/Host
                if !push_split_segments(
                    &mut out,
                    raw,
                    parsed,
                    payload,
                    &split_points,
                    false,
                    &mut ip_id_delta,
                ) {
                    return DesyncOutput::PassThrough;
                }
                return DesyncOutput::Emit(out);
            };
            let h_end = h_off.saturating_add(h_len).min(payload.len());
            let h_mid = midsld_offset
                .unwrap_or(h_off + (h_len / 2).max(1))
                .clamp(h_off + 1, h_end.saturating_sub(1).max(h_off + 1));

            // 1. Prefix up to host start
            if h_off > 0 {
                let Some(seg1) = rebuild_tcp_segment(
                    raw,
                    parsed,
                    parsed.tcp_seq,
                    parsed.tcp_flags & !tcp_flags::PSH,
                    None,
                    ip_id_delta,
                    &payload[..h_off],
                    false,
                ) else {
                    return DesyncOutput::PassThrough;
                };
                ip_id_delta = ip_id_delta.wrapping_add(1);
                out.push(seg1);
            }

            // 2. Decoy host slice right at `seq + h_off` with fooling so DPI sees fake hostname
            let mut fake_host = vec![b'a'; h_end.saturating_sub(h_off)];
            let replacement = strategy.fake_sni.as_bytes();
            for (dst, &src) in fake_host.iter_mut().zip(replacement.iter()) {
                *dst = src;
            }
            let (ttl_ov, bad_csum, seq_delta) = fooling_params(strategy.fooling, auto_ttl);
            if let Some(decoy) = rebuild_tcp_segment(
                raw,
                parsed,
                parsed
                    .tcp_seq
                    .wrapping_add(u32::try_from(h_off).unwrap_or(0))
                    .wrapping_add(seq_delta),
                parsed.tcp_flags & !tcp_flags::PSH,
                ttl_ov,
                ip_id_delta,
                &fake_host,
                bad_csum,
            ) {
                ip_id_delta = ip_id_delta.wrapping_add(1);
                out.push(decoy);
            }

            // 3. Real host split at `h_mid` + remainder
            let mut host_points = Vec::new();
            if h_mid > h_off && h_mid < payload.len() {
                host_points.push(h_mid - h_off);
            }
            if h_end > h_mid && h_end < payload.len() {
                host_points.push(h_end - h_off);
            }
            let mut shifted = parsed.clone();
            shifted.tcp_seq = parsed
                .tcp_seq
                .wrapping_add(u32::try_from(h_off).unwrap_or(0));
            if !push_split_segments(
                &mut out,
                raw,
                &shifted,
                &payload[h_off..],
                &host_points,
                false,
                &mut ip_id_delta,
            ) {
                return DesyncOutput::PassThrough;
            }
        }
    }

    if out.is_empty() {
        DesyncOutput::PassThrough
    } else {
        DesyncOutput::Emit(out)
    }
}

fn apply_quic_desync(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    strategy: &DesyncStrategy,
    auto_ttl: Option<u8>,
) -> DesyncOutput {
    let mut out = Vec::with_capacity(14);
    let mut ip_id_delta = 1u16;
    let repeats = usize::from(strategy.fake_repeats.clamp(1, 12));
    let (ttl_ov, bad_csum, _) = fooling_params(strategy.fooling, auto_ttl);
    let decoy_ttl = ttl_ov.or(Some(auto_ttl.unwrap_or(4).clamp(3, 10)));

    let fake_quic = cached_quic_for_sni(&strategy.fake_sni, 1250);
    for _ in 0..repeats {
        if let Some(pkt) =
            rebuild_udp_datagram(raw, parsed, decoy_ttl, ip_id_delta, &fake_quic, bad_csum)
        {
            ip_id_delta = ip_id_delta.wrapping_add(1);
            out.push(pkt);
        }
    }

    if strategy.quic_method == NativeQuicMethod::DualFakeUdplen {
        // Second decoy burst with valid 1357-byte whitelisted RFC 9001 QUIC Initial
        let padded = cached_quic_rutube_1357();
        if let Some(pkt) =
            rebuild_udp_datagram(raw, parsed, decoy_ttl, ip_id_delta, padded, bad_csum)
        {
            ip_id_delta = ip_id_delta.wrapping_add(1);
            out.push(pkt);
        }
    }

    // Real QUIC Initial datagram last
    let Some(real) = rebuild_udp_datagram(raw, parsed, None, ip_id_delta, payload, false) else {
        return DesyncOutput::PassThrough;
    };
    out.push(real);
    DesyncOutput::Emit(out)
}

/// Emits cryptographically valid RFC 9001 (>=1200-byte) QUIC v1 Initial decoys carrying real
/// AES-128-GCM encrypted TLS 1.3 ClientHellos using the user's configured `strategy.fake_sni`
/// (default `vkplay.ru`) plus TSPU-whitelisted fallback blobs (`4pda.to`, `rutube.ru`, `5ka.ru`,
/// `steamcommunity.com`, GREASE) before Discord Voice / WebRTC UDP packets.
#[must_use]
pub(crate) fn apply_voice_udp_desync(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    strategy: &DesyncStrategy,
    auto_ttl: Option<u8>,
) -> DesyncOutput {
    let repeats = usize::from(strategy.fake_repeats.clamp(1, 12));
    let mut out = Vec::with_capacity(repeats + 5);
    let mut ip_id_delta = 1u16;

    let custom_1200 = cached_quic_for_sni(&strategy.fake_sni, 1200);
    let custom_1250 = cached_quic_for_sni(&strategy.fake_sni, 1250);
    let steam_1200 = cached_quic_steam_1200();
    let pda_1250 = cached_quic_4pda_1250();
    let rutube_1357 = cached_quic_rutube_1357();
    let pyaterka_1250 = cached_quic_5ka_1250();
    let grease_1200 = cached_quic_grease_1200();

    match strategy.voice_method {
        NativeVoiceMethod::Disabled => return DesyncOutput::PassThrough,
        NativeVoiceMethod::QuicDecoy1200 => {
            // Pure 1200B QUIC Initial decoys carrying the configured `fake_sni`.
            for _ in 0..repeats {
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, None, ip_id_delta, &custom_1200, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
        }
        NativeVoiceMethod::RuWhitelist1250 => {
            // User-selected masquerade SNI (`fake_sni`, default `vkplay.ru`) + `4pda.to` + `rutube.ru` + GREASE.
            for idx in 0..repeats {
                let blob: &[u8] = if idx % 2 == 0 { &custom_1250 } else { pda_1250 };
                if let Some(pkt) = rebuild_udp_datagram(raw, parsed, None, ip_id_delta, blob, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            for _ in 0..2 {
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, None, ip_id_delta, rutube_1357, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            if let Some(pkt) =
                rebuild_udp_datagram(raw, parsed, None, ip_id_delta, grease_1200, false)
            {
                ip_id_delta = ip_id_delta.wrapping_add(1);
                out.push(pkt);
            }
        }
        NativeVoiceMethod::DualBurst1200 => {
            // Flowseal `ALT5` / `EXP` hybrid: configured `fake_sni` + `steamcommunity.com` + `4pda.to` + GREASE.
            for idx in 0..repeats {
                let blob: &[u8] = if idx % 2 == 0 {
                    &custom_1250
                } else {
                    steam_1200
                };
                if let Some(pkt) = rebuild_udp_datagram(raw, parsed, None, ip_id_delta, blob, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            for _ in 0..2 {
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, None, ip_id_delta, pda_1250, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            if let Some(pkt) =
                rebuild_udp_datagram(raw, parsed, None, ip_id_delta, grease_1200, false)
            {
                ip_id_delta = ip_id_delta.wrapping_add(1);
                out.push(pkt);
            }
        }
        NativeVoiceMethod::LowTtlMixed => {
            // Pure Low-TTL decoys (`fake_sni` TTL=5 + `4pda.to` TTL=6) expire past ISP TSPU
            // and NEVER reach Cloudflare/Discord (`104.29.x.x`).
            let base = auto_ttl.unwrap_or(5).clamp(3, 9);
            for _ in 0..repeats {
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, Some(base), ip_id_delta, &custom_1250, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            for _ in 0..2 {
                if let Some(pkt) = rebuild_udp_datagram(
                    raw,
                    parsed,
                    Some(base.saturating_add(1).min(10)),
                    ip_id_delta,
                    pda_1250,
                    false,
                ) {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
        }
        NativeVoiceMethod::AutoTtlSweep => {
            // Staggered auto-calibrated TTL sweep (`base-1`, `base`, `base+1`) + 2× BadSum decoys:
            // passes ISP TSPU regardless of ±1 hop drift AND survives ISPs that filter either LowTTL
            // or BadSum, while never letting full-TTL valid-checksum decoys trigger Discord DDoS drops.
            let base = auto_ttl.unwrap_or(5).clamp(3, 9);
            let ttl_low = base.saturating_sub(1).max(3);
            let ttl_high = base.saturating_add(1).min(10);
            let sweep = [
                (ttl_low, custom_1250.as_slice()),
                (base, custom_1250.as_slice()),
                (ttl_high, pda_1250),
                (base, steam_1200),
            ];
            for idx in 0..repeats {
                let (ttl, blob) = sweep[idx % sweep.len()];
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, Some(ttl), ip_id_delta, blob, false)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            // Add 2× hop-independent BadSum decoys so TSPU still whitelists if LowTTL UDP is blocked.
            for blob in [custom_1250.as_slice(), pyaterka_1250] {
                if let Some(pkt) = rebuild_udp_datagram(raw, parsed, None, ip_id_delta, blob, true)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
        }
        NativeVoiceMethod::BadSum1200 => {
            // Pure bad-UDP-checksum decoys (`fake_sni` + `5ka.ru`): inline TSPU reads and
            // whitelists, remote Cloudflare/Discord NIC drops silently.
            for _ in 0..repeats {
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, None, ip_id_delta, &custom_1250, true)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
            for _ in 0..2 {
                if let Some(pkt) =
                    rebuild_udp_datagram(raw, parsed, None, ip_id_delta, pyaterka_1250, true)
                {
                    ip_id_delta = ip_id_delta.wrapping_add(1);
                    out.push(pkt);
                }
            }
        }
    }

    let Some(real) = rebuild_udp_datagram(raw, parsed, None, ip_id_delta, payload, false) else {
        return DesyncOutput::PassThrough;
    };
    out.push(real);
    DesyncOutput::Emit(out)
}

/// Splits a continuation TCP segment of a multi-packet TLS 1.3 ClientHello (e.g. Chrome/Edge
/// `X25519MLKEM768` post-quantum handshake where SNI lands in TCP packet #2) into fine chunks so
/// the domain name in packet #2 never crosses DPI intact, while preserving exact TCP seq/reassembly.
#[must_use]
pub(crate) fn apply_tcp_continuation_split(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
) -> DesyncOutput {
    if parsed.proto != TransportProto::Tcp || payload.len() < 4 {
        return DesyncOutput::PassThrough;
    }
    let mut points = Vec::with_capacity(8);
    let step = (payload.len() / 6).clamp(16, 96);
    let mut pos = 2usize;
    while pos < payload.len() {
        points.push(pos);
        pos = pos.saturating_add(step);
    }
    let mut out = Vec::with_capacity(points.len() + 1);
    let mut ip_id_delta = 1u16;
    if !push_split_segments(
        &mut out,
        raw,
        parsed,
        payload,
        &points,
        false,
        &mut ip_id_delta,
    ) {
        return DesyncOutput::PassThrough;
    }
    DesyncOutput::Emit(out)
}

fn push_fake_tcp_decoys(
    out: &mut Vec<Vec<u8>>,
    raw: &[u8],
    parsed: &ParsedPacket,
    strategy: &DesyncStrategy,
    repeats: usize,
    auto_ttl: Option<u8>,
    ip_id_delta: &mut u16,
) {
    let decoy_payload = build_padded_tls_client_hello(&strategy.fake_sni, 517);
    let (ttl_ov, bad_csum, seq_delta) = fooling_params(strategy.fooling, auto_ttl);
    for _ in 0..repeats {
        if let Some(pkt) = rebuild_tcp_segment(
            raw,
            parsed,
            parsed.tcp_seq.wrapping_add(seq_delta),
            parsed.tcp_flags,
            ttl_ov,
            *ip_id_delta,
            &decoy_payload,
            bad_csum,
        ) {
            *ip_id_delta = ip_id_delta.wrapping_add(1);
            out.push(pkt);
        }
    }
}

fn fooling_params(mode: FoolingMode, auto_ttl: Option<u8>) -> (Option<u8>, bool, u32) {
    match mode {
        FoolingMode::BadChecksum => (None, true, 0),
        FoolingMode::LowTtl(ttl) => (Some(ttl.clamp(1, 16)), false, 0),
        FoolingMode::AutoTtl => (Some(auto_ttl.unwrap_or(5).clamp(3, 10)), false, 0),
        FoolingMode::BadSeq => (None, false, 0u32.wrapping_sub(10_000)),
    }
}

fn compute_split_points(
    payload_len: usize,
    split_pos: u16,
    midsld_offset: Option<usize>,
) -> Vec<usize> {
    let mut points = Vec::with_capacity(2);
    let p1 = usize::from(split_pos.max(1));
    if p1 < payload_len {
        points.push(p1);
    }
    if let Some(mid) = midsld_offset
        && mid > 0
        && mid < payload_len
        && !points.contains(&mid)
    {
        points.push(mid);
    }
    points.sort_unstable();
    points
}

fn push_split_segments(
    out: &mut Vec<Vec<u8>>,
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    split_points: &[usize],
    reverse_order: bool,
    ip_id_delta: &mut u16,
) -> bool {
    let mut slices: Vec<(usize, &[u8])> = Vec::with_capacity(split_points.len() + 1);
    let mut prev = 0usize;
    for &pt in split_points {
        if pt > prev && pt < payload.len() {
            slices.push((prev, &payload[prev..pt]));
            prev = pt;
        }
    }
    if prev < payload.len() {
        slices.push((prev, &payload[prev..]));
    }
    if slices.is_empty() {
        return false;
    }

    let last_offset = slices.last().map(|(off, _)| *off).unwrap_or(0);
    if reverse_order {
        slices.reverse();
    }

    for (offset, chunk) in slices {
        let seg_seq = parsed
            .tcp_seq
            .wrapping_add(u32::try_from(offset).unwrap_or(0));
        let seg_flags = if offset == last_offset {
            parsed.tcp_flags
        } else {
            parsed.tcp_flags & !tcp_flags::PSH
        };
        let Some(seg) = rebuild_tcp_segment(
            raw,
            parsed,
            seg_seq,
            seg_flags,
            None,
            *ip_id_delta,
            chunk,
            false,
        ) else {
            return false;
        };
        *ip_id_delta = ip_id_delta.wrapping_add(1);
        out.push(seg);
    }
    true
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::inspect::build_tls_client_hello;
    use crate::packet::{
        build_ipv4_tcp_packet, build_ipv4_udp_packet, parse_packet, verify_checksums,
    };

    fn reassemble_valid_tcp_segments(packets: &[Vec<u8>], base_seq: u32) -> Vec<u8> {
        let mut fragments: Vec<(usize, Vec<u8>)> = Vec::new();
        for pkt in packets {
            if !verify_checksums(pkt) {
                continue; // Remote TCP stack discards bad-checksum decoys
            }
            let Some(p) = parse_packet(pkt) else {
                panic!("emitted segment failed parse");
            };
            let rel = p.tcp_seq.wrapping_sub(base_seq) as usize;
            fragments.push((rel, p.payload(pkt).to_vec()));
        }
        fragments.sort_by_key(|(off, _)| *off);
        let mut assembled = Vec::new();
        for (off, bytes) in fragments {
            assert_eq!(off, assembled.len(), "TCP stream gap or unexpected overlap");
            assembled.extend_from_slice(&bytes);
        }
        assembled
    }

    #[test]
    fn multisplit_preserves_exact_tls_payload_and_valid_checksums() {
        let hello = build_tls_client_hello("www.youtube.com");
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(142, 250, 74, 46),
            50000,
            443,
            10_000,
            500,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("parse failed");
        };
        let strat = DesyncStrategy {
            tls_method: NativeTlsMethod::Multisplit,
            split_pos: 2,
            ..DesyncStrategy::default()
        };
        let DesyncOutput::Emit(out) = apply_desync(&pkt, &parsed, &strat) else {
            panic!("expected desync emit");
        };
        assert_eq!(out.len(), 3); // split at pos=2 and midsld
        for seg in &out {
            assert!(verify_checksums(seg));
        }
        assert_eq!(reassemble_valid_tcp_segments(&out, 10_000), hello);
    }

    #[test]
    fn multidisorder_reverses_segments_while_preserving_tcp_reassembly() {
        let hello = build_tls_client_hello("discord.com");
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(162, 159, 135, 232),
            50100,
            443,
            20_000,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("parse failed");
        };
        let strat = DesyncStrategy {
            tls_method: NativeTlsMethod::Multidisorder,
            ..DesyncStrategy::default()
        };
        let DesyncOutput::Emit(out) = apply_desync(&pkt, &parsed, &strat) else {
            panic!("expected emit");
        };
        assert!(out.len() >= 2);
        let Some(first) = parse_packet(&out[0]) else {
            panic!("parse first failed");
        };
        let Some(last) = parse_packet(&out[out.len() - 1]) else {
            panic!("parse last failed");
        };
        assert!(
            first.tcp_seq > last.tcp_seq,
            "disorder must send later segment first"
        );
        assert_eq!(reassemble_valid_tcp_segments(&out, 20_000), hello);
    }

    #[test]
    fn host_fake_split_injects_bad_checksum_decoy_and_reassembles_cleanly() {
        let hello = build_tls_client_hello("claude.ai");
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(10, 0, 0, 9),
            Ipv4Addr::new(160, 79, 104, 10),
            52000,
            443,
            7777,
            999,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            &hello,
        );
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("parse failed");
        };
        let strat = DesyncStrategy {
            tls_method: NativeTlsMethod::HostFakeSplit,
            fooling: FoolingMode::BadChecksum,
            ..DesyncStrategy::default()
        };
        let DesyncOutput::Emit(out) = apply_desync(&pkt, &parsed, &strat) else {
            panic!("expected emit");
        };
        let bad_count = out.iter().filter(|p| !verify_checksums(p)).count();
        assert_eq!(
            bad_count, 1,
            "expected exactly 1 bad-checksum decoy host segment"
        );
        assert_eq!(reassemble_valid_tcp_segments(&out, 7777), hello);
    }

    #[test]
    fn fake_quic_emits_low_ttl_decoys_followed_by_valid_real_quic() {
        let quic = crate::inspect::build_quic_initial_payload(1200);
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(142, 250, 74, 46),
            55000,
            443,
            64,
            &quic,
        );
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("parse failed");
        };
        let strat = DesyncStrategy {
            quic_method: NativeQuicMethod::DualFakeUdplen,
            fake_repeats: 8,
            ..DesyncStrategy::default()
        };
        let DesyncOutput::Emit(out) = apply_desync(&pkt, &parsed, &strat) else {
            panic!("expected QUIC emit");
        };
        // 8 standard decoys + 1 padded dual decoy + 1 real QUIC packet
        assert_eq!(out.len(), 10);
        let Some(real_last) = out.last() else {
            panic!("missing real packet");
        };
        assert!(verify_checksums(real_last));
        assert_eq!(real_last[8], 64); // Original TTL preserved on real packet
    }

    #[test]
    fn discord_voice_ip_discovery_and_stun_emit_valid_decoys_before_real_packet() {
        let disc = crate::inspect::build_discord_ip_discovery_payload(0xCAFE_BABE);
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(66, 22, 196, 12),
            55123,
            50012,
            64,
            &disc,
        );
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("parse failed");
        };
        let strat = DesyncStrategy {
            voice_method: NativeVoiceMethod::QuicDecoy1200,
            ..DesyncStrategy::default()
        };
        let DesyncOutput::Emit(out) = apply_desync(&pkt, &parsed, &strat) else {
            panic!("expected Discord Voice UDP emit");
        };
        assert_eq!(out.len(), 7); // 6× 1200B Steam QUIC (pure ACTIVE_DISCORD) + 1 real IP Discovery
        for (idx, p) in out.iter().enumerate() {
            assert!(verify_checksums(p));
            let Some(pp) = parse_packet(p) else {
                panic!("parse emitted voice packet failed");
            };
            if idx < 6 {
                assert_eq!(pp.payload(p).len(), 1200);
                assert_eq!(p[6] & 0x40, 0, "oversized UDP decoy must clear IPv4 DF bit");
                assert!(
                    crate::quic::decrypt_quic_v1_initial(pp.payload(p)).is_some(),
                    "voice decoy #{idx} must be a cryptographically valid RFC 9001 QUIC Initial"
                );
            } else {
                assert_eq!(pp.payload(p), disc.as_slice());
            }
        }

        // Verify BadSum1200 never emits valid-checksum decoys before the real packet
        let badsum_strat = DesyncStrategy {
            voice_method: NativeVoiceMethod::BadSum1200,
            fake_repeats: 6,
            ..DesyncStrategy::default()
        };
        let DesyncOutput::Emit(bad_out) = apply_desync(&pkt, &parsed, &badsum_strat) else {
            panic!("expected BadSum1200 emit");
        };
        assert_eq!(bad_out.len(), 9); // 6× steam badsum + 2× 5ka badsum + 1 valid real
        for decoy in &bad_out[..8] {
            assert!(
                !verify_checksums(decoy),
                "BadSum1200 decoy must corrupt UDP checksum"
            );
        }
        assert!(
            verify_checksums(&bad_out[8]),
            "real packet must keep valid checksum"
        );

        // Verify AutoTtlSweep emits staggered low-TTL decoys + 2× BadSum decoys + 1 valid real packet
        let sweep_strat = DesyncStrategy::preset("balanced");
        let DesyncOutput::Emit(sweep_out) =
            apply_desync_with_ttl(&pkt, &parsed, &sweep_strat, Some(7))
        else {
            panic!("expected AutoTtlSweep emit");
        };
        assert_eq!(sweep_out.len(), 9); // 6 staggered AutoTTL (6/7/8) + 2 BadSum + 1 valid real
        for decoy in &sweep_out[..6] {
            assert!(
                (6..=8).contains(&decoy[8]),
                "AutoTtlSweep decoy TTL must be calibrated around auto_ttl=7, got {}",
                decoy[8]
            );
            assert!(verify_checksums(decoy));
        }
        for decoy in &sweep_out[6..8] {
            assert!(
                !verify_checksums(decoy),
                "AutoTtlSweep fallback decoys must corrupt UDP checksum"
            );
        }
        assert!(verify_checksums(&sweep_out[8]));
        assert_eq!(
            sweep_out[8][8], 64,
            "real packet must preserve original TTL"
        );

        // Verify all 4 core presets are genuinely orthogonal (4 distinct strategies)
        let p_bal = DesyncStrategy::preset("balanced");
        let p_vkp = DesyncStrategy::preset("vkplay_mask");
        let p_ttl = DesyncStrategy::preset("ttl_bypass");
        let p_agg = DesyncStrategy::preset("aggressive_tspu");
        assert_eq!(p_bal.fooling, FoolingMode::AutoTtl);
        assert_eq!(p_bal.tls_method, NativeTlsMethod::FakeTlsDisorder);
        assert_eq!(p_vkp.fooling, FoolingMode::BadChecksum);
        assert_eq!(p_vkp.voice_method, NativeVoiceMethod::BadSum1200);
        assert_eq!(p_ttl.tls_method, NativeTlsMethod::FakeSeqMultisplit);
        assert_eq!(p_ttl.fooling, FoolingMode::AutoTtl);
        assert_eq!(p_agg.fooling, FoolingMode::BadSeq);
        assert_eq!(p_agg.voice_method, NativeVoiceMethod::DualBurst1200);

        let ids = ["balanced", "vkplay_mask", "ttl_bypass", "aggressive_tspu"];
        for id in ids {
            let p = DesyncStrategy::preset(id);
            assert_eq!(p.preset_id, id);
            assert_eq!(p.fake_sni, "vkplay.ru");
            assert!(p.discord_voice_desync);
        }
        // Verify legacy preset aliases resolve cleanly
        assert_eq!(
            DesyncStrategy::preset("voice_turbo").preset_id,
            "vkplay_mask"
        );
        assert_eq!(
            DesyncStrategy::preset("sni_shield").preset_id,
            "vkplay_mask"
        );
        assert_eq!(
            DesyncStrategy::preset("badseq_alt").preset_id,
            "aggressive_tspu"
        );
        assert_eq!(DesyncStrategy::preset("low_latency").preset_id, "balanced");
    }
}
