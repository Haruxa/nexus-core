//! Pure-Rust DPI desync transforms: Multisplit, Multidisorder, FakeTls, FakeSeqMultisplit,
//! HostFakeSplit, and FakeQuic/DualFakeQuic — with exact TCP seq & checksum preservation.

use serde::{Deserialize, Serialize};

use crate::inspect::{
    L7Inspect, build_quic_initial_payload, build_tls_client_hello, inspect_tcp_payload,
    inspect_udp_payload,
};
use crate::packet::{
    ParsedPacket, TransportProto, rebuild_tcp_segment, rebuild_udp_datagram, tcp_flags,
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
    /// Shifted TCP sequence number (`seq - 65536`) outside the server's receive window.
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

/// Declarative, hot-reloadable configuration for the native Rust DPI desync engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesyncStrategy {
    pub name: String,
    #[serde(default)]
    pub tls_method: NativeTlsMethod,
    #[serde(default)]
    pub quic_method: NativeQuicMethod,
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
}

const fn default_repeats() -> u8 {
    4
}

const fn default_split_pos() -> u16 {
    2
}

const fn default_seqovl() -> u16 {
    32
}

fn default_fake_sni() -> String {
    "www.google.com".to_string()
}

impl Default for DesyncStrategy {
    fn default() -> Self {
        Self {
            name: "Nexus Native: Balanced".to_string(),
            tls_method: NativeTlsMethod::Multidisorder,
            quic_method: NativeQuicMethod::DropFallbackTcp,
            fooling: FoolingMode::BadChecksum,
            fake_repeats: default_repeats(),
            split_pos: 1,
            seqovl: default_seqovl(),
            fake_sni: default_fake_sni(),
        }
    }
}

impl DesyncStrategy {
    /// Built-in high-compatibility presets mirroring Nexus Smart Strategy Generator.
    #[must_use]
    pub fn preset(preset_id: &str) -> Self {
        match preset_id {
            "aggressive_tspu" => Self {
                name: "Nexus Native: Anti-DPI".to_string(),
                tls_method: NativeTlsMethod::FakeSeqMultisplit,
                quic_method: NativeQuicMethod::DualFakeUdplen,
                fooling: FoolingMode::BadChecksum,
                fake_repeats: 6,
                split_pos: 2,
                seqovl: 48,
                fake_sni: default_fake_sni(),
            },
            "sni_shield" => Self {
                name: "Nexus Native: SNI Shield".to_string(),
                tls_method: NativeTlsMethod::HostFakeSplit,
                quic_method: NativeQuicMethod::DropFallbackTcp,
                fooling: FoolingMode::BadChecksum,
                fake_repeats: 4,
                split_pos: 1,
                seqovl: 0,
                fake_sni: default_fake_sni(),
            },
            "low_latency" => Self {
                name: "Nexus Native: Low Ping".to_string(),
                tls_method: NativeTlsMethod::Multisplit,
                quic_method: NativeQuicMethod::DropFallbackTcp,
                fooling: FoolingMode::BadSeq,
                fake_repeats: 2,
                split_pos: 2,
                seqovl: 0,
                fake_sni: default_fake_sni(),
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
                ),
                L7Inspect::HttpRequest(http) => apply_tcp_desync(
                    raw,
                    parsed,
                    payload,
                    Some(http.host_offset),
                    Some(http.host_len),
                    Some(http.midsld_offset),
                    strategy,
                ),
                L7Inspect::QuicInitial(_) | L7Inspect::Unknown => DesyncOutput::PassThrough,
            }
        }
        TransportProto::Udp => {
            if strategy.quic_method == NativeQuicMethod::Disabled {
                return DesyncOutput::PassThrough;
            }
            if matches!(inspect_udp_payload(payload), L7Inspect::QuicInitial(_)) {
                if strategy.quic_method == NativeQuicMethod::DropFallbackTcp {
                    return DesyncOutput::Drop;
                }
                apply_quic_desync(raw, parsed, payload, strategy)
            } else {
                DesyncOutput::PassThrough
            }
        }
    }
}

fn apply_tcp_desync(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    host_offset: Option<usize>,
    host_len: Option<usize>,
    midsld_offset: Option<usize>,
    strategy: &DesyncStrategy,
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
            push_fake_tcp_decoys(&mut out, raw, parsed, strategy, repeats, &mut ip_id_delta);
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
        NativeTlsMethod::FakeSeqMultisplit => {
            push_fake_tcp_decoys(&mut out, raw, parsed, strategy, repeats, &mut ip_id_delta);

            // Optional SeqOvl: emit overlapping decoy bytes starting at `seq - ovl` before first split
            let ovl = usize::from(strategy.seqovl).min(payload.len().saturating_sub(1));
            if ovl > 0 {
                let first_end = split_points
                    .first()
                    .copied()
                    .unwrap_or(1)
                    .min(payload.len());
                let mut ovl_payload = vec![0x00u8; ovl];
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
            let (ttl_ov, bad_csum, seq_delta) = fooling_params(strategy.fooling);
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
) -> DesyncOutput {
    let mut out = Vec::with_capacity(14);
    let mut ip_id_delta = 1u16;
    let repeats = usize::from(strategy.fake_repeats.clamp(1, 12));
    let (ttl_ov, bad_csum, _) = fooling_params(strategy.fooling);
    let decoy_ttl = ttl_ov.or(Some(4)); // Always low-TTL or badsum for UDP decoys

    let fake_quic = build_quic_initial_payload(payload.len().min(1200));
    for _ in 0..repeats {
        if let Some(pkt) =
            rebuild_udp_datagram(raw, parsed, decoy_ttl, ip_id_delta, &fake_quic, bad_csum)
        {
            ip_id_delta = ip_id_delta.wrapping_add(1);
            out.push(pkt);
        }
    }

    if strategy.quic_method == NativeQuicMethod::DualFakeUdplen {
        // Second decoy burst with padded length (+64 bytes)
        let padded = build_quic_initial_payload(payload.len().min(1200).saturating_add(64));
        if let Some(pkt) =
            rebuild_udp_datagram(raw, parsed, decoy_ttl, ip_id_delta, &padded, bad_csum)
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

fn push_fake_tcp_decoys(
    out: &mut Vec<Vec<u8>>,
    raw: &[u8],
    parsed: &ParsedPacket,
    strategy: &DesyncStrategy,
    repeats: usize,
    ip_id_delta: &mut u16,
) {
    let decoy_payload = build_tls_client_hello(&strategy.fake_sni);
    let (ttl_ov, bad_csum, seq_delta) = fooling_params(strategy.fooling);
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

fn fooling_params(mode: FoolingMode) -> (Option<u8>, bool, u32) {
    match mode {
        FoolingMode::BadChecksum => (None, true, 0),
        FoolingMode::LowTtl(ttl) => (Some(ttl.clamp(1, 16)), false, 0),
        FoolingMode::BadSeq => (None, false, 0u32.wrapping_sub(65_536)),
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
        let strat = DesyncStrategy::preset("low_latency");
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
        let strat = DesyncStrategy::default();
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
        let strat = DesyncStrategy::preset("sni_shield");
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
        let quic = build_quic_initial_payload(1200);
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
        let strat = DesyncStrategy::preset("aggressive_tspu");
        let DesyncOutput::Emit(out) = apply_desync(&pkt, &parsed, &strat) else {
            panic!("expected QUIC emit");
        };
        // 6 standard decoys + 1 padded dual decoy + 1 real QUIC packet
        assert_eq!(out.len(), 8);
        let Some(real_last) = out.last() else {
            panic!("missing real packet");
        };
        assert!(verify_checksums(real_last));
        assert_eq!(real_last[8], 64); // Original TTL preserved on real packet
    }
}
