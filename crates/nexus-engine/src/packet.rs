//! Zero-`unsafe` IPv4 / IPv6 / TCP / UDP packet parser, builder, and RFC 1071/2460 checksum codec.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP protocol number for TCP.
pub const IPPROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;

/// TCP header flag bits.
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
}

/// Transport protocol identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProto {
    Tcp,
    Udp,
}

impl TransportProto {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Parsed IP + L4 metadata pointing to slices inside an underlying packet buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub ip_version: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ttl: u8,
    pub ip_header_len: usize,
    pub total_len: usize,
    pub proto: TransportProto,
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_offset: usize,
    pub l4_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_flags: u8,
    pub tcp_window: u16,
}

impl ParsedPacket {
    /// Returns the L7 payload slice from the original packet bytes.
    #[must_use]
    pub fn payload<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        let end = self.payload_offset.saturating_add(self.payload_len);
        raw.get(self.payload_offset..end).unwrap_or(&[])
    }
}

/// Parses an IPv4 or IPv6 TCP/UDP packet with strict bounds checks and zero `unsafe`.
#[must_use]
pub fn parse_packet(raw: &[u8]) -> Option<ParsedPacket> {
    let first = *raw.first()?;
    match first >> 4 {
        4 => parse_ipv4(raw),
        6 => parse_ipv6(raw),
        _ => None,
    }
}

fn parse_ipv4(raw: &[u8]) -> Option<ParsedPacket> {
    if raw.len() < 20 {
        return None;
    }
    let ihl = usize::from(raw[0] & 0x0F) * 4;
    if ihl < 20 || ihl > raw.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if total_len < ihl || total_len > raw.len() {
        return None;
    }
    // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset) — never corrupt fragments.
    let frag = u16::from_be_bytes([raw[6], raw[7]]);
    if (frag & 0x3FFF) != 0 {
        return None;
    }

    let ttl = raw[8];
    let ip_proto = raw[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));

    parse_l4(raw, 4, src_ip, dst_ip, ttl, ihl, total_len, ip_proto)
}

fn parse_ipv6(raw: &[u8]) -> Option<ParsedPacket> {
    if raw.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
    let total_len = 40usize.checked_add(payload_len)?;
    if total_len > raw.len() {
        return None;
    }
    let mut next_hdr = raw[6];
    let ttl = raw[7];
    let src_octets: [u8; 16] = raw[8..24].try_into().ok()?;
    let dst_octets: [u8; 16] = raw[24..40].try_into().ok()?;
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));

    // Walk up to 8 IPv6 extension headers safely.
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_hdr {
            IPPROTO_TCP | IPPROTO_UDP => break,
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 2 > total_len {
                    return None;
                }
                let ext_next = raw[offset];
                let ext_len = (usize::from(raw[offset + 1]) + 1) * 8;
                offset = offset.checked_add(ext_len)?;
                if offset > total_len {
                    return None;
                }
                next_hdr = ext_next;
            }
            // Fragment header (44) or unknown extension — pass through untouched.
            _ => return None,
        }
    }

    parse_l4(raw, 6, src_ip, dst_ip, ttl, offset, total_len, next_hdr)
}

#[allow(clippy::too_many_arguments)]
fn parse_l4(
    raw: &[u8],
    ip_version: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ttl: u8,
    l4_offset: usize,
    total_len: usize,
    ip_proto: u8,
) -> Option<ParsedPacket> {
    match ip_proto {
        IPPROTO_TCP => {
            if l4_offset + 20 > total_len {
                return None;
            }
            let l4 = &raw[l4_offset..total_len];
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let tcp_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let tcp_ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset < 20 || l4_offset + data_offset > total_len {
                return None;
            }
            let flags = l4[13];
            let tcp_window = u16::from_be_bytes([l4[14], l4[15]]);
            let payload_offset = l4_offset + data_offset;
            let payload_len = total_len - payload_offset;

            Some(ParsedPacket {
                ip_version,
                src_ip,
                dst_ip,
                ttl,
                ip_header_len: l4_offset,
                total_len,
                proto: TransportProto::Tcp,
                src_port,
                dst_port,
                l4_offset,
                l4_header_len: data_offset,
                payload_offset,
                payload_len,
                tcp_seq,
                tcp_ack,
                tcp_flags: flags,
                tcp_window,
            })
        }
        IPPROTO_UDP => {
            if l4_offset + 8 > total_len {
                return None;
            }
            let l4 = &raw[l4_offset..total_len];
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < 8 || l4_offset + udp_len > total_len {
                return None;
            }
            let payload_offset = l4_offset + 8;
            let payload_len = udp_len - 8;

            Some(ParsedPacket {
                ip_version,
                src_ip,
                dst_ip,
                ttl,
                ip_header_len: l4_offset,
                total_len,
                proto: TransportProto::Udp,
                src_port,
                dst_port,
                l4_offset,
                l4_header_len: 8,
                payload_offset,
                payload_len,
                tcp_seq: 0,
                tcp_ack: 0,
                tcp_flags: 0,
                tcp_window: 0,
            })
        }
        _ => None,
    }
}

/// Computes an RFC 1071 one's-complement checksum over `data`.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    finalize_checksum(checksum_partial(0, data))
}

fn checksum_partial(mut acc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([pair[0], pair[1]])));
    }
    if let Some(&odd) = chunks.remainder().first() {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([odd, 0])));
    }
    acc
}

fn finalize_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

/// Recomputes IPv4 header checksum and TCP/UDP L4 checksums in-place.
///
/// If `corrupt_l4_checksum` is `true`, flips the L4 checksum bits so remote TCP/UDP stacks
/// silently discard the decoy packet while stateless middleboxes still inspect it.
pub fn recompute_checksums(packet: &mut [u8], corrupt_l4_checksum: bool) -> bool {
    let Some(parsed) = parse_packet(packet) else {
        return false;
    };

    if parsed.ip_version == 4 {
        // Clear & recompute IPv4 header checksum at bytes 10..12.
        packet[10] = 0;
        packet[11] = 0;
        let ip_sum = internet_checksum(&packet[..parsed.ip_header_len]);
        packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    }

    let l4_start = parsed.l4_offset;
    let l4_end = match parsed.proto {
        TransportProto::Tcp => parsed.total_len,
        TransportProto::Udp => l4_start + 8 + parsed.payload_len,
    };
    let l4_len = l4_end - l4_start;
    let csum_offset = match parsed.proto {
        TransportProto::Tcp => l4_start + 16,
        TransportProto::Udp => l4_start + 6,
    };
    if csum_offset + 2 > packet.len() {
        return false;
    }
    packet[csum_offset] = 0;
    packet[csum_offset + 1] = 0;

    let proto_num = match parsed.proto {
        TransportProto::Tcp => IPPROTO_TCP,
        TransportProto::Udp => IPPROTO_UDP,
    };

    let mut acc = 0u32;
    match (parsed.src_ip, parsed.dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            acc = checksum_partial(acc, &src.octets());
            acc = checksum_partial(acc, &dst.octets());
            acc = checksum_partial(acc, &[0, proto_num]);
            let len_u16 = u16::try_from(l4_len).unwrap_or(u16::MAX);
            acc = checksum_partial(acc, &len_u16.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            acc = checksum_partial(acc, &src.octets());
            acc = checksum_partial(acc, &dst.octets());
            let len_u32 = u32::try_from(l4_len).unwrap_or(u32::MAX);
            acc = checksum_partial(acc, &len_u32.to_be_bytes());
            acc = checksum_partial(acc, &[0, 0, 0, proto_num]);
        }
        _ => return false,
    }
    acc = checksum_partial(acc, &packet[l4_start..l4_end]);
    let mut csum = finalize_checksum(acc);
    if parsed.proto == TransportProto::Udp && csum == 0 {
        csum = 0xFFFF;
    }
    if corrupt_l4_checksum {
        csum = csum.wrapping_add(1) ^ 0x5A5A;
        if csum == 0 {
            csum = 1;
        }
    }
    packet[csum_offset..csum_offset + 2].copy_from_slice(&csum.to_be_bytes());
    true
}

/// Verifies IPv4 header checksum (if v4) and TCP/UDP L4 checksum.
#[must_use]
pub fn verify_checksums(packet: &[u8]) -> bool {
    let Some(parsed) = parse_packet(packet) else {
        return false;
    };
    if parsed.ip_version == 4 && internet_checksum(&packet[..parsed.ip_header_len]) != 0 {
        return false;
    }

    let mut copy = packet.to_vec();
    if !recompute_checksums(&mut copy, false) {
        return false;
    }
    let csum_offset = match parsed.proto {
        TransportProto::Tcp => parsed.l4_offset + 16,
        TransportProto::Udp => parsed.l4_offset + 6,
    };
    copy.get(csum_offset..csum_offset + 2) == packet.get(csum_offset..csum_offset + 2)
}

/// Builds a new TCP packet cloning IP/TCP headers from `template` with updated sequence,
/// flags, optional TTL override, IP ID delta, payload, and freshly computed checksums.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn rebuild_tcp_segment(
    template: &[u8],
    parsed: &ParsedPacket,
    new_seq: u32,
    new_flags: u8,
    ttl_override: Option<u8>,
    ip_id_delta: u16,
    new_payload: &[u8],
    corrupt_checksum: bool,
) -> Option<Vec<u8>> {
    if parsed.proto != TransportProto::Tcp {
        return None;
    }
    let header_end = parsed.payload_offset;
    let total_len = header_end.checked_add(new_payload.len())?;
    if total_len > usize::from(u16::MAX) {
        return None;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&template[..header_end]);
    out.extend_from_slice(new_payload);

    // Update IP length, TTL, and IPv4 ID.
    if parsed.ip_version == 4 {
        let len_u16 = u16::try_from(total_len).ok()?;
        out[2..4].copy_from_slice(&len_u16.to_be_bytes());
        let old_id = u16::from_be_bytes([out[4], out[5]]);
        out[4..6].copy_from_slice(&old_id.wrapping_add(ip_id_delta).to_be_bytes());
        if let Some(ttl) = ttl_override {
            out[8] = ttl;
        }
    } else if parsed.ip_version == 6 {
        let v6_payload = u16::try_from(total_len.checked_sub(40)?).ok()?;
        out[4..6].copy_from_slice(&v6_payload.to_be_bytes());
        if let Some(ttl) = ttl_override {
            out[7] = ttl;
        }
    } else {
        return None;
    }

    // Update TCP seq and flags.
    let l4 = parsed.l4_offset;
    out[l4 + 4..l4 + 8].copy_from_slice(&new_seq.to_be_bytes());
    out[l4 + 13] = new_flags;

    if !recompute_checksums(&mut out, corrupt_checksum) {
        return None;
    }
    Some(out)
}

/// Builds a new UDP packet cloning IP/UDP headers from `template` with updated payload,
/// optional TTL override, IP ID delta, and recomputed checksums.
#[must_use]
pub fn rebuild_udp_datagram(
    template: &[u8],
    parsed: &ParsedPacket,
    ttl_override: Option<u8>,
    ip_id_delta: u16,
    new_payload: &[u8],
    corrupt_checksum: bool,
) -> Option<Vec<u8>> {
    if parsed.proto != TransportProto::Udp {
        return None;
    }
    let header_end = parsed.payload_offset;
    let total_len = header_end.checked_add(new_payload.len())?;
    let udp_len = u16::try_from(8usize.checked_add(new_payload.len())?).ok()?;
    if total_len > usize::from(u16::MAX) {
        return None;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&template[..header_end]);
    out.extend_from_slice(new_payload);

    if parsed.ip_version == 4 {
        let len_u16 = u16::try_from(total_len).ok()?;
        out[2..4].copy_from_slice(&len_u16.to_be_bytes());
        let old_id = u16::from_be_bytes([out[4], out[5]]);
        out[4..6].copy_from_slice(&old_id.wrapping_add(ip_id_delta).to_be_bytes());
        // Clear IPv4 DF flag on oversized (>=1000B) UDP decoys so PPPoE/low-MTU hops never drop them.
        if new_payload.len() >= 1000 {
            out[6] &= !0x40;
        }
        if let Some(ttl) = ttl_override {
            out[8] = ttl;
        }
    } else if parsed.ip_version == 6 {
        let v6_payload = u16::try_from(total_len.checked_sub(40)?).ok()?;
        out[4..6].copy_from_slice(&v6_payload.to_be_bytes());
        if let Some(ttl) = ttl_override {
            out[7] = ttl;
        }
    } else {
        return None;
    }

    let l4 = parsed.l4_offset;
    out[l4 + 4..l4 + 6].copy_from_slice(&udp_len.to_be_bytes());

    if !recompute_checksums(&mut out, corrupt_checksum) {
        return None;
    }
    Some(out)
}

/// Helper to construct a valid IPv4+TCP packet (used by offline Packet Lab & unit tests).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let total_u16 = u16::try_from(total_len).unwrap_or(u16::MAX);
    let mut buf = vec![0u8; total_len];
    buf[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    buf[2..4].copy_from_slice(&total_u16.to_be_bytes());
    buf[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    buf[8] = ttl;
    buf[9] = IPPROTO_TCP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());

    // TCP header at offset 20
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..28].copy_from_slice(&seq.to_be_bytes());
    buf[28..32].copy_from_slice(&ack.to_be_bytes());
    buf[32] = 0x50; // data offset = 5 (20 bytes)
    buf[33] = flags;
    buf[34..36].copy_from_slice(&64240u16.to_be_bytes());
    buf[40..].copy_from_slice(payload);

    let _ = recompute_checksums(&mut buf, false);
    buf
}

/// Helper to construct a valid IPv4+UDP packet (used by offline Packet Lab & unit tests).
#[must_use]
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 28 + payload.len();
    let total_u16 = u16::try_from(total_len).unwrap_or(u16::MAX);
    let udp_u16 = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let mut buf = vec![0u8; total_len];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_u16.to_be_bytes());
    buf[4..6].copy_from_slice(&0x2345u16.to_be_bytes());
    buf[8] = ttl;
    buf[9] = IPPROTO_UDP;
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());

    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..26].copy_from_slice(&udp_u16.to_be_bytes());
    buf[28..].copy_from_slice(payload);

    let _ = recompute_checksums(&mut buf, false);
    buf
}

/// Helper to construct a valid IPv6+TCP packet (used by unit tests).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_ipv6_tcp_packet(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let v6_payload_len = u16::try_from(20 + payload.len()).unwrap_or(u16::MAX);
    let mut buf = vec![0u8; 60 + payload.len()];
    buf[0] = 0x60;
    buf[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
    buf[6] = IPPROTO_TCP;
    buf[7] = hop_limit;
    buf[8..24].copy_from_slice(&src_ip.octets());
    buf[24..40].copy_from_slice(&dst_ip.octets());

    buf[40..42].copy_from_slice(&src_port.to_be_bytes());
    buf[42..44].copy_from_slice(&dst_port.to_be_bytes());
    buf[44..48].copy_from_slice(&seq.to_be_bytes());
    buf[48..52].copy_from_slice(&ack.to_be_bytes());
    buf[52] = 0x50;
    buf[53] = flags;
    buf[54..56].copy_from_slice(&64240u16.to_be_bytes());
    buf[60..].copy_from_slice(payload);

    let _ = recompute_checksums(&mut buf, false);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_verifies_ipv4_tcp_checksums() {
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(142, 250, 74, 46),
            51234,
            443,
            1000,
            2000,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            b"hello world",
        );
        assert!(verify_checksums(&pkt));
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("expected valid IPv4 TCP packet");
        };
        assert_eq!(parsed.ip_version, 4);
        assert_eq!(parsed.proto, TransportProto::Tcp);
        assert_eq!(parsed.src_port, 51234);
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.tcp_seq, 1000);
        assert_eq!(parsed.payload(&pkt), b"hello world");
    }

    #[test]
    fn parses_and_verifies_ipv6_tcp_checksums() {
        let pkt = build_ipv6_tcp_packet(
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::new(0x2a00, 0x1450, 0x4001, 0x0800, 0, 0, 0, 0x200e),
            55000,
            443,
            42,
            99,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            b"tls-data",
        );
        assert!(verify_checksums(&pkt));
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("expected valid IPv6 TCP packet");
        };
        assert_eq!(parsed.ip_version, 6);
        assert_eq!(parsed.payload(&pkt), b"tls-data");
    }

    #[test]
    fn rebuild_tcp_can_corrupt_checksum_for_fooling() {
        let pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            40000,
            443,
            500,
            1,
            tcp_flags::PSH | tcp_flags::ACK,
            64,
            b"abcdefgh",
        );
        let Some(parsed) = parse_packet(&pkt) else {
            panic!("parse failed");
        };
        let Some(bad) = rebuild_tcp_segment(
            &pkt,
            &parsed,
            500,
            tcp_flags::PSH | tcp_flags::ACK,
            Some(4),
            1,
            b"fake",
            true,
        ) else {
            panic!("rebuild failed");
        };
        assert!(!verify_checksums(&bad));
        assert_eq!(bad[8], 4);
    }

    #[test]
    fn rejects_truncated_or_malformed_packets_without_panicking() {
        assert!(parse_packet(&[]).is_none());
        assert!(parse_packet(&[0x45, 0x00]).is_none());
        assert!(parse_packet(&[0x40; 20]).is_none()); // IHL=0
        assert!(parse_packet(&[0x60; 20]).is_none()); // truncated IPv6
    }
}
