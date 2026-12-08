//! Zero-`unsafe` L7 payload inspectors: TLS ClientHello (SNI), HTTP/1.x Host, and QUIC Initial.

/// Detected L7 handshake metadata extracted from an outbound packet payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7Inspect {
    TlsClientHello(TlsHelloInfo),
    HttpRequest(HttpHostInfo),
    QuicInitial(QuicInitialInfo),
    Unknown,
}

/// Extracted TLS ClientHello SNI hostname and exact byte offsets within the TCP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsHelloInfo {
    pub sni: Option<String>,
    /// Byte offset of the SNI hostname string within the TCP payload.
    pub sni_offset: Option<usize>,
    /// Byte length of the SNI hostname string.
    pub sni_len: Option<usize>,
    /// Byte offset right in the middle of the second-level domain (e.g. `you|tube.com`).
    pub midsld_offset: Option<usize>,
}

/// Extracted HTTP/1.x Host header and byte offsets within the TCP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHostInfo {
    pub host: String,
    pub host_offset: usize,
    pub host_len: usize,
    pub midsld_offset: usize,
}

/// Detected RFC 9000 QUIC Long Header Initial datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialInfo {
    pub version: u32,
    pub dcid_len: usize,
    pub scid_len: usize,
}

/// Inspects a TCP payload for TLS ClientHello or HTTP/1.x request headers.
#[must_use]
pub fn inspect_tcp_payload(payload: &[u8]) -> L7Inspect {
    if let Some(tls) = parse_tls_client_hello(payload) {
        return L7Inspect::TlsClientHello(tls);
    }
    if let Some(http) = parse_http_host(payload) {
        return L7Inspect::HttpRequest(http);
    }
    L7Inspect::Unknown
}

/// Inspects a UDP payload for an RFC 9000 QUIC Initial Long Header packet.
#[must_use]
pub fn inspect_udp_payload(payload: &[u8]) -> L7Inspect {
    if let Some(quic) = parse_quic_initial(payload) {
        return L7Inspect::QuicInitial(quic);
    }
    L7Inspect::Unknown
}

/// Parses a TLS ClientHello record (`0x16 0x03 0x00..=0x04`) and extracts its SNI extension.
#[must_use]
pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsHelloInfo> {
    // TLS record header: 5 bytes; Handshake header: 4 bytes; ClientHello fixed body: 34 bytes
    if data.len() < 5 + 4 + 34 {
        return None;
    }
    // ContentType = Handshake (22 = 0x16), LegacyVersion = 0x03 0x00..=0x04
    if data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    let record_end = 5usize.checked_add(record_len)?.min(data.len());
    // HandshakeType = ClientHello (0x01)
    if data[5] != 0x01 {
        return None;
    }
    let hs_len = (usize::from(data[6]) << 16) | (usize::from(data[7]) << 8) | usize::from(data[8]);
    let hs_end = 9usize.checked_add(hs_len)?.min(record_end);
    if hs_end < 9 + 34 {
        return None;
    }

    // Skip legacy_version (2) + random (32)
    let mut pos = 9 + 34;

    // Session ID
    let session_id_len = usize::from(*data.get(pos)?);
    pos = pos.checked_add(1 + session_id_len)?;
    if pos + 2 > hs_end {
        return Some(empty_tls_info());
    }

    // Cipher suites
    let cs_len = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
    pos = pos.checked_add(2 + cs_len)?;
    if pos + 1 > hs_end {
        return Some(empty_tls_info());
    }

    // Compression methods
    let comp_len = usize::from(*data.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > hs_end {
        return Some(empty_tls_info());
    }

    // Extensions
    let ext_total = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?.min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([data[pos + 2], data[pos + 3]]));
        pos += 4;
        if pos.checked_add(ext_len)? > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension: 2-byte list_len, 1-byte name_type (0=host_name), 2-byte name_len
            let ext = &data[pos..pos + ext_len];
            if ext.len() >= 5 {
                let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
                if list_len >= 3 && 2 + list_len <= ext.len() && ext[2] == 0x00 {
                    let name_len = usize::from(u16::from_be_bytes([ext[3], ext[4]]));
                    if 5 + name_len <= ext.len() && name_len > 0 {
                        let name_offset = pos + 5;
                        if let Ok(raw_sni) = std::str::from_utf8(&ext[5..5 + name_len]) {
                            let sni = raw_sni.to_ascii_lowercase();
                            let midsld = compute_midsld_offset(name_offset, &sni);
                            return Some(TlsHelloInfo {
                                sni: Some(sni),
                                sni_offset: Some(name_offset),
                                sni_len: Some(name_len),
                                midsld_offset: Some(midsld),
                            });
                        }
                    }
                }
            }
        }
        pos += ext_len;
    }

    Some(empty_tls_info())
}

fn empty_tls_info() -> TlsHelloInfo {
    TlsHelloInfo {
        sni: None,
        sni_offset: None,
        sni_len: None,
        midsld_offset: None,
    }
}

/// Parses an HTTP/1.x request and extracts the `Host:` header value & byte offset.
#[must_use]
pub fn parse_http_host(data: &[u8]) -> Option<HttpHostInfo> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let header_limit = data.len().min(4096);
    let text = std::str::from_utf8(&data[..header_limit]).ok()?;
    let mut cursor = 0usize;
    for line in text.split('\n') {
        let line_len = line.len();
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if trimmed.len() > 5 && trimmed[..5].eq_ignore_ascii_case("host:") {
            let after_colon = &trimmed[5..];
            let leading_ws = after_colon.len() - after_colon.trim_start().len();
            let raw_val = after_colon.trim();
            if !raw_val.is_empty() {
                let host_only = raw_val.split(':').next().unwrap_or(raw_val);
                let host_offset = cursor + 5 + leading_ws;
                let host_len = host_only.len();
                let host = host_only.to_ascii_lowercase();
                let midsld_offset = compute_midsld_offset(host_offset, &host);
                return Some(HttpHostInfo {
                    host,
                    host_offset,
                    host_len,
                    midsld_offset,
                });
            }
        }
        cursor = cursor.saturating_add(line_len + 1);
    }
    None
}

/// Detects an RFC 9000 QUIC v1/v2 Long Header Initial packet.
#[must_use]
pub fn parse_quic_initial(data: &[u8]) -> Option<QuicInitialInfo> {
    // QUIC Initial packets are padded to >= 1200 bytes in practice, minimum long header >= 18 bytes.
    if data.len() < 18 {
        return None;
    }
    let first = data[0];
    // Header Form (0x80) = 1 (Long Header), Fixed Bit (0x40) = 1
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    let long_type = (first & 0x30) >> 4;
    // RFC 9000 v1 (0x00000001): Initial = 0b00; RFC 9369 v2 (0x6b3343cf): Initial = 0b01
    let is_initial = match version {
        0x0000_0001 => long_type == 0,
        0x6b33_43cf => long_type == 1,
        // IETF draft QUIC versions (0xff0000xx)
        v if (v & 0xFFFF_FF00) == 0xFF00_0000 => long_type == 0,
        _ => false,
    };
    if !is_initial {
        return None;
    }
    let dcid_len = usize::from(data[5]);
    if dcid_len > 20 || 6 + dcid_len + 1 > data.len() {
        return None;
    }
    let scid_len = usize::from(data[6 + dcid_len]);
    if scid_len > 20 || 7 + dcid_len + scid_len > data.len() {
        return None;
    }
    Some(QuicInitialInfo {
        version,
        dcid_len,
        scid_len,
    })
}

/// Computes the byte offset at the midpoint of the second-level domain inside `host`.
///
/// Example: for `www.youtube.com`, SLD is `youtube` (offset +4, len 7) → offset +4 + 3 = +7 (`www.you|tube.com`).
#[must_use]
pub fn compute_midsld_offset(host_offset: usize, host: &str) -> usize {
    let bytes = host.as_bytes();
    if bytes.is_empty() {
        return host_offset;
    }
    let mut dot_positions: Vec<usize> = bytes
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| (b == b'.').then_some(i))
        .collect();
    // Strip trailing dot if present
    if dot_positions.last().copied() == Some(bytes.len() - 1) {
        dot_positions.pop();
    }
    let (sld_start, sld_end) = match dot_positions.as_slice() {
        [] => (0, bytes.len()),
        [last] => (0, *last),
        [.., prev, last] => (*prev + 1, *last),
    };
    let mid = sld_start + (sld_end.saturating_sub(sld_start) / 2).max(1);
    host_offset + mid.min(bytes.len().saturating_sub(1))
}

/// Builds a synthetic valid TLS 1.2/1.3 ClientHello carrying `sni` (used in tests & FakeTls decoys).
#[must_use]
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let name_bytes = sni.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).unwrap_or(0);
    let sni_list_len = name_len.saturating_add(3);
    let sni_ext_len = sni_list_len.saturating_add(2);

    let mut ext = Vec::with_capacity(usize::from(sni_ext_len) + 4);
    ext.extend_from_slice(&0x0000u16.to_be_bytes()); // extension_type = server_name
    ext.extend_from_slice(&sni_ext_len.to_be_bytes());
    ext.extend_from_slice(&sni_list_len.to_be_bytes());
    ext.push(0x00); // host_name
    ext.extend_from_slice(&name_len.to_be_bytes());
    ext.extend_from_slice(name_bytes);

    let mut hs_body = Vec::with_capacity(64 + ext.len());
    hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    hs_body.extend_from_slice(&[0xA5; 32]); // random
    hs_body.push(0x00); // session_id len = 0
    hs_body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]); // 2 TLS 1.3 cipher suites
    hs_body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    let ext_total = u16::try_from(ext.len()).unwrap_or(0);
    hs_body.extend_from_slice(&ext_total.to_be_bytes());
    hs_body.extend_from_slice(&ext);

    let hs_len = hs_body.len();
    let record_len = u16::try_from(4 + hs_len).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(5 + 4 + hs_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&record_len.to_be_bytes());
    out.push(0x01); // ClientHello
    out.push(((hs_len >> 16) & 0xFF) as u8);
    out.push(((hs_len >> 8) & 0xFF) as u8);
    out.push((hs_len & 0xFF) as u8);
    out.extend_from_slice(&hs_body);
    out
}

/// Builds a synthetic QUIC v1 Initial payload padded to `total_len` bytes (minimum 64).
#[must_use]
pub fn build_quic_initial_payload(total_len: usize) -> Vec<u8> {
    let len = total_len.max(64);
    let mut out = vec![0u8; len];
    out[0] = 0xC3; // Long header, fixed bit=1, Initial=00, reserved+pn_len
    out[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
    out[5] = 8; // DCID len
    out[6..14].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    out[14] = 0; // SCID len
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tls_sni_and_midsld_accurately() {
        let hello = build_tls_client_hello("www.youtube.com");
        let Some(info) = parse_tls_client_hello(&hello) else {
            panic!("expected TLS ClientHello");
        };
        assert_eq!(info.sni.as_deref(), Some("www.youtube.com"));
        let Some(off) = info.sni_offset else {
            panic!("missing sni_offset");
        };
        let Some(len) = info.sni_len else {
            panic!("missing sni_len");
        };
        assert_eq!(&hello[off..off + len], b"www.youtube.com");
        let Some(mid) = info.midsld_offset else {
            panic!("missing midsld_offset");
        };
        assert_eq!(&hello[off..mid], b"www.you");
    }

    #[test]
    fn extracts_http_host_case_insensitively() {
        let req = b"GET /watch?v=1 HTTP/1.1\r\nHost: Discord.COM:80\r\nUser-Agent: test\r\n\r\n";
        let Some(info) = parse_http_host(req) else {
            panic!("expected HTTP host");
        };
        assert_eq!(info.host, "discord.com");
        assert_eq!(
            &req[info.host_offset..info.host_offset + info.host_len],
            b"Discord.COM"
        );
    }

    #[test]
    fn detects_quic_v1_initial_and_rejects_short_headers() {
        let quic = build_quic_initial_payload(1200);
        let Some(info) = parse_quic_initial(&quic) else {
            panic!("expected QUIC Initial");
        };
        assert_eq!(info.version, 1);
        assert_eq!(info.dcid_len, 8);

        // Short header (1-RTT) must not match Initial
        let mut short = vec![0x43; 64];
        short[1..5].copy_from_slice(&1u32.to_be_bytes());
        assert!(parse_quic_initial(&short).is_none());
    }

    #[test]
    fn malformed_tls_payloads_never_panic() {
        assert!(parse_tls_client_hello(&[]).is_none());
        assert!(parse_tls_client_hello(&[0x16, 0x03, 0x01, 0xFF, 0xFF, 0x01]).is_none());
        let mut truncated = build_tls_client_hello("claude.ai");
        truncated.truncate(45);
        assert!(parse_tls_client_hello(&truncated).is_some());
    }
}
