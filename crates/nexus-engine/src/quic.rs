//! Pure-Rust (`#![forbid(unsafe_code)]`) RFC 9000 / RFC 9001 QUIC v1 Initial packet generator
//! and verifier (HKDF-SHA256 + AES-128-GCM + AES-128-ECB Header Protection).
//!
//! ISP TSPU / DPI boxes actively decrypt QUIC v1 Initial datagrams using the public RFC 9001
//! Initial Salt + DCID to inspect the inner TLS 1.3 ClientHello SNI. Zero-filled synthetic packets
//! fail AEAD verification and are ignored by DPI. This module builds cryptographically valid
//! RFC 9001 QUIC v1 Initial packets carrying a real TLS 1.3 ClientHello (`h3` ALPN + target SNI)
//! and caches them via `OnceLock` for zero hot-path CPU overhead.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use sha2::{Digest, Sha256};

/// RFC 9001 §5.2 QUIC v1 Initial Salt.
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V1_VERSION: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Derived RFC 9001 Client Initial protection keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Returns a cached, cryptographically valid 1200-byte RFC 9001 QUIC v1 Initial carrying
/// SNI `steamcommunity.com` with 20-byte DCID (functional equivalent of Flowseal `ACTIVE_DISCORD_UDP.bin`).
#[must_use]
pub fn cached_quic_steam_1200() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "steamcommunity.com",
            &[
                0x56, 0x1f, 0x77, 0x0d, 0x18, 0x28, 0xd2, 0xed, 0x97, 0x1a, 0xac, 0x85, 0x4b, 0x64,
                0xca, 0x2d, 0xaa, 0x9d, 0xfa, 0xcc,
            ],
            1200,
        )
    })
}

const MAX_DYNAMIC_QUIC_CACHE: usize = 64;

type DynamicQuicCache = Mutex<HashMap<(String, usize), Arc<Vec<u8>>>>;

/// Returns a cached, cryptographically valid RFC 9001 QUIC v1 Initial packet carrying `sni`
/// padded to `total_len` bytes (>=1200). Uses a bounded in-memory cache (`<= 64` entries) so
/// arbitrary user-chosen masquerade domains (e.g. `vkplay.ru`, `max.ru`, `vk.com`, `rutube.ru`)
/// incur zero hot-path crypto overhead after the first packet.
#[must_use]
pub fn cached_quic_for_sni(sni: &str, total_len: usize) -> Arc<Vec<u8>> {
    static CACHE: OnceLock<DynamicQuicCache> = OnceLock::new();
    let trimmed = sni.trim().to_ascii_lowercase();
    let effective_sni = if trimmed.is_empty() {
        "vkplay.ru".to_string()
    } else {
        trimmed
    };
    let len = total_len.max(1200);
    let key = (effective_sni.clone(), len);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(8)));
    if let Ok(guard) = cache.lock()
        && let Some(existing) = guard.get(&key)
    {
        return Arc::clone(existing);
    }

    let built = match (effective_sni.as_str(), len) {
        ("vkplay.ru", 1250) => Arc::new(cached_quic_vkplay_1250().to_vec()),
        ("steamcommunity.com", 1200) => Arc::new(cached_quic_steam_1200().to_vec()),
        ("4pda.to", 1250) => Arc::new(cached_quic_4pda_1250().to_vec()),
        ("rutube.ru", 1357) => Arc::new(cached_quic_rutube_1357().to_vec()),
        ("5ka.ru", 1250) => Arc::new(cached_quic_5ka_1250().to_vec()),
        _ => {
            let digest = Sha256::digest(effective_sni.as_bytes());
            let mut dcid = [0u8; 8];
            dcid.copy_from_slice(&digest[..8]);
            Arc::new(build_valid_quic_initial(&effective_sni, &dcid, len))
        }
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_DYNAMIC_QUIC_CACHE {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&built));
    }
    built
}

/// Returns a cached, cryptographically valid 1250-byte RFC 9001 QUIC v1 Initial carrying
/// TSPU-whitelisted gaming platform SNI `vkplay.ru` (VK Play traffic masquerade).
#[must_use]
pub fn cached_quic_vkplay_1250() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "vkplay.ru",
            &[0x76, 0x6b, 0x70, 0x6c, 0x61, 0x79, 0x2e, 0x72],
            1250,
        )
    })
}

/// Returns a cached, cryptographically valid 1250-byte RFC 9001 QUIC v1 Initial carrying
/// TSPU-whitelisted SNI `4pda.to` (functional equivalent of Flowseal `ACTIVE_GAME_UDP.bin`).
#[must_use]
pub fn cached_quic_4pda_1250() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "4pda.to",
            &[0xce, 0xbd, 0x73, 0x26, 0x90, 0xd1, 0x5f, 0x0a],
            1250,
        )
    })
}

/// Returns a cached, cryptographically valid 1357-byte RFC 9001 QUIC v1 Initial carrying
/// TSPU-whitelisted Russian CDN SNI `rutube.ru` (functional equivalent of `quic_initial_rutube_ru.bin`).
#[must_use]
pub fn cached_quic_rutube_1357() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "rutube.ru",
            &[
                0xc1, 0x16, 0x43, 0x9c, 0x24, 0x93, 0x6a, 0x01, 0xff, 0x9b, 0xe1, 0xbf, 0x8d, 0xc1,
                0x3c,
            ],
            1357,
        )
    })
}

/// Returns a cached, cryptographically valid 1250-byte RFC 9001 QUIC v1 Initial carrying
/// TSPU-whitelisted SNI `5ka.ru` (functional equivalent of `quic_initial_5ka_ru.bin`).
#[must_use]
pub fn cached_quic_5ka_1250() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "5ka.ru",
            &[0xa1, 0xa3, 0x89, 0x0e, 0xf2, 0xf7, 0x41, 0xa6],
            1250,
        )
    })
}

/// Returns a cached 1200-byte QUIC GREASE version (`0x1a2a3a4a`) Long Header decoy
/// (functional equivalent of Flowseal `quic_initial_www_google_com_3.bin` used in ALT5 / EXP).
#[must_use]
pub fn cached_quic_grease_1200() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        let mut pkt = cached_quic_4pda_1250()[..1200].to_vec();
        pkt[0] = 0xDB;
        pkt[1..5].copy_from_slice(&[0x1a, 0x2a, 0x3a, 0x4a]);
        pkt
    })
}

/// Returns a cached, cryptographically valid 1200-byte RFC 9001 QUIC v1 Initial carrying
/// SNI `www.google.com` (for explicit tests/QUIC compatibility; NOT used for Discord Voice on TSPU).
#[must_use]
pub fn cached_quic_google_1200() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "www.google.com",
            &[0x78, 0xe7, 0x98, 0x46, 0xbb, 0xf3, 0x79, 0x84],
            1200,
        )
    })
}

/// Returns a cached, cryptographically valid 1280-byte RFC 9001 QUIC v1 Initial carrying
/// SNI `www.google.com` (for dual-burst / padded UDP length strategies).
#[must_use]
pub fn cached_quic_google_1280() -> &'static [u8] {
    static BLOB: OnceLock<Vec<u8>> = OnceLock::new();
    BLOB.get_or_init(|| {
        build_valid_quic_initial(
            "www.google.com",
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
            1280,
        )
    })
}

/// Derives RFC 9001 §5.2 QUIC v1 Client Initial `(key, iv, hp)` from `dcid`.
#[must_use]
pub fn derive_client_initial_keys(dcid: &[u8]) -> QuicInitialKeys {
    let initial_secret = hkdf_extract(&QUIC_V1_INITIAL_SALT, dcid);
    let client_secret = hkdf_expand_label(&initial_secret, b"client in", b"", 32);
    let key_vec = hkdf_expand_label(&client_secret, b"quic key", b"", 16);
    let iv_vec = hkdf_expand_label(&client_secret, b"quic iv", b"", 12);
    let hp_vec = hkdf_expand_label(&client_secret, b"quic hp", b"", 16);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    key.copy_from_slice(&key_vec);
    iv.copy_from_slice(&iv_vec);
    hp.copy_from_slice(&hp_vec);
    QuicInitialKeys { key, iv, hp }
}

/// Builds a cryptographically valid RFC 9000 / RFC 9001 QUIC v1 Initial datagram of `total_len`
/// bytes (minimum 1200 bytes per RFC 9000 §14.1) containing an encrypted QUIC CRYPTO frame with
/// a valid TLS 1.3 ClientHello for `sni`.
#[must_use]
pub fn build_valid_quic_initial(sni: &str, dcid: &[u8], total_len: usize) -> Vec<u8> {
    let dcid = if dcid.is_empty() || dcid.len() > 20 {
        &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08][..]
    } else {
        dcid
    };
    let scid: [u8; 8] = [0x4e, 0x65, 0x78, 0x75, 0x73, 0x00, 0x01, 0x01];
    let client_hello = build_quic_tls13_client_hello(sni, &scid);

    // QUIC CRYPTO frame: type=0x06, offset=0x00, length=varint(len), data
    let mut crypto_frame = Vec::with_capacity(client_hello.len() + 6);
    crypto_frame.push(0x06);
    crypto_frame.push(0x00);
    push_quic_varint(&mut crypto_frame, client_hello.len());
    crypto_frame.extend_from_slice(&client_hello);

    // Unprotected header overhead (with 4-byte Packet Number & 2-byte Length varint):
    // 1 (flags) + 4 (version) + 1 (dcid_len) + dcid + 1 (scid_len) + scid + 1 (token_len=0)
    // + 2 (length varint) + 4 (packet number)
    let header_len = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + 4;
    let aead_tag_len = 16usize;
    let min_needed = header_len + crypto_frame.len() + aead_tag_len;
    let target_len = total_len.max(1200).max(min_needed);

    let plaintext_len = target_len - header_len - aead_tag_len;
    let mut plaintext = Vec::with_capacity(plaintext_len);
    plaintext.extend_from_slice(&crypto_frame);
    plaintext.resize(plaintext_len, 0x00); // QUIC PADDING frames (0x00)

    let pn: u32 = 1;
    let pn_bytes = pn.to_be_bytes(); // 4-byte packet number -> flags low 2 bits = 0b11
    let quic_payload_len = 4 + plaintext.len() + aead_tag_len;

    // Construct unprotected QUIC v1 Initial header (used as AEAD AAD).
    let mut header = Vec::with_capacity(header_len);
    header.push(0xC3); // Long Header (1), Fixed (1), Initial (00), Reserved (00), PN len=4 (11)
    header.extend_from_slice(&QUIC_V1_VERSION);
    header.push(u8::try_from(dcid.len()).unwrap_or(8));
    header.extend_from_slice(dcid);
    header.push(u8::try_from(scid.len()).unwrap_or(8));
    header.extend_from_slice(&scid);
    header.push(0x00); // Token Length = 0
    // Encode Length as a 2-byte QUIC varint (supports 64..=16383)
    let len_u16 = u16::try_from(quic_payload_len).unwrap_or(16_383);
    header.extend_from_slice(&(0x4000u16 | (len_u16 & 0x3FFF)).to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&pn_bytes);

    let keys = derive_client_initial_keys(dcid);
    let mut nonce = keys.iv;
    for i in 0..4 {
        nonce[8 + i] ^= pn_bytes[i];
    }

    let (ciphertext, tag) = aes128_gcm_encrypt(&keys.key, &nonce, &header, &plaintext);

    let mut packet = Vec::with_capacity(target_len);
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);

    // RFC 9001 §5.4 Header Protection (sample starts at pn_offset + 4, right at ciphertext[0..16])
    let sample_offset = pn_offset + 4;
    let sample = &packet[sample_offset..sample_offset + 16];
    let mask = aes128_ecb_block(&keys.hp, sample);
    packet[0] ^= mask[0] & 0x0F;
    for i in 0..4 {
        packet[pn_offset + i] ^= mask[1 + i];
    }

    packet
}

/// Decrypts an RFC 9001 QUIC v1 Initial packet and returns its plaintext QUIC frames if the
/// AEAD authentication tag verifies. Used in unit tests to mathematically verify DPI compatibility.
#[must_use]
pub fn decrypt_quic_v1_initial(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 32 || (packet[0] & 0xF0) != 0xC0 {
        return None;
    }
    if packet[1..5] != QUIC_V1_VERSION {
        return None;
    }
    let dcid_len = usize::from(packet[5]);
    if dcid_len > 20 || 6 + dcid_len + 1 > packet.len() {
        return None;
    }
    let dcid = &packet[6..6 + dcid_len];
    let scid_off = 6 + dcid_len;
    let scid_len = usize::from(packet[scid_off]);
    let mut pos = scid_off + 1 + scid_len;
    if pos >= packet.len() {
        return None;
    }
    let (token_len, tok_bytes) = decode_quic_varint(&packet[pos..])?;
    pos = pos.checked_add(tok_bytes)?.checked_add(token_len)?;
    let (payload_len, len_bytes) = decode_quic_varint(packet.get(pos..)?)?;
    pos = pos.checked_add(len_bytes)?;
    let pn_offset = pos;
    if pn_offset + 4 + 16 > packet.len() || pn_offset + payload_len > packet.len() {
        return None;
    }

    let keys = derive_client_initial_keys(dcid);
    let sample = &packet[pn_offset + 4..pn_offset + 20];
    let mask = aes128_ecb_block(&keys.hp, sample);

    let first_byte = packet[0] ^ (mask[0] & 0x0F);
    let pn_len = usize::from(first_byte & 0x03) + 1;
    if payload_len <= pn_len + 16 {
        return None;
    }

    let mut header = packet[..pn_offset + pn_len].to_vec();
    header[0] = first_byte;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | u64::from(b);
    }

    let mut nonce = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let ct_start = pn_offset + pn_len;
    let ct_end = pn_offset + payload_len - 16;
    let ciphertext = &packet[ct_start..ct_end];
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&packet[ct_end..ct_end + 16]);

    aes128_gcm_decrypt(&keys.key, &nonce, &header, ciphertext, &tag)
}

/// Builds a raw TLS 1.3 ClientHello handshake message (NO 5-byte TLS record header, as required
/// inside a QUIC CRYPTO frame) carrying `sni`, `h3` ALPN, `supported_versions=TLS1.3`, `key_share`,
/// and `quic_transport_parameters`.
fn build_quic_tls13_client_hello(sni: &str, scid: &[u8]) -> Vec<u8> {
    let mut exts = Vec::with_capacity(256);

    // 1. server_name (0x0000)
    let name = sni.as_bytes();
    let name_len = u16::try_from(name.len()).unwrap_or(0);
    let list_len = name_len.saturating_add(3);
    let ext_len = list_len.saturating_add(2);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&name_len.to_be_bytes());
    exts.extend_from_slice(name);

    // 2. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 3. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
    ]);

    // 4. alpn (0x0010): "h3"
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']);

    // 5. supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 6. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    // 7. key_share (0x0033): x25519 (32 bytes)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&[
        0x3a, 0x9b, 0x71, 0xc4, 0x12, 0x88, 0xe5, 0x4f, 0x62, 0x19, 0xa0, 0xd3, 0x77, 0x2c, 0x51,
        0xbe, 0x90, 0x45, 0x1e, 0x82, 0xf6, 0x3d, 0x0b, 0x74, 0xc9, 0x28, 0x6a, 0x55, 0xe1, 0x03,
        0x9c, 0x47,
    ]);

    // 8. quic_transport_parameters (0x0039)
    let mut tp = Vec::with_capacity(32);
    // initial_max_data (0x04) = 0x100000
    tp.extend_from_slice(&[0x04, 0x04, 0x80, 0x10, 0x00, 0x00]);
    // initial_max_stream_data_bidi_local (0x05) = 0x040000
    tp.extend_from_slice(&[0x05, 0x04, 0x80, 0x04, 0x00, 0x00]);
    // initial_max_streams_bidi (0x08) = 100
    tp.extend_from_slice(&[0x08, 0x02, 0x40, 0x64]);
    // initial_source_connection_id (0x0f) = scid
    tp.push(0x0f);
    tp.push(u8::try_from(scid.len()).unwrap_or(0));
    tp.extend_from_slice(scid);
    exts.extend_from_slice(&0x0039u16.to_be_bytes());
    exts.extend_from_slice(&u16::try_from(tp.len()).unwrap_or(0).to_be_bytes());
    exts.extend_from_slice(&tp);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&[
        0x19, 0x84, 0xa2, 0x7f, 0x55, 0x0c, 0x91, 0x3b, 0xe4, 0x60, 0x2a, 0xd8, 0x11, 0x47, 0xbc,
        0x93, 0x70, 0x2e, 0x8a, 0xf1, 0x35, 0x6d, 0xc0, 0x49, 0x08, 0xbe, 0x52, 0x73, 0xa6, 0x1f,
        0x9d, 0x24,
    ]);
    body.push(0x00); // legacy_session_id len = 0 (RFC 9001 §8.4)
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]); // TLS 1.3 ciphers
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    let mut msg = Vec::with_capacity(4 + len);
    msg.push(0x01); // HandshakeType::ClientHello
    msg.push(((len >> 16) & 0xFF) as u8);
    msg.push(((len >> 8) & 0xFF) as u8);
    msg.push((len & 0xFF) as u8);
    msg.extend_from_slice(&body);
    msg
}

fn push_quic_varint(out: &mut Vec<u8>, value: usize) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        let v = 0x4000u16 | (value as u16);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = 0x8000_0000u32 | (value as u32 & 0x3FFF_FFFF);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn decode_quic_varint(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    match first >> 6 {
        0 => Some((usize::from(first & 0x3F), 1)),
        1 => {
            if data.len() < 2 {
                return None;
            }
            let v = u16::from_be_bytes([first & 0x3F, data[1]]);
            Some((usize::from(v), 2))
        }
        2 => {
            if data.len() < 4 {
                return None;
            }
            let v = u32::from_be_bytes([first & 0x3F, data[1], data[2], data[3]]);
            usize::try_from(v).ok().map(|n| (n, 4))
        }
        _ => None,
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let prefix = b"tls13 ";
    let mut info = Vec::with_capacity(2 + 1 + prefix.len() + label.len() + 1 + context.len());
    info.extend_from_slice(&u16::try_from(out_len).unwrap_or(0).to_be_bytes());
    info.push(u8::try_from(prefix.len() + label.len()).unwrap_or(0));
    info.extend_from_slice(prefix);
    info.extend_from_slice(label);
    info.push(u8::try_from(context.len()).unwrap_or(0));
    info.extend_from_slice(context);

    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(&info);
        msg.push(counter);
        let t = hmac_sha256(secret, &msg);
        okm.extend_from_slice(&t);
        prev = t.to_vec();
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    okm
}

fn aes128_ecb_block(key: &[u8; 16], input: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = [0u8; 16];
    let n = input.len().min(16);
    block[..n].copy_from_slice(&input[..n]);
    let mut ga = GenericArray::from(block);
    cipher.encrypt_block(&mut ga);
    let mut out = [0u8; 16];
    out.copy_from_slice(&ga);
    out
}

fn aes128_gcm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let h = u128::from_be_bytes(aes128_ecb_block(key, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let ciphertext = aes128_gctr(key, &j0, plaintext);
    let ghash = ghash_compute(h, aad, &ciphertext);
    let s0 = u128::from_be_bytes(aes128_ecb_block(key, &j0));
    let tag = (ghash ^ s0).to_be_bytes();
    (ciphertext, tag)
}

fn aes128_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let h = u128::from_be_bytes(aes128_ecb_block(key, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let ghash = ghash_compute(h, aad, ciphertext);
    let s0 = u128::from_be_bytes(aes128_ecb_block(key, &j0));
    let computed_tag = (ghash ^ s0).to_be_bytes();

    // Constant-time tag comparison
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= computed_tag[i] ^ expected_tag[i];
    }
    if diff != 0 {
        return None;
    }

    Some(aes128_gctr(key, &j0, ciphertext))
}

fn aes128_gctr(key: &[u8; 16], j0: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut out = Vec::with_capacity(input.len());
    let mut ctr = *j0;

    for chunk in input.chunks(16) {
        let n = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
        ctr[12..16].copy_from_slice(&n.to_be_bytes());
        let mut keystream = GenericArray::from(ctr);
        cipher.encrypt_block(&mut keystream);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }
    out
}

fn ghash_compute(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y: u128 = 0;

    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }

    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }

    let mut len_blk = [0u8; 16];
    let aad_bits = (aad.len() as u64).saturating_mul(8);
    let ct_bits = (ciphertext.len() as u64).saturating_mul(8);
    len_blk[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_blk[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    gf128_mul(y ^ u128::from_be_bytes(len_blk), h)
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    // NIST SP 800-38D Algorithm 1: R = 11100001 || 0^120
    const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
    let mut z: u128 = 0;
    let mut v: u128 = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = (v & 1) != 0;
        v >>= 1;
        if lsb {
            v ^= R;
        }
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{parse_quic_initial, parse_tls_client_hello};

    #[test]
    fn matches_rfc9001_appendix_a1_initial_key_derivation_vector() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = derive_client_initial_keys(&dcid);
        assert_eq!(
            keys.key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d
            ]
        );
        assert_eq!(
            keys.iv,
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            keys.hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2
            ]
        );
    }

    #[test]
    fn matches_nist_aes128_gcm_test_vector() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let pt = [0u8; 16];
        let (ct, tag) = aes128_gcm_encrypt(&key, &nonce, b"", &pt);
        assert_eq!(
            ct,
            vec![
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78
            ]
        );
        assert_eq!(
            tag,
            [
                0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57,
                0xbd, 0xdf
            ]
        );
        let dec = aes128_gcm_decrypt(&key, &nonce, b"", &ct, &tag);
        assert_eq!(dec, Some(pt.to_vec()));
    }

    #[test]
    fn generated_quic_initial_decrypts_cleanly_to_valid_tls13_sni() {
        let pkt = cached_quic_steam_1200();
        assert_eq!(pkt.len(), 1200);
        assert!(parse_quic_initial(pkt).is_some());

        let Some(frames) = decrypt_quic_v1_initial(pkt) else {
            panic!("RFC 9001 QUIC v1 Initial failed AEAD decryption");
        };
        assert_eq!(frames[0], 0x06, "expected QUIC CRYPTO frame");
        assert_eq!(frames[1], 0x00, "expected CRYPTO offset 0");
        let Some((ch_len, hdr_len)) = decode_quic_varint(&frames[2..]) else {
            panic!("invalid CRYPTO length varint");
        };
        let ch = &frames[2 + hdr_len..2 + hdr_len + ch_len];
        assert_eq!(ch[0], 0x01, "expected TLS ClientHello handshake");

        // Wrap raw handshake in a 5-byte TLS record header to verify SNI with parse_tls_client_hello
        let mut tls_rec = vec![0x16, 0x03, 0x01];
        tls_rec.extend_from_slice(&u16::try_from(ch.len()).unwrap_or(0).to_be_bytes());
        tls_rec.extend_from_slice(ch);
        let Some(info) = parse_tls_client_hello(&tls_rec) else {
            panic!("inner TLS 1.3 ClientHello failed parse");
        };
        assert_eq!(info.sni.as_deref(), Some("steamcommunity.com"));

        // Also verify all TSPU-whitelisted Russian decoys decrypt to their exact SNIs
        for (pkt, expected_len, expected_sni) in [
            (cached_quic_vkplay_1250(), 1250usize, "vkplay.ru"),
            (cached_quic_4pda_1250(), 1250usize, "4pda.to"),
            (cached_quic_rutube_1357(), 1357usize, "rutube.ru"),
            (cached_quic_5ka_1250(), 1250usize, "5ka.ru"),
            (cached_quic_google_1280(), 1280usize, "www.google.com"),
        ] {
            assert_eq!(pkt.len(), expected_len);
            let Some(frames) = decrypt_quic_v1_initial(pkt) else {
                panic!("QUIC Initial for {expected_sni} failed AEAD decryption");
            };
            assert_eq!(frames[0], 0x06);
            let Some((clen, hlen)) = decode_quic_varint(&frames[2..]) else {
                panic!("invalid CRYPTO length varint for {expected_sni}");
            };
            let ch = &frames[2 + hlen..2 + hlen + clen];
            let mut rec = vec![0x16, 0x03, 0x01];
            rec.extend_from_slice(&u16::try_from(ch.len()).unwrap_or(0).to_be_bytes());
            rec.extend_from_slice(ch);
            let Some(info) = parse_tls_client_hello(&rec) else {
                panic!("inner TLS ClientHello failed parse for {expected_sni}");
            };
            assert_eq!(info.sni.as_deref(), Some(expected_sni));
        }

        // Verify GREASE decoy header
        let grease = cached_quic_grease_1200();
        assert_eq!(grease.len(), 1200);
        assert_eq!(&grease[1..5], &[0x1a, 0x2a, 0x3a, 0x4a]);

        // Verify dynamic cached_quic_for_sni works for arbitrary user-selected domains
        for custom in ["max.ru", "vk.com", "gosuslugi.ru"] {
            let dyn_pkt = cached_quic_for_sni(custom, 1250);
            assert_eq!(dyn_pkt.len(), 1250);
            let Some(frames) = decrypt_quic_v1_initial(&dyn_pkt) else {
                panic!("dynamic QUIC Initial for {custom} failed AEAD decryption");
            };
            let Some((clen, hlen)) = decode_quic_varint(&frames[2..]) else {
                panic!("invalid CRYPTO varint for {custom}");
            };
            let ch = &frames[2 + hlen..2 + hlen + clen];
            let mut rec = vec![0x16, 0x03, 0x01];
            rec.extend_from_slice(&u16::try_from(ch.len()).unwrap_or(0).to_be_bytes());
            rec.extend_from_slice(ch);
            let Some(info) = parse_tls_client_hello(&rec) else {
                panic!("inner TLS ClientHello parse failed for {custom}");
            };
            assert_eq!(info.sni.as_deref(), Some(custom));
        }
    }
}
