//! Telegram MTProto obfuscated2 handshake, AES-256-CTR stream re-encryption,
//! and MTProto transport frame splitting (abridged, intermediate, padded intermediate).

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::RngCore;
use sha2::{Digest, Sha256};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

pub const HANDSHAKE_LEN: usize = 64;
const SKIP_LEN: usize = 8;
const PREKEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const PROTO_TAG_POS: usize = 56;
const DC_IDX_POS: usize = 60;

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xEF, 0xEF, 0xEF, 0xEF];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xEE, 0xEE, 0xEE, 0xEE];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xDD, 0xDD, 0xDD, 0xDD];

const RESERVED_STARTS: [[u8; 4]; 7] = [
    *b"HEAD",
    *b"POST",
    *b"GET ",
    [0xEE, 0xEE, 0xEE, 0xEE],
    [0xDD, 0xDD, 0xDD, 0xDD],
    [0x16, 0x03, 0x01, 0x02],
    *b"OPTI",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtProtoTransport {
    Abridged,
    Intermediate,
    PaddedIntermediate,
}

impl MtProtoTransport {
    #[must_use]
    pub fn from_tag(tag: [u8; 4]) -> Option<Self> {
        match tag {
            PROTO_TAG_ABRIDGED => Some(Self::Abridged),
            PROTO_TAG_INTERMEDIATE => Some(Self::Intermediate),
            PROTO_TAG_SECURE => Some(Self::PaddedIntermediate),
            _ => None,
        }
    }

    #[must_use]
    pub fn to_tag(self) -> [u8; 4] {
        match self {
            Self::Abridged => PROTO_TAG_ABRIDGED,
            Self::Intermediate => PROTO_TAG_INTERMEDIATE,
            Self::PaddedIntermediate => PROTO_TAG_SECURE,
        }
    }
}

/// Parsed client MTProto obfuscated2 handshake metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHandshake {
    pub dc_id: u16,
    pub dc_idx: i16,
    pub is_media: bool,
    pub transport: MtProtoTransport,
    pub proto_tag: [u8; 4],
}

/// Bidirectional AES-256-CTR re-encryption context between Telegram client and Telegram relay.
pub struct CryptoBridge {
    clt_dec: Aes256Ctr,
    clt_enc: Aes256Ctr,
    tg_enc: Aes256Ctr,
    tg_dec: Aes256Ctr,
}

impl std::fmt::Debug for CryptoBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoBridge")
            .field("ciphers", &"<redacted>")
            .finish()
    }
}

/// Upload-direction AES-256-CTR cipher pair (local client -> Telegram relay).
pub struct UploadCrypto {
    clt_dec: Aes256Ctr,
    tg_enc: Aes256Ctr,
}

impl std::fmt::Debug for UploadCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadCrypto")
            .field("ciphers", &"<redacted>")
            .finish()
    }
}

impl UploadCrypto {
    /// Decrypts data received from the local Telegram client in place.
    pub fn decrypt_from_client(&mut self, buf: &mut [u8]) {
        self.clt_dec.apply_keystream(buf);
    }

    /// Encrypts plaintext data to send to the Telegram relay in place.
    pub fn encrypt_to_telegram(&mut self, buf: &mut [u8]) {
        self.tg_enc.apply_keystream(buf);
    }
}

/// Download-direction AES-256-CTR cipher pair (Telegram relay -> local client).
pub struct DownloadCrypto {
    tg_dec: Aes256Ctr,
    clt_enc: Aes256Ctr,
}

impl std::fmt::Debug for DownloadCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadCrypto")
            .field("ciphers", &"<redacted>")
            .finish()
    }
}

impl DownloadCrypto {
    /// Decrypts data received from the Telegram relay in place.
    pub fn decrypt_from_telegram(&mut self, buf: &mut [u8]) {
        self.tg_dec.apply_keystream(buf);
    }

    /// Encrypts plaintext data to send back to the local Telegram client in place.
    pub fn encrypt_to_client(&mut self, buf: &mut [u8]) {
        self.clt_enc.apply_keystream(buf);
    }
}

impl CryptoBridge {
    /// Splits the bidirectional cipher context into independent lock-free upload and download halves.
    #[must_use]
    pub fn into_split(self) -> (UploadCrypto, DownloadCrypto) {
        (
            UploadCrypto {
                clt_dec: self.clt_dec,
                tg_enc: self.tg_enc,
            },
            DownloadCrypto {
                tg_dec: self.tg_dec,
                clt_enc: self.clt_enc,
            },
        )
    }

    /// Decrypts data received from the local Telegram client in place.
    pub fn decrypt_from_client(&mut self, buf: &mut [u8]) {
        self.clt_dec.apply_keystream(buf);
    }

    /// Encrypts plaintext data to send to the Telegram relay in place.
    pub fn encrypt_to_telegram(&mut self, buf: &mut [u8]) {
        self.tg_enc.apply_keystream(buf);
    }

    /// Decrypts data received from the Telegram relay in place.
    pub fn decrypt_from_telegram(&mut self, buf: &mut [u8]) {
        self.tg_dec.apply_keystream(buf);
    }

    /// Encrypts plaintext data to send back to the local Telegram client in place.
    pub fn encrypt_to_client(&mut self, buf: &mut [u8]) {
        self.clt_enc.apply_keystream(buf);
    }
}

/// Result of accepting a client MTProto obfuscated2 handshake and building relay keys.
#[derive(Debug)]
pub struct EstablishedHandshake {
    pub info: ClientHandshake,
    pub relay_init: [u8; HANDSHAKE_LEN],
    pub crypto: CryptoBridge,
}

/// Validates and decrypts a 64-byte client MTProto obfuscated2 init frame using `secret`,
/// and prepares a fresh relay obfuscated2 init packet and `CryptoBridge`.
#[must_use]
pub fn accept_client_handshake(
    handshake: &[u8; HANDSHAKE_LEN],
    secret: &[u8; 16],
) -> Option<EstablishedHandshake> {
    let dec_prekey = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let dec_iv = &handshake[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];

    let dec_key = sha256_concat(dec_prekey, secret);
    let mut clt_dec = Aes256Ctr::new((&dec_key).into(), dec_iv.into());

    let mut decrypted = *handshake;
    clt_dec.apply_keystream(&mut decrypted);

    let proto_tag: [u8; 4] = [
        decrypted[PROTO_TAG_POS],
        decrypted[PROTO_TAG_POS + 1],
        decrypted[PROTO_TAG_POS + 2],
        decrypted[PROTO_TAG_POS + 3],
    ];
    let transport = MtProtoTransport::from_tag(proto_tag)?;

    let dc_idx = i16::from_le_bytes([decrypted[DC_IDX_POS], decrypted[DC_IDX_POS + 1]]);
    let dc_id = dc_idx.unsigned_abs();
    if dc_id == 0 {
        return None;
    }
    let is_media = dc_idx < 0;

    // Client encryption key/IV uses reversed bytes[8..56].
    let mut rev_clt = [0u8; PREKEY_LEN + IV_LEN];
    rev_clt.copy_from_slice(&handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]);
    rev_clt.reverse();
    let clt_enc_key = sha256_concat(&rev_clt[..PREKEY_LEN], secret);
    let clt_enc_iv = &rev_clt[PREKEY_LEN..];
    let clt_enc = Aes256Ctr::new((&clt_enc_key).into(), clt_enc_iv.into());

    let (relay_init, tg_enc, tg_dec) = generate_relay_init_and_ciphers(proto_tag, dc_idx);

    Some(EstablishedHandshake {
        info: ClientHandshake {
            dc_id,
            dc_idx,
            is_media,
            transport,
            proto_tag,
        },
        relay_init,
        crypto: CryptoBridge {
            clt_dec,
            clt_enc,
            tg_enc,
            tg_dec,
        },
    })
}

/// Generates a fresh 64-byte standard obfuscated2 init packet for upstream Telegram relay
/// together with its paired `tg_enc` (fast-forwarded past the 64-byte init) and `tg_dec` ciphers.
#[must_use]
pub fn generate_relay_init_and_ciphers(
    proto_tag: [u8; 4],
    dc_idx: i16,
) -> ([u8; HANDSHAKE_LEN], Aes256Ctr, Aes256Ctr) {
    let mut rng = rand::rng();
    let mut init = [0u8; HANDSHAKE_LEN];
    loop {
        rng.fill_bytes(&mut init);
        if init[0] == 0xEF {
            continue;
        }
        let first4 = [init[0], init[1], init[2], init[3]];
        if RESERVED_STARTS.contains(&first4) {
            continue;
        }
        if init[4..8] == [0, 0, 0, 0] {
            continue;
        }
        break;
    }

    let tg_enc_key: [u8; PREKEY_LEN] = init[SKIP_LEN..SKIP_LEN + PREKEY_LEN]
        .try_into()
        .unwrap_or([0u8; PREKEY_LEN]);
    let tg_enc_iv: [u8; IV_LEN] = init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap_or([0u8; IV_LEN]);

    let mut tg_enc = Aes256Ctr::new((&tg_enc_key).into(), (&tg_enc_iv).into());
    let mut keystream = [0u8; HANDSHAKE_LEN];
    tg_enc.apply_keystream(&mut keystream);

    let dc_bytes = dc_idx.to_le_bytes();
    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&proto_tag);
    tail_plain[4..6].copy_from_slice(&dc_bytes);
    rng.fill_bytes(&mut tail_plain[6..8]);

    for i in 0..8 {
        init[PROTO_TAG_POS + i] = tail_plain[i] ^ keystream[PROTO_TAG_POS + i];
    }

    let mut rev_relay = [0u8; PREKEY_LEN + IV_LEN];
    rev_relay.copy_from_slice(&init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]);
    rev_relay.reverse();
    let tg_dec_key = &rev_relay[..PREKEY_LEN];
    let tg_dec_iv = &rev_relay[PREKEY_LEN..];
    let tg_dec = Aes256Ctr::new(tg_dec_key.into(), tg_dec_iv.into());

    (init, tg_enc, tg_dec)
}

fn sha256_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(a);
    hasher.update(b);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Splits a stream of decrypted+re-encrypted MTProto bytes into individual MTProto transport
/// packets so each packet is transmitted in its own WebSocket binary frame.
#[derive(Debug)]
pub struct MsgSplitter {
    transport: MtProtoTransport,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    /// Maximum buffered frame size before falling back to passthrough splitting (8 MiB).
    const MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;

    #[must_use]
    pub fn new(transport: MtProtoTransport) -> Self {
        Self {
            transport,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        }
    }

    /// Feeds matching `cipher` (encrypted for Telegram) and `plain` (decrypted from client) chunks
    /// and returns zero or more complete MTProto transport packets ready to send as WS frames.
    pub fn split(&mut self, cipher: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        if cipher.is_empty() {
            return Vec::new();
        }
        if self.disabled || cipher.len() != plain.len() {
            return vec![cipher.to_vec()];
        }

        self.cipher_buf.extend_from_slice(cipher);
        self.plain_buf.extend_from_slice(plain);

        if self.cipher_buf.len() > Self::MAX_BUFFER_BYTES {
            self.disabled = true;
            let tail = std::mem::take(&mut self.cipher_buf);
            self.plain_buf.clear();
            return vec![tail];
        }

        let mut frames = Vec::new();
        let mut offset = 0usize;
        let total = self.cipher_buf.len();

        while offset < total {
            match self.next_packet_len(offset, total - offset) {
                None => break,
                Some(0) => {
                    frames.push(self.cipher_buf[offset..].to_vec());
                    offset = total;
                    self.disabled = true;
                    break;
                }
                Some(pkt_len) => {
                    frames.push(self.cipher_buf[offset..offset + pkt_len].to_vec());
                    offset += pkt_len;
                }
            }
        }

        if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }

        frames
    }

    /// Flushes any remaining partial buffered bytes (e.g., on EOF).
    pub fn flush(&mut self) -> Option<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return None;
        }
        self.plain_buf.clear();
        Some(std::mem::take(&mut self.cipher_buf))
    }

    fn next_packet_len(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail == 0 {
            return None;
        }
        match self.transport {
            MtProtoTransport::Abridged => self.next_abridged_len(offset, avail),
            MtProtoTransport::Intermediate | MtProtoTransport::PaddedIntermediate => {
                self.next_intermediate_len(offset, avail)
            }
        }
    }

    fn next_abridged_len(&self, offset: usize, avail: usize) -> Option<usize> {
        let first = self.plain_buf[offset];
        let (header_len, payload_len) = if first == 0x7F || first == 0xFF {
            if avail < 4 {
                return None;
            }
            let words = u32::from_le_bytes([
                self.plain_buf[offset + 1],
                self.plain_buf[offset + 2],
                self.plain_buf[offset + 3],
                0,
            ]) as usize;
            (4usize, words.saturating_mul(4))
        } else {
            let words = (first & 0x7F) as usize;
            (1usize, words.saturating_mul(4))
        };

        if payload_len == 0 {
            return Some(0);
        }
        let packet_len = header_len.saturating_add(payload_len);
        if avail < packet_len {
            None
        } else {
            Some(packet_len)
        }
    }

    fn next_intermediate_len(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail < 4 {
            return None;
        }
        let raw_len = u32::from_le_bytes([
            self.plain_buf[offset],
            self.plain_buf[offset + 1],
            self.plain_buf[offset + 2],
            self.plain_buf[offset + 3],
        ]);
        let payload_len = (raw_len & 0x7FFF_FFFF) as usize;
        if payload_len == 0 {
            return Some(0);
        }
        let packet_len = 4usize.saturating_add(payload_len);
        if avail < packet_len {
            None
        } else {
            Some(packet_len)
        }
    }
}

/// Helper used in tests (and local diagnostics) to synthesize a valid client MTProto
/// obfuscated2 handshake encrypted with `secret`.
#[must_use]
pub fn build_client_handshake(
    secret: &[u8; 16],
    transport: MtProtoTransport,
    dc_idx: i16,
) -> ([u8; HANDSHAKE_LEN], Aes256Ctr, Aes256Ctr) {
    let mut rng = rand::rng();
    let mut init = [0u8; HANDSHAKE_LEN];
    loop {
        rng.fill_bytes(&mut init);
        if init[0] == 0xEF {
            continue;
        }
        let first4 = [init[0], init[1], init[2], init[3]];
        if RESERVED_STARTS.contains(&first4) {
            continue;
        }
        if init[4..8] == [0, 0, 0, 0] {
            continue;
        }
        break;
    }

    let enc_key = sha256_concat(&init[SKIP_LEN..SKIP_LEN + PREKEY_LEN], secret);
    let enc_iv = &init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let mut client_enc = Aes256Ctr::new((&enc_key).into(), enc_iv.into());

    let mut ks = [0u8; HANDSHAKE_LEN];
    client_enc.apply_keystream(&mut ks);

    let tag = transport.to_tag();
    let dc_bytes = dc_idx.to_le_bytes();
    let mut tail = [0u8; 8];
    tail[0..4].copy_from_slice(&tag);
    tail[4..6].copy_from_slice(&dc_bytes);
    rng.fill_bytes(&mut tail[6..8]);

    for i in 0..8 {
        init[PROTO_TAG_POS + i] = tail[i] ^ ks[PROTO_TAG_POS + i];
    }

    let mut rev = [0u8; PREKEY_LEN + IV_LEN];
    rev.copy_from_slice(&init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]);
    rev.reverse();
    let dec_key = sha256_concat(&rev[..PREKEY_LEN], secret);
    let dec_iv = &rev[PREKEY_LEN..];
    let client_dec = Aes256Ctr::new((&dec_key).into(), dec_iv.into());

    (init, client_enc, client_dec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_handshake_roundtrip_and_wrong_secret_rejected() {
        let secret: [u8; 16] = [
            0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01,
        ];
        let (init, mut client_enc, mut client_dec) =
            build_client_handshake(&secret, MtProtoTransport::PaddedIntermediate, -4);

        let established = accept_client_handshake(&init, &secret);
        assert!(established.is_some());
        let Some(mut est) = established else {
            return;
        };

        assert_eq!(est.info.dc_id, 4);
        assert!(est.info.is_media);
        assert_eq!(est.info.transport, MtProtoTransport::PaddedIntermediate);

        // Wrong secret must fail handshake validation.
        let wrong_secret = [0u8; 16];
        assert!(accept_client_handshake(&init, &wrong_secret).is_none());

        // Stream encryption/decryption roundtrip from client -> proxy -> client.
        let msg = b"hello telegram mtproto frame";
        let mut wire_up = msg.to_vec();
        client_enc.apply_keystream(&mut wire_up);
        est.crypto.decrypt_from_client(&mut wire_up);
        assert_eq!(wire_up, msg);

        let reply = b"reply from telegram dc4";
        let mut wire_down = reply.to_vec();
        est.crypto.encrypt_to_client(&mut wire_down);
        client_dec.apply_keystream(&mut wire_down);
        assert_eq!(wire_down, reply);
    }

    #[test]
    fn msg_splitter_splits_intermediate_and_abridged_packets() {
        // Intermediate: two packets of 4 bytes and 8 bytes delivered in one chunk.
        let mut splitter = MsgSplitter::new(MtProtoTransport::Intermediate);
        let mut plain = Vec::new();
        plain.extend_from_slice(&4u32.to_le_bytes());
        plain.extend_from_slice(&[1, 2, 3, 4]);
        plain.extend_from_slice(&8u32.to_le_bytes());
        plain.extend_from_slice(&[5, 6, 7, 8, 9, 10, 11, 12]);
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x5A).collect();

        // Feed split across two partial chunks.
        let p1 = splitter.split(&cipher[..10], &plain[..10]);
        assert_eq!(p1.len(), 1);
        assert_eq!(p1[0].len(), 8);

        let p2 = splitter.split(&cipher[10..], &plain[10..]);
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].len(), 12);
        assert!(splitter.flush().is_none());

        // Abridged: single-byte length (2 words = 8 bytes).
        let mut abr = MsgSplitter::new(MtProtoTransport::Abridged);
        let abr_plain = [2u8, 10, 11, 12, 13, 14, 15, 16, 17];
        let abr_frames = abr.split(&abr_plain, &abr_plain);
        assert_eq!(abr_frames.len(), 1);
        assert_eq!(abr_frames[0].len(), 9);
    }
}
