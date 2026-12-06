//! Minimal RFC 6455 TLS WebSocket client targeting Telegram's `/apiws` endpoints.
//! Connects directly to a configured DC IP while presenting the Telegram `kws{dc}.web.telegram.org`
//! TLS SNI and HTTP `Host` header.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rand::RngCore;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_native_tls::TlsStream;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Error returned while opening or operating a Telegram WebSocket connection.
#[derive(Debug)]
pub struct WsError {
    pub status_code: Option<u16>,
    pub message: String,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(code) = self.status_code {
            write!(f, "HTTP {code}: {}", self.message)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for WsError {}

/// Active RFC 6455 WebSocket stream over TLS.
pub struct RawWsClient<S = TlsStream<TcpStream>> {
    stream: BufReader<S>,
    closed: bool,
    frag: Vec<u8>,
}

impl<S> std::fmt::Debug for RawWsClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawWsClient")
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl RawWsClient<TlsStream<TcpStream>> {
    /// Connects over TLS to `connect_ip:443` with TLS SNI and HTTP `Host` set to `domain`,
    /// then performs an RFC 6455 WebSocket upgrade on `path` (`Sec-WebSocket-Protocol: binary`).
    pub async fn connect_tls(connect_ip: &str, domain: &str, path: &str) -> Result<Self, WsError> {
        let addr = format!("{connect_ip}:443");
        let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| WsError {
                status_code: None,
                message: format!("TCP connect timeout to {addr}"),
            })?
            .map_err(|err| WsError {
                status_code: None,
                message: format!("TCP connect failed to {addr}: {err}"),
            })?;
        let _ = tcp.set_nodelay(true);

        let connector = native_tls::TlsConnector::new().map_err(|err| WsError {
            status_code: None,
            message: format!("TLS connector init failed: {err}"),
        })?;
        let tls_connector = tokio_native_tls::TlsConnector::from(connector);

        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls_connector.connect(domain, tcp))
            .await
            .map_err(|_| WsError {
                status_code: None,
                message: format!("TLS handshake timeout for {domain}"),
            })?
            .map_err(|err| WsError {
                status_code: None,
                message: format!("TLS handshake failed for {domain}: {err}"),
            })?;

        Self::handshake_over_stream(tls, domain, path).await
    }
}

impl<S> RawWsClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Performs the HTTP/1.1 WebSocket upgrade handshake over an arbitrary stream.
    pub async fn handshake_over_stream(
        mut stream: S,
        domain: &str,
        path: &str,
    ) -> Result<Self, WsError> {
        let mut key_bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut key_bytes);
        let ws_key = BASE64_STD.encode(key_bytes);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {domain}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             Origin: https://web.telegram.org\r\n\
             \r\n"
        );

        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| WsError {
                status_code: None,
                message: "WS handshake write timeout".to_owned(),
            })?
            .map_err(|err| WsError {
                status_code: None,
                message: format!("WS handshake write failed: {err}"),
            })?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut status_line))
            .await
            .map_err(|_| WsError {
                status_code: None,
                message: "WS handshake read timeout".to_owned(),
            })?
            .map_err(|err| WsError {
                status_code: None,
                message: format!("WS handshake read failed: {err}"),
            })?;

        let trimmed_status = status_line.trim();
        let status_code = trimmed_status
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        // Drain headers cleanly until blank line (bounded line count).
        for _ in 0..MAX_HEADER_LINES {
            let mut line = String::new();
            let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut line))
                .await
                .map_err(|_| WsError {
                    status_code: None,
                    message: "WS header read timeout".to_owned(),
                })?
                .map_err(|err| WsError {
                    status_code: None,
                    message: format!("WS header read failed: {err}"),
                })?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }

        if status_code != 101 {
            return Err(WsError {
                status_code: Some(status_code),
                message: format!("expected 101 Switching Protocols, got '{trimmed_status}'"),
            });
        }

        Ok(Self {
            stream: reader,
            closed: false,
            frag: Vec::new(),
        })
    }

    /// Sends one client-masked binary WebSocket frame.
    pub async fn send_binary(&mut self, payload: &[u8]) -> Result<(), WsError> {
        if self.closed {
            return Err(WsError {
                status_code: None,
                message: "WebSocket is closed".to_owned(),
            });
        }
        let frame = encode_client_frame(OP_BINARY, payload);
        self.stream
            .get_mut()
            .write_all(&frame)
            .await
            .map_err(|err| WsError {
                status_code: None,
                message: format!("WS send failed: {err}"),
            })?;
        Ok(())
    }

    /// Reads the next complete binary/text WebSocket message, transparently responding to `PING`.
    /// Returns `Ok(None)` when the peer closes the WebSocket cleanly.
    pub async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, WsError> {
        while !self.closed {
            let Some((opcode, fin, payload)) = self.read_raw_frame().await? else {
                self.closed = true;
                return Ok(None);
            };

            match opcode {
                OP_CLOSE => {
                    self.closed = true;
                    let close_code = if payload.len() >= 2 {
                        &payload[..2]
                    } else {
                        &[]
                    };
                    let close_frame = encode_client_frame(OP_CLOSE, close_code);
                    let _ = self.stream.get_mut().write_all(&close_frame).await;
                    return Ok(None);
                }
                OP_PING => {
                    let pong = encode_client_frame(OP_PONG, &payload);
                    let _ = self.stream.get_mut().write_all(&pong).await;
                }
                OP_PONG => {}
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if fin && self.frag.is_empty() {
                        return Ok(Some(payload));
                    }
                    self.frag.extend_from_slice(&payload);
                    if self.frag.len() > MAX_MESSAGE_LEN {
                        return Err(WsError {
                            status_code: None,
                            message: format!(
                                "WS fragmented message exceeded {} bytes",
                                MAX_MESSAGE_LEN
                            ),
                        });
                    }
                    if fin {
                        return Ok(Some(std::mem::take(&mut self.frag)));
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Sends a close frame and shuts down the underlying stream.
    pub async fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let frame = encode_client_frame(OP_CLOSE, &[]);
            let _ = self.stream.get_mut().write_all(&frame).await;
        }
        let _ = self.stream.get_mut().shutdown().await;
    }

    async fn read_raw_frame(&mut self) -> Result<Option<(u8, bool, Vec<u8>)>, WsError> {
        let mut hdr = [0u8; 2];
        match self.stream.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => {
                return Err(WsError {
                    status_code: None,
                    message: format!("WS frame header read failed: {err}"),
                });
            }
        }

        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_tag = hdr[1] & 0x7F;

        let payload_len: usize = match len_tag {
            0..=125 => usize::from(len_tag),
            126 => {
                let mut ext = [0u8; 2];
                self.stream
                    .read_exact(&mut ext)
                    .await
                    .map_err(|err| WsError {
                        status_code: None,
                        message: format!("WS extended 16-bit length read failed: {err}"),
                    })?;
                usize::from(u16::from_be_bytes(ext))
            }
            _ => {
                let mut ext = [0u8; 8];
                self.stream
                    .read_exact(&mut ext)
                    .await
                    .map_err(|err| WsError {
                        status_code: None,
                        message: format!("WS extended 64-bit length read failed: {err}"),
                    })?;
                let raw = u64::from_be_bytes(ext);
                usize::try_from(raw).map_err(|_| WsError {
                    status_code: None,
                    message: "WS 64-bit length overflow".to_owned(),
                })?
            }
        };

        if payload_len > MAX_MESSAGE_LEN {
            return Err(WsError {
                status_code: None,
                message: format!("WS frame too large: {payload_len} bytes"),
            });
        }

        let mask_key = if masked {
            let mut key = [0u8; 4];
            self.stream
                .read_exact(&mut key)
                .await
                .map_err(|err| WsError {
                    status_code: None,
                    message: format!("WS mask key read failed: {err}"),
                })?;
            Some(key)
        } else {
            None
        };

        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.stream
                .read_exact(&mut payload)
                .await
                .map_err(|err| WsError {
                    status_code: None,
                    message: format!("WS payload read failed: {err}"),
                })?;
        }
        if let Some(key) = mask_key {
            apply_mask(&mut payload, key);
        }

        Ok(Some((opcode, fin, payload)))
    }
}

/// Encodes one RFC 6455 masked client frame.
#[must_use]
pub fn encode_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    encode_frame_with_mask(opcode, payload, Some(mask))
}

#[must_use]
fn encode_frame_with_mask(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    let mut out = Vec::with_capacity(len + 14);
    out.push(0x80 | (opcode & 0x0F));

    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if let Some(key) = mask {
        out.extend_from_slice(&key);
        let start = out.len();
        out.extend_from_slice(payload);
        apply_mask(&mut out[start..], key);
    } else {
        out.extend_from_slice(payload);
    }

    out
}

fn apply_mask(data: &mut [u8], key: [u8; 4]) {
    for (idx, byte) in data.iter_mut().enumerate() {
        *byte ^= key[idx & 3];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ws_handshake_and_binary_frame_roundtrip_over_duplex() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server_io);
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line).await;
            assert!(req_line.starts_with("GET /apiws HTTP/1.1"));
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap_or(0);
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: binary\r\n\r\n";
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;

            // Read client masked binary frame and echo back as unmasked binary frame.
            let mut hdr = [0u8; 2];
            let _ = reader.read_exact(&mut hdr).await;
            let len = usize::from(hdr[1] & 0x7F);
            let mut mask = [0u8; 4];
            let _ = reader.read_exact(&mut mask).await;
            let mut body = vec![0u8; len];
            let _ = reader.read_exact(&mut body).await;
            apply_mask(&mut body, mask);
            assert_eq!(body, b"mtproto-init-payload");

            let reply = encode_frame_with_mask(OP_BINARY, b"dc-reply-frame", None);
            let _ = reader.get_mut().write_all(&reply).await;
        });

        let ws_res =
            RawWsClient::handshake_over_stream(client_io, "kws2.web.telegram.org", "/apiws").await;
        assert!(ws_res.is_ok());
        let Ok(mut ws) = ws_res else {
            return;
        };

        assert!(ws.send_binary(b"mtproto-init-payload").await.is_ok());
        let got = ws.recv_binary().await;
        assert!(got.is_ok());
        assert_eq!(got.ok().flatten().as_deref(), Some(&b"dc-reply-frame"[..]));
        ws.close().await;
        let _ = server_task.await;
    }
}
