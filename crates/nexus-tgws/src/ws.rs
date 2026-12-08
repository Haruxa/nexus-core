//! Minimal RFC 6455 TLS/plain WebSocket client targeting Telegram's `/apiws` endpoints
//! (both direct `kws{dc}.web.telegram.org` over TLS 443 and Cloudflare Proxy endpoints
//! `kws{dc}.{cf_domain}` over TLS 443 or HTTP 80 fallback).

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rand::RngCore;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, Chain,
    ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_native_tls::TlsStream;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

/// Error returned while opening or operating a Telegram WebSocket connection.
#[derive(Debug)]
pub struct WsError {
    pub status_code: Option<u16>,
    pub is_timeout: bool,
    pub message: String,
}

impl WsError {
    fn timeout(message: impl Into<String>) -> Self {
        Self {
            status_code: None,
            is_timeout: true,
            message: message.into(),
        }
    }

    fn io(message: impl Into<String>) -> Self {
        Self {
            status_code: None,
            is_timeout: false,
            message: message.into(),
        }
    }

    fn http(status_code: u16, message: impl Into<String>) -> Self {
        Self {
            status_code: Some(status_code),
            is_timeout: false,
            message: message.into(),
        }
    }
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

/// Unified RFC 6455 WebSocket stream over either TLS (port 443) or plain TCP (port 80).
#[derive(Debug)]
pub enum WsStream {
    Tls(Box<RawWsClient<TlsStream<TcpStream>>>),
    Plain(RawWsClient<TcpStream>),
}

/// Independent cancel-safe read half of a split `WsStream`.
#[derive(Debug)]
pub enum WsReader {
    Tls(Box<RawWsReader<TlsStream<TcpStream>>>),
    Plain(RawWsReader<TcpStream>),
}

/// Independent cloneable write half of a split `WsStream` (atomic frame writes + flush).
#[derive(Debug, Clone)]
pub enum WsWriter {
    Tls(Arc<Mutex<RawWsWriter<TlsStream<TcpStream>>>>),
    Plain(Arc<Mutex<RawWsWriter<TcpStream>>>),
}

/// Read half of a generic `RawWsClient<S>`, preserving any leftover bytes buffered during handshake.
pub struct RawWsReader<S> {
    reader: BufReader<Chain<Cursor<Vec<u8>>, ReadHalf<S>>>,
    closed: bool,
    frag: Vec<u8>,
}

impl<S> std::fmt::Debug for RawWsReader<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawWsReader")
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// Write half of a generic `RawWsClient<S>`.
pub struct RawWsWriter<S> {
    writer: WriteHalf<S>,
    closed: bool,
}

impl<S> std::fmt::Debug for RawWsWriter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawWsWriter")
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl WsStream {
    /// Splits this WebSocket into independent full-duplex reader and writer halves so concurrent
    /// uploads never cancel an in-flight frame read (avoiding `tokio::select!` cancel-safety bugs).
    #[must_use]
    pub fn into_split(self) -> (WsReader, WsWriter) {
        match self {
            Self::Tls(ws) => {
                let (r, w) = ws.into_split();
                (
                    WsReader::Tls(Box::new(r)),
                    WsWriter::Tls(Arc::new(Mutex::new(w))),
                )
            }
            Self::Plain(ws) => {
                let (r, w) = ws.into_split();
                (WsReader::Plain(r), WsWriter::Plain(Arc::new(Mutex::new(w))))
            }
        }
    }

    /// Sends one client-masked binary WebSocket frame.
    pub async fn send_binary(&mut self, payload: &[u8]) -> Result<(), WsError> {
        match self {
            Self::Tls(ws) => ws.send_binary(payload).await,
            Self::Plain(ws) => ws.send_binary(payload).await,
        }
    }

    /// Reads the next complete binary/text WebSocket message, transparently handling `PING`.
    pub async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, WsError> {
        match self {
            Self::Tls(ws) => ws.recv_binary().await,
            Self::Plain(ws) => ws.recv_binary().await,
        }
    }

    /// Sends a close frame and shuts down the underlying stream.
    pub async fn close(&mut self) {
        match self {
            Self::Tls(ws) => ws.close().await,
            Self::Plain(ws) => ws.close().await,
        }
    }
}

impl WsWriter {
    /// Sends one client-masked binary WebSocket frame and flushes the stream.
    pub async fn send_binary(&self, payload: &[u8]) -> Result<(), WsError> {
        match self {
            Self::Tls(w) => w.lock().await.send_frame(OP_BINARY, payload).await,
            Self::Plain(w) => w.lock().await.send_frame(OP_BINARY, payload).await,
        }
    }

    /// Sends a CLOSE frame (with optional 2-byte status code) and shuts down the write half.
    pub async fn close_with_code(&self, code: &[u8]) {
        match self {
            Self::Tls(w) => w.lock().await.close_with_code(code).await,
            Self::Plain(w) => w.lock().await.close_with_code(code).await,
        }
    }
}

impl WsReader {
    /// Reads the next complete binary/text WebSocket message without ever being interrupted
    /// by concurrent uploads. Automatically replies to `PING` and `CLOSE` using `writer`.
    pub async fn recv_binary(&mut self, writer: &WsWriter) -> Result<Option<Vec<u8>>, WsError> {
        match (self, writer) {
            (Self::Tls(r), WsWriter::Tls(w)) => r.recv_binary(w).await,
            (Self::Plain(r), WsWriter::Plain(w)) => r.recv_binary(w).await,
            _ => Err(WsError::io("mismatched WsReader/WsWriter variants")),
        }
    }
}

impl<S> RawWsWriter<S>
where
    S: AsyncWrite + Unpin,
{
    pub async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), WsError> {
        if self.closed {
            return Err(WsError::io("WebSocket is closed"));
        }
        let frame = encode_client_frame(opcode, payload);
        self.writer
            .write_all(&frame)
            .await
            .map_err(|err| WsError::io(format!("WS send failed: {err}")))?;
        self.writer
            .flush()
            .await
            .map_err(|err| WsError::io(format!("WS flush failed: {err}")))?;
        Ok(())
    }

    pub async fn close_with_code(&mut self, code: &[u8]) {
        if !self.closed {
            self.closed = true;
            let frame = encode_client_frame(OP_CLOSE, code);
            let _ = self.writer.write_all(&frame).await;
            let _ = self.writer.flush().await;
        }
        let _ = self.writer.shutdown().await;
    }
}

impl<S> RawWsReader<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub async fn recv_binary(
        &mut self,
        writer: &Arc<Mutex<RawWsWriter<S>>>,
    ) -> Result<Option<Vec<u8>>, WsError> {
        while !self.closed {
            let Some((opcode, fin, payload)) = read_raw_frame_from(&mut self.reader).await? else {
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
                    writer.lock().await.close_with_code(close_code).await;
                    return Ok(None);
                }
                OP_PING => {
                    let _ = writer.lock().await.send_frame(OP_PONG, &payload).await;
                }
                OP_PONG => {}
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if fin && self.frag.is_empty() {
                        return Ok(Some(payload));
                    }
                    self.frag.extend_from_slice(&payload);
                    if self.frag.len() > MAX_MESSAGE_LEN {
                        return Err(WsError::io(format!(
                            "WS fragmented message exceeded {MAX_MESSAGE_LEN} bytes"
                        )));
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
}

impl RawWsClient<TlsStream<TcpStream>> {
    /// Connects over TLS to `connect_ip:443` with TLS SNI and HTTP `Host` set to `domain`,
    /// then performs an RFC 6455 WebSocket upgrade on `path` (`Sec-WebSocket-Protocol: binary`).
    pub async fn connect_tls(connect_ip: &str, domain: &str, path: &str) -> Result<Self, WsError> {
        Self::connect_tls_timeout(connect_ip, domain, path, HANDSHAKE_TIMEOUT).await
    }

    /// Connects over TLS to `connect_host:443` with an explicit handshake timeout.
    pub async fn connect_tls_timeout(
        connect_host: &str,
        domain: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<Self, WsError> {
        let addr = format!("{connect_host}:443");
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| WsError::timeout(format!("TCP connect timeout to {addr}")))?
            .map_err(|err| WsError::io(format!("TCP connect failed to {addr}: {err}")))?;
        let _ = tcp.set_nodelay(true);

        let connector = native_tls::TlsConnector::new()
            .map_err(|err| WsError::io(format!("TLS connector init failed: {err}")))?;
        let tls_connector = tokio_native_tls::TlsConnector::from(connector);

        let tls = tokio::time::timeout(timeout, tls_connector.connect(domain, tcp))
            .await
            .map_err(|_| WsError::timeout(format!("TLS handshake timeout for {domain}")))?
            .map_err(|err| WsError::io(format!("TLS handshake failed for {domain}: {err}")))?;

        Self::handshake_over_stream_timeout(tls, domain, path, timeout).await
    }
}

impl RawWsClient<TcpStream> {
    /// Connects over plain TCP to `connect_host:port` (typically port 80 for CF-proxy HTTP fallback)
    /// and performs an RFC 6455 WebSocket upgrade with `Host: {domain}`.
    pub async fn connect_plain_timeout(
        connect_host: &str,
        port: u16,
        domain: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<Self, WsError> {
        let addr = format!("{connect_host}:{port}");
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| WsError::timeout(format!("TCP connect timeout to {addr}")))?
            .map_err(|err| WsError::io(format!("TCP connect failed to {addr}: {err}")))?;
        let _ = tcp.set_nodelay(true);

        Self::handshake_over_stream_timeout(tcp, domain, path, timeout).await
    }
}

impl<S> RawWsClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Performs the HTTP/1.1 WebSocket upgrade handshake over an arbitrary stream.
    pub async fn handshake_over_stream(
        stream: S,
        domain: &str,
        path: &str,
    ) -> Result<Self, WsError> {
        Self::handshake_over_stream_timeout(stream, domain, path, HANDSHAKE_TIMEOUT).await
    }

    /// Performs the HTTP/1.1 WebSocket upgrade handshake over an arbitrary stream with an explicit timeout.
    pub async fn handshake_over_stream_timeout(
        mut stream: S,
        domain: &str,
        path: &str,
        timeout: Duration,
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

        tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| WsError::timeout("WS handshake write timeout"))?
            .map_err(|err| WsError::io(format!("WS handshake write failed: {err}")))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        tokio::time::timeout(timeout, reader.read_line(&mut status_line))
            .await
            .map_err(|_| WsError::timeout("WS handshake read timeout"))?
            .map_err(|err| WsError::io(format!("WS handshake read failed: {err}")))?;

        let trimmed_status = status_line.trim();
        let status_code = trimmed_status
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        // Drain headers cleanly until blank line (bounded line count).
        for _ in 0..MAX_HEADER_LINES {
            let mut line = String::new();
            let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
                .await
                .map_err(|_| WsError::timeout("WS header read timeout"))?
                .map_err(|err| WsError::io(format!("WS header read failed: {err}")))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }

        if status_code != 101 {
            return Err(WsError::http(
                status_code,
                format!("expected 101 Switching Protocols, got '{trimmed_status}'"),
            ));
        }

        Ok(Self {
            stream: reader,
            closed: false,
            frag: Vec::new(),
        })
    }

    /// Splits this WebSocket client into independent read and write halves, preserving
    /// any bytes already buffered in `BufReader` during the HTTP 101 handshake.
    #[must_use]
    pub fn into_split(self) -> (RawWsReader<S>, RawWsWriter<S>) {
        let leftover = self.stream.buffer().to_vec();
        let inner = self.stream.into_inner();
        let (read_half, write_half) = tokio::io::split(inner);
        let chained = Cursor::new(leftover).chain(read_half);
        (
            RawWsReader {
                reader: BufReader::with_capacity(64 * 1024, chained),
                closed: self.closed,
                frag: self.frag,
            },
            RawWsWriter {
                writer: write_half,
                closed: self.closed,
            },
        )
    }

    /// Sends one client-masked binary WebSocket frame.
    pub async fn send_binary(&mut self, payload: &[u8]) -> Result<(), WsError> {
        if self.closed {
            return Err(WsError::io("WebSocket is closed"));
        }
        let frame = encode_client_frame(OP_BINARY, payload);
        self.stream
            .get_mut()
            .write_all(&frame)
            .await
            .map_err(|err| WsError::io(format!("WS send failed: {err}")))?;
        self.stream
            .get_mut()
            .flush()
            .await
            .map_err(|err| WsError::io(format!("WS flush failed: {err}")))?;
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
                        return Err(WsError::io(format!(
                            "WS fragmented message exceeded {MAX_MESSAGE_LEN} bytes"
                        )));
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
        read_raw_frame_from(&mut self.stream).await
    }
}

async fn read_raw_frame_from<R>(reader: &mut R) -> Result<Option<(u8, bool, Vec<u8>)>, WsError>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0u8; 2];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => {
            return Err(WsError::io(format!("WS frame header read failed: {err}")));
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
            reader.read_exact(&mut ext).await.map_err(|err| {
                WsError::io(format!("WS extended 16-bit length read failed: {err}"))
            })?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await.map_err(|err| {
                WsError::io(format!("WS extended 64-bit length read failed: {err}"))
            })?;
            let raw = u64::from_be_bytes(ext);
            usize::try_from(raw).map_err(|_| WsError::io("WS 64-bit length overflow"))?
        }
    };

    if payload_len > MAX_MESSAGE_LEN {
        return Err(WsError::io(format!(
            "WS frame too large: {payload_len} bytes"
        )));
    }

    let mask_key = if masked {
        let mut key = [0u8; 4];
        reader
            .read_exact(&mut key)
            .await
            .map_err(|err| WsError::io(format!("WS mask key read failed: {err}")))?;
        Some(key)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|err| WsError::io(format!("WS payload read failed: {err}")))?;
    }
    if let Some(key) = mask_key {
        apply_mask(&mut payload, key);
    }

    Ok(Some((opcode, fin, payload)))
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

    #[tokio::test]
    async fn ws_plain_connect_roundtrip_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else {
            return;
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        assert!(port > 0);

        let server = tokio::spawn(async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let mut reader = BufReader::new(sock);
            let mut host_seen = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap_or(0);
                if line
                    .to_ascii_lowercase()
                    .starts_with("host: kws2.example.co.uk")
                {
                    host_seen = true;
                }
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            assert!(host_seen);
            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: binary\r\n\r\n";
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;

            let mut hdr = [0u8; 2];
            if reader.read_exact(&mut hdr).await.is_ok() {
                let len = usize::from(hdr[1] & 0x7F);
                let mut mask = [0u8; 4];
                let _ = reader.read_exact(&mut mask).await;
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body).await;
                apply_mask(&mut body, mask);
                let reply = encode_frame_with_mask(OP_BINARY, &body, None);
                let _ = reader.get_mut().write_all(&reply).await;
            }
        });

        let ws = RawWsClient::connect_plain_timeout(
            "127.0.0.1",
            port,
            "kws2.example.co.uk",
            "/apiws",
            Duration::from_secs(3),
        )
        .await;
        assert!(ws.is_ok());
        if let Ok(client) = ws {
            let mut stream = WsStream::Plain(client);
            assert!(stream.send_binary(b"cf-plain-ping").await.is_ok());
            let echoed = stream.recv_binary().await;
            assert_eq!(
                echoed.ok().flatten().as_deref(),
                Some(&b"cf-plain-ping"[..])
            );
            stream.close().await;
        }
        let _ = server.await;
    }

    #[tokio::test]
    async fn full_duplex_split_handles_concurrent_large_media_and_uploads_without_corruption() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else {
            return;
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);

        const CHUNK_COUNT: usize = 64;
        const CHUNK_SIZE: usize = 16 * 1024;

        let server = tokio::spawn(async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let mut reader = BufReader::new(sock);
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap_or(0);
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: binary\r\n\r\n";
            let _ = reader.get_mut().write_all(resp.as_bytes()).await;

            let inner = reader.into_inner();
            let (mut srv_r, mut srv_w) = tokio::io::split(inner);

            // Blast 64 large 16 KiB binary frames (1 MiB total) to the client simultaneously
            // while receiving 64 upload frames from the client.
            let send_task = tokio::spawn(async move {
                for i in 0..CHUNK_COUNT {
                    let payload = vec![u8::try_from(i & 0xFF).unwrap_or(0); CHUNK_SIZE];
                    let frame = encode_frame_with_mask(OP_BINARY, &payload, None);
                    // Drip-feed header and body separately to maximize mid-frame concurrency.
                    let _ = srv_w.write_all(&frame[..4]).await;
                    tokio::task::yield_now().await;
                    let _ = srv_w.write_all(&frame[4..]).await;
                }
                let close = encode_frame_with_mask(OP_CLOSE, &[], None);
                let _ = srv_w.write_all(&close).await;
            });

            let recv_task = tokio::spawn(async move {
                let mut received = 0usize;
                let mut buf_r = BufReader::new(&mut srv_r);
                while let Ok(Some((op, _fin, body))) = read_raw_frame_from(&mut buf_r).await {
                    if op == OP_BINARY {
                        assert_eq!(body.len(), 64);
                        received += 1;
                    } else if op == OP_CLOSE {
                        break;
                    }
                }
                received
            });

            let _ = send_task.await;
            let got_uploads = recv_task.await.unwrap_or(0);
            assert_eq!(got_uploads, CHUNK_COUNT);
        });

        let ws = RawWsClient::connect_plain_timeout(
            "127.0.0.1",
            port,
            "kws2.example.co.uk",
            "/apiws",
            Duration::from_secs(3),
        )
        .await;
        assert!(ws.is_ok());
        let Ok(client) = ws else {
            return;
        };
        let (mut ws_reader, ws_writer) = WsStream::Plain(client).into_split();

        let writer_up = ws_writer.clone();
        let up_task = tokio::spawn(async move {
            for i in 0..CHUNK_COUNT {
                let msg = vec![u8::try_from((i + 1) & 0xFF).unwrap_or(1); 64];
                assert!(writer_up.send_binary(&msg).await.is_ok());
                tokio::task::yield_now().await;
            }
        });

        let writer_down = ws_writer.clone();
        let down_task = tokio::spawn(async move {
            let mut count = 0usize;
            while let Ok(Some(data)) = ws_reader.recv_binary(&writer_down).await {
                assert_eq!(data.len(), CHUNK_SIZE);
                let expected_byte = u8::try_from(count & 0xFF).unwrap_or(0);
                assert!(data.iter().all(|b| *b == expected_byte));
                count += 1;
            }
            count
        });

        let _ = up_task.await;
        let downloaded = down_task.await.unwrap_or(0);
        assert_eq!(downloaded, CHUNK_COUNT);
        ws_writer.close_with_code(&[]).await;
        let _ = server.await;
    }
}
