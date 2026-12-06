//! Managed loopback Telegram MTProto-over-WebSocket proxy service.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nexus_types::NexusError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore, watch};

use crate::mtproto::{HANDSHAKE_LEN, MsgSplitter, accept_client_handshake};
use crate::ws::RawWsClient;

pub const DEFAULT_TGWS_PORT: u16 = 1443;
const MAX_CONCURRENT_CLIENTS: usize = 128;
const CLIENT_READ_BUF: usize = 32 * 1024;
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_FALLBACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Persistent configuration for the built-in Telegram WS proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgWsConfig {
    pub port: u16,
    pub secret_hex: String,
    pub tcp_fallback: bool,
    pub dc_redirects: BTreeMap<u16, String>,
}

impl Default for TgWsConfig {
    fn default() -> Self {
        let mut dc_redirects = BTreeMap::new();
        dc_redirects.insert(2, "149.154.167.220".to_owned());
        dc_redirects.insert(4, "149.154.167.220".to_owned());
        Self {
            port: DEFAULT_TGWS_PORT,
            secret_hex: generate_secret_hex(),
            tcp_fallback: true,
            dc_redirects,
        }
    }
}

impl TgWsConfig {
    /// Validates loopback port and 32-hex-char MTProto secret.
    pub fn validate(&self) -> Result<[u8; 16], NexusError> {
        if self.port != 0 && self.port < 1024 {
            return Err(NexusError::validation(
                "порт TG WS Proxy должен быть в диапазоне 1024..65535",
            ));
        }
        decode_secret_hex(&self.secret_hex).ok_or_else(|| {
            NexusError::validation("секрет TG WS Proxy должен состоять ровно из 32 hex-символов")
        })
    }

    #[must_use]
    pub fn secret_dd(&self) -> String {
        format!("dd{}", self.secret_hex)
    }

    #[must_use]
    pub fn tg_link(&self, active_port: u16) -> String {
        format!(
            "tg://proxy?server=127.0.0.1&port={active_port}&secret=dd{}",
            self.secret_hex
        )
    }

    #[must_use]
    pub fn tme_link(&self, active_port: u16) -> String {
        format!(
            "https://t.me/proxy?server=127.0.0.1&port={active_port}&secret=dd{}",
            self.secret_hex
        )
    }
}

/// Live status and counters exposed by `GET /v1/tgws/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgWsStatus {
    pub running: bool,
    pub listen_addr: String,
    pub port: u16,
    pub secret_dd: String,
    pub tg_link: String,
    pub tme_link: String,
    pub tcp_fallback: bool,
    pub dc_redirects: BTreeMap<u16, String>,
    pub connections_total: u64,
    pub connections_active: u64,
    pub connections_ws: u64,
    pub connections_tcp_fallback: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_error: Option<String>,
}

/// Optional structured log callback wired into Nexus Core logs (never receives secrets).
pub type TgWsLogSink = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Default)]
struct TgWsCounters {
    connections_total: AtomicU64,
    connections_active: AtomicU64,
    connections_ws: AtomicU64,
    connections_tcp_fallback: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

struct RunningHandle {
    bound_port: u16,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Thread-safe controller for the built-in loopback Telegram WS proxy.
pub struct TgWsService {
    config: RwLock<TgWsConfig>,
    config_path: Option<PathBuf>,
    counters: Arc<TgWsCounters>,
    last_error: Arc<RwLock<Option<String>>>,
    running: Mutex<Option<RunningHandle>>,
}

impl std::fmt::Debug for TgWsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TgWsService")
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

impl TgWsService {
    /// Creates a service loading persisted settings from `config_path` if present.
    #[must_use]
    pub fn new(config_path: Option<PathBuf>) -> Self {
        let loaded = config_path
            .as_deref()
            .and_then(load_config_from_path)
            .unwrap_or_default();
        if let Some(ref path) = config_path {
            let _ = save_config_to_path(path, &loaded);
        }
        Self {
            config: RwLock::new(loaded),
            config_path,
            counters: Arc::new(TgWsCounters::default()),
            last_error: Arc::new(RwLock::new(None)),
            running: Mutex::new(None),
        }
    }

    /// Returns default per-user config path (`%LOCALAPPDATA%\NexusCore\tgws.json`).
    #[must_use]
    pub fn default_config_path() -> Option<PathBuf> {
        let local = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(local).join("NexusCore").join("tgws.json"))
    }

    /// Returns current honest status & metrics snapshot.
    pub async fn status(&self) -> TgWsStatus {
        let cfg = self.config.read().await.clone();
        let guard = self.running.lock().await;
        let (running, active_port) = match guard.as_ref() {
            Some(handle) if !handle.task.is_finished() => (true, handle.bound_port),
            _ => (false, cfg.port),
        };
        drop(guard);

        let last_error = self.last_error.read().await.clone();
        TgWsStatus {
            running,
            listen_addr: format!("127.0.0.1:{active_port}"),
            port: active_port,
            secret_dd: cfg.secret_dd(),
            tg_link: cfg.tg_link(active_port),
            tme_link: cfg.tme_link(active_port),
            tcp_fallback: cfg.tcp_fallback,
            dc_redirects: cfg.dc_redirects,
            connections_total: self.counters.connections_total.load(Ordering::Relaxed),
            connections_active: self.counters.connections_active.load(Ordering::Relaxed),
            connections_ws: self.counters.connections_ws.load(Ordering::Relaxed),
            connections_tcp_fallback: self
                .counters
                .connections_tcp_fallback
                .load(Ordering::Relaxed),
            bytes_up: self.counters.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.counters.bytes_down.load(Ordering::Relaxed),
            last_error,
        }
    }

    /// Starts (or restarts with updated settings) the loopback TG WS proxy listener.
    pub async fn start(
        &self,
        port_override: Option<u16>,
        tcp_fallback_override: Option<bool>,
        log_sink: Option<TgWsLogSink>,
    ) -> Result<TgWsStatus, NexusError> {
        // Stop any existing listener first so port/settings changes apply cleanly.
        self.stop(log_sink.clone()).await;

        let mut cfg = self.config.write().await;
        if let Some(port) = port_override {
            cfg.port = port;
        }
        if let Some(fb) = tcp_fallback_override {
            cfg.tcp_fallback = fb;
        }
        let secret = cfg.validate()?;
        if let Some(ref path) = self.config_path {
            let _ = save_config_to_path(path, &cfg);
        }
        let snapshot_cfg = cfg.clone();
        drop(cfg);

        let bind_addr = format!("127.0.0.1:{}", snapshot_cfg.port);
        let listener = TcpListener::bind(&bind_addr).await.map_err(|err| {
            let msg = format!("Не удалось открыть локальный порт {bind_addr}: {err}");
            NexusError::Internal(msg)
        })?;
        let bound_port = listener
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(snapshot_cfg.port);

        *self.last_error.write().await = None;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let counters = Arc::clone(&self.counters);
        let last_error = Arc::clone(&self.last_error);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
        let sink_for_loop = log_sink.clone();

        if let Some(ref sink) = log_sink {
            sink(
                "INFO",
                &format!("TG WS Proxy запущен на 127.0.0.1:{bound_port} (MTProto -> WSS)"),
            );
        }

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    if let Some(ref sink) = sink_for_loop {
                                        sink("WARN", "TG WS Proxy: достигнут лимит одновременных подключений");
                                    }
                                    continue;
                                };
                                let cfg_c = snapshot_cfg.clone();
                                let counters_c = Arc::clone(&counters);
                                let last_err_c = Arc::clone(&last_error);
                                let sink_c = sink_for_loop.clone();
                                let mut client_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    counters_c.connections_total.fetch_add(1, Ordering::Relaxed);
                                    counters_c.connections_active.fetch_add(1, Ordering::Relaxed);
                                    let res = handle_client(
                                        stream,
                                        secret,
                                        &cfg_c,
                                        &counters_c,
                                        sink_c.as_ref(),
                                        &mut client_shutdown,
                                    )
                                    .await;
                                    if let Err(err) = res {
                                        *last_err_c.write().await = Some(err.clone());
                                        if let Some(ref sink) = sink_c {
                                            sink("WARN", &format!("[{peer}] {err}"));
                                        }
                                    }
                                    counters_c.connections_active.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            Err(err) => {
                                let msg = format!("Ошибка accept TG WS Proxy: {err}");
                                *last_error.write().await = Some(msg.clone());
                                if let Some(ref sink) = sink_for_loop {
                                    sink("ERR", &msg);
                                }
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                        }
                    }
                }
            }
        });

        let mut guard = self.running.lock().await;
        *guard = Some(RunningHandle {
            bound_port,
            shutdown_tx,
            task,
        });
        drop(guard);

        Ok(self.status().await)
    }

    /// Stops the proxy listener and cancels active tasks gracefully.
    pub async fn stop(&self, log_sink: Option<TgWsLogSink>) -> TgWsStatus {
        let handle = self.running.lock().await.take();
        if let Some(running) = handle {
            let _ = running.shutdown_tx.send(true);
            running.task.abort();
            let _ = running.task.await;
            if let Some(ref sink) = log_sink {
                sink(
                    "INFO",
                    &format!("TG WS Proxy остановлен (порт {})", running.bound_port),
                );
            }
        }
        self.status().await
    }

    /// Generates a new random 16-byte MTProto secret and restarts the proxy if it was running.
    pub async fn regenerate_secret(
        &self,
        log_sink: Option<TgWsLogSink>,
    ) -> Result<TgWsStatus, NexusError> {
        let was_running = {
            let guard = self.running.lock().await;
            guard.as_ref().is_some_and(|h| !h.task.is_finished())
        };

        {
            let mut cfg = self.config.write().await;
            cfg.secret_hex = generate_secret_hex();
            if let Some(ref path) = self.config_path {
                let _ = save_config_to_path(path, &cfg);
            }
        }

        if let Some(ref sink) = log_sink {
            sink("INFO", "Сгенерирован новый секрет TG WS Proxy");
        }

        if was_running {
            self.start(None, None, log_sink).await
        } else {
            Ok(self.status().await)
        }
    }
}

async fn handle_client(
    mut stream: TcpStream,
    secret: [u8; 16],
    cfg: &TgWsConfig,
    counters: &TgWsCounters,
    log_sink: Option<&TgWsLogSink>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);

    let mut handshake = [0u8; HANDSHAKE_LEN];
    tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut handshake))
        .await
        .map_err(|_| "Таймаут ожидания MTProto handshake".to_owned())?
        .map_err(|err| format!("Клиент закрыл соединение до handshake: {err}"))?;

    let Some(mut established) = accept_client_handshake(&handshake, &secret) else {
        return Err("Неверный MTProto handshake или несовпадающий секрет".to_owned());
    };

    let dc_id = established.info.dc_id;
    let is_media = established.info.is_media;
    let target_ip = resolve_dc_ip(dc_id, &cfg.dc_redirects);
    let domains = ws_domains_for_dc(dc_id, is_media);

    // Try WebSocket bridge over TLS first.
    let mut connected_ws: Option<(RawWsClient, String)> = None;
    let mut last_ws_err: Option<String> = None;

    if let Some(ref ip) = target_ip {
        for domain in &domains {
            match RawWsClient::connect_tls(ip, domain, "/apiws").await {
                Ok(ws) => {
                    connected_ws = Some((ws, domain.clone()));
                    break;
                }
                Err(err) => {
                    last_ws_err = Some(format!("{domain} ({ip}): {err}"));
                }
            }
        }
    } else {
        last_ws_err = Some(format!("неизвестный Telegram DC{dc_id}"));
    }

    if let Some((mut ws, domain)) = connected_ws {
        counters.connections_ws.fetch_add(1, Ordering::Relaxed);
        if let Some(sink) = log_sink {
            sink(
                "INFO",
                &format!(
                    "TG WS: DC{dc_id}{} -> wss://{domain}/apiws",
                    if is_media { "m" } else { "" }
                ),
            );
        }

        ws.send_binary(&established.relay_init)
            .await
            .map_err(|err| format!("Ошибка отправки relay init в WS: {err}"))?;
        counters
            .bytes_up
            .fetch_add(HANDSHAKE_LEN as u64, Ordering::Relaxed);

        let mut splitter = MsgSplitter::new(established.info.transport);
        let mut read_buf = vec![0u8; CLIENT_READ_BUF];

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                clt_res = stream.read(&mut read_buf) => {
                    match clt_res {
                        Ok(0) => {
                            if let Some(tail) = splitter.flush() {
                                let _ = ws.send_binary(&tail).await;
                                counters.bytes_up.fetch_add(tail.len() as u64, Ordering::Relaxed);
                            }
                            break;
                        }
                        Ok(n) => {
                            let mut plain = read_buf[..n].to_vec();
                            established.crypto.decrypt_from_client(&mut plain);
                            let mut cipher = plain.clone();
                            established.crypto.encrypt_to_telegram(&mut cipher);

                            let frames = splitter.split(&cipher, &plain);
                            for frame in frames {
                                ws.send_binary(&frame)
                                    .await
                                    .map_err(|err| format!("WS upload error: {err}"))?;
                                counters.bytes_up.fetch_add(frame.len() as u64, Ordering::Relaxed);
                            }
                        }
                        Err(err) => {
                            return Err(format!("Ошибка чтения от Telegram-клиента: {err}"));
                        }
                    }
                }
                ws_res = ws.recv_binary() => {
                    match ws_res {
                        Ok(Some(mut data)) => {
                            if !data.is_empty() {
                                established.crypto.decrypt_from_telegram(&mut data);
                                established.crypto.encrypt_to_client(&mut data);
                                stream
                                    .write_all(&data)
                                    .await
                                    .map_err(|err| format!("Ошибка записи клиенту Telegram: {err}"))?;
                                counters.bytes_down.fetch_add(data.len() as u64, Ordering::Relaxed);
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            return Err(format!("WS download error: {err}"));
                        }
                    }
                }
            }
        }

        ws.close().await;
        return Ok(());
    }

    // Optional TCP fallback to direct Telegram DC:443 when WS is unavailable.
    if cfg.tcp_fallback
        && let Some(ip) = default_dc_ip(dc_id).map(str::to_owned).or(target_ip)
    {
        let addr = format!("{ip}:443");
        let mut upstream = tokio::time::timeout(TCP_FALLBACK_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("WS недоступен, таймаут TCP fallback к {addr}"))?
            .map_err(|err| format!("WS недоступен, ошибка TCP fallback к {addr}: {err}"))?;
        let _ = upstream.set_nodelay(true);

        counters
            .connections_tcp_fallback
            .fetch_add(1, Ordering::Relaxed);
        if let Some(sink) = log_sink {
            sink(
                "WARN",
                &format!(
                    "TG WS: DC{dc_id} перешёл на TCP fallback ({addr}): {}",
                    last_ws_err.as_deref().unwrap_or("WS handshake failed")
                ),
            );
        }

        upstream
            .write_all(&established.relay_init)
            .await
            .map_err(|err| format!("TCP fallback init write failed: {err}"))?;
        counters
            .bytes_up
            .fetch_add(HANDSHAKE_LEN as u64, Ordering::Relaxed);

        let mut clt_buf = vec![0u8; CLIENT_READ_BUF];
        let mut up_buf = vec![0u8; CLIENT_READ_BUF];

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                r = stream.read(&mut clt_buf) => {
                    match r {
                        Ok(0) => break,
                        Ok(n) => {
                            let data = &mut clt_buf[..n];
                            established.crypto.decrypt_from_client(data);
                            established.crypto.encrypt_to_telegram(data);
                            upstream.write_all(data).await.map_err(|err| format!("TCP fallback up error: {err}"))?;
                            counters.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        Err(err) => return Err(format!("Client read error: {err}")),
                    }
                }
                r = upstream.read(&mut up_buf) => {
                    match r {
                        Ok(0) => break,
                        Ok(n) => {
                            let data = &mut up_buf[..n];
                            established.crypto.decrypt_from_telegram(data);
                            established.crypto.encrypt_to_client(data);
                            stream.write_all(data).await.map_err(|err| format!("Client write error: {err}"))?;
                            counters.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        Err(err) => return Err(format!("TCP fallback down error: {err}")),
                    }
                }
            }
        }

        return Ok(());
    }

    Err(format!(
        "Не удалось подключиться к Telegram DC{dc_id} через WS: {}",
        last_ws_err.unwrap_or_else(|| "нет доступных узлов".to_owned())
    ))
}

#[must_use]
pub fn default_dc_ip(dc_id: u16) -> Option<&'static str> {
    match dc_id {
        1 => Some("149.154.175.50"),
        2 => Some("149.154.167.51"),
        3 => Some("149.154.175.100"),
        4 => Some("149.154.167.91"),
        5 => Some("149.154.171.5"),
        203 => Some("91.105.192.100"),
        _ => None,
    }
}

#[must_use]
pub fn resolve_dc_ip(dc_id: u16, redirects: &BTreeMap<u16, String>) -> Option<String> {
    if let Some(ip) = redirects.get(&dc_id)
        && !ip.trim().is_empty()
    {
        return Some(ip.trim().to_owned());
    }
    default_dc_ip(dc_id).map(str::to_owned)
}

#[must_use]
pub fn ws_domains_for_dc(dc_id: u16, is_media: bool) -> Vec<String> {
    let eff_dc = if dc_id == 203 { 2 } else { dc_id };
    if is_media {
        vec![
            format!("kws{eff_dc}-1.web.telegram.org"),
            format!("kws{eff_dc}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{eff_dc}.web.telegram.org")]
    }
}

#[must_use]
pub fn generate_secret_hex() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[must_use]
pub fn decode_secret_hex(hex: &str) -> Option<[u8; 16]> {
    let trimmed = hex.trim();
    if trimmed.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = trimmed.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn load_config_from_path(path: &Path) -> Option<TgWsConfig> {
    let raw = std::fs::read_to_string(path).ok()?;
    let cfg: TgWsConfig = serde_json::from_str(&raw).ok()?;
    cfg.validate().ok()?;
    Some(cfg)
}

fn save_config_to_path(path: &Path, cfg: &TgWsConfig) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_string_pretty(cfg)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    std::fs::write(path, serialized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_generation_and_validation_work() {
        let hex = generate_secret_hex();
        assert_eq!(hex.len(), 32);
        assert!(decode_secret_hex(&hex).is_some());
        assert!(decode_secret_hex("short").is_none());
        assert!(decode_secret_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_none());
    }

    #[test]
    fn ws_domains_match_telegram_web_scheme() {
        assert_eq!(ws_domains_for_dc(2, false), vec!["kws2.web.telegram.org"]);
        assert_eq!(
            ws_domains_for_dc(4, true),
            vec!["kws4-1.web.telegram.org", "kws4.web.telegram.org"]
        );
        assert_eq!(ws_domains_for_dc(203, false), vec!["kws2.web.telegram.org"]);
    }

    #[tokio::test]
    async fn service_starts_on_loopback_rejects_bad_handshake_and_stops_cleanly() {
        let svc = TgWsService::new(None);
        let started = svc.start(Some(0), Some(false), None).await;
        assert!(started.is_ok());
        let Ok(status) = started else {
            return;
        };
        assert!(status.running);
        assert!(status.port > 0);
        assert!(
            status
                .tg_link
                .starts_with("tg://proxy?server=127.0.0.1&port=")
        );

        // Connect locally with invalid bytes; connection counter must increment and stay resilient.
        let conn = TcpStream::connect(("127.0.0.1", status.port)).await;
        assert!(conn.is_ok());
        if let Ok(mut sock) = conn {
            let _ = sock.write_all(&[0u8; HANDSHAKE_LEN]).await;
            let _ = sock.shutdown().await;
        }

        tokio::time::sleep(Duration::from_millis(60)).await;
        let after = svc.status().await;
        assert_eq!(after.connections_total, 1);
        assert_eq!(after.connections_active, 0);

        let stopped = svc.stop(None).await;
        assert!(!stopped.running);
    }
}
