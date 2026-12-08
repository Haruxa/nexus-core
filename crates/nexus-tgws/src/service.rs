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

use crate::cfproxy::{CfProxyState, validate_custom_domains};
use crate::mtproto::{HANDSHAKE_LEN, MsgSplitter, accept_client_handshake};
use crate::ws::{RawWsClient, WsStream};

pub const DEFAULT_TGWS_PORT: u16 = 1443;
const MAX_CONCURRENT_CLIENTS: usize = 128;
const CLIENT_READ_BUF: usize = 64 * 1024;
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_WS_FAST_TIMEOUT: Duration = Duration::from_secs(2);
const DIRECT_WS_FULL_TIMEOUT: Duration = Duration::from_secs(4);
const TCP_FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);

fn default_cf_proxy_enabled() -> bool {
    true
}

/// Optional settings overrides passed when starting or updating `TgWsService`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TgWsStartOptions {
    pub port: Option<u16>,
    pub tcp_fallback: Option<bool>,
    pub cf_proxy_enabled: Option<bool>,
    pub cf_proxy_domains: Option<Vec<String>>,
}

/// Persistent configuration for the built-in Telegram WS proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgWsConfig {
    pub port: u16,
    pub secret_hex: String,
    pub tcp_fallback: bool,
    #[serde(default = "default_cf_proxy_enabled")]
    pub cf_proxy_enabled: bool,
    #[serde(default)]
    pub cf_proxy_domains: Vec<String>,
    pub dc_redirects: BTreeMap<u16, String>,
}

impl Default for TgWsConfig {
    fn default() -> Self {
        let mut dc_redirects = BTreeMap::new();
        dc_redirects.insert(1, "149.154.174.100".to_owned());
        dc_redirects.insert(2, "149.154.167.220".to_owned());
        dc_redirects.insert(3, "149.154.174.100".to_owned());
        dc_redirects.insert(4, "149.154.167.220".to_owned());
        dc_redirects.insert(5, "149.154.170.100".to_owned());
        Self {
            port: DEFAULT_TGWS_PORT,
            secret_hex: generate_secret_hex(),
            tcp_fallback: true,
            cf_proxy_enabled: true,
            cf_proxy_domains: Vec::new(),
            dc_redirects,
        }
    }
}

impl TgWsConfig {
    /// Validates loopback port, custom CF-proxy domains, and 32-hex-char MTProto secret.
    pub fn validate(&self) -> Result<[u8; 16], NexusError> {
        if self.port != 0 && self.port < 1024 {
            return Err(NexusError::validation(
                "порт TG WS Proxy должен быть в диапазоне 1024..65535",
            ));
        }
        validate_custom_domains(&self.cf_proxy_domains).map_err(NexusError::validation)?;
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
    pub cf_proxy_enabled: bool,
    pub cf_proxy_domains: Vec<String>,
    pub dc_redirects: BTreeMap<u16, String>,
    pub connections_total: u64,
    pub connections_active: u64,
    pub connections_ws: u64,
    pub connections_cf: u64,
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
    connections_cf: AtomicU64,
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
    cf_state: Arc<CfProxyState>,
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
            cf_state: Arc::new(CfProxyState::default()),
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
            cf_proxy_enabled: cfg.cf_proxy_enabled,
            cf_proxy_domains: cfg.cf_proxy_domains,
            dc_redirects: cfg.dc_redirects,
            connections_total: self.counters.connections_total.load(Ordering::Relaxed),
            connections_active: self.counters.connections_active.load(Ordering::Relaxed),
            connections_ws: self.counters.connections_ws.load(Ordering::Relaxed),
            connections_cf: self.counters.connections_cf.load(Ordering::Relaxed),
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
        options: TgWsStartOptions,
        log_sink: Option<TgWsLogSink>,
    ) -> Result<TgWsStatus, NexusError> {
        // Stop any existing listener first so port/settings changes apply cleanly.
        self.stop(log_sink.clone()).await;

        let mut cfg = self.config.write().await;
        let mut candidate = cfg.clone();
        if let Some(port) = options.port {
            candidate.port = port;
        }
        if let Some(fb) = options.tcp_fallback {
            candidate.tcp_fallback = fb;
        }
        if let Some(cf_enabled) = options.cf_proxy_enabled {
            candidate.cf_proxy_enabled = cf_enabled;
        }
        if let Some(cf_domains) = options.cf_proxy_domains {
            candidate.cf_proxy_domains =
                validate_custom_domains(&cf_domains).map_err(NexusError::validation)?;
        }
        let secret = candidate.validate()?;
        *cfg = candidate;
        if let Some(ref path) = self.config_path {
            let _ = save_config_to_path(path, &cfg);
        }
        let snapshot_cfg = cfg.clone();
        drop(cfg);

        self.cf_state.reset().await;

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
        let cf_state = Arc::clone(&self.cf_state);
        let last_error = Arc::clone(&self.last_error);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
        let sink_for_loop = log_sink.clone();

        if let Some(ref sink) = log_sink {
            let cf_mode = if snapshot_cfg.cf_proxy_enabled {
                if snapshot_cfg.cf_proxy_domains.is_empty() {
                    "CF-прокси: авто-пул"
                } else {
                    "CF-прокси: свой домен"
                }
            } else {
                "CF-прокси: выкл"
            };
            sink(
                "INFO",
                &format!(
                    "TG WS Proxy запущен на 127.0.0.1:{bound_port} (MTProto -> WSS, {cf_mode})"
                ),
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
                                let cf_state_c = Arc::clone(&cf_state);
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
                                        Arc::clone(&counters_c),
                                        &cf_state_c,
                                        &last_err_c,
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
            self.start(TgWsStartOptions::default(), log_sink).await
        } else {
            Ok(self.status().await)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_client(
    mut stream: TcpStream,
    secret: [u8; 16],
    cfg: &TgWsConfig,
    counters: Arc<TgWsCounters>,
    cf_state: &CfProxyState,
    last_error: &RwLock<Option<String>>,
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
    let ws_ips = ws_ips_for_dc(dc_id, &cfg.dc_redirects);
    let domains = ws_domains_for_dc(dc_id, is_media);

    // 1. Try direct Telegram WebSocket over TLS unless direct IP recently timed out under CF-proxy mode.
    let mut connected_ws: Option<(WsStream, String, bool)> = None;
    let mut last_ws_err: Option<String> = None;

    let skip_direct = cfg.cf_proxy_enabled && cf_state.is_direct_in_cooldown(dc_id).await;
    if !skip_direct && !ws_ips.is_empty() {
        let direct_timeout = if cfg.cf_proxy_enabled {
            DIRECT_WS_FAST_TIMEOUT
        } else {
            DIRECT_WS_FULL_TIMEOUT
        };
        let ip_limit = if cfg.cf_proxy_enabled {
            1
        } else {
            ws_ips.len()
        };
        let mut saw_timeout = false;
        'outer: for ip in ws_ips.iter().take(ip_limit) {
            for domain in &domains {
                match RawWsClient::connect_tls_timeout(ip, domain, "/apiws", direct_timeout).await {
                    Ok(ws) => {
                        connected_ws = Some((
                            WsStream::Tls(Box::new(ws)),
                            format!("wss://{domain}/apiws"),
                            false,
                        ));
                        break 'outer;
                    }
                    Err(err) => {
                        if err.is_timeout {
                            saw_timeout = true;
                        }
                        last_ws_err = Some(format!("{domain} ({ip}): {err}"));
                        if cfg.cf_proxy_enabled && err.is_timeout {
                            break 'outer;
                        }
                    }
                }
            }
        }
        if connected_ws.is_none() && saw_timeout && cfg.cf_proxy_enabled {
            cf_state.mark_direct_cooldown(dc_id).await;
        }
    } else if ws_ips.is_empty() {
        last_ws_err = Some(format!("неизвестный Telegram DC{dc_id}"));
    }

    // 2. Fallback to Cloudflare WebSocket Proxy (`kws{dc}.{cf_domain}/apiws`, WSS 443 -> WS 80).
    if connected_ws.is_none() && cfg.cf_proxy_enabled {
        match cf_state
            .connect_cf(dc_id, &cfg.cf_proxy_domains, log_sink)
            .await
        {
            Ok((ws, cf_host, use_tls)) => {
                let scheme = if use_tls { "wss" } else { "ws" };
                connected_ws = Some((ws, format!("{scheme}://{cf_host}/apiws"), true));
            }
            Err(cf_err) => {
                last_ws_err = Some(format!("CF-прокси: {cf_err}"));
            }
        }
    }

    if let Some((ws, endpoint, via_cf)) = connected_ws {
        if via_cf {
            counters.connections_cf.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.connections_ws.fetch_add(1, Ordering::Relaxed);
        }
        *last_error.write().await = None;
        if let Some(sink) = log_sink {
            let route_tag = if via_cf { "CF-прокси" } else { "direct" };
            sink(
                "INFO",
                &format!(
                    "TG WS: DC{dc_id}{} -> {route_tag} ({endpoint})",
                    if is_media { "m" } else { "" }
                ),
            );
        }

        let (mut ws_reader, ws_writer) = ws.into_split();
        ws_writer
            .send_binary(&established.relay_init)
            .await
            .map_err(|err| format!("Ошибка отправки relay init в WS: {err}"))?;
        counters
            .bytes_up
            .fetch_add(HANDSHAKE_LEN as u64, Ordering::Relaxed);

        let (mut clt_read, mut clt_write) = stream.into_split();
        let (mut up_crypto, mut down_crypto) = established.crypto.into_split();
        let mut splitter = MsgSplitter::new(established.info.transport);

        let ws_writer_up = ws_writer.clone();
        let counters_up = Arc::clone(&counters);
        let mut up_task = tokio::spawn(async move {
            let mut read_buf = vec![0u8; CLIENT_READ_BUF];
            loop {
                match clt_read.read(&mut read_buf).await {
                    Ok(0) => {
                        if let Some(tail) = splitter.flush() {
                            let _ = ws_writer_up.send_binary(&tail).await;
                            counters_up
                                .bytes_up
                                .fetch_add(tail.len() as u64, Ordering::Relaxed);
                        }
                        return Ok::<(), String>(());
                    }
                    Ok(n) => {
                        let mut plain = read_buf[..n].to_vec();
                        up_crypto.decrypt_from_client(&mut plain);
                        let mut cipher = plain.clone();
                        up_crypto.encrypt_to_telegram(&mut cipher);

                        let frames = splitter.split(&cipher, &plain);
                        for frame in frames {
                            ws_writer_up
                                .send_binary(&frame)
                                .await
                                .map_err(|err| format!("WS upload error: {err}"))?;
                            counters_up
                                .bytes_up
                                .fetch_add(frame.len() as u64, Ordering::Relaxed);
                        }
                    }
                    Err(err) => {
                        return Err(format!("Ошибка чтения от Telegram-клиента: {err}"));
                    }
                }
            }
        });

        let ws_writer_down = ws_writer.clone();
        let counters_down = Arc::clone(&counters);
        let mut down_task = tokio::spawn(async move {
            loop {
                match ws_reader.recv_binary(&ws_writer_down).await {
                    Ok(Some(mut data)) => {
                        if !data.is_empty() {
                            down_crypto.decrypt_from_telegram(&mut data);
                            down_crypto.encrypt_to_client(&mut data);
                            clt_write
                                .write_all(&data)
                                .await
                                .map_err(|err| format!("Ошибка записи клиенту Telegram: {err}"))?;
                            counters_down
                                .bytes_down
                                .fetch_add(data.len() as u64, Ordering::Relaxed);
                        }
                    }
                    Ok(None) => return Ok::<(), String>(()),
                    Err(err) => return Err(format!("WS download error: {err}")),
                }
            }
        });

        let bridge_res: Result<(), String> = tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                up_task.abort();
                down_task.abort();
                Ok(())
            }
            up_res = &mut up_task => {
                down_task.abort();
                match up_res {
                    Ok(inner) => inner,
                    Err(_) => Ok(()),
                }
            }
            down_res = &mut down_task => {
                up_task.abort();
                match down_res {
                    Ok(inner) => inner,
                    Err(_) => Ok(()),
                }
            }
        };

        ws_writer.close_with_code(&[]).await;
        return bridge_res;
    }

    // Optional TCP fallback to direct Telegram DC:443 when WS is unavailable.
    if cfg.tcp_fallback
        && let Some(ip) = default_dc_ip(dc_id).map(str::to_owned)
    {
        let ws_reason = last_ws_err.as_deref().unwrap_or("WS handshake failed");
        let addr = format!("{ip}:443");
        let mut upstream = tokio::time::timeout(TCP_FALLBACK_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("WS ошибка ({ws_reason}); TCP fallback таймаут к {addr}"))?
            .map_err(|err| {
                format!("WS ошибка ({ws_reason}); TCP fallback ошибка к {addr}: {err}")
            })?;
        let _ = upstream.set_nodelay(true);

        counters
            .connections_tcp_fallback
            .fetch_add(1, Ordering::Relaxed);
        if let Some(sink) = log_sink {
            sink(
                "WARN",
                &format!("TG WS: DC{dc_id} перешёл на TCP fallback ({addr}): {ws_reason}"),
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
pub fn default_ws_ip(dc_id: u16) -> Option<&'static str> {
    match dc_id {
        1 | 3 => Some("149.154.174.100"),
        2 | 4 | 203 => Some("149.154.167.220"),
        5 => Some("149.154.170.100"),
        _ => None,
    }
}

#[must_use]
pub fn ws_ips_for_dc(dc_id: u16, redirects: &BTreeMap<u16, String>) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    if let Some(ip) = redirects.get(&dc_id)
        && !ip.trim().is_empty()
    {
        out.push(ip.trim().to_owned());
    }
    if let Some(def_ws) = default_ws_ip(dc_id)
        && !out.iter().any(|x| x == def_ws)
    {
        out.push(def_ws.to_owned());
    }
    if matches!(dc_id, 2 | 4 | 203) {
        for alt in ["149.154.167.222", "149.154.167.99"] {
            if !out.iter().any(|x| x == alt) {
                out.push(alt.to_owned());
            }
        }
    }
    out
}

#[must_use]
pub fn resolve_dc_ip(dc_id: u16, redirects: &BTreeMap<u16, String>) -> Option<String> {
    ws_ips_for_dc(dc_id, redirects).into_iter().next()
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
    let mut cfg: TgWsConfig = serde_json::from_str(&raw).ok()?;
    cfg.validate().ok()?;
    // Backfill official WS edge IPs for DC1/DC3/DC5 on older configs that only had DC2/DC4.
    cfg.dc_redirects
        .entry(1)
        .or_insert_with(|| "149.154.174.100".to_owned());
    cfg.dc_redirects
        .entry(2)
        .or_insert_with(|| "149.154.167.220".to_owned());
    cfg.dc_redirects
        .entry(3)
        .or_insert_with(|| "149.154.174.100".to_owned());
    cfg.dc_redirects
        .entry(4)
        .or_insert_with(|| "149.154.167.220".to_owned());
    cfg.dc_redirects
        .entry(5)
        .or_insert_with(|| "149.154.170.100".to_owned());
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
        let started = svc
            .start(
                TgWsStartOptions {
                    port: Some(0),
                    tcp_fallback: Some(false),
                    cf_proxy_enabled: Some(true),
                    cf_proxy_domains: Some(vec![]),
                },
                None,
            )
            .await;
        assert!(started.is_ok());
        let Ok(status) = started else {
            return;
        };
        assert!(status.running);
        assert!(status.cf_proxy_enabled);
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

    #[test]
    fn legacy_tgws_json_deserializes_with_cf_proxy_enabled_by_default() {
        let legacy_json = r#"{
            "port": 1443,
            "secret_hex": "0123456789abcdef0123456789abcdef",
            "tcp_fallback": true,
            "dc_redirects": { "2": "149.154.167.220" }
        }"#;
        let parsed: Result<TgWsConfig, _> = serde_json::from_str(legacy_json);
        assert!(parsed.is_ok());
        if let Ok(cfg) = parsed {
            assert!(cfg.cf_proxy_enabled);
            assert!(cfg.cf_proxy_domains.is_empty());
            assert!(cfg.validate().is_ok());
        }
    }
}
