#![allow(non_snake_case)]
//! Unprivileged NexusCore control-plane daemon (`NexusCore.exe`).
//!
//! Wires together `NexusStorage`, `BackendRegistry`, `EventBus`, `Supervisor`, `NexusEngine`,
//! `TgWsService`, and the loopback-only HTTP/WebSocket `/v1` API server. Never binds outside `127.0.0.1`.
//!
//! Supports standalone headless operation as well as sidecar launch from `Nexus.` (`Nexus.exe`)
//! via `--port 0 --persistent-db --ready-json --exit-on-stdin-eof`.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use nexus_api::flowseal_sync::{build_staged_zapret2_adapter, default_flowseal_dir};
use nexus_api::{ApiState, ApiToken, bind_loopback, build_router};
use nexus_backend::BackendRegistry;
use nexus_config::NexusConfig;
use nexus_core::{EventBus, Supervisor, SupervisorTimeouts};
use nexus_storage::NexusStorage;
use serde_json::json;

#[derive(Debug, Parser)]
#[command(
    name = "NexusCore",
    version,
    about = "NexusCore control-plane daemon (loopback /v1 API + NexusEngine + Zapret2 + TG WS Proxy)"
)]
struct Args {
    /// Loopback TCP port on 127.0.0.1 (0 = ephemeral port).
    #[arg(long, default_value_t = 17777)]
    port: u16,

    /// Optional SQLite database path (overrides --persistent-db).
    #[arg(long)]
    db: Option<PathBuf>,

    /// Persist configuration & snapshots to `%LOCALAPPDATA%\NexusCore\nexus.sqlite`.
    #[arg(long, default_value_t = false)]
    persistent_db: bool,

    /// Emit a single JSON readiness line to stdout (`{"ready":true,"api_base":"..."}`) for sidecar hosts.
    #[arg(long, default_value_t = false)]
    ready_json: bool,

    /// Shut down gracefully when stdin reaches EOF (used by GUI sidecar hosts to prevent orphans).
    #[arg(long, default_value_t = false)]
    exit_on_stdin_eof: bool,
}

fn open_default_persistent_storage() -> Result<NexusStorage, nexus_types::NexusError> {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local_app_data).join("NexusCore");
        if std::fs::create_dir_all(&dir).is_ok() {
            let db_path = dir.join("nexus.sqlite");
            if let Ok(store) = NexusStorage::open(&db_path) {
                return Ok(store);
            }
        }
    }
    NexusStorage::open_in_memory()
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    if let Err(err) = run(args).await {
        eprintln!("NexusCore fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(args: Args) -> Result<(), nexus_types::NexusError> {
    let storage = match args.db {
        Some(path) => Arc::new(NexusStorage::open(&path)?),
        None if args.persistent_db => Arc::new(open_default_persistent_storage()?),
        None => Arc::new(NexusStorage::open_in_memory()?),
    };

    let mut initial_snapshot = match storage.latest_revision()? {
        Some(existing) => existing,
        None => storage.commit_revision(None, NexusConfig::default(), "initial bootstrap")?,
    };

    let registry = Arc::new(BackendRegistry::new());
    let mut initial_profile: Option<String> = None;
    let flowseal_dir = default_flowseal_dir();
    if let Ok((adapter, manifest_sha256, selected_name)) =
        build_staged_zapret2_adapter(&flowseal_dir, None)
        && registry.register_or_replace(adapter).is_ok()
    {
        initial_profile = Some(selected_name.clone());
        if !initial_snapshot.config.backends.zapret2.enabled
            || initial_snapshot
                .config
                .backends
                .zapret2
                .verified_manifest
                .as_deref()
                != Some(manifest_sha256.as_str())
        {
            let mut cfg = initial_snapshot.config.clone();
            cfg.backends.zapret2.enabled = true;
            cfg.backends.zapret2.verified_manifest = Some(manifest_sha256);
            if let Ok(committed) = storage.commit_revision(
                Some(initial_snapshot.revision),
                cfg,
                &format!("auto-verified Flowseal 2.0.0 ({selected_name})"),
            ) {
                initial_snapshot = committed;
            }
        }
    }

    let events = Arc::new(EventBus::default());
    let supervisor = Arc::new(Supervisor::new(
        Arc::clone(&registry),
        events,
        SupervisorTimeouts::default(),
    ));

    let env_token = std::env::var("NEXUS_API_TOKEN")
        .ok()
        .filter(|raw| !raw.trim().is_empty());
    let token_from_env = env_token.is_some();
    let token = match env_token {
        Some(raw) => ApiToken::from_secret(raw)?,
        None => ApiToken::generate(),
    };

    let state = ApiState::new(
        token.clone(),
        Arc::clone(&supervisor),
        registry,
        storage,
        initial_snapshot,
    );
    if let Some(profile_name) = initial_profile {
        *state.active_profile.write().await = Some(profile_name);
    }
    let tgws_for_shutdown = Arc::clone(&state.tgws);
    let router = build_router(state);
    let (listener, local_addr) = bind_loopback(args.port).await?;
    let api_base = format!("http://{local_addr}");

    if args.ready_json {
        let line = json!({
            "ready": true,
            "api_base": api_base,
            "port": local_addr.port(),
            "api_version": nexus_types::API_MAJOR_VERSION,
        });
        println!("{line}");
        let _ = std::io::stdout().flush();
    } else {
        println!("NexusCore listening on {api_base} (loopback only)");
        if !token_from_env {
            println!(
                "session token (pass via Authorization: Bearer or NEXUS_API_TOKEN): {}",
                token.expose_secret()
            );
        }
        println!("Press Ctrl+C to stop.");
    }

    let exit_on_eof = args.exit_on_stdin_eof;
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            if exit_on_eof {
                let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
                std::thread::spawn(move || {
                    let mut stdin = std::io::stdin();
                    let mut buf = [0u8; 64];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    let _ = eof_tx.send(());
                });
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = eof_rx => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        })
        .await
        .map_err(|err| nexus_types::NexusError::Internal(format!("HTTP server error: {err}")))?;

    // Cleanly stop active backends and built-in TG WS Proxy before exiting.
    let _ = tgws_for_shutdown.stop(None).await;
    let _ = supervisor.stop().await;

    Ok(())
}
