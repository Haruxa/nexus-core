//! Unprivileged CLI client (`nexusctl`) for NexusCore local API v1.
//!
//! Security invariants:
//! - Reads API token exclusively from `NEXUS_API_TOKEN` environment variable (never CLI flags/args).
//! - Rejects non-loopback `--addr` URLs by default so tokens are never sent over the network.
//! - Exits with non-zero status on any API or validation error.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nexus_config::parse_and_validate;
use nexus_types::{API_MAJOR_VERSION, CURRENT_SCHEMA_VERSION, NexusError};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(name = "nexusctl", about = "NexusCore unprivileged CLI client")]
struct Cli {
    /// Local API base URL (loopback only, e.g. http://127.0.0.1:17777).
    #[arg(long, default_value = "http://127.0.0.1:17777", global = true)]
    addr: String,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show CLI and local API version info.
    Version,
    /// Query current Nexus Core supervisor and backend status.
    Status,
    /// Configuration utilities.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Start active validated backend via local API.
    Start {
        #[arg(long, default_value = "zapret2")]
        backend: String,
    },
    /// Stop Nexus-owned backend resources idempotently via local API.
    Stop,
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Strictly validate a YAML configuration file locally without mutating state.
    Validate { path: PathBuf },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "error [{}]: {err}",
                serde_json::to_string(&err.code()).unwrap_or_default()
            );
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), NexusError> {
    match cli.command {
        Commands::Version => {
            let info = json!({
                "cli_version": env!("CARGO_PKG_VERSION"),
                "api_version": API_MAJOR_VERSION,
                "schema_version": CURRENT_SCHEMA_VERSION,
            });
            print_output(&info, cli.json);
            Ok(())
        }
        Commands::Config {
            action: ConfigAction::Validate { path },
        } => {
            let raw = std::fs::read_to_string(&path).map_err(|err| {
                NexusError::validation(format!("failed to read '{}': {err}", path.display()))
            })?;
            let cfg = parse_and_validate(&raw)?;
            let out = json!({
                "valid": true,
                "schema_version": cfg.schema_version,
                "mode": cfg.mode,
            });
            print_output(&out, cli.json);
            Ok(())
        }
        Commands::Status => {
            let resp =
                send_api_request(&cli.addr, reqwest::Method::GET, "/v1/status", None).await?;
            print_output(&resp, cli.json);
            Ok(())
        }
        Commands::Start { backend } => {
            let resp = send_api_request(
                &cli.addr,
                reqwest::Method::POST,
                "/v1/core/start",
                Some(json!({ "backend": backend })),
            )
            .await?;
            print_output(&resp, cli.json);
            Ok(())
        }
        Commands::Stop => {
            let resp =
                send_api_request(&cli.addr, reqwest::Method::POST, "/v1/core/stop", None).await?;
            print_output(&resp, cli.json);
            Ok(())
        }
    }
}

fn validate_loopback_addr(addr: &str) -> Result<(), NexusError> {
    let lower = addr.trim().to_ascii_lowercase();
    if lower.starts_with("http://127.0.0.1:")
        || lower == "http://127.0.0.1"
        || lower.starts_with("http://localhost:")
        || lower == "http://localhost"
    {
        return Ok(());
    }
    Err(NexusError::validation(format!(
        "refusing non-loopback API address '{addr}'; only local 127.0.0.1/localhost is allowed"
    )))
}

async fn send_api_request(
    base_addr: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, NexusError> {
    validate_loopback_addr(base_addr)?;
    let token = std::env::var("NEXUS_API_TOKEN").map_err(|_| {
        NexusError::Unauthorized(
            "NEXUS_API_TOKEN environment variable is required for local API calls".to_string(),
        )
    })?;

    let url = format!("{}{}", base_addr.trim_end_matches('/'), path);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|err| NexusError::Internal(format!("HTTP client init failed: {err}")))?;

    let mut req = client
        .request(method, &url)
        .header("Authorization", format!("Bearer {token}"));
    if let Some(payload) = body {
        req = req.json(&payload);
    }

    let resp = req.send().await.map_err(|err| {
        NexusError::BackendUnavailable(format!("cannot reach local Nexus API at {url}: {err}"))
    })?;
    let status = resp.status();
    let json_body: Value = resp
        .json()
        .await
        .unwrap_or_else(|_| json!({ "status": status.as_u16() }));

    if !status.is_success() {
        let msg = json_body["error"]["message"]
            .as_str()
            .unwrap_or("API request failed")
            .to_string();
        return Err(match status.as_u16() {
            401 | 403 => NexusError::Unauthorized(msg),
            409 => NexusError::Conflict(msg),
            422 => NexusError::validation(msg),
            503 => NexusError::BackendUnavailable(msg),
            504 => NexusError::Timeout(msg),
            _ => NexusError::Internal(msg),
        });
    }

    Ok(json_body)
}

fn print_output(value: &Value, as_json: bool) {
    if as_json {
        if let Ok(text) = serde_json::to_string_pretty(value) {
            println!("{text}");
        }
    } else if let Ok(text) = serde_json::to_string(value) {
        println!("{text}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_loopback_and_rejects_remote_api_addresses() {
        assert!(validate_loopback_addr("http://127.0.0.1:17777").is_ok());
        assert!(validate_loopback_addr("http://localhost:17777").is_ok());
        assert!(validate_loopback_addr("http://192.168.1.10:17777").is_err());
        assert!(validate_loopback_addr("https://example.com").is_err());
    }
}
