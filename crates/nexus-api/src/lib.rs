//! Local loopback-only HTTP/WebSocket API v1 for Nexus Core GUI and CLI clients.
//!
//! Security invariants (`API.md`, `SECURITY.md`):
//! - Loopback binding (`127.0.0.1`) only — never public listener by default.
//! - Random per-session Bearer token in `Authorization` header (never in URL or logs).
//! - Strict `Origin` validation to block browser CSRF against localhost.
//! - Bounded request body size and bounded WebSocket event queue with `events.gap` notification.

pub mod auth;
pub mod custom_strategies;
pub mod flowseal_sync;
pub mod routes;
pub mod state;
pub mod windivert_sync;

pub use auth::ApiToken;
pub use routes::build_router;
pub use state::{ApiState, OperationRecord, OperationState};

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use nexus_types::NexusError;
use tokio::net::TcpListener;

/// Binds the API server strictly to loopback `127.0.0.1:<port>` (pass `0` for ephemeral port).
pub async fn bind_loopback(port: u16) -> Result<(TcpListener, SocketAddr), NexusError> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = TcpListener::bind(addr).await.map_err(|err| {
        NexusError::Internal(format!("failed to bind loopback API on {addr}: {err}"))
    })?;
    let local_addr = listener.local_addr().map_err(|err| {
        NexusError::Internal(format!("failed to read bound loopback address: {err}"))
    })?;
    Ok((listener, local_addr))
}
