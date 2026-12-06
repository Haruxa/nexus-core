use axum::http::HeaderMap;
use nexus_types::NexusError;
use uuid::Uuid;

/// Per-session random Bearer token whose `Debug` implementation always redacts its secret value.
#[derive(Clone)]
pub struct ApiToken {
    value: String,
}

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiToken(<redacted>)")
    }
}

impl ApiToken {
    /// Generates a fresh 256-bit random hex token using two UUIDv4 values.
    #[must_use]
    pub fn generate() -> Self {
        let a = Uuid::new_v4().simple().to_string();
        let b = Uuid::new_v4().simple().to_string();
        Self {
            value: format!("{a}{b}"),
        }
    }

    pub fn from_secret(secret: impl Into<String>) -> Result<Self, NexusError> {
        let value = secret.into();
        if value.len() < 16 {
            return Err(NexusError::validation(
                "API token must be at least 16 characters",
            ));
        }
        Ok(Self { value })
    }

    /// Exposes the raw token strictly for local IPC handoff to authorized CLI/GUI clients.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    /// Constant-time byte comparison to prevent timing side-channels.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        let a = self.value.as_bytes();
        let b = candidate.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

/// Validates `Authorization: Bearer <token>` and optional `Origin` header (anti-CSRF).
pub fn verify_request_auth(headers: &HeaderMap, expected: &ApiToken) -> Result<(), NexusError> {
    if let Some(origin_val) = headers.get("origin") {
        let origin = origin_val
            .to_str()
            .map_err(|_| NexusError::Unauthorized("invalid Origin header".to_string()))?;
        if !is_allowed_local_origin(origin) {
            return Err(NexusError::Unauthorized(format!(
                "disallowed Origin '{origin}'"
            )));
        }
    }

    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| NexusError::Unauthorized("missing Authorization header".to_string()))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| NexusError::Unauthorized("expected Bearer authorization".to_string()))?;

    if !expected.matches(token) {
        return Err(NexusError::Unauthorized("invalid API token".to_string()));
    }

    Ok(())
}

pub fn is_allowed_local_origin(origin: &str) -> bool {
    let lower = origin.to_ascii_lowercase();
    lower == "tauri://localhost"
        || lower == "http://tauri.localhost"
        || lower == "https://tauri.localhost"
        || lower == "http://localhost"
        || lower.starts_with("http://localhost:")
        || lower == "http://127.0.0.1"
        || lower.starts_with("http://127.0.0.1:")
}
