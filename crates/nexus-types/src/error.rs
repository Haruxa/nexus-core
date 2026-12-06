use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Standard machine-readable error codes defined in `API.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Validation,
    Unauthorized,
    Conflict,
    Unsupported,
    BackendUnavailable,
    Timeout,
    Cancelled,
    Internal,
}

impl ErrorCode {
    /// Corresponding HTTP status code for local API responses.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Validation | Self::Unsupported => 422,
            Self::Unauthorized => 401,
            Self::Conflict => 409,
            Self::BackendUnavailable => 503,
            Self::Timeout => 504,
            Self::Cancelled => 499,
            Self::Internal => 500,
        }
    }
}

/// Structured error envelope matching `API.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub request_id: String,
    #[serde(default)]
    pub details: Value,
}

/// Core domain error type across Nexus crates.
#[derive(Debug, Error)]
pub enum NexusError {
    #[error("validation error: {message}")]
    Validation { message: String, details: Value },

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("operation cancelled: {0}")]
    Cancelled(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl NexusError {
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
            details: Value::Object(serde_json::Map::new()),
        }
    }

    #[must_use]
    pub fn validation_with_details(message: impl Into<String>, details: Value) -> Self {
        Self::Validation {
            message: message.into(),
            details,
        }
    }

    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Validation { .. } => ErrorCode::Validation,
            Self::Unauthorized(_) => ErrorCode::Unauthorized,
            Self::Conflict(_) => ErrorCode::Conflict,
            Self::Unsupported(_) => ErrorCode::Unsupported,
            Self::BackendUnavailable(_) => ErrorCode::BackendUnavailable,
            Self::Timeout(_) => ErrorCode::Timeout,
            Self::Cancelled(_) => ErrorCode::Cancelled,
            Self::Internal(_) => ErrorCode::Internal,
        }
    }

    #[must_use]
    pub fn to_envelope(&self, request_id: impl Into<String>) -> ApiErrorEnvelope {
        let details = match self {
            Self::Validation { details, .. } => details.clone(),
            _ => Value::Object(serde_json::Map::new()),
        };
        ApiErrorEnvelope {
            error: ApiErrorBody {
                code: self.code(),
                message: self.to_string(),
                request_id: request_id.into(),
                details,
            },
        }
    }
}
