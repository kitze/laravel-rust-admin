use laravel::errors::Status;

pub(crate) const MAX_ID_LEN: usize = 128;
pub(crate) const MAX_TARGET_TYPE_LEN: usize = 64;
pub(crate) const MAX_REASON_LEN: usize = 1000;

/// Unified error type for `laravel-rust-admin` operations.
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum AdminError {
    /// An admin attempted to impersonate their own account.
    #[error("Administrators cannot impersonate themselves.")]
    #[status(422)]
    SelfImpersonation,

    /// An active, non-expired impersonation session is already in progress.
    #[error("An active impersonation session already exists.")]
    #[status(409)]
    NestedImpersonation,

    /// Caller-supplied input failed validation.
    #[error("Invalid admin input: {0}")]
    #[status(422)]
    InvalidInput(String),

    /// Access was denied (e.g. banned account).
    #[error("Access denied: {0}")]
    #[status(403)]
    Forbidden(String),

    /// Package configuration is invalid.
    #[error("Invalid admin configuration: {0}")]
    #[status(500)]
    InvalidConfig(String),

    /// Failed to update or regenerate session state.
    #[error("Failed to update admin session state.")]
    #[status(500)]
    Session,

    /// Persisted database record is malformed or violates invariants.
    #[error("Corrupted admin record encountered.")]
    #[status(500)]
    CorruptedState(String),

    /// Internal database error (details logged via `tracing` and not exposed to clients).
    #[error("An internal database error occurred.")]
    #[status(500)]
    Database,
}

impl From<laravel::Error> for AdminError {
    fn from(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "laravel-rust-admin database error");
        Self::Database
    }
}

/// Validates a non-empty identifier with no leading/trailing whitespace or control characters.
pub(crate) fn validate_strict_id(
    label: &str,
    value: &str,
    max_len: usize,
) -> Result<String, AdminError> {
    if value.is_empty() || value.len() > max_len {
        return Err(AdminError::InvalidInput(format!(
            "{label} must be 1..={max_len} bytes"
        )));
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(AdminError::InvalidInput(format!(
            "{label} must not contain leading/trailing whitespace or control characters"
        )));
    }
    Ok(value.to_owned())
}

/// Validates an optional free-text reason (trims whitespace, turns blank into `None`,
/// rejects control characters, and enforces a maximum byte length).
pub(crate) fn validate_optional_reason(
    label: &str,
    reason: Option<&str>,
) -> Result<Option<String>, AdminError> {
    let Some(raw) = reason else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_REASON_LEN {
        return Err(AdminError::InvalidInput(format!(
            "{label} must not exceed {MAX_REASON_LEN} bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AdminError::InvalidInput(format!(
            "{label} must not contain control characters"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}
