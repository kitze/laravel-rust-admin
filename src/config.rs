use std::fmt;

use laravel::config::Section;

/// Default session key storing active impersonation metadata.
pub const DEFAULT_IMPERSONATION_SESSION_KEY: &str = "_admin.impersonation";

/// Default session key storing the authenticated user ID (`laravel_http::session::USER_ID_KEY`).
pub const DEFAULT_SESSION_USER_ID_KEY: &str = "_auth.web.id";

/// Default impersonation session TTL: 7 days (matching ZTS / Better Auth admin defaults).
pub const DEFAULT_IMPERSONATION_TTL_SECS: i64 = 60 * 60 * 24 * 7;

/// Default minimum impersonation TTL: 60 seconds.
pub const DEFAULT_MIN_IMPERSONATION_TTL_SECS: i64 = 60;

/// Default maximum impersonation TTL: 7 days.
pub const DEFAULT_MAX_IMPERSONATION_TTL_SECS: i64 = 60 * 60 * 24 * 7;

/// Hard upper bound for configured impersonation TTLs (30 days).
pub const ABSOLUTE_MAX_IMPERSONATION_TTL_SECS: i64 = 60 * 60 * 24 * 30;

/// Default maximum serialized byte size of an audit log snapshot JSON payload (64 KiB).
pub const DEFAULT_AUDIT_MAX_SNAPSHOT_BYTES: usize = 64 * 1024;

/// Minimum allowed configured snapshot limit (1 KiB).
pub const MIN_AUDIT_MAX_SNAPSHOT_BYTES: usize = 1024;

/// Hard upper bound for configured audit log snapshot sizes (1 MiB).
pub const MAX_AUDIT_MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;

/// Default page size for `AdminAuditLogService::list`.
pub const DEFAULT_AUDIT_PAGE_SIZE: u64 = 50;

/// Default maximum page size for `AdminAuditLogService::list`.
pub const DEFAULT_AUDIT_MAX_PAGE_SIZE: u64 = 200;

/// Hard upper bound for configured audit log page size.
pub const ABSOLUTE_MAX_AUDIT_PAGE_SIZE: u64 = 1000;

/// Maximum combined serialized snapshot byte budget for a single audit log page (32 MiB).
pub const MAX_AUDIT_PAGE_BYTES: usize = 32 * 1024 * 1024;

/// Default paths exempted from [`crate::bans::EnforceUserBan`] so banned or impersonated users
/// can still sign out or exit impersonation.
#[must_use]
pub fn default_ban_exempt_paths() -> Vec<String> {
    vec!["/logout".to_owned(), "/admin/impersonation/stop".to_owned()]
}

/// Configuration section for `laravel-rust-admin`, discovered automatically by
/// [`crate::AdminServiceProvider`].
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct AdminConfig {
    /// Default impersonation session lifetime in seconds (default `604800` = 7 days).
    #[env("ADMIN_IMPERSONATION_TTL_SECS", default = 604_800)]
    pub impersonation_ttl_secs: i64,

    /// Minimum allowed impersonation TTL in seconds (default `60`).
    #[env("ADMIN_IMPERSONATION_MIN_TTL_SECS", default = 60)]
    pub min_impersonation_ttl_secs: i64,

    /// Maximum allowed impersonation TTL in seconds (default `604800` = 7 days).
    #[env("ADMIN_IMPERSONATION_MAX_TTL_SECS", default = 604_800)]
    pub max_impersonation_ttl_secs: i64,

    /// Namespaced session key used to store active impersonation metadata.
    #[env("ADMIN_IMPERSONATION_SESSION_KEY", default = "_admin.impersonation")]
    pub impersonation_session_key: String,

    /// Session key read by [`crate::bans::SessionUserIdResolver`] (default `"_auth.web.id"`).
    #[env("ADMIN_SESSION_USER_ID_KEY", default = "_auth.web.id")]
    pub session_user_id_key: String,

    /// Comma-separated request paths exempted from ban enforcement
    /// (default `"/logout,/admin/impersonation/stop"`).
    #[env("ADMIN_BAN_EXEMPT_PATHS", separator = ",", default = default_ban_exempt_paths())]
    pub ban_exempt_paths: Vec<String>,

    /// Optional root-relative redirect URL for banned non-JSON web requests (e.g. `"/banned"`).
    /// When unset, web requests receive a `403 Forbidden` response directly.
    #[env("ADMIN_BAN_REDIRECT_URL")]
    pub ban_redirect_url: Option<String>,

    /// Maximum serialized JSON byte size for audit log snapshots (default `65536` = 64 KiB).
    #[env("ADMIN_AUDIT_MAX_SNAPSHOT_BYTES", default = 65_536)]
    pub audit_max_snapshot_bytes: usize,

    /// Default page size when listing audit log entries (default `50`).
    #[env("ADMIN_AUDIT_DEFAULT_PAGE_SIZE", default = 50)]
    pub audit_default_page_size: u64,

    /// Maximum page size allowed when listing audit log entries (default `200`).
    #[env("ADMIN_AUDIT_MAX_PAGE_SIZE", default = 200)]
    pub audit_max_page_size: u64,
}

impl fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminConfig")
            .field("impersonation_ttl_secs", &self.impersonation_ttl_secs)
            .field(
                "min_impersonation_ttl_secs",
                &self.min_impersonation_ttl_secs,
            )
            .field(
                "max_impersonation_ttl_secs",
                &self.max_impersonation_ttl_secs,
            )
            .field("impersonation_session_key", &self.impersonation_session_key)
            .field("session_user_id_key", &self.session_user_id_key)
            .field("ban_exempt_paths", &self.ban_exempt_paths)
            .field(
                "ban_redirect_url",
                &self
                    .ban_redirect_url
                    .as_deref()
                    .map(sanitize_redirect_for_debug),
            )
            .field("audit_max_snapshot_bytes", &self.audit_max_snapshot_bytes)
            .field("audit_default_page_size", &self.audit_default_page_size)
            .field("audit_max_page_size", &self.audit_max_page_size)
            .finish()
    }
}

impl AdminConfig {
    /// Validates all configuration bounds and invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_impersonation_ttl_secs < 1 {
            return Err("min_impersonation_ttl_secs must be >= 1".into());
        }
        if self.max_impersonation_ttl_secs > ABSOLUTE_MAX_IMPERSONATION_TTL_SECS {
            return Err(format!(
                "max_impersonation_ttl_secs must be <= {ABSOLUTE_MAX_IMPERSONATION_TTL_SECS}"
            ));
        }
        if self.min_impersonation_ttl_secs > self.max_impersonation_ttl_secs {
            return Err("min_impersonation_ttl_secs must be <= max_impersonation_ttl_secs".into());
        }
        if !(self.min_impersonation_ttl_secs..=self.max_impersonation_ttl_secs)
            .contains(&self.impersonation_ttl_secs)
        {
            return Err(format!(
                "impersonation_ttl_secs must be {}..={}",
                self.min_impersonation_ttl_secs, self.max_impersonation_ttl_secs
            ));
        }
        validate_session_key("impersonation_session_key", &self.impersonation_session_key)?;
        validate_session_key("session_user_id_key", &self.session_user_id_key)?;

        if let Some(ref url) = self.ban_redirect_url {
            validate_safe_redirect_path(url)?;
        }

        if !(MIN_AUDIT_MAX_SNAPSHOT_BYTES..=MAX_AUDIT_MAX_SNAPSHOT_BYTES)
            .contains(&self.audit_max_snapshot_bytes)
        {
            return Err(format!(
                "audit_max_snapshot_bytes must be {MIN_AUDIT_MAX_SNAPSHOT_BYTES}..={MAX_AUDIT_MAX_SNAPSHOT_BYTES}"
            ));
        }
        if self.audit_default_page_size == 0
            || self.audit_max_page_size == 0
            || self.audit_max_page_size > ABSOLUTE_MAX_AUDIT_PAGE_SIZE
            || self.audit_default_page_size > self.audit_max_page_size
        {
            return Err(format!(
                "audit page sizes must satisfy 1 <= default <= max <= {ABSOLUTE_MAX_AUDIT_PAGE_SIZE}"
            ));
        }

        let max_page_size = usize::try_from(self.audit_max_page_size)
            .map_err(|_| "audit_max_page_size overflows usize".to_owned())?;
        let page_bytes = self
            .audit_max_snapshot_bytes
            .checked_mul(max_page_size)
            .ok_or_else(|| "audit page byte budget overflow".to_owned())?;
        if page_bytes > MAX_AUDIT_PAGE_BYTES {
            return Err(format!(
                "audit_max_snapshot_bytes * audit_max_page_size ({page_bytes} bytes) exceeds maximum page budget of {MAX_AUDIT_PAGE_BYTES} bytes"
            ));
        }

        Ok(())
    }

    /// Returns a validated root-relative redirect path if configured and safe.
    #[must_use]
    pub fn validated_ban_redirect_url(&self) -> Option<&str> {
        self.ban_redirect_url
            .as_deref()
            .map(str::trim)
            .filter(|url| validate_safe_redirect_path(url).is_ok())
    }
}

pub(crate) fn validate_session_key(label: &str, key: &str) -> Result<(), String> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed != key
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!(
            "Invalid {label}: must be a clean dot-delimited key without whitespace or control characters"
        ));
    }
    Ok(())
}

/// Ensures a redirect target is a clean root-relative path (preventing open redirects and CRLF injection).
pub(crate) fn validate_safe_redirect_path(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(
            "ban_redirect_url must be a clean root-relative path like '/banned' (no external hosts or whitespace)"
                .into(),
        );
    }
    Ok(())
}

fn sanitize_redirect_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((path, _query)) = trimmed.split_once('?') {
        format!("{path}?[REDACTED]")
    } else if trimmed.contains("://") {
        "[REDACTED_URL]".into()
    } else {
        trimmed.to_owned()
    }
}
