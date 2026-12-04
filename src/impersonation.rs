use laravel::http::Request;
use laravel::session::Session;
use serde::{Deserialize, Serialize};

use crate::config::AdminConfig;
use crate::error::{AdminError, MAX_ID_LEN, validate_strict_id};

/// Metadata stored in the session while an admin impersonates another user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpersonationRecord {
    pub original_admin_id: String,
    pub target_id: String,
    pub started_at: i64,
    pub expires_at: i64,
}

impl ImpersonationRecord {
    /// Returns `true` when this impersonation session has expired at `now_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_secs: i64) -> bool {
        self.expires_at <= now_secs
    }

    /// Returns `true` when this impersonation session is still active at `now_secs`.
    #[must_use]
    pub const fn is_active(&self, now_secs: i64) -> bool {
        !self.is_expired(now_secs)
    }

    fn is_structurally_valid(&self) -> bool {
        validate_strict_id("original_admin_id", &self.original_admin_id, MAX_ID_LEN).is_ok()
            && validate_strict_id("target_id", &self.target_id, MAX_ID_LEN).is_ok()
            && self.original_admin_id != self.target_id
            && self.expires_at > self.started_at
    }
}

/// Inertia-ready camelCase shared prop describing the current request's impersonation state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpersonationProp {
    pub active: bool,
    pub original_admin_id: Option<String>,
    pub target_id: Option<String>,
    pub expires_at: Option<i64>,
}

impl ImpersonationProp {
    /// Returns an inactive impersonation prop (`active: false`, all fields `None`).
    #[must_use]
    pub const fn inactive() -> Self {
        Self {
            active: false,
            original_admin_id: None,
            target_id: None,
            expires_at: None,
        }
    }
}

impl From<ImpersonationRecord> for ImpersonationProp {
    fn from(record: ImpersonationRecord) -> Self {
        Self {
            active: true,
            original_admin_id: Some(record.original_admin_id),
            target_id: Some(record.target_id),
            expires_at: Some(record.expires_at),
        }
    }
}

/// Configurable manager for session-backed admin impersonation.
#[derive(Debug, Clone, Default)]
pub struct ImpersonationManager {
    config: AdminConfig,
}

impl ImpersonationManager {
    /// Creates a manager from [`AdminConfig`], validating its settings up front.
    pub fn try_new(config: AdminConfig) -> Result<Self, AdminError> {
        config.validate().map_err(AdminError::InvalidConfig)?;
        Ok(Self { config })
    }

    /// Creates a manager from [`AdminConfig`].
    #[must_use]
    pub const fn new(config: AdminConfig) -> Self {
        Self { config }
    }

    /// Returns the underlying configuration.
    #[must_use]
    pub const fn config(&self) -> &AdminConfig {
        &self.config
    }

    /// Starts an impersonation session with an explicit TTL in seconds.
    ///
    /// - Rejects self-impersonation (`422 SelfImpersonation`).
    /// - Rejects nested impersonation when an active, non-expired impersonation already exists
    ///   (`409 NestedImpersonation`). Expired prior state is automatically cleared first.
    /// - Regenerates the session ID and CSRF token to prevent session fixation.
    pub fn start_impersonation(
        &self,
        session: &Session,
        admin_id: &str,
        target_id: &str,
        ttl_secs: i64,
    ) -> Result<ImpersonationRecord, AdminError> {
        self.config.validate().map_err(AdminError::InvalidConfig)?;

        let admin_id = validate_strict_id("admin_id", admin_id, MAX_ID_LEN)?;
        let target_id = validate_strict_id("target_id", target_id, MAX_ID_LEN)?;

        if admin_id == target_id {
            return Err(AdminError::SelfImpersonation);
        }

        if !(self.config.min_impersonation_ttl_secs..=self.config.max_impersonation_ttl_secs)
            .contains(&ttl_secs)
        {
            return Err(AdminError::InvalidInput(format!(
                "ttl_secs must be {}..={}",
                self.config.min_impersonation_ttl_secs, self.config.max_impersonation_ttl_secs
            )));
        }

        if self.active_impersonation(session).is_some() {
            return Err(AdminError::NestedImpersonation);
        }

        let started_at = laravel::now().timestamp().as_second();
        let expires_at = started_at
            .checked_add(ttl_secs)
            .ok_or_else(|| AdminError::InvalidInput("impersonation expiry overflow".into()))?;

        let record = ImpersonationRecord {
            original_admin_id: admin_id,
            target_id,
            started_at,
            expires_at,
        };

        // Regenerate BEFORE storing the record so a random-generator failure leaves no partial state.
        session.regenerate().map_err(|err| {
            tracing::error!(error = %err, "failed to regenerate session on impersonation start");
            AdminError::Session
        })?;
        session.put(&self.config.impersonation_session_key, &record);

        Ok(record)
    }

    /// Starts an impersonation session using the configured default TTL (7 days by default).
    pub fn start_impersonation_default(
        &self,
        session: &Session,
        admin_id: &str,
        target_id: &str,
    ) -> Result<ImpersonationRecord, AdminError> {
        self.start_impersonation(
            session,
            admin_id,
            target_id,
            self.config.impersonation_ttl_secs,
        )
    }

    /// Stops any impersonation metadata stored on `session`, regenerates the session, and returns
    /// the previously active [`ImpersonationRecord`] (if valid and non-expired) so the caller can
    /// re-authenticate `original_admin_id`.
    ///
    /// Expired or malformed records are cleared and return `Ok(None)` so an expired impersonation
    /// session cannot be used to silently restore admin privileges.
    pub fn stop_impersonation(
        &self,
        session: &Session,
    ) -> Result<Option<ImpersonationRecord>, AdminError> {
        let key = &self.config.impersonation_session_key;
        if !session.exists(key) {
            return Ok(None);
        }

        let now = laravel::now().timestamp().as_second();
        let active_record = session
            .get::<ImpersonationRecord>(key)
            .filter(|rec| rec.is_structurally_valid() && rec.is_active(now));

        // Fail closed: clear metadata before regenerating.
        session.forget(key);
        session.regenerate().map_err(|err| {
            tracing::error!(error = %err, "failed to regenerate session on impersonation stop");
            AdminError::Session
        })?;

        Ok(active_record)
    }

    /// Returns the active impersonation record for `session`, auto-forgetting expired or malformed
    /// metadata.
    #[must_use]
    pub fn active_impersonation(&self, session: &Session) -> Option<ImpersonationRecord> {
        let key = &self.config.impersonation_session_key;
        if !session.exists(key) {
            return None;
        }

        let now = laravel::now().timestamp().as_second();
        match session.get::<ImpersonationRecord>(key) {
            Some(record) if record.is_structurally_valid() && record.is_active(now) => Some(record),
            _ => {
                session.forget(key);
                None
            }
        }
    }

    /// Builds an Inertia-ready [`ImpersonationProp`] from `session`.
    #[must_use]
    pub fn impersonation_prop(&self, session: &Session) -> ImpersonationProp {
        self.active_impersonation(session)
            .map_or_else(ImpersonationProp::inactive, ImpersonationProp::from)
    }

    /// Builds an Inertia-ready [`ImpersonationProp`] by reading [`Session`] from `request`
    /// extensions (returns an inactive prop when the route has no session).
    #[must_use]
    pub fn impersonation_prop_from_request(&self, request: &Request) -> ImpersonationProp {
        request
            .extension::<Session>()
            .map_or_else(ImpersonationProp::inactive, |session| {
                self.impersonation_prop(session)
            })
    }
}

/// Starts impersonation using [`AdminConfig::default`] bounds and session key.
pub fn start_impersonation(
    session: &Session,
    admin_id: &str,
    target_id: &str,
    ttl_secs: i64,
) -> Result<ImpersonationRecord, AdminError> {
    ImpersonationManager::default().start_impersonation(session, admin_id, target_id, ttl_secs)
}

/// Starts impersonation using [`AdminConfig::default`] (7-day TTL and `_admin.impersonation` key).
pub fn start_impersonation_default(
    session: &Session,
    admin_id: &str,
    target_id: &str,
) -> Result<ImpersonationRecord, AdminError> {
    ImpersonationManager::default().start_impersonation_default(session, admin_id, target_id)
}

/// Stops impersonation using the default `_admin.impersonation` session key.
pub fn stop_impersonation(session: &Session) -> Result<Option<ImpersonationRecord>, AdminError> {
    ImpersonationManager::default().stop_impersonation(session)
}

/// Reads the active impersonation record using the default `_admin.impersonation` key,
/// automatically clearing expired state.
#[must_use]
pub fn active_impersonation(session: &Session) -> Option<ImpersonationRecord> {
    ImpersonationManager::default().active_impersonation(session)
}

/// Builds an Inertia-ready [`ImpersonationProp`] from `session` using the default session key.
#[must_use]
pub fn impersonation_prop(session: &Session) -> ImpersonationProp {
    ImpersonationManager::default().impersonation_prop(session)
}

/// Builds an Inertia-ready [`ImpersonationProp`] from `request.extension::<Session>()` using the
/// default session key.
#[must_use]
pub fn impersonation_prop_from_request(request: &Request) -> ImpersonationProp {
    ImpersonationManager::default().impersonation_prop_from_request(request)
}
