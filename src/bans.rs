use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::db::{self, col, values};
use laravel::http::{Json, Middleware, Next, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{
    AdminConfig, DEFAULT_SESSION_USER_ID_KEY, default_ban_exempt_paths, validate_safe_redirect_path,
    validate_session_key,
};
use crate::error::{AdminError, MAX_ID_LEN, validate_optional_reason, validate_strict_id};

/// Boxed `Send` future alias used by object-safe async traits in this crate.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Represents a user's ban state (compatible with both `admin_user_bans` and custom `users` tables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BanRecord {
    pub user_id: String,
    pub banned: bool,
    pub ban_reason: Option<String>,
    pub ban_expires_at: Option<i64>,
}

impl BanRecord {
    /// Returns `true` when the user has a permanent ban (`banned == true` and no expiry).
    #[must_use]
    pub const fn is_permanent(&self) -> bool {
        self.banned && self.ban_expires_at.is_none()
    }

    /// Returns `true` when the ban is currently active at `now_secs`.
    ///
    /// A permanent ban (`ban_expires_at == None`) is always active while `banned == true`.
    /// A timed ban (`Some(ts)`) is active iff `ts > now_secs`.
    #[must_use]
    pub const fn is_active(&self, now_secs: i64) -> bool {
        if !self.banned {
            return false;
        }
        match self.ban_expires_at {
            None => true,
            Some(ts) => ts > now_secs,
        }
    }

    /// Returns `true` when `banned == true` and `ban_expires_at` is `Some(ts)` with `ts <= now_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_secs: i64) -> bool {
        if !self.banned {
            return false;
        }
        match self.ban_expires_at {
            None => false,
            Some(ts) => ts <= now_secs,
        }
    }
}

/// Outcome of checking a user's ban status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BanCheck {
    /// User has no active ban.
    Allowed,
    /// User had an expired timed ban that was automatically cleared.
    ExpiredCleared,
    /// User has an active permanent or timed ban.
    Banned(BanRecord),
}

impl BanCheck {
    /// Returns `true` when the user is actively banned.
    #[must_use]
    pub const fn is_banned(&self) -> bool {
        matches!(self, Self::Banned(_))
    }

    /// Returns `true` when the user is allowed (`Allowed` or `ExpiredCleared`).
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        !self.is_banned()
    }

    /// Consumes the outcome and returns the active [`BanRecord`], if banned.
    #[must_use]
    pub fn into_record(self) -> Option<BanRecord> {
        match self {
            Self::Banned(record) => Some(record),
            Self::Allowed | Self::ExpiredCleared => None,
        }
    }
}

/// Async lookup and clear trait for ban backends.
///
/// Implemented out of the box by [`BanService`] (backed by `admin_user_bans`), and easily
/// implemented by applications storing `banned`, `ban_reason`, and `ban_expires_at` directly on
/// their own `users` table.
pub trait BanLookup: Send + Sync + 'static {
    /// Reads the stored ban state for `user_id`.
    fn get_ban<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<BanRecord>, AdminError>>;

    /// Clears the ban state for `user_id`.
    fn clear_ban<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<(), AdminError>>;

    /// Atomically clears the ban for `user_id` ONLY if it is still a timed ban expired at or before
    /// `expired_by`, returning `true` when a ban was cleared.
    ///
    /// SQL-backed custom implementors SHOULD override this with a conditional `UPDATE ... WHERE
    /// ban_expires_at IS NOT NULL AND ban_expires_at <= expired_by` so a concurrent re-ban cannot
    /// be wiped by a stale read.
    fn clear_expired_ban<'a>(
        &'a self,
        user_id: &'a str,
        expired_by: i64,
    ) -> BoxFuture<'a, Result<bool, AdminError>> {
        Box::pin(async move {
            let Some(latest) = self.get_ban(user_id).await? else {
                return Ok(false);
            };
            if !latest.is_expired(expired_by) {
                return Ok(false);
            }
            self.clear_ban(user_id).await?;
            Ok(true)
        })
    }

    /// Checks whether `user_id` is currently banned, automatically clearing expired timed bans.
    fn check_ban<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<BanCheck, AdminError>> {
        Box::pin(async move {
            let Some(record) = self.get_ban(user_id).await? else {
                return Ok(BanCheck::Allowed);
            };
            if !record.banned {
                return Ok(BanCheck::Allowed);
            }
            let now = laravel::now().timestamp().as_second();
            if !record.is_expired(now) {
                return Ok(BanCheck::Banned(record));
            }
            if self.clear_expired_ban(user_id, now).await? {
                return Ok(BanCheck::ExpiredCleared);
            }
            match self.get_ban(user_id).await? {
                Some(latest) if latest.is_active(now) => Ok(BanCheck::Banned(latest)),
                _ => Ok(BanCheck::Allowed),
            }
        })
    }
}

#[derive(db::FromRow)]
struct BanRow {
    user_id: String,
    banned: bool,
    ban_reason: Option<String>,
    ban_expires_at: Option<i64>,
}

impl From<BanRow> for BanRecord {
    fn from(row: BanRow) -> Self {
        Self {
            user_id: row.user_id,
            banned: row.banned,
            ban_reason: row.ban_reason,
            ban_expires_at: row.ban_expires_at,
        }
    }
}

/// Database-backed ban service operating on the `admin_user_bans` table.
#[derive(Debug, Clone, Default)]
pub struct BanService;

/// Alias for [`BanService`] for callers preferring repository naming.
pub type BanRepository = BanService;

impl BanService {
    /// Creates a new database-backed [`BanService`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Bans `user_id` permanently (`expires_at: None`) or until a unix timestamp (`Some(ts)`).
    pub async fn ban_user(
        &self,
        user_id: &str,
        reason: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<BanRecord, AdminError> {
        let user_id = validate_strict_id("user_id", user_id, MAX_ID_LEN)?;
        let ban_reason = validate_optional_reason("ban_reason", reason)?;
        if let Some(ts) = expires_at
            && ts <= 0
        {
            return Err(AdminError::InvalidInput(
                "ban_expires_at must be a positive unix timestamp".into(),
            ));
        }

        let now = laravel::now().timestamp().as_second();
        let row = values! {
            user_id: user_id.clone(),
            banned: true,
            ban_reason: ban_reason.clone(),
            ban_expires_at: expires_at,
            banned_at: Some(now),
            updated_at: now,
        };

        db::table("admin_user_bans")
            .upsert(
                [row],
                ["user_id"],
                [
                    "banned",
                    "ban_reason",
                    "ban_expires_at",
                    "banned_at",
                    "updated_at",
                ],
            )
            .await?;

        Ok(BanRecord {
            user_id,
            banned: true,
            ban_reason,
            ban_expires_at: expires_at,
        })
    }

    /// Bans `user_id` for `duration_secs` seconds starting from now.
    pub async fn ban_user_for(
        &self,
        user_id: &str,
        reason: Option<&str>,
        duration_secs: i64,
    ) -> Result<BanRecord, AdminError> {
        if duration_secs <= 0 {
            return Err(AdminError::InvalidInput(
                "duration_secs must be positive".into(),
            ));
        }
        let now = laravel::now().timestamp().as_second();
        let expires_at = now
            .checked_add(duration_secs)
            .ok_or_else(|| AdminError::InvalidInput("ban expiry timestamp overflow".into()))?;
        self.ban_user(user_id, reason, Some(expires_at)).await
    }

    /// Removes any active ban for `user_id`.
    pub async fn unban_user(&self, user_id: &str) -> Result<(), AdminError> {
        let user_id = validate_strict_id("user_id", user_id, MAX_ID_LEN)?;
        let now = laravel::now().timestamp().as_second();

        db::table("admin_user_bans")
            .filter(col("user_id").eq(user_id))
            .update(values! {
                banned: false,
                ban_reason: Option::<String>::None,
                ban_expires_at: Option::<i64>::None,
                updated_at: now,
            })
            .await?;

        Ok(())
    }

    /// Fetches the stored ban record for `user_id`, if any row exists.
    pub async fn get_ban(&self, user_id: &str) -> Result<Option<BanRecord>, AdminError> {
        let user_id = validate_strict_id("user_id", user_id, MAX_ID_LEN)?;
        let row: Option<BanRow> = db::table("admin_user_bans")
            .select(["user_id", "banned", "ban_reason", "ban_expires_at"])
            .filter(col("user_id").eq(user_id))
            .first()
            .await?;

        Ok(row.map(BanRecord::from))
    }

    /// Checks whether `user_id` is currently banned, atomically clearing expired timed bans in
    /// `admin_user_bans`.
    pub async fn check_ban(&self, user_id: &str) -> Result<BanCheck, AdminError> {
        let user_id = validate_strict_id("user_id", user_id, MAX_ID_LEN)?;
        let Some(record) = self.get_ban(&user_id).await? else {
            return Ok(BanCheck::Allowed);
        };
        if !record.banned {
            return Ok(BanCheck::Allowed);
        }

        let now = laravel::now().timestamp().as_second();
        if !record.is_expired(now) {
            return Ok(BanCheck::Banned(record));
        }

        // Guarded conditional update prevents wiping a freshly re-applied ban in a concurrent race.
        let cleared = db::table("admin_user_bans")
            .filter(
                col("user_id").eq(user_id.clone())
                    & col("banned").eq(true)
                    & col("ban_expires_at").is_not_null()
                    & col("ban_expires_at").le(now),
            )
            .update(values! {
                banned: false,
                ban_reason: Option::<String>::None,
                ban_expires_at: Option::<i64>::None,
                updated_at: now,
            })
            .await?;

        if cleared > 0 {
            return Ok(BanCheck::ExpiredCleared);
        }

        // Row changed concurrently; re-read authoritative state.
        match self.get_ban(&user_id).await? {
            Some(latest) if latest.is_active(now) => Ok(BanCheck::Banned(latest)),
            _ => Ok(BanCheck::Allowed),
        }
    }
}

impl BanLookup for BanService {
    fn get_ban<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<BanRecord>, AdminError>> {
        Box::pin(async move { Self::get_ban(self, user_id).await })
    }

    fn clear_ban<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<(), AdminError>> {
        Box::pin(async move { Self::unban_user(self, user_id).await })
    }

    fn clear_expired_ban<'a>(
        &'a self,
        user_id: &'a str,
        expired_by: i64,
    ) -> BoxFuture<'a, Result<bool, AdminError>> {
        Box::pin(async move {
            let user_id = validate_strict_id("user_id", user_id, MAX_ID_LEN)?;
            let now = laravel::now().timestamp().as_second();
            let cleared = db::table("admin_user_bans")
                .filter(
                    col("user_id").eq(user_id)
                        & col("banned").eq(true)
                        & col("ban_expires_at").is_not_null()
                        & col("ban_expires_at").le(expired_by),
                )
                .update(values! {
                    banned: false,
                    ban_reason: Option::<String>::None,
                    ban_expires_at: Option::<i64>::None,
                    updated_at: now,
                })
                .await?;
            Ok(cleared > 0)
        })
    }

    fn check_ban<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<BanCheck, AdminError>> {
        Box::pin(async move { Self::check_ban(self, user_id).await })
    }
}

/// Extracts the authenticated user ID (as a `String`) from `session` at `key`
/// (e.g. [`DEFAULT_SESSION_USER_ID_KEY`] = `"_auth.web.id"`).
///
/// Supports both string and numeric user IDs stored in session JSON.
#[must_use]
pub fn extract_session_user_id(session: &Session, key: &str) -> Option<String> {
    let value: Value = session.get(key)?;
    match value {
        Value::String(id) if !id.trim().is_empty() => Some(id),
        Value::Number(num) => Some(num.to_string()),
        _ => None,
    }
}

/// Extracts the authenticated user ID from `request`'s [`Session`] using
/// [`DEFAULT_SESSION_USER_ID_KEY`] (`"_auth.web.id"`).
#[must_use]
pub fn extract_user_id_from_request(request: &Request) -> Option<String> {
    request
        .extension::<Session>()
        .and_then(|session| extract_session_user_id(session, DEFAULT_SESSION_USER_ID_KEY))
}

/// Strategy trait for extracting the current user's ID from an incoming [`Request`].
pub trait UserIdResolver: Send + Sync + 'static {
    /// Resolves the current user ID for `request`, or `Ok(None)` for unauthenticated requests.
    fn resolve_user_id<'a>(
        &'a self,
        request: &'a Request,
    ) -> BoxFuture<'a, Result<Option<String>, AdminError>>;
}

/// Built-in [`UserIdResolver`] that reads a session key (default `"_auth.web.id"`) from
/// `request.extension::<Session>()`.
#[derive(Debug, Clone)]
pub struct SessionUserIdResolver {
    key: String,
}

impl Default for SessionUserIdResolver {
    fn default() -> Self {
        Self {
            key: DEFAULT_SESSION_USER_ID_KEY.to_owned(),
        }
    }
}

impl SessionUserIdResolver {
    /// Creates a session resolver reading from a custom dot-notation session key.
    #[must_use]
    pub fn new(key: impl Into<String>) -> Self {
        Self { key: key.into() }
    }
}

impl UserIdResolver for SessionUserIdResolver {
    fn resolve_user_id<'a>(
        &'a self,
        request: &'a Request,
    ) -> BoxFuture<'a, Result<Option<String>, AdminError>> {
        let user_id = request
            .extension::<Session>()
            .and_then(|session| extract_session_user_id(session, &self.key));
        Box::pin(async move { Ok(user_id) })
    }
}

struct SyncUserIdResolver<F>(F);

impl<F> UserIdResolver for SyncUserIdResolver<F>
where
    F: Fn(&Request) -> Option<String> + Send + Sync + 'static,
{
    fn resolve_user_id<'a>(
        &'a self,
        request: &'a Request,
    ) -> BoxFuture<'a, Result<Option<String>, AdminError>> {
        let user_id = (self.0)(request);
        Box::pin(async move { Ok(user_id) })
    }
}

struct AsyncUserIdResolver<F>(F);

impl<F> UserIdResolver for AsyncUserIdResolver<F>
where
    F: for<'a> Fn(&'a Request) -> BoxFuture<'a, Result<Option<String>, AdminError>>
        + Send
        + Sync
        + 'static,
{
    fn resolve_user_id<'a>(
        &'a self,
        request: &'a Request,
    ) -> BoxFuture<'a, Result<Option<String>, AdminError>> {
        (self.0)(request)
    }
}

/// JSON response body returned with `403 Forbidden` when a banned user makes a JSON request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BannedResponse {
    pub error: String,
    pub reason: Option<String>,
    pub expires_at: Option<i64>,
}

/// Middleware that enforces user bans, auto-clears expired timed bans, and skips exempt paths.
#[derive(Clone)]
pub struct EnforceUserBan {
    lookup: Arc<dyn BanLookup>,
    resolver: Arc<dyn UserIdResolver>,
    exempt_paths: Vec<String>,
    redirect_url: Option<String>,
}

impl fmt::Debug for EnforceUserBan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnforceUserBan")
            .field("exempt_paths", &self.exempt_paths)
            .field("has_redirect_url", &self.redirect_url.is_some())
            .finish_non_exhaustive()
    }
}

impl EnforceUserBan {
    /// Creates ban enforcement middleware backed by a custom [`BanLookup`] implementation
    /// (for example, querying `banned` / `ban_reason` / `ban_expires_at` on your `users` table).
    #[must_use]
    pub fn new(lookup: impl BanLookup) -> Self {
        Self {
            lookup: Arc::new(lookup),
            resolver: Arc::new(SessionUserIdResolver::default()),
            exempt_paths: default_ban_exempt_paths(),
            redirect_url: None,
        }
    }

    /// Creates ban enforcement middleware backed by the built-in `admin_user_bans` table
    /// ([`BanService`]).
    #[must_use]
    pub fn database() -> Self {
        Self::new(BanService::new())
    }

    /// Creates ban enforcement middleware initialized from [`AdminConfig`].
    #[must_use]
    pub fn from_config(config: &AdminConfig) -> Self {
        let mut mw = Self::database()
            .with_session_user_id_key(config.session_user_id_key.clone())
            .with_exempt_paths(config.ban_exempt_paths.clone());
        if let Some(url) = config.validated_ban_redirect_url() {
            mw = mw.with_redirect_url(url);
        }
        mw
    }

    /// Replaces the [`BanLookup`] backend.
    #[must_use]
    pub fn with_lookup(mut self, lookup: impl BanLookup) -> Self {
        self.lookup = Arc::new(lookup);
        self
    }

    /// Replaces the user ID resolver with a custom [`UserIdResolver`] implementation.
    #[must_use]
    pub fn with_resolver(mut self, resolver: impl UserIdResolver) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// Replaces the user ID resolver with a synchronous closure inspecting `&Request`.
    #[must_use]
    pub fn with_sync_resolver(
        mut self,
        resolver: impl Fn(&Request) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Arc::new(SyncUserIdResolver(resolver));
        self
    }

    /// Replaces the user ID resolver with an async closure returning a [`BoxFuture`].
    #[must_use]
    pub fn with_async_resolver(
        mut self,
        resolver: impl for<'a> Fn(&'a Request) -> BoxFuture<'a, Result<Option<String>, AdminError>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.resolver = Arc::new(AsyncUserIdResolver(resolver));
        self
    }

    /// Configures the session key used by [`SessionUserIdResolver`].
    ///
    /// Invalid keys are rejected (retaining the previous valid resolver) so a malformed config
    /// cannot silently cause ban enforcement to fail open.
    #[must_use]
    pub fn with_session_user_id_key(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        if let Err(err) = validate_session_key("session_user_id_key", &key) {
            tracing::error!(error = %err, "Ignoring invalid session_user_id_key on EnforceUserBan");
            return self;
        }
        self.resolver = Arc::new(SessionUserIdResolver::new(key));
        self
    }

    /// Replaces the list of paths exempt from ban checks.
    #[must_use]
    pub fn with_exempt_paths(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.exempt_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Appends a single exempt path (exact match or prefix wildcard ending in `/*`).
    #[must_use]
    pub fn add_exempt_path(mut self, path: impl Into<String>) -> Self {
        self.exempt_paths.push(path.into());
        self
    }

    /// Sets an optional root-relative redirect target for banned non-JSON web requests.
    ///
    /// External URLs or malformed paths are ignored so this cannot create an open redirect.
    #[must_use]
    pub fn with_redirect_url(mut self, url: impl Into<String>) -> Self {
        let url = url.into();
        if validate_safe_redirect_path(&url).is_ok() {
            self.redirect_url = Some(url.trim().to_owned());
        } else {
            tracing::warn!("Ignoring invalid ban_redirect_url; falling back to 403 response");
            self.redirect_url = None;
        }
        self
    }

    fn is_exempt(&self, request_path: &str) -> bool {
        let normalized_req = normalize_path(request_path);

        if let Some(ref redirect_url) = self.redirect_url {
            let redirect_path = redirect_url
                .split(['?', '#'])
                .next()
                .unwrap_or(redirect_url);
            if path_matches(normalized_req, redirect_path) {
                return true;
            }
        }

        self.exempt_paths
            .iter()
            .any(|exempt| path_matches(normalized_req, exempt))
    }

    fn rejected_response(&self, request: &Request, record: BanRecord) -> Response {
        if request.wants_json() {
            let body = BannedResponse {
                error: "account_banned".to_owned(),
                reason: record.ban_reason,
                expires_at: record.ban_expires_at,
            };
            return Response::new(Json(body)).with_status(StatusCode::FORBIDDEN);
        }

        if let Some(ref url) = self.redirect_url {
            return Response::new(Redirect::to(url.clone()));
        }

        let message = match record.ban_reason {
            Some(reason) => format!("Your account has been suspended: {reason}"),
            None => "Your account has been suspended.".to_owned(),
        };
        Response::new(message).with_status(StatusCode::FORBIDDEN)
    }
}

impl Middleware for EnforceUserBan {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if self.is_exempt(request.path()) {
            return Ok(next.run(request).await);
        }

        let Some(user_id) = self.resolver.resolve_user_id(&request).await? else {
            return Ok(next.run(request).await);
        };

        let user_id = user_id.trim();
        if user_id.is_empty() {
            return Ok(next.run(request).await);
        }

        match self.lookup.check_ban(user_id).await? {
            BanCheck::Allowed | BanCheck::ExpiredCleared => Ok(next.run(request).await),
            BanCheck::Banned(record) => Ok(self.rejected_response(&request, record)),
        }
    }
}

fn normalize_path(path: &str) -> &str {
    let trimmed = path.trim();
    if trimmed == "/" {
        "/"
    } else {
        trimmed.trim_end_matches('/')
    }
}

fn path_matches(normalized_request_path: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(prefix) = trimmed.strip_suffix("/*") {
        let prefix = normalize_path(prefix);
        if prefix.is_empty() || prefix == "/" {
            return normalized_request_path.starts_with('/');
        }
        return normalized_request_path == prefix
            || normalized_request_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    normalized_request_path == normalize_path(trimmed)
}
