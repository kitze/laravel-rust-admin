#![forbid(unsafe_code)]
//! Admin tooling for Laravel for Rust.
//!
//! Provides five production-ready primitives:
//! - [`impersonation`]: Session-backed admin impersonation with self/nested guards, expiry
//!   auto-clearing, session regeneration, and Inertia-ready camelCase props.
//! - [`bans`]: Database-backed (`admin_user_bans`) or custom-table (`BanLookup`) user bans with
//!   [`EnforceUserBan`] middleware that auto-clears expired timed bans.
//! - [`audit`]: Strictly append-only [`AdminAuditLogService`] backed by `admin_audit_logs`.
//! - [`diagnostics`]: Redacted environment checklists (never leaking values) and live `SELECT 1`
//!   runtime diagnostics.
//! - [`ops`]: Pure revenue, unverified-amount, sync-lag, and flagged-order summary aggregation.

pub mod audit;
pub mod bans;
pub mod config;
pub mod diagnostics;
pub mod error;
pub mod impersonation;
pub mod ops;

use std::time::Instant;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::Request;
use laravel::session::Session;

pub use crate::audit::{AdminAuditLog, AdminAuditLogService, AuditLogQuery, NewAuditLog};
pub use crate::bans::{
    BanCheck, BanLookup, BanRecord, BanRepository, BanService, BannedResponse, BoxFuture,
    EnforceUserBan, SessionUserIdResolver, UserIdResolver, extract_session_user_id,
    extract_user_id_from_request,
};
pub use crate::config::{
    ABSOLUTE_MAX_AUDIT_PAGE_SIZE, ABSOLUTE_MAX_IMPERSONATION_TTL_SECS, AdminConfig,
    DEFAULT_AUDIT_MAX_PAGE_SIZE, DEFAULT_AUDIT_MAX_SNAPSHOT_BYTES, DEFAULT_AUDIT_PAGE_SIZE,
    DEFAULT_IMPERSONATION_SESSION_KEY, DEFAULT_IMPERSONATION_TTL_SECS,
    DEFAULT_MAX_IMPERSONATION_TTL_SECS, DEFAULT_MIN_IMPERSONATION_TTL_SECS,
    DEFAULT_SESSION_USER_ID_KEY, MAX_AUDIT_MAX_SNAPSHOT_BYTES, MIN_AUDIT_MAX_SNAPSHOT_BYTES,
    default_ban_exempt_paths,
};
pub use crate::diagnostics::{
    DbPingReport, DiagnosticsService, EnvCheckItem, EnvRequirement, RuntimeDiagnostics, check_env,
    check_env_with, check_process_env,
};
pub use crate::error::AdminError;
pub use crate::impersonation::{
    ImpersonationManager, ImpersonationProp, ImpersonationRecord, active_impersonation,
    impersonation_prop, impersonation_prop_from_request, start_impersonation,
    start_impersonation_default, stop_impersonation,
};
pub use crate::ops::{
    AdminOpsOverview, CurrencyRevenue, FlaggedOrderItem, SubscriptionMetricRow,
    summarize_ops_overview, summarize_ops_overview_limited,
};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Unified facade composing impersonation, user bans, immutable audit logs, and runtime
/// diagnostics under one injectable singleton.
#[derive(Debug, Clone)]
pub struct AdminService {
    config: AdminConfig,
    impersonation: ImpersonationManager,
    bans: BanService,
    audit: AdminAuditLogService,
    diagnostics: DiagnosticsService,
}

impl AdminService {
    /// Creates an [`AdminService`] with a fresh uptime clock.
    #[must_use]
    pub fn new(config: AdminConfig, app_env: impl Into<String>) -> Self {
        Self::with_started_at(config, app_env, Instant::now())
    }

    /// Creates an [`AdminService`] anchored to a specific boot [`Instant`].
    #[must_use]
    pub fn with_started_at(
        config: AdminConfig,
        app_env: impl Into<String>,
        started_at: Instant,
    ) -> Self {
        let impersonation = ImpersonationManager::new(config.clone());
        let audit = AdminAuditLogService::new(config.clone());
        let bans = BanService::new();
        let diagnostics = DiagnosticsService::with_started_at(app_env, started_at);
        Self {
            config,
            impersonation,
            bans,
            audit,
            diagnostics,
        }
    }

    /// Returns the loaded [`AdminConfig`].
    #[must_use]
    pub const fn config(&self) -> &AdminConfig {
        &self.config
    }

    /// Returns the configured [`ImpersonationManager`].
    #[must_use]
    pub const fn impersonation(&self) -> &ImpersonationManager {
        &self.impersonation
    }

    /// Returns the database-backed [`BanService`].
    #[must_use]
    pub const fn bans(&self) -> &BanService {
        &self.bans
    }

    /// Returns the append-only [`AdminAuditLogService`].
    #[must_use]
    pub const fn audit(&self) -> &AdminAuditLogService {
        &self.audit
    }

    /// Returns the [`DiagnosticsService`].
    #[must_use]
    pub const fn diagnostics(&self) -> &DiagnosticsService {
        &self.diagnostics
    }

    /// Builds an [`EnforceUserBan`] middleware instance from this service's [`AdminConfig`].
    #[must_use]
    pub fn ban_middleware(&self) -> EnforceUserBan {
        EnforceUserBan::from_config(&self.config)
    }

    /// Delegates to [`ImpersonationManager::start_impersonation`].
    pub fn start_impersonation(
        &self,
        session: &Session,
        admin_id: &str,
        target_id: &str,
        ttl_secs: i64,
    ) -> Result<ImpersonationRecord, AdminError> {
        self.impersonation
            .start_impersonation(session, admin_id, target_id, ttl_secs)
    }

    /// Delegates to [`ImpersonationManager::start_impersonation_default`].
    pub fn start_impersonation_default(
        &self,
        session: &Session,
        admin_id: &str,
        target_id: &str,
    ) -> Result<ImpersonationRecord, AdminError> {
        self.impersonation
            .start_impersonation_default(session, admin_id, target_id)
    }

    /// Delegates to [`ImpersonationManager::stop_impersonation`].
    pub fn stop_impersonation(
        &self,
        session: &Session,
    ) -> Result<Option<ImpersonationRecord>, AdminError> {
        self.impersonation.stop_impersonation(session)
    }

    /// Delegates to [`ImpersonationManager::active_impersonation`].
    #[must_use]
    pub fn active_impersonation(&self, session: &Session) -> Option<ImpersonationRecord> {
        self.impersonation.active_impersonation(session)
    }

    /// Delegates to [`ImpersonationManager::impersonation_prop`].
    #[must_use]
    pub fn impersonation_prop(&self, session: &Session) -> ImpersonationProp {
        self.impersonation.impersonation_prop(session)
    }

    /// Delegates to [`ImpersonationManager::impersonation_prop_from_request`].
    #[must_use]
    pub fn impersonation_prop_from_request(&self, request: &Request) -> ImpersonationProp {
        self.impersonation.impersonation_prop_from_request(request)
    }

    /// Delegates to [`BanService::ban_user`].
    pub async fn ban_user(
        &self,
        user_id: &str,
        reason: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<BanRecord, AdminError> {
        self.bans.ban_user(user_id, reason, expires_at).await
    }

    /// Delegates to [`BanService::unban_user`].
    pub async fn unban_user(&self, user_id: &str) -> Result<(), AdminError> {
        self.bans.unban_user(user_id).await
    }

    /// Delegates to [`BanService::check_ban`].
    pub async fn check_ban(&self, user_id: &str) -> Result<BanCheck, AdminError> {
        self.bans.check_ban(user_id).await
    }

    /// Delegates to [`AdminAuditLogService::record`].
    pub async fn record_audit(&self, entry: NewAuditLog) -> Result<AdminAuditLog, AdminError> {
        self.audit.record(entry).await
    }

    /// Delegates to [`AdminAuditLogService::list`].
    pub async fn list_audit(&self, query: AuditLogQuery) -> Result<Vec<AdminAuditLog>, AdminError> {
        self.audit.list(query).await
    }

    /// Delegates to [`DiagnosticsService::runtime_diagnostics`].
    pub async fn runtime_diagnostics(
        &self,
        app_version: &str,
        requirements: &[EnvRequirement],
    ) -> RuntimeDiagnostics {
        self.diagnostics
            .runtime_diagnostics(app_version, requirements)
            .await
    }
}

/// Registers `admin_audit_logs` and `admin_user_bans` migrations, discovers [`AdminConfig`],
/// and binds [`AdminService`], [`AdminAuditLogService`], [`BanService`], and
/// [`DiagnosticsService`] singletons.
pub struct AdminServiceProvider;

impl ServiceProvider for AdminServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let boot_instant = Instant::now();
        app.migrations().add(migrations());

        app.singleton(async |app| {
            let config = app.config().section::<AdminConfig>().clone();
            if let Err(err) = config.validate() {
                tracing::error!(error = %err, "Invalid ADMIN_* configuration");
            }
            Ok(AdminAuditLogService::new(config))
        });

        app.singleton(async |_app| Ok(BanService::new()));

        app.singleton(move |app| async move {
            let app_env = app.config().app.env.as_str().to_owned();
            Ok(DiagnosticsService::with_started_at(app_env, boot_instant))
        });

        app.singleton(move |app| async move {
            let config = app.config().section::<AdminConfig>().clone();
            if let Err(err) = config.validate() {
                tracing::error!(error = %err, "Invalid ADMIN_* configuration");
            }
            let app_env = app.config().app.env.as_str().to_owned();
            Ok(AdminService::with_started_at(config, app_env, boot_instant))
        });
    }
}
