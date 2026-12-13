use std::fmt;
use std::future::Future;
use std::time::{Duration, Instant};

use laravel::config::Env;
use laravel::db;
use serde::{Deserialize, Serialize};

/// Default timeout applied to [`DiagnosticsService::ping_database`] so stalled connections or
/// exhausted pools cannot hang health checks indefinitely.
pub const DEFAULT_DB_PING_TIMEOUT: Duration = Duration::from_secs(3);

/// Describes an environment variable whose presence (never value) should be audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvRequirement {
    pub key: String,
    pub required: bool,
    pub category: String,
}

impl EnvRequirement {
    /// Creates an [`EnvRequirement`] with explicit `required` flag.
    #[must_use]
    pub fn new(key: impl Into<String>, required: bool, category: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            required,
            category: category.into(),
        }
    }

    /// Creates a required [`EnvRequirement`].
    #[must_use]
    pub fn required(key: impl Into<String>, category: impl Into<String>) -> Self {
        Self::new(key, true, category)
    }

    /// Creates an optional [`EnvRequirement`].
    #[must_use]
    pub fn optional(key: impl Into<String>, category: impl Into<String>) -> Self {
        Self::new(key, false, category)
    }
}

/// Redacted result of checking a single environment variable.
///
/// By design, this struct never stores or serializes the raw variable value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvCheckItem {
    pub key: String,
    pub present: bool,
    pub required: bool,
    pub category: String,
}

/// Result of a live `SELECT 1` database connectivity ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbPingReport {
    pub ok: bool,
    pub latency_ms: u64,
}

/// Safe deploy/runtime diagnostic report suitable for admin UIs and health dashboards.
///
/// Never includes raw environment variable values or database connection credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDiagnostics {
    pub app_version: String,
    pub app_env: String,
    pub uptime_secs: u64,
    pub db_ok: bool,
    pub latency_ms: u64,
    pub missing_required_env_count: usize,
    pub env_checklist: Vec<EnvCheckItem>,
}

impl RuntimeDiagnostics {
    /// Returns `true` when the database ping succeeded and all required env variables are present.
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        self.db_ok && self.missing_required_env_count == 0
    }
}

/// Checks `requirements` against a provided [`laravel::config::Env`], reporting only presence.
///
/// Empty or whitespace-only values are reported as `present: false`.
#[must_use]
pub fn check_env_with(env: &Env, requirements: &[EnvRequirement]) -> Vec<EnvCheckItem> {
    requirements
        .iter()
        .map(|req| {
            let key = req.key.trim();
            let present = !key.is_empty()
                && env
                    .get::<String>(key)
                    .is_some_and(|val| !val.trim().is_empty());
            EnvCheckItem {
                key: key.to_owned(),
                present,
                required: req.required,
                category: req.category.clone(),
            }
        })
        .collect()
}

/// Checks `requirements` against the current process environment (`std::env::var`), reporting only
/// presence. Empty or whitespace-only values count as `present: false`.
#[must_use]
pub fn check_process_env(requirements: &[EnvRequirement]) -> Vec<EnvCheckItem> {
    requirements
        .iter()
        .map(|req| {
            let key = req.key.trim();
            let present = !key.is_empty()
                && std::env::var(key)
                    .ok()
                    .is_some_and(|val| !val.trim().is_empty());
            EnvCheckItem {
                key: key.to_owned(),
                present,
                required: req.required,
                category: req.category.clone(),
            }
        })
        .collect()
}

/// Convenience alias for [`check_process_env`].
#[must_use]
pub fn check_env(requirements: &[EnvRequirement]) -> Vec<EnvCheckItem> {
    check_process_env(requirements)
}

/// Runtime diagnostics service providing redacted env checklists, uptime tracking, and live
/// database connectivity pings.
#[derive(Clone)]
pub struct DiagnosticsService {
    app_env: String,
    started_at: Instant,
    ping_timeout: Duration,
}

impl fmt::Debug for DiagnosticsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiagnosticsService")
            .field("app_env", &self.app_env)
            .field("uptime_secs", &self.uptime_secs())
            .field("ping_timeout", &self.ping_timeout)
            .finish()
    }
}

impl DiagnosticsService {
    /// Creates a new diagnostics service starting its uptime clock now.
    #[must_use]
    pub fn new(app_env: impl Into<String>) -> Self {
        Self::with_started_at(app_env, Instant::now())
    }

    /// Creates a diagnostics service using an explicit boot [`Instant`].
    #[must_use]
    pub fn with_started_at(app_env: impl Into<String>, started_at: Instant) -> Self {
        Self {
            app_env: app_env.into(),
            started_at,
            ping_timeout: DEFAULT_DB_PING_TIMEOUT,
        }
    }

    /// Sets the deadline enforced around database health pings (defaults to
    /// [`DEFAULT_DB_PING_TIMEOUT`]).
    #[must_use]
    pub const fn with_ping_timeout(mut self, timeout: Duration) -> Self {
        self.ping_timeout = timeout;
        self
    }

    /// Returns the configured database ping deadline.
    #[must_use]
    pub const fn ping_timeout(&self) -> Duration {
        self.ping_timeout
    }

    /// Returns the configured application environment name (e.g. `"production"`, `"testing"`).
    #[must_use]
    pub fn app_env(&self) -> &str {
        &self.app_env
    }

    /// Returns elapsed uptime in whole seconds since boot.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Audits `requirements` against the process environment (never exposes values).
    #[must_use]
    pub fn check_env(&self, requirements: &[EnvRequirement]) -> Vec<EnvCheckItem> {
        check_process_env(requirements)
    }

    /// Audits `requirements` against a specific [`laravel::config::Env`] (never exposes values).
    #[must_use]
    pub fn check_env_with(&self, env: &Env, requirements: &[EnvRequirement]) -> Vec<EnvCheckItem> {
        check_env_with(env, requirements)
    }

    /// Executes a live `SELECT 1` query against the default database connection, bounded by
    /// [`Self::ping_timeout`], and measures latency in milliseconds.
    pub async fn ping_database(&self) -> DbPingReport {
        self.ping_database_with_timeout(self.ping_timeout).await
    }

    /// Executes a live `SELECT 1` query against the default database connection with an explicit
    /// execution deadline.
    pub async fn ping_database_with_timeout(&self, timeout: Duration) -> DbPingReport {
        ping_future_with_timeout(timeout, async { db::query!("SELECT 1").scalar::<i64>().await })
            .await
    }

    /// Collects a full redacted [`RuntimeDiagnostics`] snapshot using the process environment and
    /// a live `SELECT 1` DB ping.
    pub async fn runtime_diagnostics(
        &self,
        app_version: &str,
        requirements: &[EnvRequirement],
    ) -> RuntimeDiagnostics {
        let checklist = self.check_env(requirements);
        self.build_diagnostics(app_version, checklist).await
    }

    /// Collects a full redacted [`RuntimeDiagnostics`] snapshot using a supplied [`Env`] and a
    /// live `SELECT 1` DB ping.
    pub async fn runtime_diagnostics_with_env(
        &self,
        app_version: &str,
        requirements: &[EnvRequirement],
        env: &Env,
    ) -> RuntimeDiagnostics {
        let checklist = self.check_env_with(env, requirements);
        self.build_diagnostics(app_version, checklist).await
    }

    async fn build_diagnostics(
        &self,
        app_version: &str,
        env_checklist: Vec<EnvCheckItem>,
    ) -> RuntimeDiagnostics {
        let ping = self.ping_database().await;
        let missing_required_env_count = env_checklist
            .iter()
            .filter(|item| item.required && !item.present)
            .count();

        RuntimeDiagnostics {
            app_version: app_version.to_owned(),
            app_env: self.app_env.clone(),
            uptime_secs: self.uptime_secs(),
            db_ok: ping.ok,
            latency_ms: ping.latency_ms,
            missing_required_env_count,
            env_checklist,
        }
    }
}

/// Runs an arbitrary ping future under an explicit deadline and produces a [`DbPingReport`].
pub(crate) async fn ping_future_with_timeout<F>(timeout: Duration, fut: F) -> DbPingReport
where
    F: Future<Output = laravel::Result<Option<i64>>>,
{
    let start = Instant::now();
    let timed = tokio::time::timeout(timeout, fut).await;
    let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    match timed {
        Ok(Ok(Some(1))) => DbPingReport {
            ok: true,
            latency_ms,
        },
        Ok(Ok(other)) => {
            tracing::warn!(result = ?other, "unexpected SELECT 1 diagnostics result");
            DbPingReport {
                ok: false,
                latency_ms,
            }
        }
        Ok(Err(err)) => {
            tracing::error!(error = %err, "database diagnostics ping failed");
            DbPingReport {
                ok: false,
                latency_ms,
            }
        }
        Err(_) => {
            tracing::warn!(
                timeout_ms = timeout.as_millis() as u64,
                latency_ms,
                "database diagnostics ping timed out"
            );
            DbPingReport {
                ok: false,
                latency_ms,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_future_with_timeout_fails_closed_on_stalled_future() {
        let report = ping_future_with_timeout(
            Duration::from_millis(25),
            std::future::pending::<laravel::Result<Option<i64>>>(),
        )
        .await;
        assert!(!report.ok);
        assert!(report.latency_ms >= 20);
    }
}
