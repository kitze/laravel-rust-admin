use laravel::db::{self, all, any, col, values};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::AdminConfig;
use crate::error::{
    AdminError, MAX_ID_LEN, MAX_TARGET_TYPE_LEN, validate_optional_reason, validate_strict_id,
};

/// An immutable admin audit log entry persisted in `admin_audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAuditLog {
    pub id: i64,
    pub actor_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub reason: Option<String>,
    pub snapshot: Value,
    pub created_at: i64,
}

impl AdminAuditLog {
    /// Returns a keyset pagination cursor pointing at this audit log entry.
    #[must_use]
    pub const fn cursor(&self) -> AuditLogCursor {
        AuditLogCursor {
            created_at: self.created_at,
            id: self.id,
        }
    }
}

/// Keyset cursor for stable chronological pagination (`created_at DESC, id DESC`) without
/// duplicate entries during concurrent appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogCursor {
    pub created_at: i64,
    pub id: i64,
}

impl AuditLogCursor {
    /// Creates a keyset cursor at `(created_at, id)`.
    #[must_use]
    pub const fn new(created_at: i64, id: i64) -> Self {
        Self { created_at, id }
    }
}

/// Input payload for appending a new immutable audit log entry.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NewAuditLog {
    pub actor_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub reason: Option<String>,
    pub snapshot: Value,
}

impl NewAuditLog {
    /// Creates a new audit log entry with an empty JSON object snapshot (`{}`).
    #[must_use]
    pub fn new(
        actor_id: impl Into<String>,
        action: impl Into<String>,
        target_type: impl Into<String>,
        target_id: impl Into<String>,
    ) -> Self {
        Self {
            actor_id: actor_id.into(),
            action: action.into(),
            target_type: target_type.into(),
            target_id: target_id.into(),
            reason: None,
            snapshot: Value::Object(Default::default()),
        }
    }

    /// Attaches a human-readable reason for the admin action.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Attaches a JSON object snapshot capturing state at the time of the action.
    #[must_use]
    pub fn with_snapshot(mut self, snapshot: Value) -> Self {
        self.snapshot = snapshot;
        self
    }
}

/// Filter and pagination criteria for listing immutable audit log entries.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct AuditLogQuery {
    pub actor_id: Option<String>,
    pub action: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
    pub before: Option<AuditLogCursor>,
}

impl AuditLogQuery {
    /// Creates an unfiltered query (returns newest entries first up to default page size).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters entries by `actor_id`.
    #[must_use]
    pub fn actor_id(mut self, actor_id: impl Into<String>) -> Self {
        self.actor_id = Some(actor_id.into());
        self
    }

    /// Filters entries by `action`.
    #[must_use]
    pub fn action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }

    /// Filters entries by `target_type`.
    #[must_use]
    pub fn target_type(mut self, target_type: impl Into<String>) -> Self {
        self.target_type = Some(target_type.into());
        self
    }

    /// Filters entries by `target_id`.
    #[must_use]
    pub fn target_id(mut self, target_id: impl Into<String>) -> Self {
        self.target_id = Some(target_id.into());
        self
    }

    /// Sets the maximum number of entries to return.
    #[must_use]
    pub const fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Sets the number of newest entries to skip.
    #[must_use]
    pub const fn offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Sets an exclusive keyset cursor so only entries strictly older than `cursor`
    /// (`created_at < cursor.created_at OR (created_at = cursor.created_at AND id < cursor.id)`)
    /// are returned.
    #[must_use]
    pub const fn before(mut self, cursor: AuditLogCursor) -> Self {
        self.before = Some(cursor);
        self
    }

    /// Convenience helper setting the keyset cursor directly from the last entry of a prior page.
    #[must_use]
    pub const fn before_entry(self, entry: &AdminAuditLog) -> Self {
        self.before(entry.cursor())
    }
}

#[derive(db::FromRow)]
struct AuditLogRow {
    id: i64,
    actor_id: String,
    action: String,
    target_type: String,
    target_id: String,
    reason: Option<String>,
    snapshot_json: String,
    created_at: i64,
}

impl TryFrom<AuditLogRow> for AdminAuditLog {
    type Error = AdminError;

    fn try_from(row: AuditLogRow) -> Result<Self, Self::Error> {
        let snapshot: Value = serde_json::from_str(&row.snapshot_json)
            .map_err(|err| AdminError::CorruptedState(format!("invalid snapshot_json: {err}")))?;
        if !snapshot.is_object() {
            return Err(AdminError::CorruptedState(
                "stored snapshot_json is not a JSON object".into(),
            ));
        }
        Ok(Self {
            id: row.id,
            actor_id: row.actor_id,
            action: row.action,
            target_type: row.target_type,
            target_id: row.target_id,
            reason: row.reason,
            snapshot,
            created_at: row.created_at,
        })
    }
}

/// Strictly append-only service for recording and querying [`AdminAuditLog`] rows.
///
/// By design, this service exposes no update or delete operations.
#[derive(Debug, Clone, Default)]
pub struct AdminAuditLogService {
    config: AdminConfig,
}

impl AdminAuditLogService {
    /// Creates an audit log service after validating `config`.
    pub fn try_new(config: AdminConfig) -> Result<Self, AdminError> {
        config.validate().map_err(AdminError::InvalidConfig)?;
        Ok(Self { config })
    }

    /// Creates an audit log service from `config`.
    #[must_use]
    pub const fn new(config: AdminConfig) -> Self {
        Self { config }
    }

    /// Returns the service configuration.
    #[must_use]
    pub const fn config(&self) -> &AdminConfig {
        &self.config
    }

    /// Appends a new immutable audit log entry to `admin_audit_logs`.
    pub async fn record(&self, entry: NewAuditLog) -> Result<AdminAuditLog, AdminError> {
        self.config.validate().map_err(AdminError::InvalidConfig)?;

        let actor_id = validate_strict_id("actor_id", &entry.actor_id, MAX_ID_LEN)?;
        let action = validate_strict_id("action", &entry.action, MAX_ID_LEN)?;
        let target_type =
            validate_strict_id("target_type", &entry.target_type, MAX_TARGET_TYPE_LEN)?;
        let target_id = validate_strict_id("target_id", &entry.target_id, MAX_ID_LEN)?;
        let reason = validate_optional_reason("reason", entry.reason.as_deref())?;

        if !entry.snapshot.is_object() {
            return Err(AdminError::InvalidInput(
                "snapshot must be a JSON object".into(),
            ));
        }

        let snapshot_json = serde_json::to_string(&entry.snapshot)
            .map_err(|err| AdminError::InvalidInput(format!("invalid snapshot JSON: {err}")))?;
        if snapshot_json.len() > self.config.audit_max_snapshot_bytes {
            return Err(AdminError::InvalidInput(format!(
                "snapshot exceeds maximum size of {} bytes",
                self.config.audit_max_snapshot_bytes
            )));
        }
        // Validate round-trip deserializability (e.g. serde_json's 128-level recursion limit)
        // so `record` can never persist a row that bricks subsequent `find`/`list` queries.
        serde_json::from_str::<Value>(&snapshot_json).map_err(|_| {
            AdminError::InvalidInput("snapshot exceeds supported JSON nesting depth".into())
        })?;

        let created_at = laravel::now().timestamp().as_second();

        let id = db::table("admin_audit_logs")
            .insert_get_id(
                values! {
                    actor_id: actor_id.clone(),
                    action: action.clone(),
                    target_type: target_type.clone(),
                    target_id: target_id.clone(),
                    reason: reason.clone(),
                    snapshot_json: snapshot_json,
                    created_at: created_at,
                },
                "id",
            )
            .await?;

        Ok(AdminAuditLog {
            id,
            actor_id,
            action,
            target_type,
            target_id,
            reason,
            snapshot: entry.snapshot,
            created_at,
        })
    }

    /// Lists audit log entries matching `query`, ordered newest-first (`created_at DESC, id DESC`).
    pub async fn list(&self, query: AuditLogQuery) -> Result<Vec<AdminAuditLog>, AdminError> {
        self.config.validate().map_err(AdminError::InvalidConfig)?;

        if let Some(0) = query.limit {
            return Err(AdminError::InvalidInput("limit must be >= 1".into()));
        }

        let limit = query
            .limit
            .unwrap_or(self.config.audit_default_page_size)
            .min(self.config.audit_max_page_size);

        let mut builder = db::table("admin_audit_logs").select([
            "id",
            "actor_id",
            "action",
            "target_type",
            "target_id",
            "reason",
            "snapshot_json",
            "created_at",
        ]);

        if let Some(ref actor_id) = query.actor_id {
            let actor_id = validate_strict_id("actor_id", actor_id, MAX_ID_LEN)?;
            builder = builder.filter(col("actor_id").eq(actor_id));
        }
        if let Some(ref action) = query.action {
            let action = validate_strict_id("action", action, MAX_ID_LEN)?;
            builder = builder.filter(col("action").eq(action));
        }
        if let Some(ref target_type) = query.target_type {
            let target_type = validate_strict_id("target_type", target_type, MAX_TARGET_TYPE_LEN)?;
            builder = builder.filter(col("target_type").eq(target_type));
        }
        if let Some(ref target_id) = query.target_id {
            let target_id = validate_strict_id("target_id", target_id, MAX_ID_LEN)?;
            builder = builder.filter(col("target_id").eq(target_id));
        }
        if let Some(cursor) = query.before {
            builder = builder.filter(any([
                col("created_at").lt(cursor.created_at),
                all([
                    col("created_at").eq(cursor.created_at),
                    col("id").lt(cursor.id),
                ]),
            ]));
        }

        builder = builder
            .order_by(col("created_at").desc())
            .order_by(col("id").desc())
            .limit(limit);

        if let Some(offset) = query.offset {
            builder = builder.offset(offset);
        }

        let rows: Vec<AuditLogRow> = builder.get().await?;
        rows.into_iter().map(AdminAuditLog::try_from).collect()
    }

    /// Finds a single audit log entry by primary key `id`.
    pub async fn find(&self, id: i64) -> Result<Option<AdminAuditLog>, AdminError> {
        if id <= 0 {
            return Ok(None);
        }

        let row: Option<AuditLogRow> = db::table("admin_audit_logs")
            .select([
                "id",
                "actor_id",
                "action",
                "target_type",
                "target_id",
                "reason",
                "snapshot_json",
                "created_at",
            ])
            .filter(col("id").eq(id))
            .first()
            .await?;

        row.map(AdminAuditLog::try_from).transpose()
    }
}
