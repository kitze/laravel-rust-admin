use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("admin_audit_logs", |table| {
            table
                .index(["created_at", "id"])
                .name("admin_audit_logs_created_id_idx");
        })
        .await
}
