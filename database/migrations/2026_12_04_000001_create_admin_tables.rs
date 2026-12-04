use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("admin_audit_logs", |table| {
            table.id();
            table.string("actor_id").length(128);
            table.string("action").length(128).index();
            table.string("target_type").length(64);
            table.string("target_id").length(128);
            table.text("reason").nullable();
            table.text("snapshot_json");
            table.big_integer("created_at");

            table
                .index(["target_type", "target_id", "created_at"])
                .name("admin_audit_logs_target_created_idx");
            table
                .index(["actor_id", "created_at"])
                .name("admin_audit_logs_actor_created_idx");
        })
        .await?;

    tx.schema()
        .create("admin_user_bans", |table| {
            table.id();
            table.string("user_id").length(128).unique();
            table.boolean("banned").default(false);
            table.text("ban_reason").nullable();
            table.big_integer("ban_expires_at").nullable();
            table.big_integer("banned_at").nullable();
            table.big_integer("updated_at");

            table
                .index(["banned", "ban_expires_at"])
                .name("admin_user_bans_banned_expires_idx");
        })
        .await
}
