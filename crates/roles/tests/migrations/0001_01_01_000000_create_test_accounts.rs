use laravel::db::Transaction;

/// Supplies the account key and eligibility state used for grants.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.ulid("id").primary();
        })
        .await?;

    tx.query("CREATE VIEW role_grant_recipients AS SELECT id FROM users")
        .unprepared()
        .await?;

    Ok(())
}
