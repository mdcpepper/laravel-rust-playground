use laravel::db::Transaction;

/// Creates organisations, periods of access and the restricted discovery lookup.
///
/// # Errors
///
/// Returns a database error if the account schema is missing or installation fails.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("tenants", |table| {
            table.ulid("id").primary();
            table.string("name");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("tenancies", |table| {
            table.ulid("id").primary();
            table.foreign_ulid("tenant_id").constrained();
            table.ulid("user_id");
            table.timestamp("ended_at").nullable();
            table.timestamps();
            table.unique(["tenant_id", "id"]);
        })
        .await?;

    tx.query(include_str!("../queries/create_tenancies.sql"))
        .unprepared()
        .await?;

    Ok(())
}
