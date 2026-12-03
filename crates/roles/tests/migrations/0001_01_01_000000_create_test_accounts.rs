use laravel::db::AnyTransaction;

/// Supplies the account key referenced by the role assignments foreign key.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema().create("users", |table| {
        table.ulid("id").primary();
    }).await
}
