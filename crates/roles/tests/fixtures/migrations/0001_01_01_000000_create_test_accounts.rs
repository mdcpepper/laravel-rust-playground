use laravel::db::AnyTransaction;

/// Creates the account keys referenced by the roles migration.
///
/// # Errors
///
/// Returns a database error if the test table cannot be created.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.ulid("id").primary();
        })
        .await
}
