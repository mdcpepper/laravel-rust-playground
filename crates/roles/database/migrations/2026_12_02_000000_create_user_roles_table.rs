use laravel::db::AnyTransaction;

/// Creates the role catalog and the table that assigns roles to accounts.
///
/// # Errors
///
/// Returns a database error if either table cannot be created.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("roles", |table| {
            table.string("key").primary();
            table.string("name");
        })
        .await?;

    tx.schema()
        .create("user_roles", |table| {
            table.foreign_ulid("user_id").constrained().cascade_on_delete();
            table.string("role");
            table
                .foreign(["role"])
                .references("roles", ["key"])
                .cascade_on_update()
                .cascade_on_delete();
            table.primary(["user_id", "role"]);
        })
        .await
}
