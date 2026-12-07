use laravel::db::AnyTransaction;

/// Creates independently revocable account credentials and their declared permission scopes.
///
/// # Errors
///
/// Returns a database error if the tables or their foreign keys cannot be created.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("personal_access_tokens", |table| {
            table.ulid("id").primary();
            table.foreign_ulid("user_id").constrained().cascade_on_delete();
            table.binary("digest").unique();
        })
        .await?;

    tx.schema()
        .create("access_token_scopes", |table| {
            table
                .foreign_ulid("token_id")
                .references("personal_access_tokens")
                .cascade_on_delete();

            table.string("permission");

            table
                .foreign(["permission"])
                .references("permissions", ["key"])
                .cascade_on_delete();

            table.primary(["token_id", "permission"]);
        })
        .await
}
