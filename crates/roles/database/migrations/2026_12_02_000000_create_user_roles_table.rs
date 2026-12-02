use laravel::db::AnyTransaction;

/// Stores explicit staff and manager role assignments.
///
/// # Errors
///
/// Returns a database error if the table cannot be created.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("user_roles", |table| {
            table.foreign_ulid("user_id").constrained().cascade_on_delete();
            table.enumeration("role", ["staff", "manager"]);
            table.primary(["user_id", "role"]);
        })
        .await
}
