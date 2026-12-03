use laravel::db::AnyTransaction;

/// Stores one pending invitation per account and the work to deliver its code.
///
/// # Errors
///
/// Returns a database error if the invitation table or index cannot be created.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("staff_invitations", |table| {
            table.foreign_ulid("user_id").constrained().cascade_on_delete();
            table.primary(["user_id"]);
            table.string("email");
            table.binary("token_hash").unique();
            table.timestamp("expires_at");
            table.text("encrypted_code").nullable();
            table.timestamp("deliver_at").nullable().index();
        })
        .await
}
