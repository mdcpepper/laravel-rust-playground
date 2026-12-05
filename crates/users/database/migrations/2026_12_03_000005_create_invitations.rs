use laravel::db::AnyTransaction;

/// Stores pending invitations and exposes active accounts.
///
/// # Errors
///
/// Returns a database error if the invitation table or an account view cannot be created.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("invitations", |table| {
            table.foreign_ulid("user_id").constrained().cascade_on_delete();
            table.primary(["user_id"]);
            table.foreign_ulid("inviter_id").nullable().references("users").null_on_delete();
            table.string("email");
            table.binary("token_hash").unique();
            table.timestamp("expires_at");
            table.text("encrypted_code").nullable();
            table.timestamp("deliver_at").nullable().index();
        })
        .await?;

    tx.query(
        "CREATE VIEW active_users AS
            SELECT id, name, email FROM users
            WHERE NOT EXISTS (
                SELECT 1 FROM invitations
                WHERE invitations.user_id = users.id AND users.invitation_accepted_at IS NULL
            );
         CREATE VIEW role_grant_recipients AS SELECT id FROM active_users;",
    )
    .unprepared()
    .await?;

    Ok(())
}
