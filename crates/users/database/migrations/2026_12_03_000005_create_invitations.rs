use laravel::db::AnyTransaction;

/// Stores pending invitations and exposes active accounts. The grant writer can see
/// a reservation only after the accepting transaction validates it and stamps its own
/// PostgreSQL transaction ID. Successful activation deletes the stamped invitation.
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
            table.jsonb("role_policy").nullable();
            table.binary("token_hash").unique();
            table.timestamp("expires_at");
            table.text("encrypted_code").nullable();
            table.timestamp("deliver_at").nullable().index();
        })
        .await?;

    tx.query(
        "CREATE TABLE invitation_resend_limits (
            email text COLLATE pg_unicode_fast PRIMARY KEY,
            available_at timestamptz NOT NULL
         );
         ALTER TABLE invitations ADD COLUMN acceptance_transaction xid8;
         CREATE VIEW active_users AS
            SELECT id, name, email FROM users
            WHERE NOT EXISTS (
                SELECT 1 FROM invitations
                WHERE invitations.user_id = users.id AND users.invitation_accepted_at IS NULL
            );
         CREATE VIEW role_grant_recipients AS SELECT id FROM active_users;
         CREATE VIEW activating_role_invitations AS
            SELECT i.token_hash, i.user_id, i.inviter_id, i.role_policy
            FROM invitations i
            WHERE i.acceptance_transaction = pg_current_xact_id_if_assigned();",
    )
    .unprepared()
    .await?;

    Ok(())
}
