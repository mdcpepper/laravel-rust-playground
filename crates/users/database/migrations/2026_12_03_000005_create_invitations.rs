use laravel::db::Transaction;

/// Stores pending invitations and exposes active accounts. The grant writer can see
/// a reservation only after the accepting transaction validates it and stamps its own
/// PostgreSQL transaction ID. Successful activation deletes the stamped invitation.
///
/// # Errors
///
/// Returns a database error if the invitation table or an account view cannot be created.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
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

    tx.query(include_str!("../queries/create_invitations.sql"))
        .unprepared()
        .await?;

    Ok(())
}
