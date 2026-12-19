use laravel::db::Transaction;

/// Registers the invitation permission in the permission catalog.
///
/// # Errors
///
/// Returns a database error if the permission cannot be registered.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/register_users_invite.sql"))
        .insert()
        .await?;

    Ok(())
}
