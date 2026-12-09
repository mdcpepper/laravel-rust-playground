use laravel::db::Transaction;

/// Registers the invitation permission in the permission catalog.
///
/// # Errors
///
/// Returns a database error if the permission cannot be registered.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query("INSERT INTO permissions (key) VALUES ('users.invite') ON CONFLICT (key) DO NOTHING")
        .insert()
        .await?;

    Ok(())
}
