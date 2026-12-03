use laravel::db::AnyTransaction;

/// Registers the listing permission before the host's staff grant migration.
///
/// # Errors
///
/// Returns a database error if the permission cannot be registered.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query("INSERT INTO permissions (key) VALUES ('users.list') ON CONFLICT (key) DO NOTHING")
        .insert()
        .await?;

    Ok(())
}
