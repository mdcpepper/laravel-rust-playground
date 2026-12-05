use laravel::db::AnyTransaction;

/// Installs the permission for managing role definitions without assigning it.
///
/// # Errors
///
/// Returns a database error if the permission cannot be inserted.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query("INSERT INTO permissions (key) VALUES ('roles.manage')")
        .insert()
        .await?;

    Ok(())
}
