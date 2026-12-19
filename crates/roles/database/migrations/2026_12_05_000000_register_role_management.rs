use laravel::db::Transaction;

/// Installs the permission for managing role definitions without assigning it.
///
/// # Errors
///
/// Returns a database error if the permission cannot be inserted.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/register_role_management.sql"))
        .insert()
        .await?;

    Ok(())
}
