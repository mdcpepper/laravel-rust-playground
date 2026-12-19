use laravel::db::Transaction;

/// Installs permission mappings, directed grant rules and the view of qualifying
/// assignment paths shared by grant checks and catalog queries.
///
/// # Errors
///
/// Returns a database error if the catalog or its constraints cannot be installed.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/create_role_permissions.sql"))
        .unprepared()
        .await?;
    Ok(())
}
